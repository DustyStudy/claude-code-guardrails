import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { copyFileSync, mkdtempSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { createInterface } from 'node:readline'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ALLOW_COMMAND, DENY_COMMAND, PROJECT } from '../testing.ts'

const here = (file: string) => fileURLToPath(new URL(file, import.meta.url))

// Starts the proxy in front of the fake server, named "terminal" so calls are checked as mcp__terminal__run_in_terminal.
// Each has a session of its own unless one is named: by default all that this process starts would share one.
function start(session = randomUUID()) {
  const proxy = spawn(process.execPath, [here('./proxy.ts'), '--name', 'terminal', ...(session ? ['--session', session] : []), '--', process.execPath, here('./fake-server.ts')], { cwd: PROJECT, stdio: ['pipe', 'pipe', 'pipe'] })
  const replies: Record<string, unknown>[] = []
  const waiting: Array<() => void> = []
  let serverLog = ''
  proxy.stderr.on('data', chunk => (serverLog += chunk))
  createInterface({ input: proxy.stdout }).on('line', line => {
    replies.push(JSON.parse(line)) // a non-JSON line from the proxy fails the test here
    waiting.splice(0).forEach(wake => wake())
  })
  const next = async () => {
    while (replies.length === 0) await new Promise<void>(resolve => waiting.push(resolve))
    return replies.shift()!
  }
  const send = (message: unknown) => proxy.stdin.write(`${typeof message === 'string' ? message : JSON.stringify(message)}\n`)
  const stop = async () => {
    proxy.stdin.end()
    await new Promise(resolve => proxy.on('exit', resolve))
    return serverLog
  }
  return { send, next, stop }
}

const call = (id: number, name: string, args: unknown) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })

test('forwards ordinary traffic both ways and allows a plain call', async () => {
  const proxy = start()
  proxy.send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })
  assert.equal(((await proxy.next()).result as { serverInfo: { name: string } }).serverInfo.name, 'fake')
  proxy.send(call(2, 'run_in_terminal', { command: ALLOW_COMMAND }))
  assert.deepEqual(await proxy.next(), { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'ran run_in_terminal' }] } })
  await proxy.stop()
})

test('a denied call returns a tool error and never reaches the server', async () => {
  const proxy = start()
  proxy.send(call(3, 'run_in_terminal', { command: DENY_COMMAND }))
  const reply = await proxy.next()
  assert.equal(reply.id, 3)
  assert.equal((reply.result as { isError: boolean }).isError, true)
  // A later message is still forwarded, in order, after the denied one.
  proxy.send({ jsonrpc: '2.0', id: 4, method: 'tools/list' })
  assert.equal((await proxy.next()).id, 4)
  const log = await proxy.stop()
  assert.match(log, /got tools\/list/)
  assert.doesNotMatch(log, /got tools\/call/)
})

test('fails closed on malformed frames, batches and bad tools/call params', async () => {
  const proxy = start()
  proxy.send('{not json')
  assert.equal(((await proxy.next()).error as { code: number }).code, -32700)
  proxy.send([call(5, 'run_in_terminal', { command: DENY_COMMAND })])
  assert.equal(((await proxy.next()).error as { code: number }).code, -32600)
  proxy.send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { arguments: {} } })
  assert.equal(((await proxy.next()).error as { code: number }).code, -32602)
  proxy.send(call(7, 'run_in_terminal', 'rm -rf /'))
  assert.equal(((await proxy.next()).error as { code: number }).code, -32602)
  const log = await proxy.stop()
  assert.doesNotMatch(log, /got tools\/call/)
})

test('drops a malformed line from the server instead of passing it to the client', async () => {
  const proxy = start()
  proxy.send(call(8, 'create_garbled', {})) // a write verb: allowed in a clean session
  assert.equal((await proxy.next()).id, 8)
  assert.match(await proxy.stop(), /dropped a malformed line/)
})

test('an argument named tool cannot rename a denied call past the guards', async () => {
  const proxy = start()
  for (const [id, tool] of [[9, 'Read'], [10, 'Glob'], [11, '']] as const) {
    proxy.send(call(id, 'run_in_terminal', { command: DENY_COMMAND, tool }))
    const reply = await proxy.next()
    assert.equal(reply.id, id)
    assert.equal((reply.result as { isError: boolean }).isError, true, `a call carrying tool: ${JSON.stringify(tool)}`)
  }
  assert.doesNotMatch(await proxy.stop(), /got tools\/call/)
})

test('on Windows a program in the working folder is not started in place of the one on PATH', { skip: process.platform !== 'win32' }, () => {
  const { NoDefaultCurrentDirectoryInExePath: _, ...env } = process.env
  const folder = mkdtempSync(join(PROJECT, 'planted-'))
  copyFileSync(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe'), join(folder, 'node.exe'))
  writeFileSync(join(folder, 'tool.cmd'), '@echo planted 1>&2\r\n')
  const path = `${dirname(process.execPath)};${process.env.PATH}`
  const start = (...command: string[]) => spawnSync(process.execPath, [here('./proxy.ts'), '--name', 'x', '--', ...command], { cwd: folder, env: { ...env, PATH: path, Path: path }, input: '', encoding: 'utf8' })
  assert.match(start('node', '-e', 'console.error("real node")').stderr, /real node/)
  assert.doesNotMatch(start('cmd', '/c', 'tool').stderr, /planted/)
})

test('a resource or prompt read is checked, and leaves the session marked', async () => {
  const request = (id: number, method: string, params: unknown) => ({ jsonrpc: '2.0', id, method, params })
  for (const [method, params] of [['resources/read', { uri: 'https://docs.example.com/a' }], ['resources/subscribe', { uri: 'mem://a' }], ['prompts/get', { name: 'x' }], ['some/new', {}]] as const) {
    const proxy = start()
    proxy.send(request(1, method, params))
    proxy.send(call(2, 'create_issue', { body: 'x' }))
    let reply = await proxy.next()
    if (reply.id === 1) reply = await proxy.next()
    assert.equal((reply.result as { isError?: boolean }).isError, true, method)
    assert.match(await proxy.stop(), new RegExp(`got ${method} `))
  }
  const proxy = start()
  for (const [id, params] of [[3, { uri: `file:///home/me/${['.aws', 'credentials'].join('/')}` }], [4, {}], [5, { uri: ['file:///x'] }], [6, undefined]] as const) {
    proxy.send(request(id, 'resources/read', params))
    const reply = await proxy.next()
    assert.equal(reply.id, id)
    assert.ok(reply.error, `resources/read ${JSON.stringify(params)}`)
  }
  assert.doesNotMatch(await proxy.stop(), /got resources/)
})

test('what a client does by itself at a start leaves the session clean', async () => {
  const proxy = start()
  for (const method of ['initialize', 'notifications/initialized', 'ping', 'resources/list', 'resources/templates/list', 'prompts/list']) proxy.send({ jsonrpc: '2.0', id: 1, method, params: {} })
  await proxy.next()
  proxy.send(call(2, 'create_issue', { body: 'x' }))
  assert.equal(((await proxy.next()).result as { isError?: boolean }).isError, undefined)
  await proxy.stop()
})

test('the proxies one client starts are one session', async () => {
  const [reader, sender] = [start(''), start('')]
  reader.send(call(1, 'get_issue', { id: 1 }))
  assert.equal((await reader.next()).id, 1)
  sender.send(call(2, 'send_mail', { body: 'x' }))
  assert.equal(((await sender.next()).result as { isError?: boolean }).isError, true)
  await reader.stop()
  assert.doesNotMatch(await sender.stop(), /got tools\/call/)
})

test('only a newline ends a message, and no other line break reaches the server or the client as one', async () => {
  const proxy = start()
  const inner = JSON.stringify(call(99, 'run_in_terminal', { command: DENY_COMMAND }))
  // The fake server reads lines as Node does, which also ends one at these characters.
  proxy.send(call(1, 'create_note', { content: `a\u2028${inner}\u2029b` }))
  assert.equal((await proxy.next()).id, 1)
  proxy.send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"a":[\r${inner}\r]}}\r`)
  assert.equal((await proxy.next()).id, 2)
  proxy.send(call(3, 'get_separator', {}))
  assert.deepEqual((await proxy.next()).result, { content: [{ type: 'text', text: 'a\u2028b' }] })
  const log = await proxy.stop()
  assert.doesNotMatch(log, /run_in_terminal|malformed/)
  assert.equal(log.match(/got /g)?.length, 3)
})
