// node --test console/server.test.mjs
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'

import { checkLine, createHandler, start } from './server.mjs'

const GENESIS = '0'.repeat(64)
// Lines made as the writer makes them: the hash over the text up to ,"hash", chained by prev_hash.
const chain = (fields, n, prev = GENESIS) =>
  Array.from({ length: n }, (_, i) => {
    const body = JSON.stringify({ ts: `2026-12-${String(10 + i).padStart(2, '0')}T00:00:00.000Z`, session_id: 's1', mod: 'aws-guard', version: '1.0.0', user: 'dana', host: 'build-7', rule: `r${i % 2}`, tool: 'Bash', decision: 'deny', reason: 'x', ...fields, prev_hash: prev })
    const hash = createHash('sha256').update(body).digest('hex')
    prev = hash
    return `${body.slice(0, -1)},"hash":"${hash}"}`
  })

let server
let base
const dataDir = mkdtempSync(join(tmpdir(), 'ccg-console-'))
const TOKEN = 'test-token'
const post = (body, token = TOKEN) => fetch(`${base}/ingest`, { method: 'POST', headers: { 'x-guardrails-token': token }, body })
const summary = async () => (await fetch(`${base}/api/summary`, { headers: { 'x-guardrails-token': TOKEN } })).json()

before(async () => {
  server = await start({ dataDir, host: '127.0.0.1', port: 0, token: TOKEN })
  base = `http://127.0.0.1:${server.address().port}`
})
after(() => {
  server.close()
  rmSync(dataDir, { recursive: true, force: true })
})

test('a wrong or missing token is refused, for ingest and for the summary', async () => {
  const [line] = chain({}, 1)
  assert.equal((await post(line, 'nope')).status, 401)
  assert.equal((await post(line, '')).status, 401)
  assert.equal((await fetch(`${base}/api/summary`)).status, 401)
  assert.equal(existsSync(join(dataDir, 'build-7')), false)
})

test('the page is served with no token, and holds no data', async () => {
  const page = await fetch(base)
  assert.equal(page.status, 200)
  assert.match(await page.text(), /Guardrails console/)
})

test('chained lines are stored per host and the chain verifies; a resent line is taken once', async () => {
  const lines = chain({ host: 'build-7' }, 3)
  for (const line of lines) assert.equal((await post(line)).status, 200)
  await post(lines[2])

  const stored = readFileSync(join(dataDir, 'build-7', 's1.aws-guard.jsonl'), 'utf8')
  assert.equal(stored, `${lines.join('\n')}\n`)

  const s = await summary()
  const file = s.chains.find(c => c.file === 'build-7/s1.aws-guard.jsonl')
  assert.equal(file.ok, true)
  assert.equal(s.totals.deny, 3)
  assert.deepEqual(s.topHosts, [['build-7', 3]])
  assert.deepEqual(s.topUsers, [['dana', 3]])
  assert.deepEqual(s.topRules[0], ['aws-guard: r0', 2])
  assert.equal(s.deniesByDay.length, 3)
})

test('a line lost in transit shows as a broken chain', async () => {
  const lines = chain({ host: 'laptop-2', session_id: 's2' }, 3)
  await post(lines[0])
  await post(lines[2])

  const file = (await summary()).chains.find(c => c.file === 'laptop-2/s2.aws-guard.jsonl')
  assert.equal(file.ok, false)
  assert.equal(file.line, 2)
})

test('observe lines count as would-denies, not denies', async () => {
  const lines = chain({ host: 'obs-1', session_id: 's3', decision: 'observe', policy_rule: 'observe-all' }, 2)
  for (const line of lines) await post(line)

  const s = await summary()
  assert.equal(s.totals.observe, 2)
  assert.ok(s.observeWouldDeny.some(([name, n]) => name === 'aws-guard: r0' && n === 1))
  assert.ok(!s.topHosts.some(([name]) => name === 'obs-1'))
})

test('an edited line, a bad hash, a path in the host or session, and an oversize body are refused', async () => {
  const [line] = chain({ host: 'edit-1' }, 1)
  assert.equal((await post(line.replace('"reason":"x"', '"reason":"y"'))).status, 400)
  assert.equal((await post('{"a":1}')).status, 400)
  assert.equal((await post('x'.repeat(20 * 1024))).status, 413)

  const [badSession] = chain({ session_id: '../../etc' }, 1)
  assert.equal(checkLine(badSession).error, 'bad session_id')

  // A host with a path in it becomes a plain folder name inside the data folder.
  const [pathHost] = chain({ host: '../../evil', session_id: 's4' }, 1)
  assert.equal((await post(pathHost)).status, 200)
  assert.match(checkLine(pathHost).file, /^_[\w.-]*[\\/]s4\.aws-guard\.jsonl$/)
  assert.equal(existsSync(join(dataDir, '..', 'evil')), false)
})

test('a non-loopback address with no token is refused at start', async () => {
  await assert.rejects(() => start({ dataDir, host: '0.0.0.0', port: 0, token: '' }), /no GUARDRAILS_CONSOLE_TOKEN/)
})

// fetch will not send a Host header of its own choosing: a raw request does.
const raw = (port, path, headers, body) =>
  new Promise((done, fail) => {
    const call = request({ host: '127.0.0.1', port, path, method: body === undefined ? 'GET' : 'POST', headers }, response => {
      response.resume()
      response.on('end', () => done(response.statusCode))
    })
    call.on('error', fail)
    call.end(body)
  })

test('hostile: a request whose Host is another name (DNS rebinding) is refused, the page included', async () => {
  const port = server.address().port
  const [line] = chain({ session_id: 'rebind' }, 1)

  for (const path of ['/', '/api/summary']) assert.equal(await raw(port, path, { host: `evil.example:${port}`, 'x-guardrails-token': TOKEN }), 421)
  assert.equal(await raw(port, '/ingest', { host: 'evil.example', 'x-guardrails-token': TOKEN }, line), 421)
  assert.equal(await raw(port, '/', { host: `localhost:${port}` }), 200)
  assert.equal(await raw(port, '/api/summary', { host: `127.0.0.1:${port}`, 'x-guardrails-token': TOKEN }), 200)
})

test('hostile: on loopback a token is required, and with none set the collector makes one and keeps it', async () => {
  const [line] = chain({ session_id: 'loopback' }, 1)
  assert.equal((await post(line, '')).status, 401)

  const openDir = mkdtempSync(join(tmpdir(), 'ccg-console-open-'))
  const starts = [await start({ dataDir: openDir, host: '127.0.0.1', port: 0, token: '' }), await start({ dataDir: openDir, host: '127.0.0.1', port: 0, token: '' })]
  const made = readFileSync(join(openDir, '.token'), 'utf8').trim()

  try {
    assert.match(made, /^[0-9a-f]{64}$/)
    for (const open of starts) {
      const port = open.address().port
      assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}` }, line), 401)
      assert.equal(await raw(port, '/api/summary', { host: `127.0.0.1:${port}` }), 401)
      assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': made }, line), 200)
      assert.equal(await raw(port, '/api/summary', { host: `127.0.0.1:${port}`, 'x-guardrails-token': made }), 200)
    }
    // A host of that name has a folder of its own beside it.
    const { port } = starts[0].address()
    assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': made }, chain({ host: 'token', session_id: 'named' }, 1)[0]), 200)
    // An emptied file is no token.
    writeFileSync(join(openDir, '.token'), '\n')
    await assert.rejects(() => start({ dataDir: openDir, port: 0, token: '' }), /holds no token/)
  } finally {
    for (const open of starts) open.close()
    rmSync(openDir, { recursive: true, force: true })
  }
})

test('hostile: a network address without TLS, or with half of it, is refused at start unless a TLS proxy is declared', async () => {
  const half = join(dataDir, 'cert.pem')
  for (const host of ['0.0.0.0', '127.0.0.1']) {
    await assert.rejects(() => start({ dataDir, host, port: 0, token: TOKEN, cert: half, key: '' }), /both/)
    await assert.rejects(() => start({ dataDir, host, port: 0, token: TOKEN, cert: '', key: half, behindTlsProxy: true }), /both/)
  }
  await assert.rejects(() => start({ dataDir, host: '0.0.0.0', port: 0, token: TOKEN }), /clear text/)
})

test('a file whose first lines never arrived, or that starts with lines that carry no hash, shows as incomplete', async () => {
  const lines = chain({ host: 'late-1', session_id: 'late' }, 3)
  await post(lines[1])
  await post(lines[2])
  mkdirSync(join(dataDir, 'late-1'), { recursive: true })
  writeFileSync(join(dataDir, 'late-1', 'old.aws-guard.jsonl'), `{"decision":"allow"}\n${chain({ host: 'late-1', session_id: 'old' }, 1)[0]}\n`)

  const { chains } = await summary()
  for (const name of ['late', 'old']) {
    const file = chains.find(c => c.file === `late-1/${name}.aws-guard.jsonl`)
    assert.deepEqual([name, file.ok, file.complete], [name, true, false])
  }
  assert.equal(chains.find(c => c.file === 'build-7/s1.aws-guard.jsonl').complete, true)
})

test('the stored log and its folders are for the owner only', { skip: process.platform === 'win32' }, async () => {
  const mode = path => statSync(path).mode & 0o777
  const dir = join(dataDir, 'fresh')
  const own = await start({ dataDir: dir, host: '127.0.0.1', port: 0, token: '' })
  const port = own.address().port

  try {
    await raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': readFileSync(join(dir, '.token'), 'utf8').trim() }, chain({}, 1)[0])
    assert.deepEqual([dir, join(dir, 'build-7')].map(mode), [0o700, 0o700])
    assert.deepEqual([join(dir, '.token'), join(dir, 'build-7', 's1.aws-guard.jsonl')].map(mode), [0o600, 0o600])
  } finally {
    own.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('hostile: past the limit of the store a line is refused with 507, many small files count too, and what is stored stays', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-console-full-'))
  const open = () => start({ dataDir: dir, host: '127.0.0.1', port: 0, token: TOKEN, maxBytes: 20_000 })
  let full = await open()
  const send = (line, port = full.address().port) => raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': TOKEN }, line)

  try {
    const statuses = []
    // Each file takes a disk block, so four of these fill 20,000 bytes though they hold a few hundred each.
    for (let i = 0; i < 6; i++) statuses.push(await send(chain({ session_id: `f${i}` }, 1)[0]))
    assert.deepEqual(statuses, [200, 200, 200, 200, 507, 507])
    // Counted again from the disk after a restart.
    full.close()
    full = await open()
    assert.equal(await send(chain({ session_id: 'f9' }, 1)[0]), 507)
    assert.equal(await send(chain({ session_id: 'f0' }, 2)[1]), 200)
    assert.equal(existsSync(join(dir, 'build-7', 'f3.aws-guard.jsonl')), true)
  } finally {
    full.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('summary requests at once share one reading of the store', async () => {
  let reads = 0
  const handler = createHandler({ dataDir, token: TOKEN, summary: () => (reads++, new Promise(done => setTimeout(done, 50, { reads }))) })
  const ask = () =>
    new Promise(done => {
      const response = { headersSent: false, writeHead: status => (response.status = status), end: body => done([response.status, body]) }
      handler({ url: '/api/summary', method: 'GET', headers: { host: '127.0.0.1', 'x-guardrails-token': TOKEN } }, response)
    })

  assert.deepEqual(await Promise.all([ask(), ask(), ask()]), Array(3).fill([200, '{"reads":1}']))
  assert.deepEqual(await ask(), [200, '{"reads":2}'])
})

test('a remote bind, which always has a token, serves the DNS name its clients use', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-console-remote-'))
  const remote = await start({ dataDir: dir, host: '0.0.0.0', port: 0, token: TOKEN, behindTlsProxy: true })
  const port = remote.address().port

  try {
    assert.equal(await raw(port, '/api/summary', { host: `collector.example:${port}`, 'x-guardrails-token': TOKEN }), 200)
    assert.equal(await raw(port, '/api/summary', { host: `collector.example:${port}` }), 401)
  } finally {
    remote.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

// A collector in a process of its own, so an exception no one catches shows as an exit.
const collector = async body => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-console-child-'))
  const child = spawn(process.execPath, [join(import.meta.dirname, 'server.mjs')], { env: { ...process.env, GUARDRAILS_CONSOLE_DATA: dir, GUARDRAILS_CONSOLE_PORT: '0', GUARDRAILS_CONSOLE_TOKEN: TOKEN }, stdio: ['ignore', 'pipe', 'ignore'] })

  try {
    const port = await new Promise((done, fail) => {
      child.stdout.on('data', text => done(Number(/:(\d+)\/\s*$/m.exec(String(text))?.[1])))
      child.on('exit', () => fail(new Error('the collector did not start')))
    })
    await body(port, dir)
    assert.equal(await raw(port, '/api/summary', { host: `127.0.0.1:${port}`, 'x-guardrails-token': TOKEN }), 200)
    assert.equal(child.exitCode, null)
  } finally {
    child.kill()
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 })
  }
}
// The text goes over the socket as it stands: fetch and http.request both correct a request target.
const bytes = (port, text) =>
  new Promise(done => {
    let answer = ''
    const socket = connect(port, '127.0.0.1', () => socket.write(text))
    socket.on('data', chunk => (answer += chunk))
    socket.on('error', () => undefined)
    socket.on('close', () => done(answer))
    socket.setTimeout(3_000, () => socket.destroy())
  })

test('hostile: a request target that is no URL is answered, and the collector stays up', async () => {
  await collector(async port => {
    for (const target of ['//', 'http://[']) {
      assert.match(await bytes(port, `GET ${target} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`), /^HTTP\/1\.1 400 /, target)
    }
  })
})

test('hostile: a chunked body over the limit is refused once, and the collector stays up', async () => {
  await collector(async port => {
    const chunk = `2000\r\n${'x'.repeat(0x2000)}\r\n`
    await bytes(port, `POST /ingest HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nx-guardrails-token: ${TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n${chunk.repeat(6)}0\r\n\r\n`)
  })
})

test('hostile: a line whose fields are not text is refused, and one already stored does not fail the summary', async () => {
  const odd = { toString: 1 }
  const lines = ['host', 'ts', 'rule', 'decision', 'user', 'mod', 'session_id'].map(name => chain({ session_id: 'odd', [name]: odd }, 1)[0])
  lines.push(chain({ session_id: 'odd' }, 1, odd)[0])

  await collector(async (port, dir) => {
    for (const line of lines) assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': TOKEN }, line), 400, line)
    assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}`, 'x-guardrails-token': TOKEN }, chain({ rule: 'constructor' }, 1)[0]), 200)

    // Stored by a collector from before the check, each as the first line of a file.
    for (const [at, line] of [...lines, 'null', 'not json'].entries()) writeFileSync(join(dir, 'build-7', `old${at}.aws-guard.jsonl`), `${line}\n`)
    const s = await (await fetch(`http://127.0.0.1:${port}/api/summary`, { headers: { 'x-guardrails-token': TOKEN } })).json()
    assert.equal(s.skipped, 8)
    assert.ok(s.topRules.some(([name, n]) => name === 'aws-guard: constructor' && n === 1))
    assert.equal(s.chains.length, 11)
  })
})

test('with a read token set, the shipping token only ingests and the read token only reads', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-console-read-'))
  const READ = 'test-read-token'
  const split = await start({ dataDir: dir, host: '127.0.0.1', port: 0, token: TOKEN, readToken: READ })
  const port = split.address().port
  const [line] = chain({ session_id: 'split' }, 1)
  const as = value => ({ host: `127.0.0.1:${port}`, 'x-guardrails-token': value })

  try {
    assert.equal(await raw(port, '/api/summary', as(TOKEN)), 401)
    assert.equal(await raw(port, '/ingest', as(READ), line), 401)
    assert.equal(await raw(port, '/ingest', as(TOKEN), line), 200)
    assert.equal(await raw(port, '/api/summary', as(READ)), 200)
    for (const token of ['', READ]) await assert.rejects(() => start({ dataDir: dir, port: 0, token, readToken: READ }), /READ_TOKEN needs/)
  } finally {
    split.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
