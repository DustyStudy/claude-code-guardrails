// node --test console/server.test.mjs
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'

import { checkLine, start } from './server.mjs'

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

test('hostile: on loopback a set token is still required, and with none a browser page (Origin) cannot ingest', async () => {
  const [line] = chain({ session_id: 'loopback' }, 1)
  assert.equal((await post(line, '')).status, 401)

  const openDir = mkdtempSync(join(tmpdir(), 'ccg-console-open-'))
  const open = await start({ dataDir: openDir, host: '127.0.0.1', port: 0 })
  const port = open.address().port

  try {
    assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}`, origin: 'https://evil.example' }, line), 403)
    assert.equal(await raw(port, '/ingest', { host: `127.0.0.1:${port}` }, line), 200)
  } finally {
    open.close()
    rmSync(openDir, { recursive: true, force: true })
  }
})

test('a remote bind, which always has a token, serves the DNS name its clients use', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-console-remote-'))
  const remote = await start({ dataDir: dir, host: '0.0.0.0', port: 0, token: TOKEN })
  const port = remote.address().port

  try {
    assert.equal(await raw(port, '/api/summary', { host: `collector.example:${port}`, 'x-guardrails-token': TOKEN }), 200)
    assert.equal(await raw(port, '/api/summary', { host: `collector.example:${port}` }), 401)
  } finally {
    remote.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
