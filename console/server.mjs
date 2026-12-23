// A free collector and dashboard for the decision log, with no dependencies: node console/server.mjs
//
// Receives the lines the mods ship (GUARDRAILS_LOG_SHIP_URL, POST /ingest, one JSON line per request), checks each line's own
// hash, appends it to <data>/<host>/<session>.<mod>.jsonl, and serves a dashboard at / that reads /api/summary: denies over time,
// top rules, hosts and users, observe-mode would-denies, and each file's hash chain (a line lost in transit shows as a break).
//
// Settings, from the environment:
//   GUARDRAILS_CONSOLE_DATA   the data folder (default ~/.claude/guardrails-console)
//   GUARDRAILS_CONSOLE_HOST   the address to bind (default 127.0.0.1)
//   GUARDRAILS_CONSOLE_PORT   the port (default 8787)
//   GUARDRAILS_CONSOLE_TOKEN  a shared token: every /ingest and /api request must send it in x-guardrails-token. Required to bind
//                             anything but loopback; there, with none set, one is made at the first start and kept in <data>/.token.
//                             The mods send GUARDRAILS_LOG_SHIP_TOKEN in that header.
//   GUARDRAILS_CONSOLE_READ_TOKEN  a second token, for the dashboard: with it set, /api takes only this one and the shared token
//                             only ingests, so a machine that ships lines cannot read every other host's summary.
//   GUARDRAILS_CONSOLE_TLS_CERT,GUARDRAILS_CONSOLE_TLS_KEY  PEM files: serve https. The mods ship over https only, so give these
//                             (with a certificate the shipping machine trusts) or put a TLS proxy in front.
//   GUARDRAILS_CONSOLE_BEHIND_TLS_PROXY  1 when a TLS proxy is in front of an address that is not loopback: plain http is served there
//                             only with this set, since the token would cross the network in clear text.
//   GUARDRAILS_CONSOLE_MAX_MB  how much the data folder may hold (default 1024): past it a line is refused with 507. Nothing is removed.
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer as createHttp } from 'node:http'
import { createServer as createHttps } from 'node:https'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { verifyLog } from '../mods/aws-guard/hooks/decisionlog.ts'

const MAX_BODY = 16 * 1024
const MAX_LINE = 4096
// What a file is counted as at least: a disk block, so a flood of one-line files meets the limit too.
const BLOCK = 4096
// A summary reads each file whole, and Node takes no text over about 512 MB.
const MAX_FILE = 64 * 1024 * 1024
const GENESIS = '0'.repeat(64)
const TAIL = /,"hash":"([0-9a-f]{64})"\}$/
const PAGE = join(dirname(fileURLToPath(import.meta.url)), 'index.html')
// What the summary counts by is text, or absent: an object stored in its place would fail every summary after it.
const TEXTS = ['ts', 'host', 'user', 'mod', 'rule', 'decision']
const isEntry = entry => typeof entry === 'object' && entry !== null && TEXTS.every(name => entry[name] === undefined || typeof entry[name] === 'string')
const isLoopback = host => /^(127\.\d+\.\d+\.\d+|::1|localhost)$/i.test(host)

/** Why a shipped line is refused, or the file it goes to (relative to the data folder) and its hash. Exported for the tests. */
export function checkLine(line) {
  if (line.length > MAX_LINE || !/^[\x20-\x7e]+$/.test(line)) return { error: 'not a decision log line (length or characters)' }

  const tail = TAIL.exec(line)
  if (!tail) return { error: 'no hash' }
  if (createHash('sha256').update(`${line.slice(0, tail.index)}}`).digest('hex') !== tail[1]) return { error: 'hash does not match the line' }

  let entry
  try {
    entry = JSON.parse(line)
  } catch {
    return { error: 'not JSON' }
  }

  const isText = (value, shape) => typeof value === 'string' && shape.test(value)
  if (!isText(entry.prev_hash, /^[0-9a-f]{64}$/)) return { error: 'no prev_hash' }
  if (!isText(entry.session_id, /^[\w-]{1,64}$/)) return { error: 'bad session_id' }
  if (!isText(entry.mod, /^[a-z][a-z0-9-]{0,63}$/)) return { error: 'bad mod' }
  if (!isEntry(entry)) return { error: `one of ${TEXTS.join(', ')} is not text` }

  // The host names a folder: only plain name characters, never a path.
  const host = (entry.host ?? '').replace(/[^\w.-]/g, '_').replace(/^\.+/, '_').slice(0, 64) || 'unknown-host'

  return { file: join(host, `${entry.session_id}.${entry.mod}.jsonl`), hash: tail[1], entry }
}

const foldersOf = dataDir => (existsSync(dataDir) ? readdirSync(dataDir, { withFileTypes: true }).filter(entry => entry.isDirectory()) : [])
const logsOf = dir => readdirSync(dir).filter(one => one.endsWith('.jsonl')).sort()

/** Every log file's lines, aggregated for the dashboard, with each file's chain checked. */
export async function summarize(dataDir) {
  // No prototype: a rule may be named constructor.
  const [days, rules, hosts, users, observed] = Array.from({ length: 5 }, () => Object.create(null))
  const chains = []
  const totals = { deny: 0, observe: 0, warn: 0, allow: 0 }
  // Stored lines that are no log entry: left out and counted, never a failed summary.
  let skipped = 0
  const add = (map, key) => (map[key] = (map[key] ?? 0) + 1)

  // shortcut: every reading takes in every file; keep a running index once the data folder grows past a few hundred MB.
  for (const hostDir of foldersOf(dataDir)) {
    for (const name of logsOf(join(dataDir, hostDir.name))) {
      const text = readFileSync(join(dataDir, hostDir.name, name), 'utf8')
      const verdict = await verifyLog(text).catch(() => ({ ok: false, lines: text.split('\n').length - 1, line: 1, problem: 'cannot be read', head: '' }))
      chains.push({ file: `${hostDir.name}/${name}`, ok: verdict.ok, complete: verdict.start === GENESIS && verdict.legacy === 0, lines: verdict.lines, ...(verdict.ok ? {} : { line: verdict.line, problem: verdict.problem }), head: verdict.head })

      for (const line of text.split('\n').filter(Boolean)) {
        let entry
        try {
          entry = JSON.parse(line)
        } catch {
          // Not an entry either.
        }

        if (!isEntry(entry)) {
          skipped++
          continue
        }

        if (Object.hasOwn(totals, entry.decision)) totals[entry.decision]++
        if (entry.decision === 'deny') {
          add(days, (entry.ts ?? '(no date)').slice(0, 10))
          add(rules, `${entry.mod}: ${entry.rule}`)
          add(hosts, entry.host || hostDir.name)
          add(users, entry.user || '(unknown)')
        }
        if (entry.decision === 'observe') add(observed, `${entry.mod}: ${entry.rule}`)
      }
    }
  }

  const top = map =>
    Object.entries(map)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 10)

  return {
    totals,
    skipped,
    deniesByDay: Object.entries(days).sort((a, b) => a[0].localeCompare(b[0])),
    topRules: top(rules),
    topHosts: top(hosts),
    topUsers: top(users),
    observeWouldDeny: top(observed),
    chains,
  }
}

/** The request handler, for a data folder, a token and the address bound. Exported for the tests. */
export function createHandler({ dataDir, token, readToken, host = '127.0.0.1', maxBytes = Infinity, summary = summarize }) {
  const want = Buffer.from(token)
  const wantToRead = readToken ? Buffer.from(readToken) : want
  // DNS rebinding: a page on another site whose name now points here sends its own name as Host. On loopback only its names are
  // served. A remote bind's clients name it by a DNS name this cannot know; the token, which such a page cannot send, holds there.
  const hosts = new Set(['127.0.0.1', 'localhost', '[::1]', String(host).toLowerCase().replace(/^(?=.*:)(?!\[)(.*)$/, '[$1]')])
  const isOwnHost = request => hosts.has(String(request.headers.host ?? '').toLowerCase().replace(/:\d+$/, ''))
  const allowed = (request, want) => {
    const got = Buffer.from(String(request.headers['x-guardrails-token'] ?? ''))
    return got.length === want.length && timingSafeEqual(got, want)
  }
  // The last hash appended to each file, read from disk the first time: a line sent twice is taken once.
  const heads = new Map()
  const headOf = path => {
    if (!heads.has(path)) {
      const last = existsSync(path) ? readFileSync(path, 'utf8').trimEnd().split('\n').at(-1) ?? '' : ''
      heads.set(path, TAIL.exec(last)?.[1])
    }
    return heads.get(path)
  }
  let stored = foldersOf(dataDir)
    .flatMap(entry => logsOf(join(dataDir, entry.name)).map(name => statSync(join(dataDir, entry.name, name)).size))
    .reduce((sum, size) => sum + Math.max(size, BLOCK), 0)
  // Requests at once get the same reading of the store.
  let reading
  const send = (response, status, body, type = 'application/json') => {
    response.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' })
    response.end(typeof body === 'string' ? body : JSON.stringify(body))
  }

  // An exception thrown in a listener ends the process, and with it every host's log: it is that request's 500 instead.
  const guarded = (response, work) => {
    try {
      work()
    } catch (error) {
      console.error(`guardrails console: ${error?.message ?? error}`)
      if (!response.headersSent) send(response, 500, { error: 'the request failed: see the output of the collector' })
    }
  }

  const handle = (request, response) => {
    const target = request.url ?? '/'
    if (!URL.canParse(target, 'http://collector')) return send(response, 400, { error: 'bad request target' })
    const url = new URL(target, 'http://collector')

    if (isLoopback(host) && !isOwnHost(request)) return send(response, 421, { error: 'wrong Host header' })

    // The page holds no data: it asks for the token and sends it with each /api call.
    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      response.setHeader('content-security-policy', "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
      return send(response, 200, readFileSync(PAGE, 'utf8'), 'text/html; charset=utf-8')
    }

    if (!allowed(request, url.pathname === '/ingest' ? want : wantToRead)) return send(response, 401, { error: 'missing or wrong x-guardrails-token' })

    if (request.method === 'GET' && url.pathname === '/api/summary') {
      reading ??= summary(dataDir).finally(() => (reading = undefined))
      return reading.then(
        summary => send(response, 200, summary),
        error => send(response, 500, { error: String(error?.message ?? error) }),
      )
    }

    if (request.method === 'POST' && url.pathname === '/ingest') {
      const chunks = []
      let size = 0
      request.on('data', chunk => {
        // Chunks read before destroy() may still arrive.
        if (response.headersSent) return
        size += chunk.length
        if (size > MAX_BODY) {
          send(response, 413, { error: 'body too large' })
          request.destroy()
        } else chunks.push(chunk)
      })
      request.on('end', () => guarded(response, () => {
        if (response.headersSent) return
        const results = Buffer.concat(chunks)
          .toString('utf8')
          .split('\n')
          .filter(line => line.trim() !== '')
          .map(line => {
            const checked = checkLine(line.trim())
            if (checked.error) return { error: checked.error }

            const path = join(dataDir, checked.file)
            if (headOf(path) === checked.hash) return { duplicate: true }

            const size = existsSync(path) ? statSync(path).size : 0
            const grows = Math.max(size + line.trim().length + 1, BLOCK) - (size > 0 ? Math.max(size, BLOCK) : 0)
            if (stored + grows > maxBytes || size > MAX_FILE) return { error: 'the store or this file is full: move old files away or raise GUARDRAILS_CONSOLE_MAX_MB, then restart', full: true }

            mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
            appendFileSync(path, `${line.trim()}\n`, { mode: 0o600 })
            stored += grows
            heads.set(path, checked.hash)
            return { stored: checked.file }
          })
        const refused = results.filter(one => one.error)
        send(response, results.some(one => one.full) ? 507 : refused.length > 0 && refused.length === results.length ? 400 : 200, { results })
      }))
      return
    }

    send(response, 404, { error: 'not found' })
  }

  return (request, response) => guarded(response, () => handle(request, response))
}

// The token kept in the data folder, under a name no host's folder can have, made the first time: any account on the machine can reach a loopback address, and a proxy opens it to more.
const ownToken = path => {
  try {
    writeFileSync(path, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600, flag: 'wx' })
  } catch (error) {
    if (error.code !== 'EEXIST') throw error
  }

  const token = readFileSync(path, 'utf8').trim()
  if (token === '') throw new Error(`${path} holds no token: remove it, and a new one is made`)

  return token
}

/** Starts the collector; refuses a non-loopback address with no token or no TLS. Resolves the listening server. */
export async function start({
  dataDir = process.env.GUARDRAILS_CONSOLE_DATA || join(homedir(), '.claude', 'guardrails-console'),
  host = process.env.GUARDRAILS_CONSOLE_HOST || '127.0.0.1',
  port = Number(process.env.GUARDRAILS_CONSOLE_PORT ?? 8787),
  token = process.env.GUARDRAILS_CONSOLE_TOKEN || '',
  readToken = process.env.GUARDRAILS_CONSOLE_READ_TOKEN || '',
  cert = process.env.GUARDRAILS_CONSOLE_TLS_CERT,
  key = process.env.GUARDRAILS_CONSOLE_TLS_KEY,
  behindTlsProxy = process.env.GUARDRAILS_CONSOLE_BEHIND_TLS_PROXY === '1',
  maxBytes = Number(process.env.GUARDRAILS_CONSOLE_MAX_MB || 1024) * 1024 * 1024,
} = {}) {
  if (!isLoopback(host) && !token) {
    throw new Error(`refusing to listen on ${host} with no GUARDRAILS_CONSOLE_TOKEN: anyone who reaches it could write and read the log`)
  }

  if (!cert !== !key) throw new Error('GUARDRAILS_CONSOLE_TLS_CERT and GUARDRAILS_CONSOLE_TLS_KEY must both be set: with one, the collector would serve plain http')
  if (!isLoopback(host) && !cert && !behindTlsProxy) {
    throw new Error(`refusing plain http on ${host}: the token would cross the network in clear text. Set GUARDRAILS_CONSOLE_TLS_CERT and _TLS_KEY, or GUARDRAILS_CONSOLE_BEHIND_TLS_PROXY=1 when a TLS proxy is in front`)
  }
  // NaN would switch the limit off.
  if (!(maxBytes > 0)) throw new Error('GUARDRAILS_CONSOLE_MAX_MB is not a number above 0')

  // Alone it would leave /ingest with a token its operator did not choose, and the same value twice separates nothing.
  if (readToken && (!token || token === readToken)) throw new Error('GUARDRAILS_CONSOLE_READ_TOKEN needs a GUARDRAILS_CONSOLE_TOKEN with another value')

  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  if (!statSync(dataDir).isDirectory()) throw new Error(`${dataDir} is not a folder`)

  const handler = createHandler({ dataDir, token: token || ownToken(join(dataDir, '.token')), readToken, host, maxBytes })
  const server = cert ? createHttps({ cert: readFileSync(cert), key: readFileSync(key) }, handler) : createHttp(handler)

  return new Promise((done, fail) => {
    server.once('error', fail)
    server.listen(port, host, () => done(server))
  })
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const server = await start()
    const { address, port } = server.address()
    console.log(`guardrails console on ${server instanceof (await import('node:https')).Server ? 'https' : 'http'}://${address}:${port}/`)
    if (!process.env.GUARDRAILS_CONSOLE_TOKEN) console.log('No GUARDRAILS_CONSOLE_TOKEN is set: the token every request needs is in the file named .token in the data folder')
  } catch (error) {
    console.error(String(error?.message ?? error))
    process.exit(1)
  }
}
