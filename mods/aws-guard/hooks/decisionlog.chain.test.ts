import { expect, test } from 'claude-code/testing'

import { verifyLog } from './decisionlog'

// The hash chain of the decision log. decisionlog.ts is the same in every mod (npm test checks), so this mod alone tests it.
const CALL = { tool: 'Bash', command: 'aws iam delete-role --role-name ci' } as const
const GENESIS = '0'.repeat(64)
const FILE = (session: string) => `/home/me/.claude/guardrails-log/${session}.aws-guard.jsonl`

type On = Parameters<Parameters<typeof test>[1]>[1]
// A disk in memory and one session id the test picks, so its calls share one file. A file in unreadable is listed but fails to
// read; while stall.on is set, a write waits until the test calls stall.release.
const unreadable = new Set<string>()
const stall: { on: boolean; release?: () => void } = { on: false }
const listing = { fails: false }
const setup = (on: On, session: string) => {
  const files = new Map<string, string>()
  // The host may put a drive before the folder or write backslashes.
  const key = (path: string) => path.replace(/\\/g, '/').replace(/^[A-Za-z]:/, '')

  on('env.get', (_, e) => ({ value: ({ GUARDRAILS_LOG: '1', HOME: '/home/me' } as Record<string, string>)[e.name] }))
  on('session.id', () => ({ value: session }))
  on('fs.read', (_, e) => {
    const path = key(e.path)
    const text = files.get(path)

    return /plugin\.json$/.test(path) ? { value: '{"version":"1.2.3"}' } : text === undefined ? { deny: 'ENOENT: no such file' } : unreadable.has(path) ? { deny: 'EACCES' } : { value: text }
  })
  on('session.cwd', () => ({ value: '/work' }))
  on('fs.list', () => listing.fails ? { deny: 'EACCES' } : { value: [...files.keys()].map(path => ({ name: path.replace(/^.*\//, ''), kind: 'file', size: 0, mtimeMs: 0, isLink: false })) })
  on('fs.remove', () => ({ value: undefined }))
  on('fs.write', (_, e) => {
    const land = () => files.set(key(e.path), e.text)

    if (stall.on) {
      return new Promise<{ value: undefined }>(done => {
        stall.release = () => done({ value: void land() })
      })
    }

    land()

    return { value: undefined }
  })

  return files
}

const sha256 = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map(byte => byte.toString(16).padStart(2, '0')).join('')
// A line given a fresh hash over its body, as anyone who can write the file can do.
const rehash = async (line: string, prev?: string) => {
  const body = line.replace(/,"hash":"[0-9a-f]{64}"\}$/, '}')
  const chained = prev === undefined ? body : body.replace(/"prev_hash":"[0-9a-f]{64}"/, `"prev_hash":"${prev}"`)

  return `${chained.slice(0, -1)},"hash":"${await sha256(chained)}"}`
}
const hashOf = (line: string) => /"hash":"([0-9a-f]{64})"\}$/.exec(line)?.[1] ?? ''
// n chained lines made here, not by the writer.
const chainOf = async (n: number) => {
  const lines: string[] = []
  for (let i = 0; i < n; i++) lines.push(await rehash(`{"n":${i},"prev_hash":"${hashOf(lines.at(-1) ?? '') || GENESIS}"}`))

  return `${lines.join('\n')}\n`
}

// Four real lines from the writer, one file.
const four = async ($: Parameters<Parameters<typeof test>[1]>[0], on: On, session: string) => {
  const files = setup(on, session)

  for (let i = 0; i < 4; i++) {
    await $.tool.call({ ...CALL, command: `${CALL.command}${i}` } as never)
  }

  return files.get(FILE(session)) ?? ''
}

test('hostile: a chain that starts at something other than a hash is broken, whatever its own hash says', async () => {
  for (const prev of ['\\u001b[8m', 'x', '', 'A'.repeat(64)]) {
    const line = await rehash(`{"n":0,"prev_hash":"${prev}"}`)
    expect(await verifyLog(`${line}\n`)).toMatchObject({ ok: false, line: 1, problem: 'prev_hash is not a hash', start: GENESIS })
  }
  expect(await verifyLog(`${await rehash(`{"n":0,"prev_hash":"${'a'.repeat(64)}"}`)}\n`)).toMatchObject({ ok: true, start: 'a'.repeat(64) })
})

test('each line chains to the one before it, from GENESIS, and the chain verifies', async ($, on) => {
  const text = await four($, on, 'chain-a')
  const lines = text.trimEnd().split('\n').map(line => JSON.parse(line) as Record<string, string>)

  expect(lines.length).toBe(4)
  expect(lines[0]?.prev_hash).toBe(GENESIS)
  expect(lines[1]?.prev_hash).toBe(lines[0]?.hash)
  expect(await verifyLog(text)).toEqual({ ok: true, lines: 4, legacy: 0, start: GENESIS, head: lines[3]?.hash })
})

test('an edit, a deletion, a reorder, an insertion or a cut is caught at its line', async ($, on) => {
  const text = await four($, on, 'chain-b')
  const lines = text.trimEnd().split('\n')
  const [a = '', b = '', c = '', d = ''] = lines
  const join = (...rows: string[]) => `${rows.join('\n')}\n`
  const at = async (forged: string) => {
    const verdict = await verifyLog(forged)

    return verdict.ok ? 'ok' : verdict.line
  }

  // An edited reason, with or without a fresh hash on the edited line: the line or the next one breaks.
  expect(await at(join(a, b.replace('"deny"', '"allow"'), c, d))).toBe(2)
  expect(await at(join(a, await rehash(b.replace('"deny"', '"allow"')), c, d))).toBe(3)
  // A line removed, two swapped, a line made up and inserted.
  expect(await at(join(a, c, d))).toBe(2)
  expect(await at(join(a, c, b, d))).toBe(2)
  expect(await at(join(a, await rehash(b, hashOf(a)), b, c, d))).toBe(3)
  // A cut inside a line, a line with no hash after the chain began, a hash stripped from the first line to pass it off as old.
  expect(await at(text.slice(0, -10))).toBe(4)
  expect(await at(join(a, b, '{"x":1}', c, d))).toBe(3)
  expect(await at(join(a.replace(/,"hash":"[0-9a-f]{64}"\}$/, '}').replace('"deny"', '"allow"'), b, c, d))).toBe(2)
  // A look-alike letter or Windows line ends, even with a fresh hash: the writer writes printable ASCII only.
  expect(await at(join(await rehash(a.replace('deny', 'd\u0435ny')), b, c, d))).toBe(1)
  expect(await at(lines.join('\r\n') + '\r\n')).toBe(1)
  // A splice: a first line that does not continue the file before it.
  expect((await verifyLog(text, GENESIS.replace(/0$/, '1'))).problem).toBe('does not continue the file before it')
})

test('the limits: a cut at a line end, a removed head or a whole rewrite pass, and show only as a different start or head', async ($, on) => {
  const text = await four($, on, 'chain-c')
  const [a = '', b = '', c = '', d = ''] = text.trimEnd().split('\n')
  const head = hashOf(d)

  expect((await verifyLog(`${a}\n${b}\n${c}\n`)).head).toBe(hashOf(c))
  expect((await verifyLog(`${b}\n${c}\n${d}\n`)).start).toBe(hashOf(a))
  // Every hash stripped: the lines count as written before the chain, which scripts/verify-guardrails-log.mjs reports as a failure.
  expect(await verifyLog(text.replace(/,"hash":"[0-9a-f]{64}"\}/g, '}'))).toMatchObject({ ok: true, legacy: 4 })

  // Every line rewritten and hashed afresh: the chain holds, and only a head kept elsewhere tells.
  const first = await rehash(a.replace('"deny"', '"allow"'))
  const rewritten = [first]
  for (const line of [b, c, d]) rewritten.push(await rehash(line, hashOf(rewritten.at(-1) ?? '')))
  const verdict = await verifyLog(`${rewritten.join('\n')}\n`)

  expect(verdict.ok).toBe(true)
  expect(verdict.head).not.toBe(head)
})

test('lines written before the chain stay readable, and the chain after them starts at GENESIS', async ($, on) => {
  const files = setup(on, 'chain-d')
  files.set(FILE('chain-d'), '{"old":1}\n{"old":2}\n')
  await $.tool.call(CALL as never)
  const text = files.get(FILE('chain-d')) ?? ''

  expect(JSON.parse(text.trimEnd().split('\n')[2] ?? '').prev_hash).toBe(GENESIS)
  expect(await verifyLog(text)).toMatchObject({ ok: true, lines: 3, legacy: 2, start: GENESIS })
  // Old lines then a chain that claims to start mid-way: lines were cut from its head.
  const forged = `{"old":1}\n${text.trimEnd().split('\n')[2]?.replace(GENESIS, 'a'.repeat(64))}\n`
  expect((await verifyLog(forged)).ok).toBe(false)
})

test('a full file hands its head to the next', async ($, on) => {
  const old = await chainOf(4)
  const files = setup(on, 'chain-f')
  // A full file: old lines, then the four chained lines, just short of 256 KB.
  const full = `${'{"x":1}\n'.repeat(32 * 1024 - Math.ceil(old.length / 8) - 1)}${old}`
  files.set(FILE('chain-f'), full)
  await $.tool.call(CALL as never)
  const rotated = files.get(FILE('chain-f').replace(/\.jsonl$/, '.1.jsonl')) ?? ''
  const next = files.get(FILE('chain-f')) ?? ''

  expect(rotated).toBe(full)
  expect(next.split('\n').length).toBe(2)
  const before = await verifyLog(rotated)
  expect(before.ok).toBe(true)
  expect(await verifyLog(next, before.head)).toMatchObject({ ok: true, lines: 1, start: before.head })
})

test('a resumed session chains to the last line on disk', async ($, on) => {
  const resumed = setup(on, 'chain-g')
  resumed.set(FILE('chain-g'), await chainOf(4))
  await $.tool.call(CALL as never)
  expect(await verifyLog(resumed.get(FILE('chain-g')) ?? '')).toMatchObject({ ok: true, lines: 5, start: GENESIS })
})

test('a capped line is hashed as written', async ($, on) => {
  const files = setup(on, 'chain-h')
  await $.tool.call({ ...CALL, command: `${CALL.command} ${'"x\\" '.repeat(20_000)} \u00e9\u4e2d` } as never)
  await $.tool.call(CALL as never)
  const text = files.get(FILE('chain-h')) ?? ''

  expect(/^[\x20-\x7e\n]+$/.test(text)).toBe(true)
  expect(await verifyLog(text)).toMatchObject({ ok: true, lines: 2 })
})

test('a cut last line is reported, and the next line chains past it to the last whole one', async ($, on) => {
  const files = setup(on, 'chain-k')
  const old = await chainOf(2)
  files.set(FILE('chain-k'), `${old}{"n":2,"prev`)
  await $.tool.call(CALL as never)
  const lines = (files.get(FILE('chain-k')) ?? '').trimEnd().split('\n')

  expect(lines.length).toBe(4)
  expect(JSON.parse(lines[3] ?? '').prev_hash).toBe(hashOf(old.trimEnd()))
  expect(await verifyLog(`${lines.join('\n')}\n`)).toMatchObject({ ok: false, line: 3, problem: 'no hash' })
  // The lines up to the cut removed: the chain shows it does not start at GENESIS.
  expect((await verifyLog(`${lines[3]}\n`)).start).toBe(hashOf(old.trimEnd()))
})

test('a log file that is listed but cannot be read is left alone, not started over', async ($, on) => {
  const files = setup(on, 'chain-i')
  const old = await chainOf(3)
  files.set(FILE('chain-i'), old)
  unreadable.add(FILE('chain-i'))
  await $.tool.call(CALL as never)
  expect(files.get(FILE('chain-i'))).toBe(old)

  // With no listing either, only a not-found error starts a file: EACCES leaves it alone.
  listing.fails = true
  await $.tool.call(CALL as never)
  unreadable.clear()
  expect(files.get(FILE('chain-i'))).toBe(old)
  listing.fails = false
})

test('with no listing, a missing log file is still started', async ($, on) => {
  const files = setup(on, 'chain-l')
  listing.fails = true
  await $.tool.call(CALL as never)
  listing.fails = false

  expect(await verifyLog(files.get(FILE('chain-l')) ?? '')).toMatchObject({ ok: true, lines: 1 })
})

// One 2 s wait: the write given up on lands after the cap, and must not overwrite a newer line.
test('a write given up on blocks its file until it lands, so it cannot overwrite a newer line', async ($, on) => {
  const files = setup(on, 'chain-j')
  stall.on = true
  await $.tool.call(CALL as never)
  stall.on = false
  // While the late write is out, a new line for that file is dropped rather than written and then overwritten.
  await $.tool.call(CALL as never)
  expect(files.get(FILE('chain-j'))).toBeUndefined()

  stall.release?.()
  await $.tool.call(CALL as never)
  expect(await verifyLog(files.get(FILE('chain-j')) ?? '')).toMatchObject({ ok: true, lines: 2 })
})
