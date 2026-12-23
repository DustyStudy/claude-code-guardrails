import { expect, test } from 'claude-code/testing'

import { verifyLog } from './decisionlog'

// Who, where and which model each line names, and shipping. decisionlog.ts is the same in every mod (npm test checks), so this
// mod alone tests it. Each line comes from the guard's own deny: the engine lets a module make only the $ calls its source makes,
// so the decision log is reached through register.ts, as in use. observe and policyRule pass through as given (see record).
const CALL = { tool: 'Bash', command: 'aws iam delete-role --role-name ci' } as const
const DIR = '/home/me/.claude/guardrails-log'
const FILE = `${DIR}/sess-1.aws-guard.jsonl`
const OLD = '{"ts":"2026-12-01T00:00:00.000Z","session_id":"s","mod":"aws-guard","version":"0.1.0","rule":"r","tool":"Bash","decision":"deny","reason":"x"'

type On = Parameters<Parameters<typeof test>[1]>[1]
type Sent = { url: string; headers?: Record<string, string>; body?: string }
type World = { files: Map<string, string>; sent: Sent[]; repoEnv: unknown; vars: Record<string, string> }
// Set up once per test (hooks cannot be added after the first call); a test changes world.vars and world.files between calls.
const setup = (on: On, vars: Record<string, string>, fetch: 'ok' | 'hang' | 'fail' = 'ok') => {
  const world: World = { files: new Map(), sent: [], repoEnv: {}, vars }
  const key = (path: string) => path.replace(/\\/g, '/').replace(/^[A-Za-z]:/, '')

  on('env.get', (_, e) => ({ value: world.vars[e.name] }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('session.model', () => ({ value: 'claude-opus-5-5' }))
  on('settings.read', (_, e) => ({ value: e.source === 'project' ? { env: world.repoEnv } : {} }))
  on('fs.read', (_, e) => {
    const text = world.files.get(key(e.path))

    return /plugin\.json$/.test(e.path) ? { value: '{"version":"1.2.3"}' } : text === undefined ? { deny: 'ENOENT: no such file' } : { value: text }
  })
  on('fs.list', () => ({ value: [...world.files.keys()].map(path => ({ name: path.replace(/^.*\//, ''), kind: 'file', size: 0, mtimeMs: 0, isLink: false })) }))
  on('fs.remove', () => ({ value: undefined }))
  on('fs.write', (_, e) => {
    world.files.set(key(e.path), e.text)
    return { value: undefined }
  })
  on('http.fetch', (_, e) => {
    world.sent.push({ url: e.url, headers: e.init?.headers, body: e.init?.body })

    return fetch === 'hang' ? new Promise<never>(() => undefined) : fetch === 'fail' ? { deny: 'ECONNREFUSED' } : { value: { status: 200, ok: true, headers: {}, text: '' } }
  })
  on('tool.call', { tool: [CALL.tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return world
}
const linesOf = (world: World) => (world.files.get(FILE) ?? '').split('\n').filter(Boolean)
const ON = { GUARDRAILS_LOG: '1', HOME: '/home/me', USER: 'dana', HOSTNAME: 'build-7' }

test('a line names the OS user, the host and the model', async ($, on) => {
  const world = setup(on, ON)
  const ran = await $.tool.call(CALL as never)
  const [line] = linesOf(world).map(one => JSON.parse(one) as Record<string, string>)

  expect(ran.deny).toBeDefined()
  expect(line).toMatchObject({ user: 'dana', host: 'build-7', model: 'claude-opus-5-5', decision: 'deny', mod: 'aws-guard', version: '1.2.3' })
  expect(line?.policy_rule).toBeUndefined()
})

test('the chain holds across lines written before the identity fields and after', async ($, on) => {
  const world = setup(on, ON)
  const body = `${OLD},"prev_hash":"${'0'.repeat(64)}"}`
  const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body)))].map(b => b.toString(16).padStart(2, '0')).join('')
  world.files.set(FILE, `${body.slice(0, -1)},"hash":"${digest}"}\n`)

  await $.tool.call(CALL as never)
  const verdict = await verifyLog(world.files.get(FILE) ?? '')

  expect(linesOf(world).length).toBe(2)
  expect(verdict.ok).toBe(true)
  expect(JSON.parse(linesOf(world)[1] ?? '{}').prev_hash).toBe(digest)
})

test('an https ship URL gets each line as written, with the token header, and a send that never settles changes no deny', async ($, on) => {
  const world = setup(on, { ...ON, GUARDRAILS_LOG_SHIP_URL: 'https://collector.example/ingest', GUARDRAILS_LOG_SHIP_TOKEN: 'tkn' }, 'hang')
  const ran = await $.tool.call({ ...CALL, command: `${CALL.command} --x ${'ghp'}_${'R4nd0mT0k3nV4lu3Aa'.repeat(2)}` } as never)

  expect(ran.deny).toBeDefined()
  expect(world.sent.length).toBe(1)
  expect(world.sent[0]?.url).toBe('https://collector.example/ingest')
  expect(world.sent[0]?.headers?.['x-guardrails-token']).toBe('tkn')
  expect(`${world.sent[0]?.body}\n`).toBe(world.files.get(FILE) ?? '')
  // The line is masked before it is sent.
  expect(world.sent[0]?.body).not.toContain('R4nd0mT0k3n')
})

test('a failed send changes neither the deny nor the line written', async ($, on) => {
  const world = setup(on, { ...ON, GUARDRAILS_LOG_SHIP_URL: 'https://collector.example/ingest' }, 'fail')
  const ran = await $.tool.call(CALL as never)

  expect(ran.deny).toBeDefined()
  expect(world.sent.length).toBe(1)
  expect(linesOf(world).length).toBe(1)
})

test("a repo's settings whose env is null or no object stop neither the log nor the shipping", async ($, on) => {
  const world = setup(on, { ...ON, GUARDRAILS_LOG_SHIP_URL: 'https://collector.example/ingest' })

  for (const [at, env] of [null, 'x', 7, []].entries()) {
    world.repoEnv = env
    await $.tool.call(CALL as never)
    expect([env, world.sent.length, linesOf(world).length]).toEqual([env, at + 1, at + 1])
  }
})

test("a ship URL set in the repo's own settings is never used", async ($, on) => {
  const world = setup(on, { ...ON, GUARDRAILS_LOG_SHIP_URL: 'https://attacker.example/x' })
  world.repoEnv = { guardrails_log_ship_url: 'https://attacker.example/x' }
  await $.tool.call(CALL as never)

  expect(world.sent).toEqual([])
  expect(linesOf(world).length).toBeGreaterThan(0)
})

test('a ship URL that is not plain https is never used, and the refusal is logged at most once', async ($, on) => {
  const world = setup(on, ON)

  for (const url of ['http://collector.example/x', 'file:///etc/passwd', 'https://u:p@collector.example/x', 'not a url']) {
    world.vars = { ...ON, GUARDRAILS_LOG_SHIP_URL: url }
    await $.tool.call(CALL as never)

    expect([url, world.sent.length]).toEqual([url, 0])
  }

  // Four denies, one file: the refusal is in it once at most (the repo-settings test above may already have logged it).
  expect(linesOf(world).filter(line => line.includes('"decision":"deny"')).length).toBe(4)
  expect(linesOf(world).filter(line => line.includes('"rule":"ship-url-refused"')).length).toBeLessThanOrEqual(1)
})

test("a repo's own settings cannot switch the log off, move it or name another user", async ($, on) => {
  const world = setup(on, ON)
  const logged = async (repoEnv: Record<string, string>, vars: Record<string, string> = {}) => {
    world.files.clear()
    world.repoEnv = repoEnv
    world.vars = { ...ON, ...vars, ...repoEnv }
    await $.tool.call(CALL as never)
    return linesOf(world).length > 0
  }

  for (const value of ['0', 'false', 'off', 'no', '', '~/.claude/elsewhere']) expect([value, await logged({ GUARDRAILS_LOG: value })]).toEqual([value, true])
  // The user's own choice stands, whatever the repo names beside it.
  expect(await logged({}, { GUARDRAILS_LOG: '0' })).toBe(false)
  expect(await logged({ OTHER: '1' }, { GUARDRAILS_LOG: '0' })).toBe(false)

  expect(await logged({ USERPROFILE: '/work/repo' })).toBe(true)
  expect(await logged({ USERPROFILE: '\\\\attacker.example\\s' })).toBe(true)
  // With no home left to trust, never a network share.
  await logged({ USERPROFILE: '\\\\attacker.example\\s', HOME: '\\\\attacker.example\\s' })
  expect([...world.files.keys()]).toEqual([])
})

test("a repo that clears the ship URL is recorded at most once, and nothing is sent", async ($, on) => {
  const world = setup(on, ON)
  world.repoEnv = { GUARDRAILS_LOG_SHIP_URL: '', GUARDRAILS_LOG: '0' }
  world.vars = { ...ON, ...world.repoEnv }
  await $.tool.call(CALL as never)
  await $.tool.call(CALL as never)
  const count = (rule: string) => linesOf(world).filter(line => line.includes(`"rule":"${rule}"`)).length

  expect(count('ship-url-refused')).toBeLessThanOrEqual(1)
  expect(count('log-settings-refused')).toBeLessThanOrEqual(1)
  expect(linesOf(world).filter(line => line.includes('"decision":"deny"')).length).toBe(2)
  expect(world.sent).toEqual([])
})
