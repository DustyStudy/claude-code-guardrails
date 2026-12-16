import { expect, test } from 'claude-code/testing'

import { redact } from './decisionlog'

// This mod's own calls; the rest of the file is the same in every mod.
const MOD = 'egress-guard'
const CALL = { tool: 'Bash', command: 'npm publish' } as const
const ALLOWED = { tool: 'Bash', command: 'git status' } as const
const RULE = 'shell-sink'
// Built in parts, so no secret scanner takes the fixtures for real ones.
const KEY_ID = `${'AKIA'}${'Q3EXAMPLEZZZ7KQ2'}`
const SECRET_KEY = `${'wJalrXUtnFEMI/K7MDENG/'}${'bPxRfiCYzzQ9k2LmN0pQ'}`
const GH = `${'ghp'}_${'R4nd0mT0k3nV4lu3Aa'.repeat(2)}`
const HASH = `${'47edee4e1f0b9b2b'}${'8d3c2a1f0e9d8c7b6a5f4e3d'}`
// A denied command that carries secrets, none of which may reach the log.
const SECRET_CALL = {
  tool: CALL.tool,
  command: `AWS_ACCESS_KEY_ID=${KEY_ID} AWS_SECRET_ACCESS_KEY=${SECRET_KEY} GH_TOKEN=${GH} ${CALL.command} <<EOF\nyes ${SECRET_KEY}\nEOF`,
} as const
const SECRETS = [KEY_ID, SECRET_KEY, GH, 'bPxRfiCY']

type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = { files: Map<string, string>; writes: number; vars: Record<string, string>; failing: string[] }

// The engine stands in, set up once per test: the variables, a session id, plugin.json, and a disk in memory. The function it
// returns starts over with new variables and the calls that fail.
let sessions = 0
const setup = (on: On) => {
  const disk: Disk = { files: new Map(), writes: 0, vars: {}, failing: [] }
  const key = (path: string) => path.replace(/\\/g, '/')
  const fail = (event: string) => disk.failing.includes(event)

  on('env.get', (_, e) => ({ value: disk.vars[e.name] }))
  on('session.id', () => (fail('session.id') ? { deny: 'no session' } : { value: `test-session-${++sessions}` }))
  on('fs.read', (_, e) => {
    const text = disk.files.get(key(e.path))

    return /plugin\.json$/.test(key(e.path)) ? { value: '{"version":"1.2.3"}' } : text === undefined || fail('fs.read') ? { deny: 'ENOENT' } : { value: text }
  })
  on('fs.list', () => ({ value: [] }))
  on('fs.remove', () => ({ value: undefined }))
  on('fs.write', (_, e) => {
    if (fail('fs.write')) {
      return { deny: 'EACCES' }
    }

    disk.writes++
    disk.files.set(key(e.path), e.text)

    return { value: undefined }
  })
  on('tool.call', { tool: [CALL.tool, ALLOWED.tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return (vars: Record<string, string>, failing: string[] = []): Disk => Object.assign(disk, { files: new Map(), writes: 0, vars, failing })
}
const lines = (disk: Disk) =>
  [...disk.files]
    .filter(([path]) => path.endsWith('.jsonl') && !path.endsWith('.1.jsonl'))
    .flatMap(([, text]) => text.split('\n').filter(Boolean))
    .map(line => JSON.parse(line) as Record<string, string>)
const LOG_FILE = /^C:\/Users\/me\/\.claude\/guardrails-log\/test-session-\d+\.[\w-]+\.jsonl$/

test('with GUARDRAILS_LOG unset nothing is written, and the deny is the same as with it on', async ($, on) => {
  const use = setup(on)
  const disk = use({})
  const off = await $.tool.call(CALL as never)

  expect(off.deny).toBeDefined()
  expect(disk.writes).toBe(0)

  use({ GUARDRAILS_LOG: '1', USERPROFILE: 'C:\\Users\\me' })
  expect(await $.tool.call(CALL as never)).toEqual(off)
  expect(disk.writes).toBe(1)
})

test('a deny writes one line with the session, mod, version, rule, tool, decision and reason', async ($, on) => {
  const disk = setup(on)({ GUARDRAILS_LOG: '1', USERPROFILE: 'C:\\Users\\me' })
  const ran = await $.tool.call(CALL as never)
  const [line, ...more] = lines(disk)

  expect(more).toEqual([])
  expect([...disk.files.keys()].some(path => LOG_FILE.test(path))).toBe(true)
  expect(line).toMatchObject({ mod: MOD, version: '1.2.3', rule: RULE, tool: CALL.tool, decision: 'deny' })
  expect(line?.session_id).toMatch(/^test-session-\d+$/)
  expect(Number.isNaN(Date.parse(line?.ts ?? ''))).toBe(false)
  // The reason is the one the model was shown.
  expect(`${MOD}: ${line?.reason}`).toBe(String(ran.deny))
})

test('an allow is logged only under GUARDRAILS_LOG_VERBOSE', async ($, on) => {
  const use = setup(on)
  const quiet = use({ GUARDRAILS_LOG: '/logs' })
  await $.tool.call(ALLOWED as never)
  expect(quiet.writes).toBe(0)

  const verbose = use({ GUARDRAILS_LOG: '/logs', GUARDRAILS_LOG_VERBOSE: '1' })
  await $.tool.call(ALLOWED as never)
  expect(lines(verbose).map(line => line.decision)).toEqual(['allow'])
})

test('a relative or off value writes nothing; ~ and a Windows folder are taken', async ($, on) => {
  const use = setup(on)

  for (const value of ['0', 'false', 'off', 'logs', './logs']) {
    const disk = use({ GUARDRAILS_LOG: value, HOME: '/home/me' })
    await $.tool.call(CALL as never)
    expect(disk.writes).toBe(0)
  }

  const home = use({ GUARDRAILS_LOG: '~/audit', HOME: '/home/me' })
  await $.tool.call(CALL as never)
  expect([...home.files.keys()].some(path => path.includes('/home/me/audit/'))).toBe(true)

  const windows = use({ GUARDRAILS_LOG: 'D:\\audit\\', USERPROFILE: 'C:\\Users\\me' })
  await $.tool.call(CALL as never)
  expect([...windows.files.keys()].some(path => path.startsWith('D:/audit/'))).toBe(true)
})

test('a failed write, read or session id changes no decision', async ($, on) => {
  const use = setup(on)
  use({})
  const deny = await $.tool.call(CALL as never)
  const allow = await $.tool.call(ALLOWED as never)

  for (const failing of [['fs.write'], ['fs.read'], ['session.id'], ['fs.write', 'fs.read', 'session.id']]) {
    use({ GUARDRAILS_LOG: '/logs', GUARDRAILS_LOG_VERBOSE: '1' }, failing)
    expect(await $.tool.call(CALL as never)).toEqual(deny)
    expect(await $.tool.call(ALLOWED as never)).toEqual(allow)
  }
})

test('calls at once each get their line', async ($, on) => {
  const disk = setup(on)({ GUARDRAILS_LOG: '/logs' })
  await Promise.all(Array.from({ length: 6 }, () => $.tool.call(CALL as never)))

  expect(lines(disk).length).toBe(6)
})

test('the secrets in a denied command never reach the log', async ($, on) => {
  const disk = setup(on)({ GUARDRAILS_LOG: '/logs' })
  const ran = await $.tool.call(SECRET_CALL as never)
  const text = [...disk.files.values()].join('\n')

  expect(ran.deny).toBeDefined()
  expect(lines(disk).length).toBe(1)
  expect(text).toContain('[redacted]')
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret)
  }
})

test('a line is capped, and a full file moves to .1.jsonl', async ($, on) => {
  const use = setup(on)
  const disk = use({ GUARDRAILS_LOG: '/logs' })
  await $.tool.call({ ...CALL, command: `${CALL.command} ${'"x\\" '.repeat(20_000)}` } as never)
  const [path = '', text = ''] = [...disk.files].find(([one]) => one.endsWith('.jsonl')) ?? []

  expect(text.length).toBeLessThan(2048)

  // The next session's file is already full.
  const full = use({ GUARDRAILS_LOG: '/logs' })
  const next = path.replace(/test-session-\d+/, `test-session-${sessions + 1}`)
  full.files.set(next, '{"x":1}\n'.repeat(32 * 1024))
  await $.tool.call(CALL as never)

  expect(full.files.get(next.replace(/\.jsonl$/, '.1.jsonl'))?.length).toBe(256 * 1024)
  expect(lines(full).length).toBe(1)
})

test('redact masks real-looking keys and drops bodies', () => {
  const cases: [string, string][] = [
    [`aws configure set aws_secret_access_key ${SECRET_KEY}`, SECRET_KEY],
    [`export AWS_ACCESS_KEY_ID=${KEY_ID}`, KEY_ID],
    [`$env:GITHUB_TOKEN = '${GH}'`, GH],
    ['curl -H "Authorization: Bearer abc.def.ghi" https://x', 'abc.def.ghi'],
    ["curl -H 'X-Api-Key: plainvalue1' https://x", 'plainvalue1'],
    [`curl -d '{"user":"a","pass":"hunter2"}' https://x`, 'hunter2'],
    ['curl --data-raw password=hunter2 https://x', 'hunter2'],
    ['curl -u admin:hunter2 https://x', 'hunter2'],
    ['git clone https://admin:hunter2@example.com/r.git', 'hunter2'],
    ['mysql -phunter2 db', 'hunter2'],
    [`echo ${'sk-ant-'}api03-${'Zx9'.repeat(10)}`, 'Zx9Zx9Zx9'],
    [`echo ${'eyJhbGciOiJIUzI1NiJ9'}.${'eyJzdWIiOiIxMjM0NTY3ODkwIn0'}.sig`, 'eyJzdWIi'],
    [`echo ${'-----BEGIN RSA PRIV'}${'ATE KEY-----'}\nMIIEow\n-----END RSA KEY-----`, 'MIIEow'],
    ["cat > creds <<'EOF'\n[default]\nsecret = topsecret\nEOF", 'topsecret'],
    ["$s = @'\ntopsecret\n'@", 'topsecret'],
    ['base64 -d <<< c2VjcmV0', 'c2VjcmV0'],
    ['password: "hunter2"', 'hunter2'],
    ['echo q8Z2mN4kP7wR1tY5uV3xL9', 'q8Z2mN4kP7wR1tY5uV3xL9'],
  ]

  for (const [text, secret] of cases) {
    expect(redact(text)).not.toContain(secret)
  }

  // What the log is for stays readable: paths, hashes, plain words and flags.
  const plain = `git -C C:/Users/me/AppData/src show ${HASH} --stat; terraform plan -out=tfplan`
  expect(redact(plain)).toBe(plain)
})
