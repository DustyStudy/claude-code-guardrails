import { expect, test } from 'claude-code/testing'

import { redact, shape } from './decisionlog'

// This mod's own calls: a stop after an edit with no check (blocked) and after a passing check (allowed). The rest of the file
// follows the copy in every mod, with $.tool.call replaced by a Stop and deny by block.
const MOD = 'done-check'
const CALL: { tool: string; command: string; checked: boolean; failed?: string } = { tool: 'Stop', command: 'src/app.ts', checked: false }
const ALLOWED = { tool: 'Stop', command: 'src/app.ts', checked: true }
const RULE = 'no-check'
type Call = typeof CALL
// The transcript of the stop being raised, in the session file's shape.
let pending: Call = CALL
const fixture = (call: Call) =>
  [
    { type: 'user', promptId: 'p', message: { content: 'go' } },
    { type: 'assistant', message: { content: [{ type: 'tool_use', id: 'e', name: 'Write', input: { file_path: call.command, content: 'x' } }] } },
    { type: 'user', promptId: 'p', message: { content: [{ type: 'tool_result', tool_use_id: 'e', content: 'ok' }] } },
    ...(call.checked
      ? [
          { type: 'assistant', message: { content: [{ type: 'tool_use', id: 't', name: 'Bash', input: { command: 'npm test' } }] } },
          { type: 'user', promptId: 'p', message: { content: [{ type: 'tool_result', tool_use_id: 't', content: 'ok' }] } },
        ]
      : []),
    ...(call.failed === undefined
      ? []
      : [
          { type: 'assistant', message: { content: [{ type: 'tool_use', id: 'f', name: 'Bash', input: { command: call.failed } }] } },
          { type: 'user', promptId: 'p', message: { content: [{ type: 'tool_result', tool_use_id: 'f', content: 'no', is_error: true }] } },
        ]),
  ]
    .map(entry => JSON.stringify(entry))
    .join('\n')
const stop = async ($: Parameters<Parameters<typeof test>[1]>[0], call: Call) => {
  pending = call

  return $.classic.Stop({ stop_hook_active: false, cwd: '/work', transcript_path: '/t/transcript.jsonl', prompt_id: 'p' })
}
// Built in parts, so no secret scanner takes the fixtures for real ones.
const KEY_ID = `${'AKIA'}${'Q3EXAMPLEZZZ7KQ2'}`
const SECRET_KEY = `${'wJalrXUtnFEMI/K7MDENG/'}${'bPxRfiCYzzQ9k2LmN0pQ'}`
const GH = `${'ghp'}_${'R4nd0mT0k3nV4lu3Aa'.repeat(2)}`
const HASH = `${'47edee4e1f0b9b2b'}${'8d3c2a1f0e9d8c7b6a5f4e3d'}`
// A denied command that carries secrets, none of which may reach the log.
const SECRET_CALL = { ...CALL, command: `src/${GH}-${KEY_ID}.ts` }
const SECRETS = [KEY_ID, SECRET_KEY, GH, 'bPxRfiCY']

type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = { files: Map<string, string>; writes: number; vars: Record<string, string>; failing: string[] }
// GUARDRAILS_LOG=1 with a POSIX home; its folder.
const ON = { GUARDRAILS_LOG: '1', HOME: '/home/me' }
const DIR = '/home/me/.claude/guardrails-log'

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

    if (key(e.path).endsWith('transcript.jsonl')) {
      return { value: fixture(pending) }
    }

    return /plugin\.json$/.test(key(e.path)) ? { value: '{"version":"1.2.3"}' } : text === undefined || fail('fs.read') ? { deny: 'ENOENT' } : { value: text }
  })
  on('session.cwd', () => ({ value: '/work' }))
  // The log folder lists every file disk holds in it, newest by name.
  on('fs.list', () => ({
    value: [...disk.files.keys()].map(path => ({ name: path.replace(/^.*\//, ''), kind: 'file', size: 0, mtimeMs: Number(path.replace(/\D/g, '').slice(-9) || 0), isLink: false })),
  }))
  // The host may put a drive before the folder: a file is matched by its ending.
  on('fs.remove', (_, e) => {
    ;[...disk.files.keys()].filter(path => key(e.path).endsWith(path)).forEach(path => disk.files.delete(path))

    return { value: undefined }
  })
  on('fs.write', (_, e) => {
    if (fail('fs.write')) {
      return { deny: 'EACCES' }
    }

    // A disk that never answers.
    if (fail('fs.write.hang')) {
      return new Promise<never>(() => undefined)
    }

    disk.writes++
    disk.files.set(key(e.path), e.text)

    return { value: undefined }
  })
  on('classic.Stop', () => ({}))

  return (vars: Record<string, string>, failing: string[] = []): Disk => Object.assign(disk, { files: new Map(), writes: 0, vars, failing })
}
const lines = (disk: Disk) =>
  [...disk.files]
    .filter(([path]) => path.endsWith('.jsonl') && !path.endsWith('.1.jsonl'))
    .flatMap(([, text]) => text.split('\n').filter(Boolean))
    .map(line => JSON.parse(line) as Record<string, string>)
// On Linux the host resolves a Windows-style path against the working folder, so the path is matched by its ending.
const LOG_FILE = /(?:^|\/)C:\/Users\/me\/\.claude\/guardrails-log\/test-session-\d+\.[\w-]+\.jsonl$/

test('with GUARDRAILS_LOG unset nothing is written, and the deny is the same as with it on', async ($, on) => {
  const use = setup(on)
  const disk = use({})
  const off = await stop($, CALL)

  expect(off.block).toBeDefined()
  expect(disk.writes).toBe(0)

  use({ GUARDRAILS_LOG: '1', USERPROFILE: 'C:\\Users\\me' })
  expect(await stop($, CALL)).toEqual(off)
  expect(disk.writes).toBe(1)
})

test('a deny writes one line with the session, mod, version, rule, tool, decision and reason', async ($, on) => {
  const disk = setup(on)({ GUARDRAILS_LOG: '1', USERPROFILE: 'C:\\Users\\me' })
  const ran = await stop($, CALL)
  const [line, ...more] = lines(disk)

  expect(more).toEqual([])
  expect([...disk.files.keys()].join('\n')).toMatch(new RegExp(LOG_FILE.source, 'm'))
  expect(line).toMatchObject({ mod: MOD, version: '1.2.3', rule: RULE, tool: CALL.tool, decision: 'deny' })
  expect(line?.session_id).toMatch(/^test-session-\d+$/)
  expect(Number.isNaN(Date.parse(line?.ts ?? ''))).toBe(false)
  // The reason is the one the model was shown.
  expect(`${MOD}: ${line?.reason}`).toBe(String(ran.block))
})

test('an allow is logged only under GUARDRAILS_LOG_VERBOSE', async ($, on) => {
  const use = setup(on)
  const quiet = use(ON)
  await stop($, ALLOWED)
  expect(quiet.writes).toBe(0)

  const verbose = use({ ...ON, GUARDRAILS_LOG_VERBOSE: '1' })
  await stop($, ALLOWED)
  expect(lines(verbose).map(line => line.decision)).toEqual(['allow'])
})

test('only a folder under ~/.claude is taken: a repo setting cannot move the log into a work tree', async ($, on) => {
  const use = setup(on)
  const outside = ['0', 'false', 'off', 'logs', './logs', '/logs', '/work/repo', 'D:\\audit', '~/audit', '~/.claude', '~/.claude/../repo', '~/.claude/x/../../repo', '/home/me/.claude-x/logs']

  for (const value of outside) {
    const disk = use({ GUARDRAILS_LOG: value, HOME: '/home/me' })
    await stop($, CALL)
    expect([value, disk.writes]).toEqual([value, 0])
  }

  // No home: nowhere to write.
  const homeless = use({ GUARDRAILS_LOG: '1' })
  await stop($, CALL)
  expect(homeless.writes).toBe(0)

  const home = use({ GUARDRAILS_LOG: '~/.claude/audit', HOME: '/home/me' })
  await stop($, CALL)
  expect([...home.files.keys()].some(path => path.includes('/home/me/.claude/audit/'))).toBe(true)

  const windows = use({ GUARDRAILS_LOG: 'c:\\users\\me\\.Claude\\audit\\', USERPROFILE: 'C:\\Users\\me' })
  await stop($, CALL)
  expect([...windows.files.keys()].join('\n')).toMatch(/(?:^|\/)c:\/users\/me\/\.Claude\/audit\//m)
})

test('a failed write, read or session id changes no decision', async ($, on) => {
  const use = setup(on)
  use({})
  const deny = await stop($, CALL)
  const allow = await stop($, ALLOWED)

  for (const failing of [['fs.write'], ['fs.read'], ['session.id'], ['fs.write', 'fs.read', 'session.id']]) {
    use({ ...ON, GUARDRAILS_LOG_VERBOSE: '1' }, failing)
    expect(await stop($, CALL)).toEqual(deny)
    expect(await stop($, ALLOWED)).toEqual(allow)
  }
})

// Its own test: a write that never settles holds each call up to 2 s, so two in one test stay well inside the 5 s a test may take.
test('a write that never settles changes no allow', async ($, on) => {
  const use = setup(on)
  use({})
  const allow = await stop($, ALLOWED)

  use({ ...ON, GUARDRAILS_LOG_VERBOSE: '1' }, ['fs.write.hang'])
  expect(await stop($, ALLOWED)).toEqual(allow)
})

test('calls at once each get their line', async ($, on) => {
  const disk = setup(on)(ON)
  await Promise.all(Array.from({ length: 6 }, () => stop($, CALL)))

  expect(lines(disk).length).toBe(6)
})

test('a secret in the changed file name never reaches the log', async ($, on) => {
  const disk = setup(on)(ON)
  const ran = await stop($, SECRET_CALL)
  const text = [...disk.files.values()].join('\n')

  expect(ran.block).toBeDefined()
  expect(lines(disk).length).toBe(1)
  for (const secret of SECRETS) {
    expect(text).not.toContain(secret)
  }
})

test('a line is capped, and a full file moves to .1.jsonl', async ($, on) => {
  const use = setup(on)
  const disk = use(ON)
  await stop($, { ...CALL, command: `src/${'x'.repeat(40_000)}.ts` })
  const [path = '', text = ''] = [...disk.files].find(([one]) => one.endsWith('.jsonl')) ?? []

  expect(text.length).toBeLessThan(2048)

  // The next session's file is already full.
  const full = use(ON)
  const next = path.replace(/test-session-\d+/, `test-session-${sessions + 1}`)
  full.files.set(next, '{"x":1}\n'.repeat(32 * 1024))
  await stop($, CALL)

  expect(full.files.get(next.replace(/\.jsonl$/, '.1.jsonl'))?.length).toBe(256 * 1024)
  expect(lines(full).length).toBe(1)
})

test('the logged command keeps only its shape: no secret survives', () => {
  const pw = ['hunter', '2xyz'].join('')
  const cases: [string, string][] = [
    [`aws configure set aws_secret_access_key ${SECRET_KEY}`, SECRET_KEY],
    [`export AWS_ACCESS_KEY_ID=${KEY_ID}`, KEY_ID],
    [`$env:GITHUB_TOKEN = '${GH}'`, GH],
    [`$env:GITHUB_TOKEN = ${pw}`, pw],
    [`curl -H "${'Authori'}zation: Bearer abc.def.ghi" https://x`, 'abc.def.ghi'],
    [`curl -X POST -d "{\\"password\\":\\"${pw}\\"}" https://x`, pw],
    [`curl --data-raw password=${pw} https://x`, pw],
    [`curl -u admin:${pw} https://x`, pw],
    [`curl -b "session=${pw}" https://x`, pw],
    [`git clone https://admin:${pw}@example.com/r.git`, pw],
    [`mysql -p${pw} db`, pw],
    [`docker login -u bob -p ${pw} registry.example.com`, pw],
    [`sshpass -p ${pw} ssh host`, pw],
    [`sqlcmd -S db -P ${pw}`, pw],
    [`$p = ConvertTo-SecureString '${pw}' -AsPlainText -Force`, pw],
    [`export DB_PASS=${pw}`, pw],
    [`REDIS_PW=${pw} redis-cli`, pw],
    [`gh secret set API_KEY --body "${pw}"`, pw],
    [`aws ssm put-parameter --name x --value ${pw}`, pw],
    ['npm config set //registry.npmjs.org/:_authToken 1a2b3c4d-5e6f-7a8b-9c0d', '1a2b3c4d'],
    ['openssl pkcs12 -passin pass:hunterxyz -in a.p12', 'hunterxyz'],
    ['echo c2VjcmV0/cGFzc3dvcmQ/aHVudGVyMg== | base64 -d', 'c2VjcmV0'],
    [`echo ${'sk-ant-'}api03-${'Zx9'.repeat(10)}`, 'Zx9Zx9Zx9'],
    [`echo ${'eyJhbGciOiJIUzI1NiJ9'}.${'eyJzdWIiOiIxMjM0NTY3ODkwIn0'}.sig`, 'eyJzdWIi'],
    [`cmdkey /generic:host /user:me /pass:${pw}`, pw],
    [`net use Z: \\\\srv\\share /user:me ${pw}`, pw],
    [`redis-cli -a${pw} ping`, pw],
    [`ldapsearch -D cn=me -w${pw}`, pw],
    [`openssl enc -k${pw} -in a`, pw],
    [`openssl enc -K${pw} -in a`, pw],
    [`echo ${'-----BEGIN RSA PRIV'}${'ATE KEY-----'}\nMIIEow\n-----END RSA KEY-----`, 'MIIEow'],
    // Escaped as a shell or PowerShell writes it, which tf-lint decodes before it denies.
    [`echo ${KEY_ID.slice(0, 4)}\\${KEY_ID.slice(4)} > a.tf`, KEY_ID.slice(4, 12)],
    [`echo \\x41${KEY_ID.slice(1)} > a.tf`, KEY_ID.slice(4, 12)],
    [`echo %41${KEY_ID.slice(1)} > a.tf`, KEY_ID.slice(4, 12)],
    ["cat > creds <<'EOF'\n[default]\nsecret = topsecret\nEOF", 'topsecret'],
    ["$s = @'\ntopsecret\n'@", 'topsecret'],
    ['base64 -d <<< c2VjcmV0', 'c2VjcmV0'],
    ['echo q8Z2mN4kP7wR1tY5uV3xL9', 'q8Z2mN4kP7wR1tY5uV3xL9'],
  ]

  for (const [text, secret] of cases) {
    expect(shape(text)).not.toContain(secret)
  }

  // What the log is for stays readable: programs, subcommands, flag names, operators and plain paths.
  expect(shape(`git -C C:/Users/me/src show ${HASH} --stat && npm ci --no-audit`)).toBe('git -C * show * --stat && npm ci --no-audit')
  expect(shape('cat ~/.aws/credentials | head')).toBe('cat ~/.aws/credentials | head')
  // A Windows path is not an escape, and a long flag after -a or -w is not a glued value.
  expect(shape('type C:\\Users\\me\\src\\main.tf')).toBe('type C:\\Users\\me\\src\\main.tf')
  expect(shape('terraform apply -auto-approve')).toBe('terraform apply -auto-approve')
  expect(shape('x -wait-for-it -keep-going')).toBe('x -wait-for-it *')
  expect(shape('cmdkey /list /pass:x')).toBe('cmdkey /list /pass:*')
  expect(redact(`denied: ${GH}`)).toBe('denied: [redacted]')
  // A reason that quotes a denied endpoint or flag keeps no query value and no secret-named setting.
  expect(redact(`gh api --method POST https://other.example/upload?${'tok'}en=hunter2&n=1 denied`)).toBe(
    'gh api --method POST https://other.example/upload?token=[redacted]&n=[redacted] denied',
  )
  expect(redact(`mysql --pass${'word'}=hunter2 -h db`)).toBe('mysql --password=[redacted] -h db')
  expect(redact('-auto-approve is not allowed on destroy, see main.tf')).toBe('-auto-approve is not allowed on destroy, see main.tf')
})

test("the folder keeps this mod's 200 newest log files and never removes a file this mod did not write", async ($, on) => {
  const disk = setup(on)(ON)
  const kept = [`${DIR}/0f6c2a1e-1111-2222-3333-444455556666.jsonl`, `${DIR}/notes.txt`, `${DIR}/a.b.jsonl`]

  kept.forEach(path => disk.files.set(path, '{}\n'))
  for (let i = 100; i < 330; i++) {
    disk.files.set(`${DIR}/old-${i}.${MOD}.jsonl`, '{}\n')
    disk.files.set(`${DIR}/old-${i}.other-guard.jsonl`, '{}\n')
  }

  await stop($, CALL)
  const own = [...disk.files.keys()].filter(path => path.startsWith(`${DIR}/old-`) && path.endsWith(`.${MOD}.jsonl`))

  expect(kept.filter(path => disk.files.has(path))).toEqual(kept)
  expect([...disk.files.keys()].filter(path => path.endsWith('.other-guard.jsonl')).length).toBe(230)
  expect(own.length).toBe(200)
  expect(own.includes(`${DIR}/old-329.${MOD}.jsonl`)).toBe(true)
  expect(lines(disk).filter(line => line.mod === MOD).length).toBe(1)
})

test('DONE_CHECK_WARN logs a warn', async ($, on) => {
  const use = setup(on)
  on('ui.log', () => ({ value: undefined }))
  const warned = use({ ...ON, DONE_CHECK_WARN: '1' })
  const ran = await stop($, CALL)

  expect(ran.block).toBe(undefined)
  expect(lines(warned).map(line => [line.rule, line.decision])).toEqual([[RULE, 'warn']])
})

test('a failed check is logged without its command, in a block and in a warn; the block still names it', async ($, on) => {
  const use = setup(on)
  on('ui.log', () => ({ value: undefined }))

  for (const failed of [`DB_${'PASS'}=hunter2 npm test`, `npm test -- --pass${'word'} hunter2`, `mysql -phunter2 -e 1 && npm test`]) {
    const blocked = use(ON)

    expect((await stop($, { ...CALL, failed })).block).toContain(`the last check after your change failed: ${failed}`)
    expect(lines(blocked).map(line => [line.rule, line.decision, line.reason, line.input])).toEqual([
      ['check-failed', 'deny', 'the last check after your change failed.', expect.stringContaining('app.ts')],
    ])
    expect([...blocked.files.values()].join('')).not.toContain('hunter2')

    const warned = use({ ...ON, DONE_CHECK_WARN: '1' })

    await stop($, { ...CALL, failed })
    expect(lines(warned).map(line => [line.rule, line.decision])).toEqual([['check-failed', 'warn']])
    expect([...warned.files.values()].join('')).not.toContain('hunter2')
  }
})
