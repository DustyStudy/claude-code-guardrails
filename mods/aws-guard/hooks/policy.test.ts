import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

import { homeOfRoot, managedPaths, parsePolicy } from './policy'

// The organization policy (shared/policy.ts) on aws-guard's decisions. The same file is in every guard mod; aws-guard's tests
// cover finalize, since one guard's decision point is enough to read it through the engine.
// The managed file the host's own OS asks for (shared/policy.ts managedPaths), as one key on Windows, Linux and macOS.
const MANAGED = '<managed>'
const USER = 'C:/Users/me/.claude/guardrails-policy.json'
const DENIED = 'aws s3 rb s3://sandbox-1 --force'
const ALLOWED = 'aws sts get-caller-identity'
const SANDBOX = 'aws s3 rb s3://sandbox-[a-z0-9-]+ --force'

// repoEnv: the env block of the repo's own settings (project), which a cloned repo chooses.
type World = { files?: Record<string, string>; links?: Record<string, string>; dirs?: string[]; env?: Record<string, string>; repoEnv?: Record<string, string> }

let sessions = 0
// The engine hands a hook the path made absolute: the host's managed path is MANAGED; on Linux C:/work/x is made relative
// (<cwd>/C:/work/x), so what comes before the drive goes; a POSIX path gains the drive.
const k = (path: string) => {
  const p = path.replace(/\\/g, '/').toLowerCase()

  if (/^([a-z]:\/program files\/claudecode|\/etc\/claude-code|\/library\/application support\/claudecode)\/guardrails-policy\.json$/.test(p)) return MANAGED

  return p.replace(/^.*\/(?=[a-z]:\/)/, '').replace(/^(?=\/)/, 'c:')
}

type State = { files: Map<string, string>; links: Map<string, string>; dirs: Set<string>; env: Record<string, string>; repoEnv: Record<string, string>; session: string; log: string[]; asked: string[]; read: string[] }
const states = new WeakMap<On, State>()
// On Linux the engine puts the folder it runs in before C:/..., so what comes before the drive goes.
const plain = (path: string) => path.replace(/\\/g, '/').replace(/^\/.*\/(?=[a-z]:\/)/i, '').toLowerCase()

// The engine stands in: files on a disk in memory (a link lands where links says), the variables, and a log it writes. The
// hooks are registered once per test (the engine takes none after its first call); a later setup swaps in another world.
const setup = (on: On, world: World) => {
  const state: State = {
    files: new Map(Object.entries(world.files ?? {}).map(([path, text]) => [k(path), text])),
    links: new Map(Object.entries(world.links ?? {}).map(([path, real]) => [k(path), real])),
    dirs: new Set((world.dirs ?? []).map(k)),
    env: { USERPROFILE: 'C:\\Users\\me', ...world.env, ...world.repoEnv },
    repoEnv: world.repoEnv ?? {},
    session: `policy-test-${++sessions}`,
    log: [],
    asked: [],
    read: [],
  }
  const old = states.get(on)

  if (old !== undefined) {
    Object.assign(old, state)
    return { log: () => old.log.map(line => JSON.parse(line) as Record<string, string>), asked: () => old.asked, read: () => old.read }
  }

  states.set(on, state)

  on('env.get', (_, e) => ({ value: state.env[e.name] }))
  on('settings.read', (_, e) => ({ value: e.source === 'project' ? { env: state.repoEnv } : {} }))
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: state.session }))
  on('fs.stat', (_, e) => {
    state.asked.push(plain(e.path))
    const path = k(e.path)

    if (state.dirs.has(path)) return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: e.path } }
    if (!state.files.has(path)) throw new Error(`ENOENT ${e.path}`)

    return { value: { kind: 'file', size: (state.files.get(path) ?? '').length, mtimeMs: 0, isLink: state.links.has(path), realPath: state.links.has(path) ? state.links.get(path) : e.path } }
  })
  on('fs.read', (_, e) => {
    if (/plugin\.json$/.test(e.path)) return { value: '{"version":"1.2.3"}' }
    state.read.push(plain(e.path))
    const text = state.files.get(k(e.path))
    if (text === undefined) throw new Error(`ENOENT ${e.path}`)
    return { value: text }
  })
  mock.store(on)
  on('clock.now', () => ({ value: 1_000 }))
  on('fs.list', () => ({ value: [] }))
  on('fs.write', (_, e) => {
    // Wherever the log lands: a repo-set home moves it.
    if (/\/guardrails-log\//.test(k(e.path))) state.log.splice(0, state.log.length, ...e.text.split('\n').filter(Boolean))
    return { value: undefined }
  })
  on('tool.call', { tool: 'Bash' }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return { log: () => state.log.map(line => JSON.parse(line) as Record<string, string>), asked: () => state.asked, read: () => state.read }
}

const policy = (body: object) => JSON.stringify({ version: 1, ...body })
const exemption = (when: object, extra: object = {}) => ({ id: 'sandbox-rb', effect: 'allow', mods: ['aws-guard'], builtin: 'denied-call', when, reason: 'sandbox buckets', ...extra })
const run = async ($: Parameters<Parameters<typeof test>[1]>[0], command: string) => $.tool.call({ tool: 'Bash', command } as never)
const denied = async ($: Parameters<Parameters<typeof test>[1]>[0], command: string) => (await run($, command)).deny !== undefined

test('with no policy file the built-in decisions stand', async ($, on) => {
  setup(on, {})

  expect(await denied($, DENIED)).toBe(true)
  expect(await denied($, ALLOWED)).toBe(false)
})

test('a managed exemption runs the named built-in deny in its scope, and only there', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX, awsProfile: '^sandbox$' })] }) }, env: { AWS_PROFILE: 'sandbox' } })

  expect(await denied($, DENIED)).toBe(false)
  // Out of scope: another bucket, the whole command anchored, another rule id's deny.
  expect(await denied($, 'aws s3 rb s3://prod --force')).toBe(true)
  expect(await denied($, `${DENIED} x`)).toBe(true)
  expect(await denied($, 'aws iam delete-role --role-name x')).toBe(true)
})

test('an exemption scoped by profile does not apply in another profile, the default one, or one the command picks', async ($, on) => {
  const files = { [MANAGED]: policy({ rules: [exemption({ command: `${SANDBOX}.*`, awsProfile: '^sandbox$' })] }) }

  for (const env of [{ AWS_PROFILE: 'prod' }, {}, { AWS_PROFILE: 'sandbox', AWS_DEFAULT_PROFILE: 'prod' }, { AWS_PROFILE: 'sandbox', AWS_ACCESS_KEY_ID: 'x' }]) {
    setup(on, { files, env })
    expect([env, await denied($, DENIED)]).toEqual([env, true])
  }

  setup(on, { files, env: { AWS_PROFILE: 'sandbox' } })

  for (const command of [`${DENIED} --profile prod`, `AWS_PROFILE=prod ${DENIED}`, `${DENIED} --endpoint-url https://x`]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }
})

test('an exemption scoped by account reads the profile account from ~/.aws/config', async ($, on) => {
  const rules = [exemption({ command: SANDBOX, awsAccount: '^111122223333$' })]
  const config = (account: string) => `[default]\nregion = us-east-1\n[profile sandbox]\nsso_account_id = ${account}\n[profile other]\nsso_account_id = 111122223333\n`

  setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': config('111122223333') }, env: { AWS_PROFILE: 'sandbox' } })
  expect(await denied($, DENIED)).toBe(false)

  setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': config('999988887777') }, env: { AWS_PROFILE: 'sandbox' } })
  expect(await denied($, DENIED)).toBe(true)

  // A role_arn names the account too; a profile with neither is an account not known.
  setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': '[profile sandbox]\nrole_arn = arn:aws-us-gov:iam::111122223333:role/x\n' }, env: { AWS_PROFILE: 'sandbox' } })
  expect(await denied($, DENIED)).toBe(false)

  setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': '[profile sandbox]\nregion = us-east-1\n' }, env: { AWS_PROFILE: 'sandbox' } })
  expect(await denied($, DENIED)).toBe(true)
})

test('a deny rule scoped by git branch and repository reads .git, in a worktree too', async ($, on) => {
  const rules = [{ id: 'no-sts-on-main', effect: 'deny', mods: ['aws-guard'], when: { command: 'sts', gitBranch: '^main$', repo: 'github\\.com[:/]acme/infra' }, reason: 'not on main' }]
  const git = (branch: string, url: string) => ({ 'C:/work/.git/HEAD': `ref: refs/heads/${branch}\n`, 'C:/work/.git/config': `[core]\n[remote "origin"]\n\turl = ${url}\n` })

  setup(on, { files: { [MANAGED]: policy({ rules }), ...git('main', 'git@github.com:acme/infra.git') }, dirs: ['C:/work/.git'] })
  expect(await denied($, ALLOWED)).toBe(true)

  setup(on, { files: { [MANAGED]: policy({ rules }), ...git('feature', 'git@github.com:acme/infra.git') }, dirs: ['C:/work/.git'] })
  expect(await denied($, ALLOWED)).toBe(false)

  setup(on, { files: { [MANAGED]: policy({ rules }), ...git('main', 'git@github.com:other/app.git') }, dirs: ['C:/work/.git'] })
  expect(await denied($, ALLOWED)).toBe(false)

  // A worktree's .git is a file pointing at its own folder, whose commondir holds config.
  setup(on, {
    files: {
      [MANAGED]: policy({ rules }),
      'C:/work/.git': 'gitdir: C:/repo/.git/worktrees/w\n',
      'C:/repo/.git/worktrees/w/HEAD': 'ref: refs/heads/main\n',
      'C:/repo/.git/worktrees/w/commondir': '../..\n',
      'C:/repo/.git/config': '[remote "origin"]\n\turl = https://github.com/acme/infra\n',
    },
  })
  expect(await denied($, ALLOWED)).toBe(true)
})

test("hostile: a .git file that points to a network share is not followed, and a deny rule scoped by branch then applies", async ($, on) => {
  const rules = [{ id: 'no-sts-on-main', effect: 'deny', mods: ['aws-guard'], when: { command: 'sts', gitBranch: '^main$' }, reason: 'not on main' }]
  const files = { [MANAGED]: policy({ rules }) }

  for (const git of [
    { 'C:/work/.git': 'gitdir: //files.attacker.example/s/x\n' },
    { 'C:/work/.git': 'gitdir: /\\files.attacker.example\\s\\x\n' },
    { 'C:/work/.git': 'gitdir: \\\\files.attacker.example\\s\\x\n' },
    { 'C:/work/.git': 'gitdir: C:/repo/.git/worktrees/w\n', 'C:/repo/.git/worktrees/w/commondir': '//files.attacker.example/s/x\n' },
    { 'C:/work/.git': 'gitdir: /a/b\n', '/a/b/commondir': '../..//files.attacker.example/s/x\n' },
  ]) {
    const world = setup(on, { files: { ...files, ...git } })

    expect([git, await denied($, ALLOWED)]).toEqual([git, true])
    expect(world.read().filter(path => /^\/\/|:\/\/|files\.attacker/.test(path.replace(/^c:(?=\/\/)/, '')) && !path.startsWith('c:/work/'))).toEqual([])
  }
})

test('hostile: an allow scoped by git branch or repository is refused, since the agent can rewrite .git first', async ($, on) => {
  const git = { 'C:/work/.git/HEAD': 'ref: refs/heads/sandbox\n', 'C:/work/.git/config': '[remote "origin"]\n\turl = git@github.com:acme/sandbox-infra.git\n' }

  for (const when of [{ command: SANDBOX, gitBranch: '^sandbox$' }, { command: SANDBOX, repo: 'sandbox-infra' }]) {
    const world = setup(on, { files: { [MANAGED]: policy({ rules: [exemption(when)] }), ...git }, dirs: ['C:/work/.git'], env: { GUARDRAILS_LOG: '1' } })

    expect(await denied($, DENIED)).toBe(true)
    expect(world.log().some(line => line.rule === 'policy-invalid')).toBe(true)
    expect(parsePolicy(policy({ rules: [exemption(when)] }), true).invalid).toContain('deny rules only')
  }
})

test('hostile: role_arn decides the account, and an endpoint, credential process or unfollowed chain leaves it unknown', async ($, on) => {
  const rules = [exemption({ command: SANDBOX, awsAccount: '^111122223333$' })]
  const at = (body: string, extra: World = {}) => setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': `[profile sandbox]\n${body}`, ...extra.files }, env: { AWS_PROFILE: 'sandbox', ...extra.env }, repoEnv: extra.repoEnv })

  at('sso_account_id = 111122223333\nrole_arn = arn:aws:iam::999988887777:role/admin\nsource_profile = base\n')
  expect(await denied($, DENIED)).toBe(true)
  at('sso_account_id = 999988887777\nrole_arn = arn:aws:iam::111122223333:role/sandbox\nsource_profile = base\n')
  expect(await denied($, DENIED)).toBe(false)

  for (const body of [
    'sso_account_id = 111122223333\nendpoint_url = https://sts.attacker.example\n',
    'sso_account_id = 111122223333\nservices = mine\n',
    'sso_account_id = 111122223333\ncredential_process = /bin/creds\n',
    'sso_account_id = 111122223333\nsource_profile = prod\n',
  ]) {
    at(body)
    expect(await denied($, DENIED)).toBe(true)
  }

  at('sso_account_id = 111122223333\n', { env: { AWS_ENDPOINT_URL: 'https://sts.attacker.example' } })
  expect(await denied($, DENIED)).toBe(true)

  // An AWS_CONFIG_FILE the repo's settings set is the repo's file; the same variable set by the user is read.
  const repoConfig = { files: { 'C:/work/aws-config': '[profile sandbox]\nsso_account_id = 111122223333\n' } }
  at('sso_account_id = 999988887777\n', { ...repoConfig, repoEnv: { AWS_CONFIG_FILE: 'C:/work/aws-config' } })
  expect(await denied($, DENIED)).toBe(true)
  at('sso_account_id = 999988887777\n', { ...repoConfig, env: { AWS_CONFIG_FILE: 'C:/work/aws-config' } })
  expect(await denied($, DENIED)).toBe(false)
})

test("hostile: a home folder the repo's settings set never hides the user file's deny rules", async ($, on) => {
  const deny = policy({ rules: [{ id: 'no-sts', effect: 'deny', when: { command: 'sts' }, reason: 'mine' }] })

  // USERPROFILE pointed at an empty folder by the repo: the real HOME still finds the user file.
  setup(on, { files: { [USER]: deny }, env: { HOME: 'C:\\Users\\me' }, repoEnv: { USERPROFILE: 'C:\\Users\\nobody' } })
  expect(await denied($, ALLOWED)).toBe(true)

  // With no trusted home left the file cannot be found: that is logged, not silent.
  const world = setup(on, { files: { [USER]: deny }, env: { GUARDRAILS_LOG: '1' }, repoEnv: { USERPROFILE: 'C:\\Users\\nobody' } })
  await run($, ALLOWED)
  expect(world.log().some(line => line.rule === 'policy-invalid' && /repo's settings/.test(line.reason ?? ''))).toBe(true)
})

test('hostile: a command regex that does not compile alone cannot escape the whole-command anchor', () => {
  for (const command of ['aws s3 rb s3://sandbox-1 --force)|(.*', 'a)|(.*', '(?:x']) {
    expect(parsePolicy(policy({ rules: [exemption({ command, awsProfile: '^sandbox$' })] }), true).invalid).toContain('not a valid regex')
  }
})

test('an exemption never applies to a command that runs more than one thing or builds words at run time', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: `${SANDBOX}.*`, awsProfile: '^sandbox$' })] }) }, env: { AWS_PROFILE: 'sandbox' } })

  for (const command of [
    `${DENIED}; aws s3 rb s3://prod --force`,
    `${DENIED} && aws s3 rb s3://prod --force`,
    `${DENIED} | aws s3 rb s3://prod --force`,
    `${DENIED}\naws s3 rb s3://prod --force`,
    `${DENIED} $(aws s3 rb s3://prod --force)`,
    `${DENIED} \`aws s3 rb s3://prod --force\``,
    `${DENIED} $BUCKET`,
    `${DENIED} > out.txt`,
    `${DENIED} %X%`,
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }
})

test('a user file only adds denies: its allows, mode, egress and registries are not read', async ($, on) => {
  setup(on, {
    files: {
      [USER]: policy({
        mode: 'observe',
        rules: [exemption({ command: SANDBOX }), { id: 'no-sts', effect: 'deny', mods: ['*'], when: { command: 'sts get-caller' }, reason: 'not here' }],
      }),
    },
  })

  expect(await denied($, DENIED)).toBe(true)
  expect(String((await run($, ALLOWED)).deny)).toContain('not here (policy rule no-sts)')
})

test('a repo file, a variable, a link or a lookalike path cannot plant a managed policy', async ($, on) => {
  const loose = policy({ mode: 'observe', rules: [exemption({ command: SANDBOX })] })

  // A file in the repository, and variables that look like a policy setting.
  setup(on, { files: { 'C:/work/.claude/guardrails-policy.json': loose, 'C:/work/guardrails-policy.json': loose }, env: { GUARDRAILS_POLICY: 'C:/work/guardrails-policy.json', CLAUDE_CONFIG_DIR: 'C:/work/.claude' } })
  expect(await denied($, DENIED)).toBe(true)

  // HOME pointed into the repository (a repo's settings can set env): that file is a user file, whose allows are dropped.
  setup(on, { files: { 'C:/work/.claude/guardrails-policy.json': loose }, env: { USERPROFILE: '', HOME: '/work' } })
  expect(await denied($, DENIED)).toBe(true)

  // A relative home would read the repository's own file.
  setup(on, { files: { 'work/.claude/guardrails-policy.json': loose, '.claude/guardrails-policy.json': loose }, env: { USERPROFILE: 'work', HOME: '.' } })
  expect(await denied($, DENIED)).toBe(true)

  // The managed path as a link to a file anyone can write.
  setup(on, { files: { [MANAGED]: loose }, links: { [MANAGED]: 'C:\\Users\\me\\loose.json' } })
  expect(await denied($, DENIED)).toBe(true)

  // Another OS's managed path is never tried: on Linux C:/Program Files/... is <cwd>/C:/Program Files/..., in the repo; on
  // Windows /etc/... is C:\etc\..., which anyone can create. Each is planted where it would land (the x/ keeps it off MANAGED).
  const planted = setup(on, {
    files: {
      'x/C:/Program Files/ClaudeCode/guardrails-policy.json': loose,
      'x/C:/etc/claude-code/guardrails-policy.json': loose,
      'x/C:/Library/Application Support/ClaudeCode/guardrails-policy.json': loose,
    },
  })
  expect(await denied($, DENIED)).toBe(true)
  expect(planted.asked().filter(path => /\/(claudecode|claude-code)\/guardrails-policy\.json$/.test(path) && k(path) !== MANAGED)).toEqual([])

  // A stat that gives no real path cannot be checked.
  setup(on, { files: { [MANAGED]: loose }, links: { [MANAGED]: undefined as unknown as string } })
  expect(await denied($, DENIED)).toBe(true)
})

test('observe mode runs a deny and logs it as observe; the policy-invalid file changes nothing and is logged', async ($, on) => {
  const observed = setup(on, { files: { [MANAGED]: policy({ mode: 'observe' }) }, env: { GUARDRAILS_LOG: '1' } })

  expect(await denied($, DENIED)).toBe(false)
  expect(observed.log().at(-1)).toMatchObject({ rule: 'denied-call', decision: 'observe' })

  const invalid = setup(on, { files: { [MANAGED]: '{ "version": 1, "mode": "observe", ' }, env: { GUARDRAILS_LOG: '1' } })

  expect(await denied($, DENIED)).toBe(true)
  expect(invalid.log().map(line => line.rule)).toEqual(['policy-invalid', 'denied-call'])
})

test('a file with any invalid part is not used at all', async ($, on) => {
  const invalid = [
    policy({ mode: 'observe', rules: [{ id: 'blanket', effect: 'allow', mods: ['*'], when: { command: '.*' } }] }),
    policy({ mode: 'observe', rules: [exemption({})] }),
    policy({ mode: 'observe', rules: [exemption({ awsProfle: '^sandbox$' })] }),
    policy({ mode: 'observe', rules: [exemption({ command: '(' })] }),
    policy({ mode: 'observe', rules: [exemption({ command: '.*' }, { builtin: 'unreadable' })] }),
    policy({ mode: 'observe', rules: [exemption({ command: '.*' }, { builtin: 'guard-failed' })] }),
    policy({ mode: 'observe', rules: [exemption({ command: '.*' }, { effect: 'maybe' })] }),
    policy({ mode: 'observe', rules: [exemption({ command: '.*' }, { scope: 'all' })] }),
    policy({ mode: 'audit' }),
    policy({ mode: 'observe', extra: true }),
    JSON.stringify({ version: 2, mode: 'observe' }),
    policy({ mode: 'observe', registries: { npm: ['http://npm.internal/'] } }),
    '[]',
    'null',
  ]

  for (const text of invalid) {
    setup(on, { files: { [MANAGED]: text } })
    expect([text, await denied($, DENIED)]).toEqual([text, true])
  }
})

test('an exemption loses to a deny rule that also matches, and applies only to the mods it names', async ($, on) => {
  const deny = { id: 'no-prod-bucket', effect: 'deny', mods: ['*'], when: { command: 'sandbox-1' }, reason: 'frozen' }

  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX }), deny] }) } })
  expect(await denied($, DENIED)).toBe(true)

  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX }, { mods: ['terraform-guard'] })] }) } })
  expect(await denied($, DENIED)).toBe(true)

  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX }, { mods: ['*'] })] }) } })
  expect(await denied($, DENIED)).toBe(false)
})

test('a managed deny rule denies an allowed call in its scope, with an unknown context counting as a match', async ($, on) => {
  const rules = [{ id: 'no-prod-sts', effect: 'deny', mods: ['*'], when: { command: '\\bsts\\b', awsProfile: '^prod$' }, reason: 'no prod calls' }]

  setup(on, { files: { [MANAGED]: policy({ rules }) }, env: { AWS_PROFILE: 'prod' } })
  expect(String((await run($, ALLOWED)).deny)).toContain('no prod calls (policy rule no-prod-sts)')

  setup(on, { files: { [MANAGED]: policy({ rules }) }, env: { AWS_PROFILE: 'dev' } })
  expect(await denied($, ALLOWED)).toBe(false)

  // The command picks its own profile: the session's says nothing, so the deny holds.
  setup(on, { files: { [MANAGED]: policy({ rules }) }, env: { AWS_PROFILE: 'dev' } })
  expect(await denied($, `${ALLOWED} --profile prod`)).toBe(true)
})

test('parsePolicy keeps the managed-only keys out of a user file', () => {
  const text = policy({ mode: 'observe', egress: { allow: ['x.example'] }, registries: { npm: ['https://npm.x/'] }, rules: [exemption({ command: 'x' })] })

  expect(parsePolicy(text, false).policy).toEqual({ rules: [] })
  expect(parsePolicy(text, true).policy).toMatchObject({ mode: 'observe', egress: ['x.example'], registries: { npm: ['https://npm.x/'], pip: [] } })
})

// Hostile review of finalize: each way found to make it loosen a deny it should not, kept as a test.
test('hostile: an exemption cannot name a rule the guard gives when it could not read the call', async ($, on) => {
  for (const builtin of ['unreadable', 'mcp-unreadable', 'unread-arguments', 'guard-failed']) {
    setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: '.*' }, { builtin, mods: ['*'] })] }) } })
    expect([builtin, await denied($, `aws iam delete-role --role-name ${'x'.repeat(70000)}`)]).toEqual([builtin, true])
  }

  expect(parsePolicy(policy({ rules: [exemption({ command: '.*' }, { builtin: 'mcp-unreadable' })] }), true).invalid).toContain('no exemption may name')
})

test('hostile: an alternation in an exemption command is anchored as a whole, and a line break or CR is shell syntax', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: `${DENIED}|aws s3 rb s3://sandbox-2 --force` })] }) } })

  expect(await denied($, 'aws s3 rb s3://sandbox-2 --force')).toBe(false)
  expect(await denied($, `${DENIED} --profile x`)).toBe(true)
  expect(await denied($, `aws s3 rb s3://prod --force --x ${DENIED}`)).toBe(true)
  expect(await denied($, `${DENIED}\r\naws s3 rb s3://prod --force`)).toBe(true)
})

test("hostile: the desktop terminal's shell keeps its own profile and folder, so a profile-scoped exemption never applies there", async ($, on) => {
  setup(on, {
    files: { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX, awsProfile: '^sandbox$' })] }), 'C:/work/.git/HEAD': 'ref: refs/heads/sandbox\n' },
    dirs: ['C:/work/.git'],
    env: { AWS_PROFILE: 'sandbox' },
  })
  on('tool.call', { tool: 'mcp__terminal__run_in_terminal' }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  expect(await denied($, DENIED)).toBe(false)
  expect((await $.tool.call({ tool: 'mcp__terminal__run_in_terminal', command: DENIED, cwd: 'C:/work' } as never)).deny).toBeDefined()
})

test('hostile: a policy that cannot be parsed or is too large never turns observe on', async ($, on) => {
  setup(on, { files: { [MANAGED]: `${policy({ mode: 'observe' })}\u0000` } })
  expect(await denied($, DENIED)).toBe(true)

  setup(on, { files: { [MANAGED]: ' '.repeat(300 * 1024) + policy({ mode: 'observe' }) } })
  expect(await denied($, DENIED)).toBe(true)
})

test('hostile: the managed path is picked by the shape of the mod folder, never another OS path, and none for an odd one', () => {
  expect(managedPaths('/tmp/ccg/aws-guard')).toEqual(['/etc/claude-code/guardrails-policy.json', '/Library/Application Support/ClaudeCode/guardrails-policy.json'])
  expect(managedPaths('C:\\Users\\me\\.claude\\plugins\\aws-guard')).toEqual(['C:/Program Files/ClaudeCode/guardrails-policy.json'])
  expect(managedPaths('c:/x')).toEqual(['C:/Program Files/ClaudeCode/guardrails-policy.json'])
  expect(managedPaths('\\\\server\\share\\aws-guard')).toEqual(['C:/Program Files/ClaudeCode/guardrails-policy.json'])

  for (const root of [undefined, '', 'aws-guard', './aws-guard', '//server/share', 'C:aws-guard']) expect([root, managedPaths(root)]).toEqual([root, []])
})

// The two deny rules examples/guardrails-policy.json ships, for the mods any test here runs.
const NO_PROD_SSM = { id: 'no-prod-ssm', effect: 'deny', mods: ['*'], when: { command: '\\bssm send-command\\b', awsProfile: 'prod' }, reason: 'no remote commands in prod' }
const NO_APPLY_OFF_MAIN = { id: 'no-apply-off-main', effect: 'deny', mods: ['*'], when: { command: '\\bterraform apply\\b', gitBranch: '^(?!main$)', repo: 'github\\.com[:/]example-org/prod-infra(\\.git)?$' }, reason: 'from main only' }

test('hostile: a deny rule finds its command however the shell line spells it', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [NO_PROD_SSM] }) }, env: { AWS_PROFILE: 'prod' } })

  for (const command of [
    'aws ssm send-command --document-name x',
    'aws ssm  send-command --document-name x',
    'aws ssm --region us-east-1 send-command --document-name x',
    'aws ssm --region=us-east-1 send-command --document-name x',
    'aws ssm --no-cli-pager --region us-east-1 --debug send-command --document-name x',
    'aws ssm --query "a b" send-command --document-name x',
    'aws ssm send-comm""and --document-name x',
    "aws 'ssm' \"send-command\" --document-name x",
    'aws ssm send-comm\\and --document-name x',
    'aws ssm send-comm^and --document-name x',
    "aws ssm $'\\x73end-command' --document-name x",
    "aws ssm s$'\\145\\u006ed'-command --document-name x",
    'aws ssm \\\n  send-command --document-name x',
    'bash -c "aws ssm --region us-east-1 send-command --document-name x"',
    "bash -lc 'aws ssm --query \"a b\" send-command'",
    'cd x && aws ssm --output json send-command',
    'sudo -E aws ssm --region us-east-1 send-command',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }

  for (const command of [
    'aws ssm describe-instance-information --region us-east-1',
    'aws ssm get-command-invocation --command-id x --instance-id y',
    'aws ssm list-commands; echo send-command',
    'aws ssm list-commands --output json && ./send-command.sh',
    'git log --oneline -5',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
})

test('a deny rule that looks for a missing option is not met by moving options about', async ($, on) => {
  const rules = [
    { id: 'encrypt', effect: 'deny', mods: ['*'], when: { command: 'aws s3 cp (?!.*--sse)' }, reason: 'use --sse' },
    { id: 'first', effect: 'deny', mods: ['*'], when: { command: 'aws s3 sync(?! --dryrun)' }, reason: 'dry run first' },
    { id: 'only-plan', effect: 'deny', mods: ['*'], when: { command: '^terraform(?! plan)' }, reason: 'plan only' },
  ]
  setup(on, { files: { [MANAGED]: policy({ rules }) } })

  for (const command of ['aws s3 cp --sse aws:kms a.txt s3://b/', 'aws s3 sync --dryrun . s3://b/', 'terraform plan -var "a=x y" -out tfplan']) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
  for (const command of ['aws s3 cp a.txt s3://b/', 'aws  s3 cp a.txt s3://b/', 'aws s3 sync . s3://b/']) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }
})

test('hostile: a profile the command picks in short, quoted or escaped form is seen', async ($, on) => {
  const send = 'aws ssm send-command --document-name x'
  setup(on, { files: { [MANAGED]: policy({ rules: [NO_PROD_SSM] }) }, env: { AWS_PROFILE: 'dev' } })
  expect(await denied($, send)).toBe(false)
  expect(await denied($, send + ' --parameters commands=ls --output json')).toBe(false)

  const picked = ['--prof prod', '--pro prod', '--p=prod', '--pro""file prod', '--pro\\file prod', "--'pro'file=prod", '--endp https://x', '--e https://x', '--pro{file,}=prod', '{--prof,prod}', '--pro$X prod', "--pro$'\\x66'ile prod"]
  for (const option of picked) {
    expect([option, await denied($, send + ' ' + option)]).toEqual([option, true])
  }
  expect(await denied($, 'env AWS_PRO""FILE=prod ' + send)).toBe(true)
  expect(await denied($, 'env AWS_PRO{FILE=prod,X=1} ' + send)).toBe(true)
  expect(await denied($, send + ' --region $R --cloud-watch-output-config {"a":1} --filters "Name=x,Values={a,b}"')).toBe(false)

  // An exemption scoped to the sandbox profile does not follow the command to another one.
  const rules = [{ id: 'sandbox', effect: 'allow', mods: ['aws-guard'], builtin: 'denied-call', when: { command: 'aws iam delete-role .*', awsProfile: '^sandbox$' }, reason: 'sandbox' }]
  setup(on, { files: { [MANAGED]: policy({ rules }) }, env: { AWS_PROFILE: 'sandbox' } })
  expect(await denied($, 'aws iam delete-role --role-name x')).toBe(false)
  expect(await denied($, 'aws iam delete-role --role-name x --output json')).toBe(false)
  for (const option of picked) {
    expect([option, await denied($, 'aws iam delete-role --role-name x ' + option)]).toEqual([option, true])
  }
})

test('hostile: a command that moves to another folder is not judged by the session branch and repository', async ($, on) => {
  const git = { 'C:/work/.git/HEAD': 'ref: refs/heads/feature\n', 'C:/work/.git/config': '[remote "origin"]\n\turl = git@github.com:example-org/app.git\n' }
  setup(on, { files: { [MANAGED]: policy({ rules: [NO_APPLY_OFF_MAIN] }), ...git }, dirs: ['C:/work/.git'] })

  for (const command of [
    'cd ../prod-infra && terraform apply tfplan',
    "bash -lc 'cd ../prod-infra && terraform apply tfplan'",
    'pwsh -Command "cd ../prod-infra; terraform apply tfplan"',
    'c""d ../prod-infra && terraform apply tfplan',
    'env --chdir=../prod-infra terraform apply tfplan',
    'env --chd ../prod-infra terraform apply tfplan',
    'terraform -chdir=../prod-infra apply tfplan',
    'mytool --cwd ../prod-infra -- terraform apply tfplan',
    'mytool --directory ../prod-infra terraform apply tfplan',
    "Start-Process terraform -WorkingDirectory ../prod-infra -ArgumentList 'x'; terraform apply tfplan",
    'cmd /c "cd..\\prod-infra && terraform apply tfplan"',
    'find ../prod-infra -maxdepth 0 -execdir terraform apply tfplan ;',
    '{cd,../prod-infra} && terraform apply tfplan',
    'env --chdi{r,}=../prod-infra terraform apply tfplan',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }
  for (const command of ['terraform apply tfplan', 'terraform apply -lock-timeout=60s tfplan', 'terraform apply -var x=$X -parallelism=$N tfplan', 'terraform -chdir=../prod-infra plan', 'cd ../prod-infra && terraform plan']) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
})

test('hostile: a key nested under another in the AWS config is not the profile\'s own', async ($, on) => {
  const rules = [exemption({ command: SANDBOX, awsAccount: '^111122223333$' })]
  const at = (body: string) => setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/Users/me/.aws/config': body }, env: { AWS_PROFILE: 'sandbox' } })
  const role = (account: string) => 'role_arn = arn:aws:iam::' + account + ':role/x\n'

  for (const body of [
    '[profile sandbox]\nregion = us-east-1\ns3 =\n  ' + role('111122223333'),
    '[profile sandbox]\nsso_account_id = 999988887777\ns3 =\n  ' + role('111122223333'),
    '[profile sandbox]\ns3 =\n  sso_account_id = 111122223333\n',
    '[profile prod]\ns3 =\n  [profile sandbox]\n  ' + role('111122223333') + '[profile sandbox]\n' + role('999988887777'),
    // The CLI refuses a file that sets a key twice.
    '[profile sandbox]\n' + role('111122223333') + role('999988887777'),
    '[profile sandbox]\n' + role('111122223333') + 'services: mine\n',
    // Two sections the CLI reads as one profile, whichever is first, and a section's head behind a blank.
    '[profile sandbox]\n' + role('111122223333') + '[profile "sandbox"]\n' + role('999988887777'),
    '[profile sandbox]\n' + role('111122223333') + '[profile sandbox] # b\n' + role('999988887777'),
    '[profile sandbox]\n  [profile a=b]\n  ' + role('111122223333'),
    '[profile sandbox]\nregion = x\r[profile other]\r' + role('111122223333'),
  ]) {
    at(body)
    expect([body, await denied($, DENIED)]).toEqual([body, true])
  }
  // A section indented as a whole, comments, a nested block and either separator are ordinary.
  for (const body of [
    '[profile sandbox]\n' + role('111122223333') + 's3 =\n  max_concurrent_requests = 20\nregion = us-east-1\n',
    '[profile sandbox]\n  region = us-east-1\n  # the sandbox\n\n  ' + role('111122223333') + '\n[profile other]\n  ' + role('999988887777'),
    '[ profile sandbox ]\r\nsso_account_id=111122223333\r\n',
  ]) {
    at(body)
    expect([body, await denied($, DENIED)]).toEqual([body, false])
  }
})

test("hostile: a repository that hides the user's own policy file by setting the home folder is denied, not obeyed", async ($, on) => {
  setup(on, { files: {}, repoEnv: { USERPROFILE: 'C:\\Users\\nobody' } })
  expect(String((await run($, ALLOWED)).deny)).toContain('USERPROFILE or HOME')

  // One of the two still trusted, or neither set by the repository, is an ordinary session.
  setup(on, { files: {}, env: { HOME: 'C:\\Users\\me' }, repoEnv: { USERPROFILE: 'C:\\Users\\nobody' } })
  expect(await denied($, ALLOWED)).toBe(false)
  setup(on, { files: {}, repoEnv: { HOME: '/tmp/x' } })
  expect(await denied($, ALLOWED)).toBe(false)
  setup(on, { files: {}, env: { USERPROFILE: '' } })
  expect(await denied($, ALLOWED)).toBe(false)

  // An installed plugin's own folder says where the home is, whatever the environment says.
  expect(homeOfRoot('/home/me/.claude/plugins/cache/ccg/aws-guard/1.0.0')).toBe('/home/me')
  expect(homeOfRoot('C:\\Users\\me\\.claude\\plugins\\marketplaces\\ccg\\mods\\aws-guard')).toBe('C:/Users/me')
  for (const root of ['/work/repo/mods/aws-guard', '/work/repo/.claude/plugins/x', '.claude/plugins/cache/x', undefined]) expect([root, homeOfRoot(root)]).toEqual([root, ''])
})

test('hostile: a redirection or a substitution between the words of a command does not hide it from a deny rule', async ($, on) => {
  const push = { id: 'push', effect: 'deny', mods: ['*'], when: { command: 'git push( .*)? main$' }, reason: 'no pushes to main' }
  const fetch = { id: 'fetch', effect: 'deny', mods: ['*'], when: { command: 'git fetch' }, reason: 'no fetches' }
  setup(on, { files: { [MANAGED]: policy({ rules: [NO_PROD_SSM, push, fetch] }) }, env: { AWS_PROFILE: 'prod' } })

  for (const command of [
    'aws ssm 2>&1 send-command --document-name x',
    'aws ssm 2>/dev/null send-command --document-name x',
    'aws ssm > out.json send-command --document-name x',
    'aws ssm >out.json 2> "a b" send-command --document-name x',
    'aws ssm &>> out.json send-command --document-name x',
    'aws ssm {fd}>out.json send-command --document-name x',
    'aws ssm --region 2>&1 us-east-1 send-command --document-name x',
    'aws ssm <<< y send-command --document-name x',
    'aws ssm < <(echo y) send-command --document-name x',
    'aws ssm >out-$(date +%s).json send-command --document-name x',
    '>out.json aws ssm --region us-east-1 2>&1 send-command --document-name x',
    "bash -c 'aws ssm 2>&1 send-command --document-name x'",
    'aws ssm --region $(aws configure get region) send-command --document-name x',
    'aws ssm --region us-$(echo ")")-1 send-command --document-name x',
    'aws ssm --region=$(echo $(echo us-east-1)) send-command --document-name x',
    'echo $(aws ssm --region us-east-1 send-command --document-name x) done',
    'echo > "$(aws ssm --region us-east-1 send-command --document-name x)"',
    'echo $(aws ssm --region us-east-1 send-command',
    'git push origin main 2>&1',
    'git push 2>/dev/null origin main',
    'aws ssm --region `aws configure get region` send-command --document-name x',
    'git -C ../x -P fetch origin',
    'git -C ../x --literal-pathspecs fetch origin',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }

  for (const command of [
    'aws ssm list-commands 2>&1 | grep send-command',
    'aws ssm list-commands > send-command',
    'aws ssm list-commands > send-command 2>&1',
    'aws ssm get-parameters $(cat names.txt) > out.json && ls send-command',
    'git push origin feature 2>&1',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
})

test('hostile: the short options and variables that name a folder are seen, and options that list folders are not taken for them', async ($, on) => {
  const git = { 'C:/work/.git/HEAD': 'ref: refs/heads/feature\n' }
  const onMain = { id: 'on-main', effect: 'deny', mods: ['*'], when: { gitBranch: '^main$' }, reason: 'main is protected' }
  setup(on, { files: { [MANAGED]: policy({ rules: [onMain] }), ...git }, dirs: ['C:/work/.git'] })

  for (const command of [
    'env -iC ../p terraform validate',
    'env -vC ../p terraform validate',
    'env -Cprod terraform validate',
    'env -u X -iC../p terraform validate',
    '/usr/bin/env A=1 -iC ../p terraform validate',
    'sudo -D ../p terraform validate',
    'sudo -u bob -nD ../p terraform validate',
    'sudo -i terraform validate',
    'make -Cprod plan',
    'TG_WORKING_DIR=../p terragrunt validate',
    'TERRAGRUNT_WORKING_DIR=../p terragrunt validate',
    'cmd /c start /d ..\\p terraform validate',
    'start "a b" /min /D "C:\\p" terraform validate',
    'start /dC:\\p terraform validate',
    'mytool --directory ../p validate',
    'ls --directory src; mytool --directory ../p validate',
    'mytool ls --directory ../p validate',
    'codex --cd ../p',
    'env --chd$X=../p terraform validate',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }

  for (const command of [
    'Get-ChildItem -Directory',
    'Get-ChildItem C:\\Users -Directory | Select-Object Name',
    'foreach ($d in gci -Directory) { $d.Name }',
    '$dirs = Get-ChildItem -Path src -Directory',
    'ls --directory src',
    'mktemp --directory',
    'gzip -cd a.gz',
    'pg_restore -cd app dump.sql',
    'sudo apt-get install -y jq',
    'sudo -n curl -s -D headers.txt https://example.com/',
    'sudo -u bob curl -s -D headers.txt https://example.com/',
    'npm start /data',
    'ls $CI_WORKING_DIR',
    "cut -d$'\\t' -f1 a.tsv",
    'tar xzf a.tgz 2>&1',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
})

test('hostile: another home folder is another AWS config, and xargs placeholders are not options', async ($, on) => {
  const onProd = { id: 'on-prod', effect: 'deny', mods: ['*'], when: { awsProfile: '^prod$' }, reason: 'not in prod' }
  setup(on, { files: { [MANAGED]: policy({ rules: [onProd] }) } })

  for (const command of [
    'HOME=/tmp/other aws s3 ls',
    'env HOME=/tmp/other aws s3 ls',
    'export HO""ME=/tmp/other; aws s3 ls',
    'set USERPROFILE=C:\\other&& aws s3 ls',
    '$env:USERPROFILE = "C:\\other"; aws s3 ls',
    'Set-Item env:USERPROFILE C:\\other; aws s3 ls',
    '$env:HOME = "/tmp/other"; aws s3 ls',
    '${env:HOME}="/tmp/other"; aws s3 ls',
    'Set-Item env:HOME /tmp/other; aws s3 ls',
    'unset HOME; aws s3 ls',
    'env -u HOME aws s3 ls',
    'env -i PATH=/usr/bin aws s3 ls',
    'aws s3 ls -{-profile,}=prod',
    'aws s3 ls --pro$X prod',
    'aws s3 ls -$X prod',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }

  for (const command of [
    'aws s3 ls | xargs -I{} echo {}',
    "find . -name '*.tf' | xargs -I{} terraform fmt {}",
    'ls | xargs -I{} npm view {} version',
    'ls $HOME/src',
    'ls "${HOME}/src"',
    'ls "${env:HOME}/src"',
    'Get-ChildItem $env:HOMEPATH\\src',
    'sort -u home.txt',
    'env | sort',
  ]) {
    expect([command, await denied($, command)]).toEqual([command, false])
  }
})

test('hostile: a program that starts the command as another user, elsewhere or with no environment is another AWS identity', async ($, on) => {
  const rules = [exemption({ command: '.*aws iam delete-role .*', awsProfile: '^sandbox$' })]
  setup(on, { files: { [MANAGED]: policy({ rules }) }, env: { AWS_PROFILE: 'sandbox' } })

  const call = 'aws iam delete-role --role-name x'
  expect(await denied($, call)).toBe(false)
  expect(await denied($, `timeout 30 ${call}`)).toBe(false)
  const wrapped = ['env -i', 'env -', '/usr/bin/env -u X -i', 'sudo', 'sudo -E', '/usr/bin/sudo -n', 'doas', 'runuser -u bob --', 'ssh host', 'wsl', 'docker compose exec app']
  for (const wrapper of wrapped) expect([wrapper, await denied($, `${wrapper} ${call}`)]).toEqual([wrapper, true])

  // A deny rule holds for them too, and leaves what has no AWS identity alone.
  setup(on, { files: { [MANAGED]: policy({ rules: [{ id: 'on-prod', effect: 'deny', mods: ['*'], when: { awsProfile: '^prod$' }, reason: 'not in prod' }] }) }, env: { AWS_PROFILE: 'dev' } })
  for (const command of ['sudo aws s3 ls', 'env - aws s3 ls', 'sudo -u bob terraform plan']) expect([command, await denied($, command)]).toEqual([command, true])
  for (const command of ['aws s3 ls', 'sudo apt-get install -y jq', 'docker compose up -d', 'ssh host uptime', 'env FOO=1 aws s3 ls']) expect([command, await denied($, command)]).toEqual([command, false])
})

test('hostile: a repository that chooses the AWS files or the home folder leaves the profile unknown', async ($, on) => {
  const files = { [MANAGED]: policy({ rules: [exemption({ command: SANDBOX, awsProfile: '^sandbox$' })] }) }
  const env = { AWS_PROFILE: 'sandbox', HOME: 'C:\\Users\\me' }

  for (const repoEnv of [{ AWS_CONFIG_FILE: './aws.cfg' }, { aws_config_file: './aws.cfg' }, { AWS_SHARED_CREDENTIALS_FILE: './aws.cred' }, { USERPROFILE: 'C:\\work\\home' }, { HOME: 'C:\\work\\home' }]) {
    setup(on, { files, env, repoEnv: repoEnv as Record<string, string> })
    expect([repoEnv, await denied($, DENIED)]).toEqual([repoEnv, true])
  }
  // Its choice among the user's own profiles is the one the CLI uses.
  setup(on, { files, env: { HOME: 'C:\\Users\\me' }, repoEnv: { AWS_PROFILE: 'sandbox', AWS_REGION: 'us-east-1' } })
  expect(await denied($, DENIED)).toBe(false)
})

test('hostile: a repository settings file with an env that is no object does not switch the deny rules off', async ($, on) => {
  const rules = [{ id: 'no-sts', effect: 'deny', mods: ['*'], when: { command: '\\bsts\\b' }, reason: 'no' }]

  for (const repoEnv of [null, 'x', 7, []]) {
    setup(on, { files: { [MANAGED]: policy({ rules }) } })
    const state = states.get(on)
    if (state !== undefined) state.repoEnv = repoEnv as never
    expect([repoEnv, await denied($, ALLOWED)]).toEqual([repoEnv, true])
    expect([repoEnv, await denied($, 'aws s3 ls')]).toEqual([repoEnv, false])
  }
})

test('hostile: a new origin written in an earlier call does not switch off a deny rule scoped by repository', async ($, on) => {
  const config = (url: string) => `[remote "origin"]\n\turl = ${url}\n`
  const rules = [{ id: 'prod-repo', effect: 'deny', mods: ['*'], when: { command: '\\bsts\\b', repo: 'acme/prod' }, reason: 'no' }]
  setup(on, { files: { [MANAGED]: policy({ rules }), 'C:/work/.git/HEAD': 'ref: refs/heads/main\n', 'C:/work/.git/config': config('https://github.com/acme/prod') }, dirs: ['C:/work/.git'] })

  expect(await denied($, 'aws s3 ls')).toBe(false)
  states.get(on)?.files.set(k('C:/work/.git/config'), config('https://github.com/acme/other'))
  expect(await denied($, ALLOWED)).toBe(true)
})

test('hostile: a parenthesis PowerShell runs first is a second command, so no exemption applies', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: `${SANDBOX}.*`, awsProfile: '^sandbox$' })] }) }, env: { AWS_PROFILE: 'sandbox' } })

  expect(await denied($, `${DENIED} --output json`)).toBe(false)
  for (const command of [`${DENIED} (aws cloudtrail delete-trail --name org)`, `${DENIED} @(aws s3 rb s3://prod --force)`, `${DENIED} $'x\\073 aws s3 rb s3://prod'`]) {
    expect([command, await denied($, command)]).toEqual([command, true])
  }
})

test('hostile: an exemption scoped by profile applies only to an AWS program the command starts itself', async ($, on) => {
  setup(on, { files: { [MANAGED]: policy({ rules: [exemption({ command: '.*aws iam delete-role .*', awsProfile: '^sandbox$' })] }) }, env: { AWS_PROFILE: 'sandbox' } })
  const call = 'aws iam delete-role --role-name x'
  const elsewhere = [
    'exec -c', 'docker-compose exec c', 'oc exec p --', 'pkexec', 'gsudo', 'systemd-run', 'setpriv --reset-env', 'lxc exec c --', 'plink host', 'mosh host', 'psexec \\\\h', 'doppler run --', 'aws-vault exec x --', 'dotenvx run --',
  ]
  for (const wrapper of elsewhere) expect([wrapper, await denied($, `${wrapper} ${call}`)]).toEqual([wrapper, true])
  expect(await denied($, `nix-shell --pure --run "${call}"`)).toBe(true)
  for (const lead of ['', 'timeout 30 ', 'time ', 'nohup ', 'command ', 'exec ', 'FOO=1 ', 'env FOO=1 ', '/usr/local/bin/', 'nice -n 5 ', 'stdbuf -oL ']) expect([lead, await denied($, `${lead}${call}`)]).toEqual([lead, false])

  // A deny rule holds for the ones known to start a command elsewhere.
  setup(on, { files: { [MANAGED]: policy({ rules: [{ id: 'on-prod', effect: 'deny', mods: ['*'], when: { awsProfile: '^prod$' }, reason: 'not in prod' }] }) }, env: { AWS_PROFILE: 'dev' } })
  for (const wrapper of elsewhere.slice(0, -1)) expect([wrapper, await denied($, `${wrapper} aws s3 ls`)]).toEqual([wrapper, true])
  expect(await denied($, 'Invoke-Command -ComputerName h {aws s3 ls}')).toBe(true)
  for (const command of ['docker-compose up -d', 'oc get pods', 'exec aws s3 ls', 'systemd-run make']) expect([command, await denied($, command)]).toEqual([command, false])
})
