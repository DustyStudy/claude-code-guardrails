import { expect, mock, test } from 'claude-code/testing'

// One-time approvals (shared/policy.ts finalize) on aws-guard's decisions. The approve mod records the user's typed
// /guardrails-approve <id> in its session state; here the host's state stands in for it. The same policy.ts is in every guard.
// The managed file the host's own OS asks for (shared/policy.ts managedPaths), as one key on Windows, Linux and macOS.
const MANAGED = '<managed>'
const USER = 'c:/users/me/.claude/guardrails-policy.json'
const LOG_DIR = 'c:/users/me/.claude/guardrails-log/'
const DENIED = 'aws s3 rb s3://sandbox-1 --force'
const OTHER = 'aws s3 rb s3://prod-1 --force'
const NOW = 5_000_000

type World = { policy?: object; user?: object; approvals: { id: string; at: number }[]; now: number; session: string; log: string[] }

let sessions = 0
// The engine hands a hook the path made absolute: the host's managed path is MANAGED; on Linux C:/work/x is made relative
// (<cwd>/C:/work/x), so what comes before the drive goes; a POSIX path gains the drive.
const k = (path: string) => {
  const p = path.replace(/\\/g, '/').toLowerCase()

  if (/^([a-z]:\/program files\/claudecode|\/etc\/claude-code|\/library\/application support\/claudecode)\/guardrails-policy\.json$/.test(p)) return MANAGED

  return p.replace(/^.*\/(?=[a-z]:\/)/, '').replace(/^(?=\/)/, 'c:')
}

const setup = (on: any, policy: object | undefined = { approval: { enabled: true, ttlSeconds: 300 } }) => {
  const world: World = { policy, approvals: [], now: NOW, session: `approval-test-${++sessions}`, log: [] }
  const text = (path: string) => {
    const body = k(path) === MANAGED ? world.policy : k(path) === USER ? world.user : undefined
    return body === undefined ? undefined : JSON.stringify({ version: 1, ...body })
  }

  mock.store(on)
  on('state.get', (_: unknown, e: { plugin: string }) => ({ value: { value: e.plugin === 'approve' ? world.approvals : undefined, version: 1 } }))
  on('clock.now', () => ({ value: world.now }))
  on('env.get', (_: unknown, e: { name: string }) => ({ value: ({ USERPROFILE: 'C:\\Users\\me', GUARDRAILS_LOG: '1' } as Record<string, string>)[e.name] }))
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: world.session }))
  on('fs.stat', (_: unknown, e: { path: string }) => {
    const body = text(e.path)
    if (body === undefined) throw new Error(`ENOENT ${e.path}`)
    return { value: { kind: 'file', size: body.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_: unknown, e: { path: string }) => {
    if (/plugin\.json$/.test(e.path)) return { value: '{"version":"1.2.3"}' }
    const body = text(e.path)
    if (body === undefined) throw new Error(`ENOENT ${e.path}`)
    return { value: body }
  })
  on('fs.list', () => ({ value: [] }))
  on('fs.write', (_: unknown, e: { path: string; text: string }) => {
    if (k(e.path).startsWith(LOG_DIR)) world.log.splice(0, world.log.length, ...e.text.split('\n').filter(Boolean))
    return { value: undefined }
  })
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return world
}

const answer = async ($: any, command: string, tool = 'Bash') => (await $.tool.call({ tool, command } as never)) as { deny?: string }
const idOf = async ($: any, command: string, tool = 'Bash') => /Approval id ([0-9a-f]{16})/.exec((await answer($, command, tool)).deny ?? '')?.[1]
const lastLog = (world: World) => JSON.parse(world.log.at(-1) ?? '{}') as Record<string, string>

test('with approvals off, a deny names no id and a recorded approval changes nothing', async ($, on) => {
  const world = setup(on)
  const id = await idOf($, DENIED)

  expect(id).toMatch(/^[0-9a-f]{16}$/)

  for (const policy of [{ approval: { enabled: false, ttlSeconds: 300 } }, {}, undefined]) {
    world.policy = policy
    world.approvals = [{ id: id ?? '', at: NOW }]

    const out = await answer($, DENIED)

    expect(out.deny).toBeDefined()
    expect(out.deny).not.toContain('Approval id')
  }
})

test('an approval lets that exact command run once, logged approved with its id; the second run is denied', async ($, on) => {
  const world = setup(on)
  const id = await idOf($, DENIED)

  world.approvals = [{ id: id ?? '', at: NOW - 1000 }]

  expect((await answer($, DENIED)).deny).toBeUndefined()
  expect(lastLog(world)).toMatchObject({ rule: 'denied-call', decision: 'approved', policy_rule: `approval:${id}` })

  const again = await answer($, DENIED)

  expect(again.deny).toBeDefined()
  expect(again.deny).toContain(`Approval id ${id}`)
  expect(lastLog(world)).toMatchObject({ decision: 'deny' })
})

test('two runs at once spend one approval once', async ($, on) => {
  const world = setup(on)
  const id = await idOf($, DENIED)

  world.approvals = [{ id: id ?? '', at: NOW }]

  const outs = await Promise.all([answer($, DENIED), answer($, DENIED), answer($, DENIED)])

  expect(outs.filter(out => out.deny === undefined).length).toBe(1)
})

test("an approval covers no other command: another bucket, extra text, a trailing space, another shell", async ($, on) => {
  const world = setup(on)
  const id = await idOf($, DENIED)

  world.approvals = [{ id: id ?? '', at: NOW }]

  for (const [command, tool] of [[OTHER, 'Bash'], [`${DENIED} --region us-east-1`, 'Bash'], [`${DENIED} `, 'Bash'], [`${DENIED}; ${OTHER}`, 'Bash'], [DENIED, 'PowerShell'], [DENIED, 'Monitor']]) {
    expect([command, tool, (await answer($, command, tool)).deny !== undefined]).toEqual([command, tool, true])
  }

  // Unspent: the exact command still has its one run.
  expect((await answer($, DENIED)).deny).toBeUndefined()
})

test("only the whole id matches: its prefix, a longer id, another command's id, a wildcard, the same id upper-cased", async ($, on) => {
  const world = setup(on)
  const id = (await idOf($, DENIED)) ?? ''
  const other = (await idOf($, OTHER)) ?? ''

  expect(other).not.toBe(id)

  for (const wrong of [id.slice(0, 8), id.slice(0, 15), `${id}0`, other, '*', '', id.toUpperCase(), `${id.slice(0, 15)}*`]) {
    world.approvals = [{ id: wrong, at: NOW }]
    expect([wrong, (await answer($, DENIED)).deny !== undefined]).toEqual([wrong, true])
  }
})

test('an approval expires after ttlSeconds; one stamped in the future does not count', async ($, on) => {
  const world = setup(on, { approval: { enabled: true, ttlSeconds: 60 } })
  const id = (await idOf($, DENIED)) ?? ''

  for (const at of [NOW - 60_001, NOW - 3_600_000, NOW + 1]) {
    world.approvals = [{ id, at }]
    expect([at, (await answer($, DENIED)).deny !== undefined]).toEqual([at, true])
  }

  world.approvals = [{ id, at: NOW - 60_000 }]
  expect((await answer($, DENIED)).deny).toBeUndefined()
})

test('an id is bound to its session: the same command in another session has another id', async ($, on) => {
  const world = setup(on)
  const id = (await idOf($, DENIED)) ?? ''

  world.approvals = [{ id, at: NOW }]
  world.session = 'another-session'

  const out = await answer($, DENIED)

  expect(out.deny).toBeDefined()
  expect(out.deny).not.toContain(id)
})

test("an approval never overrides the organization's own deny rule", async ($, on) => {
  const deny = { id: 'no-rb', effect: 'deny', mods: ['*'], when: { command: 's3 rb' }, reason: 'no bucket deletes' }
  const world = setup(on, { approval: { enabled: true, ttlSeconds: 300 } })
  const id = (await idOf($, DENIED)) ?? ''

  world.policy = { rules: [deny], approval: { enabled: true, ttlSeconds: 300 } }
  world.approvals = [{ id, at: NOW }]

  const out = await answer($, DENIED)

  expect(out.deny).toBeDefined()
  expect(out.deny).not.toContain('Approval id')
  expect(lastLog(world)).toMatchObject({ decision: 'deny' })
})

test('a deny of a non-shell tool, whose logged input is not the whole call, names no id', async ($, on) => {
  setup(on)

  const out = (await $.tool.call({ tool: 'mcp__aws__call_aws', service: 'iam', operation: 'DeleteRole', RoleName: 'x' } as never)) as { deny?: string }

  expect(out.deny).toBeDefined()
  expect(out.deny).not.toContain('Approval id')
})

test('approvals only from the managed file: a user file that turns them on is ignored', async ($, on) => {
  const world = setup(on)
  const id = (await idOf($, DENIED)) ?? ''

  world.policy = undefined
  world.user = { approval: { enabled: true, ttlSeconds: 300 } }
  world.approvals = [{ id, at: NOW }]

  const out = await answer($, DENIED)

  expect(out.deny).toBeDefined()
  expect(out.deny).not.toContain('Approval id')
})
