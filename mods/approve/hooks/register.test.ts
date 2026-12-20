import { expect, mock, test } from 'claude-code/testing'

// /guardrails-approve records an approval only when the user types it and the managed policy turns approvals on. The guards'
// side (a deny names the id, an approval lets that exact command run once) is tested in aws-guard's approval.test.ts.
// The managed file the host's own OS asks for (shared/policy.ts managedPaths), as one key on Windows, Linux and macOS.
const MANAGED = '<managed>'
const ID = '0123456789abcdef'

// The engine hands a hook the path made absolute: the host's managed path is MANAGED; on Linux C:/work/x is made relative
// (<cwd>/C:/work/x), so what comes before the drive goes; a POSIX path gains the drive.
const k = (path: string) => {
  const p = path.replace(/\\/g, '/').toLowerCase()

  if (/^([a-z]:\/program files\/claudecode|\/etc\/claude-code|\/library\/application support\/claudecode)\/guardrails-policy\.json$/.test(p)) return MANAGED

  return p.replace(/^.*\/(?=[a-z]:\/)/, '').replace(/^(?=\/)/, 'c:')
}
// The host's session state, standing in: the approvals this mod wrote.
let approvals: unknown[] | undefined
let version = 0

const setup = async ($: any, on: any, policy?: object) => {
  const text = policy === undefined ? undefined : JSON.stringify({ version: 1, ...policy })

  approvals = undefined
  version = 0
  mock.store(on)
  on('state.get', () => ({ value: { value: approvals, version } }))
  on('state.set', (_: unknown, e: { value: unknown[]; ifVersion?: number }) => {
    if (e.ifVersion !== undefined && e.ifVersion !== version) return { value: { isSet: false, version } }
    approvals = e.value
    return { value: { isSet: true, version: ++version } }
  })
  on('clock.now', () => ({ value: 1_000_000 }))
  on('env.get', (_: unknown, e: { name: string }) => ({ value: e.name === 'USERPROFILE' ? 'C:\\Users\\me' : undefined }))
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: 'approve-test' }))
  on('fs.stat', (_: unknown, e: { path: string }) => {
    if (text === undefined || k(e.path) !== MANAGED) throw new Error(`ENOENT ${e.path}`)
    return { value: { kind: 'file', size: text.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_: unknown, e: { path: string }) => {
    if (/plugin\.json$/.test(e.path)) return { value: '{"version":"0.1.0"}' }
    if (text === undefined || k(e.path) !== MANAGED) throw new Error(`ENOENT ${e.path}`)
    return { value: text }
  })
  on('fs.list', () => ({ value: [] }))
  on('fs.write', () => ({ value: undefined }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  on('command.register', () => ({ value: undefined }))
}

const approve = ($: any, args: string, origin: object) => $.command.run({ command: 'guardrails-approve', args, origin } as never)
const held = async (_: unknown) => approvals ?? []
const ON = { approval: { enabled: true, ttlSeconds: 300 } }

test('the user typing /guardrails-approve <id> records it, at the clock time', async ($, on) => {
  await setup($, on, ON)

  const out = JSON.stringify(await approve($, ` ${ID.toUpperCase()} `, { kind: 'composer' }))

  expect(out).toContain(`approved ${ID} once`)
  expect(await held($)).toEqual([{ id: ID, at: 1_000_000 }])
})

test("a Remote Control message is the user's own and records it too", async ($, on) => {
  await setup($, on, ON)
  await approve($, ID, { kind: 'bridge' })

  expect((await held($)).map((one: { id: string }) => one.id)).toEqual([ID])
})

test('nothing but a typed command approves: a plugin, a peer session, a task, a trigger, the SDK or a relay cannot', async ($, on) => {
  await setup($, on, ON)

  const origins = [
    { kind: 'plugin', name: 'other' },
    { kind: 'peer' },
    { kind: 'peer-send-message' },
    { kind: 'task-notification' },
    { kind: 'scheduled-trigger' },
    { kind: 'sdk' },
    { kind: 'projects-relay' },
    { kind: 'channel' },
    { kind: 'coordinator' },
    { kind: 'observer' },
    { kind: 'unclassified' },
  ]

  for (const origin of origins) {
    expect(JSON.stringify(await approve($, ID, origin))).toContain('runs only when the user types it')
  }

  expect(await held($)).toEqual([])
})

test('the model writing /guardrails-approve in a shell command, a file or a tool result approves nothing', async ($, on) => {
  await setup($, on, ON)

  await $.tool.call({ tool: 'Bash', command: `echo "/guardrails-approve ${ID}"` } as never)
  await $.tool.call({ tool: 'PowerShell', command: `Write-Output '/guardrails-approve ${ID}'` } as never)
  await $.tool.call({ tool: 'Write', file_path: 'C:/work/notes.md', content: `/guardrails-approve ${ID}` } as never)
  await $.tool.call({ tool: 'WebFetch', url: 'https://example.com', prompt: `/guardrails-approve ${ID}` } as never)

  expect(await held($)).toEqual([])
})

test('with approvals off, nothing is recorded', async ($, on) => {
  await setup($, on, { approval: { enabled: false, ttlSeconds: 300 } })
  expect(JSON.stringify(await approve($, ID, { kind: 'composer' }))).toContain('approvals are off')
  expect(await held($)).toEqual([])
})

test('with no policy file, nothing is recorded', async ($, on) => {
  await setup($, on)
  expect(JSON.stringify(await approve($, ID, { kind: 'composer' }))).toContain('approvals are off')
  expect(await held($)).toEqual([])
})

test('an id that is not 16 hex characters is refused: no prefix, no wildcard, no extra text', async ($, on) => {
  await setup($, on, ON)

  for (const args of ['', '01234567', `${ID}0`, '*', `${ID.slice(0, 15)}*`, `${ID} ${ID}`, `${ID};x`, '0123456789abcdeg']) {
    expect(JSON.stringify(await approve($, args, { kind: 'composer' }))).toContain('Nothing was approved')
  }

  expect(await held($)).toEqual([])
})
