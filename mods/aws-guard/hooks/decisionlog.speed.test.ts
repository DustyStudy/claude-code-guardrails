import { expect, test } from 'claude-code/testing'

import { redact, shape } from './decisionlog'

// This mod's own calls; the rest of the file is the same in every mod.
const CALL = { tool: 'Bash', command: 'aws iam delete-role --role-name ci' } as const
const ALLOWED = { tool: 'Bash', command: 'aws sts get-caller-identity' } as const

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
  on('tool.call', { tool: [CALL.tool, ALLOWED.tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return (vars: Record<string, string>, failing: string[] = []): Disk => Object.assign(disk, { files: new Map(), writes: 0, vars, failing })
}
const lines = (disk: Disk) =>
  [...disk.files]
    .filter(([path]) => path.endsWith('.jsonl') && !path.endsWith('.1.jsonl'))
    .flatMap(([, text]) => text.split('\n').filter(Boolean))
    .map(line => JSON.parse(line) as Record<string, string>)

test('a write that never settles holds one decision at most 2 s, and the next call does not wait on it', async ($, on) => {
  const use = setup(on)
  use({})
  const deny = await $.tool.call(CALL as never)

  use(ON, ['fs.write.hang'])
  let started = Date.now()
  expect(await $.tool.call(CALL as never)).toEqual(deny)
  expect(Date.now() - started).toBeLessThan(3000)

  const disk = use(ON)
  started = Date.now()
  expect(await $.tool.call(CALL as never)).toEqual(deny)
  // It did not wait the 2 s a stuck write would cost.
  expect(Date.now() - started).toBeLessThan(1900)
  expect(lines(disk).length).toBe(1)
})

test('shape and redact read 64 KB in linear time', () => {
  const longs = ['a'.repeat(65536), 'a.'.repeat(32768), '-eyJ'.repeat(16384), "@'".repeat(32768), `token${'a'.repeat(95)}`.repeat(650), '"x\\" '.repeat(13000)]

  for (const big of longs) {
    const started = Date.now()
    shape(big)
    redact(big)
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})
