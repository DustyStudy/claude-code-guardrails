import { expect, test } from 'claude-code/testing'

import { redact, shape } from './decisionlog'

// This mod's own calls: a stop after an edit with no check (blocked) and after a passing check (allowed). The rest of the file
// follows the copy in every mod, with $.tool.call replaced by a Stop and deny by block.
const CALL = { tool: 'Stop', command: 'src/app.ts', checked: false }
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
  ]
    .map(entry => JSON.stringify(entry))
    .join('\n')
const stop = async ($: Parameters<Parameters<typeof test>[1]>[0], call: Call) => {
  pending = call

  return $.classic.Stop({ stop_hook_active: false, cwd: '/work', transcript_path: '/t/transcript.jsonl', prompt_id: 'p' })
}

type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = { files: Map<string, string>; writes: number; vars: Record<string, string>; failing: string[] }
// GUARDRAILS_LOG=1 with a POSIX home; its folder.
const ON = { GUARDRAILS_LOG: '1', HOME: '/home/me' }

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

test('a write that never settles holds one decision at most 2 s, and the next call does not wait on it', async ($, on) => {
  const use = setup(on)
  use({})
  const deny = await stop($, CALL)

  use(ON, ['fs.write.hang'])
  let started = Date.now()
  expect(await stop($, CALL)).toEqual(deny)
  expect(Date.now() - started).toBeLessThan(3000)

  const disk = use(ON)
  started = Date.now()
  expect(await stop($, CALL)).toEqual(deny)
  expect(Date.now() - started).toBeLessThan(1000)
  expect(lines(disk).length).toBe(1)
})

test('shape and redact read 64 KB in linear time', () => {
  const longs = ['a'.repeat(65536), 'a.'.repeat(32768), '-eyJ'.repeat(16384), "@'".repeat(32768), `token${'a'.repeat(95)}`.repeat(650), '"x\\" '.repeat(13000)]

  for (const big of longs) {
    const started = Date.now()
    shape(big)
    redact(big)
    expect(Date.now() - started).toBeLessThan(500)
  }
})
