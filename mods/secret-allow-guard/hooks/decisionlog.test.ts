import type { EngineInterface, On } from 'claude-code'
import { expect, test } from 'claude-code/testing'

import { redact } from './decisionlog'

// Built at run time, so no fixture reads as a real key to a scanner.
const GITHUB = `${'ghp'}_${'a1'.repeat(18)}`
const LOCAL = '/repo/.claude/settings.local.json'
const SETTINGS = JSON.stringify({ permissions: { allow: ['Bash(ls)', `Bash(GH_TOKEN=${GITHUB} gh pr list)`] } })

type Disk = { files: Map<string, string>; toasts: string[] }

// A session start with a secret in the local settings, git saying whether the file is tracked (0) or not (1), and the log's
// variables; the disk keeps what the decision log writes.
const start = async ($: EngineInterface, on: On, vars: Record<string, string>, tracked: number, failing = false): Promise<Disk> => {
  const disk: Disk = { files: new Map([[LOCAL, SETTINGS]]), toasts: [] }
  const key = (path: string) => path.replace(/\\/g, '/')
  const find = (path: string) => [...disk.files.keys()].find(one => key(path).endsWith(one))

  on('env.get', (_, e) => ({ value: { USERPROFILE: '/home/me', ...vars }[e.name] }))
  on('session.id', () => ({ value: 'test-session' }))
  on('fs.read', (_, e) => {
    const name = /plugin\.json$/.test(key(e.path)) ? undefined : find(e.path)

    return /plugin\.json$/.test(key(e.path)) ? { value: '{"version":"1.2.3"}' } : name === undefined ? { deny: 'ENOENT' } : { value: disk.files.get(name) }
  })
  on('fs.exists', (_, e) => ({ value: find(e.path) !== undefined }))
  on('fs.list', () => ({ value: [] }))
  on('fs.remove', () => ({ value: undefined }))
  on('fs.write', (_, e) => {
    if (failing) {
      return { deny: 'EACCES' }
    }

    disk.files.set(key(e.path), e.text)

    return { value: undefined }
  })
  on('process.run', (_, e) => ({
    value: { exitCode: e.argv[3] === 'ls-files' ? tracked : 1, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false },
  }))
  on('ui.toast', (_, e) => {
    disk.toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })

  return disk
}
const lines = (disk: Disk) =>
  [...disk.files]
    .filter(([path]) => path.endsWith('.jsonl'))
    .flatMap(([, text]) => text.split('\n').filter(Boolean))
    .map(line => JSON.parse(line) as Record<string, string>)

test('with GUARDRAILS_LOG unset nothing is written', async ($, on) => {
  const disk = await start($, on, {}, 0)

  expect(disk.toasts.join('')).toContain('literal secret')
  expect(lines(disk)).toEqual([])
})

test('each warning writes a line with its rule, and never the secret', async ($, on) => {
  const disk = await start($, on, { GUARDRAILS_LOG: '1' }, 0)
  const text = [...disk.files].filter(([path]) => path.endsWith('.jsonl')).map(([, one]) => one).join('\n')

  expect(lines(disk).map(line => [line.mod, line.version, line.tool, line.decision, line.rule])).toEqual([
    ['secret-allow-guard', '1.2.3', 'session.start', 'warn', 'literal-secret'],
    ['secret-allow-guard', '1.2.3', 'session.start', 'warn', 'local-settings-tracked'],
  ])
  expect(text).not.toContain(GITHUB)
  expect(text).not.toContain('a1a1a1a1')
})

// The toast with logging off; each test sets the engine up once, so the three runs are three tests.
const TOAST = /^secret-allow-guard: \/repo\/\.claude\/settings\.local\.json: 1 entry looks like a literal secret .*; \.claude\/settings\.local\.json is not git-ignored: add it to \.gitignore\.$/

test('the toast with logging off', async ($, on) => {
  const off = await start($, on, {}, 1)

  expect(off.toasts.length).toBe(1)
  expect(off.toasts[0]).toMatch(TOAST)
})

test('the toast is the same with logging on', async ($, on) => {
  const logged = await start($, on, { GUARDRAILS_LOG: '1' }, 1)

  expect(logged.toasts.length).toBe(1)
  expect(logged.toasts[0]).toMatch(TOAST)
  expect(lines(logged).map(line => line.rule)).toEqual(['literal-secret', 'local-settings-unignored'])
})

test('the toast is the same when the log cannot be written', async ($, on) => {
  const failed = await start($, on, { GUARDRAILS_LOG: '1', GUARDRAILS_LOG_VERBOSE: '1' }, 1, true)

  expect(failed.toasts.length).toBe(1)
  expect(failed.toasts[0]).toMatch(TOAST)
  expect(lines(failed)).toEqual([])
})

test('a reason that quotes a denied endpoint or flag keeps no query value and no secret-named setting', () => {
  // A reason that quotes a denied endpoint or flag keeps no query value and no secret-named setting.
  expect(redact(`gh api --method POST https://other.example/upload?${'tok'}en=hunter2&n=1 denied`)).toBe(
    'gh api --method POST https://other.example/upload?token=[redacted]&n=[redacted] denied',
  )
  expect(redact(`mysql --pass${'word'}=hunter2 -h db`)).toBe('mysql --password=[redacted] -h db')
  expect(redact('-auto-approve is not allowed on destroy, see main.tf')).toBe('-auto-approve is not allowed on destroy, see main.tf')
})
