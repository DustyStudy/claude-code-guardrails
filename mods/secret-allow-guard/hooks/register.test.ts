import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Fake value built at run time, so no fixture reads as a real key to a scanner.
const AWS = `AKIA${'X'.repeat(16)}`

// A session start with `files` on disk; returns every toast. The scan's own cases are tested in config-guard.
const start = async ($: EngineInterface, on: On, files: Record<string, string>): Promise<string[]> => {
  const toasts: string[] = []
  mock.env(on, { USERPROFILE: '/home/me' })
  const find = (path: string) => Object.keys(files).find(one => path.replace(/\\/g, '/').endsWith(one))
  on('fs.read', (_, e) => {
    const name = find(e.path)
    if (name === undefined) {
      throw new Error('ENOENT')
    }

    return { value: files[name] }
  })
  on('fs.exists', (_, e) => ({ value: find(e.path) !== undefined }))
  on('process.run', () => ({ value: { exitCode: 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })

  return toasts
}

test('says it is deprecated at every session start', async ($, on) => {
  const toasts = await start($, on, {})
  expect(toasts.length).toBe(1)
  expect(toasts[0]).toMatch(/this mod is deprecated: config-guard now runs its settings-secret scan/)
})

test('still warns of a literal secret until it is removed', async ($, on) => {
  const toasts = (await start($, on, { '/repo/.claude/settings.json': JSON.stringify({ permissions: { allow: [`Bash(echo ${AWS})`] } }) })).join('\n')
  expect(toasts).toMatch(/settings\.json: 1 entry looks like a literal secret/)
  expect(toasts).toMatch(/is deprecated/)
})
