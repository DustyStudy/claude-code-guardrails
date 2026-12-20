import { expect, mock, test } from 'claude-code/testing'

// The scan's own speed cases are in config-guard; this pins that the deprecated wrapper adds no delay to session start.
test('session start with a 256 KB settings file finishes quickly', async ($, on) => {
  const big = JSON.stringify({ permissions: { allow: Array.from({ length: 4_000 }, (_, at) => `Bash(echo ${'a'.repeat(50)}${at})`) } })
  mock.env(on, { USERPROFILE: '/home/me' })
  on('fs.read', (_, e) => {
    if (!e.path.replace(/\\/g, '/').endsWith('/repo/.claude/settings.json')) {
      throw new Error('ENOENT')
    }

    return { value: big }
  })
  on('fs.exists', () => ({ value: false }))
  on('ui.toast', () => ({ value: undefined }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  const began = Date.now()
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })
  expect(Date.now() - began).toBeLessThan(5_000)
})
