import { expect, test } from 'claude-code/testing'

// Codex review: a long blank run after an assignment is read in linear time.
test('a long blank run after an assignment is read at once', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repo' }))
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: 'main.tf', content: `locals { x = ${' '.repeat(100_000)}x }` } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})

test('a long run of 0: is read at once', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repo' }))
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: 'main.tf', content: `locals {\n  x = "${'0:'.repeat(40_000)}"\n}\n` } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})
