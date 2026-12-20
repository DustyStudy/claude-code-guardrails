import { expect, test } from 'claude-code/testing'

// Reading inline code for aws calls stays linear: each of these near-64 KB commands is read in quickly.
test('inline code near 64 KB is read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  for (const code of ["aws ',".repeat(10_000), 'x.main( '.repeat(7_000), 'python -c x | '.repeat(4_500), '[Amazon.S3 aws -'.repeat(3_900)]) {
    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command: `python -c "${code}"` })
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})

// A python call with many short flags before a shell-filled word is read in linear time (CodeQL flagged backtracking).
test('python with many -w flags is read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const started = Date.now()
  await $.tool.call({ tool: 'Bash', command: `python${' -w -'.repeat(5_000)}!` })
  expect(Date.now() - started).toBeLessThan(5_000)
})
