import { expect, test } from 'claude-code/testing'

// Long lines of what review-dec27 reads, a sed's arguments: the hook's budget is 10 seconds.
const LINES = [
  `V=1; ${'sed "s/^ARG V=.*/ARG V=$V/" f; '.repeat(2_000)}`,
  `V=1; ${'sed "s/^V=.*/V=1/ '.repeat(3_000)}`,
  `V=1; ${'sed '.repeat(15_000)}`,
  `V=1; sed "${'s/^V='.repeat(12_000)}" f`,
  `V=1; sed ${"'\"".repeat(30_000)}`,
  `V=1; ${'s=V='.repeat(15_000)}`,
]

for (const line of LINES) {
  test(`judged in time: ${line.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command: line.slice(0, 64_000) }))
    expect(answer).not.toContain('guard failed')
    expect(Date.now() - start).toBeLessThan(5_000)
  })
}
