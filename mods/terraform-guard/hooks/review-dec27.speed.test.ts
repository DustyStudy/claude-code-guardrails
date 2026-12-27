import { expect, test } from 'claude-code/testing'

// Long lines of what review-dec27 reads: the hook's budget is 10 seconds.
const LINES = [
  `yes | ${'pulumi '.repeat(9_000)}destroy`,
  'yes | cdk destroy; '.repeat(3_300),
  'pulumi preview; '.repeat(4_000),
  `yes | ${'p"'.repeat(30_000)}`,
  `yes | pulumi ${'$V '.repeat(20_000)}`,
  `expect -c '${'spawn cdk '.repeat(6_000)}'`,
  `${'yes | '.repeat(10_000)}pulumi destroy`,
  `yes | pulumi ${'-s $V '.repeat(10_000)}up`,
  `yes | pulumi ${'--help '.repeat(9_000)}up`,
  `python3 -c "${'cdk '.repeat(15_000)}"`,
  `python3 -c "${'system(cdk '.repeat(5_500)}"`,
  `${'node a cdk; '.repeat(5_000)}cdk destroy`,
  `${'cdk destroy < /dev/null; '.repeat(2_500)}`,
]

for (const line of LINES) {
  test(`judged in time: ${line.slice(0, 40)}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command: line.slice(0, 64_000) }))
    expect(answer).not.toContain('guard failed')
    expect(Date.now() - start).toBeLessThan(5_000)
  })
}
