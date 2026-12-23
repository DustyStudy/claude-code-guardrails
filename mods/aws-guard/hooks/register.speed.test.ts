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

// The Dec 22 patterns stay linear too: SDK arguments, uv run, an assignment's target, and an awscurl package name.
for (const [name, command] of [
  ['SDK arguments', `python -c "import boto3; put_object(${"A='a', ".repeat(8_000)})"`],
  ['a long SDK name', `python -c "import boto3; put_object(${'a'.repeat(60_000)})"`],
  ['many uv words', `echo boto3 ${'uv '.repeat(20_000)}`],
  ['many open targets', '$a[;'.repeat(15_000)],
  ['many quoted targets', '$a,"$b'.repeat(10_000)],
  ['many flags before a variable', `aws s3 rm s3://b/ ${'--quiet $R '.repeat(5_000)}`],
  ['a long module flag', `uvx -${'m'.repeat(60_000)}`],
  ['a long run of dashes', `echo ${'-'.repeat(60_000)}`],
  ['one lookup many times', `& $x; ${'gcm a '.repeat(10_000)}`],
  ['many blanks in code', `python -c "aws ${' '.repeat(60_000)}"`],
  ['many signed pairs', `curl --aws-sigv4 x ${'-u "$K:$S" '.repeat(5_000)}`],
  ['many cmdlet parameters', `New-SSMAssociation ${Array.from({ length: 5_000 }, (_, i) => `-N $a${i}`).join(' ')}`],
  ['many pager names', "X_PAGER='".repeat(6_000)],
] as const) {
  test(`${name} near 64 KB are read quickly`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call({ tool: 'PowerShell', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

// A python call with many short flags before a shell-filled word is read in linear time (CodeQL flagged backtracking).
test('python with many -w flags is read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const started = Date.now()
  await $.tool.call({ tool: 'Bash', command: `python${' -w -'.repeat(5_000)}!` })
  expect(Date.now() - started).toBeLessThan(5_000)
})

// A status' long run of blanks and zeros, a long path handed to a file tool, and many service and operation pairs beside a long input.
for (const [name, input] of [
  ['a long status', { tool: 'PowerShell', command: `Update-SHUBFindingsBatchV2 -StatusId ${'0 '.repeat(30_000)}` }],
  ['many statuses', { tool: 'PowerShell', command: `Update-SHUBFindingsBatchV2 ${'-StatusId 0 '.repeat(5_000)}` }],
  ['a long path', { tool: 'mcp__files__write', path: `${'. '.repeat(30_000)}/${'alias'.repeat(12_000)}` }],
  ['a deep path', { tool: 'mcp__files__write', path: `${'a. ./'.repeat(12_000)}alias` }],
  ['many operations', { tool: 'mcp__aws__call_api', service: 's3', calls: Array.from({ length: 60 }, (_, n) => ({ operation: `PutObjectAcl${'_'.repeat(n)}` })), body: "A='a', ".repeat(8_000) }],
] as const) {
  test(`${name} near 64 KB is judged quickly`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call(input as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
