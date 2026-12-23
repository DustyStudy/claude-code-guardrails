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

// A definition's files are read once each and up to a total size, so a guard's hook stays within its time limit.
const SPELLINGS = Array.from({ length: 16 }, (_, n) => `file://${'./'.repeat(n)}a.json`).join(' ')
const MANY_FILES = Array.from({ length: 60 }, (_, n) => `file://${n}.json`).join(' ')

for (const [name, files, text] of [
  ['one 4 MB file under 16 spellings', SPELLINGS, `{"Resource":"arn:aws:states:::aws-sdk:s3:putObject",${'a: '.repeat(1_330_000)}`],
  ['60 files of 4 MB', MANY_FILES, ' '.repeat(4_000_000)],
  ['one file near the limit', 'file://a.json', 'aws 1 '.repeat(160_000)],
] as const) {
  test(`a state machine from ${name} is judged quickly`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.read', () => ({ value: text }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command: `aws stepfunctions create-state-machine --name s --definition ${files}` })
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

// The hashtable and value readers of the cmdlets stay linear.
for (const [name, command] of [
  ['many commands keys', `Send-SSMCommand -Parameter @{${"commands='a".repeat(5_000)}`],
  ['a long list value', `Send-SSMCommand -P ${"'a', ".repeat(12_000)}`],
  ['many assignments', `Send-SSMCommand -P $a;${'$a="b'.repeat(12_000)}`],
  ['many module lists', `& $x; ${'gcm -Module a, '.repeat(4_000)}`],
] as const) {
  test(`${name} near 64 KB are judged quickly`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call({ tool: 'PowerShell', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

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

// A set-up script that calls its own function, with a shift in it, many times.
test('a script of many calls of its own function is judged quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const step = 'step(){ name=$1; ip=$2; alias=$3; port=$4; shift 4\n  docker rm -f $name >/dev/null 2>&1 || true\n  if [ "$MODE" = aws ]; then net="-p $BIND:$port:8443"; else net="--network back --ip $ip --network-alias $alias"; fi\n  docker run -d --name $name $net --read-only --cap-drop ALL -v "$KIT/helpers:/helpers:ro" -e STUB=$name --entrypoint python "$IMAGE" "$@" >/dev/null; }\n'
  const calls = Array.from({ length: 12 }, (_, n) => `step svc-${n} 172.29.0.${n} svc${n}.internal $PORT_${n} /helpers/stub.py /pki/${n}.crt /pki/${n}.key`)
  const command = `set -euo pipefail\n. "$(dirname "$0")/env.sh"\nif [ "$MODE" = aws ]; then\n  [ -n "$BIND" ] || { echo "set BIND" >&2; exit 1; }\nfi\n${step}${calls.join('\n')}`
  const started = Date.now()

  await $.tool.call({ tool: 'Bash', command })
  expect(Date.now() - started).toBeLessThan(5_000)
})
