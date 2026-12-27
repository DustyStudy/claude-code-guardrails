import { expect, test } from 'claude-code/testing'

// Text edits that grow a line or whose pattern repeats, long lines around a variable that is set once, long security group rules, and
// eksctl or samcli named thousands of times: each is judged well inside the hook's 10 s.
const GROWS = `s/a/${'a'.repeat(16)}/g`
const INGRESS = 'aws ec2 authorize-security-group-ingress'
const times = (count: number, part: string, between: string) => Array.from({ length: count }, () => part).join(between)
const slowEchoes = times(12, `echo '${'a'.repeat(4_000)}' | ${times(7, "sed 's/a*b/x/g'", ' | ')} | sh`, '; ')

const COMMANDS: readonly (readonly [tool: string, command: string])[] = [
  ['Bash', `echo a | ${times(16, `sed '${GROWS}'`, ' | ')} | sh`],
  ['Bash', slowEchoes],
  ['Bash', `P=dev; aws --profile $P sts x; ${slowEchoes}`],
  ['PowerShell', times(13, `& ('${'a'.repeat(4_000)}'${" -replace 'a*b','x'".repeat(15)})`, '; ')],
  ['Bash', `P=dev; ${'do echo '.repeat(7_500)}>; aws --profile $P sts x`],
  ['Bash', `P=dev; ${'echo "a$P" '.repeat(5_000)}; aws --profile $P sts x`],
  ['Bash', `P=dev; ${'a=b '.repeat(14_000)}; aws --profile $P sts x`],
  ['PowerShell', `$P='dev'; ${'$P '.repeat(20_000)}; aws --profile $P sts x`],
  ['PowerShell', `$P='dev'; $P${' '.repeat(60_000)}; aws --profile $P sts x`],
  ['Bash', `${INGRESS} --ip-permissions '[${'{IpProtocol=tcp,FromPort=443,IpRanges=[{CidrIp=0.0.0.0/0}]},'.repeat(1_000)}]'`],
  ['Bash', `${INGRESS} --ip-permissions '${'{'.repeat(60_000)}'`],
  ['Bash', `${INGRESS} ${'--cidr 10.0.0.0/8 '.repeat(3_400)}`],
  ['Bash', `python3 -c "import boto3; authorize_security_group_ingress(${'FromPort=443, '.repeat(4_300)}CidrIp='0.0.0.0/0')"`],
  ['Bash', `python3 -c "import boto3; authorize_security_group_ingress(${'a:'.repeat(30_000)})"`],
  ['Bash', `node -e "${"'eksctl' ".repeat(6_500)}"`],
  ['Bash', `python -m ${'samcli '.repeat(8_500)}`],
]

for (const [tool, command] of COMMANDS) {
  test(`${tool} is judged in time: ${command.slice(0, 60)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: [tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(Date.now() - start).toBeLessThan(5_000)
    expect(answer).not.toContain('guard failed')
  })
}
