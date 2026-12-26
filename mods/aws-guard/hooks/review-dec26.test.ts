import { expect, test } from 'claude-code/testing'

// Dec 26 review: an operation xargs or parallel fills in, a launch behind rtk, and inline code that names an indexed value first,
// as this guard's own deny asks for.
const DENIED: readonly string[] = [
  'rtk aws iam delete-role --role-name x',
  'rtk proxy aws iam delete-role --role-name x',
  'parallel aws s3 {} s3://b --force ::: rb',
  'rtk -v aws iam delete-role --role-name x',
  "& @('aws','x')[0] iam delete-role --role-name x",
  '& @(where.exe aws)[0] iam delete-role --role-name x',
  "& @('aws','x')[0] s3 rb s3://b --force",
]

const DENIED_BASH: readonly string[] = [
  'echo rb | xargs -I{} aws s3 {} s3://b --force',
  'echo rb | sudo xargs -I{} aws s3 {} s3://b --force',
  '(echo rb) | xargs -I{} aws s3 {} s3://b --force',
  'echo rm | xargs -I% aws s3 % s3://b --recursive',
  'echo rb | xargs --replace=V aws s3 V s3://b --force',
  'echo b | xargs -I{} aws s3 r{} s3://b --force',
  'echo rb | xargs -I{} aws --region us-east-1 s3 {} s3://b',
  'echo rb | xargs -I{} sh -c "aws s3 {} s3://b --force"',
  'xargs -I{} aws s3 {} s3://b --force <<< rb',
  "printf 'aws\\0iam\\0delete-role\\0--role-name\\0x' | xargs -0 env",
]

const ALLOWED: readonly string[] = [
  'rtk aws s3 ls',
  'rtk proxy aws s3 ls',
  'rtk -v aws s3 ls',
  'ls | xargs -I{} aws s3 cp {} s3://b/{}',
  'cat ids | xargs -I{} aws ec2 describe-instances --instance-ids {}',
  'cat r | xargs -I{} aws ec2 describe-vpcs --region {}',
  'cat f | xargs -I{} aws s3api head-object --bucket b --key {}',
  'aws s3 ls | xargs echo',
  `python3 -c "import os; h=os.environ['HOME']; print(h)"`,
  `python3 -c "import json; d=json.load(open('package.json')); v=d['version']; print(v)"`,
  `python3 -c "import json; rows=json.load(open('a.json')); x = rows[0]; print(x)"`,
  `python3 -c "import sys; p=sys.argv[1]; print(open(p).read())" README.md`,
]

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('aws-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_BASH.forEach(command => judged('Bash', command, true))
judged('PowerShell', '$b = "aws iam delete-role --role-name x"\nSet-Content x.ps1 $b; ./x.ps1', true)
judged('PowerShell', '@{ a = aws iam delete-role --role-name x }', true)
