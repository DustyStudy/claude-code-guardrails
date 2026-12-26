import { expect, test } from 'claude-code/testing'

// Dec 25 parser review: lines real bash or PowerShell runs whole that the shared parser read cut short. Without a tool: Bash.
const DENIED: readonly (readonly [string, string?])[] = [
  // bash: a lone brace among a command's words is text, and the words after it are still the command's.
  ['aws --profile a} iam delete-role --role-name x'],
  ['aws --profile } iam delete-role --role-name x'],
  ['aws --profile } --region } iam delete-role --role-name x'],
  // Text the line decodes, or a pipe gives, for a shell.
  [`eval "$(base64 -d <<< ${btoa('aws iam delete-role --role-name x')})"`],
  [`eval "$(echo 'aws iam delete-role --role-name x' | cat)"`],
  [`iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa('aws iam delete-role --role-name x')}')))`, 'PowerShell'],
  [`eval "$(true; echo 'aws iam delete-role --role-name x')"`],
  [`bash -c "set -e; $(echo 'aws iam delete-role --role-name x' | cat)"`],
  [`$(echo 'aws iam delete-role --role-name x' | cat)`],
  [`$(base64 -d <<< ${btoa('aws iam delete-role --role-name x')})`],
  [`eval "$(base64 -d <<EOF\n${(btoa('aws iam delete-role --role-name a-role-with-a-name-long-enough-to-wrap-its-base64-text').match(/.{1,76}/g) ?? []).join('\n')}\nEOF\n)"`],
  [`python3 -c "import os,base64; os.system(base64.b64decode('${btoa('aws iam delete-role --role-name x')}').decode())"`],
  [`& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa('aws iam delete-role --role-name x')}'))))`, 'PowerShell'],
  ["aws s3 rm 'it''s'--recursive", 'PowerShell'],
  ['aws s3 rm $x.Path--recursive', 'PowerShell'],
  // PowerShell: a \\ among the arguments of a call in ( ).
  ['@( aws --profile \\ iam delete-role --role-name x )', 'PowerShell'],
  ['aws --profile { iam delete-role --role-name x'],
  ['aws s3 rm s3://bucket/a} --recursive'],
  ['function f { aws --profile {a iam delete-role --role-name x; }; f'],
  // PowerShell: an argument that starts with a quoted string ends at its closing quote.
  [`aws "iam"'delete-role' --role-name x`, 'PowerShell'],
  [`aws "--profile"'x'"iam"delete-role --role-name x`, 'PowerShell'],
  ['aws s3 rm "s3://bucket/a"--recursive', 'PowerShell'],
  // PowerShell: a call in ( ) after a comment with a quote in it.
  ["@( <# it's #> aws iam delete-role --role-name x )", 'PowerShell'],
]

const ALLOWED: readonly string[] = [
  'aws ec2 describe-instances --query Reservations[].Instances[].{Id:InstanceId,Az:Placement.AvailabilityZone} --output table',
  'aws iam list-roles --query "Roles[].{n:RoleName}"',
  'aws s3 cp dist/ s3://"$bucket"-site/ --recursive',
  'aws s3 cp "$f"-old s3://b/x',
  "aws s3 rm 's3://b/it''s'",
  'aws s3 rm $x.Path',
  `eval "$(aws configure export-credentials --format env; echo)"`,
  `v=$(echo 'aws iam delete-role --role-name x' | cat); echo "$v"`,
  'aws s3 ls (Get-Content b.txt)',
  'Write-Host ("x" + (aws s3 ls))',
  'if ($?) { aws s3 ls } else { Write-Host no }',
]

for (const [command, tool = 'Bash'] of DENIED) {
  test(`${tool} is denied: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun ? 'it ran' : answer).toContain('aws-guard: ')
    expect(answer).not.toContain('guard failed')
  })
}

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of ALLOWED) {
    test(`${tool} runs: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))

      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true
        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun ? '' : answer).toBe('')
    })
  }
}
