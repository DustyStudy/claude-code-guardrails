import { expect, test } from 'claude-code/testing'

// Dec 24: in PowerShell ${global:+--dryrun} is a variable, which may hold the whole operation.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ...['global:+', 'script:+', 'local:+', 'private:+', 'env:+', 'R:+', 'R+'].map(name => '${' + name + '--dryrun}').flatMap(name => [
    [name + " = 's3','rm','s3://b','--recursive'; aws " + name, false, 'PowerShell'] as const,
    [name + " = 'terminate-instances','--instance-ids','i-1'; aws ec2 " + name, false, 'PowerShell'] as const,
    [name + " = 'delete-role'; aws iam " + name + ' --role-name x', false, 'PowerShell'] as const,
    [name + " = 'aws'; & " + name + ' s3 rm s3://b --recursive', false, 'PowerShell'] as const,
    ['aws s3 rm s3://b/k; aws ' + name, false] as const,
  ]),
  ['aws s3 rm ${R:+--dryrun} s3://b/k', true],
  ['aws s3 rm "s3://$B/k" --profile dev ${R:+--dryrun}', true],
  ['aws --profile dev s3 rm s3://b/k ${R:+--dryrun} && echo done', true],
  ['for k in a b; do aws s3 rm "s3://b/$k" ${R:+--dryrun}; done', true],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
