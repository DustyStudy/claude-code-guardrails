import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fifth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // PowerShell's leading keywords and targets.
  ["function Remove-Role { return aws iam delete-role --role-name x }; Remove-Role", false],
  ["return Remove-IAMRole -RoleName admin -Force", false],
  ["$h['k'] = aws iam delete-role --role-name x", false],
  ["[string[]]$x = aws iam delete-role --role-name x", false],
  ["$a, $b = aws iam delete-role --role-name x", false],
  ["cmd /c \"@aws organizations leave-organization\"", false],
  ["cmd /c \"if exist x aws organizations leave-organization\"", false],
  ["foreach ($x in aws iam delete-role --role-name x) {}", false],
  ["foreach ($x in (aws iam delete-role --role-name x)) {}", false],
  ["switch (aws iam delete-role --role-name x) { default {} }", false],
  ["trap { return aws iam delete-role --role-name x }", false],
  ["foreach ($x in aws s3 ls) { echo $x }", true],
  ["foreach ($x in 1..3) { aws s3 ls }", true],
  ["for x in aws az; do echo $x; done", true],
  ["return aws s3 ls", true],
  // A wildcard program after an option.
  ["env -i /usr/bin/a?s iam delete-role --role-name x", false],
  ["env A=1 /usr/bin/a?s iam delete-role --role-name x", false],
  // A joined line in a joined line.
  ["eval \"eval 'aws iam'\" 'delete-role --role-name x'", false],
  ["ssh a \"ssh b 'aws iam'\" 'delete-role --role-name x'", false],
  ["eval \"eval \\\"eval 'aws iam'\\\"\" 'delete-role --role-name x'", false],
  ["eval \"eval 'aws s3'\" 'ls s3://x'", true],
  ["ssh a \"ssh b 'aws sts'\" 'get-caller-identity'", true],
  // Arrays, further forms.
  ["a=(\n  iam\n  delete-role\n  --role-name x\n)\naws \"${a[@]}\"", false],
  ["a[0]=iam; a[1]=delete-role; aws \"${a[@]}\" --role-name x", false],
  // Input that names the program, further forms.
  ["echo iam delete-role | xargs aws", false],
  // Joined lines, further forms.
  ["ssh a \"ssh b \\\"aws iam\\\"\" \"'delete-role' --role-name x\"", false],
  ["watch \"watch 'aws iam'\" 'delete-role --role-name x'", false],
  // Ordinary edits.
  ["REGION=us-east-1; aws s3 ls --region \"${REGION//_/-}\"", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
}
