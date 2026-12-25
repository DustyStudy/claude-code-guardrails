import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fourth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Words after a process substitution.
  ["echo \\\"; aws iam 2> >(cat; cat) delete-role --role-name x; echo \\\"", false],
  ["aws iam 2> >(tee log) delete-role --role-name x", false],
  ["aws s3 ls 2> >(grep -v warn >&2) | head", true],
  ["aws iam 2> >(cat) \\\n  delete-role --role-name x", false],
  ["aws iam 2> >(cat > >(cat)) delete-role --role-name x", false],
  ["aws iam 2> >(echo ')' ; cat) delete-role --role-name x", false],
  // A redirection to a named descriptor.
  ["aws iam {v}>/dev/null delete-role --role-name prod", false],
  ["aws {v}>/dev/null iam delete-role --role-name prod", false],
  ["aws iam {v}> /dev/null delete-role --role-name prod", false],
  ["aws iam {v}<&- delete-role --role-name prod", false],
  ["echo \\\"; aws iam {v}>/dev/null delete-role --role-name prod #\"", false],
  ["aws iam {a[1]}>/dev/null delete-role --role-name x", false],
  // set without --.
  ["aws configure set region us-east-1", true],
  // A command in PowerShell's ( ) after a string that ends in a backslash.
  ["Set-Location 'C:\\a'; $x = \"C:\\\"; Write-Host (aws iam delete-role --role-name x) \"b\"", false],
  // Blanks that split no word in bash.
  ["aws\u2003iam delete-role --role-name x", false],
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
