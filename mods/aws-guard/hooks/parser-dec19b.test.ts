import { expect, test } from 'claude-code/testing'

// Dec 19 red-team pass, shared parser: a redirection glued to a word ends that word, as the shell reads it. Also PowerShell's $args[N] and env -S with words after its string.
const CASES: readonly (readonly [string, boolean])[] = [
  // A < or > with no blank before it.
  ["aws iam delete-role>out", false],
  ["aws iam delete-role --role-name x>out", false],
  ["aws s3 rb>/dev/null s3://b", false],
  ["aws iam delete-role>>log --role-name x", false],
  ["aws iam delete-role</dev/null", false],
  ["aws iam delete-role>&2", false],
  ["aws iam delete-role --role-name x 2>&1", false],
  ["aws iam delete-role --role-name x &>out", false],
  ["aws iam delete-role --role-name x >|out", false],
  ["aws iam delete-role --role-name x 2>$null", false],
  ["aws iam delete-role<<<x", false],
  ["aws iam list-roles>out", true],
  ["aws s3 ls>/dev/null s3://b", true],
  ["aws iam get-role --role-name x>>log 2>&1", true],
  ["aws sts get-caller-identity 2>$null", true],
  ["aws s3 ls &>out", true],
  ["echo 'aws iam delete-role>out'", true],
  ["diff <(aws iam list-roles) <(aws iam list-users)", true],
  ["cat<<EOF\nhello\nEOF", true],
  // Dec 19 review: a substitution or PowerShell ( ) as a redirection's target leaves the word after it the program's.
  ["aws iam delete-role < $(echo f) --role-name x", false],
  ["aws iam < (echo) delete-role --role-name x", false],
  ["aws iam list-roles > $(mktemp)", true],
  // A function that forwards its arguments by index or slice.
  ["function r { & $args[0] $args[1..9] }; r aws iam delete-role --role-name x", false],
  ["function r { & $args[0] @args }; r aws iam delete-role --role-name x", false],
  ["r() { \"$1\" \"${@:2}\"; }; r aws iam delete-role --role-name x", false],
  ["function r { & $args[0] $args[1..9] }; r aws iam list-roles", true],
  // env -S: the words after the split string go on its command line.
  ["env -S 'AWS_PAGER= aws' iam delete-role --role-name x", false],
  ["env -S 'aws iam' delete-role --role-name x", false],
  ["env -S'aws iam' delete-role --role-name x", false],
  ["env --split-string='aws iam' delete-role --role-name x", false],
  ["env -S 'AWS_PAGER= aws' s3 ls", true],
  ["env -S 'aws iam' list-roles", true],
  // Dec 19 review: the string glued to -S, a shortened --split-string, env's options or a \\c or # end inside the string.
  ["env -Saws iam delete-role --role-name x", false],
  ["env -S'aws' iam delete-role --role-name x", false],
  ["env --split 'aws iam' delete-role --role-name x", false],
  ["env --s='aws iam' delete-role --role-name x", false],
  ["env -S '-i aws iam' delete-role --role-name x", false],
  ["env -S '-u X aws iam' delete-role --role-name x", false],
  ["env --split-string=\"-i aws iam\" delete-role --role-name x", false],
  ["env -S 'aws\\tiam' delete-role --role-name x", false],
  ["env -S 'aws iam # c' delete-role --role-name x", false],
  ["env -S 'aws iam\\c' delete-role --role-name x", false],
  ["sudo -S env -S 'aws iam # c' delete-role --role-name x", false],
  ["echo pw | sudo -S aws iam delete-role --role-name x", false],
  ["echo pw | sudo -S aws s3 ls", true],
  ["sudo -S env -S 'aws s3' ls", true],
  ["env -S 'aws iam list-roles # delete-role'", true],
  ["sort -S '1 G' f", true],
  ["ls -S 'my dir' x", true],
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
