import { expect, test } from 'claude-code/testing'

// Dec 22 scan, second round, shared parser: command lines a shell reads one way and the parser read another. An object is what the
// terminal tool is given. true: the guard must let it run.
const CASES: readonly (readonly [string | { command: string; cwd?: string; tab_id?: string }, boolean])[] = [
  // A PowerShell object's AddArgument, AddParameter and AddParameters.
  ["$o='delete-role'; [powershell]::Create().AddCommand('aws').AddArgument('iam').AddArgument($o).AddArgument('--role-name').AddArgument('x').Invoke()", false],
  // A terminal's cwd with a curly quote, which PowerShell takes for a plain one.
  [{ cwd: 'C:\\repos\\it\u2019s', command: "a`ws iam delete-role --role-name 'x'" }, false],
  [{ cwd: 'C:\\repos\\a\u201db', command: 'a`ws iam delete-role --role-name "x"' }, false],
  [{ cwd: 'C:\\repos\\it\u2019s', command: "aws s3 ls 's3://b'" }, true],
  // cmd has no ' quote.
  ["cmd /c \"echo ' & aws iam delete-role --role-name prod & echo '\"", false],
  // PowerShell's "$( )" with quotes of its own.
  ["echo \"\\\" \"$(\"'\")\"; aws iam delete-role --role-name prod #'\"", false],
  // A # typed into a terminal, where zsh and cmd take it for a plain character.
  [{ command: 'true # ; aws iam delete-role --role-name x' }, false],
  [{ cwd: '/r', command: 'echo done # ; aws iam delete-role --role-name prod' }, false],
]

for (const tool of ['Bash', 'PowerShell', 'mcp__terminal__run_in_terminal']) {
  for (const [given, isAllowed] of CASES) {
    if ((typeof given === 'string') === (tool === 'mcp__terminal__run_in_terminal')) {
      continue
    }

    const input = typeof given === 'string' ? { command: given } : given

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, ...input }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
