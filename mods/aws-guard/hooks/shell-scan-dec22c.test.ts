import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, third round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // A backslash before a CR LF.
  ['echo "\\"" \\\r\naws iam delete-role --role-name prod #"', false],
  // A here-string's opening line that ends in blanks.
  ["$x = @'                                                                                                                                                                                                                                                                                                            \nit's\n'@; aws iam delete-role --role-name prod #'", false],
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
