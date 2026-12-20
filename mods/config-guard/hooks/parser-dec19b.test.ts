import { expect, test } from 'claude-code/testing'

// Dec 19 red-team pass: a backtick substitution inside double quotes runs its command, and a redirection glued to a word ends that word.
const CASES: readonly (readonly [string, boolean])[] = [
  ["echo \"`tee ~/.bashrc`\"", false],
  ["echo \"${x:-`sed -i s/a/b/ ~/.claude/settings.json`}\"", false],
  ["echo \"$(tee ~/.bashrc)\"", false],
  ["echo hi | tee ~/.bashrc>/dev/null", false],
  ["echo \"`date`\"", true],
  ["echo \"`git rev-parse HEAD`\" | cat", true],
  ["cat ~/.bashrc", true],
  ["ls>/dev/null", true],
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
