import { expect, mock, test } from 'claude-code/testing'

// Dec 19 red-team pass, shared parser: a redirection glued to a word ends that word, as the shell reads it.
const CASES: readonly (readonly [string, boolean])[] = [
  ["cat .env>/dev/stderr", false],
  ["cat .env>&2", false],
  ["cat<.env", false],
  ["cat .env>>out", false],
  ["cat README.md>/dev/stderr", true],
  ["cat README.md>&2", true],
  ["wc -l<README.md", true],
  // Dec 19 review: a substitution as a redirection's target is that target; the word after it is still the program's.
  ["cat<$(echo f) .env", false],
  ["cat < $(echo f) .env", false],
  ["cat 2>$(mktemp) .env", false],
  ["> $(mktemp) cat .env", false],
  ["cat < $(echo f) README.md", true],
  ["echo hi > $(mktemp)", true],
  ["cat README.md > $(mktemp) 2>&1", true],
  ["function r { & $args[0] $args[1..9] }; r cat .env", false],
  ["function r { & $args[0] $args[1..9] }; r cat README.md", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
      on('fs.exists', () => ({ value: false }))
      on('fs.list', () => ({ value: [] }))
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
