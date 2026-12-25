import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fourth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // A quoted > in a brace list.
  ["cat {/dev/null,'>'} .env", false],
  ["cat {/dev/null,\\>} .env", false],
  ["cat {/dev/null,\">\"} .env", false],
  ["cat '>' .env", false],
  ["cat {a,b}.txt > out.txt", true],
  ["cat {'<',/dev/null} .env", false],
  ["cat {/dev/null,2'>'} .env", false],
  // Words after a process substitution.
  ["grep x <(git log) README.md", true],
  ["cat < <(ls) .env", false],
  ["diff <(ls) .env", false],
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
