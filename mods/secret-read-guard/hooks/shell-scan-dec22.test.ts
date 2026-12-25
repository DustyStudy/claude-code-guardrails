import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, shared parser: command lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["X='\n' cat .env", false],
  ["IFS='\n' cat ~/.aws/credentials", false],
  ["<<<'a\nb' cat .env", false],
  ["X='\n' cat README.md", true],
  ["$h['k'] = cat .env", false],
  ['run() { echo x; "$@"; }; run cat .env', false],
  ['run() { echo x; "$@"; }; run cat README.md', true],
  ['# "\ncat <<E\\\nOF\n\'\nEOF\ncat .env\n# \'\nE\n# "', false],
  ['echo "$(: # )" \'\ncat .env)" \\\'', false],
  ['eval "$(echo cat .env)"', false],
  ['env cat "my notes.txt"', true],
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
