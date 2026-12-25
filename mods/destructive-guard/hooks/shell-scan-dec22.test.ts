import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser: command lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["M='a\nb' rm -rf ~", false],
  ["M='a\nb' git push --force origin main", false],
  ["M='a\nb' git push origin feature", true],
  ['run() { echo "+ $*"; "$@"; }; run git push --force origin main', false],
  ['run() { echo "+ $*"; "$@"; }; run git status', true],
  ['[string] $x = git push --force origin main', false],
  ['echo "$(: # )" \'\nrm -rf ~)" \\\'', false],
  [': `: # `; rm -rf ~', false],
  ['iex "cd sub`ngit push --force origin main"', false],
  ['rm -rf ./build/{1..3}', true],
  ['sudo rm -rf "./my build"', true],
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
