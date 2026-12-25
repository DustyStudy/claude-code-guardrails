import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fourth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // set without --.
  ["set git reset --hard HEAD~3; \"$@\"", false],
  // An extended pattern in the program word.
  ["shopt -s extglob; rm -f build/!(keep).txt", true],
  ["shopt -s extglob; rm -f @(a|b).log", true],
  // Words after a process substitution.
  ["comm -13 <(sort a) <(sort b) | head", true],
  // A quoted > in a brace list.
  ["echo {a,'b c'} > out.txt", true],
  ["rm -rf {/tmp/x,'>'} ~", false],
  ["rm -rf {x,\\>} ~", false],
  // A $$ before a ( in "...", which dash reads as a number.
  ["echo \"pid $$\"; echo \"$$(date)\"; kill -0 $$", true],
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
