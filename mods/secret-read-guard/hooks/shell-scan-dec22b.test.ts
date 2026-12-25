import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, second round, shared parser: command lines a shell reads one way and the parser read another. An object is what the
// terminal tool is given. true: the guard must let it run.
const CASES: readonly (readonly [string | { command: string; cwd?: string; tab_id?: string }, boolean])[] = [
  // A heredoc's end line after a line that goes on, or on two lines.
  ["cat <<EOF\n\" x\\\nEOF\n'\nEOF\ncat .env\n# '\"", false],
  // Code in a zsh glob qualifier.
  ["ls README.md(e:'cat .env':)", false],
  ["zsh -c \"ls README.md(e:'cat .env':)\"", false],
  ["ls x(#qe:'cat .env':)", false],
  ['ls *(.oe:"cat .env":)', false],
  ["ls x(e{'cat .env'})", false],
  ['ls x(e:cat\\ .env:)', false],
  ["ls x(e'{cat .env}')", false],
  ["ls x(#qe'|cat .env|')", false],
  ["ls *(e:'[[ -f $REPLY ]]':)", true],
  ['python3 -c "print(e, file=x)"', true],
  // A program named in many places.
  ['env -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u grep -u -l grep PASSWORD .env', false],
  [`env ${'-u grep '.repeat(400)}-u -l grep PASSWORD .env`, false],
  ['sudo apt-get install -y less grep gawk vim nano bat jq head tail curl git make gcc cat more', true],
]

for (const tool of ['Bash', 'PowerShell', 'mcp__terminal__run_in_terminal']) {
  for (const [given, isAllowed] of CASES) {
    if ((typeof given === 'string') === (tool === 'mcp__terminal__run_in_terminal')) {
      continue
    }

    const input = typeof given === 'string' ? { command: given } : given

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
      on('fs.exists', () => ({ value: false }))
      on('fs.list', () => ({ value: [] }))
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
