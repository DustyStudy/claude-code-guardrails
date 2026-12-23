import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fifth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Arrays, further forms.
  ["files=(\n  README.md\n  package.json\n)\ncat \"${files[@]}\"", true],
  // What a substitution prints, further forms.
  ["git commit -m \"$(cat <<'EOF'\nfix: cat .env is denied\n\nBody (with parens) and it's fine\nEOF\n)\"", true],
  ["bash x.sh; git commit -m \"$(cat <<'EOF'\nfix: a\n\nBody\nEOF\n)\"", true],
  ["eval \"$(cat <<'EOF'\ncat .env\nEOF\n)\"", false],
  ["sh -c \"$(cat <<EOF\ncat .env\nEOF\n)\"", false],
  // Quoted parentheses in a $( ), further forms.
  ["echo \"$(jq '.a | keys[] | select(. != \"(x)\")' package.json)\"", true],
  // Input that names the program, further forms.
  ["ls src/*.ts | parallel wc -l", true],
  // A shell's script, further forms.
  ["ssh host '{cat,.env}'", false],
  ["bash -c -- '{cat,.env}'", false],
  // Wildcards, further forms.
  ["find . -name '*.ts' -exec grep -l foo {} +", true],
  // Callbacks, further forms.
  ["mapfile -t x < <(git diff --name-only); printf '%s\\n' \"${x[@]}\"", true],
  // Ordinary edits.
  ["f=src/a.ts; cat \"${f%.ts}.test.ts\"", true],
  ["f=src/a.ts; cat \"${f/src/lib}\"", true],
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
