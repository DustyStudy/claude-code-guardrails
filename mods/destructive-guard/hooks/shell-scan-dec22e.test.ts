import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fifth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // An array over several lines.
  ["args=(\n  origin\n  main\n  --force\n)\ngit push \"${args[@]}\"", false],
  ["args=(\n  origin\n  feature/x\n)\ngit push \"${args[@]}\"", true],
  // printf -v with a newline, set -- over lines.
  ["set -- origin main \\\n  --force\ngit push \"$@\"", false],
  // What a substitution prints, run as a command.
  ["bash -c \"$(cat <<'EOF'\nrm -rf ~\nEOF\n)\"", false],
  ["eval \"$(cat <<'EOF'\ngit push --force origin main\nEOF\n)\"", false],
  ["git commit -m \"$(cat <<'EOF'\nStop git push --force origin main\nEOF\n)\"", true],
  // Arrays, further forms.
  ["files=(\n  a.ts\n  b.ts\n)\ngit add \"${files[@]}\" && git commit -m x", true],
  ["msg=\"first line\n\nrm -rf / is denied\"; git commit -m \"$msg\"", true],
  // A value edited as it is used.
  ["f=a.tar.gz; mkdir \"${f%%.*}\" && tar xf \"$f\" -C \"${f%%.*}\"", true],
  // Quoted parentheses in a $( ), further forms.
  ["echo \"$(echo \"'(\")\"; rm -rf ~; echo \"')\"", false],
  // Ordinary edits.
  ["branch=feature/a; git push origin \"${branch#feature/}\"", true],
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
