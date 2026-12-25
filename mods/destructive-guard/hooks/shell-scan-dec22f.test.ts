import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, sixth round: text kept in a variable that the line runs. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["foreach ($r in git push --force origin main) { $r }", false],
  ["while IFS= read -r c; do eval \"$c\"; done <<'EOF'\nrm -rf ~\nEOF", false],
  ["read -r c <<'E'\nrm -rf ~\nE\neval \"$c\"", false],
  ["x=$(cat <<'E'\nrm -rf ~\nE\n)\neval \"$x\"", false],
  ["mapfile -t a <<< $'git\\nreset\\n--hard'; \"${a[@]}\"", false],
  ["a=$'git\\nreset\\n--hard'; $a", false],
  ["IFS=, read -ra a <<< git,reset,--hard; \"${a[@]}\"", false],
  ["mapfile -td, a <<< git,reset,--hard,; \"${a[@]}\"", false],
  ["trap 'eval \"$c\"' EXIT; eval \"mapfile -t c <<< 'rm -rf ~'\"", false],
  // Ordinary loops, lists and messages.
  ["while IFS= read -r f; do git add \"$f\"; done <<'EOF'\nsrc/a.ts\nsrc/b.ts\nEOF\ngit commit -F - <<'EOF'\nfix: do not run rm -rf / here\n\nrm -rf / is denied\nEOF", true],
  ["while read -r d; do timeout 60 npm --prefix \"$d\" test; done <<'EOF'\npackages/a\npackages/b\nEOF", true],
  ["IFS=',' read -ra parts <<< \"a,b,c\"; for p in \"${parts[@]}\"; do echo \"$p\"; done", true],
  ["script=$'rm -f out.log\\ngrep -r foo src'; bash -c \"$script\"", true],
  ["trap 'rm -f \"$tmp\"' EXIT; tmp=$(mktemp); while read -r l; do echo \"$l\"; done <<'EOF' > \"$tmp\"\nrm -rf / would be denied\nEOF", true],
  ["PY=.venv/bin/python; $PY - <<'EOF'\nimport os\nprint(os.getcwd())\nEOF", true],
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

// A launch configuration's ${workspaceFolder}: the project's folder, or nothing where it is not filled in.
const WS = '${workspaceFolder}'

for (const [config, isAllowed] of [
  [{ cwd: `${WS}/web`, runtimeExecutable: 'rm', runtimeArgs: ['-rf', '*'] }, false],
  [{ cwd: `${WS}/..`, runtimeExecutable: 'rm', runtimeArgs: ['-rf', '*'] }, false],
  [{ runtimeExecutable: 'rm', runtimeArgs: ['-rf', WS] }, false],
  [{ cwd: 'web', runtimeExecutable: 'rm', runtimeArgs: ['-rf', WS] }, false],
  [{ cwd: 'web', runtimeExecutable: 'rm', runtimeArgs: ['-rf', `${WS}/dist`] }, true],
  [{ cwd: `${WS}/web`, runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] }, true],
] as const) {
  test(`a launch configuration ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(config)}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/app' }))
    on('fs.read', (_, e) => (String(e.path).endsWith('launch.json') ? { value: JSON.stringify({ configurations: [{ name: 'dev', ...config }] }) } : { deny: 'ENOENT' }))
    let hasRun = false

    on('tool.call', { tool: ['mcp__Claude_Browser__preview_start'] }, () => {
      hasRun = true

      return { result: 'started' }
    })

    await $.tool.call({ tool: 'mcp__Claude_Browser__preview_start', name: 'dev' } as never)
    expect(hasRun).toBe(isAllowed)
  })
}
