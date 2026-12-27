import { expect, mock, test } from 'claude-code/testing'

// 30 KB of what the fifth pass reads: heredoc programs, functions with shifts, git paths, substitutions and handed blocks.
const T = '"$GITHUB_TOKEN"'
const E = '$env:GITHUB_TOKEN'
const HOSTILE: readonly (readonly [string, string, string, string?])[] = [
  ['Bash', `python3 - <<'EOF'\nsystem\n`, '\\', '\nEOF'],
  ['Bash', `python3 - <<'EOF'\nsystem\n`, '"', '\nEOF'],
  ['Bash', `python3 - <<'EOF'\nsystem\n`, `'`, '\nEOF'],
  ['Bash', `python3 - <<'EOF'\nsystem\n`, '`', '\nEOF'],
  ['Bash', `python3 - <<'EOF'\nsystem\n`, '$', '\nEOF'],
  ['Bash', `python3 - <<'EOF'\n`, 'system(', '\nEOF'],
  ['Bash', `python3 - <<'EOF'\n`, `a='b'\nsystem(a)\n`, 'EOF'],
  ['Bash', '', `<<'EOF' `],
  ['Bash', '', `python3 - <<'A'\n`],
  ['Bash', 'f() { ', '[ "$1" ] && shift; ', `}; f ${T}`],
  ['Bash', 'f() { while :; do ', 'shift; echo $1; ', `done; }; f ${T}`],
  ['Bash', '', 'f() { :; }; ', `f ${T}`],
  ['Bash', 'f() { :; }; f ', 'f ', T],
  ['Bash', 'f() { cat; }; ', `echo ${T} | f; `],
  ['Bash', 'f() { cat; }; echo a ', '| f '],
  ['Bash', `set -- ${T}; `, 'set -- x | cat; echo $1; '],
  ['Bash', `set -- ${T}; `, 'if a; then shift; '],
  ['Bash', 'f() { :; } ', '# x\n', `f ${T}`],
  ['Bash', '', 'cat .git/{a,b} '],
  ['Bash', 'cat ', '.git/*'],
  ['Bash', 'cat .git/', '*a', '/config'],
  ['Bash', 'cat .git/modules/', 'a/', 'config'],
  ['Bash', 'cat ', '/./'],
  ['Bash', 'git var -l; ', 'cat < .git/config; '],
  ['Bash', 'gh $(', 'echo a ', ')'],
  ['Bash', '', '$(echo a '],
  ['Bash', 'parallel a ', '::: b c '],
  ['Bash', '', 'parallel a ::: b ::: c; '],
  ['Bash', '', 'parallel -a <(echo a) b; '],
  ['Bash', 'vim -c "', 'keepalt ', '"'],
  ['Bash', 'vim -c "', 'r a b ', '"'],
  ['Bash', '', `ls ${T} 2>/dev/null; `],
  ['Bash', 'ls ', '"x$(', T],
  ['Bash', '', ': "a"; echo ${_%x}; '],
  ['PowerShell', '', `'a'.ForEach({ `],
  ['PowerShell', '', `'a'.ForEach({ gc $_ }); `],
  ['PowerShell', '', `'a,b' -split ',' `],
  ['PowerShell', '', 'if (1) { '],
  ['PowerShell', '', 'if (1) { $a } '],
  ['PowerShell', 'function f($t) { ', '$t; ', `}; f ${E}`],
  ['PowerShell', '', `icm { param($t) $t } -ArgumentList ${E}; `],
  ['PowerShell', '', `& { param($t) `, E],
  ['PowerShell', '$h = @{}; ', `$h | Add-Member t ${E}; `],
  ['PowerShell', '$h = @{}; $h', '.a', ` = ${E}; $h`],
  ['PowerShell', `$p = @{ t = ${E} }; function f($t) { $t }; `, 'f @p; '],
  ['PowerShell', '', `@'\nsystem\n'@ | python -\n`],
]

for (const [tool, before, piece, after = ''] of HOSTILE) {
  test(`30 KB of ${tool} ${before}${piece.trim().slice(0, 40)} is judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('fs.read', () => ({ value: '' }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool, command: before + piece.repeat(Math.ceil(30_000 / piece.length)) + after } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
