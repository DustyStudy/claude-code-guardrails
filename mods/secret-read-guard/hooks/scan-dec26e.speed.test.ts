import { expect, mock, test } from 'claude-code/testing'

// 30 KB of what the readings of arguments, tables, errors and git's config walk: each must be settled before the hook times out.
const T = '$GITHUB_TOKEN'
const HOSTILE: readonly (readonly [string, string, string, string?])[] = [
  ['Bash', '', 'f() { echo "$1"; }; ', `f ${T}`],
  ['Bash', 'f() { echo "$1"; }; ', `f ${T}; `],
  ['Bash', 'f() { ', 'echo "$1"; ', `}; ${`f ${T}; `.repeat(60)}`],
  ['Bash', '', `f() { f ${T}; }; `, `f ${T}`],
  ['Bash', 'f() { ', 'shift; ', `}; f ${T}`],
  ['Bash', 'f() { "', '\\"', `"; }; f ${T}`],
  ['Bash', '', `set -- ${T}; `],
  ['Bash', `set -- ${T}; `, 'echo a$1; '],
  ['Bash', '', 'ls a '],
  ['Bash', 'ls ', 'a ', T],
  ['Bash', '', 'date $'],
  ['Bash', '', '${X:?{'],
  ['Bash', '', ': "a b"; echo $_; '],
  ['Bash', 'parallel ', 'a ', '::: x'],
  ['Bash', 'parallel a ::: ', 'a '],
  ['Bash', 'az ', '-n ', 'rg'],
  ['Bash', '', 'echo a | xargs git check-ignore; '],
  ['Bash', 'echo ', 'a ', '| xargs git check-ignore'],
  ['Bash', '', 'git config -l; '],
  ['Bash', '', 'cat .git/config '],
  ['Bash', 'git config -l ', '.git/'],
  ['Bash', 'vim -c "', 'r a|', '"'],
  ['Bash', 'vim -c "', 'sil ', '"'],
  ['Bash', '', 'declare -x '],
  ['Bash', `python3 - <<'EOF'\n`, `os.system('ls a')\n`, 'EOF'],
  ['Bash', '', `python3 - <<'EOF'\nexec\n`],
  ['Bash', '', `python3 - <<'EOF'\nos.system('ls')\nEOF\n`],
  ['PowerShell', '', `$h = @{ t = $env:GITHUB_TOKEN }; $h.t; `],
  ['PowerShell', '$h = @{ ', 'a = $env:GITHUB_TOKEN; ', '}; $h'],
  ['PowerShell', '$h = ', '@{ a = ', '1'],
  ['PowerShell', '', '$h.a = 1; '],
  ['PowerShell', '', '$h.add(a, '],
  ['PowerShell', '', 'function f($t) { $t }; f $env:GITHUB_TOKEN; '],
  ['PowerShell', 'function f { ', '$args[0]; ', '}; f $env:GITHUB_TOKEN'],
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
