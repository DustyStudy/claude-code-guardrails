import { expect, mock, test } from 'claude-code/testing'

// 30 KB of what the xargs and piped-block readings walk: each must be settled before the hook times out.
const HOSTILE: readonly (readonly [string, string, string, string?])[] = [
  ['Bash', '', 'echo a | xargs cat | '],
  ['Bash', 'echo a ', 'b ', '| xargs -n1 cat'],
  ['Bash', '', 'echo token | xargs gh auth_; '],
  ['Bash', '', `sh -c 'echo a | xargs `],
  ['Bash', 'echo "', 'a\\n', '" | xargs -I{} cat {}{}{}{}'],
  ['Bash', 'x=$A_TOKEN; ', 'declare -p '],
  ['Bash', 'x=$A_TOKEN; ', 'declare -p x;'],
  ['PowerShell', '', "'a' | % { "],
  ['PowerShell', '', "'a' | % { gc $_ }; "],
  ['PowerShell', "'a'", ", 'a'", ' | % { gc $_ }'],
  ['PowerShell', '', "'a' | % { if (1) { $_ } }; "],
  ['PowerShell', '', "'a' | % { if (1) { $_ "],
  ['PowerShell', '', "'a' | ? { $_ } | "],
  // An item used at the very end: each string of the chain is followed towards it.
  ['PowerShell', '', "'a' | ", '% { gc $_ }'],
  ['PowerShell', "'a','b','c','d','e','f','g','h' | % { if (1) { gc $_ } ", 'gc $_ ', '}'],
  ['PowerShell', '', "'a' |\n"],
  ['PowerShell', '', "'a',\n"],
  ['PowerShell', '', "'a','a','a','a','a','a','a','a','a','a','a','a','a' | % { $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ $_ }\n"],
]

for (const [tool, before, piece, after = ''] of HOSTILE) {
  test(`30 KB of ${tool} ${before}${piece.trim().slice(0, 40)} is judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool, command: before + piece.repeat(Math.ceil(30_000 / piece.length)) + after } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
