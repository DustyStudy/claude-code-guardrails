import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 checks on 30 KB lines made to be walked over and over: each must be settled (run or denied) before the hook times out.
const HOSTILE: readonly (readonly [string, string, string, string?])[] = [
  ['Bash', '', 'x=$A_TOKEN;'],
  ['Bash', 'x=$A_TOKEN; ', 'x="x='],
  ['Bash', 'x=$A_TOKEN; ', 'x=$x$x"a"'],
  ['Bash', 'x=$A_TOKEN; ', 'read a b c d '],
  ['Bash', 'x=$A_TOKEN; ', 'for x in '],
  ['Bash', 'echo $', 'token_'],
  ['Bash', 'echo ', 'a=$x,', '; echo $GITHUB_TOKEN'],
  ['Bash', ': $GITHUB_TOKEN; echo ', 'a=$x,'],
  ['Bash', 'x=$A_TOKEN; ', 'x=$(echo $x '],
  ['Bash', 'x=$A_TOKEN; ', 'x="$(echo "$x" '],
  ['Bash', 'x=$A_TOKEN; ', "x='a "],
  ['Bash', 'x=$A_TOKEN; ', 'a=( x=$x '],
  ['Bash', 'x=$A_TOKEN; ', 'x=${x#*'],
  ['Bash', 'x=$A_TOKEN; ', 'read x <<< "$x '],
  ['Bash', 'x=$A_TOKEN; ', 'printf -v x '],
  ['Bash', 'x=$A_TOKEN; ', 'n=x;echo ${!n};'],
  ['Bash', 'x=$A_TOKEN; ', 'x=1;echo $x;unset x;'],
  ['Bash', 'x=$A_TOKEN; ', 'f() { x=$x; };'],
  ['Bash', 'python3 -c "', 'print ', '$A_TOKEN"'],
  ['Bash', 'php -i | grep "', 'memory_limit|', 'x"'],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x = '],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x=$x+'],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x = "a" + ('],
  ['PowerShell', '$x=$env:A_TOKEN; ', '(gc env:a '],
  ['PowerShell', 'echo ', 'a=$x,', '; echo $env:GITHUB_TOKEN'],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x=@($x,'],
  ['PowerShell', '$x=$env:A_TOKEN; $x = $a', '.b(1)'],
  ['PowerShell', '$x=$env:A_TOKEN; $x = 1', ' ?? $x'],
  ['PowerShell', '$x=$env:A_TOKEN; $x = 1', ',$x -eq 1'],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x="$($x '],
  ['PowerShell', '$x=$env:A_TOKEN; ', 'if ($x) { $x = $x '],
  ['PowerShell', '$x=$env:A_TOKEN; ', 'foreach ($x in $x '],
  ['PowerShell', '$x=$env:A_TOKEN; ', 'Set-Variable x $x '],
  ['PowerShell', '$x=$env:A_TOKEN; ', '$x=1;$x;'],
]

for (const [tool, before, piece, after = ''] of HOSTILE) {
  test(`30 KB of ${tool} ${before}${piece.trim()} is judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool, command: before + piece.repeat(Math.ceil(30_000 / piece.length)) + after } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
