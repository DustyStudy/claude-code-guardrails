import { expect, mock, test } from 'claude-code/testing'

// Dec 28: a loop with a few cds in it took 16 s, the ways from one to the next being followed again in every round. And long lines of what
// the plain reading of a Bash line takes in.
const LINES: readonly (readonly [string, string])[] = [
  ['eight cds, each of four words', Array.from({ length: 8 }, (_, i) => `(cd "d${i}/a,b" "e${i}" "f${i}" "g${i}" && npm test); `).join('')],
  ['eight cds that go up', Array.from({ length: 8 }, (_, i) => `cd ../../w${i}/x${i % 3}/{a,b}; node x.js; `).join('')],
  ['many greps', "grep -n 'a[/]b' src/a.ts; ".repeat(800)],
  ['many folders', `cd src; ${Array.from({ length: 800 }, (_, i) => `ls d${i}/*.ts; `).join('')}`],
  ['a long sed set', `sed -n 's/${'[a/'.repeat(4000)}]/x/p' a.ts`],
  ['a long sum', `echo $((${'A_'.repeat(6000)}))`],
  ['many /proc words', 'cat /proc/$(a)/x '.repeat(1200)],
  // The forms of the Dec 28 hostile review, opened and never closed.
  ['open brackets', '('.repeat(60_000)],
  ['open sums', '$(('.repeat(20_000)],
  ['open tests', '[[ a '.repeat(12_000)],
  ['open subscripts', '${a[A_'.repeat(9_000)],
  ['many lets', 'let a b c d e f '.repeat(4_000)],
  ['many declares', `declare -i ${'x=A_1+'.repeat(9_000)}`],
  ['many time zones', 'TZ="a '.repeat(9_000)],
  ['many quotes that do not pair', `echo $((1)) ${'"a$'.repeat(15_000)}`],
  ['settings quoted in parts', `TZ=${`'a'"b"`.repeat(9_000)}`],
  ['many formats', '--format="a '.repeat(9_000)],
  ['open sums over lines', '$((a\n('.repeat(9_000)],
  ['many held names', 'x=A_TOKEN; '.repeat(6_000)],
  ['many indexes', 'a[A_ '.repeat(12_000)],
  ['many echoes', `echo ${'echo YWJjZGVm | '.repeat(5_000)}`],
  ['long base64', `echo ${'YWJj'.repeat(20_000)} | base64 -d`],
  ['many jq filters', `gh pr list ${"-q '.a' ".repeat(7_000)}`],
  ['many joined awk strings', `awk '{print ${'"a" '.repeat(15_000)}}' a`],
  ['many base64 strings', `python - <<'E'\n${"open(b64decode('YWJjZGVmZ2hpams='))\n".repeat(500)}E`],
  // Dec 29: a denied line's plainer reading. A line of blanks took minutes.
  ['a program with a long line of blanks', `ls; python - <<'E'\nx = [1]\nprint(x[0])\n${' '.repeat(28_000)}\nE`],
  ['a program with many short names', `ls; python - <<'E'\nx = [1]\nprint(x[0])\n${'a:a;'.repeat(7_000)}\nE`],
  ['a program that starts many', `ls; python - <<'E'\nimport subprocess\nx = [1]\nprint(x[0])\n${"run(['ls', 'a', 'b'])\n".repeat(300)}E`],
  ['many loops', `${'for a in b c d e f g h; do ls $a/*; done; '.repeat(650)}`],
  ['many variables', Array.from({ length: 900 }, (_, i) => `A${i}=b; ls $A${i}/*; `).join('')],
]

for (const [name, command] of LINES) {
  test(`${name}: judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('fs.read', () => ({ value: '' }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
