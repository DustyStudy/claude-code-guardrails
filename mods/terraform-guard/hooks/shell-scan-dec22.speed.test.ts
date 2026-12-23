import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['a function body with a long run of blanks', `f() { :${' '.repeat(60_000)}: ; }; f x`],
  ['many functions called with arguments', `${Array.from({ length: 200 }, (_, i) => `f${i}() { echo; "$@"; };`).join(' ')} ${Array.from({ length: 200 }, (_, i) => `f${i} terraform plan;`).join(' ')}`],
  ['functions that call each other', `${Array.from({ length: 12 }, (_, i) => `f${i}() { ${Array.from({ length: 12 }, (_, k) => `f${k} "$1"`).join('; ')}; };`).join(' ')} f0 a b c d e f`],
  ['many heads never closed', 'a(){$1 '.repeat(9_000)],
  ['many brackets', `$1;${';[a'.repeat(20_000)}`],
  ['many assignment targets', `${'$a[0],'.repeat(10_000)}x`],
  ['many blanks after a separator', `;${' '.repeat(60_000)}x`],
  ['many backticks', "` '".repeat(20_000)],
  ['many echoes', '$(echo "'.repeat(7_000)],
  ['many echoes closed', '$(echo a) '.repeat(6_000)],
  ['many heredoc openings', '<<a\\\n'.repeat(12_000)],
  ['many substitutions with a comment', '"$(: # )\n)" '.repeat(5_000)],
  ['many for loops', `cmd ${'for %i in ('.repeat(5_800)}`],
  ['many sequences', '{a..z}'.repeat(10_000)],
  ['many split words after a wrapper', `sudo ${'terraform a,b '.repeat(4_500)}`],
]

for (const [name, line] of LINES) {
  test(`reads ${name} in time`, async () => {
    const start = Date.now()

    if (unreadable(line) === undefined) {
      invocations(line, /^terraform$/)
    }

    expect(Date.now() - start).toBeLessThan(4_000)
  })
}
