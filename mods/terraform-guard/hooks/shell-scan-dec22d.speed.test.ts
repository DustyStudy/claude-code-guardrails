import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan, fourth round: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['many case words in a $( )', `$(${'case '.repeat(12_000)})`],
  ['many case words in a for body', `terraform plan # for %i in (${'1 '.repeat(20)}) do echo %i $(${'case '.repeat(12_000)})`],
  ['many escaped backticks', `echo "${'`echo \\`echo\\`` '.repeat(3_500)}"`],
  ['many named descriptors', `a ${'{a}>b '.repeat(9_000)}`],
  ['many process substitutions', `a ${'<(b) c '.repeat(8_000)}`],
  ['many process substitutions never closed', `a ${'<(b '.repeat(15_000)}`],
  ['many extended patterns', '/a/b@(c|d) '.repeat(5_800)],
  ['extended patterns glued', `/a/${'@(c|d)'.repeat(10_000)}`],
  ['extended patterns never closed', `/a/${'@(c'.repeat(20_000)}`],
  ['a long word of @', `/a/${'@'.repeat(60_000)}(`],
  ['many hashtable keys', `$h = @{ ${'a = b; '.repeat(9_000)} }`],
  ['many blanks in a hashtable', `$h = @{ ${`;${' '.repeat(100)}`.repeat(600)} }`],
  ['many quotes after --%', `a --% ${"'".repeat(60_000)}`],
  ['many --%', ' --%'.repeat(16_000)],
  ['many set options', `set ${'-a '.repeat(20_000)} b; "$@"`],
  ['many aliases', `alias ${Array.from({ length: 6_000 }, (_, i) => `a${i}=b`).join(' ')}`],
  ['many table names', Array.from({ length: 3_500 }, (_, i) => `aliases[a${i}]=b`).join(';')],
  ['many tables never closed', 'aliases['.repeat(8_000)],
  ['many ( ) in ( )', '('.repeat(30_000) + ')'.repeat(30_000)],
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
