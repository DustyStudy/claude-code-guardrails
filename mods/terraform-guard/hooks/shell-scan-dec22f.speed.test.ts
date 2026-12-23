import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan, sixth round: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['many reads', 'read '.repeat(13_000)],
  ['many reads with a dash', 'read -a '.repeat(8_000)],
  ['a long option after read', `read -${'a'.repeat(60_000)}`],
  ['many blanks after read', `read ${' '.repeat(60_000)}d`],
  ['many blanks after -d', `read -d${' '.repeat(60_000)};`],
  ['many delimiters', 'mapfile -td, a; '.repeat(4_000)],
  ['many IFS', 'IFS=, '.repeat(10_000)],
  ['many IFS quotes', "IFS=$'".repeat(10_000)],
  ['many assigned substitutions', 'a=$('.repeat(16_000)],
  ['many assigned substitutions with <<', 'a=$(b << '.repeat(6_000)],
  ['many filled variables', "read a <<< 'b c'; $a; ".repeat(2_500)],
  ['many filled variables split', "IFS=, read a <<< b,c; $a; ".repeat(2_300)],
  ['many heredocs read', `${Array.from({ length: 2_500 }, (_, i) => `read a <<E\nb c${i}\nE\n`).join('')}$a`],
  ['a long heredoc read', `read a <<E\n${'b c\n'.repeat(14_000)}E\n$a`],
  ['a long heredoc split', `IFS=, read a <<E\n${'b,c\n'.repeat(14_000)}E\n$a`],
  ['many lines in a string', `a='${'b c\n'.repeat(14_000)}'; $a`],
  ['many strings after a trap', `trap '$c' EXIT; ${"eval \"read c <<< 'a b'\"; ".repeat(2_000)}`],
  ['many different strings after a trap', `trap '$c' EXIT; ${Array.from({ length: 2_000 }, (_, i) => `eval "read c <<< 'a b${i}'"; `).join('')}`],
  ['many printed into a pipe', `${'printf "a b" | read c; '.repeat(2_500)}$c`],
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
