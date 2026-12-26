import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

const near = (piece: string) => (piece.repeat(398) + ';').repeat(Math.floor(60_000 / (398 * piece.length + 1)))

// Dec 25 review: lines built to make the readings it added, and PowerShell's chained assignment, run long.
const LINES: readonly (readonly [string, string])[] = [
  ['one long chain of assignments', '$a='.repeat(20_000)],
  ['chains of assignments', near('$a = ')],
  ['many targets', '$a,'.repeat(20_000)],
  ['many types', '[a]'.repeat(20_000)],
  ['many lone braces', `a ${'} '.repeat(30_000)}b`],
  ['many ( ) in ( )', `a ${'(b '.repeat(20_000)}`],
  ['many quoted starts', `a ${'"a"b '.repeat(12_000)}`],
  ['many encoded words', `bash -c "$(base64 -d <<< a)" ${Array.from({ length: 1_800 }, (_, i) => btoa(`echo ${i} aaaaaaaaaaaa`)).join(' ')}`],
  ['many evals of a pipe', 'eval "$(echo a | cat)" '.repeat(2_600)],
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
