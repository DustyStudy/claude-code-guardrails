import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

const fill = (piece: string) => piece.repeat(Math.floor(60_000 / piece.length))

// Dec 25 review, second pass: lines built to make its readings run long.
const LINES: readonly (readonly [string, string])[] = [
  ['many bodies of two statements', fill('eval "$(true; echo a)" ')],
  ['bodies in bodies', `eval ${fill('$(echo ')}`],
  ['many backticks', `eval ${fill('` echo a ;')}`],
  ['many programs that are a $( )', fill('$(echo a | cat);')],
  ['many heredocs never closed', `eval base64 ${fill('<<a\n')}`],
  ['many heredocs in $( )', `eval ${fill('$(cat <<a\necho\n')}`],
  ['many quoted pieces', `a ${fill("'a''b'\"c\"")}-x`],
  ['many doubled quotes', `a ${fill('"a"" ')}`],
  ['many odd quotes', `a ${fill('""" ')}`],
  ['many quoted words', `a ${fill("--a 'b''c'd ")}`],
  ['many members', `a ${fill('$x.a[0]-b ')}`],
  ['one long member', `a $x${fill('.a')}`],
  ['many wrappers', `${fill('sudo ')}$(echo a; echo b)`],
  ['one long encoded block', `eval "$(base64 -d <<EOF\n${fill(`${'QUJD'.repeat(19)}\n`)}EOF\n)"`],
  ['many decoded programs', fill(`$(base64 -d <<< ${btoa('echo a b c d')});`)],
  ['many encoded words in code', `python3 -c "exec(b64decode())" ${Array.from({ length: 1_800 }, (_, i) => btoa(`echo ${i} aaaaaaaaaaaa`)).join(' ')}`],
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
