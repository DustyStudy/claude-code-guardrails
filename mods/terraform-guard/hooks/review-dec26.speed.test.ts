import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

const fill = (piece: string) => piece.repeat(Math.floor(60_000 / piece.length))

// Dec 26 review: lines built to make its readings run long.
const LINES: readonly (readonly [string, string])[] = [
  ['many $( ) in a body', `cat <<E\n${fill('$(echo ")") ')}\nE`],
  ['many $( never closed in a body', `cat <<E\n${fill('$( "')}\nE`],
  ['many bodies', fill('cat <<E\n$(echo ")")\nE\n')],
  ['many (( with a #', fill('(( # ')],
  ['many arithmetic operators', fill('(( 1 # 2 )) | ')],
  ['many subscripts with a #', fill('a[ # ')],
  ['many patterns with a #', `shopt -s extglob; echo ${fill('@( # ')}`],
  ['many tests with a #', fill('[[ a =~ (# ')],
  ['many shifts before a ]=', fill('a[1<<2]=x;')],
  ['many item keys', `eval "$x" ${fill(']=')}`],
  ['many heredocs to a shell', fill('bash <<E\n# $(echo ")")\nE\n')],
  ['many characters', `eval "$x" ${fill('chr(116)+')}`],
  ['many strings after a character', `eval "$x" chr(1)+${fill("'a'+")}`],
  ['many written-out characters', `eval "$x" ${fill('\\x74')}`],
  ['many split case words', `"$(${fill('case x i\\\nn')})"`],
  ['many cases', `"$(${fill('case x ')})"`],
  ['many array items', `m=(${fill("[x]='a b' ")}); eval "\${m[x]}"`],
  ['many encoded pieces', `echo ${fill('YWJjZGVm;')} | base64 -d | sh`],
  ['many character codes', `eval "$x" chr ${fill('116,')}`],
  ['many short code lists', `eval "$x" chr ${fill('116,101,114,114,97,102,111 ')}`],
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
