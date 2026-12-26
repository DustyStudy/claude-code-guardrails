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
  // Read once more for each word dropped from the front of what a writer writes.
  ['many writers in one command', `f() { source /dev/stdin; }; ${fill('tee ')}`],
  ['many written words', `f() { source /dev/stdin; }; tee ${fill('a ')}`],
  ['many writers of one line', `f() { source /dev/stdin; }; ${fill('echo a b c > x; ')}`],
  ['many blocks in a here-string', `$b = @'\n${fill('if ($a) { Set-Content -Path $f -Value (x 3) }\n')}'@\nSet-Content -Path t.ps1 -Value $b; ./t.ps1`],
  ['many aliases named by a variable', `$x = 't'; ${fill('Set-Alias $x prog; ')}`],
  ['many names of a variable set', `${Array.from({ length: 1_600 }, (_, i) => `$x='${i}';`).join('')}${'sv $x p;'.repeat(1_250)}`],
  ['many names of an alias', `${Array.from({ length: 1_600 }, (_, i) => `$x='${i}';`).join('')}${'sal $x p;'.repeat(1_250)}`],
  ['many names, few values', `$x='1';$x='2';$x='3';${fill('sv $x p;')}`],
  ['many indexed values', fill('(a).b[0];')],
  ['many indexed values, spaced', `(a).b[0]${' '.repeat(50_000)}(`],
  ['many blanks before arrays', fill(`&${' '.repeat(400)}@(`)],
  ['many options of rtk', `rtk ${fill('-v ')}`],
  ['many launches of rtk', fill('rtk -v ')],
  ['many encoded pieces',`echo ${fill('YWJjZGVm;')} | base64 -d | sh`],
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
