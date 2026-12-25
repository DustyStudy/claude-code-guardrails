import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan, fifth round: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['a blank run after a function name', `function f${' '.repeat(60_000)}x`],
  ['a blank run after a name and ( )', `f()${' '.repeat(60_000)}x`],
  ['a blank run in a name\'s ( )', `f${' '.repeat(60_000)}x`],
  ['a blank run after a lookup\'s flag', `# (gcm x -${' '.repeat(60_000)}`],
  ['a blank run after a lookup\'s name', `# (gcm x${' '.repeat(60_000)}`],
  ['a blank run in a lookup', `# (gcm${' '.repeat(60_000)}`],
  ['a blank run after a called lookup', `& (gcm x -${' '.repeat(60_000)}`],
  ['many lookups', `# ${'(gcm x -a '.repeat(6_500)}`],
  ['a long word in a hashtable', `x=@{${'a'.repeat(60_000)}}; echo &>log`],
  ['many words in a hashtable', `x=@{${'aaaa '.repeat(12_000)}}; echo &>log`],
  ['a long quoted key in a hashtable', `x=@{'${'a'.repeat(60_000)}}; echo &>log`],
  ['many alias flags', `# ${'-alias '.repeat(8_500)}`],
  ['many alias flags in a cmd loop', `# for %i in (${'1 '.repeat(20)}) do echo %i ${'-alias '.repeat(8_500)}`],
  ['many hash flags', `# ${'-hash '.repeat(10_000)}`],
  ['many hash p flags', `# hash ${'-p '.repeat(20_000)}`],
  ['many read flags', `# ${'-read '.repeat(10_000)}`],
  ['many alias words', `# ${'alias '.repeat(10_000)}`],
  ['many declare flags', `a=1; declare ${'-n '.repeat(20_000)}`],
  ['many declares', `a=1; ${'declare -n '.repeat(5_800)}`],
  ['many declare names', `a=1; declare -n ${'a'.repeat(60_000)}`],
  ['many -c after a wrapper', `env true ${'-c \\; '.repeat(10_000)}`],
  ['many -c after a shell', `env true bash ${'-c \\; '.repeat(3_000)}`],
  ['many indexed elements', `${Array.from({ length: 4_000 }, (_, i) => `a[${i}]=b`).join(';')}; "\${a[@]}"`],
  ['many array blanks', `a=(${' '.repeat(60_000)}b); $a`],
  ['many nested braces', `f() ${'{ '.repeat(20_000)}`],
  ['many functions never closed', 'f() { '.repeat(10_000)],
  ['many functions nested', `${'f() { '.repeat(3_000)}x${' ;}'.repeat(3_000)}`],
  ['many text substitutions', `a=b; ${'${a//x/ } '.repeat(6_000)}`],
  ['many printing substitutions', `eval "${'$(cat <<< a)'.repeat(4_500)}"`],
  ['many evals in evals', `${'eval x '.repeat(8_000)}`],
  ['many wrappers and globs', `nice ${'-n 5 /a/b? '.repeat(5_000)}`],
  ['many parallels', `${'echo a | parallel; '.repeat(3_300)}`],
  ['many returns', 'return a; '.repeat(6_000)],
  ['one-line arrays never closed', 'a=(\n'.repeat(15_000)],
  ['one-line arrays nested', `${'a=(\n'.repeat(8_000)}${')'.repeat(8_000)}`],
  ['many arrays', 'a=(b\nc) '.repeat(6_500)],
  ['many heredocs in $( ) never closed', 'eval $(cat <<E\n'.repeat(4_000)],
  ['many heredocs in $( )', 'eval "$(cat <<E\na\nE\n)"\n'.repeat(2_300)],
  ['a long heredoc edited', `a='${'b'.repeat(50_000)}'; \${a//b/ }`],
  ['a long value edited by *', `a='${'b'.repeat(50_000)}'; \${a//b*c/ }`],
  ['a value edited by many *', `a='${'b'.repeat(200)}'; \${a//*b*b*b*b*c/ }`],
  ['many edits of a value', `a='${'b'.repeat(1_000)}'; ${'${a//b/ } '.repeat(4_000)}`],
  ['many edits by *', `a='${'b'.repeat(1_000)}'; ${'${a%%b*c} '.repeat(4_000)}`],
  ['many element places', `a=(${'[0]=b '.repeat(9_000)}); $a`],
  ['many [ of places', `a=(${'['.repeat(50_000)}]=b); $a`],
  ['many [ after a name', 'a['.repeat(30_000)],
  ['many ]= in a list', `a=(${']='.repeat(30_000)}`],
  ['many lists with ]=', 'a=(]= '.repeat(10_000)],
  ['many evals quoted', `eval ${"'a b' ".repeat(9_000)}`],
  ['many evals and quoted', `${"eval 'a b' ".repeat(5_000)}`],
  ['deep evals', Array.from({ length: 7 }).reduce(text => `eval ${JSON.stringify(text)} 'c d'`, "eval 'a b' c")],
  ['many xargs', `${"echo 'a b' | xargs env; ".repeat(2_600)}`],
  ['many xargs of one', `echo 'a b' | ${'xargs '.repeat(10_000)}`],
  ['many xargs fed', `echo 'a b' ${'| xargs env '.repeat(5_000)}`],
  ['many parallel fed', `echo 'a b' ${'| parallel -j 2 '.repeat(4_000)}`],
  ['many finds', `find . ${'-exec a \\; '.repeat(5_500)}`],
  ['many quoted ( in $( )', `echo "${"$(echo '(') ".repeat(4_500)}"`],
  ['many quotes after $(', `$( ${"'a' ".repeat(15_000)}`],
  ['many binds', "bind -x 'a:b' ".repeat(4_500)],
  ['many ssh lines', `ssh h ${"'a;b' ".repeat(9_000)}`],
  ['many ssh words', `ssh h ${'a\\;b '.repeat(10_000)}`],
  ['many in', 'foreach ($x in a) '.repeat(3_500)],
  ['many classes', `a=b; \${a//${'[a-z]'.repeat(10_000)}/ }`],
  ['a long / pattern', `a=b; \${a/${'\\/'.repeat(25_000)}`],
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
