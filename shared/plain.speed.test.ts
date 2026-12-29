import { expect, test } from 'claude-code/testing'

import { isPlainRead } from './plain'

// Every Bash call passes here first: an everyday line costs next to nothing, and no line up to the longest it reads (20,000 characters)
// takes long, proven or not.
const upTo = (head: string, piece: string, tail = '') => head + piece.repeat(Math.floor((19_900 - head.length - tail.length) / piece.length)) + tail

// One less than the values a word may stand for.
const MANY = Array.from({ length: 31 }, (_, i) => (i < 10 ? i : String.fromCharCode(87 + i))).join(' ')

const took = (command: string, times = 1) => {
  const start = performance.now()
  for (let i = 0; i < times; i++) isPlainRead('Bash', command)

  return performance.now() - start
}

test('an everyday line', () => {
  expect(took('cd web && git status --short; grep -rn "foo" src | head -20; for f in a b; do wc -l $f.txt; done', 1_000)).toBeLessThan(1_000)
})

for (const [name, command] of [
  ['many steps', upTo('ls', '; ls')],
  ['many pipes', upTo('ls', ' | cat')],
  ['many names', upTo('', 'a=1; ', 'echo $a')],
  ['many names that lose their value one after another', `${Array.from({ length: 700 }, (_, i) => `a${i}=1; a${i}=$a${i + 1}; `).join('').slice(0, 19_000)}ls`],
  ['a value that doubles', upTo('a=xx; ', 'a=$a$a; ', 'echo $a')],
  ['a loop of many values', upTo('for f in ', 'a ', '; do cat $f$f; done')],
  ['many substitutions', upTo('echo ', '$(ls) ')],
  ['substitutions that never close', upTo('echo ', '$(ls ')],
  ['many arithmetics', upTo('echo ', '$((1)) ')],
  ['arithmetics that never close', upTo('echo ', '$((1 ')],
  ['many quotes', upTo('echo ', `"b"'c'`)],
  ['quotes that never close', upTo('echo ', `"b"'c'`, '"')],
  ['many escapes', upTo('echo ', '\\a')],
  ['a long sed script', upTo("sed '", 's/a/b/g;', "' a")],
  ['a sed script that fails at its end', upTo("sed '", 's/a/b/g;', "e' a")],
  ['a sed pattern that never closes', upTo("sed 's/", '\\/', "' a")],
  ['a long awk script', upTo("awk '", '||a', "' a")],
  ['a long file name', upTo('ls > ', 'a.', 'txt')],
  ['a long folder', upTo('ls > ', 'a/', 'b.txt')],
  ['many blanks', upTo('ls', ' ')],
  ['a long script path', upTo('python ', 'a/', 'x.py')],
  ['many reads', upTo('', 'read a; ')],
  ['a value that doubles under new names', `${Array.from({ length: 60 }, (_, i) => `a${i + 1}="$a${i}$a${i}";`).join('').replace('"$a0$a0"', 'xxxxxxxx')}printf "$a60"`],
  ['a sed script of blanks', upTo("sed '1,2", ' ', "k' f")],
  ['a sed script of blanks in short runs', upTo("sed '", '1        ,', "k' f")],
  // Each word may stand for 32 values of thousands of characters: what a line stands for in all is limited.
  ...(['bash x.sh -', 'echo ', 'cat ', 'python x.py -', 'x='] as const).map(head => [`names that multiply a value (${head.trim()})`, `x=${'a'.repeat(1_000)}; y=$x$x$x$x$x; z=$y$y$y; for i in ${MANY}; do ${head}$z$i${' -$z$i'.repeat(400)}; done`] as const),
  ['names that multiply a value in one word', `x=${'a'.repeat(1_000)}; y=$x$x$x$x$x; z=$y$y$y; for i in ${MANY}; do w=$z$i; echo ${'$w'.repeat(4_000)}; done`],
  ['a value set anew in a loop', `x=-${'a'.repeat(18)}; y=${'$x'.repeat(10)}; w=${'$y'.repeat(10)}; for i in ${MANY}; do z=$w$w$w$w$w$i; bash x.sh ${'$z '.repeat(1_500)}; done; terra""form destroy -auto-approve`],
  ['many names and substitutions', `${Array.from({ length: 1_700 }, (_, i) => `a${i}=;`).join('')}echo ${'$(:)'.repeat(2_000)}`],
  ['many folders and writes', `${'cd a;'.repeat(1_900)}${'>a.txt;'.repeat(1_400)}`],
  ['a long word like a file of requirements', upTo('ls > ', 'requirements', '.log')],
  ...(['requirements', 'top_level', 'entry_points'] as const).map(name => [`a loop that writes below ${name}, many times over`, `for f in ${Array.from({ length: 31 }, (_, i) => `v${i}`).join(' ')}; do ls > ${name.repeat(1_400)}/$f.txt; done`] as const),
  ['a script told one tool many times', upTo('python x.py ', 'ansible', '/')],
  ['a script told a long path of dots', upTo('bash x.sh ', 'a.b', '/')],
  ['a script told a long name in capitals', upTo('python x.py ', 'A_', '.')],
  ['a script told many words like a cmdlet', upTo('python x.py ', 'set-', '.')],
  ['a pipe into many loops', upTo('ls', ' | while ls; do ls; done')],
  ['a printf format of many signs', upTo("printf '", '%0', "' 1")],
  ['many numbers tested', upTo('[ ', '1 -eq 1 -a ', '1 ]')],
] as const) {
  test(`${name} (${command.length} characters)`, () => expect(took(command)).toBeLessThan(1_000))
}

// A path of many folders took 370 ms once its last sign was wrong, in each of eight guards.
for (const piece of ['a/', '/a', './', '/.', '.a/']) {
  test(`a script told a long path of ${piece}`, () => expect(took(upTo('python x.py a', piece, '!'), 10)).toBeLessThan(1_000))
}
