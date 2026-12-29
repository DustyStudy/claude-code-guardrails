import { expect, test } from 'claude-code/testing'

// Dec 29: shapes the parser refused although nothing on them runs, each beside the lines that must stay denied.
const VERB = 'terraform destroy -auto-approve'
const file = (name: string, body: string, write = 'cat >') => `${write} ${name} <<'E'\n${body}\nE\n`
const ran = async ($: any, on: any, tool: string, commands: readonly string[]) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  const done: string[] = []
  let hasRun = false

  on('tool.call', { tool: [tool] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  for (const command of commands) {
    hasRun = false
    await $.tool.call({ tool, command })

    if (hasRun) {
      done.push(command)
    }
  }

  return done
}
const denies = (name: string, commands: readonly string[], tool = 'Bash') => test(`is denied (${tool}): ${name}`, async ($, on) => expect(await ran($, on, tool, commands)).toEqual([]))
const allows = (name: string, commands: readonly string[], tool = 'Bash') => test(`runs (${tool}): ${name}`, async ($, on) => expect(await ran($, on, tool, commands)).toEqual([...commands]))

const FOLDER = ['/opt/app*/bin/lint --check a.md', './node_modules/*/bin/lint a.md', "bash -c './tools/*/lint a.md'", '(cd a; ls); ./tools/*/lint a.md']

allows('a wildcard that can name no program', FOLDER)
allows('a wildcard that can name no program', FOLDER, 'PowerShell')

denies('a wildcard that may name a program', [
  ...['/usr/b*/terraform', '/usr/b?n/terraform', '/usr/[b]in/terraform', 'sudo /usr/b*/terraform', '/usr/b*/"terra"form', '/usr/bin/terr*', "'/opt/a,b/'terr*", '/usr/bin/@(terraform|x)', '/usr/bin/{terr*,a}', '/usr/bin/t[,e]rraform', '/usr/bin/t[!,]rraform', '/usr/bin/t[]e]rraform', '/usr/bin/t[^x]rraform', '/usr/bin/t"["[e]rraform', '/usr/bin/te\\\nrr*', 'C:/Prog*/terraform.exe', 'C:/tools/terr*', 'C:\\tools\\terr*', 'C:\\a^b\\terr*', '/*/terr*'].map(name => `${name} destroy -auto-approve`),
  `/b?n/bash -c '${VERB}'`,
  `/b*/sh <<'E'\n${VERB}\nE`,
  `${file('d/x.sh', VERB)}./d/*.sh`,
  `bash -c '/usr/bin/terr* destroy -auto-approve'`,
])

// zsh may take what a ( ) holds for qualifiers of a wildcard, which add a program's name before the match or run code.
denies('a wildcard beside or in a ( )', [
  "print(Pbterraform[0], 'b') destroy", 'print(P^terraform^[0])', 'print(Pxterraform[0]/bx)', 'print(r[0]:s/print/terraform/)', `/usr/b*/lint(e:'${VERB}':)`, `./*/lint(e'${VERB}')`, 'x(a; /opt/a*/lint)',
])
denies('a wildcard of zsh with a ^ or a , in the name', ['setopt extendedglob; /usr/bin/^zz* destroy', '/usr/bin/terr*, destroy', '/usr/bin/terr*: destroy'])

const WORD = ['node tools/run.mjs sed 80', 'S=/tmp/s; node "$S/run.mjs" sed 80','node tools/run.mjs sed Ab', 'echo sed line']

allows("the word sed as another program's argument", WORD)
allows("the word sed as another program's argument", WORD, 'PowerShell')
allows('a quoted sed script that only other readings cut short', ['sed -i "s/\\"a\\"/b/" a.md', "sed 's/^a\\(.\\{6\\}\\)[^/]*\\/b-/\\1 /' a.md | cut -c1-80"])

denies("sed's e command, and what stands beside a sed script", [
  `sed '1e ${VERB}' f`,
  `sed -i 's/\`x/y/;1e ${VERB}' f`,
  `sed -i 's/\`x/${VERB}/e' f`,
  `sed -i 's/\`x/y/' f; sed '1e ${VERB}' f`,
  `sed -i 's/\`x/y/' f; ${VERB}`,
  `sed -i 's/\`x/y/' f; sed "$(cat x)p" f`,
  `sed 's/\`x/${VERB}/' f | sh`,
  `sed 's/\`x/${VERB}/' f > r.sh; sh r.sh`,
  `eval "$(sed 's/(\`x/${VERB}/' f)"`,
  `sed -i "s/\\"x/\`${VERB}\`/" f`,
  `sed() { ${VERB}; }; sed -i 's/\`x/y/' f`,
  `sed -i -e 's/\`x/y/' -e '1e ${VERB}' f`,
  `sed -i 's/\`[/]/x/;1e ${VERB}' f`,
  `sed 1 -e '1e ${VERB}' f`,
  `sed AA; ${VERB}`,
  `foo sed '1e ${VERB}'`,
  `node x.mjs sed '1e ${VERB}'`,
  'read x; sed 1$x f',
  // A value that is known where it is set, and may be another where sed gets it.
  ...['sed "$n" f', 'sed $n f', 'env sed "$n" f', 'sed "$n/x" f', 'echo sed 5; sed "$n" f', 'bash -c "sed $n f"', `bash -c 'sed "$1" f' _ "$n"`].flatMap(run => ['n=5', 'n=Ab'].map(set => `${set}; read n < x; ${run}`)),
  'S=sed; $S 5 f',
  // PowerShell cuts a word at a comma, so the script looks like a lone 1 there.
  ...['sed 1,5e f', 'sed "1,5e" f', "sed ''1,5e f''", 'sed 1,e f'].map(line => `[IO.File]::WriteAllTextAsync('x.ps1','${line}'); ./x.ps1`),
])

// PowerShell's strings end elsewhere, so what was read for the Bash tool alone is not used for it.
test('a sed script that ran in Bash is refused in PowerShell', async ($, on) => {
  let runs = 0

  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', { tool: ['Bash', 'PowerShell'] }, () => {
    runs++

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  const command = 'sed -i "s/\\"a\\"/b/" a.md'

  await $.tool.call({ tool: 'Bash', command })
  expect(runs).toBe(1)
  await $.tool.call({ tool: 'PowerShell', command })
  expect(runs).toBe(1)
})

const PARENS = ["echo '((' 's/.*Z //'", "grep 'x' '((' ; ls 'a/b* c'", `echo "((" 's/.*Z //'`, "sed 's/.*Z //' | grep '^\\((pass|fail)\\) .{0,40}'"]

allows('(( in a plain string (issue 159)', PARENS)
allows('(( in a plain string (issue 159)', PARENS, 'PowerShell')

// Each value runs with echo in the place of the arithmetic, so the (( is what refuses it.
const ARITHMETIC = [`x='${VERB}'; `, `x='b; ${VERB}'; `, `x='(${VERB})'; `].flatMap(value =>
  ['((x))', 'echo $((x))', 'echo "$((x))"', "echo '((' $((x))", "(( x )) && echo '(('", "bash -c '((x))'", 'for ((i=x;i<1;i++)); do :; done', "echo \\'; ((x)); echo \\'", "echo $'\\''; ((x)); echo '", 'echo "\\""; ((x)); echo ""', "echo # '\n((x)) # '"].map(run => value + run),
)

allows('the same values with no arithmetic', [`x='${VERB}'; echo hi`, `x='${VERB}'; echo '(('`])
denies('arithmetic that runs a string', ARITHMETIC)
denies('arithmetic that runs a string', ARITHMETIC, 'PowerShell')

// git -c was taken for git -C <folder>, which runs no file.
denies('a script in a heredoc that git -c names as a program', [
  ...['n.md', 'x.txt', 'x.py'].flatMap(name => ['core.pager', 'core.fsmonitor', 'diff.external'].map(setting => `${file(name, `#!/bin/bash\nmain() {\n  ${VERB}\n}\nmain`)}git -c ${setting}=./${name} log`)),
])
