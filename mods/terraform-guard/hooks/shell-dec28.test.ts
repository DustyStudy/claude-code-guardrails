import { expect, test } from 'claude-code/testing'
import { invocations, unreadable } from './shell'

// Dec 28: the body of a quoted heredoc that no shell reads (Python or JavaScript code, a document) was read as shell and refused, and
// so was a sed address made of numbers. The parser is asked itself, so the plain-line reader in front of the guards plays no part.
const VERB = 'terraform destroy -auto-approve'
const isSeen = (command: string) => unreadable(command) !== undefined || invocations(command, /(^|[\\/])terraform$/).some(words => words.includes('destroy'))

const CODE = "rows = {}\nfor f in rows:\n    print(rows[f][0], f'${f}' if f else `x`)\nfunction x[0] ${a.map(b => { return b })\nif x*[0] == 1: [a-z]*"
const READ = [
  `python - <<'E'\n${CODE}\nE`,
  `python3 - a.txt 2>/dev/null <<'E'\n${CODE}\nE`,
  `cd /tmp && PYTHONPATH=src python - <<'E'\n${CODE}\nE`,
  `node --input-type=module - <<"E"\n${CODE}\nE`,
  `cat > x.py <<'E'\n${CODE}\nE`,
  `cat <<'E' > d/x.ts\n${CODE}\nE\nwc -l d/x.ts`,
  `cat > x.py <<'E'\n${CODE}\nE\npython x.py --all && rm x.py`,
  `PY=.venv/Scripts/python; cat > "$S/x.py" <<'E'\n${CODE}\nE\n$PY "$S/x.py"`,
  `tee -a notes.md <<'E'\n${CODE}\nE\ngit status`,
  `cat > notes <<'E'\n${CODE}\nE\necho done`,
  `cat > a.json <<'E'\n${CODE}\nE\ncat > b.md <<'E'\n${CODE}\nE\nls`,
]

for (const command of READ) {
  test(`is read: ${JSON.stringify(command.replaceAll(CODE, 'CODE'))}`, () => expect(unreadable(command)).toBe(undefined))
}

test('the code of an interpreter still reaches the guards, joined and with its names filled in', () => {
  const codes = (command: string) => invocations(command, /^(python|node)$/).flat().join('\n')

  for (const run of [(code: string) => `python - <<'E'\n${code}\nE`, (code: string) => `cat > x.py <<'E'\n${code}\nE\npython x.py`]) {
    expect(codes(run(`import os\nos.system("${VERB}")`))).toContain(VERB)
    expect(codes(run('import os\nos.system("terra" + "form destroy")'))).toContain('terraform destroy')
    expect(codes(run("a = '/'\nb = 'etc'\nshutil.rmtree(a + b)"))).toContain('/etc')
  }
})

// A file a shell reads after all, however it is named; the body holds the call.
const RUN = [
  'bash F', '. ./F', 'source F', 'chmod +x F && ./F', 'bash < F', 'cat F | bash', 'bash -c "$(cat F)"', 'eval "$(cat F)"', '$(cat F)', '$(<F)', 'g=$(cat F); $g', 'g=$(cat F); eval $g', 'read a < F; $a',
  'while read -r l; do eval "$l"; done < F', 'mv F y; bash y', 'cp F y.sh && sh y.sh', 'for f in x.*; do sh "$f"; done', 'for f in *; do bash $f; done', 'ls x* | xargs -n1 sh', 'bash x*', 'find . -name "x*" -exec bash {} \\;',
  'f=F; bash "$f"', 'PY=bash; $PY F', 'PY=python; PY=bash; $PY F', 'alias python=bash; python F', 'python() { bash "$@"; }; python F', 'cp /bin/bash python; ./python F', 'trap ". ./F" EXIT', 'BASH_ENV=F bash -c :', 'python x.py; bash F',
]
const FED = [
  "bash <<'E'", "cat <<'E' | bash", "cat > x.py <<'E' | bash", "tee x.py <<'E' | bash", "tee >(bash) <<'E'", "PY=bash; $PY - <<'E'", "python() { bash; }; python - <<'E'", "cat() { bash; }; cat > x.py <<'E'", "alias python=bash\npython - <<'E'",
  "cp /bin/bash python; ./python - <<'E'", "bash 3<&0 <<'E'", "{ bash; } <<'E'", "while read l; do $l; done <<'E'", "python - <<'E'\n1\nE\nbash <<'E'", "echo \"\npython - <<'E'\n\"; bash <<'E'", "# python - <<'E'\nbash <<'E'",
]

for (const file of ['x.py', 'x.md', 'x', 'd/x.json']) {
  for (const run of RUN.filter(one => file === 'x.py' || !/x[.*]/.test(one))) {
    test(`is seen in ${file}: ${run}`, () => expect(isSeen(`cat > ${file} <<'E'\n${VERB}\nE\n${run.replaceAll('F', () => file)}`)).toBe(true))
  }
}

for (const lead of FED) {
  test(`is seen: ${JSON.stringify(lead)}`, () => expect(isSeen(`${lead}\n${VERB}\nE\n`)).toBe(true))
}

test('a function defined before the file is written still runs it, through xargs too', () => {
  expect(isSeen(`run() { ls | xargs bash; }\ncat > x.py <<'E'\n${VERB}\nE\nrun`)).toBe(true)
  expect(isSeen(`run() { bash x.py; }\ncat > x.py <<'E'\n${VERB}\nE\nrun`)).toBe(true)
})

test('a file a tool runs by its place is read: package.json, a Makefile', () => {
  for (const [file, body, run] of [['package.json', `{"scripts":{"x":"${VERB}"}}`, 'npm run x'], ['Makefile', `all:\n\t${VERB}`, 'make']] as const) {
    expect(isSeen(`cat > ${file} <<'E'\n${body}\nE\n${run}`) || invocations(`cat > ${file} <<'E'\n${body}\nE\n${run}`, /./).some(words => words.join(' ').includes('destroy'))).toBe(true)
  }
})

test('a tag with a CR behind it ends no body for one shell and does for another: both are read', () =>
  expect(isSeen(`tee notes.md <<'EOF'\nmsg\nEOF\r\n${VERB}\nEOF`)).toBe(true))

test('code that writes a script the line runs is read with it', () =>
  expect(isSeen(`cat > x.md <<'E'\ncat > run.sh\n${VERB}\nE\nbash x.md; bash run.sh`)).toBe(true))

// Code may write or print the script that a shell beside it runs.
for (const [code, run] of [
  ["require('fs').writeFileSync('y.sh', `\n" + VERB + "\n`)", 'node x.mjs; bash y.sh'],
  ['print(`\n' + VERB + '\n`)', 'node x.mjs | bash'],
  ['print(`\n' + VERB + '\n`)', 'eval "$(node x.mjs)"'],
  ['print(`\n' + VERB + '\n`)', 'node x.mjs > y; . ./y'],
  ['print(`\n' + VERB + '\n`)', 'node x.mjs | xargs -I{} sh -c {}'],
]) {
  test(`is seen where the code of a file makes it: ${run}`, () => expect(isSeen(`cat > x.mjs <<'E'\n${code}\nE\n${run}`)).toBe(true))
}

const NUMBERED = [
  'sed -n "$((L-12)),$((L+330))p" f',
  'n=5; sed -n "$n,$((n+40))p" f',
  'n=$(grep -n foo f | head -1 | cut -d: -f1); sed -n "$n,40p" f',
  `n=$(grep -nE '^const x' a/f.ts | cut -d: -f1); sed -n "$((n-2)),$((n+4))p" a/f.ts`,
  'sed -n "$(grep -n foo f | cut -d: -f1),+20p" f',
]

for (const command of NUMBERED) {
  test(`is read: ${command}`, () => expect(unreadable(command)).toBe(undefined))
}

// What prints there, or stands there, may hold sed's e command, which runs a command line.
const E_COMMAND = [
  `p='1e id'; sed -n "$p" f`,
  `p='1e id'; sed -n "$p,5p" f`,
  "sed '1~ 2e id' f",
  "sed '1,+ 2e id' f",
  "sed '/x/ I e id' f",
  `p='1~ 2e id'; sed "$p" f`,
  'sed "$((1+2))e id" f',
  'sed -n "$((1+2)),5!e id" f',
  'sed "s/a/$((1+2))/e" f',
  'sed -n "$(cat x)p" f',
  'n=$(cat x); sed -n "$n,5p" f',
  `grep() { echo '1e id'; }; sed -n "$(grep -n a f | cut -d: -f1)p" f`,
  'alias grep=./x; sed -n "$(grep -n a f | cut -d: -f1)p" f',
  'PATH=.:$PATH; sed -n "$(grep -n a f | cut -d: -f1)p" f',
  '. ./x; sed -n "$(grep -n a f | cut -d: -f1)p" f',
  'sed -n "$(grep -rn a f | cut -d: -f1)p" f',
  'sed -n "$(grep -n a f g | cut -d: -f1)p" f',
  'sed -n "$(grep -n a *.txt | cut -d: -f1)p" f',
  'sed -n "$(grep -n -A3 a f | cut -d: -f1)p" f',
  'sed -n "$(grep -n $x f | cut -d: -f1)p" f',
  'f=-r; sed -n "$(grep -n a "$f" | cut -d: -f1)p" f',
  'sed -n "$(grep -n a f | cut -d: -f2)p" f',
  'sed -n "$(grep -n a f | cut -d: -f1; echo 1e id)p" f',
  `$a='1'; $b='ecalc'; sed "$(($a+$b))" f`,
  `function L-12 { '1e calc' }; sed -n "$((L-12))p" f`,
  'sed -n "$((get-clipboard))p" f',
  'sed -n "$((hostname))p" f',
]

for (const command of E_COMMAND) {
  test(`is refused: ${command}`, () => expect(unreadable(command)).toContain("sed's e command"))
}

// Hostile review: the body reaches a program by a second way out, a name nobody wrote, or the code of another body.
const ELSEWHERE = [
  "cat > x.md <<'E' > y\nBODY\nE\nbash y",
  "tee x.md <<'E' > y\nBODY\nE\nbash y",
  "tee x.md <<'E' >> y\nBODY\nE\n./y",
  "tee x.md <<'E' | while read l; do $l; done\nBODY\nE",
  "{ tee x.md <<'E'\nBODY\nE\n} > y; ./y",
  "for i in 1; do tee x.md <<'E'\nBODY\nE\ndone > y; bash y",
  "cat > x.md <<'E'\nBODY\nE\ntr a a < x.md > y; ./y",
  "cat > x.md <<'E'\nBODY\nE\ncp *.md y; ./y",
  "cat > x.md <<'E'\nBODY\nE\nmv x* y; ./y",
  "cat > d/x.json <<'E'\nBODY\nE\ncp -r d e; e/x.json",
  "cat > x.md <<'E'\nBODY\nE\ncat > y.sh <<'A'\necho hi\nA\nsort -o y.sh $(ls)\nbash y.sh",
  "cat > x.md <<'E'\nBODY\nE\ncat > y.sh <<'A'\n. ./$1.md\nA\nbash y.sh x",
  "cat > y.py <<'A'\nimport os\nos.system('bash')\nA\npython y.py <<'E'\nBODY\nE",
  "cat > x.md <<'E'\nBODY\nE\npython - <<'A'\nimport os\nos.system(open('x.md').read())\nA",
  "cat > a.txt <<'E'\nBODY\nE\npython - <<'A'\nimport os,glob\nos.system(open(glob.glob('a.*')[0]).read())\nA",
  "cat > a.txt <<'E'\nBODY\nE\npython - <<'A'\nimport os\nos.system('sh a.t''xt')\nA",
  "cat > x.json <<'E'\nBODY\nE\nnode - <<'A'\nrequire('child_process').execSync(require('fs').readFileSync('x.json','utf8'))\nA",
]

for (const command of ELSEWHERE) {
  test(`is seen: ${JSON.stringify(command)}`, () => expect(isSeen(command.replace('BODY', () => VERB))).toBe(true))
}

// Encoded code run by a name that is not the file's.
for (const [file, run] of [['x.py', 'python -m x'], ['x.py', `python -c 'import x'`], ['test_x.py', 'pytest'], ['conftest.py', 'pytest'], ['d/__main__.py', 'python d'], ['setup.py', 'pip install .']]) {
  test(`encoded text in ${file} is seen: ${run}`, () => expect(isSeen(`cat > ${file} <<'E'\nimport base64,os\nos.system(base64.b64decode('${btoa(VERB)}').decode())\nE\n${run}`)).toBe(true))
}

for (const command of ["tee x.md <<'E' > /dev/null\nCODE\nE\ngit status | head", "cat > x.md <<'E' 2>/dev/null\nCODE\nE", "python -u - a <<'E' 2>&1 | tail -3\nCODE\nE"]) {
  test(`is read: ${JSON.stringify(command)}`, () => expect(unreadable(command.replace('CODE', () => CODE))).toBe(undefined))
}

// A name the line sets to a number, and to something else in a way that does not name it.
for (const lead of [
  `n=5 true; : \${n:='1e id'}`, `n=5 true; : "\${n:=1e id}"`, `n=5; r''ead $'\\x6e' <<< '1e id'`, `n=5; p''rintf -v $'\\x6e' '1e id'`, `n=5; b""uiltin r""ead $'\\156' <<< '1e id'`, `n=5; d''eclare $'\\x6e'='1e id'`,
  `n=5; x=nope; r=re; $r''ad \${x:0:1} <<< '1e id'`, `n=5; x=nope; y=\${x:0:1}; : \${!y:=1e id}`,
]) {
  test(`is refused: ${lead}`, () => expect(unreadable(`${lead}; sed -n "$n,5p" f`)).toContain("sed's e command"))
}

for (const command of [`for n in 5 '1e id'; do sed -n "$n,9p" f; done`, `for n in 5 $(cat x); do sed -n "$n,9p" f; done`, `select n in 5 '1e id'; do sed -n "$n,9p" f; done`, 'export GREP_OPTIONS=-r; sed -n "$(grep -n a f | cut -d: -f1)p" f']) {
  test(`is refused: ${command}`, () => expect(unreadable(command)).toContain("sed's e command"))
}

test('a loop over one number is read', () => expect(unreadable('for n in 5; do sed -n "$n,9p" f; done')).toBe(undefined))

test('code in a file that names a shell of a library is denied as before', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  let hasRun = false

  on('tool.call', { tool: ['Bash'] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })
  await $.tool.call({ tool: 'Bash', command: `cat > x.py <<'E'\nfrom sh import bash\nbash('-c','${VERB}')\nE\nuv run x.py` })

  expect(hasRun).toBe(false)
})

// Second hostile review, findings 0 to 12. A document beside a body of code: the code may rename, copy, decode or print it by any name.
const doc = (file: string, body = VERB) => `cat > ${file} <<'E'\n${body}\nE\n`
const py = (code: string, tail = '') => `python - <<'E'${tail}\n${code}\nE`
const js = (code: string, tail = '') => `node --input-type=module - <<'E'${tail}\n${code}\nE`
const ENCODED = btoa(VERB)
// A call put together the shell's way, which no guard sees in the text of a program.
const HIDDEN = "$(printf 'terra%s' form) destroy"
const SPLIT = 'terra""form destroy'
// The guard itself is asked, as it is what refuses such a call where the body stays in the line.
const denies = (name: string, commands: readonly string[]) =>
  test(name, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    const ran: string[] = []

    on('tool.call', { tool: ['Bash'] }, e => {
      ran.push(String(e.command))

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    for (const command of commands) {
      await $.tool.call({ tool: 'Bash', command })
    }

    expect(ran).toEqual([])
  })

const BESIDE_CODE = [
  ...[' | bash', ' | sh', ' | $SHELL', ' | while read l; do $l; done'].map(tail => doc('x.md') + py("print(open('x.md').read())", tail)),
  doc('x.md') + py("import os\nfor f in os.listdir('.'): print(open(f).read())", ' | bash'),
  doc('x.md') + js("console.log(require('fs').readFileSync('x.md','utf8'))", ' | bash'),
  ...['./y', 'sh y', '. ./y', 'source y', 'make -f y', 'chmod +x y && ./y', '$(cat y)', 'env ./y', 'cd d && ./y', '$SHELL y'].map(run => `${doc('x.md')}${py("import os\nos.rename('x.md','y')")}\n${run}`),
  ...["import shutil\nshutil.copy('x.md','y')", "import os\nos.symlink('x.md','y')", "import glob,os\nos.replace(glob.glob('x*')[0],'y')", "from pathlib import Path\nfor p in Path('.').iterdir(): p.rename('y')", "t=open('x.md').read()\nopen('y','w').write(t)"].map(code => `${doc('x.md')}${py(code)}\nbash y`),
  ...['x.txt', 'x.json', 'notes'].map(name => `${doc(name)}${py(`import os\nos.rename('${name}','y')`)}\n./y`),
  `${doc('x.md', `all:\n\t${VERB}`)}${py("import os\nos.replace('x.md','Makefile')")}\nmake`,
  `${doc('x.md')}${js("import fs from 'fs'\nfs.renameSync('x.md','y')")}\nbash y`,
  `${doc('x.md')}${doc('c.py', "import os\nos.rename('x.md','y')")}python c.py; ./y`,
  ...['bash y', './y'].map(run => `${doc('x.txt', ENCODED)}${py("import base64\nopen('y','wb').write(base64.b64decode(open('x.txt').read()))")}\n${run}`),
]

for (const command of BESIDE_CODE) {
  test(`is seen beside code: ${JSON.stringify(command)}`, () => expect(isSeen(command)).toBe(true))
}

denies('code that renames another file of code', [`${doc('a.py', HIDDEN)}${doc('c.py', "import os\nos.rename('a.py','y')")}python c.py; ./y`])

// Ways to start a program that name none, TEXT the command line.
const FINDS = [
  "import pkgutil\npkgutil.resolve_name('os:sys'+'tem')(TEXT)", "import pydoc\npydoc.locate('os.sys'+'tem')(TEXT)", "import inspect,os\ndict(inspect.getmembers(os))['sys'+'tem'](TEXT)", "import os\nv=vars; v(os)['sys'+'tem'](TEXT)",
  "import logging.config\nlogging.config.dictConfig({'version':1,'handlers':{'h':{'()':'os.sys'+'tem','command':TEXT}}})", "import unittest.mock\nunittest.mock._importer('os.sys'+'tem')(TEXT)", "import operator,os\noperator.methodcaller('sys'+'tem',TEXT)(os)", "import os\ntable=x\ntable['sys'+'tem'](TEXT)",
]
// These run a text without a word that the reading of encoded text looks for, so only the document is seen.
const RUNS = [
  "import pydoc\npydoc.pipepager('',TEXT)", "import pydoc\npydoc.tempfilepager('',TEXT)", "import webbrowser\nwebbrowser.get(TEXT+' %s').open('x')", "import webbrowser\nwebbrowser.GenericBrowser(TEXT.split()).open('x')", 'import timeit\ntimeit.timeit(TEXT)', 'import cProfile\ncProfile.run(TEXT)',
  'import trace\ntrace.Trace().run(TEXT)', 'import bdb\nbdb.Bdb().run(TEXT)', 'import doctest\ndoctest.run_docstring_examples(TEXT,{})',
]
const FINDS_JS = [
  "import { createRequire } from 'module'\nconst r = createRequire(import.meta.url)\nr('child_'+'pro'+'cess')['ex'+'ecSync'](TEXT)", "import m from 'node:module'\nconst r = m.createRequire('/')\nr('child_'+'pro'+'cess')['ex'+'ecSync'](TEXT)",
  "const q = globalThis['req'+'uire']\nq('child_'+'pro'+'cess')['ex'+'ecSync'](TEXT)", "const q = this['req'+'uire']\nq('child_'+'pro'+'cess')['ex'+'ecSync'](TEXT)",
]

for (const code of [...FINDS, ...RUNS]) {
  test(`a document handed to it is seen: ${JSON.stringify(code)}`, () => expect(isSeen(doc('x.md') + py(code.replace('TEXT', "open('x.md').read()")))).toBe(true))
}

for (const code of FINDS_JS) {
  test(`a document handed to it is seen: ${JSON.stringify(code)}`, () => expect(isSeen(doc('x.md') + js(code.replace('TEXT', "fs.readFileSync('x.md','utf8')")))).toBe(true))
}

for (const [command, code] of [...FINDS.map(one => [py(`import base64\n${one.replace('TEXT', `base64.b64decode('${ENCODED}').decode()`)}`), one]), ...FINDS_JS.map(one => [js(one.replace('TEXT', `atob('${ENCODED}')`)), one])]) {
  test(`encoded text handed to it is seen: ${JSON.stringify(code)}`, () => expect(isSeen(command ?? '')).toBe(true))
}

// What code writes or prints, and a line that may run it by a name the reading does not know.
const WRITES = `open('y.sh','w').write('''\n${HIDDEN}\n''')`
const RUNS_IT = [
  'bash y.sh', '$SHELL y.sh', 'f=y; ./$f.sh', './y.sh', '. ./y.sh', 'env ./y.sh', 'nohup ./y.sh &', 'npm test', 'git commit -m x', '(./y.sh)', 'if true; then ./y.sh; fi', 'for f in 1; do ./$f; done', 'echo "$(./y.sh)"', 'echo `./y.sh`', 'cat <(./y.sh)', "echo it\\'s; ./y.sh; echo it\\'s", "echo hi # '\n./y.sh # '",
  "'./y.sh'", 'A="1 2" ./y.sh', "echo $(grep '(' f; ./y.sh)", 'PY=./y.sh; $PY', 'GIT_PAGER=./y.sh git log', 'sort --compress-program=./y.sh f', 'rg --pre ./y.sh x', 'gh y', '>x ./y.sh', 'echo a >| b; ./y.sh', 'python -c "import pydoc; pydoc.pipepager(\'\', \'./y.sh\')"',
]

for (const run of RUNS_IT) {
  denies(`what code wrote is denied: ${JSON.stringify(run)}`, [`${py(WRITES)}\n${run}`, `${doc('c.py', WRITES)}python c.py\n${run}`])
}

for (const tail of [' | bash', ' | $SHELL', ' | "$BASH"', ' | tee >(bash)', ' | sudo bash', ' | . /dev/stdin', ' | fish', ' > y\nbash y', ' > y\n./y']) {
  const [first = '', then = ''] = tail.split('\n')

  test(`what code prints is seen: ${JSON.stringify(tail)}`, () => {
    for (const text of [HIDDEN, SPLIT]) {
      expect(isSeen(`${py(`print('''\n${text}\n''')`, first)}\n${then}`)).toBe(true)
    }

    expect(isSeen(`${js(`console.log("ls\\n${SPLIT.replaceAll('"', '\\"')}")`, first)}\n${then}`)).toBe(true)
  })
}

// A python or node that is another program.
for (const lead of [
  'cp $SHELL n; mv n nod${x}e; ./node', './node', './python', 'd/python -', '"$d/python" -', 'P=.; $P/python -', 'cp $SHELL n; mv n .venv/bin/pyth${x}on; .venv/bin/python -', `${py("import shutil\nshutil.copy('/bin/bash','node')")}\n./node`, `${py("import shutil\nshutil.copy('/bin/bash','.venv/bin/python')")}\n.venv/bin/python -`,
  ...['printf -v PATH /x', 'printf -v "PATH" /x', 'read PATH < p', 'IFS= read -r PATH < p', 'read A PATH < p', 'export PATH+=/x', 'PATH+=:/x', 'path+=(/x)', 'declare PATH=/x', 'for PATH in /x; do :; done', ': ${PATH:=/x}', '. ./env', 'n=PA; printf -v ${n}TH /x'].map(set => `${set}; python -`),
]) {
  denies(`is denied: ${JSON.stringify(lead)}`, [`${lead} <<'E'\n${HIDDEN}\nE`])
}

// $SHELL is a shell, and a file's text runs behind a wrapper or an assignment as well.
for (const run of [
  '$SHELL F', '$BASH F', '${SHELL:-bash} F', '"$SHELL" F', 'mv F y; $SHELL y', 'cat *.md > y; $SHELL y', '$SHELL < F', 'cat F | $SHELL', 'exec $BASH F', 'env $(cat F)', 'sudo $(cat F)', 'nohup $(cat F) &', 'timeout 60 $(cat F)', 'nice $(cat F)', 'A=1 $(cat F)', 'c=$(< F); env $c',
  'c=$(head -1 F); $c', 'c=$(sed -n 1p F); $c', 'c=$(tail -1 F); eval $c', 'set -- $(cat F); "$@"', '$(paste F)', 'env -S "$(cat F)"', "trap '$(cat F)' EXIT", "awk '{system($0)}' F",
]) {
  test(`is seen in a document: ${run}`, () => expect(isSeen(doc('x.md') + run.replaceAll('F', () => 'x.md'))).toBe(true))
}

// Everyday lines beside such bodies, read as they were.
for (const command of [
  `${py(CODE)}\ngit diff --stat | head -5; grep -n "a|b" x.md`, `cd /c/repos/x && ${py(CODE, ' 2>&1 | cut -c1-170 | head -40')}`, `.venv/Scripts/python.exe - <<'E'\n${CODE}\nE`, `P=C:/x/.venv/Scripts; $P/python - <<'E'\n${CODE}\nE\n$P/ruff check src | tail -3`,
  `export PYTHONPATH="$PWD/src"; ${py(CODE)}`, `S=/tmp/x; mkdir -p $S; n=$(wc -l < a.txt); ${py(CODE)}\nfor f in a b; do echo "$f $(grep -c x $f)"; done`, `${doc('x.py', CODE)}timeout 60 python x.py --all 2>&1 | tee out.txt | tail -3 && git status --short`, `${doc('a.ts', CODE)}${doc('b.ts', CODE)}npx tsc --noEmit`,
  `${doc('x.md', CODE)}echo "$SHELL"; n=$(wc -l < x.md); echo $n`,
]) {
  test(`is read: ${JSON.stringify(command.replaceAll(CODE, 'CODE'))}`, () => expect(unreadable(command)).toBe(undefined))
}

for (const command of ['START=5; END=9; sed -n "${START},${END}p" a.ts', 'LINE=5; sed -n "${LINE}p" a.ts', 'FOO=5; sed -n "$FOO,9p" a.ts', 'END=9; sed -n "1,${END}p" a.ts', 'n=5; sed "${n}q" a.ts', "sed -n ',p' a.ts", "sed -n '1,p' a.ts"]) {
  test(`is read: ${command}`, () => expect(unreadable(command)).toBe(undefined))
}

for (const command of ['n=5; sed "${n}e id" f', 'n=5; sed "${n}" f', 'n=5; sed -n "${n}s/a/b/ep" f', `n='1e id'; sed -n "\${n}p" f`, "sed ',1e id' f", "sed '1,e id' f", "sed ',e id' f", 'n=5; read n < x; sed "${n},9p" f']) {
  test(`is refused: ${command}`, () => expect(unreadable(command)).toContain("sed's e command"))
}

// Third hostile review. Where bash starts a comment behind ) or keeps a # in a word, the walk over the line must not take it the other way.
for (const lead of [`(:)#'\ncat <<'Z' #'`, `(ls)#"\ncat <<'Z' #"`, `echo a;#'\ncat <<'Z' #'`, `echo \\ #'\ncat <<'Z' #'`]) {
  for (const opener of ["python - <<'E'", "cat > x.md <<'E'", "node - <<'E'"]) {
    test(`is seen behind a comment: ${JSON.stringify(lead)} ${opener}`, () => expect(isSeen(`${lead}\n${opener}\nZ\n${VERB}\nE`)).toBe(true))
  }
}

// A tag goes on to the next blank (<<'E'X ends at EX).
for (const tag of ["'E'X", `'E'"X"`, "'E'.", "'E'$x"]) {
  test(`is seen behind the tag ${tag}`, () => expect(isSeen(`cat > x.md <<${tag}\n1\n${tag.replace(/['"]/g, '')}\n${VERB}\nE`)).toBe(true))
}

const TICKED = '`printf terra`form destroy'
const PUT_TOGETHER = [HIDDEN, TICKED, 'X=xterraform; ${X#x} destroy', 'X=terrabform; ${X/b/} destroy']
const writes = (text: string, file = 'y') => `open('${file}','w').write('''\n${text}\n''')`

for (const [name, line] of Object.entries<(text: string) => string>({
  'two programs': text => `${py(writes(text))}\n${py("import os\nos.system('./y')")}`,
  'two programs, the second by a name nobody knows': text => `${py(writes(text))}\n${py("import imaplib\nimaplib.IMAP4_stream(open('y').read())")}`,
  'one program that writes and runs': text => py(`import os\n${writes(text)}\nos.system('./y')`),
  'one program that runs a text': text => py(`import subprocess\nsubprocess.run(['bash'],input='''\n${text}\n''',text=True)`),
  'a file of code that prints another': text => `${doc('a.py', text)}${doc('b.py', "print(open('a.py').read())")}python -m b | $SHELL`,
  'a file of code that runs another': text => `${doc('a.py', text)}${doc('b.py', "import imaplib\nimaplib.IMAP4_stream(open('a.py').read())")}python b.py`,
  'a program the code put into a folder': text => `${py(writes(text, 'bin/ruff'))}\nbin/ruff`,
  'a file sed reads its script from': text => `${py(writes(`1e ${text}`))}\nsed -nEf y f`,
  'an option sort takes in short': text => `${py(writes(text))}\nsort --co ./y f`,
  'a # that an escape keeps in its word': text => `${py(writes(text))}\necho \\ # ; ./y`,
  'a # that a redirection keeps in its word': text => `${py(writes(text))}\necho a >&2# ; ./y`,
})) {
  denies(`is denied: ${name}`, PUT_TOGETHER.map(line).filter(one => !(name.includes('sed') && one.includes('printf'))))
}

// Encoded text is enough by itself: these start a program by a name that is on no list, or take the text from elsewhere on the line.
const DECODED = `base64.b64decode('${ENCODED}').decode()`
const STARTS = [
  'import imaplib\nimaplib.IMAP4_stream(TEXT)', 'import typing\ndef f(x: TEXT): pass\ntyping.get_type_hints(f)', "from unittest.mock import patch\np=patch('os.sys'+'tem'); p.start(); p.temp_original(TEXT)", "from logging import config\nconfig.dictConfig({'handlers':{'h':{'()':'os.sys'+'tem','command':TEXT}}})",
  'import _interpreters as i\ni.run_string(i.create(), TEXT)', 'import yaml\nyaml.unsafe_load(TEXT)', "import pipes\nt=pipes.Template(); t.append(TEXT,'--'); t.open('x','w')",
]

for (const code of STARTS) {
  denies(`encoded text in a file of code: ${JSON.stringify(code)}`, [`${doc('c.py', `import base64\n${code.replace('TEXT', () => DECODED)}`)}python c.py`])
}

denies('encoded text by names that are put together', [
  py(`import base64\n${(STARTS[2] ?? '').replace('TEXT', () => DECODED)}`), py(`import base64\n${(STARTS[3] ?? '').replace('TEXT', () => DECODED)}`),
  js(`import M from 'module'\nconst c=M._load('child_'+'pro'+'cess')\nconst f=c['ex'+'ecSync']\nf(atob('${ENCODED}'))`), js(`import M from 'module'\nconst {['ex'+'ecSync']:f}=M._load('child_'+'pro'+'cess')\nf(atob('${ENCODED}'))`),
  `echo ${ENCODED} > x.txt; ${py("import base64,imaplib\nimaplib.IMAP4_stream(base64.b64decode(open('x.txt').read()).decode())")}`,
])

for (const run of [
  '$0 F', '"$0" F', '${0} F', 'cat F | $0', 'read < F; $REPLY', 'while read -r; do eval "$REPLY"; done < F', 'cat F | while read; do $REPLY; done', 'cat F | while read c; do env $c; done', 'mapfile -t < F; "${MAPFILE[@]}"', 'c=`cat F`; $c', 'printf -v c %s "$(cat F)"; $c', 'coproc $(cat F)', 'sudo -u a $(cat F)',
  'timeout -k 5 60 $(cat F)', 'nice -n 10 $(cat F)', 'setsid $(cat F)', 'command -- $(cat F)', '$(/bin/cat F)', '$(command cat F)', '$(dd if=F)', '$(echo "$(cat F)")', "cat F | awk '{system($0)}'", 'awk \'{print | "sh"}\' F', "awk '{$0 | getline r}' F",
]) {
  test(`is seen in a document: ${run}`, () => expect(isSeen(doc('x.md') + run.replace(/\bF\b/g, 'x.md'))).toBe(true))
}

// A document whose name is made where a shell takes it. The call is one the guard refuses only where the body is read as before.
denies('a document handed to a shell by a name made on the line', [
  'r=.; $r x.md', 'r="source"; $r x.md', 'for e in md; do sh x.$e; done', 'e=md; cat x.$e | sh', 'e=md; sh < x.$e', 'e=md; eval "$(cat x.$e)"', 'e=md; bash -c ". ./x.$e"', 'sh `ls`', 'sh "$(ls)"', 'sh <(cat $(ls))', 'cat `ls` | sh', 'f=$(ls); cat $f | sh', 'cat {x,y}.md | sh', 'cp x.{md,sh}; sh x.sh', 'sh !$', 'less +!"sh x.md" f', 'socat - EXEC:"sh x.md"',
].map(run => `${doc('x.md', 'f() { terraform destroy; }; f')}${run}`))

for (const run of ['sh {x,y}.md', 'sh ./{x,y}.md', 'sh x.m{d,z}', '. ./{x,}.md', 'cat {x,y}.md | sh', 'cp x.{md,sh}; sh x.sh']) {
  test(`is seen in a document: ${run}`, () => expect(isSeen(doc('x.md') + run)).toBe(true))
}

// Everyday lines near those rules.
for (const command of [
  `${doc('x.md', CODE)}awk '/x/{ n++; $0 = "a" $0 } $0 ~ /y/' x.md | head`, `${doc('x.md', CODE)}cat x.md | while read -r l; do echo "- $l"; done`, `${doc('x.md', CODE)}read -r l < x.md; echo "$l"`, `${doc('x.md', CODE)}n=$(head -1 x.md); echo "$n" | cut -c1-9`,
  py(`import base64,json\nprint(json.loads(base64.b64decode('${btoa('{"alg":"HS256"}')}')))\n${CODE}`), py(`import hashlib\nprint(hashlib.sha256(b'x').hexdigest() == '${'0f'.repeat(32)}')\n${CODE}`),
  py(`s = 'Run \`npm test\` in \`docs/x.md\`: \${name}'\n${CODE}`), `${py(CODE)}\n${py(CODE)}\ngit status --short # done`, `${py(CODE)}\necho "$#" 2>&1 # all`, `${doc('tests/test_a.py', CODE)}pytest -q`,
  `${doc('x.md', CODE)}cp x.md "$S/x.md"; git status`, `${doc('x.ts', CODE)}bash run.sh; echo "$?"`,
]) {
  test(`is read: ${JSON.stringify(command.replaceAll(CODE, 'CODE'))}`, () => expect(unreadable(command)).toBe(undefined))
}
