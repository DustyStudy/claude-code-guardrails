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
