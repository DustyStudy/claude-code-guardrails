import { expect, test } from 'claude-code/testing'
import { invocations, unreadable } from './shell'

// Dec 29, fourth hostile review: lines the old parser refused and the reading that sets a heredoc's body apart let through.
const VERB = 'terraform destroy -auto-approve'
const file = (name: string, body: string, write = 'cat >') => `${write} ${name} <<'E'\n${body}\nE\n`
const ran = async ($: any, on: any, commands: readonly string[]) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  const done: string[] = []

  on('tool.call', { tool: ['Bash'] }, (e: { command?: unknown }) => {
    done.push(String(e.command))

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  for (const command of commands) {
    await $.tool.call({ tool: 'Bash', command })
  }

  return done
}
const denies = (name: string, commands: readonly string[]) => test(`is denied: ${name}`, async ($, on) => expect(await ran($, on, commands)).toEqual([]))

const SCRIPT = `#!/bin/bash\n${VERB}`
const MAIN = `#!/bin/bash\nmain() {\n  ${VERB}\n}\nmain`

denies('a shell or an interpreter with < and no blank before the file', [
  ...['bash<F', 'sudo bash<F', 'wsl bash<F', 'cat F >b; bash<b', 'env sh<F', 'zsh<F', 'bash>o F', 'dash 0<F'].flatMap(run => ['x.txt', 'notes.md', 'x.py'].map(name => file(name, SCRIPT) + run.replaceAll('F', () => name))),
  ...['source<F', 'xargs<F', 'parallel<F', 'PY=bash<F; $PY F'].map(run => file('x.txt', VERB) + run.replaceAll('F', () => 'x.txt')),
])

denies("a package.json's scripts written by way of another file", [
  ...['cat w.json > package.json; npm run go', 'cat w.json > package.json && yarn go', 'tee package.json < w.json\nnpm run go', "sed 's/a/b/' w.json > package.json\nnpm run go", 'f=package.json; cat w.json > $f; pnpm go', 'cat < w.json > package.jso?; bun go', 'jq . w.json > package.json; node --run go'].map(run => file('w.json', `{"scripts": {"go": "${VERB}"}}`) + run),
  `${file('w.json', `{"scripts":{"postinstall":"${VERB}"}}`)}cat w.json > package.json && npm ci`,
])

denies('a script run by a name or a runner that is on no list', [
  `f=deploy.sh; cat > $f <<'E'\n${MAIN}\nE\nbash deploy.sh`,
  ...['npm run deploy', 'make deploy', 'just deploy', 'task deploy'].map(run => file('scripts/deploy.sh', MAIN) + run),
  ...['ssh h < F', 'f=F; ./$f', 'set -- ./F; "$@"', 'stdbuf -o0 ./F', 'tmux new -d ./F', 'x=$(gawk 1 F); $x', '`cat F`', 'at now -f F', 'crontab F', 'flock l ./F'].map(run => file('x.txt', SCRIPT) + run.replaceAll('F', () => 'x.txt')),
  ...['ssh h<F', 'wsl<F', 'su<F', 'sudo -s<F'].map(run => file('x.txt', `read c\n$c\n${VERB}`) + run.replaceAll('F', () => 'x.txt')),
])

denies("a script in a file with an interpreter's extension", [
  ...['npm run deploy', 'make deploy'].map(run => file('scripts/deploy.py', MAIN) + run),
  ...['f=F; ./$f', 'stdbuf -o0 ./F', 'tmux new -d ./F', 'ssh h<F', '`cat F`', 'cat F > package.json; npm run go'].flatMap(run => ['x.py', 'x.js'].flatMap(name => [`eval "$(echo ${VERB})"`, `main() {\n  ${VERB}; bash\n}\nmain`].map(body => file(name, body) + run.replaceAll('F', () => name)))),
])

const inPython = (code: string) => [`python - <<'E'\nimport os\n${code}\nE`, `${file('x.py', `import os\n${code}`)}python x.py`]

denies('a string that code edits', [
  "os.system('terraform OP -auto-approve'.replace('OP', 'destroy'))",
  "os.system('terraform_destroy_-auto-approve'.replace('_', ' '))",
  "os.system(' terraform destroy -auto-approve '.strip().replace('q', ''))",
  "x = 'PROG destroy -auto-approve'.replace('PROG', 'terraform')\nos.system(x)",
].flatMap(inPython).concat(`node - <<'E'\nconst cp = require('child_process')\ncp.execSync('xterraform destroy -auto-approve'.substring(1), { stdio: 'inherit' })\nE`))

denies('a name that code builds in steps', [
  "x = 'terra'\ny = x + 'form'\nos.system(y + ' destroy -auto-approve')",
  "x = 'te'\ny = x + 'rra'\nz = y + 'form'\nos.system(z + ' destroy -auto-approve')",
  "a = 't'\nb = a + 'e'\nc = b + 'r'\nd = c + 'raform'\nos.system(d + ' destroy -auto-approve')",
].flatMap(inPython))

denies("a file's text that read puts into a name the line runs", ['cat F | (read l; $l)', 'read l <<< "$(cat F)"; $l', 'IFS= read -r l < <(cat F); $l', 'cat F | (while read l; do $l; done)', 'mapfile -t a < <(cat F); "${a[@]}"', 'while read l; do $l; done <<< "$(cat F)"'].flatMap(run =>
  ['tee', 'cat >'].flatMap(write => ['x.txt', 'x.json'].map(name => file(name, VERB, write) + run.replaceAll('F', () => name))),
))

denies('what follows a body that ends at E) or E`', [
  `tee >(cat > x.md <<'E'\nfoo\nE)\n${VERB}; bash\nE`,
  `cat <(cat > x.md <<'E'\nmain() { bash; }\nE)\n${VERB}\nE`,
  `cat <(cat > x.md <<'E'\nmain() { bash; }\nE )\n${VERB}\nE`,
])

test('a body that ends at E) or E` is not set apart, whatever it holds', () => {
  for (const [open, close] of [['cat <(', ')'], ['tee >(', ')'], ['x=$(', ')'], ['x=`', '`']]) {
    expect(invocations(`${open}cat > x.md <<'E'\nfoo\nE${close}\n${VERB}\nE`, /^terraform$/).some(words => words.includes('destroy'))).toBe(true)
  }
})

denies('code that node or python loads by its name', [
  ...['node -e "require(\'./x\')"', "node -p 'require(`./x`)'"].map(run => file('x.js', "const cp = require('child_process')\nfor (const a of ['destroy']) cp.execSync(`terraform ${a} -auto-approve`)") + run),
])

const LOOP = "const cp = require('child_process')\nfor (const a of ['destroy']) cp.execSync(`terraform ${a} -auto-approve`)"

denies('code that is loaded by its whole name, its folder or a line piped to node', [
  ...["node -e \"require('./N')\"", "node --eval=\"require('./N')\"", "node -pe \"require('./N')\"", "node -e 'require(\"./\"+\"N\")'", "node -e 'eval(require(\"fs\").readFileSync(\"N\",\"utf8\"))'", "node -e \"require('child_process').fork('./N')\"", "bun -e \"require('./N')\"", "node -e require\\(\\'./N\\'\\)"].flatMap(run => ['x.js', 'd/x.cjs', 'x.test.js'].map(name => file(name, LOOP) + run.replaceAll('N', () => name))),
  `${file('x.js', LOOP)}echo "require('./x')" | node -`,
  ...['node -e "require(\'./d\')"', "node -p 'require(\"./d\")'"].map(run => file('d/index.js', LOOP) + run),
])

denies('a script that sources a file or feeds xargs, beside a runner that is on no list', [`. ./env\n${VERB}`, `source ~/env\n${VERB}`, 'echo destroy -auto-approve | xargs terraform'].flatMap(body =>
  ['crontab F', 'systemd-run F', 'tmux -f F new', 'direnv allow F'].map(run => file('x.yml', body) + run.replaceAll('F', () => 'x.yml')),
))

denies('a script that is put where git or a shell runs it later', ['.git/hooks/pre-push', '.husky/pre-commit', '.envrc'].flatMap(place =>
  [`cat x.txt > ${place}`, `cat x.txt >> "${place}"`, `tee ${place} < x.txt`].flatMap(run => [SCRIPT, MAIN].map(body => file('x.txt', body) + run)),
))

test('a line E) does not end a body that stands in no $( ), <( ) or >( )', () => {
  for (const line of [`cat > x.md <<'E'\nfoo\nE)\n${VERB}\nE`, `{ cat > x.md <<'E'\nfoo\nE)\n${VERB}\nE\n}`, `cat > x.md <<'E'\n$(cat <<'F'\nE)\n${VERB}\nE\ngit status`]) {
    expect(invocations(line, /^terraform$/)).toEqual([])
  }
})

// Everyday lines near those rules, read as they were.
const CODE = "rows = {}\nfor f in rows:\n    print(rows[f][0], f'${f}' if f else `x`)\nif x*[0] == 1: [a-z]*"

for (const command of [
  `${file('x.md', `Run it with a plain shell.\n${CODE}`)}git add x.md && git commit -m x`,
  `${file('x.json', `{"name": "x", "a": ["b"]}\n${CODE}`)}npm test`,
  `${file('x.md', `Use bash scripts/x.sh here.\n${CODE}`)}wc -l x.md; git status`,
  `${file('x.json', `{"scripts": {"a": "b"}}\n${CODE}`)}cat x.json | head -5`,
  `${file('x.py', `import subprocess\n${CODE}`)}python x.py`,
  `${file('x.py', `def main(): return ' bash '\n${CODE}`)}python x.py; npx tsc --noEmit | head -40`,
  `mkdir -p d/x && cd d/x && ${file('../x.py', `import subprocess\n${CODE}`)}python --version; python ../x.py`,
  `${file('tests/test_a.py', CODE)}python -m pytest -q`,
  `${file('a/x.py', CODE)}python -m a.x`,
  `${file('x.md', CODE)}ls | while read -r l; do echo "$l"; done`,
  `${file('x.md', `(see E)\n${CODE}`)}git status`,
  `${file('x.md', `Read the source of x here.\nsource code is in src\nE)\n${CODE}`)}git add x.md && git commit -m x`,
  `${file('x.py', `import subprocess\n${CODE}`)}python x.py; python -c "print(1)"`,
  `sort<x.txt; ${`python - <<'E'\n${CODE}\nE`}`,
]) {
  test(`is read: ${JSON.stringify(command.replaceAll(CODE, 'CODE'))}`, () => expect(unreadable(command)).toBe(undefined))
}
