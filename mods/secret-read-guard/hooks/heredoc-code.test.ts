import { expect, mock, test } from 'claude-code/testing'

import { unreadable } from './shell'

// Code handed to an interpreter by a quoted heredoc: an index as a call's first argument (print(r['a'])) reads as a wildcard in a
// program's name, so it is refused, and the deny says to give the value a name first. In a program that is the whole line, a print of it
// alone on its line runs.
const heredoc = (program: string, body: string) => `${program} <<'EOF'\n${body}\nEOF`

const RUNS: readonly string[] = [
  heredoc('python3 -', 'x = rows[0]\nprint(x)'),
  heredoc('python3 -', "for r in rows:\n    x = r['a']\n    print(x)"),
  heredoc('node -', "const x = r['a']\nconsole.log(x)"),
]

const PRINTED: readonly string[] = [
  heredoc('python3 -', 'print(rows[0])'),
  heredoc('python3 -', "print(r['a'])"),
  heredoc('python3 -', 'print(r["a"])'),
  heredoc('python3', "print(r['a'])"),
  heredoc('python3 -', "for r in rows:\n    print(r['a'])"),
  heredoc('python3 -', "import json\nd = json.load(open('x.json'))\nfor k in d['items']:\n    print(k['name'], k['id'])"),
  heredoc('python3 -', "print(r['a'], 'b c', sep='')"),
  heredoc('python3 -', "print(item['name'])"),
  heredoc('python3 -', 'print(r[-1])'),
  heredoc('python3 -', "print(r['a'],r['b'])"),
  heredoc('python3 -', 'print(rows[0])  # the first'),
  "python3 - 2>&1 <<'EOF'\nprint(rows[0])\nEOF",
  "cd web && python3 - <<'EOF' | head -5\nprint(rows[0])\nEOF",
  heredoc('node -', "console.log(r['a'])"),
  heredoc('node -', "console.log(r['a']);"),
  heredoc('node -', "for (const r of rows) {\n  console.log(r['a']);\n}"),
]

// Beside another command, or where the program does more than print it.
const INDEXED: readonly string[] = [
  'ls; ' + heredoc('python3 -', 'print(rows[0])'),
  heredoc('python3 -', 'print(rows[0])') + '\nls',
  heredoc('python3 -', 'x = 1; print(rows[0])'),
  heredoc('python3 -', 'import os\nprint(rows[0])'),
  heredoc('python3 -', "rows = open('.en' + 'v').readlines()\nprint(rows[0])"),
  heredoc('python3 -', "from pathlib import Path\nrows = Path(p).read_text()\nprint(rows[0])"),
  heredoc('node -', "const r = require('child_process')\nconsole.log(r['a'])"),
]

const DENIED: readonly string[] = [
  heredoc('python3 -', "from os import environ as e\nprint(e['API_TOKEN'])"),
  // Any call but a print may run what the index names, or what a later argument holds.
  heredoc('python3 -', 'import os\nc = ["cat .env"]\nos.system(c[0])'),
  heredoc('python3 -', 'import os\nc = ["printenv"]\nos.system(c[0])'),
  heredoc('python3 -', 'import os\nfor c in [["cat .env"]]:\n    os.system(c[0])'),
  heredoc('python3 -', 'import subprocess\nc = [["cat", ".env"]]\nsubprocess.run(c[0])'),
  heredoc('python3 -', 'import subprocess\nsubprocess.run(c[0], input="printenv")'),
  heredoc('python3 -', 'go(c[0], "printenv")'),
  heredoc('node -', 'const c = ["cat .env"]\nexecSync(c[0])'),
  // A print beside one, and a print that is another call.
  heredoc('python3 -', 'import os\nc = ["cat .env"]\nx = c[0]\nos.system(x)\nprint(c[0])'),
  heredoc('python3 -', 'import os\nprint = os.system\nc = ["cat .env"]\nprint(c[0])'),
  heredoc('python3 -', 'from os import system as print\nc = ["cat .env"]\nprint(c[0])'),
  heredoc('python3 -', 'def print(c):\n    go(c)\nc = ["cat .env"]\nprint(c[0])'),
  heredoc('node -', 'console.log = go\nconst c = ["cat .env"]\nconsole.log(c[0])'),
  heredoc('node -', 'const console = {log: go}\nconst c = ["cat .env"]\nconsole.log(c[0])'),
  // What is printed reaches a shell.
  heredoc('python3 -', 'c = ["cat .env"]\nprint(c[0], file=p)'),
  heredoc('python3 -', 'import sys\nsys.stdout = p\nc = ["cat .env"]\nprint(c[0])'),
  'python3 - <<\'EOF\' | sh\nc = ["cat .env"]\nprint(c[0])\nEOF',
  'python3 - <<\'EOF\' |\nc = ["cat .env"]\nprint(c[0])\nEOF\nsh',
  '{ python3 - <<\'EOF\'\nc = ["cat .env"]\nprint(c[0])\nEOF\n} | sh',
  'python3 - <<\'EOF\' > x.sh\nc = ["cat .env"]\nprint(c[0])\nEOF\nsh x.sh',
  'bash <(python3 - <<\'EOF\'\nc = ["cat .env"]\nprint(c[0])\nEOF\n)',
  // What the body is checked for stays checked.
  heredoc('python3 -', "print(rows[0])\nprint(open('.env').read())"),
  heredoc('python3 -', "import os\nprint(rows[0])\nos.system('cat .env')"),
  heredoc('python3 -', "import subprocess\nprint(r['a'])\nsubprocess.run('cat .env', shell=True)"),
  heredoc('node -', "console.log(r['a'])\nconsole.log(require('fs').readFileSync('.env', 'utf8'))"),
  // A body a shell reads, and commands after the body's real end.
  heredoc('bash -s', 'print(rows[0])\ncat .env'),
  heredoc('/bin/b?sh', 'print(rows[0])'),
  heredoc('python3 -', 'print(rows[0])') + '\ncat .env',
  "python3 - <<'EOF' | sh\nprint(rows[0])\ncat .env\nEOF",
  "python3 - <<-'EOF'\n\tprint(rows[0])\n\tEOF\ncat .env",
  "python3 - <<'A' <<'B'\nprint(rows[0])\nA\nprint(rows[0])\nB\ncat .env",
  'python3 - <<EOF\nprint(rows[0])\n$(cat .env)\nEOF',
]

// Refused by the parser itself, the word read as a program's.
const UNREAD: readonly (readonly [string, string])[] = [
  ['a glob on its own line', '/usr/bin/c[a]t x'],
  ['a glob on its own line beside a call', "print(c[a]t)\nc[a]t x"],
  ['the same word outside its call', "print(r['a'])\nr['a'] x"],
  ['a glob in a call', 'print(c?t[0])'],
  ['a path in a call', 'print(/usr/bin/c[a]t)'],
  ['words after the word in a call', 'print(c[0] x)'],
  ['words after the call', 'print(rows[0]) x'],
  ['a pipe after the call', 'print(rows[0]) | sh'],
  ['a command before the call', 'true; print(rows[0])'],
  ['a wrapper before the call', 'sudo print(rows[0])'],
  ['a wrapper on the line before', 'sudo \\\nprint(rows[0])'],
  ['a pipe on the line before', 'echo x |\nprint(rows[0])'],
  ['a redirection into it', 'print(rows[0]) <<< x'],
  ['a keyword before a subshell', 'time(rows[0])'],
  ['a keyword before a subshell, on its own line', 'if true\nthen(rows[0])\nfi'],
  ['negation before a subshell', '!(rows[0])'],
  ['a shell named by the call', "bash(r['x'])"],
  ['a shell the glob can stand for', "ba(s['h'])"],
  ['an interpreter the glob can stand for', "pytho(n['3'])"],
  ['printenv by a glob, which zsh reads with its qualifiers off', "print(en['v'])"],
  ['printenv by a glob of two indexes', "print(e['n']['v'])"],
  ['a command that prints the environment', "printenv(r['a'])"],
  ['source by a glob', "source(_['e'])"],
  ["a word of an array, which zsh runs with \"${a[@]}\"", 'a=(\ncat(r[0])\nx\n)\n"${a[@]}"'],
  ['a word of a zsh for list', 'for p (\ncat(r[0])\n) $p x'],
  ["zsh's e qualifier, which runs code", "print(e['x y'])"],
  ["zsh's e qualifier with a letter for its quote", 'print(ebprintenvb[0])'],
  ["zsh's e qualifier after another", 'print(rebprintenvb[0])'],
  ["zsh's P qualifier, which adds words before the match", 'print(PbcatbPb.envb[1])'],
  ["zsh's P qualifier closed in a later argument", "print(Pbcat[0], 'b')"],
  ["zsh's o sort by code", 'print(oebprintenvb[0])'],
  ["zsh's u qualifier hiding a P", 'print(uarootaPbcatb[1])'],
  ["zsh's colon modifier", 'print(r[0]:s/print/cat/)'],
  ['a variable as an index, which zsh works out as code', 'print(r[x])'],
  ['zsh alias of the call', "alias 'print(rows[0])=cat x'\nprint(rows[0])"],
  ['zsh alias of the call, its command quoted in parts', "al''ias 'print(rows[0])=cat x'\nprint(rows[0])"],
  ['an index of many characters each', "print(r['abcdefghij']['abcdefghij'])"],
]

const check = (tool: string, command: string, isAllowed: boolean, says = '') =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const ran = await $.tool.call({ tool, command })

    expect(hasRun).toBe(isAllowed)
    expect(ran.deny ?? '').toContain(says)
  })

for (const command of INDEXED) {
  check('Bash', command, false, 'give the value a name first')
}

for (const command of [...RUNS, ...PRINTED]) {
  check('Bash', command, true)
}

for (const command of DENIED) {
  check('Bash', command, false)
}

for (const [name, command] of UNREAD) {
  test(`the parser refuses ${name}`, () => {
    // The whole command is asked about first, as a guard does; then its body alone.
    unreadable(heredoc('python3 -', command))
    expect(unreadable(command)).toBeDefined()
  })
  check('Bash', heredoc('sh -s', command), false)
  check('Bash', heredoc('python3 -', command) + '\nls', false)
}
