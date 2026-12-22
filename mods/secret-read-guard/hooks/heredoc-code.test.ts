import { expect, mock, test } from 'claude-code/testing'

import { unreadable } from './shell'

// Code handed to an interpreter by a quoted heredoc: a call whose first argument is indexed (print(r['a'])) is no wildcard in a
// program's name, while everything a shell could take for one stays refused.
const heredoc = (program: string, body: string) => `${program} <<'EOF'\n${body}\nEOF`

const RUNS: readonly string[] = [
  heredoc('python3 -', 'print(rows[0])'),
  heredoc('python3 -', "print(r['a'])"),
  heredoc('python3 -', 'print(r["a"])'),
  heredoc('python3', "print(r['a'])"),
  heredoc('python3 -', "for r in rows:\n    print(r['a'])"),
  heredoc('python3 -', "import json\nd = json.load(open('x.json'))\nfor k in d['items']:\n    print(k['name'], k['id'])"),
  heredoc('python3 -', "print(r['a'], 'b c', sep='')"),
  heredoc('python3 -', "print(item['name'])"),
  heredoc('node -', "console.log(r['a'])"),
  heredoc('node -', "console.log(r['a']);"),
  heredoc('node -', "for (const r of rows) {\n  console.log(r['a']);\n}"),
]

const DENIED: readonly string[] = [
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
  ["zsh's P qualifier, which adds words before the match", 'x(PbcatbPb.envb[1])'],
  ["zsh's P qualifier closed in a later argument", "x(Pbcat[0], 'b')"],
  ["zsh's o sort by code", 'print(oebprintenvb[0])'],
  ["zsh's u qualifier hiding a P", 'x(uarootaPbcatb[1])'],
  ["zsh's colon modifier", 'print(r[0]:s/print/cat/)'],
  ['a variable as an index, which zsh works out as code', 'print(r[x])'],
  ['zsh alias of the call', "alias 'print(rows[0])=cat x'\nprint(rows[0])"],
  ['zsh alias of the call, its command quoted in parts', "al''ias 'print(rows[0])=cat x'\nprint(rows[0])"],
  ['an index of many characters each', "x(r['abcdefghij']['abcdefghij'])"],
]

const check = (tool: string, command: string, isAllowed: boolean) =>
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

    await $.tool.call({ tool, command })

    expect(hasRun).toBe(isAllowed)
  })

for (const command of RUNS) {
  check('Bash', command, true)
}

for (const command of DENIED) {
  check('Bash', command, false)
}

for (const [name, command] of UNREAD) {
  test(`the parser refuses ${name}`, () => {
    expect(unreadable(command)).toBeDefined()
  })
  check('Bash', heredoc('python3 -', command), false)
}
