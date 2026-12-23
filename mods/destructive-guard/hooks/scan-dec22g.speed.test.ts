import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the last review backtrack, rescan or read the line again.
const LINES: string[] = [
  // Strings a code joins, and what it imports and opens.
  `python3 -c "cur.execute(${"'a' + b + ".repeat(6_000)}"`,
  `python3 -c "cur.execute(${"'a' ".repeat(15_000)}"`,
  `python3 -c "cur.execute(q);${"q = 'a'; q += 'b';".repeat(3_400)}"`,
  `python3 -c "cur.execute('drop table a');${"connect(':memory:');".repeat(3_000)}"`,
  `python3 -c "cur.execute('drop table a');${'import json;'.repeat(5_000)}"`,
  `python3 -c "cur.execute('drop table a');connect(':memory:');${'import '.repeat(8_500)}"`,
  // Loops over a folder.
  `python3 -c "rmtree(p);${"for x in r.rglob('a'):".repeat(2_700)}"`,
  `python3 -c "rmtree(p);${'for x in listdir('.repeat(3_500)}"`,
  `python3 -c "rmtree(p);${'for x in a('.repeat(5_500)}"`,
  `python3 -c "rmtree(p);${'for x in a((b)(c)).'.repeat(3_200)}"`,
  `python3 -c "rmtree(p);for x in listdir(a): ${'if &&'.repeat(12_000)}"`,
  `python3 -c "rmtree(p);${"for x in listdir('.'): if &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& ".repeat(1_000)}"`,
  `python3 -c "${"rmtree(join('.','a',".repeat(3_000)}"`,
  `python3 -c "rmtree(join(getcwd(), [${"'a',".repeat(15_000)}"`,
  // Places kept in a variable, and files piped into a client.
  'T=$HOME;rm $T;'.repeat(4_500),
  'T="$PWD" '.repeat(7_000),
  '$p = '.repeat(12_500),
  '$p = (gl) '.repeat(6_300),
  'cat a.sql | psql;'.repeat(3_700),
  `echo a > b;${'cat a | '.repeat(7_900)}psql`,
  // Git's file lists.
  'git ls-files | % { rm $_ };'.repeat(2_300),
  Array.from({ length: 1_300 }, (_, i) => `for f${i} in $(git ls-files); do rm $g; done;`).join(''),
  `for f in $(git ls-files); ${'do rm '.repeat(10_000)}`,
  `git status -s | ${"grep '^??' | ".repeat(4_500)}`,
  'git diff --name-only | foreach-object -a '.repeat(1_500),
]

for (const line of LINES) {
  const command = line.slice(0, 64_000)

  test(`a long or nested command is judged quickly: ${command.slice(0, 80)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
