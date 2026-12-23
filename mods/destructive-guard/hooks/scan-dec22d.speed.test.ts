import { expect, test } from 'claude-code/testing'

// Lines built to make the fourth batch of Dec 22 rules backtrack, rescan or read the line again.
const LINES: string[] = [
  // F617: many git calls, each with a value git runs.
  Array.from({ length: 2_500 }, (_, i) => `git -c core.pager=x${i} a`).join(';'),
  Array.from({ length: 600 }, (_, i) => `git -c core.pager=x${i} a`).join(';'),
  Array.from({ length: 600 }, (_, i) => `GIT_PAGER='x${i} a' git log`).join(';'),
  // F379, F283, F282: inline code with many strings.
  `python3 -c "import os; os.system(${Array.from({ length: 6_000 }, (_, i) => `'a${i}'`).join(',')})"`,
  `python3 -c "import os; os.system(${Array.from({ length: 5_000 }, (_, i) => `'rm a${i}'`).join(',')})"`,
  `python3 - <<'EOF'\nimport os; os.system('x $(case x in x) ${'rm a;'.repeat(10_000)}')\nEOF`,
  `python3 - <<'EOF'\nimport os; ${Array.from({ length: 200 }, (_, i) => `os.system('x $(case x in x) ${i}${Array.from({ length: 20 }, (_, j) => `;rm a${i}x${j}`).join('')}');`).join('')}\nEOF`,
  `awk '${'|  '.repeat(20_000)}'`,
  `Rscript -e 'system2("a"${' c('.repeat(20_000)})'`,
  `Rscript -e 'system2("a"${' args '.repeat(10_000)})'`,
  // F374: SQL in code, and long strings that may only be written.
  `python3 -c "c.execute('DROP TABLE a'); ${"x='''\n'''; ".repeat(4_500)}"`,
  `python3 -c "c.execute(${"'DELETE FROM a', ".repeat(3_500)})"`,
  `python3 -c "${'.execute '.repeat(7_000)}"`,
  `python3 -c "mongo ${'.drop( '.repeat(8_000)}"`,
  `python3 -c "mongo ${'.remove({ '.repeat(6_000)}"`,
  // F378: substitutions and braces.
  `${'$(echo '.repeat(9_000)}`,
  `${'$(echo '.repeat(500)}rm${')'.repeat(500)} -rf ~`,
  `${'$(which x) '.repeat(5_500)}`,
  `${'r{m..m} '.repeat(7_500)}`,
  `${'\x60which '.repeat(8_000)}`,
  `${'$X -rf a;'.repeat(6_500)}`,
  // F669, F775: options, schedules and wrappers.
  Array.from({ length: 600 }, (_, i) => `tar --to-command=x${i} a`).join(';'),
  Array.from({ length: 2_200 }, (_, i) => `tar --to-command=x${i} a`).join(';'),
  `tar ${Array.from({ length: 3_000 }, (_, i) => `--to-command=x${i}`).join(' ')}`,
  `make --eval='${'@ '.repeat(20_000)}'`,
  `make --eval='${'$(shell '.repeat(7_000)}'`,
  `echo '${'1 '.repeat(30_000)}' | crontab -`,
  `echo '${'1'.repeat(60_000)}' | crontab -`,
  `${'crontab '.repeat(8_000)}`,
  `${'logsave -a '.repeat(5_500)}`,
  `${'choom -n '.repeat(7_000)}`,
  // F365
  `${'echo .git | xargs rm x;'.repeat(2_500)}`,
  `Get-Item ${'a,'.repeat(28_000)}b | Remove-Item`,
  `Get-Item ${'a, '.repeat(18_000)}b | Remove-Item`,
  `Get-ChildItem x ${'-Filter * '.repeat(6_000)}| Remove-Item`,
  // The fifth batch: short names, an expiry for one call, and bundled flags.
  'GIT~1 '.repeat(10_000),
  `rm GIT~${'1'.repeat(60_000)}x`,
  Array.from({ length: 1_500 }, (_, i) => `git -c gc.x${i}=1 repack -a`).join(';'),
  `gh api -${'i'.repeat(60_000)}`,
  `fd . -${'HI'.repeat(30_000)}`,
  `lvresize ${'-yL +1G '.repeat(7_000)}`,
]
const inputs: Record<string, unknown>[] = [
  ...LINES.map(line => ({ tool: 'Bash', command: line.slice(0, 64_000) })),
  // F568: what another server's tool is handed.
  { tool: 'mcp__x__run', commands: Array.from({ length: 190 }, (_, i) => ({ command: `echo ${i} ${'a '.repeat(150)}` })) },
  { tool: 'mcp__x__run', items: Array.from({ length: 5_000 }, (_, i) => ({ command: `echo ${i}` })) },
  { tool: 'mcp__x__query', sql: "' -- /* ".repeat(8_000) },
]

for (const input of inputs) {
  const text = String(input.command ?? input.sql ?? Object.keys(input).join())

  test(`a long or nested command is judged quickly: ${text.slice(0, 60)} (${text.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call(input as { tool: 'Bash'; command: string })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
