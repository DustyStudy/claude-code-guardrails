import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

const SCRIPT = `cat > x.sh <<'E'\n"$@"\nE\nchmod +x x.sh\n`

// Dec 23 review: lines built to make the patterns it added run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['many runs of a written script', SCRIPT + './x.sh a b; '.repeat(5_000)],
  ['a written script with many arguments', `${SCRIPT}./x.sh ${'a '.repeat(31_000)}`],
  ['a long written script run often', `cat > x.sh <<'E'\n${'"$@"; '.repeat(5_000)}\nE\n${'./x.sh a; '.repeat(3_000)}`],
  ['a long written script run with many arguments', `cat > x.sh <<'E'\n${'"$@"; '.repeat(5_000)}\nE\n${Array.from({ length: 2_400 }, (_, i) => `./x.sh a${i}; `).join('')}`],
  ['many read names and a file', `echo a > f; ${Array.from({ length: 5_000 }, (_, i) => `read a${i}`).join('; ')} < f; $a1`],
  ['many evals and a file', `echo a > f; ${'eval a '.repeat(8_000)}f`],
  ['many prefixes that may be nothing', '${X:+echo} git push; '.repeat(3_000)],
  ['many keys with lists', `$p = @{${"a='b','c'; ".repeat(5_000)}}; x @p`],
  ['many blanks after a value', `$p = @{a='b'${' '.repeat(60_000)}z}; x @p`],
  ['many options of set', `set ${'-o a '.repeat(12_000)}; x $@`],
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

for (const [name, command] of [
  ['slashes', `echo ${'/'.repeat(56_000)}`],
  ['comment starts', `echo ${'/*'.repeat(28_000)}`],
] as const) {
  test(`a line of ${name} near 64 KB is judged quickly`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command })
    expect(Date.now() - started).toBeLessThan(1_500)
  })
}
