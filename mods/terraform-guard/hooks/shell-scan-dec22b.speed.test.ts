import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan, second round: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['many escaped backticks', `echo ${'\\`'.repeat(32_000)}`],
  ['many substitutions never closed in a string', `"${'$('.repeat(30_000)}"`],
  ['many strings with a substitution', '"$(a \'b\')" '.repeat(5_000)],
  ['many [[ never closed', `# ${'[[ '.repeat(20_000)}`],
  ['many patterns with a #', '*(#a) '.repeat(10_000)],
  ['many glob qualifiers never closed', "x(e:'".repeat(12_000)],
  ['many process starts', "[Process]::Start('a',$b);".repeat(2_600)],
  ['many line continuations', '$\\\n#a \\\n'.repeat(8_000)],
  ['a heredoc line of backslashes', `cat <<E\n${'\\'.repeat(60_000)}\nE`],
  ['many functions with odd names', Array.from({ length: 3_000 }, (_, i) => `f+${i}(){ x; }; `).join('')],
  ['a long run of odd names', `${'+ '.repeat(30_000)}()`],
  ['many comments after a value', "'x'#".repeat(15_000)],
  ["many of cmd's ifs", `cmd /c "${'if not '.repeat(9_000)}"`],
  ['many options that run a program', `sudo ${'tar -I '.repeat(9_000)}`],
  ['many subscripts', 'a['.repeat(32_000)],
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
