import { expect, test } from 'claude-code/testing'

import { invocations, unreadable } from './shell'

// Dec 22 scan, third round: lines built to make the parser's patterns run long. Each stays far below the hook's time.
const LINES: readonly (readonly [string, string])[] = [
  ['many { before a heredoc', `${'{ '.repeat(28_000)}<<E\nx\nE`],
  ['many { and blanks before a heredoc', `${'{   '.repeat(15_000)}<<E\nx\nE`],
  ['a long zero flag of printf', `printf '%${'0'.repeat(60_000)}' | bash`],
  ['many dates of printf never closed', `printf '${'%('.repeat(30_000)}' | bash`],
  ['a here-string with a long opening line', `$x = @'${' '.repeat(60_000)}`],
  ['many seds with a script on stdin', `echo '${'p;'.repeat(12_000)}' | sudo ${'sed -f - '.repeat(1_500)}`],
  ['many groups given input', '{ bash; } <<<x; '.repeat(1_800)],
  ['many ends of loops given input', 'done <<<x; '.repeat(2_700)],
  ['groups in groups given input', `${'{ '.repeat(3_000)} a ${'; } <<<x'.repeat(3_000)}`],
  ['many launches', 'bundle exec '.repeat(5_000)],
  ['many options before a launch', `sudo ${'npm -a '.repeat(8_500)}`],
  ['many expansions in one another', `echo ${'a${X:-${Y}}b'.repeat(4_900)}`],
  ['many wrappers', 'timeout 6 '.repeat(6_000)],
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
