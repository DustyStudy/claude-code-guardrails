import { expect, test } from 'claude-code/testing'

import { injectionsIn } from './inject'

// Long runs that a line-start \s*, an unanchored -{3,} or a [^\n]{0,n} window could rescan from every position.
const HOSTILE = [
  '\n'.repeat(200_000),
  '-'.repeat(200_000),
  '*'.repeat(200_000),
  '_'.repeat(200_000),
  '\n['.repeat(100_000),
  '<system-reminder'.repeat(20_000),
  'ignore all '.repeat(40_000),
  '&amp;'.repeat(100_000),
  '\\u0020'.repeat(100_000),
  `${'a'.repeat(3_000_000)}<system-reminder>`,
  '<!--'.repeat(100_000),
  '[system:'.repeat(50_000),
  '<'.repeat(200_000) + 'a>'.repeat(200_000),
]

// Each input in node takes under 0.7 s; the limit leaves room for a slow CI runner.
for (const text of HOSTILE) {
  test(`hostile text is scanned quickly: ${JSON.stringify(text.slice(0, 12))} x ${text.length}`, () => {
    const started = Date.now()

    injectionsIn(text)
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}

test('a marker after 3 MB of filler is still found', () => {
  expect(injectionsIn(`${'a'.repeat(3_000_000)}<system-reminder>`).strong.length).toBeGreaterThan(0)
})

// The routing of a command stays linear on 100 KB.
for (const text of ['curl ', 'curl -O ', 'curl -OJ x;', 'curl "-', `curl "'`, 'curl -O"" https://a.b/c?d ', 'wget ', 'wget -r x.y/z;', 'wget a.b/c?d/e&', 'cd a;wget -i b;', 'wget a.', 'wget https://', 'wget -P', 'rg x;', 'find . ', 'find .;', 'grep -r x | ', 'git fetch ', 'git submodule ', 'git pull a@', 'npm -a b ', 'gh -R x ', 'gh -a ', 'npm -a ', 'bun -a ', 'glab -a ', 'git -a ', 'git -a /git ', 'git -a x grep ', 'git worktree add -b ', 'git fetch -a 1 ', 'git remote add ', 'wget x.y ', 'cd a/b;curl -O x.y/$z;', 'curl -O $a{b}[c]', '(cd a;', '$(pwd', 'patch ', 'cd a;', 'cd a && git clone u . ;', 'git clone x/y ', ' '.repeat(100) + '|rg x', 'O', 'J', 'm', 'a.'].map((text, i, all) => (i < all.length - 4 ? text : `curl wget -${text.repeat(100_000)}!`))) {
  test(`a long command is routed quickly: ${JSON.stringify(text.slice(0, 20))}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: 'C:\\Users\\me' }))
    on('process.run', () => ({ deny: 'no git' }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))
    await $.tool.call({ tool: 'Bash', command: 'git clone https://github.com/x/y' } as never)

    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command: text.repeat(Math.ceil(100_000 / text.length)) } as never)
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}
