import { expect, mock, test } from 'claude-code/testing'

// Dec 28: a loop with a few cds in it took 16 s, the ways from one to the next being followed again in every round. And long lines of what
// the plain reading of a Bash line takes in.
const LINES: readonly (readonly [string, string])[] = [
  ['eight cds, each of four words', Array.from({ length: 8 }, (_, i) => `(cd "d${i}/a,b" "e${i}" "f${i}" "g${i}" && npm test); `).join('')],
  ['eight cds that go up', Array.from({ length: 8 }, (_, i) => `cd ../../w${i}/x${i % 3}/{a,b}; node x.js; `).join('')],
  ['many greps', "grep -n 'a[/]b' src/a.ts; ".repeat(800)],
  ['many folders', `cd src; ${Array.from({ length: 800 }, (_, i) => `ls d${i}/*.ts; `).join('')}`],
  ['a long sed set', `sed -n 's/${'[a/'.repeat(4000)}]/x/p' a.ts`],
  ['a long sum', `echo $((${'A_'.repeat(6000)}))`],
  ['many /proc words', 'cat /proc/$(a)/x '.repeat(1200)],
]

for (const [name, command] of LINES) {
  test(`${name}: judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('fs.read', () => ({ value: '' }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
