import { expect, test } from 'claude-code/testing'

// Long lines of what review-dec27 reads: the hook's budget is 10 seconds.
const LINES = [
  `${'X=.git; '.repeat(20_000)}cd $X; rm -rf objects`,
  'X=$X$X; cd $X; '.repeat(20_000),
  'cd .gi*; '.repeat(20_000),
  `cd ${'{a,b}'.repeat(20_000)}`,
  `cd ${'{'.repeat(60_000)}`,
  `cd ${'$X'.repeat(30_000)}; rm -rf objects`,
  `cd ${'*g'.repeat(100)}; rm -rf objects`,
  `CDPATH=${'.git:'.repeat(20_000)}; cd refs`,
  `X=${'"a"'.repeat(20_000)}; cd $X`,
  `for d in ${'.git '.repeat(20_000)}; do cd $d; done`,
  `cd / && rm -rf ${'home/$X '.repeat(20_000)}`,
  `X=1${' '.repeat(60_000)}; cd $X`,
  `V=1; ${'sed "s/^V=.*/V=$V/" f; '.repeat(3_000)}`,
  `sed "${'s/^V=/'.repeat(12_000)}" f`,
  `V=1; ${'sed "s/^ARG V=.*/ARG V=$V/" f; '.repeat(2_000)}`,
  `V=1; ${'sed "s/^V=.*/V=1/ '.repeat(3_000)}`,
  ...['cd $X{a,b}{a,b}{a,b}{a,b}; '.repeat(60), Array.from({ length: 60 }, (_, i) => `cd $X{a,b}{a,b}{a,b}{a,${i}}; `).join(''), Array.from({ length: 60 }, (_, i) => `cd \${X%*a${i}}\${X##*b${i}}; `).join('')].map(
    cds => `${Array.from({ length: 8 }, (_, i) => `X=${i}${'*a/'.repeat(80)}`).join('; ')}; ${cds}rm -rf ~`,
  ),
  `X=.git; X=.git/a; X=.git/a/b; X=.git/objects; cd $X; ${'rm -rf x; '.repeat(6_000)}`,
  `X=.git/a; X=.git/a/b; X=.git/a/b/c; cd $X; ${'rm -rf x; '.repeat(1_000)}`,
  `${'X=$X$X$X$X$X$X$X$X; '.repeat(3_000)}cd $X`,
  `${'".git" | '.repeat(7_000)}cd`,
  `${'$d = "a" + "b"; '.repeat(3_500)}cd $d; rm -r x`,
  `cd ${'@(a)'.repeat(15_000)}`,
  `cd (${'a '.repeat(30_000)}`,
  `${'cd (a); '.repeat(7_000)}rm -r x`,
]

for (const line of LINES) {
  test(`judged in time: ${line.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command: line.slice(0, 64_000) }))
    expect(answer).not.toContain('guard failed')
    expect(Date.now() - start).toBeLessThan(5_000)
  })
}
