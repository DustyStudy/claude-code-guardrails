import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the fourth Dec 26 review backtrack or read the line again.
const LINES: string[] = [
  'dirname a | '.repeat(5_200),
  'git rev-parse --git-dir | '.repeat(2_400),
  `git rev-parse ${'--show-toplevel '.repeat(3_900)}| xargs rm`,
  'while read a; do echo x | while read b; '.repeat(1_500),
  `${'done done '.repeat(6_000)}while read x; do rm $x; done`,
  '$a, $b, '.repeat(7_800),
  '| tr a b '.repeat(7_000),
  `${"| sed 's/a/b/;s/c/d/' ".repeat(2_700)}| sh`,
  'rev | '.repeat(10_500),
  'xargs -I{} rm -rf a/{} '.repeat(2_700),
  'echo a | xargs -I{} rm -rf ./{}; '.repeat(1_900),
  `perl -e "${'q(a) %(a) '.repeat(6_000)}"`,
  `curl ${'/api/v4/projects/a/b '.repeat(3_000)}`,
  `rm .git/modules/${'a/'.repeat(30_000)}`,
]

for (const line of LINES) {
  const command = line.slice(0, 63_000)

  test(`a long command is judged quickly: ${command.slice(0, 80)} (${command.length})`, async ($, on) => {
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

for (const path of [`${'a/../'.repeat(12_000)}x`, `.git${'/'.repeat(60_000)}`, `${'. '.repeat(30_000)}/HEAD`, `.git/modules/${'a/'.repeat(30_000)}`, 'a:'.repeat(30_000)]) {
  test(`a long path is judged quickly: ${path.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: '' }) as never)
    const began = Date.now()

    await $.tool.call({ tool: 'Write', file_path: path, content: 'x' } as never)

    expect(Date.now() - began).toBeLessThan(2_000)
  })
}
