import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the Dec 26 review backtrack, rescan or read the line again.
const LINES: string[] = [
  `echo ${'a'.repeat(63_000)};xargs `,
  `${'echo a '.repeat(9_000)}| xargs a`,
  'echo a | xargs echo; '.repeat(3_000),
  `echo a ${'| xargs echo '.repeat(4_900)}`,
  `echo a | xargs ${'-n '.repeat(20_000)}`,
  `echo a | xargs ${'-I a '.repeat(12_000)}`,
  `echo ${'b'.repeat(990)} | xargs -I{} echo ${'{}'.repeat(480)}; `.repeat(30),
  `echo ${'"a" '.repeat(15_000)}| xargs rm`,
  `printf ${"'%s' ".repeat(12_000)}| xargs rm`,
  `rimraf a; xargs ${'npx -a '.repeat(9_000)}`,
  `rimraf a; ${'xargs npx rimraf '.repeat(3_700)}`,
  '$($env:'.repeat(9_000),
  `curl -X DELETE ${'$GITHUB_API_URL/repos/o/r/x '.repeat(2_200)}`,
  `gh api -X DELETE ${'repos/$R/git/refs/heads/x '.repeat(2_400)}`,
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
