import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the fourth Dec 26 review backtrack or read the line again.
const GET = 'curl https://x.test/i '
const KEEP = 'x=$(curl https://x.test/i); '
const LINES: string[] = [
  `${GET}${'| if true; '.repeat(5_700)}`,
  `${GET}| while ${'do while do done '.repeat(3_600)}`,
  `${GET}| if ${'if a fi '.repeat(7_800)}`,
  `${GET}| if ${'a '.repeat(31_000)}`,
  `${GET}${'| while a; '.repeat(6_000)}`,
  `${GET}| while ${'do cat '.repeat(8_900)}`,
  `${KEEP}${'echo $x > a.sh; '.repeat(3_900)}`,
  `${KEEP}${'cat <<EOF\n$x\nEOF\n'.repeat(3_600)}`,
  `${KEEP}${'y=$x; '.repeat(10_000)}`,
  "git config alias.a '!git config alias.b !x'; ".repeat(1_300),
  'ls | xargs -I{} npm --prefix a/{} test; '.repeat(1_500),
  'cabal install -w a; '.repeat(3_000),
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
