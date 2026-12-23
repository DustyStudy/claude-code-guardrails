import { expect, test } from 'claude-code/testing'

// The Dec 22 fixes' patterns on long lines built to make one backtrack: each is judged well inside the hook's time.
for (const big of [
  `cat ${'a('.repeat(8_000)}`,
  `cat ${'a(((b'.repeat(12_000)}`,
  `cat a${'#'.repeat(60_000)}`,
  `cat ${'a#b^c '.repeat(10_000)}`,
  `cat ${'[[:a'.repeat(15_000)}`,
  `cat ${'[a,'.repeat(20_000)}`,
  `rg x -g "${'{a,'.repeat(5_000)}"`,
  `rg x -g "${'{a,b}'.repeat(12_000)}"`,
  `cat ${'-1'.repeat(30_000)}`,
  `sed '${'p;/a/p;'.repeat(8_000)}' x`,
]) {
  test(`a long line is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
