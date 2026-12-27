import { expect, test } from 'claude-code/testing'

// Long runs of line breaks, which a pattern read again from each one (aws-guard 7 s, config-guard 12 s and more).
for (const big of [
  `[[ a &&${'\n'.repeat(60_000)}`,
  `a &&${'\n'.repeat(60_000)}`,
  `a;${'\n'.repeat(60_000)}b`,
  `a${' \n'.repeat(30_000)}b`,
  `& ${'\n'.repeat(60_000)}`,
  `sed x f${'\n'.repeat(60_000)}ls`,
]) {
  test(`a run of line breaks is judged quickly: ${big.slice(0, 24)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(4_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
