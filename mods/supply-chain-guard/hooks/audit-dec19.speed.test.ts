import { expect, test } from 'claude-code/testing'

// The Dec 19 rules' patterns on 64 KB lines built to make a regex backtrack: each is judged well inside the hook's time.
for (const big of [
  `echo x; ${';$( '.repeat(16_000)}base64 -d x`,
  `echo x ${';\`a\` '.repeat(12_000)}base64 -d x`,
  `python -c "b64decode" ${'|/'.repeat(30_000)}`,
  `python -c "b64decode" | ${'a'.repeat(60_000)}/sh`,
  `echo $'${'\\x41'.repeat(15_000)}' | base64 -d`,
  `winget install ${"any''desk ".repeat(6_000)}`,
  `echo x | base64 ${'-d '.repeat(20_000)}| sh`,
  `nc ${'nc | '.repeat(12_000)}`,
  `${'x=$( '.repeat(12_000)}base64 -d x; $x`,
  `${'x=$(a) '.repeat(8_000)}; echo y | base64 -d; $x`,
  `${';a='.repeat(20_000)} $(base64 -d x)`,
  `echo x | base64 -d; ${'$(case a '.repeat(6_000)}`,
  `python -c "${"exec('aaa\\x41".repeat(6_000)}"`,
  `python -c "b64decode" ${'| sudo -a x=1 -b '.repeat(3_000)}`,
  `echo ${'-n '.repeat(20_000)}'\\x41' | sh`,
  `echo x | base64 -d; ${'; \`'.repeat(20_000)}`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big.slice(0, 64_000) })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
