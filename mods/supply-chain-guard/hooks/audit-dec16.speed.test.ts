import { expect, test } from 'claude-code/testing'

// Pass 3: a 60 KB line of repeated tokens is judged well within a second (the fastest of 3 runs).
for (const big of [
  'pip install '.repeat(5_000),
  'curl x | '.repeat(6_600),
  `${Array.from({ length: 1_800 }, (_, n) => `git clone https://e.x/r d${n} && `).join('')}sh d1/x.sh`,
]) {
  test(`a 60 KB command is judged quickly: ${big.slice(0, 24)}`, async ($, on) => {
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    let fastest = Infinity

    for (let run = 0; run < 3 && fastest >= 1_000; run++) {
      const began = Date.now()
      const ran = await $.tool.call({ tool: 'Bash', command: big })

      fastest = Math.min(fastest, Date.now() - began)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    }

    expect(fastest).toBeLessThan(1_000)
  })
}
