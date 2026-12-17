import { expect, test } from 'claude-code/testing'

// Hostile review of the confirm pass: the places read past the first are bounded per call over every program the guard asks
// about, not per program, so 16 of each of many names is not read 16 times over for each.
const MANY = 'pip uv pipx pnpm yarn corepack cargo gem go composer poetry conda pipenv pdm rye pixi bundle volta dotnet nuget npm uvx npx'
  .split(' ')
  .map(name => `${name} `.repeat(16))
  .join('')

for (const big of [
  `sudo ${MANY}${'x '.repeat(29_000)}`,
  `docker exec c ${MANY}${'x '.repeat(29_000)}`,
  `sudo ${'npm '.repeat(16)}${'x '.repeat(31_000)}`,
  `sudo ${'python '.repeat(16)}${'x '.repeat(31_000)}`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    // One run against a bound far above a busy machine (1.2 s seen) and far below a blowup (7 s and more): no retries.
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
