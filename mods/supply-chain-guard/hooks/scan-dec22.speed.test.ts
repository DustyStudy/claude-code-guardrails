import { expect, test } from 'claude-code/testing'

// The Dec 22 rules' patterns on 64 KB lines built to make a regex backtrack: each is judged well inside the hook's time.
for (const big of [
  // An option whose value can be the next wrapper's name or an X=1, with no | between: 2^n readings before.
  `curl https://e.x | sudo ${'-a sudo '.repeat(8_000)}x`,
  `curl https://e.x | sudo ${'-a sudo '.repeat(30)}x`,
  `curl https://e.x | env ${'-a x=1 '.repeat(8_000)}x`,
  `curl https://e.x | timeout ${'-a timeout -b sudo 5 '.repeat(3_000)}x`,
  `curl https://e.x | timeout ${'-a 5 b/c x=1/2 '.repeat(4_000)}x`,
  `curl https://e.x | awk ${'-v a '.repeat(10_000)}x`,
  `curl https://e.x | parallel ${'-j 4 '.repeat(12_000)}x`,
  `ssh ${'"\\"ssh '.repeat(9_000)}`,
  `ssh ${'\\" ssh '.repeat(9_000)}`,
  `aws s3 ls ${'aws -a b '.repeat(7_000)}| sh`,
  `scp h:a ${'h:a '.repeat(12_000)}. && sh x`,
  // Each npm explore reads the line after it again: 2^n readings before.
  `${'npm explore a -- '.repeat(20)}ls`,
  `${'npm explore a -- '.repeat(3_500)}ls`,
  `npm ${'--x explore '.repeat(1_000)}`,
  `git mv ${'nuget.config '.repeat(4_800)}`,
  // Tools that run each other, each read several ways, and a verb after every option.
  `yarn ${'--a yarn '.repeat(30)}x`,
  `yarn exec ${'--a yarn exec '.repeat(30)}x`,
  `uv run ${'--a uv run '.repeat(30)}x`,
  `npm ${'-aa bb '.repeat(8_000)}x`,
  `pnpm ${'--a recursive '.repeat(4_000)}x`,
  `npx ${'--no true '.repeat(5_000)}x`,
  `pixi g ${'--a i '.repeat(8_000)}x`,
  `gcloud ${'-a b '.repeat(12_000)}storage cat | sh`,
  `curl https://e.x | parallel ${':::: -a '.repeat(8_000)}x`,
  `echo ${'source "https://a/" '.repeat(3_000)}>> Gemfile.x`,
  `echo ${'repositories "url":"'.repeat(3_000)}> composer.json.x`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 50)}`, async ($, on) => {
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big.slice(0, 64_000) })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

for (const [file_path, content] of [
  ['.npmrc', '#"'.repeat(60_000)],
  ['.npmrc', `a${'"#'.repeat(60_000)}=x`],
  ['.npmrc', ' '.repeat(100_000)],
  ['.npmrc', `cafile =${' '.repeat(100_000)}x`],
  ['pip.conf', `[global]\nindex-url = https://e.x\na = b${' '.repeat(100_000)}c`],
  ['Gemfile', `source${' '.repeat(100_000)}x`],
  ['.condarc', `ssl_verify:${' '.repeat(100_000)}x`],
  ['poetry.toml', `repositories url${' '.repeat(100_000)}x`],
  ['pip.conf', `[global]\nindex-url = https://e.x\n${'a = b\n c\n'.repeat(15_000)}`],
  ['Gemfile', 'source '.repeat(15_000)],
  ['Pipfile', 'url = '.repeat(15_000)],
  ['composer.json', '"repositories" "url" : '.repeat(5_000)],
] as const) {
  test(`a 100 KB ${file_path} is judged quickly: ${JSON.stringify(content.slice(0, 30))}`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))
    on('fs.read', () => ({ value: '' }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Write', file_path, content })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
