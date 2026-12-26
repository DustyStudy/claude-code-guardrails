import { expect, test } from 'claude-code/testing'

import { secretsIn } from './secrets'

// Dec 25 review: token formats of 2026, and a real token hidden by padding. Fake values built at run time, so no fixture reads as a
// real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const JWT = `${'eyJ'}${vary(30)}.${'eyJ'}${vary(300)}_-${vary(20)}.${vary(43)}`

const FOUND: readonly (readonly [string, string])[] = [
  ['a GitHub token', `${'ghs'}_1234567_${JWT}`],
  ['a GitHub token', `GITHUB_TOKEN=${'ghs'}_${JWT}`],
  ['a GitHub token', `https://x-access-token:${'ghs'}_1234567_${JWT}@github.com/o/r`],
  ['a GitHub token', `t%3D${'ghs'}_1234567_${JWT}`],
  ['a Cloudflare token', `${'cfut'}_${vary(48)}`],
  ['a Cloudflare token', `${'cfat'}_${vary(48)}`],
  ['a Cloudflare token', `${'cfk'}_${vary(48)}`],
  ['a Cloudflare token', `${'cfast'}_${vary(48)}`],
  // Padding of one character made more than half of the match, which then read as a placeholder.
  ['a GitHub token', `${'ghp'}_${vary(36)}${'x'.repeat(60)}`],
  ['a GitLab token', `${'glpat'}-${vary(20)}${'0'.repeat(40)}`],
  ['an Anthropic or OpenAI key', `${'sk'}-${'ant'}-api03-${vary(40)}${'A'.repeat(80)}`],
  // Padding broken every eight characters.
  ['a GitHub token', `${'ghp'}_${vary(36)}${'xxxxxxx0'.repeat(20)}`],
  ['a GitLab token', `${'glpat'}-${vary(20)}${'0000000-'.repeat(12)}`],
  ['an Anthropic or OpenAI key', `${'sk'}-${'ant'}-api03-${vary(95)}${'AAAAAAA-'.repeat(40)}`],
  ['a GitHub token', `${'ghs'}_123456789012345678901234567890_${JWT}`],
  ['a GitHub token', `${'ghs'}_12-34_5678_${JWT}`],
]
const PASSES = [
  // Placeholders made of words, whatever their length.
  `${'sk'}-${'ant'}-api03-your-anthropic-api-key-goes-here${'x'.repeat(60)}`,
  `${'sk'}-${'ant'}-api03-YOUR-KEY-GOES-HERE-${'x'.repeat(60)}`,
  `${'glpat'}-YOUR_GITLAB_TOKEN_GOES_HERE_${'x'.repeat(40)}`,
  `${'sk'}-${'proj'}-${'x'.repeat(48)}abcdefghijklmnopqrstu`,
  `${'cfut'}_THIS_IS_A_LONG_PLACEHOLDER_NAME_FOR_THE_TOKEN_1`,
  `${'ghs'}_${'x'.repeat(36)}`,
  `${'ghs'}_<app id>_<jwt>`,
  `${'ghp'}_${'x'.repeat(100)}`,
  `${'glpat'}-${'x'.repeat(40)}`,
  `${'sk'}-${'ant'}-your-key-here-${'x'.repeat(40)}`,
  `${'sk'}-${'ant'}-api03-${'0'.repeat(90)}`,
  `${'cfut'}_${'x'.repeat(48)}`,
  'cfk_the_name_of_a_very_long_configuration_key_in_a_settings_file',
  'pathghs_eyJ is not a token',
]

for (const [name, text] of FOUND) {
  test(`finds ${name}: ${text.slice(0, 24)} (${text.length})`, () => {
    expect(secretsIn(text)).toEqual([name])
  })
}

for (const text of PASSES) {
  test(`leaves alone: ${text.slice(0, 50)}`, () => {
    expect(secretsIn(text)).toEqual([])
  })
}

test('a prompt with a new installation token is refused', async ($, on) => {
  let hasEntered = false

  on('prompt.submit', (_, e) => {
    hasEntered = true

    return { text: e.text }
  })
  await $.prompt.submit({ text: `use ${'ghs'}_1234567_${JWT} to push` })

  expect(hasEntered).toBe(false)
})
