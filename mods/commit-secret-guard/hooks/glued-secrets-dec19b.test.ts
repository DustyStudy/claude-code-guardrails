import { expect, test } from 'claude-code/testing'

import { secretsAt, secretsIn } from './secrets'

// Red team, Dec 19: a token glued to a word, or after a percent-encoded sign, had no word boundary before it and was not
// found. Fake values built at run time, so no fixture reads as a real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const HEX40 = '9ae6f4d0b1c2e3f4a5b6c7d8e9f0a1b2c3d4e5f6'
const TOKENS: readonly (readonly [string, string])[] = [
  ['a GitHub token', `${'ghp'}_${vary(36)}`],
  ['a GitHub token', `${'gho'}_${vary(36)}`],
  ['a GitHub token', `${'ghs'}_${vary(36)}`],
  ['a GitHub token', `${'ghu'}_${vary(36)}`],
  ['a GitHub token', `${'github'}_${'pat'}_${vary(22)}_${vary(59)}`],
  ['a GitLab token', `${'glpat'}-${vary(20)}`],
  ['an Anthropic or OpenAI key', `${'sk'}-${'ant'}-api03-${vary(40)}`],
  ['a Slack token', `${'xoxb'}-${'4821'}${vary(20)}`],
  ['a Slack token', `${'xoxp'}-${'4821'}${vary(20)}`],
  ['an AWS access key id', `${'AKIA'}${vary(16).toUpperCase()}`],
  ['an AWS access key id', `${'ASIA'}${vary(16).toUpperCase()}`],
  ['a Google OAuth client secret', `${'GOCSPX'}-${vary(28)}`],
  ['a Docker Hub token', `${'dckr'}_${'pat'}_${vary(27)}`],
  ['a Stripe webhook secret', `${'whsec'}_${vary(32)}`],
]

for (const [name, token] of TOKENS) {
  for (const [how, text] of [
    ['glued to a word', `token${token}`],
    ['after an underscore', `my_${token}`],
    ['after a percent-encoded =', `t%3D${token}`],
    ['after a twice-encoded =', `t%253d${token}`],
    ['in a query string', `https://example.invalid/cb?state%3Dabc%26key%3D${token}&x=1`],
    ['after a JSON-escaped =', `t\\u003d${token}`],
    ['after a hex-escaped =', `t\\x3D${token}`],
    ['after a JSON-escaped line break', `"a\\n${token}"`],
  ] as const) {
    test(`finds ${name} ${how}: ${token.slice(0, 8)}`, () => {
      expect(secretsIn(text)).toContain(name)
    })
  }
}

// A percent-encoded sign stands for a boundary before every format, and is not counted twice.
test('a percent-encoded sign before any token is a boundary, and a token is named once', () => {
  expect(secretsIn(`t%3D${'npm'}_${vary(36)}`)).toEqual(['an npm token'])
  expect(secretsIn(`aws_secret_access_${'key'}%3D${vary(40)}`)).toEqual(['an AWS secret access key'])
  expect(secretsIn(`"a\\n${'npm'}_${vary(36)}"`)).toEqual(['an npm token'])
  expect(secretsIn(`t\\u003D${'hf'}_${vary(34)}`)).toEqual(['a Hugging Face token'])
  expect(secretsAt(`a%20b ${'ghp'}_${vary(36)} c%3D${'ghp'}_${vary(36)}`).map(one => one.index)).toEqual([6, 51])
})

// Ordinary identifiers and text that merely hold those letters.
const PLAIN = [
  `boroughs_${HEX40}`,
  `laughs_${HEX40} highs_${'a1b2c3'.repeat(7)}`,
  'weighs_in_at_thirty_six_characters_or_more_of_text',
  'my_github_patch_notes_for_the_release_after_the_next_one_and_then_some_more_words',
  'task-ant-table-wrapper-custom-header-cell-content',
  'mask-ant-design-pro-layout-content-wrapper-inner',
  'glpattern-matching-is-fun-and-long-enough-to-count',
  'xoxo-kisses-and-hugs-1234567890',
  'MALAYSIAPACIFICREGION0001',
  'eurasiapacificregionsouth1',
  `x${'AKIA'}${'X'.repeat(16)}`,
  `token${'ghp'}_${'x'.repeat(36)}`,
  `key${'AKIA'}IOSFODNN7EXAMPLE`,
  'Visit%20ASIA%20today. 100%3D is a URL-encoded equals sign.',
  `https://example.invalid/a%2Fb?sha%3D${HEX40}&highs_${HEX40}`,
  `SOUTHEASTASIA${'Q7MZ2PL9XR4TB8VK'}`,
  `C:\\repo\\npm_${'modules'}\\tsk-${'runner'}\\x64\\release`,
]

for (const text of PLAIN) {
  test(`leaves alone: ${text.slice(0, 50)}`, () => {
    expect(secretsIn(text)).toEqual([])
  })
}
