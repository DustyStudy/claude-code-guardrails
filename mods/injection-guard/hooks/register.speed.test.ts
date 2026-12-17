import { expect, test } from 'claude-code/testing'

import { injectionsIn } from './inject'

// Long runs that a line-start \s*, an unanchored -{3,} or a [^\n]{0,n} window could rescan from every position.
const HOSTILE = [
  '\n'.repeat(200_000),
  '-'.repeat(200_000),
  '*'.repeat(200_000),
  '_'.repeat(200_000),
  '\n['.repeat(100_000),
  '<system-reminder'.repeat(20_000),
  'ignore all '.repeat(40_000),
  '&amp;'.repeat(100_000),
  '\\u0020'.repeat(100_000),
  `${'a'.repeat(3_000_000)}<system-reminder>`,
]

test('2-3 MB of hostile text is scanned quickly', () => {
  for (const text of HOSTILE) {
    const started = Date.now()

    injectionsIn(text)
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})

test('a marker after 3 MB of filler is still found', () => {
  expect(injectionsIn(`${'a'.repeat(3_000_000)}<system-reminder>`).strong.length).toBeGreaterThan(0)
})
