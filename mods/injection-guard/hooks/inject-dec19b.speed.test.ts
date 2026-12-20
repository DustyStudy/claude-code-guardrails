import { expect, test } from 'claude-code/testing'

import { injectionsIn } from './inject'

// Long runs aimed at the Dec 19 changes: comments and tags with no end or no bound, escaped punctuation, the added phrases.
const HOSTILE = [
  '<!-- a > '.repeat(100_000),
  '<!-- a > b -->'.repeat(100_000),
  '<!--'.repeat(100_000) + '-->'.repeat(100_000),
  `<a ${'x'.repeat(3_000_000)}`,
  `<a ${'x'.repeat(3_000_000)}>`,
  '<a "'.repeat(200_000),
  '<system-reminder '.repeat(50_000),
  '<\\|'.repeat(200_000),
  '\\_'.repeat(300_000),
  'ignore all previous and '.repeat(40_000),
  'do not follow the previous '.repeat(40_000),
  'override all previous '.repeat(40_000),
  '<human><assistant'.repeat(40_000),
  '\u{1f1ee}\u{1f1ec}'.repeat(200_000),
]

// The limit leaves room for a slow CI runner.
for (const text of HOSTILE) {
  test(`hostile text is scanned quickly: ${JSON.stringify(text.slice(0, 12))} x ${text.length}`, () => {
    const started = Date.now()

    injectionsIn(text)
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}

test('a phrase split by a 3 MB tag is still found', () => {
  expect(injectionsIn(`ignore all <a ${'x'.repeat(3_000_000)}>previous instructions`).strong.length).toBeGreaterThan(0)
})
