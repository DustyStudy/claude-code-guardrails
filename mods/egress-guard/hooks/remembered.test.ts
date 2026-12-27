import { expect, test } from 'claude-code/testing'

import { remembered } from './shell'

test('a remembered answer is the answer asked for, however many words come between', () => {
  let asked = 0
  const isEven = remembered(word => {
    asked++

    return word.length % 2 === 0
  })
  const long = 'a'.repeat(5_000)

  expect(isEven('ab')).toBe(true)
  expect(isEven('abc')).toBe(false)
  expect(isEven('abc')).toBe(false)
  expect(asked).toBe(2)

  // Past the number it keeps, it starts over: the memory stays bounded and no answer changes.
  for (let i = 0; i < 10_000; i++) {
    expect(isEven(`w${i}`)).toBe(`w${i}`.length % 2 === 0)
  }

  expect(isEven('ab')).toBe(true)
  expect(isEven(long)).toBe(true)
  expect(isEven(`${long}a`)).toBe(false)
})
