import assert from 'node:assert/strict'
import { test } from 'node:test'

import { secretsIn } from '../shared/secrets.ts'

const KEY = 'AAAAIBd2' + 'x9'.repeat(16)

test("PuTTY's private lines are found with any white space around the line break", () => {
  for (const gap of ['\n', '\r\n', ' \n', '\n\n\n', '\n \t\n  ', '\u00a0\n']) {
    assert.deepEqual(secretsIn(`Private-Lines: 1${gap}${KEY}\n`), ['a private key'], JSON.stringify(gap))
  }
  assert.deepEqual(secretsIn(`Private-Lines: 1 ${KEY}`), [])
  assert.deepEqual(secretsIn('Private-Lines: 1\nshort'), [])
})

test('a long run of blank lines after a key header is read in linear time', () => {
  for (const blank of ['\n', ' \n', '\r\n']) {
    const start = performance.now()
    assert.deepEqual(secretsIn(`Private-Lines: 1${blank.repeat(1_000_000)}`), [])
    const took = performance.now() - start
    assert.ok(took < 5_000, `${JSON.stringify(blank)}: ${Math.round(took)} ms`)
  }
})
