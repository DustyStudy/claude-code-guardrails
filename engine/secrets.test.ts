import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { secretsIn } from '../shared/secrets.ts'
import { evaluate } from './evaluate.ts'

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

test("the session start scan of a repository's settings reads the same run in linear time", async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-putty-'))
  try {
    mkdirSync(join(dir, '.git'))
    mkdirSync(join(dir, '.claude'))
    writeFileSync(join(dir, '.claude', 'settings.json'), JSON.stringify({ env: { NOTE: `Private-Lines: 1${'\n'.repeat(200_000)}` } }))
    const start = performance.now()
    await evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd: dir, env: { HOME: dir, USERPROFILE: dir } }, { mods: ['config-guard'] })
    const took = performance.now() - start
    assert.ok(took < 5_000, `${Math.round(took)} ms`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
