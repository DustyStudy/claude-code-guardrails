import assert from 'node:assert/strict'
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

test('the scan of the settings files at a session start reads the same run in linear time', async () => {
  // The engine's loader finds the mods' imports, which have no extension.
  await evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd: '/x', env: {} }, { mods: ['config-guard'] })
  const { newScanState, settingsSecrets } = await import('../shared/settings-secrets.ts')
  const warnedOf = async (note: string) => {
    const said: string[] = []
    const fail = async () => { throw new Error('not there') }
    const $ = {
      env: { get: async () => undefined },
      plugin: { name: 'config-guard', root: '/mods/config-guard' },
      session: { id: async () => 's', cwd: async () => '/x' },
      settings: { read: async () => ({}) },
      clock: { now: async () => 0 },
      fs: { exists: async () => false, stat: fail, list: fail, read: async (path: string) => (path === '/x/.claude/settings.json' ? JSON.stringify({ env: { NOTE: note } }) : fail()) },
      process: { run: fail },
      ui: { toast: async (text: string) => void said.push(text), log: async (text: string) => void said.push(text), status: async (text: string) => void said.push(text) },
    }
    const hooks = new Map<string, Function>()
    settingsSecrets(((event: string, handler: Function) => (hooks.set(event, handler), { catch: () => undefined })) as never, newScanState())
    await hooks.get('session.start')!($, { cwd: '/x' }, async () => undefined)
    return said.join('\n')
  }
  assert.match(await warnedOf(`Private-Lines: 1 \r\n\n  ${KEY}`), /settings\.json/)
  const start = performance.now()
  assert.equal(await warnedOf(`Private-Lines: 1${'\n'.repeat(200_000)}`), '')
  const took = performance.now() - start
  assert.ok(took < 5_000, `${Math.round(took)} ms`)
})
