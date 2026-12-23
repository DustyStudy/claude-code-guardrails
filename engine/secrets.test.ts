import assert from 'node:assert/strict'
import { test } from 'node:test'

import { secretsAt, secretsIn } from '../shared/secrets.ts'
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
      fs: { exists: async () => false, stat: fail, list: fail, read: async (path: string) => (path === '/x/.claude/settings.json' ? JSON.stringify({ env: { NOTE: note }, permissions: { allow: [`Bash(npm config set ${note})`] } }) : fail()) },
      process: { run: fail },
      ui: { toast: async (text: string) => void said.push(text), log: async (text: string) => void said.push(text), status: async (text: string) => void said.push(text) },
    }
    const hooks = new Map<string, Function>()
    settingsSecrets(((event: string, handler: Function) => (hooks.set(event, handler), { catch: () => undefined })) as never, newScanState())
    await hooks.get('session.start')!($, { cwd: '/x' }, async () => undefined)
    return said.join('\n')
  }
  assert.match(await warnedOf(`Private-Lines: 1 \r\n\n  ${KEY}`), /settings\.json/)
  const auth = 'dXNlcjpw' + 'YXNzMTIzNDU2'
  for (const text of [`_auth=${auth}`, `_auth  =  "${auth}"`, `_authToken ${auth}`, `_auth\t ${auth}`]) assert.match(await warnedOf(text), /settings\.json/, text)
  for (const long of ['Private-Lines: 1' + '\n'.repeat(200_000), '_auth' + ' '.repeat(200_000), '_auth' + '\t '.repeat(100_000), '_auth='.repeat(30_000) + ' '.repeat(100_000)]) {
    const start = performance.now()
    assert.equal(await warnedOf(long), '')
    const took = performance.now() - start
    assert.ok(took < 5_000, `${JSON.stringify(long.slice(0, 20))}: ${Math.round(took)} ms`)
  }
})

test("git runs none of the folder's own programs when a session starts there", async () => {
  await evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd: '/x', env: {} }, { mods: ['config-guard'] })
  const { newScanState, settingsSecrets } = await import('../shared/settings-secrets.ts')
  const calls: string[][] = []
  const fail = async () => { throw new Error('not there') }
  const none = async () => undefined
  const $ = {
    env: { get: none },
    plugin: { name: 'config-guard', root: '/mods/config-guard' },
    session: { id: async () => 's', cwd: async () => '/x' },
    settings: { read: async () => ({}) },
    fs: { exists: async () => true, stat: fail, list: fail, read: fail },
    process: { run: async (argv: string[]) => (calls.push(argv), { exitCode: 1 }) },
    ui: { toast: none, log: none, status: none },
  }
  const hooks = new Map<string, Function>()
  settingsSecrets(((event: string, handler: Function) => (hooks.set(event, handler), { catch: () => undefined })) as never, newScanState())
  await hooks.get('session.start')!($, { cwd: '/x' }, none)
  assert.equal(calls.length, 2)
  for (const argv of calls) assert.ok(argv.includes('core.fsmonitor=false') && argv.includes('safe.bareRepository=explicit'), argv.join(' '))
})

test('an AWS secret key is found under a name with more after it, and set by ?=', () => {
  const key = ['aB3dE5fG7hJ9kL1mN3pQ', '5rS7tU9vW1xY3zA5bC7+'].join('')
  const name = ['AWS_SECRET', 'ACCESS', 'KEY'].join('_')

  for (const text of [`export ${name}_PROD=${key}`, `${name} ?= ${key}`, `${name}_STAGING: "${key}"`, `aws_secret_key_dev = '${key}'`]) {
    assert.deepEqual(secretsIn(text), ['an AWS secret access key'], text.replace(key, '...'))
  }
  assert.equal(secretsAt(`${name}=${key}`).length, 1)
  const hash = '3f2a9c'.repeat(7).slice(0, 40)
  const sample = ['wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCY', 'EXAMPLE', 'KEY'].join('')
  for (const text of [`secret_key_version: ${hash}`, `${name}_PROD=\${{ secrets.X }}`, `${name}_PROD=${sample}`, `secret_key_file: ${'/Users/Dana1/projects/keys/prod2/two/abcdef'.slice(0, 40)}.pem`]) {
    assert.deepEqual(secretsIn(text), [], text)
  }
})

test('a long run of blanks after a key name is read in linear time', () => {
  for (const text of ['secret' + '_key' + ' '.repeat(1_000_000), 'secret' + '_key_prod' + '\n'.repeat(1_000_000), ('secret' + '_key_').repeat(100_000)]) {
    const start = performance.now()
    assert.deepEqual(secretsIn(text), [])
    const took = performance.now() - start
    assert.ok(took < 5_000, `${Math.round(took)} ms`)
  }
})
