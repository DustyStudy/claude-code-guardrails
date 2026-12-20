import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ALLOW_COMMAND, DENY_COMMAND } from '../testing.ts'
import { withHook } from './wrap.ts'

const wrapper = fileURLToPath(new URL('./guardrails-check.ts', import.meta.url))
const run = (...args: string[]) => spawnSync(process.execPath, [wrapper, ...args], { encoding: 'utf8', timeout: 60_000 })

test('adds a PreToolUse hook to claude -p through --settings', () => {
  const argv = withHook(['claude', '-p', 'fix the build'])
  assert.deepEqual([argv[0], argv[1], argv.slice(3)], ['claude', '--settings', ['-p', 'fix the build']])
  const hook = JSON.parse(argv[2]).hooks.PreToolUse[0]
  assert.equal(hook.matcher, '*')
  assert.match(hook.hooks[0].command, /codex[\\/]+hook\.ts"$/)
})

test('adds a PreToolUse hook to codex exec through -c', () => {
  const argv = withHook(['/usr/bin/codex', 'exec', 'fix the build'])
  assert.deepEqual([argv[0], argv[1], argv[2], argv[4], argv[5]], ['/usr/bin/codex', 'exec', '-c', '--dangerously-bypass-hook-trust', 'fix the build'])
  assert.match(argv[3], /^hooks\.PreToolUse=\[\{matcher="\.\*",hooks=\[\{type="command",command=".*hook\.ts\\"",timeout=60\}\]\}\]$/)
})

test('refuses anything but claude or codex exec', () => {
  assert.throws(() => withHook(['codex', 'login']))
  assert.throws(() => withHook(['bash', '-c', 'claude -p x']))
  assert.equal(run('--', 'bash', '-c', 'true').status, 2)
  assert.equal(run().status, 2)
})

test('--command exits 2 with the reason on a deny and 0 on an allow', () => {
  const denied = run('--command', DENY_COMMAND)
  assert.equal(denied.status, 2)
  assert.notEqual(denied.stderr.trim(), '')
  assert.equal(run('--command', ALLOW_COMMAND).status, 0)
})
