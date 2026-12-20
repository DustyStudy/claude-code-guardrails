import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ALLOW_COMMAND, CONFIG_FILE, DENY_COMMAND, runHook } from '../testing.ts'
import { handle, patchFiles, toEvents } from './adapter.ts'

// Recorded payload shape: PreToolUseCommandInput in codex-rs/hooks/src/schema.rs.
const base = { session_id: 's-1', turn_id: 't-1', transcript_path: null, cwd: process.cwd(), hook_event_name: 'PreToolUse', model: 'gpt-5-codex', permission_mode: 'default', tool_use_id: 'u-1' }
const bash = (command: string) => ({ ...base, tool_name: 'Bash', tool_input: { command } })
const patch = (file: string) => ({ ...base, tool_name: 'apply_patch', tool_input: { command: `*** Begin Patch\n*** Add File: ${file}\n+AWS_PROFILE=prod\n*** End Patch\n` } })
const decision = (stdout?: string) => (stdout ? JSON.parse(stdout).hookSpecificOutput.permissionDecision : 'allow')

test('reads the files an apply_patch touches', () => {
  assert.deepEqual(patchFiles('*** Begin Patch\n*** Update File: a.ts\n*** Move to: b.ts\n*** Delete File: c.ts\n*** End Patch'), ['a.ts', 'b.ts', 'c.ts'])
  assert.deepEqual(toEvents(patch('x.txt')).map(event => [event.tool, event.input.file_path]), [['Write', 'x.txt']])
})

test('denies a risky shell command and allows a plain one', async () => {
  assert.equal(decision((await handle(JSON.stringify(bash(DENY_COMMAND)))).stdout), 'deny')
  assert.equal(decision((await handle(JSON.stringify(bash(ALLOW_COMMAND)))).stdout), 'allow')
})

test('a patch that writes the Claude settings file is denied, MCP names pass through', async () => {
  assert.equal(decision((await handle(JSON.stringify(patch(CONFIG_FILE)))).stdout), 'deny')
  const mcp = { ...base, tool_name: 'mcp__terminal__run_in_terminal', tool_input: { command: DENY_COMMAND } }
  assert.equal(decision((await handle(JSON.stringify(mcp))).stdout), 'deny')
})

test('fails closed on a malformed payload, always answering exit 0 with a decision', async () => {
  for (const bad of ['', '{', JSON.stringify({ ...base }), JSON.stringify({ ...base, tool_name: 'apply_patch', tool_input: { command: 'no headers' } })]) {
    const result = await handle(bad)
    assert.equal(result.exitCode, 0, bad)
    assert.equal(decision(result.stdout), 'deny', bad)
  }
})

test('hook.ts prints the deny JSON', () => {
  const result = runHook('codex', bash(DENY_COMMAND))
  assert.equal(result.status, 0)
  assert.equal(decision(result.stdout), 'deny')
  assert.equal(runHook('codex', bash(ALLOW_COMMAND)).stdout, '')
})
