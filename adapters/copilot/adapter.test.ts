import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ALLOW_COMMAND, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, toEvent, toEvents } from './adapter.ts'

// Recorded payload shape from https://docs.github.com/en/copilot/reference/hooks-reference: toolArgs is a JSON string.
const pre = (toolName: string, toolArgs: Record<string, unknown>) => ({ sessionId: 's-1', timestamp: 1766102400000, cwd: PROJECT, toolName, toolArgs: JSON.stringify(toolArgs) })
const decision = async (payload: unknown) => {
  const result = await handle(typeof payload === 'string' ? payload : JSON.stringify(payload))
  return result.stdout ? JSON.parse(result.stdout).permissionDecision : 'allow'
}

test('maps Copilot tools, path to file_path, and both MCP spellings', () => {
  assert.deepEqual(toEvent(pre('view', { path: 'a.txt' })).input, { path: 'a.txt', file_path: 'a.txt' })
  assert.equal(toEvent(pre('github/create_issue', {})).tool, 'mcp__github__create_issue')
  assert.equal(toEvent(pre('github(create_issue)', {})).tool, 'mcp__github__create_issue')
  assert.equal(toEvent({ ...pre('bash', {}), toolArgs: { command: 'ls' } }).input.command, 'ls')
  assert.equal(toEvent({ tool_name: 'Bash', tool_input: { command: 'ls' }, cwd: '.', session_id: 'x' }).tool, 'Bash')
})

test('denies risky shell and secret reads; allows plain ones', async () => {
  assert.equal(await decision(pre('bash', { command: DENY_COMMAND, description: 'x' })), 'deny')
  assert.equal(await decision(pre('powershell', { command: DENY_COMMAND })), 'deny')
  assert.equal(await decision(pre('bash', { command: ALLOW_COMMAND })), 'allow')
  assert.equal(await decision(pre('view', { path: SECRET_FILE })), 'deny')
  assert.equal(await decision(pre('view', { path: PLAIN_FILE })), 'allow')
})

test('fails closed on a malformed payload or toolArgs', async () => {
  for (const bad of ['', '{}', JSON.stringify({ ...pre('bash', {}), toolArgs: '{broken' })]) assert.equal(await decision(bad), 'deny', bad)
})

test('hook.ts exits 2 with the deny JSON', () => {
  const result = runHook('copilot', pre('bash', { command: DENY_COMMAND }))
  assert.equal(result.status, 2)
  assert.equal(JSON.parse(result.stdout).permissionDecision, 'deny')
  assert.equal(runHook('copilot', pre('bash', { command: ALLOW_COMMAND })).status, 0)
})

test('apply_patch hands over the patch itself: every file in it is checked', async () => {
  const patch = (file: string) => ({ ...pre('apply_patch', {}), toolArgs: `*** Begin Patch\n*** Add File: notes.txt\n+x\n*** Update File: ${file}\n+x\n*** End Patch\n` })
  assert.deepEqual(toEvents(patch('a.ts')).map(event => event.input.file_path), ['notes.txt', 'a.ts'])
  assert.equal(await decision(patch('a.ts')), 'allow')
  assert.equal(await decision(patch('.github/hooks/guard.json')), 'deny')
  assert.equal(await decision({ ...patch('a.ts'), toolArgs: 'no headers' }), 'deny')
})
