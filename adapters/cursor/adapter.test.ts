import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ALLOW_COMMAND, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, toEvent } from './adapter.ts'

// Recorded payload shapes from https://cursor.com/docs/hooks.
const common = { conversation_id: 'c-1', generation_id: 'g-1', model: 'auto', workspace_roots: [PROJECT] }
const shell = (command: string) => ({ ...common, hook_event_name: 'beforeShellExecution', command, cwd: PROJECT, sandbox: false })
const read = (file_path: string) => ({ ...common, hook_event_name: 'beforeReadFile', file_path, content: '', attachments: [] })
const mcp = (command: string) => ({ ...common, hook_event_name: 'beforeMCPExecution', mcp_server_name: 'terminal', tool_name: 'run_in_terminal', tool_input: JSON.stringify({ command }), command: 'node server.js' })

test('maps each event to the tool the mods know', () => {
  assert.deepEqual(toEvent(shell('ls')).tool, 'Bash')
  assert.deepEqual(toEvent(read('a.txt')).input, { file_path: 'a.txt' })
  assert.deepEqual(toEvent(mcp('ls')), { tool: 'mcp__terminal__run_in_terminal', input: { command: 'ls' }, cwd: PROJECT, sessionId: 'c-1' })
})

test('denies a risky shell command and allows a plain one', async () => {
  const denied = await handle(JSON.stringify(shell(DENY_COMMAND)))
  assert.equal(denied.exitCode, 2)
  assert.equal(JSON.parse(denied.stdout!).permission, 'deny')
  assert.equal(JSON.parse((await handle(JSON.stringify(shell(ALLOW_COMMAND)))).stdout!).permission, 'allow')
})

test('denies reading a secret file and the same command through MCP', async () => {
  const deniedRead = JSON.parse((await handle(JSON.stringify(read(SECRET_FILE)))).stdout!)
  assert.equal(deniedRead.permission, 'deny')
  assert.equal(deniedRead.agent_message, undefined)
  assert.equal(JSON.parse((await handle(JSON.stringify(read(PLAIN_FILE)))).stdout!).permission, 'allow')
  assert.equal(JSON.parse((await handle(JSON.stringify(mcp(DENY_COMMAND)))).stdout!).permission, 'deny')
})

test('fails closed on a malformed or unexpected payload', async () => {
  for (const bad of ['not json', '[]', JSON.stringify({ hook_event_name: 'afterFileEdit' }), JSON.stringify({ ...mcp('ls'), tool_input: '{broken' })]) {
    assert.equal((await handle(bad)).exitCode, 2, bad)
  }
})

test('hook.ts answers on stdout with exit 2 on deny', () => {
  const result = runHook('cursor', shell(DENY_COMMAND))
  assert.equal(result.status, 2)
  assert.equal(JSON.parse(result.stdout).permission, 'deny')
  assert.equal(runHook('cursor', shell(ALLOW_COMMAND)).status, 0)
})

test('preToolUse checks file writes and deletes', async () => {
  const pre = (tool_name: string, tool_input: Record<string, unknown>) => ({ ...common, hook_event_name: 'preToolUse', cwd: PROJECT, tool_name, tool_input })
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: '.cursor/hooks.json', content: '{}' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('StrReplace', { path: '.cursor/hooks.json', new_string: '{}' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('Delete', { file_path: '.cursor/hooks.json' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: 'notes.txt', content: 'x' })))).exitCode, 0)
  assert.equal((await handle(JSON.stringify(pre('Write', { content: 'x' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: 'notes.txt', path: '.cursor/hooks.json' })))).exitCode, 2)
})
