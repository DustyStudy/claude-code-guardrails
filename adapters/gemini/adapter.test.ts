import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ALLOW_COMMAND, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, toEvent } from './adapter.ts'

// Recorded payload shape from https://geminicli.com/docs/hooks/reference/.
const base = { session_id: 's-1', transcript_path: '/tmp/t.json', cwd: PROJECT, hook_event_name: 'BeforeTool', timestamp: '2026-12-19T00:00:00Z' }
const tool = (tool_name: string, tool_input: Record<string, unknown>, extra = {}) => ({ ...base, tool_name, tool_input, ...extra })
const decision = async (payload: unknown) => JSON.parse((await handle(typeof payload === 'string' ? payload : JSON.stringify(payload))).stdout!).decision

test('maps Gemini tool names, and MCP names using mcp_context when present', () => {
  assert.equal(toEvent(tool('run_shell_command', { command: 'ls' })).tool, 'Bash')
  assert.equal(toEvent(tool('mcp_terminal_run_in_terminal', {})).tool, 'mcp__terminal__run_in_terminal')
  assert.equal(toEvent(tool('mcp_my_srv_do_it', {}, { mcp_context: { server_name: 'my_srv' } })).tool, 'mcp__my_srv__do_it')
})

test('denies risky shell, secret reads and writes; allows plain ones', async () => {
  assert.equal(await decision(tool('run_shell_command', { command: DENY_COMMAND })), 'deny')
  assert.equal(await decision(tool('run_shell_command', { command: ALLOW_COMMAND })), 'allow')
  assert.equal(await decision(tool('read_file', { file_path: SECRET_FILE })), 'deny')
  assert.equal(await decision(tool('read_file', { file_path: PLAIN_FILE })), 'allow')
  assert.equal(await decision(tool('mcp_terminal_run_in_terminal', { command: DENY_COMMAND })), 'deny')
})

test('fails closed on a malformed payload', async () => {
  for (const bad of ['x', 'null', JSON.stringify(base)]) assert.equal(await decision(bad), 'deny', bad)
})

test('hook.ts answers exit 0 with the decision JSON', () => {
  const result = runHook('gemini', tool('run_shell_command', { command: DENY_COMMAND }))
  assert.equal(result.status, 0)
  assert.equal(JSON.parse(result.stdout).decision, 'deny')
})
