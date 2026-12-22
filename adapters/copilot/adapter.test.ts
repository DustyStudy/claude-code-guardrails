import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ALLOW_COMMAND, CONFIG_FILE, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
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

test('toolArgs encoded more than once is decoded as often as Copilot does', async () => {
  const again = (toolName: string, toolArgs: Record<string, unknown>, times: number) => {
    let text = JSON.stringify(toolArgs)
    for (let i = 0; i < times; i++) text = JSON.stringify(text)
    return { ...pre(toolName, {}), toolArgs: text }
  }
  for (const times of [1, 2, 3]) {
    assert.match(await reasonOf(again('bash', { command: DENY_COMMAND }, times)), /terraform/)
    assert.equal(await decision(again('bash', { command: ALLOW_COMMAND }, times)), 'allow')
    assert.match(await reasonOf({ ...claude('Bash', {}), tool_input: again('bash', { command: DENY_COMMAND }, times).toolArgs }), /terraform/)
    assert.match(await reasonOf(again('create', { path: 'new.ts', file_text: FAKE_KEY }, times)), /tf-lint: this would write/)
    assert.equal(await decision(again('create', { path: 'new.ts', file_text: 'x' }, times)), 'allow')
  }
  for (const toolArgs of ['null', '[]', '1', '"null"', JSON.stringify(JSON.stringify([DENY_COMMAND])), [DENY_COMMAND], 1]) {
    assert.equal(await decision({ ...pre('bash', {}), toolArgs }), 'deny', JSON.stringify(toolArgs))
  }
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

// Copilot's own argument names (sources in adapter.ts). The key is put together here so that no scanner reads one in this file.
const FAKE_KEY = `AKIA${'QWERTYUIOPASDFGH'}`
const LOCK_OFF = 'package-lock=false\n'
const file = (name: string, text: string) => (writeFileSync(join(PROJECT, name), text), name)
// The same call as the PascalCase PreToolUse event sends it: Claude's tool name, Copilot's arguments.
const claude = (tool_name: string, tool_input: Record<string, unknown>) => ({ hook_event_name: 'PreToolUse', session_id: 's-1', cwd: PROJECT, tool_name, tool_input })
const reasonOf = async (payload: unknown) => JSON.parse((await handle(JSON.stringify(payload))).stdout ?? '{}').permissionDecisionReason ?? ''

test('a benign create, edit and insert run', async () => {
  const path = file('app.ts', 'const a = 1\nconst b = 2\n')
  for (const call of [
    pre('create', { path: 'new.ts', file_text: 'export const x = 1\n' }),
    pre('create', { path: 'empty.txt', file_text: '' }),
    pre('create', { path: 'new.ts', content: 'export const x = 1\n' }),
    pre('create', { path: 'new.ts', content: 'same', file_text: 'same' }),
    pre('edit', { path, old_str: 'const a = 1', new_str: 'const a = 3' }),
    pre('edit', { path, old_str: 'const a = 1\n', new_str: '' }),
    pre('str_replace_editor', { command: 'create', path: 'new.ts', file_text: 'x' }),
    pre('str_replace_editor', { command: 'str_replace', path, old_str: 'const a = 1', new_str: 'const a = 3' }),
    pre('str_replace_editor', { command: 'insert', path, insert_line: 1, new_str: 'const c = 3' }),
    pre('str_replace_editor', { command: 'view', path }),
    claude('Write', { path: 'new.ts', file_text: 'x' }),
    claude('Write', { file_path: 'new.ts', content: 'x' }),
    claude('Edit', { path, old_str: 'const a = 1', new_str: 'const a = 3' }),
    claude('Edit', { command: 'insert', path, insert_line: 0, new_str: 'const c = 3' }),
  ]) assert.equal(await reasonOf(call), '', JSON.stringify(call))
})

test('what the mods deny as content is denied under Copilot names', async () => {
  const path = file('app.ts', 'const a = 1\n')
  const npmrc = file('.npmrc', 'fund=false\n')
  for (const call of [
    pre('create', { path: 'new.ts', content: FAKE_KEY }),
    pre('create', { path: 'new.ts', file_text: FAKE_KEY }),
    pre('edit', { path, old_str: 'const a = 1', new_str: FAKE_KEY }),
    pre('str_replace_editor', { command: 'create', path: 'new.ts', file_text: FAKE_KEY }),
    pre('str_replace_editor', { command: 'edit', path, old_str: 'const a = 1', new_str: FAKE_KEY }),
    pre('str_replace_editor', { command: 'insert', path, insert_line: 1, new_str: FAKE_KEY }),
    claude('Write', { path: 'new.ts', file_text: FAKE_KEY }),
    claude('Edit', { path, old_str: 'const a = 1', new_str: FAKE_KEY }),
  ]) assert.match(await reasonOf(call), /tf-lint: this would write/, JSON.stringify(call))
  for (const call of [
    pre('create', { path: npmrc, content: LOCK_OFF }),
    pre('create', { path: npmrc, file_text: LOCK_OFF }),
    pre('edit', { path: npmrc, old_str: 'fund=false', new_str: LOCK_OFF }),
    pre('str_replace_editor', { command: 'insert', path: npmrc, insert_line: 1, new_str: LOCK_OFF }),
  ]) assert.match(await reasonOf(call), /supply-chain-guard: this would turn/, JSON.stringify(call))
})

test('an insert is judged as the whole file it leaves', () => {
  const path = file('notes.txt', 'one\ntwo\n')
  const at = (insert_line: unknown, new_str: unknown = 'new', name = path) => toEvent(pre('str_replace_editor', { command: 'insert', path: name, insert_line, new_str }))
  assert.equal(at(1).tool, 'Write')
  assert.equal(at(1).input.content, 'one\nnew\ntwo\n')
  assert.equal(at(0).input.content, 'new\none\ntwo\n')
  for (const bad of [() => at('1'), () => at(undefined), () => at(1, null), () => at(1, 'x', 'missing.txt'), () => at(1, 'x', '.'), () => at(1, 'x', file('big.txt', 'x'.repeat(1024 * 1024 + 1)))]) assert.throws(bad)
})

test('a protected path is denied under Copilot names', async () => {
  for (const call of [
    pre('create', { path: '.github/hooks/guard.json', file_text: '{}' }),
    pre('edit', { path: CONFIG_FILE, old_str: '', new_str: '{}' }),
    pre('str_replace_editor', { command: 'create', path: CONFIG_FILE, file_text: '{}' }),
    claude('Write', { path: CONFIG_FILE, file_text: '{}' }),
    claude('Edit', { path: CONFIG_FILE, old_str: '', new_str: '{}' }),
  ]) assert.match(await reasonOf(call), /config-guard: /, JSON.stringify(call))
  assert.equal(await decision(pre('str_replace_editor', { command: 'view', path: SECRET_FILE })), 'deny')
  assert.equal(await decision(claude('Read', { path: SECRET_FILE })), 'deny')
})

test('an apply_patch patch under the name Edit is not hidden by harmless arguments beside it', async () => {
  const path = file('app.ts', 'const a = 1\n')
  const text = `*** Begin Patch\n*** Update File: ${CONFIG_FILE}\n+{}\n*** End Patch\n`
  for (const patch of [{ input: text }, { patch: text }]) {
    for (const call of [
      claude('Edit', patch),
      claude('Edit', { ...patch, command: 'view', path }),
      claude('Edit', { ...patch, path, old_str: 'const a = 1', new_str: 'const a = 2' }),
      claude('Edit', { ...patch, file_path: path, old_string: 'const a = 1', new_string: 'const a = 2' }),
      claude('Write', { ...patch, path: 'new.ts', file_text: 'x' }),
    ]) assert.match(await reasonOf(call), /holds a patch/, JSON.stringify(call))
  }
})

test('arguments that leave open which text is written are denied', async () => {
  const path = file('app.ts', 'const a = 1\n')
  const edit = { path, old_str: 'const a = 1', new_str: 'const a = 2' }
  for (const call of [
    // Two spellings that differ, whichever holds the hostile text and whatever its type.
    pre('create', { path: 'new.ts', content: 'x', file_text: 'y' }),
    pre('create', { path: 'new.ts', content: 'x', file_text: FAKE_KEY }),
    pre('create', { path: 'new.ts', content: FAKE_KEY, file_text: 'x' }),
    pre('create', { path: 'new.ts', content: 'x', file_text: [FAKE_KEY] }),
    pre('create', { path: 'new.ts', content: 'x', file_text: null }),
    pre('edit', { ...edit, new_string: 'x' }),
    pre('edit', { ...edit, old_string: 'x' }),
    pre('create', { path: 'new.ts', file_path: 'other.ts', file_text: 'x' }),
    claude('Write', { file_path: 'new.ts', content: 'x', file_text: 'y' }),
    // The plain edit tool ignores command, so a stray one must not turn an edit into a view, a create or an insert.
    claude('Edit', { ...edit, command: 'view' }),
    claude('Edit', { ...edit, command: 'create', file_text: 'x' }),
    claude('Edit', { ...edit, command: 'insert', insert_line: 0 }),
    pre('edit', { ...edit, file_text: 'x' }),
    // No text, or a command nobody knows.
    pre('create', { path: 'new.ts' }),
    pre('create', { path: 'new.ts', file_text: null }),
    pre('create', { path: 'new.ts', file_text: ['x'] }),
    pre('edit', { path, old_str: 'const a = 1' }),
    pre('edit', { path, old_str: 'const a = 1', new_str: null }),
    pre('str_replace_editor', { command: 'undo_edit', path }),
    pre('str_replace_editor', { command: 'constructor', path }),
  ]) assert.equal(await decision(call), 'deny', JSON.stringify(call))
})
