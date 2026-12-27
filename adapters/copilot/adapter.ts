// GitHub Copilot CLI and Copilot coding agent preToolUse hook.
// Docs: https://docs.github.com/en/copilot/reference/hooks-reference and
// https://docs.github.com/en/copilot/reference/hooks-configuration (read Dec 2026).
// Payload: sessionId, timestamp, cwd, toolName, toolArgs (a JSON string in practice, an object in some examples: both are read).
// In Claude-compatible mode (event PreToolUse) it is tool_name / tool_input with Claude's tool names (create is Write; edit and
// str_replace_editor are Edit) and still Copilot's own arguments, so both modes are mapped the same way.
// Tools: bash, powershell, view, create, edit, str_replace_editor, glob, grep (rg with some models), web_fetch, web_search, and
// write_bash and write_powershell, which type into a shell started before. MCP tool naming in the payload is not documented:
// "server/tool", "server(tool)" and "server-tool" are all mapped to mcp__server__tool.
// GitHub's docs do not list the arguments. These are from the tool schemas in the published @github/copilot 1.0.60 package
// (app.js and sdk/index.d.ts on unpkg.com, read Dec 2026; later releases ship a binary, so newer schemas were not read):
//   create: path, file_text. edit: path, old_str, new_str. Arguments outside the schema are ignored.
//   str_replace_editor: command (view, create, str_replace, edit, insert) and that command's arguments; insert takes path,
//   insert_line and new_str, and puts new_str after that line. The package has no tool that takes several edits.
// The coding agent also has code_review, codeql_checker and gh-advisory-database. GitHub's docs do not name them, and no payload of
// theirs was recorded.
// The same package decodes the model's argument string until it is an object, however often it was encoded, and asks the hook
// about every call of one response before it runs any of them.
// Deny: stdout {"permissionDecision":"deny","permissionDecisionReason"} on one line; exit 2 also denies. Copilot denies when a
// preToolUse hook crashes but lets the call through on a timeout, so keep the hook's timeoutSec well above the engine's run time.
import { readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { patchCallEvents } from '../codex/patch.ts'
import { checkAll, fileOf, obj, parseObject, str, textOf, typedText, type HookResult, type ToolEvent } from '../core.ts'

const NAMES: Record<string, string> = { bash: 'Bash', powershell: 'PowerShell', view: 'Read', create: 'Write', edit: 'Edit', str_replace_editor: 'Edit', glob: 'Glob', grep: 'Grep', rg: 'Grep', web_fetch: 'WebFetch', web_search: 'WebSearch', 'gh-advisory-database': 'mcp__copilot__query_advisories' }
// Tools that type into a shell started before, and the shell.
const TYPES: Record<string, string> = { write_bash: 'Bash', write_powershell: 'PowerShell' }
// Copilot's own tools that bring in no text from outside the project and send none out: passed on by name. report_progress pushes to the
// session's own branch and pull request, where a session that read untrusted text may push too.
const HARMLESS = new Set(['report_intent', 'ask_user', 'task', 'read_agent', 'list_agents', 'read_bash', 'stop_bash', 'list_bash', 'read_powershell', 'stop_powershell', 'list_powershell', 'update_todo', 'sql', 'skill', 'store_memory', 'fetch_copilot_cli_documentation', 'exit_plan_mode', 'task_complete', 'lsp', 'write_agent', 'session_store_sql', 'think', 'report_progress', 'tool_search', 'code_review', 'codeql_checker'])
const COMMANDS: Record<string, string> = { view: 'Read', create: 'Write', str_replace: 'Edit', edit: 'Edit', insert: 'insert' }
// Copilot's names for the text a call writes, and the ones the mods read.
const TEXTS = [['file_text', 'content'], ['old_str', 'old_string'], ['new_str', 'new_string']]
const TAKES: Record<string, string[]> = { Read: [], Write: ['content'], Edit: ['old_string', 'new_string'], insert: ['new_string'] }
// Past this an insert is refused: a check that runs into the hook's timeout lets the call through.
const MAX_INSERT = 1024 * 1024
// How many characters beside an insert are read to find text the file holds once.
const MAX_BESIDE = 100

// A call's arguments, decoded as often as Copilot does. Anything but an object is a throw: the mods would see an empty call.
function decode(value: unknown): Record<string, unknown> {
  let decoded = value
  while (typeof decoded === 'string') decoded = JSON.parse(decoded)
  if (value != null && (!decoded || typeof decoded !== 'object' || Array.isArray(decoded))) throw new Error('the arguments are not a JSON object')
  return obj(decoded)
}

// The shell a call names, which releases call shellId or sessionId. Two that differ are a throw: which one Copilot uses is not known.
function shellOf({ shellId, sessionId }: Record<string, unknown>): string | undefined {
  if (shellId != null && sessionId != null && String(shellId) !== String(sessionId)) throw new Error('shellId and sessionId name different shells')
  const shell = shellId ?? sessionId
  return shell == null ? undefined : String(shell)
}

// A view, create or edit under the names the mods read. Text the mods would not see is a throw, which denies the call: two
// spellings that differ, or an argument of another command (the edit tool ignores command, so that one may be a stray).
function fileCall(called: string, input: Record<string, unknown>, cwd: string): { tool: string; input: Record<string, unknown> } {
  // GitHub's docs give apply_patch the name Edit in Claude-compatible mode: other arguments must not hide its patch.
  if (called !== 'Read' && (input.input !== undefined || input.patch !== undefined)) throw new Error('an edit call that holds a patch')
  const file = fileOf(input)
  if (file === undefined) throw new Error('a file call without a path')
  input.file_path = file
  for (const [from, to] of TEXTS) {
    if (input[from] === undefined) continue
    if (input[to] !== undefined && input[to] !== input[from]) throw new Error(`${from} and ${to} hold different text`)
    input[to] = input[from]
  }
  const tool = called === 'Edit' && input.command !== undefined ? str(COMMANDS[String(input.command)]) : called
  if (tool === undefined) throw new Error('unknown edit command')
  const stray = TEXTS.find(([, name]) => input[name] !== undefined && !TAKES[tool].includes(name))
  if (stray) throw new Error(`${stray[0]} does not belong to this call`)
  if (tool !== 'insert') return { tool, input }

  // No mod knows an insert, so it is checked as the edit that makes the same change: a secret the file already holds elsewhere is
  // not taken for new text, and one the insert completes is still found. The edit names the shortest text beside the insert
  // that the file holds once (CRLF read as LF, as the mods do); without one the insert is a Write of the whole file it leaves.
  const { new_string: text, insert_line: line } = input
  if (typeof text !== 'string' || !Number.isInteger(line)) throw new Error('insert needs insert_line and new_str')
  const target = resolve(cwd, file)
  const info = statSync(target)
  if (!info.isFile() || info.size > MAX_INSERT) throw new Error(`${file} is not a file of at most 1 MiB: use edit instead of insert`)
  const before = readFileSync(target, 'utf8').replaceAll('\r\n', '\n')
  const after = before.split('\n').slice(line as number)
  const at = before.length - after.join('\n').length
  const added = after.length > 0 ? `${text}\n` : `\n${text}`
  const isOnce = (part: string) => part !== '' && before.indexOf(part, before.indexOf(part) + 1) === -1
  const sizes = Array.from({ length: MAX_BESIDE }, (_, i) => i + 1)
  const next = sizes.map(size => before.slice(at, at + size)).find(isOnce)
  if (next !== undefined) return { tool: 'Edit', input: { file_path: file, old_string: next, new_string: added + next } }
  const last = sizes.map(size => before.slice(Math.max(0, at - size), at)).find(isOnce)
  if (last !== undefined) return { tool: 'Edit', input: { file_path: file, old_string: last, new_string: last + added } }
  return { tool: 'Write', input: { file_path: file, content: before.slice(0, at) + added + before.slice(at) } }
}

// The built-in GitHub server's tools that only read, with the verb in front, where the mods look for it.
const toolOf = (server: string, tool: string) => (server === 'github-mcp-server' ? tool.replace(/^(issue|pull_request|actions)_(read|get|list)$/, '$2_$1') : tool)

const READS = /^(?:get|list|read|search|fetch|query|describe|show|find|lookup|view|check|resolve)$/i
const ACTS = /^(?:send|post|create|add|update|write|edit|insert|append|delete|remove|set|put|patch|push|publish|upload|submit|reply|respond|forward|share|invite|assign|exec|execute|run|call|invoke|trigger|start|merge|comment|notify|message|email|mail|dispatch|deliver|emit|broadcast|export|import|copy|move|rename|replace|save|sync|transfer|navigate|click|deploy|apply|approve|change|modify|upsert|install)$/i

// Where the tool's name starts in the hyphenated name of a server not configured: at its last hyphen, or at a read verb with
// only plain words behind it (context7-get-library-docs). The verb may be the end of the server's name (mail-list-send), so a word
// that acts, or a tool named with underscores (mail-list-send_message), leaves the cut at the last hyphen.
// shortcut: a server whose name holds a read verb and whose tool is a verb not in ACTS passes as a read; add the verb if one bites.
function cutOf(tool: string): number {
  const words = tool.split('-')
  const verb = words.findIndex((word, i) => i > 0 && READS.test(word))
  const isRead = verb > 0 && words.slice(verb).every(word => /^[a-z\d]+$/i.test(word) && !ACTS.test(word))
  return isRead ? words.slice(0, verb).join('-').length : tool.lastIndexOf('-')
}

// The MCP name of a tool that is none of Copilot's known ones. A server's tool is <server>-<tool>, and either half may hold a hyphen:
// a server of the user's own configuration decides where to cut, and without one cutOf does. Any other name is a tool not known here,
// which may bring in or send anything.
function mcpName(tool: string): string {
  let servers = ['github-mcp-server']
  try {
    servers = servers.concat(Object.keys(obj(parseObject(textOf(join(process.env.COPILOT_HOME ?? join(homedir(), '.copilot'), 'mcp-config.json')) ?? '{}').mcpServers)))
  } catch {
    // Not readable: as with none configured.
  }
  const server = servers.filter(name => name !== '' && tool.startsWith(`${name}-`)).sort((a, b) => b.length - a.length)[0]
  const at = server?.length ?? cutOf(tool)
  return at > 0 ? `mcp__${tool.slice(0, at).replace(/_{2,}/g, '_')}__${toolOf(tool.slice(0, at), tool.slice(at + 1))}` : `mcp__copilot__${tool}`
}

// apply_patch hands over the patch itself as toolArgs (captured from CLI 1.0.88, not in GitHub's docs), or an object holding it:
// one event for each file it touches.
export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  if (payload.toolName !== 'apply_patch' && payload.tool_name !== 'apply_patch') {
    const event = toEvent(payload)
    // rg takes one path or a list of them: each is a search.
    const paths = event.tool === 'Grep' || event.tool === 'Glob' ? [event.input.paths ?? []].flat() : []
    return paths.length === 0 ? [event] : [...paths, ...(event.input.path === undefined ? [] : [event.input.path])].map(path => ({ ...event, input: { ...event.input, path } }))
  }
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.sessionId) ?? str(payload.session_id) }
  return patchCallEvents(payload.toolArgs ?? payload.tool_input, base)
}

export function toEvent(payload: Record<string, unknown>): ToolEvent {
  const claudeMode = str(payload.tool_name) !== undefined
  const tool = claudeMode ? str(payload.tool_name) : str(payload.toolName)
  if (!tool) throw new Error('preToolUse payload without toolName')
  const input = decode(claudeMode ? payload.tool_input : payload.toolArgs)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.sessionId) ?? str(payload.session_id) }
  const mcp = /^([\w.-]+)(?:\/([\w.-]+)|\(([\w.-]+)\))$/.exec(tool)
  if (mcp) return { ...base, tool: `mcp__${mcp[1]}__${toolOf(mcp[1], mcp[2] ?? mcp[3])}`, input }
  if (Object.hasOwn(TYPES, tool)) {
    if (input.input !== undefined && typeof input.input !== 'string') throw new Error(`${tool} with an input that is no text`)
    // {enter} is the key; the ones that move or erase are read as what a terminal sends for them.
    // shortcut: read as run in the project's folder, whatever folder an earlier command in that shell went to; the mods' rule for an
    // unknown folder (tab_id) denies nearly every command, and the plain answers (y) a prompt waits for.
    const chars = (input.input ?? '').replace(/\{enter\}/gi, '\n').replace(/\{up\}/gi, '\x1b[A').replace(/\{down\}/gi, '\x1b[B').replace(/\{(?:left|right)\}/gi, '\x1b[D').replace(/\{backspace\}/gi, '\x7f')
    return { ...base, canAnswer: true, isTyped: true, shell: shellOf(input) ?? '', tool: TYPES[tool], input: { command: typedText(chars, { isPowerShell: tool === 'write_powershell' }) ?? '' } }
  }
  // Claude's own names (the PreToolUse mode) start with a capital or mcp__.
  const name = Object.hasOwn(NAMES, tool) ? NAMES[tool] : HARMLESS.has(tool) || /^(?:[A-Z]|mcp__)/.test(tool) ? tool : mcpName(tool)
  // What a command started here asks, write_bash and write_powershell can answer.
  return { ...base, ...(name === 'Bash' || name === 'PowerShell' ? { canAnswer: true, shell: shellOf(input) } : {}), ...(name === 'Read' || name === 'Write' || name === 'Edit' ? fileCall(name, input, base.cwd) : { tool: name, input }) }
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await checkAll(() => toEvents(parseObject(stdin)))
  if (verdict.decision === 'allow') return { exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  return { stdout: JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: reason }), stderr: `${reason}\n`, exitCode: 2 }
}
