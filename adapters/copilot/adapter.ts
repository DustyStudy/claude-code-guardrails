// GitHub Copilot CLI and Copilot coding agent preToolUse hook.
// Docs: https://docs.github.com/en/copilot/reference/hooks-reference and
// https://docs.github.com/en/copilot/reference/hooks-configuration (read Dec 2026).
// Payload: sessionId, timestamp, cwd, toolName, toolArgs (a JSON string in practice, an object in some examples: both are read).
// In Claude-compatible mode (event PreToolUse) it is tool_name / tool_input with Claude's tool names (create is Write; edit and
// str_replace_editor are Edit) and still Copilot's own arguments, so both modes are mapped the same way.
// Tools: bash, powershell, view, create, edit, str_replace_editor, glob, grep, web_fetch. MCP tool naming in the payload is not
// documented: "server/tool" and "server(tool)" are both mapped to mcp__server__tool.
// GitHub's docs do not list the arguments. These are from the tool schemas in the published @github/copilot 1.0.60 package
// (app.js and sdk/index.d.ts on unpkg.com, read Dec 2026; later releases ship a binary, so newer schemas were not read):
//   create: path, file_text. edit: path, old_str, new_str. Arguments outside the schema are ignored.
//   str_replace_editor: command (view, create, str_replace, edit, insert) and that command's arguments; insert takes path,
//   insert_line and new_str, and puts new_str after that line. The package has no tool that takes several edits.
// The same package decodes the model's argument string until it is an object, however often it was encoded, and asks the hook
// about every call of one response before it runs any of them.
// Deny: stdout {"permissionDecision":"deny","permissionDecisionReason"} on one line; exit 2 also denies. Copilot denies when a
// preToolUse hook crashes but lets the call through on a timeout, so keep the hook's timeoutSec well above the engine's run time.
import { readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { patchFiles } from '../codex/adapter.ts'
import { args, checkAll, fileOf, obj, parseObject, str, type HookResult, type ToolEvent } from '../core.ts'

const NAMES: Record<string, string> = { bash: 'Bash', powershell: 'PowerShell', view: 'Read', create: 'Write', edit: 'Edit', str_replace_editor: 'Edit', glob: 'Glob', grep: 'Grep', web_fetch: 'WebFetch' }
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

// apply_patch hands over the patch itself as toolArgs (captured from CLI 1.0.88, not in GitHub's docs), or an object holding it:
// one event for each file it touches.
export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  if (payload.toolName !== 'apply_patch' && payload.tool_name !== 'apply_patch') return [toEvent(payload)]
  const raw = payload.toolArgs ?? payload.tool_input
  const content = typeof raw === 'string' && !raw.trimStart().startsWith('{') ? raw : Object.values(args(raw)).filter(value => typeof value === 'string').join('\n')
  const files = patchFiles(content)
  if (files.length === 0) throw new Error('apply_patch with no file headers')
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.sessionId) ?? str(payload.session_id) }
  return files.map(file_path => ({ ...base, tool: 'Write', input: { file_path, content } }))
}

export function toEvent(payload: Record<string, unknown>): ToolEvent {
  const claudeMode = str(payload.tool_name) !== undefined
  const tool = claudeMode ? str(payload.tool_name) : str(payload.toolName)
  if (!tool) throw new Error('preToolUse payload without toolName')
  const input = decode(claudeMode ? payload.tool_input : payload.toolArgs)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.sessionId) ?? str(payload.session_id) }
  const mcp = /^([\w.-]+)(?:\/([\w.-]+)|\(([\w.-]+)\))$/.exec(tool)
  if (mcp) return { ...base, tool: `mcp__${mcp[1]}__${mcp[2] ?? mcp[3]}`, input }
  const name = NAMES[tool] ?? tool
  return { ...base, ...(name === 'Read' || name === 'Write' || name === 'Edit' ? fileCall(name, input, base.cwd) : { tool: name, input }) }
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await checkAll(() => toEvents(parseObject(stdin)))
  if (verdict.decision === 'allow') return { exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  return { stdout: JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: reason }), stderr: `${reason}\n`, exitCode: 2 }
}
