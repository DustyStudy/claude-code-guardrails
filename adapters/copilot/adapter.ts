// GitHub Copilot CLI and Copilot coding agent preToolUse hook.
// Docs: https://docs.github.com/en/copilot/reference/hooks-reference and
// https://docs.github.com/en/copilot/reference/hooks-configuration (read Dec 2026).
// Payload: sessionId, timestamp, cwd, toolName, toolArgs (a JSON string in practice, an object in some examples: both are read).
// In Claude-compatible mode (event PreToolUse) it is tool_name / tool_input with Claude's tool names, which pass straight through.
// Tools: bash, powershell, view, create, edit, glob, grep, web_fetch. MCP tool naming in the payload is not documented:
// "server/tool" and "server(tool)" are both mapped to mcp__server__tool.
// Deny: stdout {"permissionDecision":"deny","permissionDecisionReason"} on one line; exit 2 also denies. Copilot denies when a
// preToolUse hook crashes but lets the call through on a timeout, so keep the hook's timeoutSec well above the engine's run time.
import { patchFiles } from '../codex/adapter.ts'
import { args, checkAll, fileOf, parseObject, str, type HookResult, type ToolEvent } from '../core.ts'

const NAMES: Record<string, string> = { bash: 'Bash', powershell: 'PowerShell', view: 'Read', create: 'Write', edit: 'Edit', glob: 'Glob', grep: 'Grep', web_fetch: 'WebFetch' }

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
  const input = args(claudeMode ? payload.tool_input : payload.toolArgs)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.sessionId) ?? str(payload.session_id) }
  if (claudeMode) return { ...base, tool, input }
  const mcp = /^([\w.-]+)(?:\/([\w.-]+)|\(([\w.-]+)\))$/.exec(tool)
  if (mcp) return { ...base, tool: `mcp__${mcp[1]}__${mcp[2] ?? mcp[3]}`, input }
  const name = NAMES[tool]
  // view/create/edit carry the file as path; the mods read file_path.
  const file = name === 'Read' || name === 'Write' || name === 'Edit' ? fileOf(input) : undefined
  if (file !== undefined) input.file_path = file
  return { ...base, tool: name ?? tool, input }
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await checkAll(() => toEvents(parseObject(stdin)))
  if (verdict.decision === 'allow') return { exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  return { stdout: JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: reason }), stderr: `${reason}\n`, exitCode: 2 }
}
