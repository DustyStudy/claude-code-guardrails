// Cursor agent hooks: beforeShellExecution, beforeMCPExecution, beforeReadFile, and preToolUse for file writes and deletes.
// Docs: https://cursor.com/docs/hooks (read Dec 2026; it redirected to the same page under docs.grok.com/build/agents-window/hooks).
// Payload: common hook_event_name, conversation_id, workspace_roots; shell adds command, cwd; MCP adds tool_name, tool_input,
// mcp_server_name; read adds file_path; preToolUse adds tool_name, tool_input (its fields for a write are not documented: file_path or
// path, content, contents or new_string are read). Deny: stdout {"permission":"deny","user_message","agent_message"} (exit 2 also blocks).
// Cursor fails open on a crash or timeout unless the hook entry sets "failClosed": true, so the install snippet sets it.
import { args, check, parseObject, str, type HookResult, type ToolEvent } from '../core.ts'

// The preToolUse tools that change a file. Shell, MCP and reads have events of their own above.
const WRITES = ['Write', 'StrReplace', 'Edit', 'MultiEdit', 'Delete']

export function toEvent(payload: Record<string, unknown>): ToolEvent {
  const roots = Array.isArray(payload.workspace_roots) ? payload.workspace_roots : []
  const cwd = str(payload.cwd) ?? str(roots[0]) ?? process.cwd()
  const sessionId = str(payload.conversation_id)
  switch (payload.hook_event_name) {
    case 'beforeShellExecution':
      return { tool: 'Bash', input: { command: str(payload.command) ?? '' }, cwd, sessionId }
    case 'beforeMCPExecution': {
      const server = str(payload.mcp_server_name)
      const tool = str(payload.tool_name)
      if (!server || !tool) throw new Error('beforeMCPExecution without mcp_server_name or tool_name')
      return { tool: `mcp__${server}__${tool}`, input: args(payload.tool_input), cwd, sessionId }
    }
    case 'beforeReadFile':
      return { tool: 'Read', input: { file_path: str(payload.file_path) ?? '' }, cwd, sessionId }
    case 'preToolUse': {
      const tool = str(payload.tool_name)
      if (!tool) throw new Error('preToolUse without tool_name')
      const input = args(payload.tool_input)
      if (!WRITES.includes(tool)) return { tool, input, cwd, sessionId }
      const file_path = str(input.file_path) ?? str(input.path)
      if (!file_path) throw new Error(`${tool} without a file path`)
      return { tool: 'Write', input: { file_path, content: str(input.content) ?? str(input.contents) ?? str(input.new_string) ?? '' }, cwd, sessionId }
    }
    default:
      // Registered only for the events above; anything else is a misconfiguration, and a deny says so.
      throw new Error(`unexpected hook_event_name ${JSON.stringify(payload.hook_event_name)}`)
  }
}

export async function handle(stdin: string): Promise<HookResult> {
  let event = ''
  const verdict = await check(() => {
    const payload = parseObject(stdin)
    event = String(payload.hook_event_name)
    return toEvent(payload)
  })
  if (verdict.decision === 'allow') return { stdout: JSON.stringify({ permission: 'allow' }), exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  // beforeReadFile takes only permission and user_message.
  const answer = event === 'beforeReadFile' ? { permission: 'deny', user_message: reason } : { permission: 'deny', user_message: reason, agent_message: reason }
  return { stdout: JSON.stringify(answer), stderr: `${reason}\n`, exitCode: 2 }
}
