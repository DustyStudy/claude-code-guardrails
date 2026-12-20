// Gemini CLI BeforeTool hook.
// Docs: https://geminicli.com/docs/hooks/reference/ and https://geminicli.com/docs/tools/file-system/ (read Dec 2026).
// Payload: session_id, cwd, hook_event_name, tool_name, tool_input, optional mcp_context. Tools: run_shell_command {command},
// read_file {file_path}, write_file {file_path, content}, replace {file_path, ...}; MCP tools are mcp_<server>_<tool>.
// Deny: exit 0 with stdout {"decision":"deny","reason"}. Gemini lets the call run when a hook exits non-zero (other than 2)
// or prints non-JSON, so this always prints a decision.
import { args, check, obj, parseObject, str, type HookResult, type ToolEvent } from '../core.ts'

const NAMES: Record<string, string> = { run_shell_command: 'Bash', read_file: 'Read', write_file: 'Write', replace: 'Edit', grep_search: 'Grep', glob: 'Glob' }

export function toEvent(payload: Record<string, unknown>): ToolEvent {
  const tool = str(payload.tool_name)
  if (!tool) throw new Error('BeforeTool payload without tool_name')
  const input = args(payload.tool_input)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.session_id) }
  if (NAMES[tool]) return { ...base, tool: NAMES[tool], input }
  if (tool.startsWith('mcp_')) {
    // A server name can hold an underscore, so mcp_context's server name wins over splitting at the first one.
    const server = str(obj(payload.mcp_context).server_name)
    const rest = tool.slice(4)
    const [name, toolName] = server && rest.startsWith(`${server}_`) ? [server, rest.slice(server.length + 1)] : [rest.split('_')[0], rest.split('_').slice(1).join('_')]
    return { ...base, tool: `mcp__${name}__${toolName}`, input }
  }
  return { ...base, tool, input }
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await check(() => toEvent(parseObject(stdin)))
  if (verdict.decision === 'allow') return { stdout: JSON.stringify({ decision: 'allow' }), exitCode: 0 }
  return { stdout: JSON.stringify({ decision: 'deny', reason: verdict.reason ?? 'guardrails denied this call.' }), exitCode: 0 }
}
