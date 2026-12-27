// OpenAI Codex CLI PreToolUse hook.
// Docs: https://developers.openai.com/codex/hooks (read Dec 2026, now served at learn.chatgpt.com/docs/hooks); payload fields from
// codex-rs/hooks/src/schema.rs (PreToolUseCommandInput) in github.com/openai/codex.
// Payload: session_id, cwd, hook_event_name, tool_name, tool_input. Shell is tool_name "Bash" with {command}; edits are
// "apply_patch" with {command: <patch>}; MCP tools are mcp__<server>__<tool> with their arguments.
// Any other local tool comes under its own name, behind its namespace with nothing between them (multi_agent_v1wait_agent):
// function_hook_tool_name in codex-rs/core/src/tools/registry.rs, and the names below from handlers/ beside it (read Dec 2026).
// Deny: stdout {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason"}}.
// Codex fails open when a hook crashes, times out or exits non-zero without a reason, so this always prints a decision.
import { args, checkAll, parseObject, shellEvent, str, typedText, type HookResult, type ToolEvent } from '../core.ts'
import { patchEvents, patchFiles, shellPatchEvents } from './patch.ts'

export { patchFiles }

// Codex's own tools that bring in no text from outside the project and send none out: passed on by name. Its subagents run in this
// process, under the same hooks and session.
const HARMLESS = /^(?:update_plan|view_image|tool_search|request_user_input(?:_async)?|send_message_to_user_async|request_permissions|(?:get|create|update)_goal|get_context_remaining|new_context|environment_info|wait_for_environment|list_agent_models|clock(?:sleep|curr_time)|(?:multi_agent_v1)?(?:send_input|send_message|followup_task)|\w*(?:spawn_agent|wait_agent|close_agent|resume_agent|interrupt_agent|list_agents))$/
const NAMES: Record<string, string> = { read_mcp_resource: 'ReadMcpResourceTool', list_mcp_resources: 'ListMcpResourcesTool', list_mcp_resource_templates: 'ListMcpResourcesTool' }

// What write_stdin types into a program started before, as a command; undefined when it only reads the output or presses keys.
const typedOf = (chars: unknown): string | undefined => {
  if (chars === undefined || chars === null) return undefined
  if (typeof chars !== 'string') throw new Error('write_stdin with chars that are no text')
  return typedText(chars)
}

export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  const tool = str(payload.tool_name)
  if (!tool) throw new Error('PreToolUse payload without tool_name')
  const input = args(payload.tool_input)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.session_id) }
  if (tool === 'apply_patch') return patchEvents(str(input.command) ?? '', base)
  // What a command started here asks, write_stdin can answer.
  if (tool === 'Bash') return [{ ...shellEvent(base, input), canAnswer: true },...shellPatchEvents(str(input.command) ?? '', base)]
  // Claude's own names (behind adapters/ci) start with a capital, and mcp__<server>__<tool> is one the mods use. A tool not known here
  // may bring in or send anything, so it is judged as an MCP server's: its paths are read and its answer is untrusted.
  // A write_stdin that types nothing, or Ctrl-C, reads what the program printed: untrusted, but it can send nothing.
  const isPoll = tool === 'write_stdin' && [undefined, null, '', '\x03'].includes(input.chars as string)
  const name = isPoll ? 'mcp__codex__read_output' : Object.hasOwn(NAMES, tool) ? NAMES[tool] : /^(?:[A-Z]|mcp__)/.test(tool) || HARMLESS.test(tool) ? tool : `mcp__codex__${tool}`
  const typed = tool === 'write_stdin' ? typedOf(input.chars) : undefined
  // shortcut: read as run in the project's folder, whatever folder that shell is in, as the Copilot adapter does.
  return [{ ...base, tool: name, input }, ...(typed === undefined ? [] : [{ ...shellEvent(base, { command: typed }), canAnswer: true, shell: String(input.session_id ?? ''), isTyped: true }])]
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await checkAll(() => toEvents(parseObject(stdin)))
  if (verdict.decision === 'allow') return { exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  const answer = { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }
  return { stdout: JSON.stringify(answer), exitCode: 0 }
}
