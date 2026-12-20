// OpenAI Codex CLI PreToolUse hook.
// Docs: https://developers.openai.com/codex/hooks (read Dec 2026, now served at learn.chatgpt.com/docs/hooks); payload fields from
// codex-rs/hooks/src/schema.rs (PreToolUseCommandInput) in github.com/openai/codex.
// Payload: session_id, cwd, hook_event_name, tool_name, tool_input. Shell is tool_name "Bash" with {command}; edits are
// "apply_patch" with {command: <patch>}; MCP tools are mcp__<server>__<tool> with their arguments.
// Deny: stdout {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason"}}.
// Codex fails open when a hook crashes, times out or exits non-zero without a reason, so this always prints a decision.
import { args, check, parseObject, str, type HookResult, type ToolEvent } from '../core.ts'

// The files an apply_patch envelope touches ("*** Add File: x", "*** Update File: x", "*** Delete File: x", "*** Move to: x").
export function patchFiles(patch: string): string[] {
  return [...patch.matchAll(/^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$/gm)].map(match => match[1].trim())
}

export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  const tool = str(payload.tool_name)
  if (!tool) throw new Error('PreToolUse payload without tool_name')
  const input = args(payload.tool_input)
  const base = { cwd: str(payload.cwd) ?? process.cwd(), sessionId: str(payload.session_id) }
  if (tool === 'apply_patch') {
    const patch = str(input.command) ?? ''
    const files = patchFiles(patch)
    // shortcut: each file is checked as a Write of the whole patch text, so content rules see every hunk; split hunks per file if a mod needs exact content.
    if (files.length === 0) throw new Error('apply_patch with no file headers')
    return files.map(file_path => ({ ...base, tool: 'Write', input: { file_path, content: patch } }))
  }
  // Bash and mcp__<server>__<tool> are already the names the mods use.
  return [{ ...base, tool, input }]
}

export async function handle(stdin: string): Promise<HookResult> {
  let events: ToolEvent[] = []
  let verdict = await check(() => (events = toEvents(parseObject(stdin)))[0])
  for (const event of events.slice(1)) {
    if (verdict.decision !== 'allow') break
    verdict = await check(event)
  }
  if (verdict.decision === 'allow') return { exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  const answer = { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }
  return { stdout: JSON.stringify(answer), exitCode: 0 }
}
