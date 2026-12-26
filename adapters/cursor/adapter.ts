// Cursor agent hooks: beforeShellExecution, beforeMCPExecution, beforeReadFile, and preToolUse for every other tool.
// Docs: https://cursor.com/docs/hooks (read Dec 2026; it redirected to the same page under docs.grok.com/build/agents-window/hooks).
// Payload: common hook_event_name, conversation_id, workspace_roots; shell adds command, cwd; MCP adds tool_name, tool_input,
// mcp_server_name; read adds file_path; preToolUse adds tool_name, tool_input (its fields for a write are not documented: file_path or
// path, content or contents, old_string with new_string, or a list of edits are read, and a change with none of them is denied). Deny: stdout {"permission":"deny","user_message","agent_message"} (exit 2 also blocks).
// Cursor fails open on a crash or timeout unless the hook entry sets "failClosed": true, so the install snippet sets it.
import { resolve } from 'node:path'
import { args, checkAll, deleted, edited, fileOf, obj, parseObject, shellEvent, str, textOf, type HookResult, type ToolEvent } from '../core.ts'
import { patchCallEvents } from '../codex/patch.ts'

// The preToolUse tools that change a file.
const WRITES = ['Write', 'StrReplace', 'Edit', 'MultiEdit', 'Delete']
// Shell and MCP calls have events of their own above: judged here too, a send would mark the session and then be denied there.
const ELSEWHERE = /^(?:Shell$|MCP:)/
// Cursor's tools that Claude Code has under the same name or this one.
const NAMES: Record<string, string> = { Bash: 'Bash', PowerShell: 'PowerShell', Grep: 'Grep', Glob: 'Glob', WebFetch: 'WebFetch', WebSearch: 'WebSearch', FetchMcpResource: 'ReadMcpResourceTool', ListMcpResources: 'ListMcpResourcesTool' }
// Cursor's own tools that bring in no text from outside the project and send none out: passed on by name.
const HARMLESS = new Set(['Task', 'TodoRead', 'TodoWrite', 'ReadLints', 'SemanticSearch', 'AskQuestion', 'SwitchMode', 'CreatePlan', 'Await', 'Subagent', 'AwaitShell', 'UpdateCurrentStep', 'LS', 'codebase_search'])

// The file a call names. Without one a guard would judge the project's folder.
const named = (tool: string, file: string | undefined): string => {
  if (!file) throw new Error(`${tool} without a file path`)
  return file
}

// What a MultiEdit leaves of the file, as one edit of it: its edits apply in order, each to what the last one wrote.
const multiEdit = (file_path: string, cwd: string, edits: Record<string, unknown>[]): Pick<ToolEvent, 'tool' | 'input'> => {
  const lf = (text: string) => text.replace(/\r\n/g, '\n')
  const before = textOf(resolve(cwd, file_path))
  let after = lf(before ?? '')
  for (const edit of edits) {
    const [old, put] = [str(edit.old_string), str(edit.new_string)]
    if (old === undefined || put === undefined) throw new Error('an edit without old_string and new_string')
    if (!after.includes(lf(old))) throw new Error(`an edit whose old_string is not in ${file_path}`)
    after = edit.replace_all === true && old !== '' ? after.split(lf(old)).join(put) : after.replace(lf(old), () => put)
  }
  return before === undefined ? { tool: 'Write', input: { file_path, content: after } } : edited(file_path, lf(before), after)
}

// The events a file change stands for: one for each kind of text it carries, since which one Cursor writes is not documented.
const changeOf = (tool: string, input: Record<string, unknown>, cwd: string): Pick<ToolEvent, 'tool' | 'input'>[] => {
  const file_path = named(tool, fileOf(input))
  if (tool === 'Delete') return [{ tool: 'Write', input: { file_path, content: '' } }, ...deleted(file_path, cwd)]
  const { old_string, new_string, edits } = input
  const events: Pick<ToolEvent, 'tool' | 'input'>[] = [input.content, input.contents, ...(tool === 'Write' ? [new_string] : [])]
    .filter(text => typeof text === 'string').map(content => ({ tool: 'Write', input: { file_path, content } }))
  if (typeof old_string === 'string' && typeof new_string === 'string') {
    events.push({ tool: 'Edit', input: { file_path, old_string, new_string, replace_all: input.replace_all === true } })
  }
  if (Array.isArray(edits) && edits.length > 0) events.push(multiEdit(file_path, cwd, edits.map(obj)))
  if (events.length === 0) throw new Error(`${tool} with no text this adapter can read`)
  return events
}

export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  const roots = Array.isArray(payload.workspace_roots) ? payload.workspace_roots : []
  const cwd = str(payload.cwd) ?? str(roots[0]) ?? process.cwd()
  const sessionId = str(payload.conversation_id)
  switch (payload.hook_event_name) {
    case 'beforeShellExecution':
      return [shellEvent({ cwd, sessionId }, { command: payload.command })]
    case 'beforeMCPExecution': {
      const server = str(payload.mcp_server_name)
      const tool = str(payload.tool_name)
      if (!server || !tool) throw new Error('beforeMCPExecution without mcp_server_name or tool_name')
      return [{ tool: `mcp__${server}__${tool}`, input: args(payload.tool_input), cwd, sessionId }]
    }
    case 'beforeReadFile':
      return [{ tool: 'Read', input: { file_path: named('beforeReadFile', str(payload.file_path)) }, cwd, sessionId }]
    case 'preToolUse': {
      const tool = str(payload.tool_name)
      if (!tool) throw new Error('preToolUse without tool_name')
      // What models that write patches use in place of Write; its arguments are not documented.
      if (tool === 'ApplyPatch') return patchCallEvents(payload.tool_input, { cwd, sessionId })
      const input = args(payload.tool_input)
      if (tool === 'EditNotebook') return [{ tool: 'NotebookEdit', input: { ...input, notebook_path: named(tool, str(input.target_notebook)), new_source: input.new_string }, cwd, sessionId }]
      if (WRITES.includes(tool)) return changeOf(tool, input, cwd).map(change => ({ ...change, cwd, sessionId }))
      if (tool === 'Read') return [{ tool, input: { file_path: named(tool, fileOf(input)) }, cwd, sessionId }]
      if (tool === 'Glob') return [{ tool, input: { ...input, path: input.path ?? input.target_directory }, cwd, sessionId }]
      if (ELSEWHERE.test(tool) || HARMLESS.has(tool) || tool.startsWith('mcp__')) return [{ tool, input, cwd, sessionId }]
      // A tool not known here may bring in or send anything, so it is judged as an MCP server's: its paths are read and its answer is untrusted.
      return [{ tool: Object.hasOwn(NAMES, tool) ? NAMES[tool] : `mcp__cursor__${tool}`, input, cwd, sessionId }]
    }
    default:
      // Registered only for the events above; anything else is a misconfiguration, and a deny says so.
      throw new Error(`unexpected hook_event_name ${JSON.stringify(payload.hook_event_name)}`)
  }
}

export async function handle(stdin: string): Promise<HookResult> {
  let event = ''
  const verdict = await checkAll(() => {
    const payload = parseObject(stdin)
    event = String(payload.hook_event_name)
    return toEvents(payload)
  })
  if (verdict.decision === 'allow') return { stdout: JSON.stringify({ permission: 'allow' }), exitCode: 0 }
  const reason = verdict.reason ?? 'guardrails denied this call.'
  // beforeReadFile takes only permission and user_message.
  const answer = event === 'beforeReadFile' ? { permission: 'deny', user_message: reason } : { permission: 'deny', user_message: reason, agent_message: reason }
  return { stdout: JSON.stringify(answer), stderr: `${reason}\n`, exitCode: 2 }
}
