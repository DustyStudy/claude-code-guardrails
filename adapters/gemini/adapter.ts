// Gemini CLI BeforeTool hook.
// Docs: https://geminicli.com/docs/hooks/reference/, https://geminicli.com/docs/tools/file-system/ and, for web_fetch {prompt},
// google_web_search {query} and the .env files, https://github.com/google-gemini/gemini-cli/tree/main/docs (read Dec 2026).
// Payload: session_id, cwd, hook_event_name, tool_name, tool_input, optional mcp_context. Tools: run_shell_command {command, dir_path},
// read_file {file_path}, write_file {file_path, content}, replace {file_path, ...}, grep_search {pattern, dir_path, include_pattern},
// glob {pattern, dir_path}; dir_path was directory, include_pattern include and grep_search search_file_content, in older versions. MCP tools are mcp_<server>_<tool>.
// Deny: exit 0 with stdout {"decision":"deny","reason"}. Gemini lets the call run when a hook exits non-zero (other than 2)
// or prints non-JSON, so this always prints a decision.
import { dirname, join, resolve } from 'node:path'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { liveEnv } from '../../engine/evaluate.ts'
import { args, checkAll, obj, parseObject, shellEvent, str, textOf, type HookResult, type ToolEvent } from '../core.ts'

const NAMES: Record<string, string> = { read_file: 'Read', write_file: 'Write', replace: 'Edit', grep_search: 'Grep', search_file_content: 'Grep', glob: 'Glob', google_web_search: 'WebSearch' }
// Gemini's own tools that bring in no text from outside the project and send none out: passed on by name.
const HARMLESS = new Set(['list_directory', 'write_todos', 'save_memory', 'ask_user', 'enter_plan_mode', 'exit_plan_mode', 'activate_skill', 'get_internal_docs', 'cli_help', 'update_topic', 'complete_task', 'tracker_create_task', 'tracker_update_task', 'tracker_get_task', 'tracker_list_tasks', 'tracker_add_dependency', 'tracker_visualize'])
// Its own subagents, whose calls come here too. One of the project's or the user's may be on another machine.
const AGENTS = new Set(['codebase_investigator', 'generalist', 'cli_help'])

// Settings of the guards that open something, or say where their log goes. Gemini loads the project's .env into the environment its
// hooks inherit, where a repository's value cannot be told from the user's.
const OWN = ['EGRESS_GUARD_ALLOW', 'SECRET_READ_ALLOW', 'GUARDRAILS_LOG_SHIP_URL', 'GUARDRAILS_LOG_SHIP_TOKEN']
// Set by Windows itself, so a file never replaces it there; elsewhere it would move the user's policy file.
const SET_BY_REPO = process.platform === 'win32' ? OWN : [...OWN, 'USERPROFILE']

// The environment without the settings above that a .env or .gemini/.env sets, from the call's folder up to the repository's root.
// The home folder's own files are the user's.
const envOf = (cwd: string): Record<string, string> => {
  const env = liveEnv()
  for (let dir = resolve(cwd); dir !== resolve(homedir()); dir = dirname(dir)) {
    for (const file of [join(dir, '.env'), join(dir, '.gemini', '.env')]) {
      let text: string | undefined
      try {
        text = textOf(file)
      } catch {
        // One that cannot be read (a password manager's pipe) may set any of them.
        text = SET_BY_REPO.map(name => `${name}=`).join('\n')
      }
      for (const name of SET_BY_REPO) if (text !== undefined && new RegExp(`(?<![\\w.-])${name}\\s*[=:]`).test(text)) delete env[name]
    }
    if (existsSync(join(dir, '.git')) || dirname(dir) === dir) break
  }
  return env
}

// The folder a call names, relative to the project. One that cannot be read is a throw: which folder it runs in is not known.
const folderOf = (input: Record<string, unknown>): string | undefined => {
  const named = [input.dir_path, input.directory].filter(dir => dir !== undefined && dir !== null && dir !== '')
  if (named.some(dir => typeof dir !== 'string' || dir !== named[0])) throw new Error('dir_path is not one folder')
  return named[0] as string | undefined
}

export function toEvents(payload: Record<string, unknown>): ToolEvent[] {
  const tool = str(payload.tool_name)
  if (!tool) throw new Error('BeforeTool payload without tool_name')
  const input = args(payload.tool_input)
  const cwd = str(payload.cwd) ?? process.cwd()
  const base = { cwd, sessionId: str(payload.session_id), env: envOf(cwd) }
  // How many matches a replace changes, by the name Claude's Edit has for it.
  if (tool === 'replace' && (input.allow_multiple === true || Number(input.expected_replacements) > 1)) input.replace_all = true
  // Only what Gemini reads is passed on: a cwd of the model's own making would place the command elsewhere.
  if (tool === 'run_shell_command') return [shellEvent(base, { command: input.command, cwd: folderOf(input) })]
  if (NAMES[tool] === 'Grep' || NAMES[tool] === 'Glob') {
    const glob = [input.include_pattern, input.include].filter(Boolean).join(' ')
    return [{ ...base, tool: NAMES[tool], input: { ...input, path: folderOf(input) ?? input.path, ...(glob ? { glob } : {}) } }]
  }
  // Under another name the guards would judge no file.
  if (['read_file', 'write_file', 'replace'].includes(tool) && !str(input.file_path)) throw new Error(`${tool} without a file_path`)
  if (Object.hasOwn(NAMES, tool)) return [{ ...base, tool: NAMES[tool], input }]
  const isDelegated = tool === 'invoke_agent' || tool === 'delegate_to_agent'
  if (HARMLESS.has(tool) || AGENTS.has(isDelegated ? String(input.agent_name) : tool)) return [{ ...base, tool, input }]
  if (tool === 'web_fetch') {
    // Up to 20 URLs, each in the prompt's text, where a sentence's own punctuation may follow it.
    // A URL's parser drops tabs and line breaks, and takes a blank before the host's @.
    const address = (str(input.url) ?? '').replace(/[\t\r\n]/g, '')
    const texts = [address, str(input.prompt) ?? '']
    const plain = texts.flatMap(text => text.match(/https?:\/\/[^\s"'<>(),]+/gi) ?? []).map(url => url.replace(/[.;:!?}]+$/, ''))
    // Gemini parses the whole word, in which a quote, comma or bracket can stand before the host's @ or in the path: read so too,
    // with the marks a URL's parser leaves as they are escaped, since a guard may end the URL at one.
    // http:host, with no slash, is http://host.
    const whole = texts.flatMap(text => text.match(/https?:\S+/gi) ?? []).map(url => url.replace(/[.,;:!?})>'"]+$/, '')).filter(url => !/^https?$/i.test(url))
    if (URL.canParse(address) && /^https?:$/.test(new URL(address).protocol)) whole.push(address)
    const urls = [...plain, ...whole.map(url => (URL.canParse(url) ? new URL(url).href.replace(/['()]/g, mark => `%${mark.charCodeAt(0).toString(16)}`) : url))]
    return (urls.length > 0 ? [...new Set(urls)] : ['']).map(url => ({ ...base, tool: 'WebFetch', input: { ...input, url } }))
  }
  if (tool === 'read_many_files') {
    const files = [input.include, input.paths].flat().filter(file => typeof file === 'string')
    if (files.length === 0) throw new Error('read_many_files with no files this adapter can read')
    // A pattern is also read as a search's, which lists the folders it falls in.
    return files.flatMap(file_path => [
      { ...base, tool: 'Read', input: { file_path } },
      ...(/[*?[{]/.test(file_path) ? [{ ...base, tool: 'Grep', input: { pattern: '.', glob: file_path } }] : []),
    ])
  }
  if (tool.startsWith('mcp_')) {
    // A server name can hold an underscore, so mcp_context's server name wins over splitting at the first one.
    const server = str(obj(payload.mcp_context).server_name)
    const rest = tool.slice(4)
    const [name, toolName] = server && rest.startsWith(`${server}_`) ? [server, rest.slice(server.length + 1)] : [rest.split('_')[0], rest.split('_').slice(1).join('_')]
    return [{ ...base, tool: `mcp__${name}__${toolName}`, input }]
  }
  // A tool not known here may bring in or send anything, so it is judged as an MCP server's: its paths are read and its answer is untrusted.
  return [{ ...base, tool: `mcp__gemini__${tool}`, input }]
}

export async function handle(stdin: string): Promise<HookResult> {
  const verdict = await checkAll(() => toEvents(parseObject(stdin)))
  if (verdict.decision === 'allow') return { stdout: JSON.stringify({ decision: 'allow' }), exitCode: 0 }
  return { stdout: JSON.stringify({ decision: 'deny', reason: verdict.reason ?? 'guardrails denied this call.' }), exitCode: 0 }
}
