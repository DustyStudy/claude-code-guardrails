// How guardrails-check.ts adds the guardrails hook to a headless agent run.
// Claude Code: --settings takes inline JSON and adds a PreToolUse command hook for every tool.
//   https://code.claude.com/docs/en/cli-reference and https://code.claude.com/docs/en/hooks
// The checked-out repository may be hostile, so its own settings are not loaded: they can turn hooks off (disableAllHooks), add
//   hooks that run unreviewed under -p, and set env. --setting-sources user leaves out .claude/settings.json and
//   settings.local.json, --strict-mcp-config leaves out .mcp.json, and onFailure makes a hook that crashes or times out a block.
//   https://code.claude.com/docs/en/permissions and https://code.claude.com/docs/en/headless
// Its payload (tool_name, tool_input, cwd, session_id) and deny answer (hookSpecificOutput.permissionDecision) are the ones
// Codex copied, and Claude's tool names pass through the Codex adapter unchanged, so both agents use adapters/codex/hook.ts.
// Codex: -c sets config keys for this run, and --dangerously-bypass-hook-trust lets a hook run without the interactive /hooks
// review that exec mode cannot show. https://developers.openai.com/codex/hooks
import { fileURLToPath } from 'node:url'

const hook = fileURLToPath(new URL('../codex/hook.ts', import.meta.url))
// JSON quoting is also valid TOML and shell-safe as one argv entry, so the same string serves both agents.
const hookCommand = `${JSON.stringify(process.execPath)} ${JSON.stringify(hook)}`

// Flags that would drop the hook or load the repository's settings again. Which of two --settings wins is not documented.
// --cloud (also named --remote), --environment, --desktop, --bg and --teleport run the agent somewhere the hook is not.
// --managed-settings (settings above the user's), --sdk-url and --attach-serve (another program drives the run) are not in --help.
const UNHOOKS = /^--(bare|safe-mode|settings|managed-settings|setting-sources|cloud|remote|environment|desktop|bg|background|teleport|sdk-url|attach-serve)(=|$)/
// Flags that start programs the hook does not see. The prompt may be an outsider's text, which claude reads as a flag when it starts
// with a dash, and a flag there takes the words after it for file names: they pass only before -p or behind the prompt that follows
// it, as a word of their own with a value of its own.
const STARTS = /^--(mcp-config|plugin-dir|plugin-dir-no-mcp|plugin-url|agents)(=|$)/
// Codex settings glued to their flag in one word, which a prompt that starts with a dash is too: a server to start, or hooks off.
const CONFIGURES = /^(?:-c.|--(?:config|enable|disable)=)/
// The same switches as environment variables.
export const UNHOOKING_ENV = ['CLAUDE_CODE_SIMPLE', 'CLAUDE_CODE_SAFE_MODE']

// The argv to run: the agent's own, with the hook added in front of the user's arguments.
export function withHook(argv: string[]): string[] {
  const [program = '', ...rest] = argv
  const name = program.replace(/\\/g, '/').split('/').pop()!.replace(/\.(cmd|exe)$/i, '')
  if (name === 'claude') {
    const refused = rest.find(word => UNHOOKS.test(word))
    if (refused !== undefined) throw new Error(`${refused} would turn the guardrails hook off, so guardrails-check does not pass it on`)
    const print = rest.findIndex(word => word === '-p' || word === '--print')
    const isValue = (word?: string) => word !== undefined && !word.startsWith('-')
    const isPlaced = (i: number) => i < print || (print >= 0 && i > print + 1 && isValue(rest[print + 1]))
    const starts = rest.find((word, i) => STARTS.test(word) && (word.includes('=') || !isValue(rest[i + 1]) || !isPlaced(i)))
    if (starts !== undefined) throw new Error(`${starts} starts programs the guardrails hook does not see: guardrails-check takes it only from the workflow, before -p, as two words (--mcp-config <file> -p "<prompt>")`)
    // command with args runs with no shell, so CLAUDE_CODE_SHELL_PREFIX cannot wrap it.
    const entry = { type: 'command', command: process.execPath, args: [hook], timeout: 60, onFailure: 'block' }
    const settings = { disableAllHooks: false, hooks: { PreToolUse: [{ matcher: '*', hooks: [entry] }] } }
    return [program, '--setting-sources', 'user', '--strict-mcp-config', '--settings', JSON.stringify(settings), ...rest]
  }
  if (name === 'codex' && rest[0] === 'exec') {
    if (rest.some(word => CONFIGURES.test(word))) throw new Error('a codex setting in one word may be the prompt read as a flag: guardrails-check takes it only as two words (-c <key>=<value>)')
    const toml = `[{matcher=".*",hooks=[{type="command",command=${JSON.stringify(hookCommand)},timeout=60}]}]`
    return [program, 'exec', '-c', `hooks.PreToolUse=${toml}`, '--dangerously-bypass-hook-trust', ...rest.slice(1)]
  }
  throw new Error(`guardrails-check wraps "claude ..." or "codex exec ...", not "${argv.join(' ')}"`)
}
