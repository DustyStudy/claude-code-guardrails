// How guardrails-check.ts adds the guardrails hook to a headless agent run.
// Claude Code: --settings takes inline JSON and adds a PreToolUse command hook for every tool.
//   https://code.claude.com/docs/en/cli-reference and https://code.claude.com/docs/en/hooks
// Its payload (tool_name, tool_input, cwd, session_id) and deny answer (hookSpecificOutput.permissionDecision) are the ones
// Codex copied, and Claude's tool names pass through the Codex adapter unchanged, so both agents use adapters/codex/hook.ts.
// Codex: -c sets config keys for this run, and --dangerously-bypass-hook-trust lets a hook run without the interactive /hooks
// review that exec mode cannot show. https://developers.openai.com/codex/hooks
import { fileURLToPath } from 'node:url'

const hook = fileURLToPath(new URL('../codex/hook.ts', import.meta.url))
// JSON quoting is also valid TOML and shell-safe as one argv entry, so the same string serves both agents.
const hookCommand = `${JSON.stringify(process.execPath)} ${JSON.stringify(hook)}`

// The argv to run: the agent's own, with the hook added in front of the user's arguments.
export function withHook(argv: string[]): string[] {
  const [program = '', ...rest] = argv
  const name = program.replace(/\\/g, '/').split('/').pop()!.replace(/\.(cmd|exe)$/i, '')
  if (name === 'claude') {
    const settings = { hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: hookCommand, timeout: 60 }] }] } }
    return [program, '--settings', JSON.stringify(settings), ...rest]
  }
  if (name === 'codex' && rest[0] === 'exec') {
    const toml = `[{matcher=".*",hooks=[{type="command",command=${JSON.stringify(hookCommand)},timeout=60}]}]`
    return [program, 'exec', '-c', `hooks.PreToolUse=${toml}`, '--dangerously-bypass-hook-trust', ...rest.slice(1)]
  }
  throw new Error(`guardrails-check wraps "claude ..." or "codex exec ...", not "${argv.join(' ')}"`)
}
