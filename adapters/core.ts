// What every adapter shares: read the agent's hook payload, run it through the guardrails engine, and fail closed.
import { evaluate, liveEnv, type ToolEvent, type Verdict } from '../engine/evaluate.ts'

export type { ToolEvent, Verdict }

// An engine that throws, or an event that cannot be built, is a deny, the same as a mod guard that throws.
export async function check(event: ToolEvent | (() => ToolEvent)): Promise<Verdict> {
  try {
    const built = typeof event === 'function' ? event() : event
    const verdict = await evaluate({ ...built, env: built.env ?? liveEnv() })
    if (verdict?.decision === 'allow') return verdict
    // The slash commands egress-guard's deny names exist only in Claude Code.
    const release = /\/(egress|injection)-release/.test(verdict?.reason ?? '') ? ' (That command exists only in Claude Code: here, the user starts a new session.)' : ''
    return { ...verdict, decision: 'deny', reason: `${verdict?.reason ?? 'guardrails denied this call.'}${release}` }
  } catch (error) {
    return { decision: 'deny', reason: `guardrails: the check failed (${error instanceof Error ? error.message : String(error)}), so the call is denied.` }
  }
}

// Below the 30 s hook timeout the adapters install, past which Codex and Copilot let the call run.
const CHECK_ALL_MS = 12_000

// A call that stands for several (a patch over many files): the first deny decides.
export async function checkAll(build: () => ToolEvent[]): Promise<Verdict> {
  const start = performance.now()
  let events: ToolEvent[] = []
  let verdict = await check(() => (events = build())[0])
  for (const event of events.slice(1)) {
    if (verdict.decision !== 'allow') break
    if (performance.now() - start > CHECK_ALL_MS) return { decision: 'deny', reason: `guardrails: this patch changes ${events.length} files, too many to check in time. Split it.` }
    verdict = await check(event)
  }
  return verdict
}

export async function readStdin(): Promise<string> {
  let text = ''
  for await (const chunk of process.stdin) text += chunk
  return text
}

// The JSON object an agent sends, or a throw (which check() turns into a deny).
export function parseObject(text: string): Record<string, unknown> {
  const value = JSON.parse(text)
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('hook payload is not a JSON object')
  return value
}

export const str = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined)

export const obj = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {}

// The file a tool changes, which agents name file_path or path. Two that differ are a throw: which one the agent uses is not known.
export const fileOf = (input: Record<string, unknown>): string | undefined => {
  const [file, path] = [str(input.file_path), str(input.path)]
  if (file !== undefined && path !== undefined && file !== path) throw new Error('file_path and path name different files')
  return file ?? path
}

// Payloads that carry a tool's arguments as a JSON string (Copilot's toolArgs) are parsed; one that does not parse is a throw.
export const args = (value: unknown): Record<string, unknown> => (typeof value === 'string' ? obj(JSON.parse(value)) : obj(value))

export type HookResult = { stdout?: string; stderr?: string; exitCode: number }

// The entry point of each adapters/<agent>/hook.ts. Tests import adapter.ts instead, so nothing here is skipped by a path check.
export function run(handle: (stdin: string) => Promise<HookResult>): void {
  readStdin().then(handle).then(result => {
    if (result.stdout) process.stdout.write(result.stdout)
    if (result.stderr) process.stderr.write(result.stderr)
    process.exitCode = result.exitCode
  }, error => {
    process.stderr.write(`guardrails adapter failed: ${error}\n`)
    process.exitCode = 2
  })
}
