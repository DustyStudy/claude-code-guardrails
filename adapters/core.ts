// What every adapter shares: read the agent's hook payload, run it through the guardrails engine, and fail closed.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { evaluate, liveEnv, type ToolEvent, type Verdict } from '../engine/evaluate.ts'
import { readRegular } from '../engine/host.ts'

export type { ToolEvent, Verdict }

// The most the mods read of a file.
const MAX_FILE = 4 * 1024 * 1024

// Set when the check itself was stopped: every answer after that is this deny, in the agent's own format.
let stopped: string | undefined

// secret-read-guard denies a search, or a read by a pattern, of a folder it cannot list. For one that is not there the deny stands (a call beside this one may
// make it), but the agent is told what is wrong.
const missingFolder = ({ tool, input, cwd }: ToolEvent, reason = ''): string => {
  if (!reason.includes('could not be listed')) return ''
  // A pattern's folder is what stands before its first wildcard.
  const globs = (str(tool === 'Read' ? input.file_path : input.glob) ?? '').split(/\s+/).map(glob => {
    const head = glob.split(/[*?[{]/, 1)[0]
    return head.slice(0, Math.max(head.lastIndexOf('/'), head.lastIndexOf('\\')) + 1)
  })
  const missing = globs.map(folder => resolve(cwd, str(input.path) ?? '.', folder)).find(folder => !existsSync(folder))
  return missing === undefined ? '' : ` (${missing} does not exist: search a folder that does.)`
}

// An engine that throws, or an event that cannot be built, is a deny, the same as a mod guard that throws.
export async function check(event: ToolEvent | (() => ToolEvent)): Promise<Verdict> {
  if (stopped !== undefined) return { decision: 'deny', reason: stopped }
  try {
    const built = typeof event === 'function' ? event() : event
    // With no session named, nothing an earlier call brought in is on record: the call is judged as one that came after untrusted text.
    const verdict = await evaluate({ ...built, env: built.env ?? liveEnv(), ...(built.sessionId ? {} : { isResumed: true }) })
    if (verdict?.decision === 'allow') return verdict
    // The slash commands egress-guard's deny names exist only in Claude Code.
    const release = /\/(egress|injection)-release/.test(verdict?.reason ?? '') ? ' (That command exists only in Claude Code: here, the user starts a new session.)' : ''
    return { ...verdict, decision: 'deny', reason: `${verdict?.reason ?? 'guardrails denied this call.'}${release}${missingFolder(built, verdict?.reason)}` }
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
    if (performance.now() - start > CHECK_ALL_MS) return { decision: 'deny', reason: `guardrails: this call stands for ${events.length} changes or reads, too many to check in time. Split it.` }
    verdict = await check(event)
  }
  return verdict
}

export async function readStdin(): Promise<string> {
  let text = ''
  // Not chunk by chunk: a character cut in two would name another path than the agent's.
  process.stdin.setEncoding('utf8')
  for await (const chunk of process.stdin) text += chunk
  return text
}

// The JSON object an agent sends, or a throw (which check() turns into a deny).
export function parseObject(text: string): Record<string, unknown> {
  const value = JSON.parse(text)
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('hook payload is not a JSON object')
  return value
}

/**
 * A command an agent hands to "the shell": on Windows most agents run it in PowerShell while the hook says shell or Bash, and the two
 * read quotes and programs differently. There it is judged as both.
 */
export const shellEvent = (base: Omit<ToolEvent, 'tool' | 'input'>, input: Record<string, unknown>, platform: string = process.platform): ToolEvent =>
  ({ ...base, tool: 'Bash', input, ...(platform === 'win32' ? { also: ['PowerShell'] } : {}) })

// Nothing but keys: arrows and other escape sequences, control characters.
const KEYS = /^(?:\x1b[[O][\d;]*[A-Za-z~]|[\x00-\x1f\x7f])*$/

/**
 * What a call types into a program started before, as a command; undefined when it only presses keys. Only text whose line is known
 * is taken, any other is a throw: whole lines of plain characters. A key among them edits the line or fetches one from the shell's
 * history, a Tab behind a word completes it (two at the start ask a question that takes the next letter), and a line left open is
 * finished by a later call.
 */
export const typedText = (chars: string): string | undefined => {
  // Up, Ctrl-P, Ctrl-R and Ctrl-O bring an earlier line back, which Enter then runs unseen, in this call or the next.
  if (/\x1b[[O][\d;]*A|[\x0f\x10\x12]/.test(chars)) throw new Error('a key that recalls an earlier line: type the whole command instead')
  if (KEYS.test(chars)) return undefined
  // Leaving vim, and the one-key answers that begin no command: a pager's q, a menu's number.
  if (/^(?:\x1b*:[wqax]{1,3}!?[\r\n]+|[q\d ])$/.test(chars)) return chars.replace(/\x1b/g, '')
  // Ctrl-C drops the line and Ctrl-U empties it; Ctrl-D ends the input only where a line starts.
  const text = chars.replace(/^[\x03\x15]+/, '').replace(/\r\n?|\x03/g, '\n').replace(/^\x04+/gm, '\n')
  if (/[^\P{Cc}\n\t]/u.test(text)) throw new Error('typed text with keys that edit the line in one call: send the keys on their own')
  if (/[^\n]\t/.test(text)) throw new Error('typed text with a Tab behind other characters: write names out, and indent with spaces')
  if (!text.endsWith('\n')) throw new Error('typed text with no Enter behind it: type a whole line in one call')
  if (/[\\`^]\n$/.test(text)) throw new Error('typed text whose last line goes on in the next call: type the whole command in one call')
  return text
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

/** The text of a file a tool is about to change, or undefined when it is not there. One that cannot be read is a throw. */
export const textOf = (path: string): string | undefined => {
  try {
    return readRegular(path, MAX_FILE).toString('utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw error
  }
}

/**
 * The one Edit that turns `before` into `after`: the changed lines with a line around them, which is what a guard needs to see a
 * value beside its name, and from the top of the file when they stand in it more than once.
 */
export const edited = (file_path: string, before: string, after: string): Pick<ToolEvent, 'tool' | 'input'> => {
  const [old, put] = [before.split('\n'), after.split('\n')]
  const most = Math.min(old.length, put.length)
  let top = 0
  while (top < most && old[top] === put[top]) top++
  let end = 0
  while (end < most - top && old.at(-1 - end) === put.at(-1 - end)) end++
  top = Math.max(0, top - 1)
  end = Math.max(0, end - 1)
  // Both end in the same line; half of its CRLF would match nothing once a guard reads the file's line breaks as LF.
  const part = (lines: string[], from: number) => lines.slice(from, lines.length - end).join('\n').replace(/\r$/, '')
  const at = old.slice(0, top).reduce((sum, line) => sum + line.length + 1, 0)
  if (before.indexOf(part(old, top)) !== at) top = 0

  return { tool: 'Edit', input: { file_path, old_string: part(old, top), new_string: part(put, top) } }
}

// Payloads that carry a tool's arguments as a JSON string (Copilot's toolArgs) are parsed; one that does not parse is a throw.
export const args = (value: unknown): Record<string, unknown> => (typeof value === 'string' ? obj(JSON.parse(value)) : obj(value))

export type HookResult = { stdout?: string; stderr?: string; exitCode: number }

// Below the 30 s hook timeout the adapters install, past which Codex, Copilot and (likely) Gemini let the call run.
const DEADLINE_MS = 20_000

// The entry point of each adapters/<agent>/hook.ts. Tests import adapter.ts instead, so nothing here is skipped by a path check.
// The check runs in a process of its own, which a timer here can end whatever it is stuck in: a slow regex blocks its thread, and
// a blocked read keeps its process from exiting. One that is ended, or that dies with no answer, is a deny.
export function run(handle: (stdin: string) => Promise<HookResult>, deadlineMs = DEADLINE_MS): void {
  if (process.argv.includes('--check')) return answer(handle)
  let stdin = ''
  let isDone = false
  const child = spawn(process.execPath, [...process.execArgv, process.argv[1], '--check'], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
  const out: Buffer[] = []
  const err: Buffer[] = []
  const finish = (result: HookResult) => {
    process.stderr.write(result.stderr ?? '', () => process.stdout.write(result.stdout ?? '', () => process.exit(result.exitCode)))
  }
  const stop = (why: string) => {
    if (isDone) return
    isDone = true
    child.kill('SIGKILL')
    stopped = `guardrails: the check ${why}, so the call is denied.`
    handle(stdin).then(finish, () => finish({ stderr: `${stopped}\n`, exitCode: 2 }))
  }
  const timer = setTimeout(() => stop('did not finish in time'), deadlineMs)
  child.stdout.on('data', chunk => out.push(chunk))
  child.stderr.on('data', chunk => err.push(chunk))
  // A check that ends before it has read its input closes the pipe: its exit says the rest.
  child.stdin.on('error', () => undefined)
  child.on('error', error => stop(`could not start (${error.message})`))
  child.on('close', code => {
    // 0 and 2 are the only codes an adapter answers with.
    if (code !== 0 && code !== 2) return stop('ended without an answer')
    if (isDone) return
    isDone = true
    clearTimeout(timer)
    finish({ stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), exitCode: code })
  })
  readStdin().then(text => {
    stdin = text
    child.stdin.end(text)
  }, error => stop(`could not read the call (${error})`))
}

function answer(handle: (stdin: string) => Promise<HookResult>): void {
  // Until there is an answer: a check left waiting on nothing ends the process, and a 0 with no output reads as an allow.
  process.exitCode = 1
  readStdin().then(handle).then(result => {
    if (result.stdout) process.stdout.write(result.stdout)
    if (result.stderr) process.stderr.write(result.stderr)
    process.exitCode = result.exitCode
  }, error => {
    process.stderr.write(`guardrails adapter failed: ${error}\n`)
    process.exitCode = 2
  })
}
