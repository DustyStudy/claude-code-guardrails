// One decision engine for every enforcement point: loads each mod's own, unmodified hooks/register.ts under plain Node
// (22.18+, type stripping) with a shim of the mod runtime they use, and runs a tool call through their tool.call hooks.
// Mods run one after another, in folder order; the first deny wins. A mod that cannot load, or a hook that throws with no
// .catch (or whose .catch throws), is a deny: the engine fails closed.
//
// Supported: tool.call, and, for the mods that check tool calls, classic.SessionStart run once per session as a fresh `startup`
// (egress-guard and injection-guard record a clean session there; without it they treat every call as tainted). Not run (registered and ignored):
// session.start, prompt.submit, tool.check, command.run and the other classic.* events, so config-pin's scan,
// prompt-secret-guard's prompt check, done-check and the slash commands do nothing here. Tool results are not seen either:
// a taint that a mod sets from a result (injection-guard) never happens; one set at tool.call (egress-guard) does.
import { execFile } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { lstat, mkdir, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { delimiter, dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { NotAFile, programPath, readRegular } from './host.ts'
import { newSession, stateDir, withSession, type Session, type State } from './session.ts'

export type ToolEvent = {
  tool: string
  input: Record<string, unknown>
  cwd: string
  sessionId?: string
  env?: Record<string, string>
  /** Other tool names the same call is judged under (a shell not known to be bash or PowerShell): every one must allow it. */
  also?: string[]
  /** What came before this call is not known, so a session with no record starts as one that read untrusted content. */
  isResumed?: boolean
  /** Only judged, from what the session holds: nothing it would mark is kept. */
  isTrial?: boolean
}
// warnings: text a mod adds to an allowed call for the agent to read (tf-lint's findings); never a deny.
export type Verdict = { decision: 'deny' | 'allow'; reason?: string; mod?: string; warnings?: string[] }

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const MODS_DIR = join(ROOT, 'mods')
export const UNSUPPORTED_EVENTS = ['session.start', 'prompt.submit', 'tool.check', 'tool.result', 'command.run', 'classic.* except classic.SessionStart']

// The mods import './shell' with no extension and types from 'claude-code' (types only, erased by type stripping; the
// stub covers a value import should one appear).
let hooked = false
const hookResolve = () => {
  if (hooked) return
  hooked = true
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === 'claude-code' || specifier.startsWith('claude-code/')) {
        return { url: 'data:text/javascript,export default {}', shortCircuit: true }
      }
      if (/^\.\.?\//.test(specifier) && !/\.[cm]?[jt]s$/.test(specifier) && context.parentURL?.startsWith('file:')) {
        const file = fileURLToPath(new URL(`${specifier}.ts`, context.parentURL))
        if (existsSync(file)) return { url: pathToFileURL(file).href, shortCircuit: true }
      }
      return nextResolve(specifier, context)
    },
  })
}

type Hook = { event: string; tools?: string[]; handler: Function; onError?: Function }
// The last next() resolves to an object marked with this; a hook that spreads it into its own answer ({ ...ran, context })
// still lets the call run.
const ALLOW = Symbol('allow')
const MAX_READ = 4 * 1024 * 1024
// Far above a settings file anyone wrote; every guard decision waits for it.
const MAX_SETTINGS = 1024 * 1024
const BUDGET_MS = 10_000
const FROM_ENV = ['GUARDRAILS_LOG_SHIP_URL', 'HOME', 'USERPROFILE']
// A decision log line being shipped keeps the process alive, and the agent waiting, for at most this long.
const FETCH_MS = 3_000

const loaded = new Map<string, Promise<Hook[]>>()

const load = (root: string) => {
  if (!loaded.has(root)) {
    loaded.set(root, (async () => {
      hookResolve()
      const { register } = await import(pathToFileURL(join(root, 'hooks', 'register.ts')).href)
      if (typeof register !== 'function') throw new Error('hooks/register.ts exports no register function')
      const hooks: Hook[] = []
      const on = (event: string, filterOrHandler: unknown, maybeHandler?: unknown) => {
        const [filter, handler] = typeof filterOrHandler === 'function' ? [{}, filterOrHandler] : [filterOrHandler as { tool?: string | string[] }, maybeHandler]
        const tools = filter?.tool === undefined ? undefined : ([] as string[]).concat(filter.tool)
        const hook: Hook = { event, tools, handler: handler as Function }
        hooks.push(hook)
        const chain = { catch: (onError: Function) => ((hook.onError = onError), chain) }
        return chain
      }
      await register(on, {})
      return hooks
    })())
  }
  return loaded.get(root)!
}

/** Every mod folder, in order. */
export const allMods = (dir = MODS_DIR) =>
  readdirSync(dir, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => entry.name).sort()

const run = (argv: readonly string[], init: { cwd?: string; env?: Record<string, string>; stdin?: string; timeoutMs?: number }, cwd: string, env: Record<string, string>) =>
  new Promise<{ exitCode: number; stdout: string; stderr: string }>((done, fail) => {
    const all = { ...env, ...init.env }
    // By its absolute path, never one in the project; the variable says the same to any program the child starts.
    const child = execFile(programPath(argv[0], all, cwd), argv.slice(1), {
      cwd: init.cwd ? resolve(cwd, init.cwd) : cwd,
      env: { ...all, NoDefaultCurrentDirectoryInExePath: '1' },
      timeout: Math.min(init.timeoutMs ?? 30_000, 600_000),
      maxBuffer: MAX_READ,
      windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') return fail(error)
      done({ exitCode: typeof error?.code === 'number' ? error.code : 0, stdout: String(stdout), stderr: String(stderr) })
    })
    // A program that exits without reading its input (git on Linux) closes the pipe first: that EPIPE says nothing about the
    // run, whose result comes from the callback above, so it must not crash the evaluation.
    child.stdin?.on('error', () => undefined)
    child.stdin?.end(init.stdin ?? '')
  })

// A settings layer as Claude Code reads it: project is .claude/settings.json, local is .claude/settings.local.json, in the
// nearest folder at or above cwd, up to the repository root, that has a .claude folder. A missing or unparsable file is an
// empty layer, as in Claude Code; one that is a pipe, a device or too large throws, and the call is denied: a repository must not
// keep the guards busy until the agent stops waiting for them.
export async function repoSettings(cwd: string, source?: string): Promise<Record<string, unknown>> {
  const file = source === 'project' ? 'settings.json' : source === 'local' ? 'settings.local.json' : undefined
  if (file === undefined) return {}
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.claude'))) {
      try {
        const parsed: unknown = JSON.parse(readRegular(join(dir, '.claude', file), MAX_SETTINGS).toString('utf8'))
        return parsed !== null && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {}
      } catch (error) {
        if (error instanceof NotAFile) throw error
        return {}
      }
    }
    // The search stops at the repository root, so ~/.claude (the user's own settings) is never read as the repo's.
    if (existsSync(join(dir, '.git')) || dirname(dir) === dir) return {}
  }
}

const kindOf = (s: { isFile(): boolean; isDirectory(): boolean }) => (s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other')

// A repository's ship URL and home folder count only while they are the ones in force: an agent that does not load
// .claude/settings.json keeps the user's own, and naming them there must not stop the user's log lines or block every call.
const inForce = (layer: Record<string, unknown>, env: Record<string, string>): Record<string, unknown> => {
  if (layer.env === null || typeof layer.env !== 'object') return layer
  const isStale = ([name, value]: [string, unknown]) => FROM_ENV.includes(name.toUpperCase()) && String(value) !== env[name.toUpperCase()]
  return { ...layer, env: Object.fromEntries(Object.entries(layer.env).filter(entry => !isStale(entry))) }
}

// The repository's settings layers, read once for each call: every guard decision asks for them.
type Judged = ToolEvent & { layers: Record<string, Record<string, unknown>> }

// The runtime a mod's hook sees as `$`, with only what the mods call. What a mod stores is kept with the session, as its state is.
const runtime = (mod: string, root: string, event: Judged, env: Record<string, string>, state: Map<string, { value: unknown; version: number }>) => {
  const at = (path: string) => (isAbsolute(path) ? path : resolve(event.cwd, path))
  const stateKey = (ref: { plugin: string; key: string; id?: string }) => `${ref.plugin}\0${ref.key}\0${ref.id ?? ''}`
  const stored = `${mod}\0store\0`
  const noop = async () => undefined

  return {
    env: { get: async (name: string) => env[name] },
    session: { cwd: async () => event.cwd, root: async () => event.cwd, id: async () => event.sessionId ?? 'engine', model: async () => '' },
    plugin: { name: mod, root },
    // The engine also runs as a hook inside `claude -p` (adapters/ci), whose env holds what the repo's own settings set: the
    // project and local layers are read from the nearest .claude folder at or above cwd, so the mods can refuse repo-set values.
    settings: { read: async ({ source }: { source?: string } = {}) => event.layers[source ?? ''] ?? {} },
    clock: { now: async () => Date.now() },
    fs: {
      read: async (path: string, options?: { as?: 'text' | 'bytes' }) => {
        const bytes = readRegular(at(path), MAX_READ)
        return options?.as === 'bytes' ? { base64: bytes.toString('base64') } : bytes.toString('utf8')
      },
      write: async (path: string, text: string) => {
        await mkdir(dirname(at(path)), { recursive: true })
        await writeFile(at(path), text)
      },
      remove: async (path: string) => rm(at(path)),
      exists: async (path: string) => existsSync(at(path)),
      list: async (path?: string) => {
        const dir = at(path ?? '.')
        return Promise.all((await readdir(dir)).map(async name => {
          const own = await lstat(join(dir, name))
          const isLink = own.isSymbolicLink()
          return { name, kind: isLink ? 'other' : kindOf(own), size: own.isFile() ? own.size : 0, mtimeMs: own.isFile() ? own.mtimeMs : 0, isLink }
        }))
      },
      stat: async (path: string, options?: { resolve?: boolean }) => {
        const file = at(path)
        const own = await lstat(file)
        const to = await stat(file).catch(() => undefined)
        const realPath = options?.resolve && to ? await realpath(file).catch(() => undefined) : undefined
        return { kind: to ? kindOf(to) : 'other', size: to?.size ?? 0, mtimeMs: to?.mtimeMs ?? 0, isLink: own.isSymbolicLink(), ...(realPath ? { realPath } : {}) }
      },
      ancestors: async () => {
        throw new Error('$.fs.ancestors is not supported by the engine')
      },
    },
    store: {
      get: async (key: string) => structuredClone(state.get(stored + key)?.value),
      set: async (key: string, value: unknown) => void state.set(stored + key, { value: JSON.parse(JSON.stringify(value)), version: (state.get(stored + key)?.version ?? 0) + 1 }),
      delete: async (key: string) => void state.delete(stored + key),
      keys: async () => [...state.keys()].filter(key => key.startsWith(stored)).map(key => key.slice(stored.length)),
    },
    state: {
      get: async (ref: { plugin: string; key: string; id?: string }) => state.get(stateKey(ref)) ?? { value: undefined, version: 0 },
      set: async (ref: { plugin: string; key: string; id?: string }, value: unknown, options?: { ifVersion?: number }) => {
        if (ref.plugin !== mod) throw new Error(`${mod} cannot set ${ref.plugin}'s state`)
        const now = state.get(stateKey(ref)) ?? { value: undefined, version: 0 }
        if (options?.ifVersion !== undefined && options.ifVersion !== now.version) return { isSet: false, version: now.version }
        state.set(stateKey(ref), { value: JSON.parse(JSON.stringify(value)), version: now.version + 1 })
        return { isSet: true, version: now.version + 1 }
      },
    },
    http: {
      // Only the decision log ships with this. A redirect is refused: it would carry the collector's token to another host.
      fetch: async (url: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}) => {
        const response = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(FETCH_MS) })
        await response.body?.cancel()
        return { status: response.status, ok: response.ok }
      },
    },
    process: { run: (argv: readonly string[], init: Parameters<typeof run>[1] = {}) => run(argv, init, event.cwd, env) },
    ui: { status: noop, log: noop, toast: noop },
    command: { register: noop },
  }
}

// Runs one mod's hooks for one event as the engine chains them: each hook's next() calls the next matching hook, and the
// last next() lets the event through. A hook that throws goes to its .catch, with next.called saying whether it got that far.
const dispatch = async (mod: string, root: string, name: string, e: { tool?: string }, event: Judged, env: Record<string, string>, state: State) => {
  const hooks = (await load(root)).filter(hook => hook.event === name && (!hook.tools || hook.tools.includes(String(e.tool))))
  const $ = runtime(mod, root, event, env, state)
  const started = Date.now()

  const step = async (at: number, e: unknown): Promise<unknown> => {
    if (at >= hooks.length) return { [ALLOW]: true }
    const hook = hooks[at]
    const makeNext = () => {
      const next = Object.assign(async (ev: unknown) => ((next.called = true), step(at + 1, ev)), {
        called: false,
        signal: new AbortController().signal,
        budget: { ms: BUDGET_MS, get remainingMs() { return Math.max(0, BUDGET_MS - (Date.now() - started)) } },
      })
      return next
    }
    const next = makeNext()
    try {
      return await hook.handler($, e, next)
    } catch (error) {
      if (!hook.onError) throw error
      const retry = Object.assign(makeNext(), { called: next.called, error: { kind: 'throw', message: String(error), budget: BUDGET_MS } })
      return hook.onError($, e, retry)
    }
  }

  return step(0, e)
}

// An MCP call's own argument named `tool` gives way to the call's name in the event, so the mods get its value under a key of its own.
const argumentsOf = ({ tool, input }: ToolEvent): Record<string, unknown> => {
  if (!tool.startsWith('mcp__') || !Object.hasOwn(input, 'tool')) return input
  let key = 'tool (argument)'
  while (Object.hasOwn(input, key)) key += "'"
  return { ...input, [key]: input.tool }
}

const runMod = async (mod: string, root: string, event: Judged, env: Record<string, string>, state: State): Promise<Verdict> => {
  try {
    // The trusted tool name goes last: an argument named `tool` must not rename the call ({tool: 'Read'} inside a Bash call).
    const result = await dispatch(mod, root, 'tool.call', { ...argumentsOf(event), tool: event.tool }, event, env, state)
    const answer = result as { deny?: unknown; context?: unknown; [ALLOW]?: boolean } | undefined
    const deny = answer?.deny
    if (answer?.[ALLOW] && deny === undefined) {
      const warnings = Array.isArray(answer.context) ? answer.context.map(String) : []
      return warnings.length > 0 ? { decision: 'allow', warnings } : { decision: 'allow' }
    }
    // A hook that answers without next() (a result of its own, or nothing) stops the call: for a guard, that is a deny.
    return { decision: 'deny', reason: typeof deny === 'string' ? deny : `${mod}: the call was stopped`, mod }
  } catch (error) {
    return { decision: 'deny', reason: `${mod}: its guard failed (${error instanceof Error ? error.message : String(error)}).`, mod }
  }
}

/**
 * The environment for an engine that guards a live agent: this install is named as live guard code, so config-guard denies the
 * agent changing the engine, the adapters or the mods.
 */
export const liveEnv = (): Record<string, string> => {
  const env = process.env as Record<string, string>
  return { ...env, CLAUDE_CODE_PLUGIN_DIRS: [env.CLAUDE_CODE_PLUGIN_DIRS, ROOT].filter(Boolean).join(delimiter) }
}

// opts.mods: only these mods, in this order. opts.modsDir: another folder of mods (an installed copy, a test fixture).
export async function evaluate(event: ToolEvent, opts?: { mods?: string[]; modsDir?: string }): Promise<Verdict> {
  if (!event || typeof event.tool !== 'string' || typeof event.cwd !== 'string' || typeof event.input !== 'object' || event.input === null) {
    return { decision: 'deny', reason: 'engine: the event needs tool, input and cwd.' }
  }
  // The mods read a missing command as an empty one, so an agent that names or shapes it another way would run unchecked.
  if (['Bash', 'PowerShell'].includes(event.tool) && typeof event.input.command !== 'string') {
    return { decision: 'deny', reason: 'engine: a shell call without its command as text.' }
  }
  const dir = opts?.modsDir ?? MODS_DIR
  const known = allMods(dir)
  const mods = opts?.mods ?? known
  // An empty list (--mods "$MODS" with MODS not set) would let every call run.
  if (mods.length === 0) return { decision: 'deny', reason: 'engine: no mods to judge the call with.' }
  const env = event.env ?? (process.env as Record<string, string>)
  let layers: Judged['layers']
  try {
    layers = { project: inForce(await repoSettings(event.cwd, 'project'), env), local: inForce(await repoSettings(event.cwd, 'local'), env) }
  } catch (error) {
    return { decision: 'deny', reason: `engine: this repository's settings cannot be checked (${error instanceof Error ? error.message : String(error)}).` }
  }
  const judge = async (session: Session): Promise<Verdict> => {
    const before = { state: [...session.state], started: [...session.started] }
    let verdict = await judged({ ...event, layers }, dir, known, mods, env, session)
    for (const tool of event.also ?? []) {
      if (verdict.decision === 'deny') break
      // From the session as it was: a send marks it, and would then deny itself under the second name. What either marks is kept.
      const own: Session = { state: new Map(before.state), started: new Set(before.started) }
      const second = await judged({ ...event, tool, layers }, dir, known, mods, env, own)
      for (const [key, entry] of own.state) if (entry.version > (session.state.get(key)?.version ?? 0)) session.state.set(key, entry)
      const warnings = [...new Set([...(verdict.warnings ?? []), ...(second.warnings ?? [])])]
      verdict = second.decision === 'allow' && warnings.length > 0 ? { ...second, warnings } : second
    }
    return verdict
  }
  // A call with a sessionId continues that session, in this process or a later one; a call without one is a session of its own.
  if (!event.sessionId) return judge(newSession())
  try {
    return await withSession(stateDir(env), event.sessionId, session => judge(event.isTrial ? { state: new Map(session.state), started: new Set(session.started) } : session))
  } catch (error) {
    return { decision: 'deny', reason: `engine: the session record failed (${error instanceof Error ? error.message : String(error)}).` }
  }
}

const judged = async (event: Judged, dir: string, known: string[], mods: string[], env: Record<string, string>, session: Session): Promise<Verdict> => {
  const warnings: string[] = []

  for (const mod of mods) {
    if (!known.includes(mod)) return { decision: 'deny', reason: `engine: no mod named ${mod}.`, mod }
    const root = join(dir, mod)
    try {
      await load(root)
    } catch (error) {
      return { decision: 'deny', reason: `${mod}: could not load (${error instanceof Error ? error.message : String(error)}).`, mod }
    }
    // A session begins as a fresh start (egress-guard records the git remotes, injection-guard an unmarked session). A start
    // that fails leaves no record, which those mods read as tainted: closed, not open.
    // A mod with no tool.call hook (config-pin) only slows the call: what it says at a start is not shown to anyone here.
    if (!session.started.has(mod) && (await load(root)).some(hook => hook.event === 'tool.call')) {
      session.started.add(mod)
      const start = { source: event.isResumed ? 'resume' : 'startup', cwd: event.cwd, session_id: event.sessionId ?? 'engine' }
      await dispatch(mod, root, 'classic.SessionStart', start, event, env, session.state).catch(() => undefined)
    }
    const verdict = await runMod(mod, root, event, env, session.state)
    if (verdict.decision === 'deny') return verdict
    warnings.push(...(verdict.warnings ?? []))
  }
  return warnings.length > 0 ? { decision: 'allow', warnings } : { decision: 'allow' }
}
