// One decision engine for every enforcement point: loads each mod's own, unmodified hooks/register.ts under plain Node
// (22.18+, type stripping) with a shim of the mod runtime they use, and runs a tool call through their tool.call hooks.
// Mods run one after another, in folder order; the first deny wins. A mod that cannot load, or a hook that throws with no
// .catch (or whose .catch throws), is a deny: the engine fails closed.
//
// Supported: tool.call. Not run here (registered and ignored): session.start, prompt.submit, tool.check, command.run and
// every classic.* event. So a mod's session-start setup (egress-guard's and injection-guard's taint marks, config-pin's
// scan, prompt-secret-guard's prompt check) does not happen: each evaluate() is a fresh session with empty state.
import { execFile } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { lstat, mkdir, readdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export type ToolEvent = { tool: string; input: Record<string, unknown>; cwd: string; sessionId?: string; env?: Record<string, string> }
// warnings: text a mod adds to an allowed call for the agent to read (tf-lint's findings); never a deny.
export type Verdict = { decision: 'deny' | 'allow'; reason?: string; mod?: string; warnings?: string[] }

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const MODS_DIR = join(ROOT, 'mods')
export const UNSUPPORTED_EVENTS = ['session.start', 'prompt.submit', 'tool.check', 'command.run', 'classic.*']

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
const BUDGET_MS = 10_000

const loaded = new Map<string, Promise<Hook[]>>()

const load = (mod: string) => {
  if (!loaded.has(mod)) {
    loaded.set(mod, (async () => {
      hookResolve()
      const { register } = await import(pathToFileURL(join(MODS_DIR, mod, 'hooks', 'register.ts')).href)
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
  return loaded.get(mod)!
}

/** Every mod folder, in order. */
export const allMods = () =>
  readdirSync(MODS_DIR, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => entry.name).sort()

const run = (argv: readonly string[], init: { cwd?: string; env?: Record<string, string>; stdin?: string; timeoutMs?: number }, cwd: string, env: Record<string, string>) =>
  new Promise<{ exitCode: number; stdout: string; stderr: string }>((done, fail) => {
    const child = execFile(argv[0], argv.slice(1), {
      cwd: init.cwd ? resolve(cwd, init.cwd) : cwd,
      env: { ...env, ...init.env },
      timeout: Math.min(init.timeoutMs ?? 30_000, 600_000),
      maxBuffer: MAX_READ,
      windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') return fail(error)
      done({ exitCode: typeof error?.code === 'number' ? error.code : 0, stdout: String(stdout), stderr: String(stderr) })
    })
    child.stdin?.end(init.stdin ?? '')
  })

const kindOf = (s: { isFile(): boolean; isDirectory(): boolean }) => (s.isFile() ? 'file' : s.isDirectory() ? 'dir' : 'other')

// The runtime a mod's hook sees as `$`, with only what the mods call. State and store live for one evaluate() call.
const runtime = (mod: string, event: ToolEvent, env: Record<string, string>, state: Map<string, { value: unknown; version: number }>) => {
  const at = (path: string) => (isAbsolute(path) ? path : resolve(event.cwd, path))
  const store = new Map<string, string>()
  const stateKey = (ref: { plugin: string; key: string; id?: string }) => `${ref.plugin}\0${ref.key}\0${ref.id ?? ''}`
  const noop = async () => undefined

  return {
    env: { get: async (name: string) => env[name] },
    session: { cwd: async () => event.cwd, root: async () => event.cwd, id: async () => event.sessionId ?? 'engine' },
    plugin: { name: mod, root: join(MODS_DIR, mod) },
    clock: { now: async () => Date.now() },
    fs: {
      read: async (path: string, options?: { as?: 'text' | 'bytes' }) => {
        const file = at(path)
        if ((await stat(file)).size > MAX_READ) throw new Error(`${path}: over 4 MiB`)
        const bytes = await readFile(file)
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
      get: async (key: string) => (store.has(key) ? JSON.parse(store.get(key)!) : undefined),
      set: async (key: string, value: unknown) => void store.set(key, JSON.stringify(value)),
      delete: async (key: string) => void store.delete(key),
      keys: async () => [...store.keys()],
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
    process: { run: (argv: readonly string[], init: Parameters<typeof run>[1] = {}) => run(argv, init, event.cwd, env) },
    ui: { status: noop, log: noop, toast: noop },
    command: { register: noop },
  }
}

// Runs one mod's tool.call hooks as the engine chains them: each hook's next() calls the next matching hook, and the last
// next() lets the call through. A hook that throws goes to its .catch, with next.called saying whether it got that far.
const runMod = async (mod: string, event: ToolEvent, env: Record<string, string>, state: Map<string, { value: unknown; version: number }>): Promise<Verdict> => {
  const hooks = (await load(mod)).filter(hook => hook.event === 'tool.call' && (!hook.tools || hook.tools.includes(event.tool)))
  const $ = runtime(mod, event, env, state)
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

  try {
    const result = await step(0, { tool: event.tool, ...event.input })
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

export async function evaluate(event: ToolEvent, opts?: { mods?: string[] }): Promise<Verdict> {
  if (!event || typeof event.tool !== 'string' || typeof event.cwd !== 'string' || typeof event.input !== 'object' || event.input === null) {
    return { decision: 'deny', reason: 'engine: the event needs tool, input and cwd.' }
  }
  const known = allMods()
  const mods = opts?.mods ?? known
  const env = event.env ?? (process.env as Record<string, string>)
  const state = new Map<string, { value: unknown; version: number }>()
  const warnings: string[] = []

  for (const mod of mods) {
    if (!known.includes(mod)) return { decision: 'deny', reason: `engine: no mod named ${mod}.`, mod }
    const verdict: Verdict = await runMod(mod, event, env, state).catch(error => ({ decision: 'deny' as const, reason: `${mod}: could not load (${error?.message ?? error}).`, mod }))
    if (verdict.decision === 'deny') return verdict
    warnings.push(...(verdict.warnings ?? []))
  }
  return warnings.length > 0 ? { decision: 'allow', warnings } : { decision: 'allow' }
}
