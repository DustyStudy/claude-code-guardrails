// What the mods remember about an agent session (egress-guard's taint), kept across processes: most agents start their hook as a
// new process for every call. One SQLite file per session under ~/.claude/guardrails-state (config-guard denies the agent
// changing it), locked for the whole check, so two calls made at once are judged one after the other and neither loses the
// other's taint. SQLite because its lock goes away with the process that held it, however that process ended.
import { createHash } from 'node:crypto'
import { mkdirSync, readdirSync, rmSync, statSync } from 'node:fs'
import { userInfo } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

export type State = Map<string, { value: unknown; version: number }>
// started: the mods whose session start has run. isKnown is false when the record could not be opened: no start is run then, and
// egress-guard reads a session with no record as tainted.
export type Session = { state: State; started: Set<string>; isKnown: boolean }

const KEEP_MS = 30 * 24 * 60 * 60 * 1000
// Below the 30 s hook timeout the adapters install: past it, Codex and Copilot let the call run.
const LOCK_WAIT_MS = 15_000
const SQLITE_BUSY = 5

export const newSession = (): Session => ({ state: new Map(), started: new Set(), isKnown: true })

/** The folder the session files are in. A home that the repo's own settings set is not used: `repoSets` says which names are. */
export const stateDir = (env: Record<string, string | undefined>, repoSets: (name: string) => boolean) => {
  const named = ['USERPROFILE', 'HOME'].map(name => (repoSets(name) ? '' : (env[name] ?? '').trim())).find(home => isAbsolute(home))

  return join(named ?? userInfo().homedir, '.claude', 'guardrails-state')
}

const prune = (dir: string) => {
  for (const name of readdirSync(dir)) {
    if (!/^[0-9a-f]{64}\.db(-journal)?$/.test(name)) continue
    try {
      if (Date.now() - statSync(join(dir, name)).mtimeMs > KEEP_MS) rmSync(join(dir, name))
    } catch {
      // Another process has it open or removed it first.
    }
  }
}

const open = (file: string): DatabaseSync | undefined => {
  let db: DatabaseSync | undefined
  try {
    db = new DatabaseSync(file, { timeout: LOCK_WAIT_MS })
    db.exec('BEGIN IMMEDIATE')
    db.exec('CREATE TABLE IF NOT EXISTS session (id INTEGER PRIMARY KEY, body TEXT NOT NULL)')
    return db
  } catch (error) {
    db?.close()
    // Another call in this session is still being checked: running unrecorded could lose its taint, so the caller denies.
    if ((error as { errcode?: number }).errcode === SQLITE_BUSY) throw new Error('another call in this session is still being checked; try again')
    return undefined
  }
}

const held = async <T>(dir: string, file: string, use: (session: Session) => Promise<T>): Promise<T> => {
  let db: DatabaseSync | undefined
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    prune(dir)
  } catch {
    // open() below fails too when the folder cannot be used.
  }
  try {
    db = open(file)
    const session = newSession()
    if (db === undefined) return await use({ ...session, isKnown: false })

    const body = db.prepare('SELECT body FROM session WHERE id = 1').get()?.body
    if (typeof body === 'string') {
      const saved = JSON.parse(body) as { state: [string, { value: unknown; version: number }][]; started: string[] }
      session.state = new Map(saved.state)
      session.started = new Set(saved.started)
    }

    const result = await use(session)
    // Saved before the answer is given: a call is never allowed with its taint unsaved.
    db.prepare('INSERT OR REPLACE INTO session (id, body) VALUES (1, ?)').run(JSON.stringify({ state: [...session.state], started: [...session.started] }))
    db.exec('COMMIT')
    return result
  } finally {
    // Closing without a COMMIT rolls back.
    db?.close()
  }
}

// Calls in one process wait here: SQLite's own wait blocks the thread, which would keep the call holding the lock from finishing.
const queues = new Map<string, Promise<unknown>>()

/** Runs `use` with the session's record, holding its lock, and saves what changed. Throws when the lock or the save fails. */
export async function withSession<T>(dir: string, id: string, use: (session: Session) => Promise<T>): Promise<T> {
  const file = join(dir, `${createHash('sha256').update(id).digest('hex')}.db`)
  const turn = (queues.get(file) ?? Promise.resolve()).then(() => held(dir, file, use))
  const settled = turn.catch(() => undefined)
  queues.set(file, settled)
  try {
    return await turn
  } finally {
    if (queues.get(file) === settled) queues.delete(file)
  }
}
