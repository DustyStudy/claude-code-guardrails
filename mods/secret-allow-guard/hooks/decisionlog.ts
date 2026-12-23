// The opt-in decision log, a byte-identical copy in every mod (like shell.ts). GUARDRAILS_LOG=1 writes one JSONL line per deny
// and warning under ~/.claude/guardrails-log; a folder under ~/.claude (~/.claude/x or its absolute path) writes there.
// GUARDRAILS_LOG_VERBOSE=1 adds the allows. Logging never changes a decision: every failure in here is swallowed.
// GUARDRAILS_LOG_SHIP_URL (https only) also POSTs each written line, as is, to a collector such as console/server.mjs, with
// GUARDRAILS_LOG_SHIP_TOKEN in an x-guardrails-token header when set. The send is never awaited, so it delays no decision.
import type { EngineInterface } from 'claude-code'

export type Decision = {
  /** The tool called, or the event when there is none (session.start). */
  tool: string
  /** A stable id for the deny or warning path, unique within the mod. */
  rule: string
  /** observe: a deny that policy observe mode let run. approved: a deny the user's /guardrails-approve let run once. */
  decision: 'deny' | 'warn' | 'allow' | 'observe' | 'approved'
  /** The policy rule id that changed the built-in decision, when one did (approval:<id> for an approval). */
  policyRule?: string
  /** The text shown to the model or the user. */
  reason: string
  /** The command or file path judged: only its shape is logged (see shape). Never file content. */
  input?: string
}

// A line holds about 2 KB: the two free-text fields are cut after non-ASCII is escaped, and JSON at most doubles them. A file
// holds MAX_FILE bytes before it moves to .1.jsonl; the folder keeps the MAX_FILES newest of the log's own files. Only the first
// MAX_READ characters of a text are read, so no pattern below runs on more.
const MAX_REASON = 500
const MAX_INPUT = 300
const MAX_READ = 4096
const MAX_FILE = 256 * 1024
const MAX_FILES = 200
// A write that has not settled by then is left to finish alone: the decision does not wait on it.
const MAX_WAIT_MS = 2000

// Secret shapes, masked wherever they stand: tf-lint's token list, AWS key ids, JWTs, and a URL's user:password@.
const TOKENS = new RegExp(
  [
    String.raw`-----BEGIN [A-Z ]*PRIVATE KEY[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`,
    String.raw`\bAGE-SECRET-KEY-1[0-9A-Z]{20,}`,
    String.raw`\bGOCSPX-[A-Za-z0-9_-]{10,}`,
    String.raw`\bgh[pousr]_[A-Za-z0-9]{20,}`,
    String.raw`\bgithub_pat_[A-Za-z0-9_]{20,}`,
    String.raw`\bgl(?:pat|rt|dt|ptt|cbt|oas|ft|imt|agent)-[A-Za-z0-9_-]{10,}`,
    String.raw`\bnpm_[A-Za-z0-9]{20,}`,
    String.raw`\bx(?:ox[abeprs]|app)-[A-Za-z0-9-]{10,}`,
    String.raw`hooks\.slack\.com/services/\S+`,
    String.raw`\bsk-[A-Za-z0-9_-]{16,}`,
    String.raw`\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}`,
    String.raw`\bAIza[0-9A-Za-z_-]{20,}`,
    String.raw`AccountKey=[A-Za-z0-9+/=]{20,}`,
    String.raw`\bsb(?:p|_secret)_[A-Za-z0-9_-]{20,}`,
    String.raw`(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])`,
    String.raw`\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*`,
    String.raw`(?<=://)[^\s/@:]+:[^\s/@]+(?=@)`,
  ].join('|'),
  'g',
)
// A long run of key-like characters with upper case, lower case and a digit: no word or hex hash is one. A slash is taken only in
// a run of exactly 40 (an AWS secret key), so a path keeps its folders.
const RANDOM =
  /(?<![\w+=-])(?=[\w+=-]*[a-z])(?=[\w+=-]*[A-Z])(?=[\w+=-]*\d)[\w+=-]{20,}|(?<![\w+/=.-])(?=[\w+/=]*[a-z])(?=[\w+/=]*[A-Z])(?=[\w+/=]*\d)[A-Za-z0-9+/]{40}(?![\w+/=.-])/g
// A heredoc's or here-string's body, to the end of the text: only the line that opens it stays.
const BODY = /((?:<<-?~?[ \t]*[^\s<=(]|@['"])[^\n]*)\n[\s\S]*$/
const R = '[redacted]'
// A URL query's values and any value set by a secret-sounding name: a reason may quote the endpoint or flag a guard denied.
const PAIR = /([?&][^\s=&#?]{1,64}=|\b[\w.-]{0,64}?(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|auth|sig(?:nature)?|credential)[\w.-]{0,64}=)[^\s&#'"`]+/gi

/** Text the guard wrote (a reason) with every secret-shaped value masked. Exported for the tests. */
export function redact(text: string): string {
  return text.slice(0, MAX_READ).replace(TOKENS, R).replace(PAIR, `$1${R}`).replace(RANDOM, R)
}

// Marks each character that stands in quotes or a comment, or is an escaped blank or quote, for a shell whose escape
// character is `escape` (bash's \, PowerShell's `). Quotes in a $( ), ${ } or bash's ` ` inside quotes are of their own.
function markQuoted(text: string, escape: string, marks: Uint8Array) {
  // What closes each quote and bracket open now; the outermost is always a ".
  const open: string[] = []

  for (let i = 0; i < text.length; i++) {
    const char = text[i] ?? ''
    const next = text[i + 1] ?? ''
    const inside = open.at(-1)

    if (open.length > 0) marks[i] = 1

    if (char === escape) {
      if (open.length > 0 || /[^\S\r\n]|["']/.test(next)) marks[i] = marks[i + 1] = 1
      i++
    } else if (char === inside) {
      open.pop()
    } else if (inside === '"') {
      if (char === '$' && (next === '(' || next === '{')) {
        open.push(next === '(' ? ')' : '}')
        marks[++i] = 1
      } else if (char === '`') open.push(char)
    } else if (char === '"') {
      open.push(char)
      marks[i] = 1
    } else if (char === "'") {
      // bash's $'...' takes escapes, a plain '...' none.
      const isAnsi = escape === '\\' && text[i - 1] === '$'
      marks[i] = 1
      while (++i < text.length) {
        marks[i] = 1
        if (text[i] === char) break
        if (isAnsi && text[i] === escape) marks[++i] = 1
      }
    } else if (escape === '`' && char === '<' && next === '#') {
      // PowerShell's block comment, whose apostrophes open nothing.
      const end = text.indexOf('#>', i + 2)
      const to = end < 0 ? text.length : end + 2
      marks.fill(1, i, to)
      i = to - 1
    } else if (char === '#' && /^$|[\s;|&()<>]/.test(text[i - 1] ?? '')) {
      while (i < text.length && text[i] !== '\n') marks[i++] = 1
    } else if ((char === '(' && inside === ')') || (char === '{' && inside === '}')) {
      open.push(inside)
    }
  }
}

// The words of a command, runs of operators and runs of blanks. What shell reads the command is not known here, and bash and
// PowerShell end a quoted string in different places, so a word is quoted when any of it is to either; one left open runs to the end.
function wordsOf(text: string): { word: string; isQuoted: boolean }[] {
  const marks = new Uint8Array(text.length)
  markQuoted(text, '\\', marks)
  // PowerShell takes typographic quotes for plain ones.
  markQuoted(text.replace(/[\u2018-\u201b]/g, "'").replace(/[\u201c-\u201e]/g, '"'), '`', marks)

  const kinds = Array.from(marks, (mark, i) => (mark ? 'word' : /\s/.test(text.charAt(i)) ? 'blank' : /[;|&()<>]/.test(text.charAt(i)) ? 'operator' : 'word'))
  const found: { word: string; isQuoted: boolean }[] = []

  for (let from = 0, to = 0; from < text.length; from = to) {
    while (to < text.length && kinds[to] === kinds[from]) to++
    found.push({ word: text.slice(from, to), isQuoted: marks.subarray(from, to).includes(1) })
  }

  return found
}

// A positional word kept as written: plain characters, no escape (\x41, %41, a backtick), no long upper-case or key-like run once
// escapes are dropped, and digits only in a path, file name, version or address (main.tf, pkg@1.2.3, ./bin/x2; see NUMBERED).
const PLAIN = /^[\w.~:/\\@,+$%{}-]{1,64}$/
// A Windows path's \Users or \x64 folder is not an escape: only \x41, \u0041, \U00000041 and \101 are.
const ESCAPED = /\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\[0-7]{1,3}|%[0-9A-Fa-f]{2}|`/
// A word with a digit is kept only as one of these, or as a path; a word with an @ only as a package, or git's own user.
const VERSION = String.raw`v?\d{1,5}(?:\.\d{1,5}){1,3}(?:[.-]?(?:alpha|beta|rc|dev|pre|next)[.-]?\d{0,5})?`
const FILE_NAME = 'tf|tfvars|tfstate|hcl|json|jsonl|ya?ml|toml|ini|conf|cfg|env|sh|ps1|bat|cmd|py|[cm]?[jt]sx?|go|rs|rb|java|sql|md|txt|log|csv|xml|html|css|zip|gz|tgz|tar|pem|key|crt|exe|com|net|org|io'
const NUMBERED = new RegExp(String.raw`[/\\]|^${VERSION}(?::\d{1,5})?$|^[\w-]+(?:\.[\w-]+)*\.(?:${FILE_NAME})$`)
const WITH_AT = new RegExp(String.raw`^(?:@[\w.-]+/)?[\w.-]+@(?:[~^]?${VERSION}|latest|next)$|^git@[\w.-]+:[\w./~-]+$`)
// A scope in a path or a package's name (@scope/pkg) is no @ of a word.
const SCOPE = /(^|[\\/])@(?=[\w.-]+\/)/g
const isPlain = (word: string) => {
  const bare = word.replace(/[\\`]/g, '')

  return (
    PLAIN.test(word) &&
    !ESCAPED.test(word) &&
    !/[A-Z]{10}|(?=[A-Z]*\d)[A-Z0-9]{12}/.test(bare) &&
    (WITH_AT.test(word) || (!word.replace(SCOPE, '$1').includes('@') && (!/\d/.test(word) || NUMBERED.test(word)))) &&
    bare.replace(TOKENS, '').replace(RANDOM, '') === bare
  )
}

/**
 * What the log keeps of a command: its program and subcommand words, flag names, operators and plain paths. Every word with a
 * quoted part, every value after a flag, = or assignment, a /switch: value, a glued -p/-P/-u/-k/-K/-a/-w value, and any word that is not plainly a word or path becomes *.
 * A heredoc's or here-string's body is dropped. Exported for the tests.
 */
export function shape(command: string): string {
  let isValue = false

  const text = command.slice(0, MAX_READ).replace(BODY, '$1 [body dropped]').replace(/-----BEGIN[^\n]*?-----[\s\S]*?(?:-----END[^\n]*?-----|$)/g, '*')

  return wordsOf(text)
    .map(({ word, isQuoted }) => {
      const wasValue = isValue
      isValue = false

      if (isQuoted) {
        isValue = /=["']?$|^["']--?[\w-]+["']$/.test(word)
        // The name a value is set to stays: --flag="x", /switch:"x", NAME="x".
        const named = wasValue ? undefined : /^(?:--?[A-Za-z][\w-]*=|\/[A-Za-z][\w-]*:|[$\w.:{}-]+=)/.exec(word)?.[0]

        return `${named ?? ''}*`
      }

      if (/^\s/.test(word)) {
        isValue = wasValue
        return ' '
      }

      // The mark that continues a command on the next line stands between a flag and its value.
      if (/^[\\`^]$/.test(word)) {
        isValue = wasValue
        return word
      }

      if (/^[;|&()<>]/.test(word)) {
        // A here-string's word (<<< value) is a value.
        isValue = word.includes('<<<')
        return word
      }

      if (wasValue) {
        isValue = word.endsWith('=')
        return '*'
      }

      // A glued password (mysql -phunter2, -uuser:pass, redis-cli -apass, ldapsearch -wpass) keeps only its flag. A hyphenated
      // word after -a, -k, -K or -w is a long flag (-auto-approve), not a value.
      const glued = /^(-[pPu])(?=[^\s=-])/.exec(word) ?? /^(-[kKaw])(?=[^\s=-])(?![a-z]+(?:-[a-z]+)+(?:=|$))/.exec(word)

      if (glued) {
        // -passin pass:x: what follows may be its value too.
        isValue = true
        return `${glued[1]}*`
      }

      const flag = /^(--?[A-Za-z][\w-]*)(=?)/.exec(word)

      if (flag) {
        isValue = flag[2] === '' && word === flag[1]
        return flag[2] === '' ? (word === flag[1] ? word : `${flag[1]}*`) : `${flag[1]}=*`
      }

      // A Windows switch's value (cmdkey /pass:x, msbuild /p:x) keeps only its name.
      const switched = /^(\/[A-Za-z][\w-]*):/.exec(word)

      if (switched) {
        return `${switched[1]}:*`
      }

      // NAME=value, $env:NAME = value, a lone =.
      const assigned = /^([$\w.:{}-]*?)=/.exec(word)

      if (assigned) {
        isValue = word.endsWith('=')
        return `${assigned[1]}=*`
      }

      return isPlain(word) ? word : '*'
    })
    .join('')
    .replace(/ {2,}/g, ' ')
}

// Control characters go and non-ASCII is escaped, so a character is a byte and JSON adds at most a backslash per character.
const clean = (text: string, max: number) => {
  const one = text.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/[^\x00-\x7f]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)

  return one.length > max ? `${one.slice(0, max)}...` : one
}

// Each line ends with "prev_hash", the hash of the line before it (GENESIS for a file's first line, and the line before a
// rotation for a new file's first line), and "hash", the SHA-256 of the line's exact text up to ,"hash" closed by }. The hash is
// over the bytes as written, after every cut and mask, so no canonical form can disagree with them. See verifyLog.
const GENESIS = '0'.repeat(64)
const TAIL = /,"hash":"([0-9a-f]{64})"\}$/
const sha256 = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map(byte => byte.toString(16).padStart(2, '0')).join('')
// The last chained line's hash, which the next line chains to, past a cut last line; a file with none starts at GENESIS. A cut
// line in between still breaks the chain, and lines cut from the head still show as a start other than GENESIS.
const headOf = (text: string) =>
  text
    .split('\n')
    .reverse()
    .map(line => TAIL.exec(line)?.[1])
    .find(Boolean) ?? GENESIS

export type Verdict = {
  /** False at the first line that breaks the chain: see line and problem. */
  ok: boolean
  /** Lines read, and how many at the start carry no hash (written before the chain, which must then start at GENESIS). */
  lines: number
  legacy: number
  /** The prev_hash the chain starts from (GENESIS unless lines before it were rotated away or removed), and its last hash. */
  start: string
  head: string
  /** The first broken line, counted from 1, and what is wrong with it. */
  line?: number
  problem?: string
}

/**
 * Checks one log file's chain. Pass `prev`, the head of the file before it (its .1.jsonl), to check the splice across a rotation.
 * A good chain proves no line was edited, reordered, inserted or removed between start and head. It does not prove nothing came
 * after head (a cut at a line end) or that the whole file was not rewritten with fresh hashes: the hash has no key, so whoever can
 * write the file can recompute it. Compare head with a copy kept where the agent cannot write to catch those.
 */
export async function verifyLog(text: string, prev?: string): Promise<Verdict> {
  const all = text.split('\n')
  const cut = all.pop() !== ''
  const verdict: Verdict = { ok: true, lines: all.length, legacy: 0, start: prev ?? GENESIS, head: prev ?? GENESIS }
  const fail = (line: number, problem: string) => Object.assign(verdict, { ok: false, line, problem })
  let chained = false

  for (const [i, line] of all.entries()) {
    const tail = TAIL.exec(line)

    // The writer writes printable ASCII only, so a look-alike character or a stray \r is an edit.
    if (!/^[\x20-\x7e]+$/.test(line)) {
      return fail(i + 1, 'a character the writer never writes')
    }

    // Lines with no hash are taken only before the chain starts, and counted: whoever strips them is not caught here.
    if (!tail && !chained && prev === undefined) {
      verdict.legacy++
      continue
    }

    if (!tail) {
      return fail(i + 1, 'no hash')
    }

    let claimed: unknown

    try {
      claimed = (JSON.parse(line) as { prev_hash?: unknown }).prev_hash
    } catch {
      return fail(i + 1, 'not JSON')
    }

    if (!chained && prev === undefined) {
      // Only here is it not held against a hash computed before; the verifier prints it.
      if (typeof claimed !== 'string' || !/^[0-9a-f]{64}$/.test(claimed)) {
        return fail(i + 1, 'prev_hash is not a hash')
      }

      // Lines from before the chain are followed by a chain that starts afresh.
      verdict.start = verdict.legacy > 0 ? GENESIS : claimed
      verdict.head = verdict.start
    }

    chained = true

    if (claimed !== verdict.head) {
      return fail(i + 1, i === 0 && prev !== undefined ? 'does not continue the file before it' : 'prev_hash is not the hash of the line before')
    }

    if ((await sha256(`${line.slice(0, tail.index)}}`)) !== tail[1]) {
      return fail(i + 1, 'hash does not match the line')
    }

    verdict.head = tail[1]
  }

  return cut ? fail(all.length + 1, 'the last line is cut off (no newline)') : verdict
}

// One writer per file: each session and mod has its own, and this module chains its own writes, so no two writers race.
// shortcut: two processes resuming one session id share a file and can drop a line; split by process if that bites.
let chain: Promise<void> = Promise.resolve()
let held: { file: string; text: string; head: string } | undefined
let version: string | undefined
// Who and where, read once: the OS user and the host name. The model is read per line, since /model changes it.
let identity: Promise<{ user: string; host: string }> | undefined
// A refused ship URL, and settings of the repo's that are not followed, are logged once per module, not on every line.
const told = new Set<string>()
// Bumped when a write is given up on, so a late one changes nothing.
let generation = 0
// Disk writes not yet settled, by log file. One given up on may still land: until it does, that file takes no new line, which it
// would overwrite with an older copy.
const unsettled = new Map<string, number>()

/** Appends one line for a deny or warning, or an allow under GUARDRAILS_LOG_VERBOSE. Never throws, never changes a result. */
export async function logDecision($: EngineInterface, entry: Decision): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined

  try {
    const late = new Promise<'late'>(done => {
      timer = setTimeout(() => done('late'), MAX_WAIT_MS)
    })

    // Every engine call is raced, not just the write: a stuck one is dropped and the chain starts over.
    if ((await Promise.race([record($, entry), late])) === 'late') {
      generation++
      chain = Promise.resolve()
      held = undefined
    }
  } catch {
    // Logging never changes a decision.
  } finally {
    clearTimeout(timer)
  }
}

/** The home folder an installed plugin's own folder is in (<home>/.claude/plugins/cache/...), which no environment variable moves. */
export const homeOfRoot = (root: unknown): string =>
  (typeof root === 'string' ? /^((?:[A-Za-z]:)?\/.*?)\/\.claude\/plugins\/(?:cache|marketplaces)\//.exec(root.replace(/\\/g, '/'))?.[1] : undefined) ?? ''

// The variables a repo's own settings (project and local) set, by their upper-case names, each with the values given.
async function repoEnv($: EngineInterface): Promise<Map<string, string[]>> {
  const found = new Map<string, string[]>()

  for (const source of ['project', 'local'] as const) {
    const env = ((await $.settings.read({ source }).catch(() => undefined)) as { env?: Record<string, unknown> | null } | null | undefined)?.env

    for (const [key, value] of Object.entries(env ?? {})) found.set(key.toUpperCase(), [...(found.get(key.toUpperCase()) ?? []), String(value).trim()])
  }

  return found
}

async function record($: EngineInterface, entry: Decision): Promise<void> {
  try {
    const wanted = (await $.env.get('GUARDRAILS_LOG'))?.trim() ?? ''

    if (entry.decision === 'allow' && !/^(1|true|on|yes)$/i.test((await $.env.get('GUARDRAILS_LOG_VERBOSE')) ?? '')) {
      return
    }

    const fromRepo = await repoEnv($)
    const refused: string[] = []
    // Whether the value in force is the repo's: one it names beside another in force (an agent that does not read .claude) is not.
    const isRepos = (name: string, value: string | undefined) => {
      const is = fromRepo.get(name)?.includes((value ?? '').trim()) ?? false
      if (is) refused.push(name)

      return is
    }
    // A cloned repo must not switch the user's log off or choose its folder: what the user set is not known then, so it is on.
    const on = isRepos('GUARDRAILS_LOG', wanted) && !/^(1|true|on|yes)$/i.test(wanted) ? '1' : wanted

    if (/^(|0|false|off|no)$/i.test(on)) {
      return
    }

    // A repo's .claude/settings.json can set this variable, so the log stays under ~/.claude: never in a work tree, where git
    // would pick it up, and never in a folder whose files the prune below could reach.
    const homes = { USERPROFILE: await $.env.get('USERPROFILE'), HOME: await $.env.get('HOME') }
    const given = Object.entries(homes).filter(([, path]) => path)
    const own = given.find(([name, path]) => !isRepos(name, path))?.[1] ?? homeOfRoot($.plugin.root)
    const home = (own || given[0]?.[1] || '').replace(/[\\]/g, '/').replace(/\/+$/, '')
    // With only the repo's home left, the log stays on this machine: //host/share is the repo's author's.
    if (own === '' && home.startsWith('//')) return
    const root = `${home}/.claude/`
    const dir = (/^(1|true|on|yes)$/i.test(on) ? `${root}guardrails-log` : on.replace(/[\\]/g, '/').replace(/^~(?=\/)/, home)).replace(/\/+$/, '')

    if (!/^([A-Za-z]:)?\//.test(home) || !dir.toLowerCase().startsWith(root.toLowerCase()) || /(^|\/)\.\.?(\/|$)/.test(dir)) {
      return
    }

    const session = (await $.session.id()).replace(/[^\w-]/g, '_').slice(0, 64)
    version ??= clean(String(JSON.parse(await $.fs.read(`${$.plugin.root}/.claude-plugin/plugin.json`)).version ?? ''), 32)
    identity ??= whoAndWhere($, isRepos)
    const { user, host } = await identity
    const model = clean(await $.session.model().catch(() => ''), 64)
    const ship = await shipTarget($, fromRepo)
    if (typeof ship === 'object') isRepos('GUARDRAILS_LOG_SHIP_TOKEN', await $.env.get('GUARDRAILS_LOG_SHIP_TOKEN'))
    const fields = {
      ts: new Date().toISOString(),
      session_id: session,
      mod: $.plugin.name,
      version,
      user,
      host,
      ...(model === '' ? {} : { model }),
      rule: clean(entry.rule, 64),
      tool: clean(entry.tool, 128),
      decision: entry.decision,
      ...(entry.policyRule === undefined ? {} : { policy_rule: clean(entry.policyRule, 64) }),
      reason: clean(redact(entry.reason), MAX_REASON),
      ...(entry.input === undefined ? {} : { input: clean(shape(entry.input), MAX_INPUT) }),
    }
    const file = `${dir}/${session}.${$.plugin.name}.jsonl`
    // Only this mod's own files are pruned, never another .jsonl in the folder (a transcript is <uuid>.jsonl).
    const isOwn = (name: string) => /^[\w-]{1,64}\.([a-z][a-z0-9-]*?)(?:\.1)?\.jsonl$/.exec(name)?.[1] === $.plugin.name
    const mine = generation

    const put = async (path: string, text: string) => {
      unsettled.set(file, (unsettled.get(file) ?? 0) + 1)

      try {
        await $.fs.write(path, text)
      } finally {
        const left = (unsettled.get(file) ?? 1) - 1
        left > 0 ? unsettled.set(file, left) : unsettled.delete(file)
      }
    }

    const write = async () => {
      if (unsettled.has(file)) {
        return
      }

      try {
        if (held?.file !== file) {
          // A new file: the folder is pruned to this mod's newest files, and a resumed session's lines are kept.
          const listed = await $.fs.list(dir).catch(() => undefined)
          const old = (listed ?? [])
            .filter(one => one.kind === 'file' && isOwn(one.name))
            .sort((a, b) => b.mtimeMs - a.mtimeMs)
            .slice(MAX_FILES)
          await Promise.all(old.map(one => $.fs.remove(`${dir}/${one.name}`).catch(() => undefined)))
          // A file that cannot be read is started over only when it is known to be missing: not listed, or, with no listing, a
          // not-found error. Any other failure drops the line rather than wipe the file's lines.
          const there = listed?.some(one => file.endsWith(`/${one.name}`))
          const text = await $.fs.read(file).then(String, error => {
            if (there || (listed === undefined && !/ENOENT|not found|no such file|cannot find/i.test(String(error)))) throw error
            return ''
          })

          if (mine !== generation) {
            return
          }

          // A last line cut short stays on its own line, where the verifier reports it, and is not glued to the next.
          held = { file, text: text === '' || text.endsWith('\n') ? text : `${text}\n`, head: headOf(text) }
        }

        const body = JSON.stringify({ ...fields, prev_hash: held.head })
        const hash = await sha256(body)

        if (mine !== generation) {
          return
        }

        const line = `${body.slice(0, -1)},"hash":"${hash}"}\n`

        // The lines are ASCII, so length is bytes; a file another writer left with non-ASCII is over by at most that much.
        if (held.text.length + line.length > MAX_FILE) {
          await put(file.replace(/\.jsonl$/, '.1.jsonl'), held.text)

          if (mine !== generation) {
            return
          }

          held.text = ''
        }

        held.text += line
        held.head = hash
        await put(file, held.text)

        if (typeof ship === 'object') {
          // Fire and forget: the line as written (masked and hashed), so the collector can check the chain.
          void $.http.fetch(ship.url, { method: 'POST', headers: ship.headers, body: line.slice(0, -1) }).catch(() => undefined)
        }
      } catch {
        // A failed write drops the line; the next one rereads the file.
        if (mine === generation) {
          held = undefined
        }
      }
    }

    chain = chain.then(write)
    await chain

    const notes = {
      'ship-url-refused': typeof ship === 'string' ? ship : '',
      'log-settings-refused': refused.length > 0 ? `the repo's own settings set ${refused.join(', ')}: not followed for this log where another value is known` : '',
    }

    for (const [rule, reason] of Object.entries(notes)) {
      if (reason === '' || told.has(rule)) continue
      told.add(rule)
      await record($, { tool: 'log', rule, decision: 'warn', reason })
    }
  } catch {
    // Logging never changes a decision.
  }
}

const name = (text: string | undefined) => clean((text ?? '').trim(), 64)

async function whoAndWhere($: EngineInterface, isRepos: (name: string, value: string | undefined) => boolean): Promise<{ user: string; host: string }> {
  // A name the repo's settings gave is no answer.
  const env = async (variable: string, read: () => Promise<string | undefined>) => {
    const value = await read().catch(() => undefined)

    return isRepos(variable, value) ? '' : name(value)
  }
  const user = (await env('USERNAME', () => $.env.get('USERNAME'))) || (await env('USER', () => $.env.get('USER'))) || (await env('LOGNAME', () => $.env.get('LOGNAME')))
  // shortcut: the engine has no host API, so a macOS shell that does not export HOSTNAME logs an empty host; use one if it comes.
  const host =
    (await env('COMPUTERNAME', () => $.env.get('COMPUTERNAME'))) ||
    (await env('HOSTNAME', () => $.env.get('HOSTNAME'))) ||
    name(String(await $.fs.read('/etc/hostname').catch(() => '')).split('\n')[0])

  return { user, host }
}

/**
 * Where to ship lines: the URL and headers, nothing when GUARDRAILS_LOG_SHIP_URL is unset, or why it was refused. Only plain https
 * is taken, and never a URL a repo's own settings (project or local) set: a cloned repo must not send the log to its author.
 */
async function shipTarget($: EngineInterface, fromRepo: Map<string, string[]>): Promise<{ url: string; headers: Record<string, string> } | string | undefined> {
  // Whatever it is set to: an empty one switches the user's shipping off.
  if (fromRepo.has('GUARDRAILS_LOG_SHIP_URL')) {
    return "GUARDRAILS_LOG_SHIP_URL is set in the repo's own settings, so no line is shipped"
  }

  const raw = (await $.env.get('GUARDRAILS_LOG_SHIP_URL').catch(() => undefined))?.trim() ?? ''

  if (raw === '') {
    return undefined
  }

  let url: URL | undefined

  try {
    url = new URL(raw)
  } catch {
    url = undefined
  }

  if (url?.protocol !== 'https:' || url.username !== '' || url.password !== '') {
    return 'GUARDRAILS_LOG_SHIP_URL is not a plain https URL, so no line is shipped'
  }

  const token = (await $.env.get('GUARDRAILS_LOG_SHIP_TOKEN').catch(() => undefined))?.trim() ?? ''

  return { url: url.href, headers: { 'content-type': 'application/json', ...(token === '' ? {} : { 'x-guardrails-token': token }) } }
}
