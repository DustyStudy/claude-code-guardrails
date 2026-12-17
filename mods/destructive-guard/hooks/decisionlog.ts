// The opt-in decision log, a byte-identical copy in every mod (like shell.ts). GUARDRAILS_LOG=1 writes one JSONL line per deny
// and warning under ~/.claude/guardrails-log; a folder under ~/.claude (~/.claude/x or its absolute path) writes there.
// GUARDRAILS_LOG_VERBOSE=1 adds the allows. Logging never changes a decision: every failure in here is swallowed.
import type { EngineInterface } from 'claude-code'

export type Decision = {
  /** The tool called, or the event when there is none (session.start). */
  tool: string
  /** A stable id for the deny or warning path, unique within the mod. */
  rule: string
  decision: 'deny' | 'warn' | 'allow'
  /** The text shown to the model or the user. */
  reason: string
  /** The command or file path judged: only its shape is logged (see shape). Never file content. */
  input?: string
}

// A line holds at most 2 KB: the two free-text fields are cut after non-ASCII is escaped, and JSON at most doubles them. A file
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
const BODY = /((?:<<-?~?[ \t]*['"]?[\w.-]+['"]?|@['"])[^\n]*)\n[\s\S]*$/
const R = '[redacted]'
// A URL query's values and any value set by a secret-sounding name: a reason may quote the endpoint or flag a guard denied.
const PAIR = /([?&][^\s=&#?]{1,64}=|\b[\w.-]{0,64}?(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|auth|sig(?:nature)?|credential)[\w.-]{0,64}=)[^\s&#'"`]+/gi

/** Text the guard wrote (a reason) with every secret-shaped value masked. Exported for the tests. */
export function redact(text: string): string {
  return text.slice(0, MAX_READ).replace(TOKENS, R).replace(PAIR, `$1${R}`).replace(RANDOM, R)
}

// The words of a command: a quoted string whole, a run of operators, blanks, or a plain word.
const WORD = /"(?:[^"\\]|\\.)*"?|'[^']*'?|[;|&()<>]+|\s+|[^\s;|&()<>'"]+/g
// A positional word kept as written: plain characters, no escape (\x41, %41, a backtick), no long upper-case or key-like run once
// escapes are dropped, and digits only in a path, file name, version or address (main.tf, pkg@1.2.3, ./bin/x2).
const PLAIN = /^[\w.~:/\\@,+$%{}-]{1,64}$/
// A Windows path's \Users or \x64 folder is not an escape: only \x41, \u0041, \U00000041 and \101 are.
const ESCAPED = /\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\[0-7]{1,3}|%[0-9A-Fa-f]{2}|`/
const isPlain = (word: string) => {
  const bare = word.replace(/[\\`]/g, '')

  return (
    PLAIN.test(word) &&
    !ESCAPED.test(word) &&
    !/[A-Z]{10}|(?=[A-Z]*\d)[A-Z0-9]{12}/.test(bare) &&
    (!/\d/.test(word) || /[./\\@]/.test(word)) &&
    bare.replace(TOKENS, '').replace(RANDOM, '') === bare
  )
}

/**
 * What the log keeps of a command: its program and subcommand words, flag names, operators and plain paths. Every quoted string,
 * every value after a flag, = or assignment, a /switch: value, a glued -p/-P/-u/-k/-K/-a/-w value, and any word that is not plainly a word or path becomes *.
 * A heredoc's or here-string's body is dropped. Exported for the tests.
 */
export function shape(command: string): string {
  let isValue = false

  const text = command.slice(0, MAX_READ).replace(BODY, '$1 [body dropped]').replace(/-----BEGIN[^\n]*?-----[\s\S]*?(?:-----END[^\n]*?-----|$)/g, '*')

  return (text.match(WORD) ?? [])
    .map(word => {
      const wasValue = isValue
      isValue = false

      if (/^\s/.test(word)) {
        isValue = wasValue
        return ' '
      }

      if (/^[;|&()<>]/.test(word)) {
        // A here-string's word (<<< value) is a value.
        isValue = word.includes('<<<')
        return word
      }

      if (wasValue || /^['"]/.test(word)) {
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

// One writer per file: each session and mod has its own, and this module chains its own writes, so no two writers race.
// shortcut: two processes resuming one session id share a file and can drop a line; split by process if that bites.
let chain: Promise<void> = Promise.resolve()
let held: { file: string; text: string } | undefined
let version: string | undefined
// Bumped when a write is given up on, so a late one changes nothing.
let generation = 0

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

async function record($: EngineInterface, entry: Decision): Promise<void> {
  try {
    const on = (await $.env.get('GUARDRAILS_LOG'))?.trim() ?? ''

    if (/^(|0|false|off|no)$/i.test(on) || (entry.decision === 'allow' && !/^(1|true|on|yes)$/i.test((await $.env.get('GUARDRAILS_LOG_VERBOSE')) ?? ''))) {
      return
    }

    // A repo's .claude/settings.json can set this variable, so the log stays under ~/.claude: never in a work tree, where git
    // would pick it up, and never in a folder whose files the prune below could reach.
    const home = ((await $.env.get('USERPROFILE')) || (await $.env.get('HOME')) || '').replace(/[\\]/g, '/').replace(/\/+$/, '')
    const root = `${home}/.claude/`
    const dir = (/^(1|true|on|yes)$/i.test(on) ? `${root}guardrails-log` : on.replace(/[\\]/g, '/').replace(/^~(?=\/)/, home)).replace(/\/+$/, '')

    if (!/^([A-Za-z]:)?\//.test(home) || !dir.toLowerCase().startsWith(root.toLowerCase()) || /(^|\/)\.\.?(\/|$)/.test(dir)) {
      return
    }

    const session = (await $.session.id()).replace(/[^\w-]/g, '_').slice(0, 64)
    version ??= String(JSON.parse(await $.fs.read(`${$.plugin.root}/.claude-plugin/plugin.json`)).version ?? '')
    const line = `${JSON.stringify({
      ts: new Date().toISOString(),
      session_id: session,
      mod: $.plugin.name,
      version,
      rule: clean(entry.rule, 64),
      tool: clean(entry.tool, 128),
      decision: entry.decision,
      reason: clean(redact(entry.reason), MAX_REASON),
      ...(entry.input === undefined ? {} : { input: clean(shape(entry.input), MAX_INPUT) }),
    })}\n`
    const file = `${dir}/${session}.${$.plugin.name}.jsonl`
    // Only this mod's own files are pruned, never another .jsonl in the folder (a transcript is <uuid>.jsonl).
    const own = (name: string) => /^[\w-]{1,64}\.([a-z][a-z0-9-]*?)(?:\.1)?\.jsonl$/.exec(name)?.[1] === $.plugin.name
    const mine = generation

    const write = async () => {
      try {
        if (held?.file !== file) {
          // A new file: the folder is pruned to this mod's newest files, and a resumed session's lines are kept.
          const old = (await $.fs.list(dir).catch(() => []))
            .filter(one => one.kind === 'file' && own(one.name))
            .sort((a, b) => b.mtimeMs - a.mtimeMs)
            .slice(MAX_FILES)
          await Promise.all(old.map(one => $.fs.remove(`${dir}/${one.name}`).catch(() => undefined)))
          const text = await $.fs.read(file).then(String, () => '')

          if (mine !== generation) {
            return
          }

          held = { file, text }
        }

        // The lines are ASCII, so length is bytes; a file another writer left with non-ASCII is over by at most that much.
        if (held.text.length + line.length > MAX_FILE) {
          await $.fs.write(file.replace(/\.jsonl$/, '.1.jsonl'), held.text)

          if (mine !== generation) {
            return
          }

          held.text = ''
        }

        held.text += line
        await $.fs.write(file, held.text)
      } catch {
        // A failed write drops the line; the next one rereads the file.
        if (mine === generation) {
          held = undefined
        }
      }
    }

    chain = chain.then(write)
    await chain
  } catch {
    // Logging never changes a decision.
  }
}
