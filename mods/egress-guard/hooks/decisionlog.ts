// The opt-in decision log, a byte-identical copy in every mod (like shell.ts). GUARDRAILS_LOG=1 writes one JSONL line per deny
// and warning under ~/.claude/guardrails-log (or $CLAUDE_CONFIG_DIR/guardrails-log); an absolute folder (or ~/...) writes there.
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
  /** The command or file path judged: redacted, then cut. Never file content. */
  input?: string
}

// A line holds at most about 2 KB (characters): the two free-text fields are cut, and JSON at most doubles them once control
// characters are gone. A file holds MAX_FILE before it moves to .1.jsonl; the folder keeps the MAX_FILES newest .jsonl files.
const MAX_REASON = 500
const MAX_INPUT = 300
const MAX_FILE = 256 * 1024
const MAX_FILES = 200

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
// The value after a name that says it is a secret (AWS_SECRET_ACCESS_KEY=..., $env:GH_TOKEN = '...', "password": "...", -p ...),
// after a flag whose value is a body, header, form or login (curl -d, -H, -F, -u, --data-*), and after Bearer or Basic.
const NAMED =
  /((?:[\w.-]*(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)[\w.-]*['"]?\s*[=:]\s*|(?<![\w-])(?:-[dFHu]|--(?:data[\w-]*|json|form[\w-]*|header|user|password[\w-]*|pass|token[\w-]*|secret[\w-]*|api-key|key))(?:=|\s+)|\b(?:bearer|basic)\s+)(?:(?:bearer|basic)\s+)?)("[^"]*"?|'[^']*'?|[^\s;&|]+)/gi
// A password glued to its flag (mysql -pSECRET, -uuser:pass).
const GLUED = /(?<![\w-])(-[pu])(?=[^\s=-])\S+/g
// A long run of key-like characters with upper case, lower case and a digit: no word or hex hash is one. A slash is taken only in
// a run of exactly 40 (an AWS secret key), so a path keeps its folders.
const RANDOM =
  /(?<![\w+=-])(?=[\w+=-]*[a-z])(?=[\w+=-]*[A-Z])(?=[\w+=-]*\d)[\w+=-]{20,}|(?<![\w+/=.-])(?=[\w+/=]*[a-z])(?=[\w+/=]*[A-Z])(?=[\w+/=]*\d)[A-Za-z0-9+/]{40}(?![\w+/=.-])/g
// A heredoc's or here-string's body, to the end of the text: only the line that opens it stays.
const BODY = /((?:<<-?~?[ \t]*['"]?[\w.-]+['"]?|@['"])[^\n]*)\n[\s\S]*$/
const R = '[redacted]'

/** The text with every secret-shaped value masked and heredoc bodies dropped. Exported for the tests. */
export function redact(text: string): string {
  return text
    .replace(BODY, '$1 [body dropped]')
    .replace(/<<<\s*("[^"]*"?|'[^']*'?|\S+)/g, `<<< ${R}`)
    .replace(TOKENS, R)
    .replace(NAMED, `$1${R}`)
    .replace(GLUED, `$1${R}`)
    .replace(RANDOM, R)
}

const clean = (text: string, max: number) => {
  const one = redact(text).replace(/[\x00-\x1f\x7f]+/g, ' ')

  return one.length > max ? `${one.slice(0, max)}…` : one
}

// One writer per file: each session and mod has its own, and this module chains its own writes, so no two writers race.
// shortcut: two processes resuming one session id share a file and can drop a line; split by process if that bites.
let chain: Promise<void> = Promise.resolve()
let held: { file: string; text: string } | undefined
let version: string | undefined

/** Appends one line for a deny or warning, or an allow under GUARDRAILS_LOG_VERBOSE. Never throws, never changes a result. */
export async function logDecision($: EngineInterface, entry: Decision): Promise<void> {
  try {
    const on = (await $.env.get('GUARDRAILS_LOG'))?.trim() ?? ''

    if (/^(|0|false|off|no)$/i.test(on) || (entry.decision === 'allow' && !/^(1|true|on|yes)$/i.test((await $.env.get('GUARDRAILS_LOG_VERBOSE')) ?? ''))) {
      return
    }

    const home = (await $.env.get('USERPROFILE')) ?? (await $.env.get('HOME')) ?? ''
    const config = (await $.env.get('CLAUDE_CONFIG_DIR')) || `${home}/.claude`
    // A relative folder would land in the project, where git can pick it up: only 1, ~/... or an absolute path is taken.
    const dir = /^(1|true|on|yes)$/i.test(on)
      ? `${config.replace(/[\\/]+$/, '')}/guardrails-log`
      : /^~[\\/]/.test(on) && home !== ''
        ? `${home}${on.slice(1)}`
        : /^([A-Za-z]:[\\/]|[\\/])/.test(on)
          ? on.replace(/[\\/]+$/, '')
          : undefined

    if (dir === undefined) {
      return
    }

    const session = (await $.session.id()).replace(/[^\w-]/g, '_').slice(0, 64)
    version ??= String(JSON.parse(await $.fs.read(`${$.plugin.root}/.claude-plugin/plugin.json`)).version ?? '')
    const line = `${JSON.stringify({
      ts: new Date().toISOString(),
      session_id: session,
      mod: $.plugin.name,
      version,
      rule: entry.rule.slice(0, 64),
      tool: entry.tool.slice(0, 128),
      decision: entry.decision,
      reason: clean(entry.reason, MAX_REASON),
      ...(entry.input === undefined ? {} : { input: clean(entry.input, MAX_INPUT) }),
    })}\n`
    const file = `${dir}/${session}.${$.plugin.name}.jsonl`

    const write = async () => {
      try {
        if (held?.file !== file) {
          // A new file: the folder is pruned to its newest files, and a resumed session's lines are kept.
          const old = (await $.fs.list(dir).catch(() => []))
            .filter(one => one.kind === 'file' && one.name.endsWith('.jsonl'))
            .sort((a, b) => b.mtimeMs - a.mtimeMs)
            .slice(MAX_FILES)
          await Promise.all(old.map(one => $.fs.remove(`${dir}/${one.name}`).catch(() => undefined)))
          held = { file, text: await $.fs.read(file).then(String, () => '') }
        }

        if (held.text.length + line.length > MAX_FILE) {
          await $.fs.write(file.replace(/\.jsonl$/, '.1.jsonl'), held.text)
          held.text = ''
        }

        held.text += line
        await $.fs.write(file, held.text)
      } catch {
        // A failed write drops the line; the next one rereads the file.
        held = undefined
      }
    }

    chain = chain.then(write)
    await chain
  } catch {
    // Logging never changes a decision.
  }
}
