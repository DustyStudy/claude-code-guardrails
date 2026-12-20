import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { settle } from './policy'
import { piiAt } from './pii'
import { secretsAt } from './secrets'

// The most findings named in one message; the rest are counted.
const MOST = 3
const KEY_ID = 'an AWS access key id'
const SECRET_KEY = 'an AWS secret access key'
// AWS's two documented sample secret keys both end in EXAMPLEKEY; that ending is matched, not the keys, so no secret
// scanner takes this file for one.
const SAMPLE_END = 'EXAMPLE' + 'KEY'
// A secret key's 40 characters with no name beside it (a credentials CSV, an `aws configure` session), mixing upper case,
// lower case and digits. Read only when the prompt also holds a key id, since a 40-character run alone is as often a hash.
const BARE_SECRET =
  /(?<![A-Za-z0-9/+])(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}\d)[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/g
// A run in a path's shape is a path (a log stream, a URL), as tf-lint reads it: more than two /, or a / at either end or
// doubled. About 95% of real keys have none of these; requiring a / or + inside instead would let about 28% of them through.
const PATH_LIKE = /^\/|\/$|\/\/|(?:\/[^/]*){3}/
// A PEM, OpenSSH or SSH2 header counts only with key text after it: header fields (Proc-Type, Comment) and line breaks, real
// or escaped in a JSON string, may come between. A header alone is a question about the format, not a key.
// Each field ends at a line break, so a field's value and the space after it cannot overlap (no exponential backtracking),
// and only the 4 KB after the header is read.
const KEY_BODY = /^-{4,5} ?BEGIN[^\n]*?-{4,5}(?:\s|\\[nr])*(?:[A-Za-z-]+: [^\n\\]*(?:\n|\\[nr])(?:\s|\\[nr])*)*[A-Za-z0-9+/]{20}/
// A line's edges in a paste that is not the key file itself: a diff's - or +, a quote's >, a comment mark, a table's |, a
// line number (cat -n, grep -n), a joined string's quote and +, and a line break escaped twice (JSON in JSON). Each is cut
// to a plain line break before the key text is looked for again; the header's own closing dashes stay.
const LINE_EDGE = /[^A-Za-z0-9\n\\-]{0,8}(?:\n|\\{1,8}[nr])(?:[ \t]*\d{1,6}(?![A-Za-z0-9\n\\]))?[^A-Za-z0-9\n\\]{0,8}/g
// Any other paste (grep's file name before each line, a log's time stamp, <br> or %0A for a line break): one whole line of
// key text, 60 or more characters with upper case, lower case and a digit, before the key's END line or the next header.
const KEY_LINE = /[A-Za-z0-9+/]{60,}/g
const hasKeyLine = (after: string) =>
  [...(after.slice(10).split(/-{4,5} ?(?:BEGIN|END)/, 1)[0] ?? '').matchAll(KEY_LINE)].some(([run]) => /[A-Z]/.test(run) && /[a-z]/.test(run) && /\d/.test(run))
const hasKeyBody = (text: string, index: number) => {
  const after = text.slice(index, index + 4096)

  return KEY_BODY.test(after) || KEY_BODY.test(after.replace(LINE_EDGE, '\n')) || hasKeyLine(after)
}
const PRIVATE_KEY = 'a private key'
// An OpenSSH private key's text with no header line: every one starts with the base64 of "openssh-key-v1". Its first line
// is 70 characters, so 40 more is the most that can be asked of a key pasted as the file wraps it.
const OPENSSH_BODY = /\bb3BlbnNzaC1rZXktdjEA[A-Za-z0-9+/]{40,}/g
// The secret key under a name with more after it (AWS_SECRET_ACCESS_KEY_PROD, secret_key_staging), set by ?=, :=, += or =>,
// in a shell's $'...', as a call's second argument, or in quotes escaped for JSON. Its value must then be a bare secret
// key's 40 characters, so a version id or a hash is not one. Every run is bounded but the spaces, which nothing else can eat.
const LOOSE_NAME = new RegExp(
  String.raw`secret[_. -]?(?:access[_. -]?)?key[\w.-]{0,40}[\\\x60"'*\])]{0,8}(?:\s*[?+]?[=:>,]+|\s)\s*\$?[\\\x60"'(\[]{0,8}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])`,
  'gi',
)
// The name is read in any case, the value is not: its mix of cases is what tells it from a hash.
const BARE_START = new RegExp(`^${BARE_SECRET.source}`)

const secretsAsWritten = (text: string) => {
  const found = secretsAt(text).filter(one => one.name !== PRIVATE_KEY || text[one.index] !== '-' || hasKeyBody(text, one.index))
  const keys = found.some(one => one.name === PRIVATE_KEY) ? [] : [...text.matchAll(OPENSSH_BODY)].map(match => ({ name: PRIVATE_KEY, index: match.index ?? 0 }))

  if (found.some(one => one.name === SECRET_KEY)) {
    return [...found, ...keys].sort((a, b) => a.index - b.index)
  }

  const loose = [...text.matchAll(LOOSE_NAME)].filter(([, body = '']) => BARE_START.test(body) && !body.endsWith(SAMPLE_END)).map(match => ({ name: SECRET_KEY, index: match.index ?? 0 }))
  const bare =
    loose.length > 0 || !found.some(one => one.name === KEY_ID)
      ? []
      : [...text.matchAll(BARE_SECRET)]
          .filter(([body]) => !body.endsWith(SAMPLE_END) && !PATH_LIKE.test(body))
          .map(match => ({ name: SECRET_KEY, index: match.index ?? 0 }))

  return [...found, ...keys, ...loose, ...bare].sort((a, b) => a.index - b.index)
}

// What a reader or a parser drops from a secret: invisible characters (a zero-width space or soft hyphen a chat app or PDF
// put in) and the backslashes of a JSON \/ (or \\/ in JSON in JSON) or a markdown \_ \- \+ \. \= \~, at most 8 so a run
// of them stays linear.
const DROPPED = /[\p{Cf}\p{Default_Ignorable_Code_Point}]|\\{1,8}(?=[/_+.=~-])/gu

// The text as written first; only when that holds no secret, the text with DROPPED cut, each place mapped back.
const findSecrets = (text: string) => {
  const found = secretsAsWritten(text)

  if (found.some(one => one.name !== KEY_ID)) {
    return found
  }

  const cuts = [...text.matchAll(DROPPED)]
  // Both lists are in order of place, so one pass adds back what was cut before each finding.
  let [next, shift] = [0, 0]

  return cuts.length === 0
    ? found
    : secretsAsWritten(text.replace(DROPPED, '')).map(one => {
        for (let cut = cuts[next]; cut !== undefined && (cut.index ?? 0) <= one.index + shift; cut = cuts[++next]) shift += cut[0].length

        return { name: one.name, index: one.index + shift }
      })
}

// Where a match starts, as a person finds it in what they typed: line and column, counted from 1.
const place = (text: string, index: number) => {
  const before = text.slice(0, index).split('\n')

  return `line ${before.length}, column ${(before[before.length - 1] ?? '').length + 1}`
}

export const register: Register = on => {
  // Every prompt is read, whoever sent it: a peer's message or a plugin's prompt reaches the model and the transcript too.
  // shortcut: text only, not e.attachments (a screenshot of a key) or e.context; read them if pasted images of keys turn up.
  on('prompt.submit', async ($, e, next) => {
    // A key id alone is an identifier, not a credential (CloudTrail and IAM output are full of them), so it passes; its
    // secret key beside it does not.
    const found = findSecrets(e.text).filter(one => one.name !== KEY_ID)

    if (found.length === 0) {
      // Personal data (an SSN, a card number) is sent, with a warning: it is the person's own to share, as a customer record
      // pasted to debug a form may well be, and it grants no access the way a key does. A prompt from a peer or a plugin
      // warns the same way, since the person reads the toast either way.
      // The warning is extra: a reader that fails (bypass review) must not drop a prompt, so it reads as none found.
      let pii: ReturnType<typeof piiAt> = []

      try {
        pii = piiAt(e.text)
      } catch {}

      if (pii.length === 0) {
        await logDecision($, { tool: 'prompt.submit', rule: 'allow', decision: 'allow', reason: '' })

        return next(e)
      }

      const named = pii.slice(0, MOST).map(one => `${one.name} at ${place(e.text, one.index)}`)
      const more = pii.length > MOST ? `, and ${pii.length - MOST} more` : ''
      const why = `this prompt holds ${named.join('; ')}${more}. It was sent: it now sits in the transcript and goes to the model. Next time, mask it (last 4 digits) unless the task needs the whole number.`
      await logDecision($, { tool: 'prompt.submit', rule: 'pii-in-prompt', decision: 'warn', reason: why })
      // A toast that fails (no UI) must not drop a prompt this guard sends: the log has the warning.
      try {
        await $.ui.toast(`${$.plugin.name}: ${why}`, { timeoutMs: 30_000 })
      } catch {}

      return next(e)
    }

    const named = found.slice(0, MOST).map(one => `${one.name} at ${place(e.text, one.index)}`)
    const more = found.length > MOST ? `, and ${found.length - MOST} more` : ''

    // The log gets the kinds and places, never the prompt: it has no input.
    // The organization policy may exempt it in a named scope or, in observe mode, log it and send the prompt. Custom deny rules
    // are for tool calls: an allowed prompt does not come here.
    const out = await settle($, { tool: 'prompt.submit', rule: 'secret-in-prompt', decision: 'deny', reason: `It holds ${named.join('; ')}${more}.` })

    if (out.decision === 'allow') {
      return next(e)
    }

    return {
      drop:
        `${$.plugin.name}: this prompt was not sent. It holds ${named.join('; ')}${more}. ` +
        'If the secret is real, rotate it now: it may also sit in your clipboard, shell history or the file you copied it from. ' +
        'Then resend the prompt with the secret removed, or name the environment variable or secret store entry that holds it ' +
        '(for example $GITHUB_TOKEN) instead of its value.',
    }
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: 'prompt.submit', rule: 'guard-failed', decision: 'deny', reason: 'its guard failed, so the prompt was not sent.' })

    return { drop: `${$.plugin.name}: its guard failed, so the prompt was not sent.` }
  })
}
