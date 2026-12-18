import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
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
const hasKeyBody = (text: string, index: number) => KEY_BODY.test(text.slice(index, index + 4096))

const findSecrets = (text: string) => {
  const found = secretsAt(text).filter(one => one.name !== 'a private key' || text[one.index] !== '-' || hasKeyBody(text, one.index))

  if (!found.some(one => one.name === KEY_ID) || found.some(one => one.name === SECRET_KEY)) {
    return found
  }

  const bare = [...text.matchAll(BARE_SECRET)]
    .filter(([body]) => !body.endsWith(SAMPLE_END) && !PATH_LIKE.test(body))
    .map(match => ({ name: SECRET_KEY, index: match.index ?? 0 }))

  return [...found, ...bare].sort((a, b) => a.index - b.index)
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
    await logDecision($, { tool: 'prompt.submit', rule: 'secret-in-prompt', decision: 'deny', reason: `It holds ${named.join('; ')}${more}.` })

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
