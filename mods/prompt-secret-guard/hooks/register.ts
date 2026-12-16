import type { Register } from 'claude-code'

import { secretsAt } from './secrets'

// The most findings named in one message; the rest are counted.
const MOST = 3
const KEY_ID = 'an AWS access key id'
const SECRET_KEY = 'an AWS secret access key'
// AWS's documented sample secret keys, built in parts so no scanner takes them for real ones.
const SAMPLES = ['wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY', 'je7MtGbClwBF/2Zp9Utk/' + 'h3yCo8nvbEXAMPLEKEY']
// A secret key's 40 characters with no name beside it (a credentials CSV, an `aws configure` session), mixing upper case,
// lower case and digits. Read only when the prompt also holds a key id, since a 40-character run alone is as often a hash.
const BARE_SECRET =
  /(?<![A-Za-z0-9/+])(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}\d)[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/g

const findSecrets = (text: string) => {
  const found = secretsAt(text)

  if (!found.some(one => one.name === KEY_ID) || found.some(one => one.name === SECRET_KEY)) {
    return found
  }

  const bare = [...text.matchAll(BARE_SECRET)]
    .filter(([body]) => !SAMPLES.includes(body))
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
  on('prompt.submit', ($, e, next) => {
    // A key id alone is an identifier, not a credential (CloudTrail and IAM output are full of them), so it passes; its
    // secret key beside it does not.
    const found = findSecrets(e.text).filter(one => one.name !== KEY_ID)

    if (found.length === 0) {
      return next(e)
    }

    const named = found.slice(0, MOST).map(one => `${one.name} at ${place(e.text, one.index)}`)
    const more = found.length > MOST ? `, and ${found.length - MOST} more` : ''

    return {
      drop:
        `${$.plugin.name}: this prompt was not sent. It holds ${named.join('; ')}${more}. ` +
        'If the secret is real, rotate it now: it may also sit in your clipboard, shell history or the file you copied it from. ' +
        'Then resend the prompt with the secret removed, or name the environment variable or secret store entry that holds it ' +
        '(for example $GITHUB_TOKEN) instead of its value.',
    }
  }).catch(($, e, next) => (next.called ? next(e) : { drop: `${$.plugin.name}: its guard failed, so the prompt was not sent.` }))
}
