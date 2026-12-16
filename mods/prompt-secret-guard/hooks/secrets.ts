// The secret formats tf-lint denies, by kind, for mods that scan a text and must say what they found and where. Mods load
// folder by folder, so each mod that scans keeps a byte-identical copy of this file; `npm test` checks the copies match.

// AWS's documented sample keys pass, so docs and tests can quote them: an access key id ending EXAMPLE, and these two secret
// keys exactly. Built in parts, so no secret scanner takes them, or the SSH2 header below, for real ones.
const SAMPLE_BODIES = ['wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY', 'je7MtGbClwBF/2Zp9Utk/' + 'h3yCo8nvbEXAMPLEKEY'].join('|')
const SSH2_HEADER = '---- BEGIN SSH2 ENCRYPTED ' + 'PRIVATE KEY ----'
// A quote, plain or escaped for JSON, a shell or PowerShell: " \" \\\" `"
const QUOTE = String.raw`(?:[\\\x60]{0,8}["'])?`
const NOT_SAMPLE = String.raw`(?!(?:${SAMPLE_BODIES})(?![A-Za-z0-9/+]))`

export const AWS_KEY_ID = 'an AWS access key ID'
const AWS_SECRET = 'an AWS secret access key'
// The key id in upper case only, with no letter or digit on either side.
const KEY_ID = /(?<![A-Za-z0-9])(?:AKIA|ASIA)(?![A-Z0-9]{9}EXAMPLE)[A-Z0-9]{16}(?![A-Za-z0-9])/g
// The secret key by each of its names (secret_key, aws_secret_access_key, SecretAccessKey, aws-secret-access-key,
// aws.secret.key), then =, :, >, a comma or a space, and its 40 characters.
const SECRET = new RegExp(
  String.raw`secret[_.-]?(?:access[_.-]?)?key${QUOTE}\]?(?:\s*[=:>,]+|\s)\s*(?:[|>][-+\d]*\s*)?${QUOTE}${NOT_SAMPLE}[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])`,
  'gi',
)
// A secret key's 40 characters with no name (a credentials CSV, a pasted `aws configure` session): read only when the text
// also holds a key id, since a 40-character run alone is as often a hash. It must mix upper case, lower case and digits.
const BARE_SECRET = new RegExp(
  String.raw`(?<![A-Za-z0-9/+])(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}\d)${NOT_SAMPLE}[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])`,
  'g',
)

// The private keys and API tokens with a fixed shape. A placeholder made of EXAMPLE passes; a token with EXAMPLE added to it
// does not, since it is still a token once each EXAMPLE is cut to one letter.
const TOKENS: readonly (readonly [string, RegExp])[] = (
  [
    ['a private key', String.raw`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`],
    ['a private key', SSH2_HEADER],
    ['a private key', String.raw`\bPrivate-Lines:\s*\d+\s*\n\s*[A-Za-z0-9+/]{20,}`],
    ['a private key', String.raw`\bAGE-SECRET-KEY-1[0-9A-Z]{50,}`],
    ['a Google OAuth client secret', String.raw`\bGOCSPX-[A-Za-z0-9_-]{24,}`],
    ['a GitHub token', String.raw`\bgh[pousr]_[A-Za-z0-9]{36,}`],
    ['a GitHub token', String.raw`\bgithub_pat_[A-Za-z0-9_]{60,}`],
    ['a GitLab token', String.raw`\bglpat-[A-Za-z0-9_-]{20,}`],
    ['a GitLab token', String.raw`\bgl(?:rt|dt|ptt|cbt|oas|ft|imt|agent)-[A-Za-z0-9_-]{20,}`],
    ['an npm token', String.raw`\bnpm_[A-Za-z0-9]{36}\b`],
    // A Slack bot, user or legacy token leads with a digit, so a placeholder made of words passes.
    ['a Slack token', String.raw`\bxox[bps]-\d[A-Za-z0-9-]{9,}`],
    ['a Slack token', String.raw`\bxox[ar]-[A-Za-z0-9-]{10,}`],
    ['a Slack token', String.raw`\bxapp-\d-[A-Za-z0-9-]{10,}`],
    ['a Slack token', String.raw`\bxoxe-\d-[A-Za-z0-9-]{10,}`],
    ['a Slack webhook URL', String.raw`hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,}`],
    ['an Anthropic API key', String.raw`\bsk-ant-[A-Za-z0-9_-]{20,}`],
    ['an OpenAI API key', String.raw`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}`],
    // The older bare sk- with one long run (a CSS class sk-fade-in-... has none).
    ['an OpenAI API key', String.raw`\bsk-[A-Za-z0-9]{32,}`],
    ['a Stripe live key', String.raw`\b[sr]k_live_[A-Za-z0-9]{20,}`],
    ['a Google API key', String.raw`\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])`],
    ['an Azure storage account key', String.raw`AccountKey=[A-Za-z0-9+/]{86}==`],
    ['a Supabase key', String.raw`\bsbp_[a-f0-9]{40}\b`],
    ['a Supabase key', String.raw`\bsb_secret_[A-Za-z0-9_-]{20,}`],
  ] as const
).map(([kind, source]) => [kind, new RegExp(source, 'g')] as const)

export type Found = { kind: string; index: number }

// Every secret in the text, in order of where it starts. A key id is reported as AWS_KEY_ID, so a caller can treat it apart.
export const findSecrets = (text: string): Found[] => {
  const found: Found[] = []
  const all = (pattern: RegExp, kind: string, keep = (_: string, __: number) => true) => {
    for (const match of text.matchAll(pattern)) {
      if (keep(match[0], match.index ?? 0)) {
        found.push({ kind, index: match.index ?? 0 })
      }
    }
  }

  all(KEY_ID, AWS_KEY_ID)
  const named = [...text.matchAll(SECRET)].map(match => [match.index ?? 0, (match.index ?? 0) + match[0].length])
  named.forEach(([start]) => found.push({ kind: AWS_SECRET, index: start ?? 0 }))

  if (found.some(one => one.kind === AWS_KEY_ID)) {
    // A value a named match already holds is not reported twice.
    all(BARE_SECRET, AWS_SECRET, (_, at) => !named.some(([start = 0, end = 0]) => at >= start && at < end))
  }

  for (const [kind, pattern] of TOKENS) {
    all(pattern, kind, token => new RegExp(pattern.source).test(token.replace(/EXAMPLE/g, 'X')))
  }

  return found.sort((a, b) => a.index - b.index)
}
