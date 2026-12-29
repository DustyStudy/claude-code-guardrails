import type { EngineInterface, Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { finalize, settle } from './policy'
import { mayHoldToken, secretsAt } from './secrets'
import { agentFindings } from './workflowagent'

// Windows writes main.tf for main.tf., main.tf (a trailing space) and main.tf::$DATA.
const TERRAFORM = /\.(tf|tfvars|hcl|tofu)(\.json)?(::\$DATA)?[. ]*$/i
// AWS's documented sample keys pass, so docs and tests can quote them: an access key id ending EXAMPLE, and these two secret
// keys exactly (a value that only holds EXAMPLE does not). Built in parts, so no secret scanner takes them for real ones.
const SAMPLE_BODIES = ['wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY', 'je7MtGbClwBF/2Zp9Utk/' + 'h3yCo8nvbEXAMPLEKEY'].join('|')
// A quote, plain or escaped for JSON, a shell or PowerShell: " \" \\\" `"
const QUOTE = String.raw`(?:[\\\x60]{0,8}["'])?`
// The key id with no letter or digit on either side (KEY_AKIA... is one), in upper case only: a lower-case word of its length
// is a word.
const KEY_ID = /(?<![A-Za-z0-9])(?:AKIA|ASIA)(?![A-Z0-9]{9}EXAMPLE)[A-Z0-9]{16}(?![A-Za-z0-9])/
// The secret key by each of its names: the provider's secret_key, the CLI's aws_secret_access_key, the API's SecretAccessKey,
// an action's aws-secret-access-key and Java's aws.secret.key; then the ] of an index (os.environ["..."]), and =, :, the > of
// an XML tag, the comma of a call (props.put("...", ) or the space of aws configure set. The value may sit under a block
// scalar (|, >-) or a heredoc.
const SECRET = new RegExp(
  String.raw`secret[_.-]?(?:access[_.-]?)?key${QUOTE}\]?(?:\s*[=:>,]+|\s)\s*(?:[|>][-+\d]*\s*|<<[-~]?${QUOTE}\w+${QUOTE}\s*)?${QUOTE}(?!(?:${SAMPLE_BODIES})(?![A-Za-z0-9/+]))[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])`,
  'i',
)
// The other secrets the rule names: private keys and the API tokens with a fixed shape. This is secret-allow-guard's list of
// formats and more; mods load folder by folder, so each keeps its own. A placeholder made of EXAMPLE passes; a token with
// EXAMPLE added to it does not, since it is still a token once each EXAMPLE is cut to one letter.
// shortcut: no JWTs, bearer values, password= or user:pass@host: in source files those are mostly fixtures and local defaults,
// so they would deny ordinary edits; run gitleaks or trufflehog in CI for those.
const TOKENS = new RegExp(
  [
    String.raw`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----`,
    // The other private key files: RFC 4716 (SSH2), PuTTY's .ppk (its private lines) and age.
    String.raw`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`,
    // Blanks up to the first line break are matched apart from the rest, so a long run of empty lines is read once.
    String.raw`\bPrivate-Lines:\s*\d+[^\S\n]*\n\s*[A-Za-z0-9+/]{20,}`,
    String.raw`\bAGE-SECRET-KEY-1[0-9A-Z]{50,}`,
    String.raw`\bGOCSPX-[A-Za-z0-9_-]{24,}`,
    String.raw`\bgh[pousr]_[A-Za-z0-9]{36,}`,
    // Since 2026 an installation token (Actions' GITHUB_TOKEN too) is ghs_, the app's id and a JWT, with _ and . in it.
    String.raw`\bghs_(?:[\w.-]{1,60}_)?eyJ[\w-]{10,1000}\.[\w-]{10,}`,
    String.raw`\bgithub_pat_[A-Za-z0-9_]{60,}`,
    String.raw`\bglpat-[A-Za-z0-9_-]{20,}`,
    // GitLab's runner, deploy, trigger, CI build, OAuth, feed, incoming mail and agent tokens.
    String.raw`\bgl(?:rt|dt|ptt|cbt|oas|ft|imt|agent)-[A-Za-z0-9_-]{20,}`,
    String.raw`\bnpm_[A-Za-z0-9]{36}\b`,
    // A Slack bot, user or legacy token leads with a digit, so a placeholder made of words passes; a workspace or refresh
    // token may not, so those two are read as before.
    String.raw`\bxox[bps]-\d[A-Za-z0-9-]{9,}`,
    String.raw`\bxox[ar]-[A-Za-z0-9-]{10,}`,
    String.raw`\bxapp-\d-[A-Za-z0-9-]{10,}`,
    // A Slack rotating refresh token.
    String.raw`\bxoxe-\d-[A-Za-z0-9-]{10,}`,
    String.raw`hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,}`,
    // Anthropic and OpenAI: sk-ant-..., sk-proj-..., and the older bare sk- with one long run (a CSS class sk-fade-in-... has none).
    String.raw`\bsk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{20,}`,
    String.raw`\bsk-[A-Za-z0-9]{32,}`,
    String.raw`\b[sr]k_live_[A-Za-z0-9]{20,}`,
    String.raw`\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])`,
    String.raw`AccountKey=[A-Za-z0-9+/]{86}==`,
    String.raw`\bsbp_[a-f0-9]{40}\b`,
    String.raw`\bsb_secret_[A-Za-z0-9_-]{20,}`,
    // Dec 16 review: other vendors' fixed-prefix tokens, as commit-secret-guard's secrets.ts reads them.
    String.raw`\bhf_[A-Za-z0-9]{34}(?![A-Za-z0-9])`,
    String.raw`\bSG\.[\w-]{22}\.[\w-]{43}(?![\w-])`,
    String.raw`\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}`,
    String.raw`\bdckr_pat_[\w-]{27,}`,
    String.raw`\bdo[por]_v1_[a-f0-9]{64}\b`,
    // Cloudflare's prefixed keys and tokens (2026): letters of both cases and a digit tell one from a name.
    String.raw`\bcf(?:k|ut|at|ast)_(?=[\w-]{0,60}\d)(?=[\w-]{0,60}[A-Z])(?=[\w-]{0,60}[a-z])[\w-]{40,}`,
    String.raw`\bdapi[a-f0-9]{32}(?:-\d)?\b`,
    String.raw`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`,
    String.raw`(?<![\w~.-])[\w~.]{3}\dQ~[\w~.-]{31,34}(?![\w~.-])`,
    String.raw`\bhv[sb]\.[\w-]{90,}`,
    String.raw`\bdp\.(?:st|sa|ct|pt|scim|audit)\.[A-Za-z0-9_-]{40,}`,
    String.raw`\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b|\bglc_[A-Za-z0-9+/]{32,}`,
    String.raw`\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b`,
    String.raw`\blin_api_[A-Za-z0-9]{40}\b`,
    String.raw`\bgsk_[A-Za-z0-9]{52}\b`,
    // Dec 16 review, pass 5: Bedrock, Terraform Cloud, Pulumi, Stripe webhook, Atlassian, xAI, Perplexity, Replicate, Twilio,
    // Telegram, New Relic and Sentry; an Azure SAS URL's signature; a PEM private key in base64 (a kubeconfig's client-key-data).
    String.raw`\bABSKQmVkcm9ja0FQSUtleS[A-Za-z0-9+/=]{20,}`,
    String.raw`\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}`,
    String.raw`\bpul-[a-f0-9]{40}\b`,
    String.raw`\bwhsec_[A-Za-z0-9+/=]{24,}`,
    String.raw`\bATATT3[A-Za-z0-9_=-]{50,}`,
    String.raw`\bxai-[A-Za-z0-9]{70,}`,
    String.raw`\bpplx-[A-Za-z0-9]{40,}`,
    String.raw`\br8_[A-Za-z0-9]{37}(?![A-Za-z0-9])`,
    String.raw`\bSK[0-9a-f]{32}\b`,
    String.raw`\b\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])`,
    String.raw`\bNRAK-[A-Z0-9]{27}\b`,
    String.raw`\bsntry[su]_[A-Za-z0-9+/=_-]{60,}`,
    String.raw`[?&]sv=\d{4}-\d\d-\d\d&[^\s"'<>]{0,300}?\bsig=[A-Za-z0-9%+/]{30,}|[?&]sig=[A-Za-z0-9%+/]{30,}[^\s"'<>]{0,300}?&sv=\d{4}-\d\d-\d\d`,
    String.raw`\bLS0tLS1CRUdJTi[A-Za-z0-9+/]{0,40}?(?:UFJJVkFURSBLR|BSSVZBVEUgS0V|QUklWQVRFIEtF)[A-Za-z0-9+/]{60,}`,
  ].join('|'),
  'g',
)
const hasToken = (text: string) =>
  (text.match(TOKENS) ?? []).some(found => found.replace(/EXAMPLE/g, 'X').match(TOKENS) !== null)
// Every other vendor's format, from the list the other secret guards share (shared/secrets.ts): add a new one there. AWS keys keep the
// rules above.
const vendorTokens = (text: string) => (mayHoldToken(text) ? secretsAt(text).filter(({ name }) => !/^an AWS (?:access key id|secret access key)$/.test(name)) : [])
const AWS_KEY = 'an AWS access key'
const API_TOKEN = 'a private key or API token'
const secretIn = (text: string) =>
  KEY_ID.test(text) || SECRET.test(text) ? AWS_KEY : hasToken(text) || vendorTokens(text).length > 0 ? API_TOKEN : undefined
// The escapes a shell ($'..', printf, echo -e), PowerShell, JSON, HCL, YAML or a URL turns into one character: \xHH, \uHHHH,
// \NNN and \0NNN (octal), `u{H..} and %HH. A code point out of range stays as written. The two-character escapes for a
// control character (\n \t \r \f \v \a \b \e, PowerShell's `n `t `r `f `v `a `b `e `0) become a space: printf 'id\nAKIA...'
// writes the key on a line of its own, where the n would read as a letter before it.
const ESCAPE = /\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})|\\0?([0-7]{3})|\x60u\{([0-9A-Fa-f]{1,6})\}|%([0-9A-Fa-f]{2})|\\[abefnrtv]|\x60[0abefnrtv]/g
const decodeEscapes = (text: string) =>
  text.replace(ESCAPE, (all: string, x?: string, u?: string, octal?: string, braced?: string, percent?: string) => {
    if (all.length === 2) {
      return ' '
    }

    const code = octal === undefined ? parseInt(x ?? u ?? braced ?? percent ?? '', 16) : parseInt(octal, 8)

    return code > 0x10ffff ? all : String.fromCodePoint(code)
  })

// A secret an Edit completes with the file around it: a key whose name the file already holds and whose value the Edit fills
// in (aws_secret_access_key = CHANGEME). Only a match that reaches into a replaced span counts, so a file that already holds
// a key does not deny every other edit to it.
// nth picks which match a single replacement lands on.
const secretAcross = (file: string, old: string, added: string, isAll: boolean, nth = 0) => {
  const parts = old === '' ? [] : file.split(old)
  const kept = isAll || parts.length < 3 ? parts : [parts.slice(0, nth + 1).join(old), parts.slice(nth + 1).join(old)]
  // Each replaced span as a start and an end, in order.
  const spans: number[] = []
  let text = kept[0] ?? ''

  for (const part of kept.slice(1)) {
    spans.push(text.length, text.length + added.length)
    text += added + part
  }

  for (const [pattern, kind] of [[KEY_ID, AWS_KEY], [SECRET, AWS_KEY], [TOKENS, API_TOKEN]] as const) {
    let i = 0

    for (const match of text.matchAll(new RegExp(pattern.source, `g${pattern.flags.replace('g', '')}`))) {
      const start = match.index ?? 0

      // A span that ends where the match starts, or starts where it ends, counts: deleting a character on a key's border
      // completes the key.
      while (i < spans.length && (spans[i + 1] ?? 0) < start) {
        i += 2
      }

      if (i < spans.length && (spans[i] ?? 0) <= start + match[0].length && (pattern !== TOKENS || hasToken(match[0]))) {
        return kind
      }
    }
  }

  if (vendorTokens(text).some(({ index, length }) => spans.some((at, i) => i % 2 === 0 && at <= index + length && (spans[i + 1] ?? 0) >= index))) {
    return API_TOKEN
  }

  const isNamed = SECRET_NAMED.test(text)

  // A base64 value that reaches into a replaced span is decoded with the file around it (an Edit that fills in its last characters).
  for (const match of text.matchAll(BASE64_VALUE)) {
    const value = match[1] ?? ''
    const end = (match.index ?? 0) + match[0].length
    const start = end - value.length

    if (spans.some((at, j) => j % 2 === 0 && at <= end && (spans[j + 1] ?? 0) >= start)) {
      const secret = decodedSecret(match[0], isNamed)

      if (secret !== undefined) {
        return secret
      }
    }
  }

  // A secret key's value in its own field (a Kubernetes or ECS env's value:) filled in beside a name the file holds: each word
  // that reaches into a replaced span is read as a written text's is.
  if (isNamed) {
    let i = 0

    for (const word of text.matchAll(/[^\s"'`=,;()<>]+/g)) {
      const start = word.index ?? 0

      while (i < spans.length && (spans[i + 1] ?? 0) < start) {
        i += 2
      }

      if (i < spans.length && (spans[i] ?? 0) <= start + word[0].length && bareSecret(word[0])) {
        return AWS_KEY
      }
    }
  }

  return undefined
}

// A secret key's value written apart from its name (sed -i 's/CHANGEME/<value>/' on the credentials file, or printf with the
// name in its format), read only when the command names the secret key or a file that holds one (the credentials or config
// file, by path or by its environment variable), so a 40-character hash in an ordinary write passes. A / may border the value
// (a sed delimiter), and it must mix upper case, lower case and digits. A run with more than two / is a path, not a key (about
// 98% of keys have two or fewer), but only inside a word in a path's shape with a non-key character (. - _ ~ $ %) after the
// run, or that ends in / (a folder): a 40-character word given alone, x/<value> (the shell can strip the x/), a sed s|x|value| or a value with escaped \/ is
// still read as a key. Words split at spaces, quotes and = , ; ( ) < >.
// shortcut: a path whose suffix is stripped later (${v%.t}, cut) still passes; upgrade to shell.ts to follow the value.
const SECRET_NAMED = /secret[_.-]?(?:access[_.-]?)?key|(?<![A-Za-z0-9])aws[_.-]?secret(?![A-Za-z0-9])|\.aws[\\/]+(?:credentials|config)\b|AWS_SHARED_CREDENTIALS_FILE|AWS_CONFIG_FILE/i
const SECRET_BODY = String.raw`(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}\d)(?!(?:${SAMPLE_BODIES})(?![A-Za-z0-9+]))[A-Za-z0-9/+]{40}`
const BARE_SECRET = new RegExp(String.raw`(?<![A-Za-z0-9+])${SECRET_BODY}(?![A-Za-z0-9+])`, 'g')
const KEY_AT_START = new RegExp(String.raw`^${SECRET_BODY}(?![A-Za-z0-9+])`)
const KEY_CHAR = /[A-Za-z0-9/+]/
// A path starts at /, ~/, ./, ../, $VAR/, %VAR%\, a drive (C:/, C:\) or a plain first folder (modules/), then holds only path
// characters; a \ before a / is sed's escape, not a separator.
const WINDOWS_PATH = /^(?:[A-Za-z]:\\|%\w+%\\|\.{1,2}\\|\$\{?\w+\}?\\|\\\\)/
const PATH_WORD = /^(?:~?\/|\.{1,2}[\\/]|\$\{?\w+\}?[\\/]|%\w+%[\\/]|[A-Za-z]:[\\/]|\w[\w-]*\/)(?:[\w.~$+%/-]|\\(?!\/))*$/
// A folder's name as people write them (AppData, claude, 389225990851). The pieces a real key falls into at its slashes are not all so.
const PLAIN_WORD = /^(?:[A-Z]?[a-z]*|[A-Z][a-z]+[A-Z][a-z]+|\d+)$/
const isPlainRun = (run: string) => run.split('/').every(part => PLAIN_WORD.test(part))
// A run of plain words that a key starts in: a folder's path, then a key whose first piece is a plain word (a/b/Ab/...). The search for
// runs has passed the key's start by then, so each / in the run is tried.
const holdsKey = (plain: string, from: number, run: string) =>
  [...run.matchAll(/\//g)].some(({ index }) => {
    const [key] = KEY_AT_START.exec(plain.slice(from + index + 1, from + index + 42)) ?? []

    return key !== undefined && !isPlainRun(key)
  })
// A word that starts as a sed or perl s command: an optional attached -e, an address or two (3, $, 1~2, /re/ or \%re% with
// the I and M flags, ,+N), ! and {, then s and its delimiter. Anchored, so each word is read once and a path with /src or
// .ssh in it is not a script.
const sedAddress = (n: number) =>
  String.raw`(?:\d+(?:~\d+)?|\$|(?:\/(?:[^/\\]|\\.)*\/|\\(?<q${n}>[^\\])(?:(?!\k<q${n}>)[^\\]|\\.)*\k<q${n}>)[IM]{0,2})`
const SED_HEAD = new RegExp(String.raw`^(?:-[A-Za-z]*e)?(?:${sedAddress(1)}(?:,(?:${sedAddress(2)}|[+~]\d+))?!*)?\{?s(?<d>[^\\])`)
// The parts of a word's s command, split at its delimiter. An escaped delimiter stays in its part and any other \ is dropped,
// so a value glued to its delimiters (sQxQ<value>Q) or written with escapes reads as one run.
const sedParts = (word: string) => {
  const head = SED_HEAD.exec(word)
  const d = head?.groups?.d

  return head && d
    ? word.slice(head[0].length).replace(/\\(.)/g, (_, c: string) => (c === d ? '\0' : c)).split(d).map(part => part.replaceAll('\0', d))
    : []
}
// In an s command the value may touch its delimiter on both sides, so in its parts any 40 characters that mix upper case,
// lower case and digits count, with no border.
const GLUED_SECRET = new RegExp(SECRET_BODY)
const bareSecret = (command: string) =>
  command.split(/[\s"'`=,;()<>]+/).some(word => {
    // A word shorter than a key cannot hold one, whatever is cut from it.
    if (word.length < 40) {
      return false
    }

    if (sedParts(word).some(part => GLUED_SECRET.test(part))) {
      return true
    }

    // Outside a Windows path a \ is a shell escape or a line continuation, so the shell writes the word without it: a key
    // split by escapes (Ab3d\Ef...) or ended by one is read whole, with no path exemption.
    if (!WINDOWS_PATH.test(word) && word.includes('\\') && new RegExp(BARE_SECRET.source).test(word.replace(/\\/g, ''))) {
      return true
    }

    // A / escaped for sed's delimiter (s/X/ab\/cd/) is still part of the value; the escape keeps the word from being a path.
    // A $VAR or ${...} may expand to nothing, so it is not a character after the run.
    // Past the last } no ${ closes, so none is looked for there: a long run of open ones stays linear.
    const closed = word.lastIndexOf('}') + 1
    const plain = (word.slice(0, closed).replace(/\$(?:\{[^}]*\}|\w+)/g, '') + word.slice(closed).replace(/\$\w+/g, '')).replace(/\\(?=\/)/g, '')
    const runs = [...plain.matchAll(BARE_SECRET)]
    const isPath = runs.length > 0 && PATH_WORD.test(word)
    // Where the word's trailing key characters start: a run that reaches them has no non-key character after it. Found once
    // per word, so a long word with many runs stays linear.
    let tail = plain.length

    while (tail > 0 && KEY_CHAR.test(plain[tail - 1] ?? '')) {
      tail--
    }

    return runs.some(({ 0: run, index }) => run.split('/').length <= 3 || !isPath || ((index ?? 0) + run.length >= tail && !plain.endsWith('/') && (!isPlainRun(run) || holdsKey(plain, index ?? 0, run))))
  })
// A run that may be base64, wherever it starts (a Kubernetes Secret's data:, a block scalar, a list item, a data: URI, a
// base64decode() argument, a bare tool field), decoded whole and read again.
const BASE64_VALUE = /(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,})={0,2}/g
// What stands between two lines of an encoded file: a line break as itself or as \n in a string, and the marks around it (a quoted
// mail's >, a list's "," or a string's " + "). A + counts only after another mark, since a line may end in one.
// shortcut: lines of under 16 characters are not joined, lower the number if a tool that wraps so short turns up.
const BASE64_WRAP = /(?<=[A-Za-z0-9+/]{16})(?:\\[nrt]|[^A-Za-z0-9+/=])(?:\\[nrt]|[^A-Za-z0-9+/=]|\+(?=[\s"'\x60])){0,39}(?=[A-Za-z0-9+/])/g
// isNamed: the text around the value names the secret key, so one encoded alone (a Kubernetes Secret's data:) counts too.
const decodedSecret = (text: string, isNamed = SECRET_NAMED.test(text)) => {
  const joined = text.replace(BASE64_WRAP, '')
  const values = (from: string) => [...from.matchAll(BASE64_VALUE)].map(match => match[1] ?? '')

  // A word joined before the first line shifts the rest, so what was joined is read from each of its first four characters.
  for (const value of [...values(text), ...(joined === text ? [] : values(joined).flatMap(one => [0, 1, 2, 3].map(from => one.slice(from))))]) {
    let decoded: string

    try {
      decoded = atob(value.length % 4 === 1 ? value.slice(0, -1) : value)
    } catch {
      continue
    }

    const secret = secretIn(decoded) ?? (isNamed && bareSecret(decoded) ? AWS_KEY : undefined)

    if (secret !== undefined) {
      return secret
    }
  }

  return undefined
}
// Text written to a file or sent to a tool: a secret key whose value sits apart from its name (a Kubernetes env's name: and
// value:, AWS_SECRET_ACCESS_KEY_PROD=) is read as the shell's is, a base64 value is decoded, and so is each escape of the
// file's or the URL's format (\x41, its \u and octal forms, %41).
const secretInText = (text: string, isNamed = SECRET_NAMED.test(text)) =>
  secretIn(text) ?? (isNamed && bareSecret(text) ? AWS_KEY : decodedSecret(text, isNamed) ?? secretIn(decodeEscapes(text)))
// Any prefix, either slash: C:\repo\.github\workflows\ci.yaml too. A composite action's action.yml is read the same way,
// wherever it sits.
const WORKFLOW = /(^|[\\/])(?:\.github[\\/]workflows[\\/][^\\/]+|action)\.ya?ml(::\$DATA)?[. ]*$/i
// The tools that hand a command line to a shell, and the parts of one that write a file. 2>&1 and >&- are not redirections;
// >&file, >&2file and >&2,file (bash reads a word that is not a number as a file), =>file, ->file (- is its own word) and >=file (the file =file) are. tee counts as a word of its own, by any path or
// after any wrapper (/usr/bin/tee, command tee, stdbuf -oL tee), not in a filename like tee.log; Tee-Object too.
// aws configure set, npm config set and npm set write a credentials file with no redirection. So do New-Item -Value, Export-Csv,
// the aliases sc, ac and ni where a command starts (or after $x =), dd of=, a call to a write or append method:
// [IO.File]::WriteAllText(, open().write(, fs.writeFileSync(, Ruby's File.write 'f', PHP's file_put_contents( and fwrite(,
// Node's fs.createWriteStream(, and a file opened to write (print(..., file=open('f', 'w')), its path a call too:
// open(os.path.join(os.getcwd(), 'b'), 'w')). Set-Item and si count unless the path is
// one of PowerShell's session drives (Env:, Variable:, Function:, Alias:), which are not files.
// shortcut: Set-Item Env:X,file -Value KEY passes; the FileSystem provider does not support Set-Item, so it writes nothing.
// shortcut: the word tee anywhere counts, so a command that names a key and the word tee is denied though it writes nothing.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
// Tools that neither write nor send their text: a search for a leaked key (Grep) passes. Edit, Write and NotebookEdit have
// their own check, which lets an Edit remove a key.
const LOCAL_TOOLS = ['Edit', 'Write', 'NotebookEdit', 'Read', 'Grep', 'Glob', 'LS', 'NotebookRead', 'TodoWrite', 'AskUserQuestion', 'ExitPlanMode']
// tee.exe is tee on Windows. npm takes c and conf for config, and options before set. A PowerShell command starts after |, ;,
// &, (, {, =, a line break or lone CR, or the dot that invokes it (. ac f x). epcsv is Export-Csv's alias. cp -t DIR /dev/stdin
// copies stdin into DIR (up to 8 words before it, so a run of cp words stays linear).
const WRITES =
  />>?(?!&(?:\d+-?|-)(?:$|[\s;|&)<>"'\x60]))|(?<![\w.-])tee(?:\.exe)?(?![\w.\\/-])|<<|\b(?:Set-Content|Add-Content|Out-File|New-Item|Tee-Object|Export-(?:Csv|Clixml)|epcsv)\b|(?:(?:^|[|;&({=.])\s*|[\n\r][^\S\n\r]*)(?:sc|ac|ni)\s|\bof=|(?:\.|::)(?:write|append|createWriteStream)\w*\s*[('"]|\b(?:file_put_contents|fwrite|fputs)\s*\(|\b(?:config(?:ure)?|p?npm\s+(?:c|conf))\s+(?:-\S+(?:\s+[^-\s]\S*)?\s+)*set\b|\bp?npm\s+set\b|(?:\bSet-Item|(?:^|[|;&({\n\r=.])\s*si)(?!\s+(?:-(?:Literal)?Path[\s:]+)?["']?(?:env|variable|function|alias):)\s|(?:\.open\s*\(|\bopen\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?,)\s*(?:mode\s*=\s*)?[\\\x60]*["'](?=[rbt]*[wax+])[rwabxt+]{1,4}[\\\x60]*["']|\bcp\s+(?:[^\s;|&]+\s+){0,8}?["']?\/(?:dev\/(?:stdin|fd\/0)|proc\/self\/fd\/0)(?![\w/])|\bgh\s/i
// sed -i and perl -pi edit a file in place, and git config writes one. A commit or tag message goes to the remote on push. Each
// is two words anywhere in the command, read apart. (gh is in WRITES: its api, gist, release and comment forms post at once.)
// GNU sed takes any prefix of --in-place (--i, --in, --in-pl=.bak). ruby -i, yq -i (its long form is --inplace) and gawk -i inplace
// edit in place too. git remote add or set-url, git clone and git submodule add keep the URL, and a token in it, in
// .git/config or .gitmodules (git ls-remote does not).
// shortcut: no shell parser here, so grep -i KEY f | sed 1q is denied too; upgrade to shell.ts if that matters.
const WRITE_PAIRS = [
  [/\b(?:g?sed|perl|ruby|yq|g?awk)\b/i, /\s-[a-z0-9]*i|--i(?:n(?:-(?:p(?:l(?:a(?:ce?)?)?)?)?)?)?(?![\w-])|--inplace\b/i],
  [/\bgit\b/i, /\b(?:config|commit|tag)\b|(?<![\w-])(?:remote|clone|submodule)(?![\w-])/i],
] as const
// A Terraform file a shell command names: a whole word (after a space, quote, = or shell operator) ending .tf, .tofu, .hcl or
// .tfvars (.json too). Each word is scanned once from its start, so a long run with no space stays linear. A glob is not a file.
const TF_FILE = /(?<![^\s"'`|;&<>()=,])[^\s"'`|;&<>()=,*?]*\.(?:tf|tofu|hcl|tfvars)(?:\.json)?(?![^\s"'`|;&<>()=,])/gi
const TF_NAME = new RegExp(TF_FILE.source, 'i')
// A command that writes its own text to a .tf file: a redirect or dd of= to one, or a part (between |, ;, & and line breaks)
// led by tee or a PowerShell write cmdlet (or its alias), or calling .NET WriteAllText( or AppendAllText(, that names one.
// grep 'arn:aws:' scripts/iam.tf is neither.
const TF_TARGET = new RegExp(String.raw`(?:(?<!-)>>?|\bof=)\s*["']?${TF_FILE.source}`, 'i')
const WRITER_HEAD = /^\s*(?:sudo(?:\s+-\S+)*\s+)?(?:tee|Set-Content|Add-Content|Out-File|New-Item|sc|ac|ni)\s|::(?:Write|Append)All\w*\s*\(/i
const writesTerraform = (command: string) =>
  TF_TARGET.test(command) || command.split(/[|;&\n]/).some(part => WRITER_HEAD.test(part) && TF_NAME.test(part))
// The shell or PowerShell drops quotes and a \ or ` before a letter or dash before it runs a word, so t''ee, sed "-i", sed \-i, aws configure
// 'set', [IO.File]::'WriteAllText', Set-`Content, Out`-File and a word split by a line continuation are read without them too.
const writes = (command: string) =>
  [command, command.replace(/\\\r?\n|\\(?=[A-Za-z0-9_-])|\x60(?=[A-Za-z0-9-])|["']/g, '')].some(
    text => WRITES.test(text) || WRITE_PAIRS.some(([tool, flag]) => tool.test(text) && flag.test(text)),
  )
// IPv6's /0 in any spelling: ::/0, ::0/0, 0::/0, 0:0:0:0:0:0:0:0/0.
// Read from a run's start only, so a long run of 0: is scanned once.
const WORLD = /0\.0\.0\.0\/0|(?<![\w:.])(?=[0:]{0,64}:)[0:]+\/0(?!\d)/
const MANAGEMENT_PORTS = [22, 3389]

const port = (body: string, name: string) =>
  Number(new RegExp(`\\b${name}\\s*=\\s*"?(-?\\d+)`).exec(body)?.[1] ?? Number.NaN)

type Block = { start: number; open: number; close: number; kids: Block[] }

// Every { paired with its }, by the place of its {, in one pass: where its head starts (after the line break or brace before
// it) and the blocks directly inside it. A block the text cuts off is left out.
const blocksIn = (text: string) => {
  const closed = new Map<number, Block>()
  const stack: Block[] = []
  let start = 0

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]

    if (char === '{') {
      stack.push({ start, open: i, close: -1, kids: [] })
    } else if (char === '}') {
      const block = stack.pop()

      if (block !== undefined) {
        block.close = i
        closed.set(block.open, block)
        stack[stack.length - 1]?.kids.push(block)
      }
    }

    if (char === '{' || char === '}' || char === '\n') {
      start = i + 1
    }
  }

  return closed
}

// A block's text at its own level, each nested block cut down to filler.
const ownText = (text: string, block: Block, filler: string) => {
  let body = ''
  let from = block.open + 1

  for (const kid of block.kids) {
    body += text.slice(from, kid.open) + filler
    from = kid.close + 1
  }

  return body + text.slice(from, block.close)
}

// Each block whose header matches, with its nested blocks and maps emptied so a setting is read at the block's own level; a block the text cuts off is skipped.
const blocksOf = (text: string, header: RegExp) => {
  const closed = blocksIn(text)

  return [...text.matchAll(new RegExp(`${header.source}\\s*\\{`, 'g'))].flatMap(match => {
    const block = closed.get((match.index ?? 0) + match[0].length - 1)

    return block === undefined ? [] : [{ match, body: ownText(text, block, '{}'), whole: text.slice(block.open + 1, block.close) }]
  })
}

const bodiesOf = (text: string, header: RegExp) => blocksOf(text, header).map(({ body }) => body)

// Each quoted string swapped for what `to` gives; one the text cuts off stays. The optional closing quote keeps the scan
// linear: a failed match would otherwise start again at every quote after it.
const eachString = (text: string, to: (quoted: string) => string) =>
  text.replace(/"(?:\\.|[^"\\])*("?)/g, (quoted: string, end: string) => (end === '' ? quoted : to(quoted)))

// Each HCL heredoc body (<<TAG or <<-TAG ending a line after =, (, [ or ,) as spaces, so a description that reads like a
// setting is not one; offsets and line breaks hold. A shell heredoc (cat > f <<'EOF') is not one. One never closed runs to the end.
const blankHeredocs = (text: string) => {
  let tag: string | undefined

  return text
    .split('\n')
    .map(line => {
      if (tag === undefined) {
        tag = /[=(,[]\s*<<-?([A-Za-z_]\w*)\s*$/.exec(line)?.[1]

        return line
      }

      if (line.trim() === tag) {
        tag = undefined

        return line
      }

      return ' '.repeat(line.length)
    })
    .join('\n')
}

// The text without each span from a match of open to the next close; a span never closed stays. Linear, where a regex
// from open to close starts over at every open. Both are found in `search`, a copy of the same length (strings blanked).
const cut = (text: string, open: RegExp, close: string, search = text) => {
  let out = ''
  let from = 0

  for (;;) {
    open.lastIndex = from

    const match = open.exec(search)
    const end = match === null ? -1 : search.indexOf(close, match.index + match[0].length)

    if (match === null || end === -1) {
      return out + text.slice(from)
    }

    out += text.slice(from, match.index)
    from = end + close.length
  }
}

// What the HCL rules and their .tf.json forms report.
const NO_ROTATION = 'creates a KMS key without enable_key_rotation = true'
const NO_WINDOW = 'creates a KMS key without a deletion_window_in_days of 7 to 30'
const NO_FIPS = 'configures a GovCloud provider without use_fips_endpoint = true'
const NO_FIPS_BACKEND = 'configures a GovCloud S3 backend without use_fips_endpoint = true'
const notSensitive = (kind: string, name: string) => `declares ${kind} "${name}" without sensitive = true`
const literalDefault = (name: string) =>
  `gives variable "${name}" a literal default; pass it in from a secret store or TF_VAR_${name}`
const WILD_PRINCIPAL = 'grants a policy to Principal "*" with no condition; name the principals or add a Condition (aws:PrincipalOrgID, aws:SourceArn)'
const openPorts = (open: number[]) => `opens port ${open.join(' and ')} to 0.0.0.0/0; restrict the source CIDR`

// The NIST rules for KMS keys, GovCloud providers and secret variables and outputs, read from whole blocks. Each takes the
// text with the braces inside strings gone: a brace in "closing }" is text, not a block.
const kmsFindings = (text: string): string[] => {
  const found: string[] = []

  // Terraform reads a label without its quotes too: resource aws_kms_key logs {.
  for (const body of bodiesOf(text, /resource\s+"?aws_kms_key"?\s+"?[\w-]*"?/)) {
    // Preserve offsets so quoted setting values can be read after locating real assignments.
    const settings = eachString(body, quoted => ' '.repeat(quoted.length))
    const specAt = settings.search(/\b(customer_master_key_spec|key_spec)\s*=/)
    const windowAt = settings.search(/\bdeletion_window_in_days\s*=/)
    const spec = specAt < 0 ? 'SYMMETRIC_DEFAULT' : /^(customer_master_key_spec|key_spec)\s*=\s*"([^"]*)"/.exec(body.slice(specAt))?.[2] ?? 'SYMMETRIC_DEFAULT'
    const window = windowAt < 0 ? null : /^deletion_window_in_days\s*=\s*"?(-?\d+(?![\w.]))?/.exec(body.slice(windowAt))

    const rotationAt = settings.search(/\benable_key_rotation\s*=/)

    // Only symmetric encryption keys rotate. Terraform reads "true" as true.
    if (spec === 'SYMMETRIC_DEFAULT' && (rotationAt < 0 || !/^enable_key_rotation\s*=\s*(?:true|"true")[ \t]*(?:\r?\n|,|}|$)/.test(body.slice(rotationAt)))) {
      found.push(NO_ROTATION)
    }

    // A window from a variable passes: its value is not in the text.
    const days = window?.[1] === undefined ? undefined : Number(window[1])

    if (window === null || (days !== undefined && (days < 7 || days > 30))) {
      found.push(NO_WINDOW)
    }
  }

  return found
}

// A string that says use_fips_endpoint = true is not the setting.
const noFips = (body: string) =>
  /\bregion\s*=\s*"us-gov-/.test(body) &&
  !/\buse_fips_endpoint\s*=\s*(?:true\b|"true")/.test(eachString(body, quoted => (quoted === '"true"' ? quoted : '""')))
// An S3 backend in GovCloud sends state to S3, STS and DynamoDB, so it needs FIPS endpoints too; so does a terraform_remote_state
// read from one (its settings sit in its config map).
// shortcut: a partial backend config (backend.hcl, *.tfbackend for -backend-config) is not read; use_fips_endpoint may sit in
// the backend block in another file, so a warning there could be wrong. Upgrade if partial configs become common here.
const providerFindings = (text: string): string[] => [
  ...(bodiesOf(text, /provider\s+"?aws"?/).some(noFips) ? [NO_FIPS] : []),
  ...(bodiesOf(text, /backend\s+"?s3"?/).some(noFips) ||
  blocksOf(text, /data\s+"?terraform_remote_state"?\s+"?[\w-]*"?/).some(({ body, whole }) => /\bbackend\s*=\s*"s3"/.test(body) && noFips(whole))
    ? [NO_FIPS_BACKEND]
    : []),
]

// A name that holds a secret; one ending in what only describes it (secret_arn, password_length, token_ttl, api_key_source)
// does not, nor does a switch (type = bool, default = true).
const isSecretName = (name: string) =>
  /secret|password|passwd|passphrase|token|private_key|access_key|api[_-]?key|creds|credentials|[_-](?:pat|pwd|pass)(?:$|[_-])/i.test(name) &&
  !/_(arn|ids?|names?|length|ttl|path|files?|source|types?|required|version|policy|enabled|count|days)$/i.test(name)

const secretNameFindings = (text: string): string[] => {
  const found: string[] = []

  for (const { match, body } of blocksOf(text, /\b(variable|output)\s+"?([\w-]+)"?/)) {
    const [, kind = '', name = ''] = match

    if (!isSecretName(name) || /\btype\s*=\s*bool\b|\bdefault\s*=\s*(?:true|false)\b/.test(body)) {
      continue
    }

    // A description that says "sensitive = true" is not the setting.
    if (!/\bsensitive\s*=\s*true\b/.test(eachString(body, () => '""'))) {
      found.push(notSensitive(kind, name))
    }

    if (kind === 'variable' && /\bdefault\s*=\s*(?:"[^"\n]+"|<<)/.test(body)) {
      found.push(literalDefault(name))
    }
  }

  return found
}

// The values a trust's conditions give a :sub or :aud key, in a jsonencode map, heredoc JSON or aws_iam_policy_document
// condition blocks. A key is read as :sub or :aud alone, since an interpolated host ("${local.gh}:sub") is stripped before
// this runs.
// shortcut: only the first 2000 characters of a list are read, which keeps the scan linear; a longer list's tail is missed.
const conditionValues = (text: string, key: 'sub' | 'aud') =>
  [
    ...[...text.matchAll(new RegExp(`:${key}"\\s*[=:]\\s*(\\[[^\\]]{0,2000}\\]|"[^"]*")`, 'g'))].map(([, value = '']) => value),
    ...bodiesOf(text, /\bcondition/)
      .filter(body => new RegExp(`\\bvariable\\s*=\\s*"[^"]*:${key}"`).test(body))
      .map(body => /\bvalues\s*=\s*(\[[^\]]{0,2000}\])/.exec(body)?.[1] ?? ''),
  ].flatMap(value => [...value.matchAll(/"([^"]*)"/g)].map(([, one = '']) => one))

// An OIDC role trust: GitHub's by its host or its provider's name, any other by a reference to its provider.
const oidcFindings = (text: string, isGithub: boolean): string[] => {
  const found: string[] = []
  const subs = conditionValues(text, 'sub')
  // A wildcard audience checks nothing, so it counts as none.
  const hasAud = /:aud"/.test(text) && !conditionValues(text, 'aud').some(aud => aud.includes('*'))

  if (!isGithub) {
    // A * before the sub's last : (system:serviceaccount:*:*) lets any namespace or workload in, as a bare * does.
    return [
      ...(/:sub"/.test(text) && !subs.some(sub => /^[*?]+$|[*?][^:]*:/.test(sub))
        ? []
        : ['trusts an OIDC provider without a :sub condition, so any identity it issues can assume the role; pin :sub to the workload']),
      ...(hasAud ? [] : ['trusts an OIDC provider without a :aud condition; require the audience the role expects']),
    ]
  }

  // *, repo:*, repo:org/* and repo:org/prefix-*: a * or ? before the repo's own qualifier lets other repositories in. So does one
  // in the claim's name (*:ref:refs/heads/main, repo*), that opens its value (repository_owner:*), or in the owner or repository of
  // another claim (repository_owner:acme*, job_workflow_ref:acme*/ci/x.yml).
  const wild = subs.filter(sub => /^[^:]*[*?]|^[^:]+:[*?]|(?:^|:)(?:repo(?:sitory\w*)?:[^:]*|(?:job_)?workflow_ref:[^/:]*(?:\/[^/:]*)?)[*?]/.test(sub))

  if (!/:sub"/.test(text)) {
    found.push('trusts GitHub Actions OIDC without a :sub condition, so any repository can assume it; pin it to repo:<org>/<repo>:...')
  }

  if (wild.length > 0) {
    // The count, never the values: a finding goes into the context, and a value may hold a secret.
    found.push(`trusts GitHub Actions OIDC for a wildcard repository (${wild.length} :sub value${wild.length === 1 ? '' : 's'}); name the repo in :sub`)
  }

  if (!hasAud) {
    found.push('trusts GitHub Actions OIDC without a :aud condition; require sts.amazonaws.com')
  }

  return found
}

// HCL with or without quoted labels, and .tf.json's "aws_iam_access_key": { key.
const RISKY_RESOURCES = [
  ['aws_iam_access_key', 'creates a static IAM access key (aws_iam_access_key); use an IAM role, or OIDC from CI'],
  ['aws_iam_user_login_profile', 'gives an IAM user a console password (aws_iam_user_login_profile); use IAM Identity Center or a role'],
  ['google_service_account_key', 'creates a long-lived Google service account key (google_service_account_key); use workload identity federation'],
  ['azuread_application_password', 'creates a long-lived Azure application client secret (azuread_application_password); use a federated identity credential'],
  ['azuread_service_principal_password', 'creates a long-lived Azure service principal secret (azuread_service_principal_password); use a federated identity credential'],
] as const

// The value of each Action key: one string, or a list up to its ], so the "*" of a Resource on the same line is not read as
// the action; NotAction and not_actions are other keys. A quote may be escaped, as in a policy string inside .tf.json.
// shortcut: Effect is not read, so a Deny of "*" is flagged too; upgrade to checkov for per-statement reads.
// shortcut: only the first 400 characters of a list are read, which keeps the scan linear; a longer list's tail is missed.
const ACTION_VALUES = /\bactions?\\?"?\s*[=:]\s*(\[[^\]{}]{0,400}|\\?"[^"\\\n]{0,40}\\?")/gi

// A workflow that hands the job a stored key; full-line comments are skipped. A key next to role-to-assume is still a static key,
// while one from an earlier step's, job's or env output is a temporary credential.
// A ${{ }} expression that reads a stored secret anywhere in it (env.X || secrets.Y, (secrets.Y), format('{0}', secrets.Y)),
// and one that reads only an earlier step's, job's or env output.
const FROM_SECRETS = String.raw`["']?\$\{\{(?:(?!\}\})[^\n]){0,300}?\bsecrets\s*[.[]`
const FROM_OUTPUT = String.raw`["']?\$\{\{\s*(?:steps|needs|env)\.(?:(?!\}\}|secrets)[^\n])*\}\}`
const STATIC_AWS = 'passes a static AWS key to the job; use aws-actions/configure-aws-credentials with role-to-assume and permissions: id-token: write'
const STATIC_CLOUD =
  'passes a static Azure or Google credential to the job; use workload identity federation (id-token: write, with azure/login client-id, tenant-id and subscription-id, or google-github-actions/auth with workload_identity_provider)'
// An action's input names are read in any case (the runner upper-cases them); env names are case-sensitive.
const WORKFLOW_RULES = [
  [
    // An output a workflow or action declares under the input's name (the bare key, then value: from anything but secrets) is
    // not a key handed to the job.
    new RegExp(
      String.raw`\baws-(?:access-key-id|secret-access-key)["']?\s*:(?!\s*${FROM_OUTPUT})(?![^\S\n]*\n(?:\s+description\s*:[^\n]*\n)?\s+value\s*:(?!\s*${FROM_SECRETS}))`,
      'i',
    ),
    STATIC_AWS,
  ],
  [
    // The env name set in env: (the value may sit under a block scalar, >- or |) or in a run: step (export NAME=, NAME= into
    // $GITHUB_ENV), and aws configure set with a stored key.
    new RegExp(
      String.raw`\bAWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)["']?\s*[:=]\s*(?:[>|][-+\d]*\s*)?${FROM_SECRETS}|\bconfigure\s+set\s+(?:[\w.-]+\.)?aws_(?:access_key_id|secret_access_key)\s+${FROM_SECRETS}`,
    ),
    STATIC_AWS,
  ],
  [
    // The env names (the Terraform azurerm and google providers' too), then google-github-actions/auth's credentials_json and
    // azure/login's creds, each only when it comes from secrets. The key may be quoted, and the value may sit under a block
    // scalar (>- or |).
    new RegExp(
      String.raw`(?<![\w-])(?:AZURE_CLIENT_SECRET|ARM_CLIENT_SECRET|ARM_CLIENT_CERTIFICATE_PASSWORD|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS_JSON|GOOGLE_CLOUD_KEYFILE_JSON)["']?\s*:\s*(?:[>|][-+]?\s*)?${FROM_SECRETS}`,
    ),
    STATIC_CLOUD,
  ],
  [new RegExp(String.raw`(?<![\w-])(?:credentials_json|creds)["']?\s*:\s*(?:[>|][-+]?\s*)?${FROM_SECRETS}`, 'i'), STATIC_CLOUD],
] as const

// Each line without its comment: a mark at the line's start or after a space, and not inside a string ("DB #1" is a value).
// A string the line cuts off runs to the line's end.
const comment = (marks: string) => new RegExp(String.raw`("(?:\\.|[^"\\])*"?)|(?:^|\s)(?:${marks})[^]*`, 'g')
const HCL_COMMENT = comment('#|//')
const YAML_COMMENT = comment('#')
const uncomment = (text: string, pattern: RegExp) =>
  text
    .split('\n')
    .map(line => line.replace(pattern, (_all: string, quoted?: string) => quoted ?? ''))
    .join('\n')

const workflowFindings = (source: string): string[] => {
  // shortcut: only "double" quotes are read as strings; a # after a space inside 'single' quotes still cuts the line.
  const text = uncomment(source, YAML_COMMENT)

  return [...WORKFLOW_RULES.flatMap(([pattern, finding]) => (pattern.test(text) ? [finding] : [])), ...agentFindings(source)]
}

const UNREAD = 'could not be read in full by tf-lint, so some of its rules did not run; review it by hand'

const resourceFindings = (text: string): string[] =>
  RISKY_RESOURCES.flatMap(([type, finding]) =>
    new RegExp(`\\bresource\\s+"?${type}\\b|"${type}"\\s*:\\s*[\\[{]`).test(text) ? [finding] : [],
  )

// Only StringEquals and StringLike (IgnoreCase, IfExists, ForAllValues: and ForAnyValue:) pin a :sub or :aud; under any other
// operator (StringNotLike, Null) its key is renamed, so the trust is read as if it were not there. An operator map holds no
// braces, so each read is bounded.
const PINNING = /^(?:For(?:AllValues|AnyValue):)?String(?:Equals|Like)(?:IgnoreCase)?(?:IfExists)?$/
const OPERATOR = /^(?:For(?:AllValues|AnyValue):)?(?:String|Arn|Numeric|Date|Bool|Null|Binary|IpAddress|NotIpAddress)/
const unpin = (block: string) => block.replace(/:(sub|aud)"/g, ':not-$1"')
const unpinned = (text: string) =>
  text
    .replace(/(?<![\w:])((?:For(?:AllValues|AnyValue):)?[A-Z]\w*)"?\s*[=:]\s*\{[^{}]{0,2000}\}/g, (block: string, operator: string) =>
      OPERATOR.test(operator) && !PINNING.test(operator) ? unpin(block) : block,
    )
    .replace(/\bcondition\s*\{[^{}]{0,2000}\}/g, block => {
      const operator = /\btest\s*=\s*"([^"]*)"/.exec(block)?.[1]

      return operator !== undefined && !PINNING.test(operator) ? unpin(block) : block
    })

// The OIDC provider resource names the host too; only a role trust (Federated, AssumeRoleWithWebIdentity) needs the conditions.
// A trust may name the provider only by reference (aws_iam_openid_connect_provider.github.arn).
const oidcIn = (text: string): string[] => {
  // A :sub of repo:... is GitHub's, whatever the provider is called (an interpolated host is stripped before this runs).
  const isGithub =
    /token\.actions\.githubusercontent\.com|openid_connect_provider\.[\w-]*github/i.test(text) ||
    conditionValues(text, 'sub').some(sub => sub.startsWith('repo:'))

  return isGithub || /openid_connect_provider\.[\w-]+/.test(text) ? oidcFindings(text, isGithub) : []
}

// A condition the text does not spell out: a reference, a merge(), a for expression, a dynamic block, or a key that is a reference
// ((local.sub_key) = ..., variable = local.sub_key).
const UNREAD_CONDITION = /\b(?:Condition|String(?:Equals|Like)\w*)"?\s*[=:]\s*(?:(?![{\s])|\{\s*for\b)|\bdynamic\s+"?condition\b|[{,\n][^\S\n]*\([^()"\n]{1,200}\)\s*[=:](?!=)|\bvariable\s*=\s*(?!["\s])/
const trustFindings = (source: string): string[] => {
  if (!/AssumeRoleWithWebIdentity|Federated/.test(source)) {
    return []
  }

  const text = unpinned(source)
  // Each statement again on its own, so a role whose trust is pinned does not answer for another in the same file. Braces
  // inside strings become spaces. A description only talks about a trust.
  const plain = eachString(text, quoted => quoted.replace(/[{}]/g, ' ')).replace(/\bdescription"?\s*[=:]\s*"(?:[^"\\\n]|\\.)*"/gi, '')
  const closed = blocksIn(plain)
  const parents = new Map([...closed.values()].flatMap(block => block.kids.map(kid => [kid, block] as const)))
  const statements = new Set(
    innermost(plain, closed, [...plain.matchAll(/AssumeRoleWithWebIdentity|Federated/g)].map(match => match.index ?? 0)).flatMap(
      block => (block !== undefined && /\bprincipals?"?\s*[=:]?\s*$/i.test(plain.slice(block.start, block.open)) ? parents.get(block) : block) ?? [],
    ),
  )
  const alone = [...statements]
    .sort((a, b) => a.open - b.open)
    // One that holds another is not a statement: what is left does not overlap, so each character is read once more.
    .filter((block, i, all) => (all[i + 1]?.open ?? Infinity) > block.close)
    .map(block => plain.slice(block.open, block.close + 1))
    .filter(statement => !UNREAD_CONDITION.test(statement) && !/\beffect"?\s*[=:]\s*"Deny"/i.test(statement))
    .flatMap(oidcIn)

  // The whole text already counts every wildcard :sub in it.
  return [...oidcIn(text), ...alone.filter(one => !one.includes('wildcard repository'))]
}

// The innermost closed block around each offset (in ascending order), in one pass.
const innermost = (text: string, closed: Map<number, Block>, at: number[]) => {
  const around: (Block | undefined)[] = []
  const stack: number[] = []

  for (let i = 0; i < text.length && around.length < at.length; i += 1) {
    while (around.length < at.length && at[around.length] === i) {
      const open = stack[stack.length - 1]
      around.push(open === undefined ? undefined : closed.get(open))
    }

    if (text[i] === '{') {
      stack.push(i)
    } else if (text[i] === '}') {
      stack.pop()
    }
  }

  return around
}

// Each wildcard principal needs a condition in its own statement: the block around Principal = "*", or the block around the
// principal map or principals block that holds AWS = "*" or identifiers = ["*"]. A principal whose statement the text cuts
// off is read against a condition anywhere in the text.
// shortcut: a policy in an escaped JSON string (.tf.json) is not read; upgrade to checkov for those.
const principalFindings = (source: string): string[] => {
  // Braces inside strings become spaces, so offsets hold and no word is joined across a removed brace (Condi{tion}).
  const text = eachString(source, quoted => quoted.replace(/[{}]/g, ' '))
  // "*" anywhere in the list, not only first; a list is read to its first 400 characters, so the scan stays linear.
  const wild = [...text.matchAll(/\b(Principal|AWS)"?\s*[=:]\s*(?:\[[^\]]{0,400}?)?"\*"|\bidentifiers\s*=\s*\[[^\]]{0,400}?"\*"/g)]

  if (wild.length === 0) {
    return []
  }

  // A Condition key, bare or quoted ("Condition": in JSON); every other string is blanked, so its text never counts.
  const keys = eachString(text, quoted => (quoted === '"Condition"' ? quoted : `"${' '.repeat(quoted.length - 2)}"`))
  const conditions = [...keys.matchAll(/\bCondition"?\s*[=:]|\bcondition\s*\{/g)].map(match => match.index ?? 0)
  const closed = blocksIn(text)
  const parents = new Map([...closed.values()].flatMap(block => block.kids.map(kid => [kid, block] as const)))
  const around = innermost(text, closed, wild.map(match => match.index ?? 0))

  // Whether a condition starts inside the block: the first one after its { comes before its }.
  const hasCondition = (block: Block) => {
    let low = 0
    let high = conditions.length

    while (low < high) {
      const mid = (low + high) >> 1

      if ((conditions[mid] ?? 0) <= block.open) {
        low = mid + 1
      } else {
        high = mid
      }
    }

    return low < conditions.length && (conditions[low] ?? 0) < block.close
  }

  const bare = wild.some((match, i) => {
    const inner = around[i]
    const statement = inner === undefined || match[1] === 'Principal' ? inner : parents.get(inner)

    return statement === undefined ? conditions.length === 0 : !hasCondition(statement)
  })

  return bare ? [WILD_PRINCIPAL] : []
}

// A Lambda permission to principal "*" writes a resource-policy statement for everyone; source_arn, source_account and
// principal_org_id are its conditions.
const lambdaFindings = (text: string): string[] =>
  text.includes('aws_lambda_permission') &&
  bodiesOf(text, /resource\s+"?aws_lambda_permission"?\s+"?[\w-]*"?/).some(
    body => /\bprincipal\s*=\s*"\*"/.test(body) && !/\b(?:source_arn|source_account|principal_org_id)\s*=/.test(body),
  )
    ? [WILD_PRINCIPAL]
    : []

const policyFindings = (text: string): string[] => {
  const found: string[] = []
  const actions = [...text.matchAll(ACTION_VALUES)].map(([, value = '']) => value).join('\n')

  // "*:*" is every action of every service, as "*" is.
  if (/"\*(?::\*)?\\?"/.test(actions)) {
    found.push('grants every action (Action "*") in a policy; name the actions the identity needs')
  }

  if (/"(?:iam|sts):\*\\?"/i.test(actions)) {
    found.push('grants all IAM or STS actions (iam:* or sts:*); name the actions it needs')
  }

  if (/arn:aws(-[a-z-]+)?:/.test(text)) {
    found.push(
      'hardcodes a partition in an ARN; use arn:${data.aws_partition.current.partition}:...',
    )
  }

  return found
}

// S3 and EBS with the AWS-managed key (an alias or its ARN), a public access block setting turned off, and a public canned ACL.
// Every string but those names and values is blanked, so a description that quotes them does not count.
// shortcut: sse_algorithm = "aws:kms" with no key id uses the managed key too and is not read; nor are missing versioning,
// access logging or a TLS-only bucket policy, which span resources; checkov covers those.
// The managed alias counts only as a key setting's value (kms_key_id, kms_master_key_id, kms_key_arn, encryption_key, the
// name of a data aws_kms_alias): a policy that denies its use names it in a condition's values.
const S3_WORDS = /^"(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets|acl|false|public-read|public-read-write|authenticated-read|[\w-]*(?:kms[\w-]*|key_id|key_arn|encryption_key)|name)"$/
const KEY_SETTING = /(?:kms[\w-]*|key_id|key_arn|encryption_key|(?<![\w-])name)"?\s*[=:]\s*$/
// A public access block with a setting left out: Terraform sets it false. shortcut: HCL only; a .tf.json block is not read for this.
const PAB_HEAD = /\bresource\s+"?aws_s3_(?:bucket|account)_public_access_block"?\s+"?[\w-]*"?\s*\{/g
const unsetBlocks = (text: string) => {
  const closed = blocksIn(text)

  return [...text.matchAll(PAB_HEAD)].some(({ index = 0, 0: head }) => {
    const block = closed.get(index + head.length - 1)
    // Names inside strings are not settings, and null leaves a setting unset.
    const body = block === undefined ? '' : eachString(text.slice(block.open, block.close + 1), () => '""')

    return block !== undefined && ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets'].some(name => !new RegExp(String.raw`\b${name}\s*=\s*(?!null\b)\S`).test(body))
  })
}
const storageFindings = (text: string): string[] => {
  const keys = eachString(text, quoted => (S3_WORDS.test(quoted) ? quoted : /[":]alias\/aws\/(?:s3|ebs)"$/.test(quoted) ? '"alias/aws/s3"' : '""'))
  // Each alias read with the 100 characters before it, so the scan stays linear.
  const isManaged = [...keys.matchAll(/"alias\/aws\/s3"/g)].some(({ index = 0 }) => KEY_SETTING.test(keys.slice(Math.max(0, index - 100), index)))

  return [
    ...(isManaged ? ['uses the AWS-managed key alias/aws/s3 or alias/aws/ebs; use a customer-managed KMS key with rotation'] : []),
    ...(/\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)"?\s*[=:]\s*(?:"?false\b|!|true\s*&&)/.test(keys)
      ? ['turns off an S3 public access block setting; keep all four true']
      : []),
    ...(unsetBlocks(text) ? ['leaves an S3 public access block setting unset, which is false; set all four true'] : []),
    ...(/\bacl"?\s*[=:]\s*"(?:public-read(?:-write)?|authenticated-read)"/.test(keys) ? ['gives an S3 bucket a public canned ACL; keep it private'] : []),
    ...(/\buri"?\s*[=:]\s*"https?:\/\/acs\.amazonaws\.com\/groups\/global\/(?:AllUsers|AuthenticatedUsers)"/.test(text)
      ? ['grants S3 access to AllUsers or AuthenticatedUsers; keep it private']
      : []),
  ]
}

const portFindings = (text: string): string[] => {
  const found: string[] = []
  // A tags map is not a block: dropped, it leaves the resource body innermost. Other maps may hold rules (locals), so they stay.
  const rest = text.replace(/\b(tags|tags_all)\s*=\s*\{[^{}]*\}/g, '$1 = null')
  // Every block at its own level, the blocks inside it cut out: a rule resource with a lifecycle block is read too.
  const closed = [...blocksIn(rest).values()]
  const parents = new Map(closed.flatMap(block => block.kids.map(kid => [kid, block] as const)))
  const headOf = (block: Block) => rest.slice(block.start, block.open)
  // An element of an attribute list (egress = [{ ... }, { ... }]) has no head of its own: it takes the list's name, from the
  // text between it and the block before it. Each gap is read once.
  const listOf = new Map<Block, string>()

  for (const parent of closed) {
    let list = ''
    let from = parent.open + 1

    for (const kid of parent.kids) {
      const gap = rest.slice(from, kid.open)
      list = /^[\s,]*$/.test(gap) ? list : (/\b(ingress|egress)\s*=\s*\[\s*$/.exec(gap)?.[1] ?? '')
      listOf.set(kid, list)
      from = kid.close + 1
    }
  }

  const blocks = closed.map(block => {
    const head = headOf(block)
    const parent = parents.get(block)
    // The numbers of a dynamic block's for_each list (for_each = [22, 3389]), which its content's ports can be (ingress.value).
    const forEach = (one: Block) => /\bfor_each\s*=\s*(?:toset\(\s*)?\[([^\]]{0,400})\]/.exec(ownText(rest, one, ''))?.[1]
    const listed = forEach(block) ?? (parent === undefined ? undefined : forEach(parent)) ?? ''

    // The content of dynamic "egress" is an egress block: it is read under its parent's head.
    return {
      head: parent !== undefined && /^\s*content\s*$/.test(head) && /^\s*dynamic\s/.test(headOf(parent)) ? headOf(parent) : head,
      list: listOf.get(block) ?? '',
      body: ownText(rest, block, ''),
      ports: [...listed.matchAll(/(?<![\w.])\d+(?![\w.])/g)].map(Number),
    }
  })

  for (const { head, list, body, ports } of blocks.length > 0 ? blocks : [{ head: '', list: '', body: text, ports: [] }]) {
    if (!WORLD.test(body)) {
      continue
    }

    // A rule's direction is its type (the block's keyword, or a resource's type label) or type = "egress", never its name:
    // aws_vpc_security_group_ingress_rule "egress_proxy" is an ingress rule.
    const kind = /^\s*(?:(?:resource|data|dynamic)\s+)?"?([\w-]+)/.exec(head)?.[1] ?? list
    // A network ACL rule says egress = true, and one that denies closes the port; in a description those words are text.
    const values = eachString(body, quoted => (quoted === '"deny"' || quoted === '"egress"' ? quoted : '""'))
    const isExempt =
      /egress/.test(kind) ||
      /type\s*=\s*"egress"/.test(values) ||
      /(?<![\w-])egress\s*=\s*true\b/.test(values) ||
      /(?<![\w-])(?:rule_)?action\s*=\s*"deny"/.test(values)
    const from = port(body, 'from_port')
    const to = port(body, 'to_port')
    // Protocol -1 is every port, whatever from_port and to_port say.
    const isEveryPort = /protocol\s*=\s*"?(-1|all)\b/i.test(body)
    // A port that is no number (ingress.value) is each of for_each's numbers.
    const listed = Number.isNaN(from) && Number.isNaN(to) ? ports : []
    const open = MANAGEMENT_PORTS.filter(one => isEveryPort || (from <= one && one <= to) || listed.includes(one))

    if (!isExempt && open.length > 0) {
      found.push(openPorts(open))
    }
  }

  return found
}

type Body = Record<string, unknown>

// Terraform's JSON syntax: a block is one object or a list of them, at any level.
const each = (value: unknown): Body[] =>
  Array.isArray(value) ? value.flatMap(each) : typeof value === 'object' && value !== null ? [value as Body] : []
const number = (value: unknown) =>
  typeof value === 'number' ? value : typeof value === 'string' && /^\s*-?\d+\s*$/.test(value) ? Number(value) : undefined
const isTrue = (value: unknown) => value === true || value === 'true'

// The KMS, provider, port and secret-name rules for .tf.json, read from the parsed document. Text that is not JSON (an HCL
// file, an Edit's fragment) gives none; the text rules still run on it.
// shortcut: the trust and wildcard-principal rules are not read here; a policy in .tf.json is an escaped string.
const jsonFindings = (source: string): string[] => {
  if (!/^\s*[[{]/.test(source)) {
    return []
  }

  let doc: unknown

  try {
    doc = JSON.parse(source)
  } catch {
    return []
  }

  const roots = each(doc)
  const found: string[] = []
  // resource.<type>.<name> and provider.<name>, each body once.
  const resources = (type: string) => roots.flatMap(root => each(root.resource)).flatMap(group => each(group[type])).flatMap(named => Object.values(named).flatMap(each))
  const labelled = (key: string) => roots.flatMap(root => each(root[key])).flatMap(group => Object.entries(group).flatMap(([name, body]) => each(body).map(one => [name, one] as const)))

  for (const key of resources('aws_kms_key')) {
    const spec = key.customer_master_key_spec ?? key.key_spec
    const days = number(key.deletion_window_in_days)

    // Only symmetric encryption keys rotate; a spec from an expression is read as symmetric, as in HCL.
    if ((typeof spec !== 'string' || spec === 'SYMMETRIC_DEFAULT' || spec.includes('${')) && !isTrue(key.enable_key_rotation)) {
      found.push(NO_ROTATION)
    }

    if (key.deletion_window_in_days == null || (days !== undefined && (days < 7 || days > 30))) {
      found.push(NO_WINDOW)
    }
  }

  if (labelled('provider').some(([name, body]) => name === 'aws' && /^us-gov-/.test(String(body.region ?? '')) && !isTrue(body.use_fips_endpoint))) {
    found.push(NO_FIPS)
  }

  if (roots.flatMap(root => each(root.terraform)).flatMap(block => each(block.backend)).flatMap(backend => each(backend.s3)).some(body => /^us-gov-/.test(String(body.region ?? '')) && !isTrue(body.use_fips_endpoint))) {
    found.push(NO_FIPS_BACKEND)
  }

  const remote = labelled('data').filter(([type]) => type === 'terraform_remote_state').flatMap(([, group]) => Object.values(group).flatMap(each))

  if (remote.some(body => body.backend === 's3' && each(body.config).some(config => /^us-gov-/.test(String(config.region ?? '')) && !isTrue(config.use_fips_endpoint)))) {
    found.push(NO_FIPS_BACKEND)
  }

  for (const [kind, [key, body]] of ['variable', 'output'].flatMap(kind => labelled(kind).map(one => [kind, one] as const))) {
    if (!isSecretName(key) || body.type === 'bool' || typeof body.default === 'boolean') {
      continue
    }

    // Any JSON key gets here, line breaks and all, and a finding is read as this guard's own words: only a real name is quoted.
    const name = /^[\w-]{1,64}$/.test(key) ? key : '(not a valid name)'

    if (!isTrue(body.sensitive)) {
      found.push(notSensitive(kind, name))
    }

    if (kind === 'variable' && typeof body.default === 'string' && body.default !== '') {
      found.push(literalDefault(name))
    }
  }

  // Every object, by the keys that lead to it: a rule's direction is its block's key or its resource's type, never its name.
  const visit = (value: unknown, keys: string[]): void => {
    for (const body of each(value)) {
      const own = Object.values(body).flat().filter(one => typeof one !== 'object' || one === null)
      const last = keys.length === 3 && keys[0] === 'resource' ? keys[1] : keys[keys.length - 1] === 'content' && keys[keys.length - 3] === 'dynamic' ? keys[keys.length - 2] : keys[keys.length - 1]

      // A network ACL rule that denies the world closes the port.
      if (own.some(one => typeof one === 'string' && WORLD.test(one)) && !/egress/.test(last ?? '') && body.type !== 'egress' && !isTrue(body.egress) && body.rule_action !== 'deny' && body.action !== 'deny') {
        const from = number(body.from_port) ?? Number.NaN
        const to = number(body.to_port) ?? Number.NaN
        const isEveryPort = /^(-1|all)$/i.test(String(body.protocol ?? body.ip_protocol ?? ''))
        const open = MANAGEMENT_PORTS.filter(one => isEveryPort || (from <= one && one <= to))

        if (open.length > 0) {
          found.push(openPorts(open))
        }
      }

      for (const [key, inner] of Object.entries(body)) {
        visit(inner, [...keys, key])
      }
    }
  }

  visit(doc, [])

  return found
}

// shortcut: reads only the text being written, block by block (after an Edit, the whole file too); a rule built from
// variables is missed, upgrade to checkov on the file if that matters.
// A \u or \U escape in a string is the character it names ("0.0.0.0\u002f0", "arn:\u0061ws:"); a quote, backslash, brace, $ or line
// break stays escaped, so no string is split. ${"aws"} is the text aws.
const unescaped = (source: string) =>
  source
    .replace(/\\u([\da-fA-F]{4})|\\U([\da-fA-F]{8})/g, (escape, short?: string, long?: string) => {
      const point = parseInt(short ?? long ?? '', 16)
      const one = point <= 0x10ffff ? String.fromCodePoint(point) : ''

      return one === '' || /["'\\{}$\r\n]/.test(one) ? escape : one
    })
    .replace(/(?<!\$)\$\{\s*"([^"\\{}$\n]*)"\s*\}/g, '$1')
// A name given the world (anywhere = "0.0.0.0/0" in locals, a variable's default, a .tf.json key) is the world where local.name or
// var.name stands, so a rule that names it reads the address. shortcut: one set in another file is not followed.
// Read with comments gone, so a commented-out assignment names nothing, and only in locals: a resource's own cidr_blocks names no
// local. The world may stand anywhere in a list. Each blank run is matched one way only, so the scan stays linear.
const IN_LIST = String.raw`(?:\[(?:\s*"[^"\n]{0,64}"\s*,){0,32}\s*)?`
const WORLD_NAME = new RegExp(String.raw`(?<![\w.-])"?([A-Za-z_][\w-]{0,63})"?\s*[=:]\s*${IN_LIST}"(?:${WORLD.source})"`, 'g')
const WORLD_DEFAULT = new RegExp(String.raw`\bvariable\s+"?([\w-]{1,64})"?\s*\{[^{}]{0,400}?\bdefault\s*=\s*${IN_LIST}"(?:${WORLD.source})"`, 'g')
const localsText = (live: string) => {
  try {
    const doc: unknown = JSON.parse(live)

    return JSON.stringify(each(doc).map(body => body.locals ?? null))
  } catch {
    const closed = blocksIn(live)

    return [...live.matchAll(/\blocals\s*\{/g)]
      .map(({ index = 0, 0: head }) => {
        const block = closed.get(index + head.length - 1)

        return block === undefined ? '' : live.slice(block.open, block.close + 1)
      })
      .join('\n')
  }
}
const worldNamed = (source: string) => {
  const live = uncomment(source, HCL_COMMENT)
  const locals = new Set([...localsText(live).matchAll(WORLD_NAME)].map(([, name = '']) => name))
  const variables = new Set([...live.matchAll(WORLD_DEFAULT)].map(([, name = '']) => name))

  // local.c.any names the world when any of its parts does (locals { c = { any = "0.0.0.0/0" } }).
  return locals.size === 0 && variables.size === 0
    ? source
    : source.replace(/\b(local|var)((?:\.[A-Za-z_][\w-]*)+)/g, (ref, kind: string, path: string) =>
        path.slice(1).split('.').some(name => (kind === 'local' ? locals : variables).has(name)) ? '0.0.0.0/0' : ref,
      )
}

// A name given a plain value in the same file (a local, a variable's default: ssh = 22, part = "aws", on = false) is that value where
// local.name, var.name or ${local.name} stands, so a rule reads arn:${local.part}:, from_port = var.p and region = var.region.
// A name given two different values is left alone. shortcut: one set in another file is not followed, as for the world above.
const SCALAR = String.raw`("[^"\\$\n]{0,128}"|-?\d{1,10}(?:\.0+)?|true|false)(?=[ \t]*(?:[,}\]\r\n]|$))`
const NAMED_SCALAR = new RegExp(String.raw`(?<![\w.-])"?([A-Za-z_][\w-]{0,63})"?[ \t]*[=:][ \t]*${SCALAR}`, 'g')
const DEFAULT_SCALAR = new RegExp(String.raw`(?<![\w.-])default[ \t]*=[ \t]*${SCALAR}`)
const VARIABLE_HEAD = /\bvariable\s+"?([\w-]{1,64})"?\s*\{/g
// Each locals block's and each variable's own text, its nested blocks and maps cut out: a map's key is no local, and a validation
// block may stand before the default.
const ownScalars = (live: string) => {
  const closed = blocksIn(live)
  const bodyAt = (index: number, head: string) => {
    const block = closed.get(index + head.length - 1)

    return block === undefined ? '' : ownText(live, block, ' ')
  }
  const locals = [...live.matchAll(/\blocals\s*\{/g)].map(({ index = 0, 0: head }) => bodyAt(index, head)).join('\n')
  const variables = [...live.matchAll(VARIABLE_HEAD)].flatMap(({ index = 0, 0: head, 1: name = '' }) => {
    const [, value] = DEFAULT_SCALAR.exec(bodyAt(index, head)) ?? []

    return value === undefined ? [] : [[name, name, value]]
  })

  return { locals, variables }
}
const valuesOf = (matches: Iterable<readonly (string | undefined)[]>) => {
  const values = new Map<string, string | undefined>()

  for (const [, name = '', value = ''] of matches) {
    values.set(name, values.has(name) && values.get(name) !== value ? undefined : value)
  }

  return values
}
const scalarNamed = (source: string) => {
  const live = uncomment(source, HCL_COMMENT)
  const own = ownScalars(live)
  // A .tf.json file's locals are JSON, read whole: its maps are objects the HCL reading does not cut.
  const isJson = /^\s*\{/.test(live) && localsText(live).startsWith('[')
  const values = { local: valuesOf((isJson ? localsText(live) : own.locals).matchAll(NAMED_SCALAR)), var: valuesOf(own.variables) }
  const valueOf = (kind: string, name: string) => (kind === 'local' ? values.local : values.var).get(name)

  return values.local.size === 0 && values.var.size === 0
    ? source
    : source
        .replace(/(?<!\$)\$\{\s*(local|var)\.([A-Za-z_][\w-]*)\s*\}/g, (ref, kind: string, name: string) => {
          const value = valueOf(kind, name)

          return value === undefined ? ref : value.replace(/^"|"$/g, '')
        })
        .replace(/(?<![\w.$-])(local|var)\.([A-Za-z_][\w-]*)(?![\w.[-])/g, (ref, kind: string, name: string) => valueOf(kind, name) ?? ref)
}

const findings = (written: string): string[] => {
  const source = scalarNamed(worldNamed(unescaped(written)))
  // A block comment, only when it starts its line and outside strings and heredocs: "bucket/*", "cron(0 */2 * * ? *)" and a
  // heredoc line starting /* are not one. $${ is HCL's escape for a literal ${, not an interpolation.
  const masked = source.includes('/*') ? eachString(blankHeredocs(source), quoted => ' '.repeat(quoted.length)) : source
  const text = cut(uncomment(cut(source, /^[^\S\n]*\/\*/gm, '*/', masked), HCL_COMMENT), /(?<!\$)\$\{/g, '}')
  // The block rules read settings, so a heredoc body is not read as one.
  const bare = eachString(blankHeredocs(text), quoted => quoted.replace(/[{}]/g, ''))
  const found: string[] = []
  let hasFailed = false

  // A rule that throws loses only its own findings, and the reader is told the read was not whole.
  for (const rule of [
    () => kmsFindings(bare),
    () => providerFindings(bare),
    () => secretNameFindings(bare),
    () => resourceFindings(text),
    () => trustFindings(text),
    () => principalFindings(text),
    () => lambdaFindings(text),
    () => policyFindings(text),
    () => storageFindings(text),
    () => portFindings(bare),
    () => jsonFindings(source),
  ]) {
    try {
      for (const one of rule()) {
        found.push(one)
      }
    } catch {
      hasFailed = true
    }
  }

  return hasFailed ? [UNREAD, ...found] : found
}

const MOST = 20

// The findings for one write, each once and the first few only; a linter that throws says so, where a replayed call would
// drop every warning.
const lint = (file: string, texts: string[]): string[] => {
  try {
    // A finding that names a variable or output carries text from the file: one that looks like a secret is not echoed.
    const found = [
      ...new Set(
        texts
          .flatMap(text => (TERRAFORM.test(file) ? findings(text) : WORKFLOW.test(file) ? workflowFindings(text) : []))
          .map(one => (secretIn(one) === undefined ? one : 'names a value that looks like a secret (not shown); review it by hand')),
      ),
    ]

    return found.length > MOST ? [...found.slice(0, MOST), `has ${found.length - MOST} more finding(s) not listed`] : found
  } catch {
    return [UNREAD]
  }
}

// A secret in a tool's arguments that it sends off the machine. JSON escapes a nested string's quotes, which hides
// secret_key = "..." from SECRET, so each string is read on its own too, and one that is itself JSON (a body built with
// JSON.stringify, to five levels) is decoded and read the same way.
const sentSecret = (value: unknown) => {
  const leaves: string[] = []
  const collect = (one: unknown, depth: number): void => {
    if (typeof one === 'string') {
      leaves.push(one)

      if (depth < 5 && /^\s*[[{"]/.test(one)) {
        let inner: unknown

        try {
          inner = JSON.parse(one)
        } catch {
          return
        }

        leaves.push(JSON.stringify(inner))
        collect(inner, depth + 1)
      }
    } else if (typeof one === 'object' && one !== null) {
      Object.values(one).forEach(inner => collect(inner, depth))
    }
  }

  collect(value, 0)

  const whole = JSON.stringify(value) ?? ''
  // The name may sit in another field than the value ({"name": "AWS_SECRET_ACCESS_KEY", "value": ...}), or be its key.
  const isNamed = [whole, ...leaves].some(one => SECRET_NAMED.test(one))

  // An encoded file may be split over several fields (a list of its lines).
  return [secretIn(whole), ...leaves.map(leaf => secretInText(leaf, isNamed)), leaves.length > 1 ? decodedSecret(whole, isNamed) : undefined].find(found => found !== undefined)
}

// A file on another machine (\\host\share\x, //host/share/x, \\?\UNC\host\share\x). Windows signs the user in to that host as
// soon as the path is opened, so the guard does not open one a call only names. WSL's shares are this machine, and a session
// that works on a share is signed in to its host already. Of the device paths (\\?\, \\.\, \??\) only a drive or a volume is
// surely this machine's: any other name (GLOBALROOT, Global) can lead to a share, so it counts as a host, ?.
const hostOf = (path: string) => {
  const device = /^(?:[\\/]{2,}[?.]|[\\/]\?\?)[\\/]/.exec(path)

  if (device === null) return /^[\\/]{2,}([^\\/]+)/.exec(path)?.[1]?.toLowerCase()

  const parts: string[] = []

  for (const part of path.slice(device[0].length).split(/[\\/]+/)) {
    if (part === '..') parts.pop()
    else if (part !== '.' && part !== '') parts.push(part.toLowerCase())
  }

  return /^(?:[a-z]:|volume\{[\w-]+\})$/.test(parts[0] ?? '') ? undefined : parts[0] === 'unc' ? (parts[1] ?? '?') : '?'
}
const isRemote = async ($: EngineInterface, file: string) => {
  const host = hostOf(file)

  return host !== undefined && !['wsl$', 'wsl.localhost'].includes(host) && (host === '?' || host !== hostOf(await $.session.cwd().then(String, () => '')))
}
const readText = async ($: EngineInterface, file: string) => ((await isRemote($, file)) ? undefined : $.fs.read(file).then(String, () => undefined))

export const register: Register = on => {
  on('tool.call', { tool: ['Edit', 'Write', 'NotebookEdit'] }, async ($, e, next) => {
    const text = e.tool === 'Edit' ? e.new_string : e.tool === 'Write' ? e.content : e.new_source
    const file = e.tool === 'NotebookEdit' ? e.notebook_path : e.file_path
    // An Edit's value may complete a name already in the file, so the file is read with the edit applied. An Edit with an
    // old_string only runs on a file that is there, so a failed read is denied; fs.exists is not asked, since the host can
    // answer false for a file it cannot read (EACCES, EIO). An empty old_string creates the file (or fills an empty one), so
    // its text is the whole file. A Write's content is the whole file too, so it needs no read.
    // The Edit tool matches old_string across line endings (LF against a CRLF file) and curly quotes against straight ones,
    // so both sides are read that way; an old_string still not found is denied, since the check cannot place it.
    const loose = (value: string) => value.replace(/\r\n/g, '\n').replace(/[‘’]/g, "'").replace(/[“”]/g, '"')
    const { old_string: rawOld = '', replace_all: isAll = false } = e as { old_string?: string; replace_all?: boolean }
    const old = loose(rawOld)
    const read = e.tool === 'Edit' ? await readText($, file) : undefined
    const before = read === undefined ? undefined : loose(read)

    if (e.tool === 'Edit' && before === undefined && old !== '') {
      const why = (await isRemote($, file)) ? ' It is on another machine, and this guard opens no network path the session does not work on: ask the user to map the share as a drive, or to start the session there.' : ''

      return denied($, e.tool, 'edit-unreadable', `could not read ${file} to check whether this edit completes a secret in it.${why}`, file, () => next(e))
    }

    if (before !== undefined && old !== '' && !before.includes(old)) {
      return denied($, e.tool, 'old-string-missing', `could not find old_string in ${file} to check whether this edit completes a secret in it. Copy the text exactly from the file.`, file, () => next(e))
    }

    // The Edit tool takes an exact match first and a loose one only without it, so the replacement is simulated where the tool
    // makes it; a loose match found more than once is checked at each place.
    const isExact = read !== undefined && rawOld !== '' && read.includes(rawOld)
    const [base, needle] = isExact ? [read, rawOld] : [before, old]
    const count = base === undefined || needle === '' || isAll ? 1 : Math.max(1, base.split(needle).length - 1)

    if (count > MOST) {
      return denied($, e.tool, 'old-string-ambiguous', `old_string matches ${file} in more places than are checked for a secret it completes. Give more of the text around it.`, file, () => next(e))
    }

    const secret =
      secretInText(text) ??
      (base === undefined ? undefined : Array.from({ length: count }, (_, nth) => secretAcross(base, needle, text, isAll, nth)).find(Boolean))

    if (secret !== undefined) {
      return denied($, e.tool, 'secret-write', `this would write ${secret} into ${file}. Reference a secret store or the environment.`, file, () => next(e))
    }

    const refusal = await refused($, e.tool, file)

    if (refusal !== undefined) return refusal

    const ran = await next(e)
    // An Edit's text may hold only part of a rule (a trust's :sub, a KMS key's window), so the file it lands in is read
    // whole too; a file that cannot be read leaves the text alone, as before.
    const whole =
      e.tool === 'Edit' && ran.deny === undefined && (TERRAFORM.test(file) || WORKFLOW.test(file))
        ? await readText($, file)
        : undefined
    const found = lint(file, whole === undefined ? [text] : [text, whole])

    if (ran.deny !== undefined || found.length === 0) {
      return ran
    }

    $.ui.toast(`${$.plugin.name}: ${found.length} finding(s) in ${file}`)
    const warning = `the text just written to ${file}${whole === undefined ? '' : ', or the file around it,'} ${found.join('; and ')}. Fix it before finishing.`
    await logDecision($, { tool: e.tool, rule: 'lint-findings', decision: 'warn', reason: warning, input: file })

    return {
      ...ran,
      context: [...(ran.context ?? []), `${$.plugin.name}: ${warning}`],
    }
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const { file_path: file, notebook_path: notebook } = e as { file_path?: unknown; notebook_path?: unknown }

    return denied($, e.tool, 'guard-failed', 'its guard failed.', String(file ?? notebook ?? ''))
  })

  // A key echoed into a file from a shell, or handed to an MCP server, leaks as surely as one written by Edit.
  on('tool.call', async ($, e, next) => {
    const { tool, ...args } = e as unknown as { tool: string; [key: string]: unknown }

    if (SHELL_TOOLS.includes(tool)) {
      const command = String(args.command ?? '')
      const isWrite = writes(command)
      // A / escaped for sed's delimiter (s/X/ab\/cd/) is still part of the value.
      const plain = command.replace(/\\(?=\/)/g, '')
      // The shell drops a \ (and a line continuation) and PowerShell a ` before a letter, digit or dash, so AKIA\ABCD... and sk\-ant\-... write a whole key.
      const unescaped = command.replace(/\\\r?\n|\\(?=[A-Za-z0-9_-])|\x60(?=[A-Za-z0-9-])/g, '')
      // $'\x41', printf, echo -e and PowerShell's `u{41} write the character an escape names.
      const secret = isWrite
        ? secretIn(plain) ??
          secretIn(unescaped) ??
          // The shell joins quoted pieces with nothing between them: AKIA''ABCD... and "ghp_""cccc..." are one word. So are
          // pieces around $'', $(), $@ and $*, which add nothing.
          secretIn(unescaped.replace(/\$?["']|\$\(\)|\$[@*]/g, '')) ??
          secretIn(decodeEscapes(command)) ??
          // Write's own check too, so a base64 key echoed into a file is read as Write reads it.
          secretInText(command)
        : undefined

      if (secret !== undefined) {
        return denied($, tool, 'shell-secret-write', `this command would write ${secret} into a file. Reference a secret store or the environment.`, command, () => next(e))
      }

      // Monitor may open a WebSocket instead: its url and protocols go to a remote host, so they are read as a sent text is.
      // A workspace shell runs remotely, so its whole call is sent and is read as any MCP tool's is.
      const sent =
        tool === 'mcp__workspace__bash' ? sentSecret(args) : tool === 'Monitor' && args.ws !== undefined ? sentSecret(args.ws) : undefined

      if (sent !== undefined) {
        return denied($, tool, 'shell-sent-secret', `this would send ${sent} to ${tool}. Reference a secret store or the environment.`, command, () => next(e))
      }

      const refusal = await refused($, tool, command)

      if (refusal !== undefined) return refusal

      // Terraform written from a shell gets the Write rules, as a warning: on the command's text when it writes that text to a
      // .tf file (a heredoc, Set-Content main.tf), and on each .tf file it names, read before and after it runs, for what the
      // run added (sed -i on providers.tf). A file that did not change, as in grep ... iam.tf > hits.txt, adds nothing.
      const named = isWrite ? [...command.matchAll(TF_FILE)] : []
      const files = [...new Set(named.map(([file]) => file))].slice(0, 8)

      if (files.length === 0) {
        await logDecision($, { tool, rule: 'allow', decision: 'allow', reason: '', input: command })

        return next(e)
      }

      const read = (file: string) => readText($, file)
      const before = await Promise.all(files.map(read))
      const ran = await next(e)

      if (ran.deny !== undefined) {
        return ran
      }

      const after = await Promise.all(files.map(read))
      const found = [
        ...new Set([
          ...(writesTerraform(command) ? lint('main.tf', [command]) : []),
          ...files.flatMap((file, i) => {
            const was = before[i]
            const now = after[i]
            const old = new Set(was === undefined ? [] : lint(file, [was]))

            return now === undefined ? [] : lint(file, [now]).filter(one => !old.has(one))
          }),
        ]),
      ]

      if (found.length === 0) {
        await logDecision($, { tool, rule: 'allow', decision: 'allow', reason: '', input: command })

        return ran
      }

      $.ui.toast(`${$.plugin.name}: ${found.length} finding(s) in a shell write`)
      const warning = `the command just run writes Terraform whose text ${found.join('; and ')}. Fix it before finishing.`
      await logDecision($, { tool, rule: 'shell-lint-findings', decision: 'warn', reason: warning, input: command })

      return {
        ...ran,
        context: [...(ran.context ?? []), `${$.plugin.name}: ${warning}`],
      }
    }

    // Every other tool may write or send its text (a Projects file, a cron or trigger prompt, a WebFetch URL, a notification),
    // so all are read but the ones with their own check above, the local reads and a subagent that runs on this machine.
    if (LOCAL_TOOLS.includes(tool) || (['Agent', 'Task'].includes(tool) && args.isolation !== 'remote')) {
      return next(e)
    }

    const secret = sentSecret(args)

    // No input: the tool's arguments are what carries the secret. A deny rule reads an MCP tool's name.
    return secret === undefined
      ? ((/^mcp__(?!ccd_)/.test(tool) ? await refused($, tool, tool) : undefined) ?? next(e))
      : denied($, tool, 'sent-secret', `this would send ${secret} to ${tool}. Reference a secret store or the environment.`, undefined, () => next(e))
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const { tool, command } = e as unknown as { tool: string; command?: unknown }

    return denied($, tool, 'guard-failed', 'its guard failed.', SHELL_TOOLS.includes(tool) ? String(command ?? '') : undefined)
  })
}

// The deny an organization policy rule makes of a call this mod allows, or undefined when it runs. Only a rule's own outcome is
// logged here: the allow is, where the call ran.
async function refused($: EngineInterface, tool: string, input: string) {
  const out = await finalize($, { mod: $.plugin.name, tool, rule: 'allow', decision: 'allow', reason: '', input })

  if (out.logged === 'allow') return undefined

  await logDecision($, { tool, rule: out.rule, decision: out.logged, reason: out.reason, input, ...(out.policyRule ? { policyRule: out.policyRule } : {}) })

  return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : undefined
}

// A deny, with its line in the decision log. With run, the organization policy may exempt or observe it (run then runs the call);
// without (the guard-failed path), it is a hard deny.
async function denied<T>($: EngineInterface, tool: string, rule: string, reason: string, input?: string, run?: () => T) {
  if (run === undefined) {
    await logDecision($, { tool, rule, decision: 'deny', reason, input })

    return { deny: `${$.plugin.name}: ${reason}` }
  }

  const out = await settle($, { tool, rule, decision: 'deny', reason, input })

  return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : run()
}
