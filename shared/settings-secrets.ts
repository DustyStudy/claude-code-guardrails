import type { EngineInterface as Engine, Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { secretsAt } from './secrets'

// Key formats, specific enough to be read anywhere in a file's text as well as in the fields listed below.
const FORMAT = [
  /\b(?:[sr]k_(?:live|test)_[A-Za-z0-9]{20,}|AIza[\w-]{35}|eyJ[\w-]{10,1000}\.eyJ[\w-]{10,}\.)/,
  /\bsb_secret_[A-Za-z0-9_-]{20,}/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}/,
  /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,})/,
  /\bnpm_[A-Za-z0-9]{30,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\bsbp_[a-f0-9]{40}\b/,
  // The next four have tf-lint's shape, so the two mods agree on them.
  /\bxapp-\d-[A-Za-z0-9-]{10,}/,
  /hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]{20,}/,
  /AccountKey=[A-Za-z0-9+/]{86}==/,
  /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/,
  // The other private key files, as tf-lint has them: RFC 4716 (SSH2), PuTTY's .ppk (its private lines) and age; and Google's OAuth client secret.
  /---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----/,
  /\bPrivate-Lines:\s*\d+[^\S\n]*\n\s*[A-Za-z0-9+/]{20,}/,
  /\bAGE-SECRET-KEY-1[0-9A-Z]{50,}/,
  /\bGOCSPX-[A-Za-z0-9_-]{24,}/,
  // user:password@host in a connection string or URL; the user may be empty (redis://:password@host). The password may hold '
  // and /, but a port and path (host:8443/@scope/pkg) is not one.
  /[a-z][a-z0-9+.-]{0,30}:\/\/[^\s:/@"']*:(?!\$|\d{1,5}[/'])(?:[^\s@"'/]+|[^\s@"]{1,200})@/i,
]

// A name that ends in a secret word (DB_PASSWORD, X-API-Key, Jwt__SecretKey), for a name read on its own.
const WORD = String.raw`(?:pass(?:word|wd|phrase)|(?<![a-z])pass|pwd|secret(?:[_-]?key)?|token|api[_-]?key|access[_-]?key)\d{0,3}`

// A literal secret in a permission rule: "Yes, and don't ask again" saves the whole command, secret included.
// The same matchers check env, hook, status line and helper commands, and an MCP server's env, headers, command line and url.
// A value starting with $ is a variable reference and passes.
// Every run before a later literal is bounded: an unbounded one let a repo's .mcp.json hang session start.
const SECRET = [
  // $'...' and $"..." are bash literals, not variables, so only a $ that does not start one passes.
  /\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH)=["']?(?!\$(?!['"]))[^\s"';]/,
  // An upper-case name with PASS glued on (SSHPASS, sshpass -e's variable; DBPASS); case-sensitive, so bypass= is prose.
  /\b[A-Z][A-Z\d_]{0,60}(?<!BY|COM)PASS\d{0,3}=["']?(?!\$(?!['"]))[^\s"';]/,
  // A value stops at `)` and `:`, which close a rule (`Bash(mysql -p)`, `Bash(mysql -p:*)`).
  /\bsshpass\b[^;&|]{0,400}\s-p\s*["']?(?!\$(?!['"]))[^\s"'):]/,
  /\b(?:mysql|mariadb)\w*\b[^;&|]{0,400}\s-p["']?(?!\$(?!['"]))[^\s"'):]/,
  // mongo's shell and tools take -p <password>; sqlcmd takes -P (its -p prints statistics), so no /i. A container or image
  // named mongo (--name mongo-dev, mongo:7) is not the tool, and a -p value like 27017:27017 is docker's port mapping.
  /\bmongo(?:sh|dump|restore|export|import|stat|top|files)?(?:\.exe)?(?![\w.:/-])[^;&|]{0,400}\s-p\s*["']?(?!\$(?!['"])|[\d.]{0,40}:\d)[^\s"'):-]/,
  /\b(?:sqlcmd|bcp|osql)\b[^;&|]{0,400}\s-P\s*["']?(?!\$(?!['"]))[^\s"'):-]/,
  // gh secret set's body is the secret itself; --body-file names a file.
  /\bgh(?:\.exe)?\s+secret\s+set\b[^;&|]{0,200}\s(?:-b\s*|--body(?:=|\s+))["']?(?![$(*-])[^\s"')]/,
  // ConvertTo-SecureString '<literal>' -AsPlainText always holds the secret as typed, and so does a bareword (PowerShell binds it
  // as a string), first or after -String. A quoted value may hold ; | or ), and
  // -A is the only parameter of the cmdlet that starts with A, so any prefix (-AsPlain) is -AsPlainText.
  /\bConvertTo-SecureString\b(?=(?:[^;|)"']|"[^"]{0,100}"|'[^']{0,100}'){0,60}?\s-A[a-z]{0,10}(?![\w-]))(?:[^;|)]{0,200}?[\s:]["'](?!\$)[^"']{4,}["']|(?:\s+|[^;|)]{0,200}?\s-St[a-z]{0,4}(?:\s+|:))(?![$(@'"-])[^\s;|)]{4,})/i,
  // login must be a whole word, not part of a container name such as login-proxy.
  /\b(?:docker|podman|nerdctl|helm|az|oc|skopeo|buildah|crane|regctl|cf)\b[^;&|]{0,200}\s["']?login["']?(?=\s)[^;&|]{0,200}\s-p\s*["']?(?!\$(?!['"]))[^\s"'):]/,
  /\bredis-cli\b[^;&|]{0,400}\s(?:-a\s*|--pass\s+)["']?(?!\$(?!['"]))[^\s"'):]/,
  // PuTTY's plink, pscp and psftp take -pw <password>; ssh-keygen -N (new) and -P (old) a passphrase, -N "" none; zip -P a password.
  /\b(?:plink|pscp|psftp)(?:\.exe)?\b[^;&|]{0,400}\s-pw\s+["']?(?!\$(?!['"]))[^\s"'):]/i,
  // The flag may end a cluster of short options (-qN, -qP).
  /\bssh-keygen(?:\.exe)?\b[^;&|]{0,400}\s-[A-Za-z]{0,6}[NP]\s*["']?(?!\$(?!['"]))[^\s"'):]/,
  /\b(?:un)?zip\b[^;&|]{0,400}\s-[A-Za-z]{0,6}P\s*["']?(?!\$(?!['"]))[^\s"'):]/,
  // ldap* -w, 7z and rar -p<glued>, smbclient -U user%password, xfreerdp /p:, mosquitto -P, openssl -k and -pass(in|out) pass:,
  // and htpasswd -b's password, the last word after the file and user (-n has no file). Each tool name must be a command word,
  // not part of a host or file name (https://ldap.example.com -w '%{http_code}', a.rar, openssl.cnf).
  /(?<![\w.-])ldap\w{0,20}(?:\.exe)?\s(?:[^;&|]{0,400}\s)?-w\s*["']?(?!\$(?!['"]))[^\s"'):]/,
  /(?<![\w.-])(?:7z[ar]?|(?:un)?rar)(?:\.exe)?\s(?:[^;&|]{0,400}\s)?-p["']?(?!\$(?!['"]))[^\s"'):-]/,
  /(?<![\w.-])(?:smb|rpc)client(?:\.exe)?\s(?:[^;&|]{0,400}\s)?(?:-U\s*|--user[= ])["']?[^\s"'%]+%(?!\$(?!['"]))[^\s"')]/,
  /(?<![\w.-])[xw]freerdp3?(?:\.exe)?\s(?:[^;&|]{0,400}\s)?[/-]p:["']?(?!\$(?!['"]))[^\s"')]/,
  /(?<![\w.-])mosquitto_\w{1,10}(?:\.exe)?\s(?:[^;&|]{0,400}\s)?-P\s*["']?(?!\$(?!['"]))[^\s"'):-]/,
  /(?<![\w.-])openssl(?:\.exe)?\s(?:[^;&|]{0,400}\s)?(?:-k\s+|-pass(?:in|out)?\s+["']?pass:)["']?(?!\$(?!['"]))[^\s"'):]/,
  /\bhtpasswd(?:\.exe)?(?=[^;&|]{0,200}\s-[A-Za-z]{0,7}b)(?:\s+-[A-Za-z]{1,8}){1,4}(?:\s+["']?[^\s"'$-][^\s"']{0,200}["']?){1,2}\s+["']?(?!\$(?!['"])|\S{0,200}:\*)[^\s"'):-][^\s"']{0,200}?["']?(?=\s*(?:[);&|]|$))/,
  // setx NAME value and SetEnvironmentVariable('NAME', 'value'): %NAME% is cmd's variable.
  new RegExp(String.raw`\bsetx(?:\.exe)?\s+(?:[/-]m\s+)?["']?[\w.-]{0,60}?${WORD}["']?\s+["']?(?![$%])[^\s"')]`, 'i'),
  new RegExp(String.raw`\bSetEnvironmentVariable\s*\(\s*["'][\w.-]{0,60}?${WORD}["']\s*,\s*["'](?![$%])[^"']`, 'i'),
  // The other setters that take a name then a value: launchctl setenv, dotnet user-secrets set, fish's set -gx and PowerShell's
  // env provider (Set-Item Env:NAME value, New-Item -Path Env:NAME -Value value).
  new RegExp(
    String.raw`(?:\blaunchctl\s+setenv|\buser-secrets\b[^;&|]{0,200}?\sset|\bset(?:\s+(?:-[gUlfxu]{1,6}|--(?:global|universal|local|export)))+|\b(?:Set-Item|New-Item|si|ni)\b[^;|]{0,200}?\bEnv:\\?)\s*["']?[\w:.-]{0,100}?${WORD}["']?(?:\s+-(?:Value|Force)\b){0,2}(?:\s+|(?<=Value):)["']?(?![$%(@-])[^\s"')]`,
    'i',
  ),
  // A secret store's set command, whose --value is the secret: az keyvault secret set, aws ssm put-parameter --type SecureString.
  /\b(?:az(?:\.cmd)?\s+keyvault\s+secret\s+set\b|aws(?:\.exe)?\s+ssm\s+put-parameter\b(?=[^;&|]{0,400}\s--type[= ]["']?SecureString\b))[^;&|]{0,400}\s--value(?:=|\s+)["']?(?![$(@-]|fileb?:\/\/)[^\s"')]/,
  // -u user:password; `:*` ends a rule (`Bash(curl -u admin:*)`).
  // A key may be the user with no password (-u sk_x:, Stripe's form) or the password with no user (-u :key).
  // An & inside a word (a query string) does not end the command; -U and --proxy-user take the same pair.
  /\b(?:curl|wget)\b(?:[^;&|]|&(?=\w)){0,400}\s(?:-[A-Za-z]{0,6}[uU]\s*|--(?:proxy-)?user[= ])["']?(?:[^\s"':]*:(?!\*|\$(?!['"]))[^\s"')]|(?=[^\s"':]{0,200}\d)[^\s"':$*]{12,}:(?=[\s"')]|$))/,
  // httpie's and xh's -a user:password, as curl's -u; or -a <token> (with -A bearer), key-shaped.
  /(?<![\w./-])(?:https?|xh)(?:\.exe)?\s(?:[^;&|]{0,400}\s)?-a\s*["']?(?:[^\s"':]+:(?!\*|\$(?!['"]))[^\s"')]|(?=[^\s"':]{0,200}\d)[^\s"':$*]{16,}(?=[\s"')]|$))/,
  // A session cookie: curl -b name=value (a file name has no =) or a Cookie header, its value key-shaped as in a header pair.
  /(?:\bcurl\b(?:[^;&|]|&(?=\w)){0,400}\s(?:-[A-Za-z]{0,6}b\s*|--cookie[= ])["']?|\bCookie:\s*)(?:[\w.-]{1,60}=[^\s"';=]{0,200};\s?){0,10}[\w.-]{1,60}=(?=[^\s"';]{0,200}\d)[\w%+/.-]{10,}/i,
  // A token as a URL's user with no password, or an empty one (https://<token>@github.com, <token>:@, Azure DevOps).
  // shortcut: 36 characters or more, so a 32-hex Sentry DSN key (public) passes; a shorter token is missed.
  /:\/\/(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{36,}:?@/,
  // npm's _auth, base64 of user:password, and _authToken: with a digit or padding, so a word after it is prose.
  /\b_auth(?:Token)?(?:\s*=|[^\S ]* )\s*["']?(?=[A-Za-z0-9+/]{0,400}[\d=])[A-Za-z0-9+/]{8,}/,
  // shortcut: a prefix-less key after a short flag (flyctl -t, args ["-k", key]) or in a URL path is not read; add per-tool flags if one is seen in use.
  // --auth <key> (netlify, and others), PowerShell's -Auth, httpie's --auth user:key: a value with a digit, so --auth basic or
  // --auth oauth2-device is a mode.
  /(?<![\w-])--?auth(?:[=:]|\s+)["']?(?![$*(-])(?:[^\s"':]{1,100}:(?![$*])[^\s"'):]{8,}|(?!(?:oauth|sigv)\d?(?:-[a-z\d]+)*(?:[\s"')]|$))(?=[^\s"')]{0,200}\d)[^\s"'):]{12,})/i,
  // A helper that prints a literal (apiKeyHelper: echo <key>) holds the key in settings.
  // A format (printf %s), echo's flags, -InputObject and a closing exit 0 may come with it; a URL, a path or hyphened words
  // (build-finished-v2) are text.
  /^\s*(?:echo|printf|write-output|write-host)\s+(?:-[neE]{1,3}\s+|-InputObject\s+|["']?%s(?:\\n)?["']?\s+)?["']?(?![$%-])(?![^\s"']{0,400}[:/])(?![a-z]+(?:-[a-z\d]+)+["']?\s*(?:$|;|&))(?=[^\s"']{0,200}\d)[^\s"']{12,}["']?\s*(?:(?:;|&&)\s*exit\s+0\s*|\|[^\n]{0,200})?$/i,
  /--password[= ]["']?(?!\$(?!['"]))[^\s"'):-]/i,
  // --token x, --api-key=x, the value after a space, = or (PowerShell) :; --with-token and --token-file name no value. One
  // dash is PowerShell's -Password x; the dash must start a word (not get-token), and an unquoted all-letter value is prose
  // (git commit -m "add -password option"). --ask-vault-password asks; a value in ( ) is an expression.
  /(?<![\w-])(?:--|-(?![\w-]{0,40}\s+[A-Za-z]+(?:[\s"')]|$)))(?!-?(?:ask|no|skip)-)[\w-]{0,40}(?:token|api[_-]?key|access[_-]?key|account[_-]?key|auth[_-]?key|secret[_-]?(?:key|string)|(?:client|api|app|consumer|webhook|signing)[_-]?secret|pass(?:word|wd|phrase)|storepass|keypass)(?:[=:]|\s+)["']?(?:\$['"])?(?![$*(-])[^\s"'):]{6,}/i,
  // SecretManagement's Set-Secret -Secret <literal>. One dash only: docker build --secret id=x,src=y names a file.
  /(?<![\w-])-Secret(?:\s+|:)(?![A-Za-z]+(?:[\s"')]|$))["']?(?:\$['"])?(?![$*(@-])[^\s"'):]{6,}/i,
  /secret_access_key\s+["']?(?!\$)[A-Za-z0-9/+]{40}\b/i,
  /\baws_session_token\s+["']?(?!\$)[A-Za-z0-9/+=]{20,}/i,
  // A key in a URL's query (?key=...), with a digit so a word or a path is not one.
  // A SAS sig is URL-encoded base64 (%2B, %2F).
  /[?&](?:key|auth|sig)=(?=[\w%-]{0,200}\d)[\w%-]{12}/i,
  /\bbearer\s+(?!\$)[A-Za-z0-9._~+/-]{8,}/i,
  // Any other scheme: Basic, token, or none (a raw key; a lone scheme word, with no scheme before it, is not one, but a word followed by a -flag is the
  // whole unquoted value), its value quoted or not; a PowerShell hashtable spells it Authorization='...'. A value
  // that is all one `<placeholder>` passes: one case, or words joined by - or .(<token>, <YOUR_TOKEN>, <base64-credentials>); mixed case alone (<dXNlcjpw...>) reads as a real value.
  // No /i flag, which would make the case test above match any value: the header name is spelled out in either case instead.
  /\b[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]["']?\s*[:=]\s*["']?(?:\w+\s+["']?(?![\w-]{1,80}[ \t](?!-))|["']?(?![\w-]{1,80}[ \t](?!-)|[A-Za-z]+(?:[\s"']|$)))(?!\$|<(?:[a-z\d_.-]{1,80}|[A-Z\d_.-]{1,80}|[\w.-]{0,80}[-.][\w.-]{0,80})>(?:[\s"')]|$))[^\s"']{8,}/,
  ...FORMAT,
  // No leading \b, so a compound name like SUPABASE_SECRET_KEY= counts; a bare pass needs one (DB_PASS=, not bypass=).
  // Only a whole PWD entry or a name ending _FILE exempts a path; only token_type exempts bearer. A digit may end the name
  // (API_KEY_2); a timing name (API_KEY_HELPER_TTL_MS) holds no secret. A quoted name ("password": or 'X-API-Key'=) needs a
  // quoted value: unquoted, it is a variable in Python or JS; a subscript (os.environ['X'] = '...') counts. A quoted value may hold , ; or ). Its quotes may be escaped (\"password\":\"x\" in bash, `"
  // in PowerShell). A quoted name ending _id, _name, _method and the like ("secret_id": "prod/db") names a secret, not holds one.
  /(?:pass(?:word|wd|phrase)|(?<![a-z])pass|(?!^pwd\s*[=:]\s*["']?(?:[~.]{0,2}[\\/]|[a-z]:[\\/]))pwd|secret(?:[_-]?key)?|(?!(?<![a-z0-9_])token_type[\\`]?["']?\s*[=:]\s*[\\`]?["']?bearer(?:[&\s"')]|$))token|api[_-]?key|access[_-]?key)(?!(?:_{1,2}[a-z\d]{1,30}){0,5}_{1,2}file[\\`]?["']?\s*[=:]\s*[\\`]?["']?(?:[~.]{0,2}[\\/]|[a-z]:[\\/]))(?:_{1,2}[a-z\d]{1,30}){0,6}\d{0,3}(?<!_(?:ms|ttl|secs?|seconds|timeout))(?:(?<!_(?:ids?|arn|name|type|method|endpoint|url|uri|path|policy))[\\`]?["']\]?\s*[=:]\s*[\\`]?["']|\s*[=:]\s*["']?)(?:\$['"])?(?!\$[A-Za-z_{(])(?:[^\s"',;)]{6,}|(?<=')[^\s']{6,400}'|(?<=")[^\s"]{6,400}")/i,
  // A whole env or header pair (NAME=value, Name: value) whose name ends in a secret word: the value is the secret whole, not a
  // shell word, so any literal counts, however short and whatever it holds. A suffix may follow the word (DB_PASSWORD_PROD), as
  // on a command line, without its timing and naming ones, and then a number, duration or yes/no value is a setting.
  // A name ending KEY counts when the value is key-shaped: base64 (Laravel's base64: too), or dotted (SendGrid's SG.x.y).
  new RegExp(
    String.raw`^(?!pwd=(?:[~.]{0,2}[\\/]|[a-z]:[\\/]))[\w.-]{0,200}?${WORD}(?:(?:_{1,2}[a-z\d]{1,30}){1,6}\d{0,3}(?<!_(?:ms|ttl|secs?|seconds|timeout|ids?|arn|name|type|method|endpoint|url|uri|path|policy|file|dir))(?:=|: )(?!(?:[\d.]+[a-z]{0,2}|true|false|yes|no|on|off)$)|=|: )(?!\$[A-Za-z_{(]|$)`,
    'i',
  ),
  // An env or header pair named for a PAT, credentials, auth or a cookie (GH_PAT, NPM_AUTH, X-Auth, AUTH_HEADER, Cookie),
  // whose value has a digit and a run of 10 key characters (not a cookie's name=value), and is not a path, a URL or a mode name: GOOGLE_APPLICATION_CREDENTIALS=
  // cfg/key.json names a file, AUTH=oauth2-pkce a flow. A suffix or number may follow the word (GH_PAT_1, NPM_AUTH_PROD), not a
  // naming or timing one.
  /^[\w.-]{0,200}?(?<![a-z])(?:pat|credentials?|auth(?:orization)?(?:[_-]?header)?|cookies?)(?:_{1,2}[a-z\d]{1,30}){0,3}\d{0,3}(?<!_(?:ms|ttl|url|uri|path|file|dir|mode|type|name|method|provider|enabled|disabled|required|domain|host|endpoint))(?:=|: )(?!\$[A-Za-z_{(]|[~.]{0,2}[\\/]|[a-z]:[\\/]|%\w+%|file:|https?:\/\/|[^\n]{0,400}\.(?:json|p12|pem|ini|ya?ml|key)$|[a-z]+\d*(?:-[a-z\d]+)+$)(?=[^\n]{0,400}\d)(?=[^\n]{0,400}?[\w%+/.-]{10})[^\n]{8,}/i,
  new RegExp(String.raw`^(?![\w.-]{0,200}?(?:public|publishable|kms))[\w.-]{0,200}?(?<![a-z])key\d{0,3}(?:=|: )(?!alias/|arn:)(?:base64:)?(?=[^\d\s]{0,200}\d)(?:[\w+/=-]{16,}|[\w=.-]{16,})(?=\n|$)`, 'i'),
]

const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {}

// `NAME=value` and `Name: value`, so the name-based matchers apply as well as the key formats.
const pairs = (value: unknown, join: string): string[] =>
  Object.entries(record(value)).flatMap(([name, one]) => (typeof one === 'string' ? [`${name}${join}${one}`] : []))

const servers = (value: unknown): string[] =>
  Object.values(record(value)).flatMap(server => {
    const { env, headers, command, args, ...rest } = record(server)
    // command and args as one line, so `--api-key` and the value after it read as they do in a rule.
    const line = [command, ...(Array.isArray(args) ? args : [])].filter(one => typeof one === 'string').join(' ')

    // Every other string field too: url, headersHelper (a shell command) and any field added later.
    // And one level down (oauth.clientSecret), as NAME=value.
    return [
      ...pairs(env, '='),
      ...pairs(headers, ': '),
      line,
      ...Object.values(rest).filter(one => typeof one === 'string'),
      ...Object.values(rest).flatMap(one => pairs(one, '=')),
    ]
  })

// Hook commands (and an http hook's url and headers), the status line and the helper commands: shell lines the same matchers read.
const commands = (parsed: Record<string, unknown>): string[] =>
  [
    ...Object.values(record(parsed.hooks)).flatMap(groups =>
      (Array.isArray(groups) ? groups : []).flatMap(group => {
        const hooks = record(group).hooks

        return (Array.isArray(hooks) ? hooks : []).flatMap(hook => {
          const { command, url, headers } = record(hook)

          return [command, url, ...pairs(headers, ': ')]
        })
      }),
    ),
    // statusLine, fileSuggestion and any object added later that runs a command; apiKeyHelper, otelHeadersHelper,
    // awsAuthRefresh, awsCredentialExport, gcpAuthRefresh and any helper named the same way.
    ...Object.values(parsed).map(one => record(one).command),
    ...Object.entries(parsed).flatMap(([name, one]) => (/(?:Helper|Refresh|Export)$/.test(name) ? [one] : [])),
  ].filter((one): one is string => typeof one === 'string')

// Strict JSON, then the same text without trailing commas.
const parse = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return JSON.parse(text.replace(/,(\s*[}\]])/g, '$1'))
  }
}

// Permission rules, env, hook and helper commands, and MCP servers (also per project, in ~/.claude.json). A file that still does not parse is scanned
// whole: as written, with "NAME": "value" turned into NAME=value so the name-based matchers apply to it too, and with
// ["a", "b" turned into a b so a flag in args meets its value. The first NAME=value pair that matches leads it,
// on its own line, so the anchored pair matchers meet it; the file is still one entry.
// secrets.ts adds the other vendors' token formats commit-secret-guard and prompt-secret-guard know.
// ${NAME:-default} is read as its default too, when that is a literal of 6 or more characters (a .mcp.json expands it);
// so are a shell's ${NAME-default} and ${NAME:=default}, and one default inside another.
const defaults = (entry: string): string => entry.replace(/\$\{\w{1,200}:?[-=]([^}$]{6,2000})\}/g, '$1')

const matches = (entry: string): boolean =>
  [...new Set([entry, defaults(defaults(entry))])].some(one => SECRET.some(secret => secret.test(one)) || secretsAt(one).length > 0)

const entries = (text: string): string[] => {
  try {
    const parsed = record(parse(text.replace(/^﻿/, '')))
    const permissions = record(parsed.permissions)
    const rules = ['allow', 'ask', 'deny'].flatMap(list => {
      const listed = permissions[list]

      return Array.isArray(listed) ? listed.filter((rule): rule is string => typeof rule === 'string') : []
    })

    return [
      ...rules,
      ...pairs(parsed.env, '='),
      ...commands(parsed),
      ...servers(parsed.mcpServers),
      // ~/.claude.json, per project: its MCP servers, and the rules older versions saved there.
      ...Object.values(record(parsed.projects)).flatMap(project => {
        const { allowedTools, mcpServers } = record(project)

        return [...(Array.isArray(allowedTools) ? allowedTools.filter((rule): rule is string => typeof rule === 'string') : []), ...servers(mcpServers)]
      }),
    ]
  } catch {
    const pair = [...text.matchAll(/"([\w.-]{1,200})"\s*:\s*"([^"\n]{0,2000})"/g)].map(([, name, value]) => `${name}=${value}`).find(matches)

    const whole = `${text}\n${text.replace(/"\s*:\s*"/g, '=')}\n${text.replace(/"\s*,\s*"|\[\s*"/g, ' ')}`

    return [pair === undefined ? whole : `${pair}\n${whole}`]
  }
}

// JSON's escapes decoded (\/, \uXXXX, \n), so a key format written with them reads as it does plain.
const decode = (text: string): string =>
  text.replace(/\\(?:u([0-9a-fA-F]{4})|(.))/g, (_, hex: string | undefined, one: string) =>
    hex === undefined ? (({ b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }) as Record<string, string>)[one] ?? one : String.fromCharCode(parseInt(hex, 16)),
  )

const formats = (text: string): string[] => FORMAT.flatMap(one => text.match(new RegExp(one.source, `${one.flags}g`)) ?? [])

// secrets.ts gives a format's name and place, never the value: one the entries hold fewer of than the file is missed, and its
// line from there on stands for it (only fingerprinted), so a rotated key is told again.
const vendorMissed = (all: string, text: string): string[] => {
  const held = new Map<string, number>()
  for (const { name } of secretsAt(all)) {
    held.set(name, (held.get(name) ?? 0) + 1)
  }

  return secretsAt(text)
    .filter(({ name }) => {
      const left = held.get(name) ?? 0
      held.set(name, left - 1)

      return left <= 0
    })
    .map(({ index }) => text.slice(index, index + 400).split('\n')[0])
}

// The entries, plus the key formats in the file's text that no entry holds, as one entry: one outside the fields read
// (a marketplace's git url) or in a duplicate key JSON.parse dropped.
const findSecrets = (text: string): string[] => {
  const all = entries(text)
  const held = new Map<string, number>()
  for (const one of formats(all.join('\n'))) {
    held.set(one, (held.get(one) ?? 0) + 1)
  }
  const missed = [
    ...formats(decode(text)).filter(one => {
      const left = held.get(one) ?? 0
      held.set(one, left - 1)

      return left <= 0
    }),
    ...vendorMissed(all.join('\n'), decode(text)),
  ]

  return [...all.filter(matches), ...(missed.length > 0 ? [missed.join('\n')] : [])]
}

// 16 hex of SHA-256: enough to tell entries apart, and the entry itself is never kept.
async function fingerprint(entry: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(entry))

  return [...new Uint8Array(digest).slice(0, 8)].map(byte => byte.toString(16).padStart(2, '0')).join('')
}

// The folders above dir, up to but not including the root: Claude Code merges the .mcp.json of each.
const above = (dir: string): string[] => {
  const up = dir.replace(/[\\/]+[^\\/]*$/, '')

  return up === dir || !/[^\\/:]/.test(up.replace(/^[a-z]:/i, '')) ? [] : [up, ...above(up)]
}

// A file a tool call may write a permission rule, env or MCP server into, named in a path or anywhere in a shell command.
const WATCHED = /(?:settings(?:\.local)?|\.claude|\.mcp)\.json(?![\w.])/i

// `seen` holds, per file, fingerprints of the entries last warned of: a file is reported when any entry is new,
// so a secret is told once and a replaced one (same count) is told too.
// Each warning is [rule id, text]: the rule id names it in the decision log.
type Warning = [rule: string, text: string]

async function scan($: Engine, files: readonly string[], seen: Map<string, Set<string>>): Promise<Warning[]> {
  const warnings: Warning[] = []

  for (const file of new Set(files)) {
    const text = await $.fs.read(file).then(String, () => undefined)
    const matched = text === undefined ? [] : findSecrets(text)
    const found = new Set(await Promise.all(matched.map(fingerprint)))
    const before = seen.get(file) ?? new Set<string>()
    const count = matched.length

    // Count and path only: the warning itself must not carry the secret.
    if ([...found].some(one => !before.has(one))) {
      warnings.push([
        'literal-secret',
        `${file}: ${count} ${count === 1 ? 'entry looks' : 'entries look'} like a literal secret (permission rules, env, hooks, the status line or helper commands, or an MCP server's env, headers, args, url or command): delete them and rotate the secrets`,
      ])
    }

    seen.set(file, found)
  }

  return warnings
}

// tool is the call or event the scan followed, for the decision log.
async function warn($: Engine, warnings: readonly Warning[], tool: string): Promise<void> {
  if (warnings.length > 0) {
    await $.ui.toast(`${$.plugin.name}: ${warnings.map(([, text]) => text).join('; ')}.`, { timeoutMs: 30_000 })
  }

  for (const [rule, reason] of warnings) {
    await logDecision($, { tool, rule, decision: 'warn', reason })
  }
}

// Git with the folder's own programs off: its .git/config can name one (fsmonitor) that reading the index runs, also in a bare
// repository inside a cloned one.
const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'safe.bareRepository=explicit']

// Mid-session: a warning never blocks, so a failed rescan is dropped.
async function rescan($: Engine, files: readonly string[], seen: Map<string, Set<string>>, tool: string): Promise<void> {
  try {
    await warn($, await scan($, files, seen), tool)
  } catch {
    // dropped
  }
}

// What the scan keeps across a session: fingerprints warned of, calls asked about, and the files it reads. `notice`, when set, is
// shown at every session start (the deprecated secret-allow-guard's notice: a mod may register session.start only once).
export type ScanState = { seen: Map<string, Set<string>>; asked: Set<string>; files: string[]; notice?: string }

export const newScanState = (notice?: string): ScanState => ({ seen: new Map(), asked: new Set(), files: [], notice })

// Registers the scan at session start, after an ask and on a config change. A mod may register only one tool.call hook with no
// matcher, so the rescan after a call is rescanAfterCall, run from the mod's own tool.call hook.
export function settingsSecrets(on: Parameters<Register>[0], state: ScanState): void {
  const { seen, asked } = state

  on('session.start', async ($, e, next) => {
    const result = await next(e)
    // Both: on Linux with USERPROFILE set (WSL), the settings are under HOME.
    const homes = [...new Set([await $.env.get('USERPROFILE').catch(() => undefined), await $.env.get('HOME').catch(() => undefined)])].filter(
      (one): one is string => typeof one === 'string' && one !== '',
    )
    // CLAUDE_CONFIG_DIR moves the user's settings out of ~/.claude.
    const config = await $.env.get('CLAUDE_CONFIG_DIR').catch(() => undefined)
    state.files = [
      ...[`${e.cwd}/.claude`, ...homes.map(home => `${home}/.claude`), ...(config ? [config] : [])].flatMap(dir => [
        `${dir}/settings.local.json`,
        `${dir}/settings.json`,
      ]),
      ...[e.cwd, ...above(e.cwd)].map(dir => `${dir}/.mcp.json`),
      ...homes.map(home => `${home}/.claude.json`),
      ...(config ? [`${config}/.claude.json`] : []),
    ]
    seen.clear()
    const warnings = await scan($, state.files, seen)

    // The local file is meant to stay on this machine: flag it when git would commit it.
    if (await $.fs.exists(`${e.cwd}/.claude/settings.local.json`).catch(() => false)) {
      // Git missing, failing or slow reads as no repo, so the secret warnings above still show and startup is not held.
      const git = (...args: string[]) =>
        $.process.run(['git', '-C', e.cwd, ...SAFE, ...args], { timeoutMs: 5_000 }).catch(() => ({ exitCode: 128 }))
      const tracked = await git('ls-files', '--error-unmatch', '.claude/settings.local.json')

      if (tracked.exitCode === 0) {
        warnings.push(['local-settings-tracked', '.claude/settings.local.json is tracked by git: run git rm --cached on it and rotate what it held'])
      } else if ((await git('check-ignore', '-q', '.claude/settings.local.json')).exitCode === 1) {
        warnings.push(['local-settings-unignored', '.claude/settings.local.json is not git-ignored: add it to .gitignore'])
      }
    }

    await warn($, warnings, 'session.start')

    if (state.notice !== undefined) {
      await $.ui.toast(`${$.plugin.name}: ${state.notice}`, { timeoutMs: 30_000 }).catch(() => undefined)
    }

    return result
  })

  on('tool.check', async ($, e, next) => {
    const verdict = await next(e)

    if (verdict.decision === 'ask' && e.tool_use_id !== undefined) {
      asked.add(e.tool_use_id)
    }

    return verdict
  })

  // A settings file changed outside a tool call, by hand or by another session.
  on('classic.ConfigChange', async ($, e, next) => {
    const result = await next(e)
    await rescan($, state.files, seen, 'ConfigChange')

    return result
  })

}

// Rescan after a call that was asked about, which may have saved a rule, or one that wrote a watched file.
// A warning never blocks: a failed rescan is dropped. Any tool: Edit and Write (file_path), an MCP file tool (path) or a shell
// (command). A rescan with nothing new is silent.
export async function rescanAfterCall($: Engine, e: { tool: string; tool_use_id?: string }, state: ScanState): Promise<void> {
  const { file_path, path, command } = e as { file_path?: unknown; path?: unknown; command?: unknown }
  const wasAsked = e.tool_use_id !== undefined && state.asked.delete(e.tool_use_id)

  if (wasAsked || [file_path, path, command].some(one => typeof one === 'string' && WATCHED.test(one))) {
    await rescan($, state.files, state.seen, e.tool)
  }
}
