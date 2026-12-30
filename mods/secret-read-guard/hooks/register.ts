import type { EngineInterface, Register } from 'claude-code'

import { followCopies } from './copies'
import { logDecision } from './decisionlog'
import { type Call, plainCalls, readsOnly } from './plain'
import { outsideSandbox, settle } from './policy'
import { commandOf, DYNAMIC, insideOf, inUnknownFolder, invocations as callsIn, launchCommandOf, namedByShell, unreadable, Unreadable } from './shell'
import { filledXargs } from './xargs'

// A command is read once per folder a cd in it may lead to: its calls to each program are found once, for the last command.
let calls: { source: string; found: Map<string, string[][]> } | undefined
const invocations = (source: string, binary: RegExp): string[][] => {
  if (calls?.source !== source) {
    calls = { source, found: new Map() }
  }

  const found = calls.found.get(binary.source) ?? callsIn(source, binary)

  calls.found.set(binary.source, found)

  return found
}

const bin = (names: string) => new RegExp(String.raw`^(.*[\\/])?(${names})(\.exe|\.cmd|\.ps1)?$`, 'i')

// One spelling per path: forward slashes, lower case, Git Bash's /c/ as c:/, . and .. resolved, and Windows'
// \\?\ prefix, trailing dots and spaces, and name:stream forms folded into the file they open. A drive's admin share
// (\\localhost\c$\x, \\?\UNC\host\c$\x) is that drive, and so are the object manager's \??\C:, \GLOBAL??\C: and \DosDevices\C:.
const NORMED = { lower: new Map<string, string>(), written: new Map<string, string>() }
const MAX_NORMED = 8192
const norm = (path: string, lower = true) => {
  const kept = lower ? NORMED.lower : NORMED.written
  const known = kept.get(path) ?? normed(path, lower)

  if (kept.size >= MAX_NORMED) {
    kept.clear()
  }
  kept.set(path, known)

  return known
}
const normed = (path: string, lower: boolean) => {
  const parts: string[] = []
  const slashed = path
    .replace(/\\/g, '/')
    .replace(/^(?:\/\/[?.]\/globalroot)?\/(?:\?\?|global\?\?|dosdevices)\/(?=[a-z]:)/i, '')
    .replace(/^\/\/(?:[?.]\/unc\/)?[^/?.][^/]*\/([a-z])\$(?=\/|$)/i, '$1:')
    .replace(/^\/\/[?.]\//, '')
    .replace(/^\/([a-z])(\/|$)/i, '$1:/')
  // A case-insensitive Mac volume compares names by Unicode case folding: it opens .\u00dfh and .aw\u017f as .ssh and .aws.
  const plain = lower ? slashed.toLowerCase().replace(/[\u00df\u017f\ufb00-\ufb06]/g, char => (char === '\u00df' ? 'ss' : char.normalize('NFKC'))) : slashed

  for (const [i, raw] of plain.split('/').entries()) {
    const part = raw === '.' || raw === '..' ? raw : i === 0 ? raw : raw.replace(/:[\s\S]*$/, '').replace(/(?<![. ])[. ]+$/, '')

    if (part === '..') {
      if (parts.length > 1) {
        parts.pop()
      }
    } else if (part !== '.' && (part !== '' || parts.length === 0)) {
      parts.push(part)
    }
  }

  return parts.join('/') || '/'
}

const isAbsolute = (path: string) => /^([\\/]|[a-z]:([\\/]|$))/i.test(path)
// Either name in either shell: Git Bash on Windows has $USERPROFILE too. ~user is read as the home folder too: another
// account's holds the same credentials, and the guard does not know the account's name. ${HOME%/}, ${HOME:-x} and ${HOME#}
// are read as $HOME too.
const HOME_VAR =
  /^(~[\w.-]*|\$(HOME|USERPROFILE)|\$\{(HOME|USERPROFILE)(?:[^}\w][^}]*)?\}|\$env:(USERPROFILE|HOME)|\$\{env:(USERPROFILE|HOME)\}|%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%)(?=[\\/]|$)/i

// moved: the folder a cd in the command leads to. globs: the wildcards already judged in this command.
// asked: the folders a wildcard or a recursive search was tried in, each with its path as written. files: their names, once
// listed. maybe: words that may name a folder or a file. cased: each resolved path as written, for the listing: a case-sensitive
// disk has no folder by the lower-case name.
// spelled: every resolved path as written, two spellings of one path both kept.
// links: the paths that lead through a link to a credential file, once looked up.
// crossed: paths with a folder before a .., unresolved.
type World = {
  cwd: string
  home: string
  allow: readonly RegExp[]
  moved?: boolean
  globs: Map<string, boolean>
  // Plain names in a folder that is not known (cd $DIR).
  plain: Map<string, boolean>
  asked: Map<string, string>
  maybe: Map<string, string>
  cased: Map<string, string>
  spelled?: Set<string>
  links?: ReadonlySet<string>
  crossed?: Set<string>
  files?: ReadonlyMap<string, readonly string[]>
  // isListing: the words are a lister's own patterns (git ls-files '*.sh'): the folder they fall in may not be there.
  isListing?: boolean
  // mayMiss: a folder proven not to be there holds nothing, as no call of the line makes one.
  mayMiss?: boolean
  // The line began with a cd to this folder, which was taken out of it.
  hasMoved?: boolean
}

// \\?\Volume{guid}\x and \\?\GLOBALROOT\Device\HarddiskVolume3\x name a drive by another name: read as the home folder's.
const VOLUME = /^[\\/]{2}[?.][\\/](?:volume[^\\/]*|globalroot[\\/]device[\\/][^\\/]+)(?=[\\/]|$)/i
const CROSSES = /(?:^|[\\/])(?!\.{1,2}[\\/])[^\\/]+[\\/]+(?:\.[\\/]+)*\.\.(?![^\\/])/
const resolve = (path: string, { cwd, home, cased, spelled, crossed }: World) => {
  // C:.env is .env in drive C's current folder: read as a name in this one.
  const expanded = path
    .replace(HOME_VAR, home)
    .replace(VOLUME, /^[a-z]:/i.exec(home)?.[0] ?? '')
    .replace(/^[a-z]:(?=[^\\/])/i, '')
  const whole = isAbsolute(expanded) ? expanded : `${cwd}/${expanded}`
  const found = norm(whole)
  const written = norm(whole, false)

  cased.set(found, written)
  spelled?.add(written)
  if (crossed !== undefined && CROSSES.test(whole)) {
    crossed.add(whole)
  }

  return found
}

// Files whose content is a credential, as normalised paths. Each team keeps its own exceptions in SECRET_READ_ALLOW.
const SECRET_FILE = new RegExp(
  [
    // .env, .env.local, .env-prod, .envrc, .envrc.local and prod.env; not .environment.md. The lookahead keeps it to the file's name, so a
    // long folder name full of ".env" is read once.
    // An editor's backup (.env~, #.env#) holds the same.
    String.raw`(^|/)(?=[^/]*$)[^/]*\.env(rc)?([._-][^/]*)?[~#]?$`,
    // Every variable of a process, as a file: /proc/self/environ, /proc/self/task/1/environ.
    // The parser leaves a $(pgrep x) out of the word: /proc//environ. Git Bash's root is above its drives, so ../../proc from C:/repos is
    // /proc, read here as C:/proc. Its /proc/registry holds the registry: the user's and the machine's saved variables, a file for each.
    String.raw`(^|/)proc/((?:.+/)?environ$|registry(32|64)?/.*environment/.)`,
    String.raw`/\.aws/(credentials|(sso|cli|login)/cache/[^/]+)$`,
    // A private key in ~/.ssh can have any name; the files beside it that hold none are known.
    String.raw`(^|/)(\.ssh/(?!(config|known_hosts[^/]*|authorized_keys)$)[^/]+|id_(rsa|dsa|ecdsa|ed25519)[^/]*)$`,
    String.raw`\.(pem|key|p8|p12|pfx|ppk|jks|keystore)$`,
    String.raw`\.tfstate$`,
    String.raw`\.tfvars(\.json)?$`,
    String.raw`(^|/)(\.npmrc|\.netrc|_netrc|\.pypirc|\.pgpass|\.git-credentials|\.terraformrc|terraform\.rc|credentials\.tfrc\.json|\.vault-token)$`,
    // Poetry's, MySQL's and Hugging Face's logins. The user's .yarnrc.yml is in isNamed: a project's is committed.
    String.raw`/pypoetry/auth\.toml$|(^|/)\.my\.cnf$|/huggingface/(token|stored_tokens)$`,
    String.raw`/\.docker/config\.json$`,
    // kubeconfigs under any name, and the exec plugins' token caches.
    String.raw`/\.kube/.`,
    String.raw`/(gh|github cli)/hosts\.yml$`,
    String.raw`/\.config/git/credentials$`,
    String.raw`/\.azure/(msal_token_cache[^/]*|accesstokens\.json|service_principal_entries[^/]*|azurermcontext\.json|tokencache\.dat)$`,
    String.raw`/\.identityservice/msal\.cache[^/]*$`,
    String.raw`/gcloud/(credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials/[\s\S]*)$`,
    // A service-account key as the console names it (project-0123456789ab.json).
    String.raw`-[0-9a-f]{12}\.json$`,
    String.raw`/\.codex/auth\.json$`,
    // GnuPG's secret keys: one file per key in private-keys-v1.d (any name), and gpg 1's secring.
    String.raw`/(\.gnupg|appdata/roaming/gnupg)/(private-keys-v1\.d/[^/]+|secring\.gpg)$`,
    String.raw`/\.claude/\.credentials\.json$`,
    // The guardrails console's token, in its data folder.
    String.raw`/guardrails-console/\.token$`,
    // MCP servers' tokens and the account's own; a project's .mcp.json is left readable, as projects commit it.
    String.raw`(^|/)\.claude\.json(\.backup[^/]*)?$`,
    // Other tools' tokens: crates.io, Databricks, s3cmd, boto, Pulumi, RubyGems, rclone, wrangler, hub, glab, .NET user secrets.
    String.raw`/\.cargo/credentials(\.toml)?$|(^|/)\.(databrickscfg|s3cfg|boto)$|/\.pulumi/credentials\.json$|/\.gem/credentials$`,
    String.raw`/rclone/rclone\.conf$|/\.wrangler/config/[^/]+\.toml$|/\.config/hub$|/glab-cli/config\.yml$|/microsoft/usersecrets/[^/]+/secrets\.json$`,
    // Gradle's and Maven's user settings, where registry tokens are kept.
    String.raw`/\.gradle/gradle\.properties$|/\.m2/settings(-security)?\.xml$`,
    // Shell and REPL history, where `export TOKEN=...`, `$env:X = '...'` and AUTH lines are typed.
    String.raw`/psreadline/[^/]*_history\.txt$|(^|/)\.(bash|zsh|sh|ash|psql|mysql|python|node_repl|sqlite|rediscli|irb|pry)_history$|(^|/)\.(zhistory|histfile|history)$|/fish/fish_history$`,
    String.raw`/\.ipython/[^/]+/history\.sqlite$|/\.zsh_sessions/[^/]+$|/nushell/history\.(txt|sqlite3)$`,
    // Dec 16 review, pass 5: sops' age keys, podman's and helm's registry logins, an OAuth client's secret, Copilot, Gemini and
    // Firebase CLI tokens, NuGet, pip, Composer, fly and Stripe CLI configs.
    String.raw`/sops/age/keys\.txt$|/containers/auth\.json$|/helm/registry/config\.json$|(^|/)client_secret[^/]*\.json$`,
    // The same secret and the user's refresh token as Google's quickstarts name them; a contract's ABI (Token.sol/Token.json) is not one.
    String.raw`(^|/)credentials\.json$|(^|/)(?<!\.sol/|/abis?/|^abis?/)token\.json$`,
    String.raw`/github-copilot/(apps|hosts)\.json$|/\.gemini/oauth_creds\.json$|/configstore/firebase-tools\.json$`,
    String.raw`/nuget/nuget\.config$|/\.?pip/pip\.(conf|ini)$|/\.?composer/auth\.json$|/\.fly/config\.yml$|/stripe/config\.toml$`,
    // Dec 17: what credential stealers take. Browsers' saved passwords, cookies and the key that opens them (Local State), in
    // any profile; Firefox's logins and key database; DPAPI master keys, Credential Manager and the Vault; the macOS keychain;
    // the SAM, SECURITY and SYSTEM hives and a domain controller's ntds.dit, by any drive name (a shadow copy too).
    String.raw`/(google/chrome( beta| dev| sxs)?|google-chrome(-beta|-unstable)?|chromium|microsoft/edge( beta| dev| canary)?|microsoft-edge(-beta|-dev)?|bravesoftware/brave-browser|vivaldi|yandex/yandexbrowser|opera software/[^/]+)/(user data/)?([^/]+/)?(login data( for account)?|ya passman data|web data|cookies|network/cookies|local state)(-journal)?$`,
    String.raw`/\.?(firefox|thunderbird)/(profiles/)?[^/]+/(logins\.json|logins-backup\.json|key[34]\.db|cookies\.sqlite)$`,
    String.raw`/microsoft/(protect|credentials|vault)/.|/library/keychains/.|/keychains/[^/]+\.keychain(-db)?$`,
    String.raw`(^|/)windows/(system32|sysnative|syswow64)/config/(regback/)?(sam|security|system)(\.(sav|bak|old))?$|/repair/(sam|security|system)$|(^|/)ntds\.dit$`,
    // Dec 25 review: wrangler's .env (.dev.vars), act's and Streamlit's secrets, and the secrets Docker and
    // Kubernetes mount.
    String.raw`(^|/)\.dev\.vars(\.[^/]*)?$|(^|/)\.secrets$|/\.streamlit/secrets\.toml$|^(/var)?/run/secrets/.`,
    // The kubeconfigs, join tokens and WireGuard keys of the machine itself.
    String.raw`^/etc/(kubernetes/[^/]+\.conf|rancher/(k3s/k3s|rke2/rke2)\.yaml|wireguard/.)`,
    // More CLIs' tokens: Vercel, Netlify, Railway, Supabase, Sentry, CircleCI, doctl, hcloud, Doppler, ngrok, Snowflake, Kaggle, dbt,
    // Cloud Foundry, clasp, opencode, s3fs; GNOME's keyrings and Solana's and Ethereum's wallet keys.
    String.raw`/(com\.vercel\.cli|\.vercel)/(data/)?auth\.json$|/(\.config/|preferences/|appdata/roaming/|\.)netlify/(config/)?config\.json$|/\.railway/config\.json$|/\.supabase/access-token$|(^|/)\.sentryclirc$|/\.circleci/cli\.yml$|/doctl/config\.yaml$|/hcloud/cli\.toml$|/\.doppler/\.doppler\.yaml$|/\.?ngrok2?/ngrok\.yml$`,
    String.raw`/\.?snowflake/connections\.toml$|/(\.config/|application support/|appdata/local/|\.)snowflake/config\.toml$|/\.?kaggle/kaggle\.json$|/\.dbt/profiles\.yml$|/\.cf/config\.json$|(^|/)\.clasprc\.json$|/share/opencode/auth\.json$|(^|/)\.passwd-s3fs$|/\.local/share/keyrings/.|/\.config/solana/id\.json$|/\.ethereum/keystore/.`,
    // Dec 26 review: the machine's password hashes, SSH host keys, Wi-Fi passwords and k3s join tokens.
    // By any path: a container's or WSL's mount of the disk (/host/etc/shadow, //wsl$/Ubuntu/etc/shadow) and /proc/1/root.
    String.raw`(^|/)(etc/(g?shadow-?$|master\.passwd$|security/opasswd$|mysql/debian\.cnf$|ppp/(chap|pap)-secrets$|wpa_supplicant/[^/]+\.conf$|networkmanager/system-connections/.)|(etc|programdata)/ssh/ssh_host_[^/]*_key$|var/lib/rancher/(k3s|rke2)/server/([a-z]+-)?token$)|\.keytab$`,
    // MySQL's login path, libpq's services, Modal, Qwen, Cursor, Factory, Goose, Turso, PlanetScale, Subversion, MinIO and FileZilla
    // logins; Atuin's and Python's history.
    String.raw`(^|/)\.(mylogin\.cnf|pg_service\.conf|modal\.toml)$|/\.qwen/oauth_creds\.json$|/(\.(config/)?|appdata/roaming/)cursor/auth\.json$|/\.factory/auth\.json$|/\.config/(goose/secrets\.yaml|turso/settings\.json|planetscale/access-token)$`,
    String.raw`/\.subversion/auth/.|/\.mc/config\.json$|/(\.config|appdata/roaming)/filezilla/(sitemanager|recentservers|filezilla)\.xml$|/share/atuin/history\.db$|/\.local/state/[^/]*_history$`,
    // Argo CD's, Scaleway's, Linode's, Vultr's, Civo's, Databricks', uv's, Amp's, Expo's and cloudflared's logins.
    String.raw`/\.config/(argocd/config|scw/config\.yaml|linode-cli)$|/\.(vultr-cli\.yaml|civo\.json|databricks/token-cache\.json|expo/state\.json)$|/share/(uv/credentials/.|amp/secrets\.json$)|/\.cloudflared/[0-9a-f-]{36}\.json$`,
  ].join('|'),
)
// Two more, read from the file's name alone so that a long path is read once: a state backup (x.tfstate.123.backup) and a
// service-account key by name.
const isSecretName = (name: string) =>
  (name.endsWith('backup') && name.includes('.tfstate.')) ||
  (name.endsWith('.json') && /service[-_]?account|(^|[-_.])sa[-_]key/.test(name))
// A public key, and the committed stand-ins that hold names but no values.
// Source and docs named for a .env (app.env.ts, process.env.d.ts, parse.env.test.ts, using-.env.md); a bare .env.ts stays guarded.
const NOT_SECRET = /\.(pub|example|sample|template)$|(^|\/)[^/]+\.env\.(?:(?:d|test|spec)\.)?(md|ts|tsx|mts|cts|js|jsx|mjs|cjs)$/
// Folders that hold little else: a search or copy of the whole folder reads the credential.
const SECRET_DIR =
  /\/(\.ssh|\.aws|\.aws\/(sso|login)|\.aws\/(sso|cli|login)\/cache|\.azure|\.identityservice|\.kube|\.docker|\.config|\.config\/(gcloud|gh|git)|appdata\/roaming|appdata\/roaming\/(gcloud|github cli)|proc\/registry(32|64)?\/.*environment)$/
// The same under the home folder only, where a project has a folder of the same name (.claude), and the home folder itself.
// The folders of the other tools' tokens and of the history files are here too (.cargo, .pulumi, PSReadLine): not their
// subfolders (~/.cargo/registry), which hold none.
const HOME_DIRS = [
  '',
  ...'.ssh .aws .aws/sso .aws/login .aws/sso/cache .aws/cli/cache .aws/login/cache .azure .kube .docker .config .config/gcloud .config/gh .config/git .claude .claude/guardrails-console .codex .terraform.d appdata appdata/local appdata/local/.identityservice appdata/roaming appdata/roaming/gcloud appdata/roaming/terraform.d'
    .split(' ')
    .map(dir => `/${dir}`),
  ...'.cargo .pulumi .gem .gradle .m2 .wrangler .config/.wrangler .config/rclone .config/glab-cli .config/nushell .local/share/fish .ipython .zsh_sessions appdata/roaming/rclone appdata/roaming/nushell appdata/roaming/microsoft/usersecrets appdata/roaming/microsoft/windows/powershell/psreadline'
    .split(' ')
    .map(dir => `/${dir}`),
  '/appdata/roaming/github cli',
]
// Browser profiles under the home folder, which can have any name, and the folders of Windows' stored credentials: a copy of one
// holds logins the guard no longer knows by their path. The files beside a profile (profiles.ini) hold none.
const PROFILE = String.raw`(/(?!.*\.(ini|json|txt|log)$)[^/]+)?`
const PROFILE_DIR = new RegExp(
  [
    String.raw`^/(\.mozilla/firefox|\.thunderbird|(appdata/(roaming|local)|library/application support)/(mozilla/)?(firefox|thunderbird)(/profiles)?)${PROFILE}$`,
    String.raw`^/library/thunderbird(/profiles)?${PROFILE}$`,
    String.raw`^/(appdata/(roaming|local)|\.config|library/application support)/(google/chrome( beta| dev| sxs)?|google-chrome(-beta|-unstable)?|chromium|microsoft/edge( beta| dev| canary)?|microsoft-edge(-beta|-dev)?|bravesoftware/brave-browser|vivaldi|yandex/yandexbrowser|opera software)(/user data)?${PROFILE}(/network)?$`,
    String.raw`^/appdata/(roaming|local)/microsoft/(protect|credentials|vault)$`,
  ].join('|'),
)

// The folders a reused terminal tab is read as being in.
const TAB_DIRS = ['', '/.ssh', '/.aws/sso/cache', '/.aws/cli/cache', '/.aws/login/cache', '/.kube']

// What a wildcard is tried against. Under the home folder:
const HOME_NAMES = [
  ...'.yarnrc.yml .my.cnf .netrc _netrc .npmrc .pypirc .pgpass .git-credentials .terraformrc .vault-token .claude.json .databrickscfg .s3cfg .boto .mylogin.cnf .pg_service.conf .modal.toml'.split(' '),
  ...'.bash_history .zsh_history .sh_history .ash_history .psql_history .mysql_history .python_history .node_repl_history .sqlite_history .rediscli_history .irb_history .pry_history .zhistory .histfile .history'.split(' '),
]
const GCLOUD = ['credentials.db', 'access_tokens.db', 'application_default_credentials.json', 'legacy_credentials/*', 'legacy_credentials/*/**']
const HOME_FILES = [
  '.aws/credentials',
  '.aws/sso/cache/*',
  '.aws/cli/cache/*',
  '.aws/login/cache/*',
  '.ssh/*',
  '.kube/config',
  '.kube/*',
  '.kube/*/**',
  '.docker/config.json',
  '.config/gh/hosts.yml',
  'appdata/roaming/github cli/hosts.yml',
  '.config/git/credentials',
  '.azure/msal_token_cache*',
  '.azure/accesstokens.json',
  '.azure/service_principal_entries*',
  '.azure/azurermcontext.json',
  '.azure/tokencache.dat',
  'appdata/local/.identityservice/msal.cache*',
  ...GCLOUD.flatMap(name => [`.config/gcloud/${name}`, `appdata/roaming/gcloud/${name}`]),
  '.codex/auth.json',
  '.claude/.credentials.json',
  '.claude/guardrails-console/.token',
  '.gnupg/private-keys-v1.d/*',
  '.gnupg/secring.gpg',
  'appdata/roaming/gnupg/private-keys-v1.d/*',
  'appdata/roaming/gnupg/secring.gpg',
  '.terraform.d/credentials.tfrc.json',
  'appdata/roaming/terraform.d/credentials.tfrc.json',
  '.cargo/credentials',
  '.cargo/credentials.toml',
  '.pulumi/credentials.json',
  '.gem/credentials',
  '.config/rclone/rclone.conf',
  'appdata/roaming/rclone/rclone.conf',
  '.wrangler/config/*',
  '.config/.wrangler/config/*',
  '.config/hub',
  '.config/sops/age/keys.txt',
  'appdata/roaming/sops/age/keys.txt',
  '.config/containers/auth.json',
  '.config/helm/registry/config.json',
  'appdata/roaming/helm/registry/config.json',
  '.config/github-copilot/apps.json',
  '.config/github-copilot/hosts.json',
  'appdata/local/github-copilot/apps.json',
  '.gemini/oauth_creds.json',
  '.config/configstore/firebase-tools.json',
  '.nuget/nuget/nuget.config',
  'appdata/roaming/nuget/nuget.config',
  '.config/pip/pip.conf',
  '.pip/pip.conf',
  'appdata/roaming/pip/pip.ini',
  '.composer/auth.json',
  '.config/composer/auth.json',
  'appdata/roaming/composer/auth.json',
  '.fly/config.yml',
  '.config/stripe/config.toml',
  '.config/glab-cli/config.yml',
  'appdata/roaming/microsoft/usersecrets/*/secrets.json',
  'appdata/roaming/microsoft/windows/powershell/psreadline/consolehost_history.txt',
  '.gradle/gradle.properties',
  '.m2/settings.xml',
  '.m2/settings-security.xml',
  '.local/share/fish/fish_history',
  '.ipython/*/history.sqlite',
  '.zsh_sessions/*',
  'appdata/roaming/nushell/history.txt',
  '.config/nushell/history.txt',
  '.config/pypoetry/auth.toml',
  'appdata/roaming/pypoetry/auth.toml',
  'library/application support/pypoetry/auth.toml',
  '.cache/huggingface/token',
  ...'.railway/config.json .supabase/access-token .circleci/cli.yml .config/doctl/config.yaml .doppler/.doppler.yaml .config/ngrok/ngrok.yml .ngrok2/ngrok.yml appdata/local/ngrok/ngrok.yml .snowflake/connections.toml .kaggle/kaggle.json .dbt/profiles.yml .cf/config.json .local/share/com.vercel.cli/auth.json .local/share/opencode/auth.json .local/share/keyrings/* .config/solana/id.json .ethereum/keystore/* .qwen/oauth_creds.json .config/turso/settings.json .config/planetscale/access-token .mc/config.json .config/argocd/config .config/scw/config.yaml .vultr-cli.yaml .civo.json .databricks/token-cache.json'.split(
    ' ',
  ),
  // One file of each browser, so that the folders above its profiles count too.
  '.mozilla/firefox/*/logins.json',
  '.thunderbird/*/logins.json',
  'appdata/roaming/mozilla/firefox/profiles/*/logins.json',
  'appdata/roaming/thunderbird/profiles/*/logins.json',
  'library/application support/firefox/profiles/*/logins.json',
  'library/keychains/*',
  ...['google/chrome', 'microsoft/edge', 'bravesoftware/brave-browser', 'vivaldi', 'yandex/yandexbrowser'].map(dir => `appdata/local/${dir}/user data/local state`),
  ...['google/chrome', 'microsoft edge', 'bravesoftware/brave-browser', 'chromium'].map(dir => `library/application support/${dir}/local state`),
  ...['google-chrome', 'chromium', 'microsoft-edge', 'bravesoftware/brave-browser', 'vivaldi'].map(dir => `.config/${dir}/local state`),
]
// In any folder. Names a common wildcard would take in whole (*.json and terraform.tfvars.json, service-account.json) are
// left out: `cat *.json` is ordinary work.
const ANY_NAMES =
  '.env .envrc .env.local .env.production .env.development .env.staging .env.test .env.prod .env.dev .npmrc .netrc .pgpass .pypirc .git-credentials .vault-token .terraformrc terraform.tfstate terraform.tfvars id_rsa id_dsa id_ecdsa id_ed25519'.split(
    ' ',
  )
// Under any name: tried only against a wildcard that writes a dot (prod.tfvar*, *.p*), so that README* is not read as README.env.
// shortcut: so `cat prod*` in a folder that holds prod.tfvars runs, as `cat *` does; the guard does not read the disk.
const ANY_ENDINGS = '*.env *.tfstate *.tfstate.backup *.tfvars *.pem *.key *.p8 *.p12 *.pfx *.ppk *.jks *.keystore'.split(' ')

// SECRET_READ_ALLOW's wildcards: * and ? only.
const globSource = (glob: string) =>
  glob
    .replace(/[.+^$()|[\]\\{}]/g, '\\$&')
    .replace(/\*\*+/g, '\0')
    .replace(/\*/g, '[^/]*')
    .replace(/\0/g, '.*')
    .replace(/\?/g, '[^/]')

// out/*/token.json may be a contract's ABI (Token.sol/Token.json): takesListed() asks for the folders it takes in, and namesUnder()
// passes over the ones that are.
const TOKEN_IN_ANY = /[*?\]]\/token\.json$/
const ABI_FILE = /(\.sol|(^|\/)abis?)\/token\.json$/i
// A kubeconfig in a project: kubeconfig, x.kubeconfig, prod-kubeconfig, kubeconfig-prod, kubeconfig.yaml. A script (update-kubeconfig) is
// none, nor is a package's folder (pkg/kubeconfig) in the project.
const KUBECONFIG = /(^|\/)(?:[^/]*\.|(?:prod(?:uction)?|stag(?:e|ing)|dev|admin)[_-])?kubeconfig(?:[._-](?:prod(?:uction)?|stag(?:e|ing)|dev|admin))?(?:\.ya?ml)?$/
const isKubeconfig = (path: string, world: World) => {
  if (!KUBECONFIG.test(path)) {
    return false
  }

  const cwd = norm(world.cwd)
  const own = path.startsWith(`${cwd}/`) ? path.slice(cwd.length) : path

  return !(own.endsWith('/kubeconfig') && /\/(?:pkg|internal|cmd)\/|\/src\/kubeconfig$/.test(own))
}
// The file's own name is a credential's.
const isNamed = (path: string, world: World) =>
  !(TOKEN_IN_ANY.test(path) && !path.startsWith(NOWHERE)) &&
  (SECRET_FILE.test(path) || isKubeconfig(path, world) || isSecretName(path.slice(path.lastIndexOf('/') + 1)) || (path.endsWith('/.yarnrc.yml') && path === `${norm(world.home)}/.yarnrc.yml`)) &&
  !NOT_SECRET.test(path)
// The names a backup was made from: credentials.bak, prod.tfvars~, server.key.old.2, x.tfstate-2024-12-01, vim's .credentials.swp
// and emacs' #credentials#. No file name is longer than 255.
const BACKUP = /(?:~|[._-](?:bak|backup|old|orig|save|sw[a-p])|[._-]\d[\d._-]*)$/
const unbacked = (path: string) => {
  const at = path.lastIndexOf('/') + 1
  let name = path.slice(at)
  const found: string[] = []

  if (name.length > 255) {
    return found
  }
  if (/^#.+#$/.test(name)) {
    name = name.slice(1, -1)
    found.push(name)
  }

  for (let round = 0; round < 3 && BACKUP.test(name); round++) {
    const isSwap = /\.sw[a-p]$/.test(name)

    name = name.replace(BACKUP, '')
    found.push(name, ...(isSwap ? [name.replace(/^\./, '')] : []))
  }

  return found.map(one => path.slice(0, at) + one)
}
const isSecretFile = (path: string, world: World) =>
  (isNamed(path, world) || unbacked(path).some(one => isNamed(one, world))) && !world.allow.some(one => one.test(path))

// A wildcard with each [set] in it written as ?, one character of a name. A set is read as bash and ripgrep read it: a ] that comes
// first is a member, and so is what a [:class:] holds. Undefined where a line of [ would be walked over and over.
const withoutSets = (glob: string): string | undefined => {
  let steps = 64 * glob.length + 4096
  const endOf = (from: number) => {
    let at = from + (/[!^]/.test(glob[from + 1] ?? '') ? 2 : 1)

    for (const first = at; at < glob.length && glob[at] !== '/' && steps > 0; at++, steps--) {
      if (glob[at] === ']' && at > first) {
        return at
      }

      // A class's name is short: [:alnum:], [.hyphen-minus.].
      const close = glob[at] === '[' && /[:=.]/.test(glob[at + 1] ?? '') ? glob.slice(at + 2, at + 34).indexOf(`${glob[at + 1]}]`) : -1

      at += close < 0 ? 0 : close + 3
    }

    // [] with nothing after it is a set of none to PowerShell's reading, as it was here.
    return glob[from + 1] === ']' ? from + 1 : -1
  }
  let found = ''

  for (let at = 0; at < glob.length; at++) {
    const end = glob[at] === '[' ? endOf(at) : -1

    found += end < 0 ? glob[at] : '?'
    at = Math.max(at, end)
  }

  return steps > 0 ? found : undefined
}
// A wildcard as tokens: a character, ? (one character of a name; a [set] is read as one), * (any run of them) or ** (any run).
const tokensOf = (glob: string) =>
  ((glob.includes('[') ? withoutSets(glob) : undefined) ?? glob).match(/\*\*+|[\s\S]/g)?.map(one => (one.startsWith('**') ? '**' : one)) ?? []
// A * in a listed credential name stands for one character or more: `~/.ssh/*` is tried against a key, not the bare folder.
// The listed names are few, and each is tried against every word: their tokens are kept.
const LISTED = new Map<string, string[]>()
const listedTokens = (glob: string) => {
  const found = LISTED.get(glob) ?? tokensOf(glob).flatMap(one => (one === '*' ? ['?', '*'] : [one]))

  LISTED.set(glob, found)

  return found
}
const takes = (token: string | undefined, char: string) => token === char || token === '**' || ((token === '?' || token === '*') && char !== '/')
/** The shortest path both wildcards match, or undefined: a breadth-first walk over the pairs of positions. */
const witness = (a: readonly string[], b: readonly string[]) => {
  // Two that end in different characters have none in common: most pairs are settled here.
  for (let i = 1; ; i++) {
    const [x, y] = [a.at(-i), b.at(-i)]

    if (x === undefined || y === undefined || /^[*?]/.test(x) || /^[*?]/.test(y)) {
      break
    } else if (x !== y) {
      return undefined
    }
  }

  const seen = new Set<number>()
  let layer: [number, number, string][] = [[0, 0, '']]

  while (layer.length > 0) {
    const next: [number, number, string][] = []

    // The layer grows while it is walked: a * that matches nothing adds a pair at the same length.
    for (const [i, j, text] of layer) {
      const [x, y] = [a[i], b[j]]

      if (seen.has(i * (b.length + 1) + j)) {
        continue
      }

      seen.add(i * (b.length + 1) + j)

      if (x === undefined && y === undefined) {
        return text
      }

      if (x === '*' || x === '**') {
        layer.push([i + 1, j, text])
      }

      if (y === '*' || y === '**') {
        layer.push([i, j + 1, text])
      }

      const char = x !== undefined && x.length === 1 && x !== '?' && x !== '*' ? x : y !== undefined && y.length === 1 && y !== '?' && y !== '*' ? y : 'a'

      if (takes(x, char) && takes(y, char)) {
        next.push([x === '*' || x === '**' ? i : i + 1, y === '*' || y === '**' ? j : j + 1, text + char])
      }
    }

    layer = next
  }

  return undefined
}

// A folder that could not be resolved (cd $DIR): any folder.
const NOWHERE = '**'
const isWild = (path: string) => /[*?[]/.test(path)
// The longest wildcard, and the most of them in one command, that are worked out; past that the answer is yes.
const MAX_GLOB = 260
const MAX_GLOBS = 32
const MAX_PLAIN = 1000
// The most folders listed for one command; past that the command is denied.
const MAX_LISTED = 64
const MAX_ENTRIES = 2000

const takesSecret = (path: string, world: World) => {
  const home = norm(world.home)
  const isNowhere = path === NOWHERE || path.startsWith(`${NOWHERE}/`)
  // A bare * in a project folder is how every file is listed or searched; it is not taken as aimed at the .env there.
  // shortcut: so `cat *` in a folder that holds a credential runs; the guard does not read the disk to see whether one is there.
  const name = path.slice(path.lastIndexOf('/') + 1)
  const isBare = /^\*+$/.test(name)

  if (isNowhere && isBare) {
    return false
  }

  const mine = tokensOf(path)
  const files = [
    ...HOME_NAMES.map(one => `${home}/${one}`),
    ...(isBare ? [] : [...ANY_NAMES, ...(/[.?[]/.test(name) ? ANY_ENDINGS : [])].map(one => `**/${one}`)),
    // In an unknown folder a name is tried against the named files, not against "anything in ~/.ssh".
    ...HOME_FILES.filter(one => !isNowhere || !one.endsWith('*')).map(one => `${home}/${one}`),
    // Not **/proc: src/**/* takes in no process.
    ...['', '?:'].flatMap(root => [`${root}/proc/*/environ`, `${root}/proc/*/task/*/environ`, ...(isNowhere ? [] : [`${root}/proc/registry**/environment/*`])]),
  ]

  return (
    files.some(file => {
      const found = witness(mine, listedTokens(file))

      return found !== undefined && isSecretFile(found, world)
    }) ||
    (!isNowhere && HOME_DIRS.some(dir => witness(mine, [...home + dir]) !== undefined))
  )
}

// cat * and cat prod* write no credential name: they are tried against the files the folder holds, once the guard has listed it.
// A wildcard in a folder's name (cat */prod*, envs/*/*) asks for every folder it takes in: namesUnder lists them. One whose last
// name writes a dot (src/*/*.ts) was tried against the credential names above.
const takesListed = (path: string, world: World) => {
  const at = path.lastIndexOf('/')
  const dir = path.slice(0, at) || '/'

  if (path.startsWith(NOWHERE) || (isWild(dir) && !/^[^.?[*]*\*[^.?[]*$|^token\.json$/.test(path.slice(at + 1)))) {
    return false
  }

  const written = world.cased.get(path) ?? path

  ;(world.isListing ? world.maybe : world.asked).set(dir, written.slice(0, written.lastIndexOf('/')) || '/')

  const name = tokensOf(path.slice(at + 1))
  // A file from a folder a wildcard took in is judged by its name, under a folder of no name of its own.
  const under = dir.replace(/[*?[\]]/g, 'x')

  return (world.files?.get(dir) ?? []).some(
    // A dot file counts in every shell: bash's * takes one under dotglob. The name is judged first: the match is the costly part.
    file => (isSecretFile(`${under}/${file.toLowerCase()}`, world) || world.links?.has(`${dir}/${file.toLowerCase()}`)) && witness(name, [...file.toLowerCase()]) !== undefined,
  )
}

// Whether a resolved path names a credential file, a folder of them, or a wildcard that takes one in.
const isSecret = (path: string, world: World) => {
  if (isSecretFile(path, world) || SECRET_DIR.test(path) || world.links?.has(path)) {
    return true
  }
  // Once per path, not once per folder: a long command names many paths.
  const home = norm(world.home)

  // A folder under the home folder that holds one of its credential files at any depth (~/.aws/cli, ~/.gnupg, gcloud's
  // legacy_credentials): a recursive search or copy of it reads the file.
  if (HOME_DIRS.some(dir => path === home + dir) || (path.startsWith(`${home}/`) && PROFILE_DIR.test(path.slice(home.length))) || (path.startsWith(`${home}/`) && HOME_FILES.some(file => `${home}/${file}`.startsWith(`${path}/`)))) {
    return true
  }

  if (!isWild(path)) {
    return false
  }

  // cd $DIR && python -c '...': each word of the code is **/word. Only the guard's own ** is a wildcard there: it takes none of the places.
  if (path.startsWith(`${NOWHERE}/`) && !isWild(path.slice(NOWHERE.length))) {
    const found = world.plain.get(path) ?? (path.length > MAX_GLOB || world.plain.size >= MAX_PLAIN || takesSecret(path, world))

    world.plain.set(path, found)

    return found
  }

  // A lister's pattern is kept apart: the same words of a program that reads files must still ask for the folder.
  const key = world.isListing ? `\0${path}` : path
  const known = world.globs.get(key) ?? (path.length > MAX_GLOB || world.globs.size >= MAX_GLOBS || takesSecret(path, world) || takesListed(path, world))

  world.globs.set(key, known)

  return known
}

// The paths one word of a command names: -Path:x, --file=x and if=x name x, a,b and {a,b} name two.
// a.{b,c} is a.b and a.c, and lists may nest or stand side by side. {a} is a to ripgrep; ${NAME} is a variable. Past MAX_BRACED
// words the answer is a credential file's name.
const MAX_BRACED = 256
const braced = (word: string) => {
  const words = [word]

  for (let i = 0; i < words.length; ) {
    const one = words[i] ?? ''
    const found = /\{([^{},]*,[^{}]*)\}|(?<!\$)\{([^{},]*)\}/.exec(one)

    if (found === null) {
      i++
    } else {
      words.splice(i, 1, ...(found[1] ?? found[2] ?? '').split(',').map(part => one.slice(0, found.index) + part + one.slice(found.index + found[0].length)))
    }
    if (words.length > MAX_BRACED) {
      return ['.env']
    }
  }

  return words
}

// An 8.3 short name (ENV~1, AWS~1, TERRAF~1.TFS) opens the long name it was cut from, its leading dot dropped: it is read as a
// wildcard over that name. The home folder's own (C:\Users\RUNNER~1) and git's HEAD~1 are left as they are.
const SHORT_NAME = /(?<=\/)([^./~]{1,6})~\d+(\.[^./]{1,3})?(?=\/|$)/g
const unshortened = (path: string, world: World) => {
  const home = norm(world.home)
  const at = path.startsWith(`${home}/`) ? home.length : 0

  return (
      path.slice(0, at) +
    path.slice(at).replace(SHORT_NAME, (short, base: string, ext = '') => (base === 'head' ? short : `*${base}*${ext}${ext ? '*' : ''}`))
  )
}

// PowerShell's provider-qualified path: FileSystem::.env, Microsoft.PowerShell.Core\FileSystem::C:\x.
const PROVIDER = /^(?:[\w.]+\\)?filesystem::/i
// A brace sequence (.e{n..n}v, x{1..3}) is read as a wildcard over what it expands to.
const SEQUENCE = /\{[^{}.]*(?:\.\.[^{}.]*)+\}/g
// host:.env (scp, rsync) and proj:.env (a PowerShell drive) name .env after the colon, which norm() reads as a stream name and
// drops: the part after it is read as a path too.
const REMOTE_NAME = /^[^\\/:]{2,}:(?![:\\/])(.+)$/
// Variables that hold a credential file's path, read as the file each names unless it is set, and ones that hold a folder's. The
// folder may be elsewhere, so the word is read as written too.
const PATH_VARS = new Map(
  Object.entries({
    kubeconfig: '.kube/config',
    google_application_credentials: '.config/gcloud/application_default_credentials.json',
    aws_shared_credentials_file: '.aws/credentials',
    aws_web_identity_token_file: '.aws/credentials',
    netrc: '.netrc',
    pgpassfile: '.pgpass',
    npm_config_userconfig: '.npmrc',
    appdata: 'AppData/Roaming',
    localappdata: 'AppData/Local',
    xdg_config_home: '.config',
    docker_config: '.docker',
    cloudsdk_config: '.config/gcloud',
    gnupghome: '.gnupg',
  }),
)
const PATH_VAR_NAMES = [...PATH_VARS.keys()].join('|')
const PATH_VAR = new RegExp(
  String.raw`^(?:\$\{(?:env:)?(${PATH_VAR_NAMES})(?:[^}\w][^}]*)?\}|\$(?:env:)?(${PATH_VAR_NAMES})(?!\w)|%(${PATH_VAR_NAMES})%)`,
  'i',
)
const pathVar = (word: string, { home }: World) => {
  const found = PATH_VAR.exec(word)

  return found === null ? [] : [`${home}/${PATH_VARS.get((found[1] ?? found[2] ?? found[3] ?? '').toLowerCase())}${word.slice(found[0].length)}`]
}
// A set is one character, read before the word is split: it may hold a comma or a :. One with a comma is read as written too.
const pathsOf = (word: string, world: World) =>
  (word.includes('[') ? [...(word.includes(',') ? [word] : []), withoutSets(word) ?? '.env'] : [word])
    .flatMap(one => braced(one.replace(/["']/g, '').replace(SEQUENCE, '*').replace(HOME_VAR, world.home)))
    .flatMap(one => one.split(','))
    .flatMap(one => [one, ...(REMOTE_NAME.exec(one)?.slice(1) ?? [])])
    .map(one => one.replace(/^--?[\w-]+[=:](?![\\/])/, '').replace(/^\w+=/, '').replace(PROVIDER, '').replace(HOME_VAR, world.home))
    .flatMap(one => [one, ...pathVar(one, world)])
    .map(one => one.replace(/[{}]/g, ''))
    .filter(Boolean)
    .map(one => unshortened(resolve(one, world), world))

// env=vault and a,b may each be one name, which pathsOf() takes apart. One in braces is a list.
const wholeOf = (word: string, world: World) => (/[=,]/.test(word) && !/^-|[{}]/.test(word) ? [resolve(word.replace(/["']/g, ''), { ...world, spelled: undefined })] : [])
// A wildcard in such a folder: env=vault/p*. A script or a pattern (/^[a-z]*,/) is no path.
const UNDER_WHOLE = /^[\w./:\\-]*[=,][\w./\\=,-]*[\\/][\w.*?-]*[*?][\w.*?-]*$/

// Each word is judged once per world: a long command repeats its words.
const JUDGED = new WeakMap<World, Map<string, string | undefined>>()
const secretIn = (words: readonly string[], world: World) => {
  const judged = JUDGED.get(world) ?? new Map<string, string | undefined>()

  JUDGED.set(world, judged)

  for (const word of words) {
    const found = judged.has(word)
      ? judged.get(word)
      : (pathsOf(word, world).find(path => isSecret(path, world)) ??
        (UNDER_WHOLE.test(word) && word.length <= MAX_GLOB ? wholeOf(word, world).find(path => takesListed(path, { ...world, isListing: true })) : undefined))

    judged.set(word, found)
    if (found !== undefined) {
      return found
    }
  }

  return undefined
}

// Programs that print what a file holds. Ones that only use a file (terraform -var-file, ssh -i, git, aws) or only look at
// it (ls, stat, Test-Path, wc) are not here.
// shortcut: an interpreter given its own code (python -c, node -e, openssl, tar then cat) is not followed beyond READ_CALL;
// no parser fixes that: for it, keep the files out of the account Claude runs as.
const READER = bin(
  'cat|tac|nl|rev|type|gc|Get-Content|head|tail|less|more|bat|batcat|base64|base32|basenc|uuencode|xxd|od|hd|hexdump|strings|Format-Hex|fhx|certutil|cut|paste|fold|fmt|pr|expand|column|iconv|zcat|sort|uniq|shuf|diff|sdiff|cmp|comm|join|fc|ex|dd|Import-Csv|ipcsv|most|look|pg|ul|unexpand|tsort|ptx|' +
    // Pretty printers, viewers and converters that print the file they are handed.
    'john|unshadow|hexyl|gron|fx|jless|dasel|mlr|xsv|qsv|csvlook|csvcat|glow|mdcat|vimcat|ccat|pygmentize|chroma|highlight|lolcat|delta|difft|colordiff|tomlq|xq|pandoc|xmllint|bc|dc|m4|cpp|enscript|' +
    'ed|red|pv|zless|zmore|bzcat|bzless|bzmore|xzcat|xzless|xzmore|lzcat|lzless|zstdcat|zstdless|lz4cat|' +
    // GNU's tools as Homebrew and MacPorts name them (gcat, ghead, gzcat, gdiff).
    'g(?:cat|tac|nl|head|tail|base64|base32|basenc|od|cut|paste|fold|fmt|pr|expand|unexpand|tsort|ptx|sort|uniq|shuf|comm|join|dd|zcat|strings|diff|sdiff|cmp)',
)
const RG = bin('rg')
const GREP = bin('g?grep|g?egrep|(?:bz|xz|lz|zstd|z)[ef]?grep|pcre2?grep')
// Their first plain argument is a pattern or script, not a file: `rg "\.tfvars" docs` searches for the name.
// perl and ruby are here for -pe and -ne, which print the files after the code.
const PATTERN_FIRST = bin('g?fgrep|ag|ack|ugrep|ug|awk|gawk|mawk|nawk|original-awk|goawk|jq|gojq|jaq|perl|ruby')
// Their options are whole words (-CaseSensitive), so no letter in one is a short flag.
const PS_PATTERN_FIRST = bin('findstr|Select-String|sls')
const EDITOR = bin('sed|gsed|yq')
const SED = bin('sed|gsed')
// An edit in place prints nothing. -i after -- is a file, after -e a script, and yq's -i=false is no edit in place.
const isInPlace = (args: readonly string[]) => {
  const options = args.slice(0, args.includes('--') ? args.indexOf('--') : undefined)

  return options.some((arg, i) => /^(-i|--in-place)/.test(arg) && !/^-[nErsz]*[efl]$/.test(options[i - 1] ?? '')) && !options.some(arg => /^-i=(0|f|false)$/i.test(arg))
}
// sed -i.bak leaves the file as it was under the name the suffix makes (a * in it is the file's own name): each file and its copy.
// BSD's sed takes the suffix as the next word.
const sedBackups = (args: readonly string[]) => {
  const at = args.findIndex((arg, i) => /^(-[nErsuz]*i|--in-place)/.test(arg) && !/^-[nErsz]*[efl]$/.test(args[i - 1] ?? ''))
  const next = args[at] === '-i' && /^\.\w/.test(args[at + 1] ?? '') ? args[at + 1] : undefined
  const suffix = next ?? /^(?:-[nErsuz]*i|--in-place=)([\s\S]+)$/.exec(args[at] ?? '')?.[1]

  return suffix === undefined
    ? []
    : operands(args.filter((_, i) => i !== at && (next === undefined || i !== at + 1)))
        .filter(arg => !arg.startsWith('-'))
        .map(file => {
          const from = file.search(/[^\\/]*$/)
          const name = suffix.includes('*') ? suffix.replaceAll('*', () => file.slice(from)) : file.slice(from) + suffix

          return [file, name.includes('/') ? name : file.slice(0, from) + name]
        })
}
// The scripts on a sed's line: its -e and --expression values, or else its first word; BSD's -i takes a suffix as a word before it.
const sedScripts = (args: readonly string[]) => {
  const given = args.flatMap((arg, i) => {
    const glued = /^(?:-[nErsz]*e|--e\w*=)([\s\S]+)$/.exec(arg)?.[1]

    return glued !== undefined ? [glued] : /^(-[nErsz]*e|--e\w*)$/.test(arg) ? [args[i + 1] ?? ''] : []
  })
  const plain = args.filter(arg => !arg.startsWith('-'))

  return given.length > 0 ? given : plain.slice(0, /^(\.[\w.]*)?$/.test(plain[0] ?? '') ? 2 : 1)
}
// One command of a sed script at a time, so that text inside an address, an s or y command or an a, i or c line is no command. The
// file an r, R, w or W, or an s command's w flag, names runs to the line's end.
const SED_COMMAND =
  /\/(?:\\[\s\S]|[^\\/\n])*\/|\\([^\n\\])(?:\\[\s\S]|(?!\1)[^\\\n])*\1|[sy]([^\n\\])(?:\\[\s\S]|(?!\2)[^\\])*\2(?:\\[\s\S]|(?!\2)[^\\])*\2[\dgpiIeMm]*(?:(w)[^\n]*)?|[aic](?=[ \t\\])(?:\\\n|[^\n])*|([rRwW])[ \t]*([^\n]*)|[\s\S]/g
// A longer script counts as one that writes: a delimiter that never closes is looked for from each place it stands.
const MAX_SED = 8192
const sedFiles = (args: readonly string[]) => {
  const scripts = sedScripts(args)

  if (scripts.some(script => script.length > MAX_SED)) {
    return { isWriting: true, reads: [] }
  }

  const commands = scripts.flatMap(script => [...script.matchAll(SED_COMMAND)])

  return {
    isWriting: commands.some(([, , , flag, command]) => flag !== undefined || /^w$/i.test(command ?? '')),
    // GNU sed's name runs to the line's end; BSD's r .env;p too, but a ; or } may end it elsewhere.
    reads: commands.flatMap(([, , , , command, file = '']) => (/^r$/i.test(command ?? '') ? [file.trim(), file.replace(/[;}][\s\S]*$/, '').trim()] : [])).filter(Boolean),
  }
}
// The files an awk program opens by name: the strings of one that calls getline or sets ARGV, and the values handed to it by -v. Strings
// side by side are one ("vault/" "." "env"), and an escape is its character ("vault/.en\166"). gawk -i runs a file, whose lines its
// errors print.
const AWKS = bin('awk|gawk|mawk|nawk|original-awk|goawk')
const joinedStrings = (arg: string) =>
  arg
    .replace(/"[ \t]*"/g, '')
    .replace(/\\(?:x([\da-f]{1,2})|([0-7]{1,3})|\/)/gi, (_, hex?: string, octal?: string) => (hex ? String.fromCharCode(parseInt(hex, 16)) : octal ? String.fromCharCode(parseInt(octal, 8)) : '/'))
// gawk opens a connection by a file's name.
const AWK_NETWORK = /\/inet[46]?\/(?:tcp|udp)\//
const awkFiles = (args: readonly string[]) => [
  ...args.filter((_, i) => /^(?:-i|--include)$/.test(args[i - 1] ?? '')),
  ...(args.some(arg => /\bgetline\b|\bARGV\b/.test(arg))
    ? args.flatMap(arg => [arg, joinedStrings(arg)]).flatMap(arg => [...[...arg.matchAll(/"((?:\\[\s\S]|[^"\\])*)"/g)].flatMap(([, text = '']) => text.split(/\s+/)), ...(/^(?:-v)?\w+=([\s\S]*)$/.exec(arg)?.slice(1) ?? [])])
    : []),
]
// The databases a sqlite3 line opens, and the files its dot commands and ATTACH name; its SQL is no file.
const sqliteFiles = (args: readonly string[]) =>
  args.flatMap(arg =>
    /^\s*(\.(open|read|restore|import)|attach)\s/i.test(arg)
      ? arg.split(/[\s'";]+/).slice(1)
      : arg.startsWith('-') || (/\s/.test(arg) && /^\s*(\.|--|\/\*|(select|insert|update|delete|replace|create|drop|alter|pragma|with|vacuum|explain|begin|analyze|reindex)\b)/i.test(arg))
        ? []
        : [arg],
  )
// jq's and yq's -C and -e take no value, as grep's do: every word but the first plain one is a file, whatever operands() makes of it.
const filterFiles = (args: readonly string[]) => {
  const first = args.findIndex(arg => !arg.startsWith('-'))

  return args.filter((arg, i) => i !== first && !arg.startsWith('-'))
}
// yq v4 takes the file alone (yq ~/.kube/config): one plain word is the file, unless it reads as an expression (.a.b). One that is
// a credential file's name (.env) is the file too, as yq opens it when it is there, but not where yq is handed its input.
const yqFile = (args: readonly string[], isFed: boolean) => {
  const plain = args.filter(arg => !arg.startsWith('-'))
  const [only = ''] = plain

  return plain.length === 1 && (!/^\.[^\\/]*$/.test(only) || (!isFed && SECRET_FILE.test(only) && !NOT_SECRET.test(only))) ? plain : []
}
// By case: grep's -a, -b, -c and -F take no value, and one read as taking it let the file pass for the pattern. -T and -E take one
// only in rg, so they are left out.
// -d recurse and --directories=recurse are -r spelled out, and GNU takes any prefix of a long option. A number may end a cluster (-rnA2).
const isRecursive = (args: readonly string[]) =>
  args.some(
    (arg, i) =>
      (/^-[a-zA-Z0-9]+$/.test(arg) && /[rR]/.test(arg)) ||
      /^(--rec\w*|--der[\w-]*|--dir\w*=rec\w*)$/.test(arg) ||
      (/^(-[a-zA-Z0-9]*d|--dir\w*)$/.test(arg) && /^rec/.test(args[i + 1] ?? '')),
  )
const isValueFlag = (arg: string) =>
  /^(-[ABCmtgf]|--(after-context|before-context|context|max-count|type|type-not|glob|iglob|file))$/.test(arg) || /^-((literal)?path|context)$/i.test(arg)
const operands = (args: readonly string[], hasShortFlags = true) => {
  // -e KEY and -f patterns, alone or ending a cluster (-ie KEY), name the pattern in the next word.
  const flagged = args.findIndex(arg => (hasShortFlags && /^(-[a-zA-Z]*[ef]|--regexp|--file)$/.test(arg)) || /^-patt\w*$/i.test(arg))
  // The value of -A 2, -t md or -g '*.tf' is not the pattern; -g's stays, since it names files.
  const first = args.findIndex((arg, i) => !arg.startsWith('-') && !isValueFlag(args[i - 1] ?? ''))
  const dashes = args.indexOf('--')

  // grep -- -c .env: the word after -- is the pattern, whatever it looks like, so the first plain word is a file.
  if (flagged < 0 && dashes >= 0 && first > dashes && args[dashes + 1]?.startsWith('-')) {
    return args
  }

  // Glued on (-eKEY, --file=x) the pattern is no word of its own, so every bare word is a file.
  // GNU takes any prefix (--regex=x), sed has --expression=, gawk --source=, and PowerShell -Pattern:x.
  return args.some(arg => /^-patt\w*:./i.test(arg) || (hasShortFlags && /^(--(reg\w*|fil\w*|exp\w*|sou\w*)=|-[a-zA-Z]*[ef][^-])/.test(arg)))
    ? args
    : args.filter((_, i) => i !== (flagged >= 0 ? flagged + 1 : first))
}

// rg's -ttf is -t tf, not an -f that takes the next word. The words main's reading keeps are kept too.
const rgPlain = (args: readonly string[]) => args.map(arg => (/^-[a-zA-Z]+[ef]$/.test(arg) && /^-[^ABCEMTdgjmrtef]*[ABCEMTdgjmrt]/.test(arg) ? '--type=x' : arg))
const rgOperands = (args: readonly string[]) => {
  const plain = rgPlain(args)

  return plain.every((arg, i) => arg === args[i]) ? operands(args) : [...operands(args), ...operands(plain)]
}

// The one read of a credential file that runs: its variable names, without the values.
const NAMES_PATTERN = /^\^(\[A-Za-z_\]\[A-Za-z0-9_\]\*|\\w\+)( \*)?=$/
// grep's options that take the next word, alone or ending a cluster, and rg's own: a -c or -l after one is its value, and one after
// -- is a pattern or a file.
const VALUED =
  /^(-[a-zA-Z0-9]*[efmABCDd]|-[gt]|--(reg\w*|file|lab\w*|max-\w+|after-\w+|before-\w+|context|inc\w*|exc[\w-]*|binary-\w+|dev\w*|dir\w*|group-\w+|i?glob|type(-\w+)?|encoding|engine|sortr?|replace|threads|colors|pre(-glob)?|ignore-file|path-separator|(dfa|regex)-size-limit|field-[\w-]+|hostname-bin|hyperlink-format))$/
const isNamesOnly = (words: readonly string[], isRg = false) => {
  const args = words
    .slice(0, words.includes('--') ? words.indexOf('--') : undefined)
    .filter((_, i, all) => !VALUED.test(all[i - 1] ?? '') && !(isRg && /^-[a-zA-Z0-9]*[EjMTr]$/.test(all[i - 1] ?? '')))

  return printsNames(args) || (args.length === words.length && printsVariables(args))
}
const printsNames = (args: readonly string[]) =>
  // -q, -c and -l answer whether or where, and print no line of the file. Before them in a cluster only flags that take no
  // value: in -esecret the c is part of the pattern.
  args.some(arg => /^(-[hHiInsvwxEFPz]*[qcl][a-zA-BD-Z]*|--quiet|--count|--files-with-matches)$/.test(arg))
const printsVariables = (args: readonly string[]) =>
  args.some(arg => /^-[EPh]*o[EPh]*$/.test(arg)) &&
  args.filter(arg => arg.startsWith('-')).every(arg => /^-[oEPh]+$/.test(arg)) &&
  NAMES_PATTERN.test(args.find(arg => !arg.startsWith('-')) ?? '')

// A copy, move or link out of a credential file leaves the content where a later read finds it.
const COPIER = bin('cp|copy|Copy-Item|cpi|mv|move|Move-Item|mi|ren|Rename-Item|rni|ln|install|rsync|scp|xcopy|Compress-Archive')
// The copiers whose words come in another order, each put in cp's: sources first, the target last.
// robocopy src dst [files] /switches copies src\file to dst.
const robocopied = (args: readonly string[]) => {
  const [from = '', to = '', ...files] = args.filter(arg => !/^\/[a-z]+(:\S*)?$/i.test(arg))

  return [...(files.length > 0 ? files.map(file => `${from}/${file}`) : [from]), to]
}
// mklink [/d|/h|/j] link target names the link first.
const mklinked = (args: readonly string[]) => args.filter(arg => !/^\/[a-z]$/i.test(arg)).reverse()
// zip [-flags] out.zip files names the archive first; what follows -x or -i, up to the next option, is a filter, and -P, -b,
// -n, -t, -O take a value. An archive named - is stdout: zip -0 - .env prints the file.
const zipped = (args: readonly string[]) => {
  let isFilter = false
  const words = args.filter((arg, i) => {
    if (arg.startsWith('-') && arg !== '-') {
      isFilter = /^(-[xi]|--(exclude|include))$/.test(arg)

      return false
    }

    return !isFilter && !/^(-[PbntO]|-tt|--(password|temp-path|suffixes|output-file))$/.test(args[i - 1] ?? '')
  })

  return [...words.slice(1), words[0] ?? '']
}
// 7z a out.7z files (and u) names the archive first too.
const sevenZipped = (args: readonly string[]) => {
  const [command = '', archive = '', ...files] = args.filter(arg => !arg.startsWith('-'))

  return /^[au]$/i.test(command) ? [...files, archive] : []
}
// fsutil hardlink create new existing names the link first; esentutl /y src /d dst copies src.
const hardlinked = (args: readonly string[]) => (/^hardlink$/i.test(args[0] ?? '') && /^create$/i.test(args[1] ?? '') ? [args[3] ?? '', args[2] ?? ''] : [])
const esentCopied = (args: readonly string[]) => (args.some(arg => /^\/y$/i.test(arg)) ? args.filter(arg => !/^\/\w+$/.test(arg)) : [])
// gzip -c .env, split -l 9 .env part_: what they compress or cut is printed or copied; each of their plain words is read.
const PACKER = bin('gzip|gunzip|bzip2|xz|zstd|lz4|brotli|pigz|compress|split|csplit')
const optionOf = (args: readonly string[], flag: RegExp) => {
  const at = args.findIndex(arg => flag.test(arg))

  return at < 0 ? undefined : args[at + 1]
}
// New-Item -ItemType SymbolicLink -Path link -Target file, or -Value:file; PowerShell takes any prefix of a name (-Val, -Tar).
const linked = (args: readonly string[]) => {
  const target = optionOf(args, /^-(t[arget]{0,5}|v[alue]{0,4})$/i) ?? args.find(arg => /^-(t[arget]{0,5}|v[alue]{0,4}):/i.test(arg))?.replace(/^-\w+:/, '')

  return target !== undefined && args.some(arg => /^(-\w+:)?(symboliclink|hardlink|junction)$/i.test(arg)) ? [target, optionOf(args, /^-(path|name)$/i) ?? ''] : []
}
// tar -czf out.tgz src (or tar czf, or --create --file=out.tgz): a create; - or no file is stdout.
// -r and -u add to an archive as -c makes one.
// -cf- and -cfout.tar are -cf - and -cf out.tar.
const TAR_GLUED = /^(-(?:(?![CTXbgIKNVHLF\d_])\w)*?f)([\s\S]*[^A-Za-z][\s\S]*)$/
const tarSplit = (args: readonly string[]) => args.flatMap(arg => TAR_GLUED.exec(arg)?.slice(1) ?? [arg])
// GNU tar takes an --exclude for the names after it: one behind the first folder leaves nothing of it out.
const beforeNames = (args: readonly string[]) => {
  const at = args.findIndex(
    (arg, i) => i > 0 && !arg.startsWith('-') && !(i === 1 ? /^(-?[A-Za-z]*[fC]|[A-Za-z]*[fC][A-Za-z]*)$/ : /^-[A-Za-z]*[fCTXbgIKNVHLF]$/).test(args[i - 1] ?? '') && !/^--(exclude|exclude-from|file|dir\w*|files-from|transform|xform|owner|group|mode|mtime|newer|format|use-compress-program)$/.test(args[i - 1] ?? ''),
  )

  return at < 0 ? args : args.slice(0, at)
}
const tarred = (written: readonly string[]) => {
  const args = tarSplit(written)
  const isFlags = (arg: string, i: number) => arg.startsWith('-') || i === 0

  if (!args.some((arg, i) => isFlags(arg, i) && (/^-?[A-Za-z]+$/.test(arg) ? /[cru]/.test(arg) : /^--(create|append|update)$/.test(arg)))) {
    return []
  }

  const at = args.findIndex((arg, i) => isFlags(arg, i) && /^(-?[A-Za-z]*f|--file)$/.test(arg))
  const file = args.find(arg => arg.startsWith('--file='))?.slice(7) ?? (at < 0 ? '-' : (args[at + 1] ?? '-'))

  // The names after -C dir (-Cdir, --directory=dir) are read in that folder, and a second -C in the first's.
  // shortcut: a chain of folders over 256 characters starts again, raise it if a real path is longer
  const inDirs: string[] = []
  let dir = ''

  args.forEach((arg, i) => {
    const before = args[i - 1] ?? ''
    const isNext = /^(-[A-Za-z]*C|--dir\w*)$/.test(before) || (i === 1 && /^[A-Za-z]*C$/.test(before))
    const moved = isNext ? arg : /^(?:-[A-Za-z]*C|--dir\w*=)([\s\S]+)$/.exec(arg)?.[1]

    if (moved !== undefined) {
      dir = dir === '' || isAbsolute(moved.replace(HOME_VAR, '/')) || dir.length > 256 ? moved : `${dir}/${moved}`
      inDirs.push(dir)
    } else if (dir !== '' && !isFlags(arg, i) && (at < 0 || i !== at + 1) && !isAbsolute(arg)) {
      inDirs.push(`${dir}/${arg}`)
    }
  })

  return [...args.filter((arg, i) => !isFlags(arg, i) && (at < 0 || i !== at + 1)), ...inDirs, file]
}
// tar -xOf x.tgz .env (or xOf, --extract --to-stdout, or --to-command=cat) prints the members it names.
const untarred = (args: readonly string[]) => {
  const flags = args.filter((arg, i) => arg.startsWith('-') || i === 0)
  const short = flags.filter(arg => /^-?[A-Za-z]+$/.test(arg)).join('')
  const isPrinted =
    (/x/.test(short) || flags.some(arg => /^--(extract|get)$/.test(arg))) && (/O/.test(short) || flags.some(arg => /^--(to-stdout|to-command)(=|$)/.test(arg)))

  return isPrinted ? args.filter((arg, i) => !arg.startsWith('-') && i > 0) : []
}
// A saved Terraform plan is a zip that holds the prior state as its tfstate member: unzip -p plan.out tfstate, unzip -c tfplan
// and tar -xOf plan.tfplan print it.
const SAVED_PLAN = /(^|[\\/.])(tf)?plan(\.(out|bin|zip))?$/i
const members = (words: readonly string[], archives = words) => [
  ...words.map(word => (/^tfstate(-prev)?$/i.test(word) ? `${word}.tfstate` : word)),
  ...(archives.some(word => SAVED_PLAN.test(word)) ? ['terraform.tfstate'] : []),
]
// git show rev:.env, cat-file -p :.env, and diff, blame, archive, format-patch --stdout or log -p naming one print its content,
// now or as it was. rev-parse rev:.env names the blob for a cat-file to print.
// diff-tree, diff-index and annotate print as diff and blame do.
// fast-export HEAD -- .env prints the committed blob. interpret-trailers and merge-file print a file, and hash-object -w stores one
// as a blob for cat-file to print. reflog -p is log -p, and config -f prints an ini file (.my.cnf, .pypirc) as settings.
const storesBlob = (args: readonly string[]) => says(args, / hash-object /) && args.some(arg => /^-[a-z]*w/.test(arg))
// The files git config is told to read: -f x, -lf x, -fx, --file=x (or a prefix of it), --blob x, -c include.path=x.
const configFiles = (args: readonly string[]) =>
  args.flatMap((arg, i) => {
    const [found, , glued] = /^(-[elz]*f|--(?:fi(?:le?)?|bl(?:ob?)?)(?:=|$)|include\.path=)([\s\S]*)$/i.exec(arg) ?? []

    return found === undefined ? [] : [glued || (args[i + 1] ?? '')]
  })
// feature/kubeconfig and main...kubeconfig are revisions, and -S kubeconfig is text: no kubeconfig file. After --, after a colon, in blame
// and written ./x or as a whole path the word is a file.
// shortcut: git diff HEAD out/kubeconfig, with no -- before it, is read as a revision too; ask the disk if one is seen to leak.
const revisionsOut = (args: readonly string[]) => {
  const dashes = args.indexOf('--')

  return args.includes('--no-index') || !args.some(arg => /kubeconfig/i.test(arg)) || says(args, / (blame|annotate) /)
    ? args
    : args.flatMap((arg, i) => {
        if (dashes >= 0 && i > dashes) {
          return [arg]
        }
        if (/^[^:-][^:]*kubeconfig:./i.test(arg)) {
          return [arg.slice(arg.indexOf(':') + 1)]
        }

        const isRevision = /^(?![./~$%]|[a-z]:|[^:]*\.kube\/)[^:]*(?:\/|\.\.)[^/:]*$/i.test(arg) || /^(-S|-G|--grep|--author)$/.test(args[i - 1] ?? '')

        return isRevision && KUBECONFIG.test(arg.toLowerCase()) ? [] : [arg]
      })
}
// git blame prints the lines of --contents=x (or a prefix of it), and names those of a revision list it cannot read.
const BLAMED = /^(?:--con[a-z]*=|--ignore-revs[a-z-]*=|blame\.[a-zA-Z]+=|-[a-zA-Z]*S)([\s\S]+)$/
const gitShown = (args: readonly string[]) => [
  ...shownBy(args),
  ...(says(args, / (blame|annotate) /) ? args.flatMap(arg => BLAMED.exec(arg)?.slice(1) ?? []) : []),
  // git config blame.ignoreRevsFile x: the next git blame reads it.
  ...(says(args, / config /) ? args.filter((_, i) => /^blame\.ignorerevsfile$/i.test(args[i - 1] ?? '')) : []),
]
const shownBy = (args: readonly string[]) =>
  says(args, / (show|cat-file|diff|diff-tree|diff-index|diff-files|difftool|range-diff|blame|annotate|archive|rev-parse|fast-export|interpret-trailers|merge-file) /) ||
  storesBlob(args) ||
  (says(args, / format-patch /) && args.includes('--stdout')) ||
  // status -v prints what is staged, and stash list takes log's options.
  (says(args, / status /) && args.some(arg => /^(?:-[a-zA-Z]*v|--v)/.test(arg))) ||
  (says(args, / (log|whatchanged|reflog|stash list) /) &&
    args.some(arg => /^(-[abRswWz]*[pu]\w*|--binary|-c|-m|-U\d*|--cc|--dd|--remerge-diff|--unified(=\d+)?|--patch(-with-\w+)?|--word-diff(=\S*)?|--color-words(=\S*)?|-L\S*)$/.test(arg)))
    ? revPaths(revisionsOut(args))
    : // git grep x HEAD -- .env and --no-index print the lines of the file it names, as it was or is; its pattern is no path.
      // A plain git grep TODO is left to .gitignore, as rg is.
      says(args, / grep /)
      ? revPaths(grepped(args.slice(args.indexOf('grep') + 1)))
      : says(args, / config /)
        ? configFiles(args).flatMap(file => revPaths([file]))
        : []
// dev~1, main^ and dev~1:README.md are revisions, not 8.3 short names: only the path after the colon is read. With --no-index
// the words are files.
const REVISION = /^[^:]*[~^]\d*(:|$)/
const revPaths = (args: readonly string[], isFiles = args.includes('--no-index')) =>
  args
    // HEAD:a..HEAD:b is two files.
    .flatMap(arg => (isFiles ? [arg] : [...new Set([arg, ...arg.split(/\.{2,3}(?=[^:]*:)/)])]))
    // log -L1,5:.env names its file after the range.
    .map(arg => (/^-L[^:]*:/.test(arg) ? arg.slice(2) : arg))
    .filter(arg => !arg.startsWith('-'))
    .flatMap(arg =>
      !isFiles && REVISION.test(arg)
        ? arg.includes(':')
          ? [arg.slice(arg.indexOf(':') + 1), arg.slice(arg.lastIndexOf(':') + 1)]
          : []
        : [arg, arg.slice(arg.indexOf(':') + 1), arg.slice(arg.lastIndexOf(':') + 1)],
    )
// After -- every word is a path; before it, the pattern is dropped as grep's is.
const grepped = (args: readonly string[]) => {
  const at = args.indexOf('--')

  return at < 0 ? operands(args) : [...operands(args.slice(0, at)), ...args.slice(at + 1)]
}
// How a copier's line may name its target, each a line copiedOut() reads. cp's, mv's and ln's -T takes no value, nor does rsync's and
// scp's -t; -t/tmp, -rt /tmp and --target=/tmp name the target as -t /tmp does; the value of an option at the end (-S .bak) is no
// target; one name alone is copied to its own name in the current folder.
const copyLines = (args: readonly string[]) => {
  const plain = args.filter(arg => arg !== '-T')
  const isValued = (arg = '') => /^(-S|--(suffix|exclude|include|filter|rsh))$/.test(arg) || /^-(exc|inc|fil|cre)\w*$/i.test(arg)
  let end = args.length

  while (end > 2 && isValued(args[end - 2])) {
    end -= 2
  }

  return [args, ...(plain.length < args.length ? [plain] : []), ...(end < args.length ? [args.slice(0, end)] : [])]
}
const TARGET_FLAG = /^(-[abdfiHlLnPpRrsTuvxZDC]*t|--t[\w-]*=?)(?!-)([\s\S]*)$/
const targeted = (args: readonly string[]) =>
  args.flatMap(arg => {
    const [, flag, dir = ''] = /^-(lit\w*|path)$/i.test(arg) ? [] : (TARGET_FLAG.exec(arg) ?? [])

    return flag === undefined ? [arg] : dir === '' ? ['-t'] : ['-t', dir]
  })
// host:path, rsync://host and \\host\share, but not $env:TEMP, a provider's path or \\?\C:\x.
const isRemote = (word = '') => /^(\\\\|\/\/)[^\\/]|^[^\\/:]{2,}:/.test(word)
const isElsewhere = (word: string) => isRemote(word.replace(PROVIDER, '')) && !/^(\$\{?env:|[\\/]{2}[?.][\\/])/i.test(word)
const copiedOut = (args: readonly string[], world: World) => {
  const flag = args.findIndex(arg => /^(-(des|new)\w*|-t|--target-directory)$/i.test(arg))
  const plain = args.flatMap((arg, i) => (!/^-[\w-]+$/.test(arg) && (flag < 0 || i !== flag + 1) ? [i] : []))
  // By its place: the last word may be the source's name again.
  const at = flag >= 0 ? flag + 1 : (plain.find(i => /^-(des|new)\w*:/i.test(args[i] ?? '')) ?? plain.at(-1) ?? -1)
  const to = args[at]
  // Where paths have no drive letters, h: is a host.
  const isSent = isElsewhere((to ?? '').replace(/^-\w+:/, '')) || (world.cwd.startsWith('/') && /^[a-z]:/i.test(to ?? '')) || args.some(arg => /^-tos\w*(:|$)/i.test(arg))
  // Not under a backup's name (x.tfstate.bak): the other mods know a credential file by its own.
  const isBackup = (path: string) => isSecretFile(path, world) && !isNamed(path, world)
  const targets = to === undefined || secretIn([to], world) === undefined ? undefined : pathsOf(to, world)
  const isInFile = targets?.some(path => isSecretFile(path, world))
  // .env to .env.bak, or state to its backup, stays guarded where it lands. Only if its name is guarded in the target too, which
  // may be a folder (~/.config, d.env): ~/.aws/credentials copied into ~/.config is ~/.config/credentials, which is not.
  const isKept = (from: string) => {
    const under = `${(to ?? '').replace(/[\\/]+$/, '')}/${from.slice(from.lastIndexOf('/') + 1)}`

    return (
      !isSent &&
      targets !== undefined &&
      (isBackup(from) || !targets.some(isBackup)) &&
      (isWild(from.slice(from.lastIndexOf('/') + 1))
        ? isInFile && pathsOf(under, world).some(path => isSecretFile(path, world))
        : (isSecretFile(from, world) || !isInFile) && secretIn([under], world) !== undefined)
    )
  }

  // Every source is judged: the first may stay guarded where the second does not.
  for (const word of plain.filter(i => i !== at).map(i => args[i] ?? '')) {
    const out = secretIn([word], world) === undefined ? undefined : pathsOf(word, world).find(path => isSecret(path, world) && !isKept(path))

    if (out !== undefined) {
      return out
    }
  }

  return undefined
}

// A file read by code handed to an interpreter: [IO.File]::ReadAllText, open(), readFileSync, require(), python -m json.tool.
// In any case: PowerShell does not tell [IO.File]::readalltext from ReadAllText.
// Deno.readTextFile, Bun.file(), python -m json (3.14's name for json.tool). require() only when its argument is the file:
// require('dotenv').config({ path: '.env.test' }) loads it into the environment and prints nothing.
// WebClient's UploadFile sends one.
const READ_CALL =
  /ReadAll(Text|Bytes|Lines)|UploadFile|ReadLines|OpenText|OpenRead|StreamReader|ReadToEnd|readFileSync|readFile\b|readTextFile|Bun\.file\(|createReadStream|\bopen\(|read_text|read_bytes|file_get_contents|(File|IO)\.read|\[(system\.)?io\.file(info)?\]::(copy|move|replace|open)|(?<![\w-])-m\s*(json|base64)\b|dotenv_values|dotenv\.parse|\.download(?:string|data)\w*\(\s*["'](?!https?:)|(?:\[|new-object\s+)[\w.]*filestream/i
// A path in base64 or hex, or undefined for anything else. PowerShell's Unicode puts a zero byte after each character.
const decodedPath = (text: string) => {
  try {
    const bytes = /^(?:[2-7][\da-f])+$/i.test(text) ? text.replace(/../g, pair => String.fromCharCode(parseInt(pair, 16))) : atob(text.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/'))
    const name = bytes.replace(/\0/g, '').trimEnd()

    // .env is the shortest name looked for; a plain word that decodes to .. or ~ is none.
    return /^[\w ./:\\@%+=,~-]{4,}$/.test(name) && /\w{2}/.test(name) ? name : undefined
  } catch {
    return undefined
  }
}
// The strings code decodes from base64 or hex (in \" inside a shell's string too, and in pieces put together), where one may be a path.
const decodedNames = (code: string) =>
  /b64decode|base64|atob|fromhex|unhexlify|["']hex\\?["']/i.test(code)
    ? [...code.replace(/(["'])[ \t]*\+?[ \t]*\1/g, '').matchAll(/(\\?["'\x60])([\w+/-]{4,6000}={0,2})\1/g)].flatMap(([, , text = '']) => decodedPath(text) ?? [])
    : []
// $(echo dmF1bHQvLmVudg== | base64 -d) and base64 -d <<< dmF1bHQvLmVudg==, read as an echo of the path; xxd -r -p too.
const PRINTS_DECODED =
  /(?:(?<![\w-])(?:echo|printf)(?:[ \t]+-\w+)?(?:[ \t]+["']?%s(?:\\n)?["']?)?[ \t]+["']?([\w+/-]{4,6000}={0,2})["']?[ \t]*\|[ \t]*)?(?<![\w-])((?:openssl|g?base64|xxd)(?:[ \t]+(?:enc|base64|--?[\w-]+)){1,4})(?:[ \t]*<<<[ \t]*["']?([\w+/-]{4,6000}={0,2})["']?)?/g
const echoDecoded = (text: string) =>
  text.replace(PRINTS_DECODED, (found, piped: string | undefined, call: string, given: string | undefined) => {
    const path = /base64.*[ \t]-(?:\w*[dD]|-d)|[ \t]-\w*d.*base64|^xxd.*-\w*r/.test(call) ? decodedPath(given ?? piped ?? '') : undefined

    return path ? `echo ${path} ` : found
  })
// A file read by a config or data loader, read in interpreter code only: configparser's .read('~/.aws/credentials'), toml.load.
const CODE_READ_CALL = /\.read\(|\.load\(|configparser/i
// The same in Python's, PHP's, Perl's, Ruby's and Node's other calls; code fed by a heredoc counts too.
const CODE_FILE_CALL =
  /\b(?:linecache|fileinput)\b|\b(?:file|fopen|readfile|zipfile|parse_ini_file|show_source|highlight_file|openSync|sysopen|read(?=\(\s*["'])|loadtxt|genfromtxt|fromfile|read_(?:csv|table|fwf|json))\(|\b(?:file|io)\.(?:foreach|binread|new|readlines|lines|stream!?|read!)(?!\w)|\bopen\s+(?:my\s+)?[\w$*{}]+\s*,|@ARGV\s*=/i
const INCLUDED = /\b(?:include|require)(?:_once)?[\s(]+["']([^"'\n]+)/g
// shutil.copy('.env', 'x'), fs.renameSync('.env', 'x'), copy(".env", "x"): a copy, read as cp's. One whose first argument is no string
// (shutil.copy(name, 'x')) may take any file the code names.
const COPY_CALL =
  /(\b(?:shutil|os|fileutils|file|io|fs\w*|promises)\.|\)\.)?\b(copy(?:file\w*|2|tree|_stream)?|cp(?:Sync|_r)?|mv|move|rename(?:s|Sync)?|link(?:Sync)?|symlink(?:Sync)?|ln(?:_s)?|(?<=\bos\.)replace)[\s(]+(?:\\*["'\x60]([^"'\x60\n\\]*)\\*["'\x60]\s*,\s*(?:\\*["'\x60]([^"'\x60\n\\]*)\\*["'\x60])?)?/gi
const codeCopies = (codes: readonly string[]) =>
  codes.flatMap(code => [...code.matchAll(COPY_CALL)].flatMap(([, , , from, to]) => (from === undefined ? [] : [[from, to || 'copy']])))
const copiesUnnamed = (code: string) => [...code.matchAll(COPY_CALL)].some(([, owner, , from]) => owner !== undefined && from === undefined)
// open(os.environ['KUBECONFIG']): the file a variable names.
const OPENS_NAMED = new RegExp(String.raw`\b(?:open|path|read\w*|load\w*|file_get_contents)\(\s*(?:\w+\.)?(?:environ(?:\.get)?|getenv|env|ENV)\s*[.[(]\s*\\*["']?(${PATH_VAR_NAMES})\\*["']?\s*[\])]?\s*[,)]`, 'gi')
// cmd /c type %KUBECONFIG%: the shared parser marks a word that is all variable as unread, so it is taken from the text.
const TYPES_NAMED = new RegExp(String.raw`(?:^|[;&|(\n"']|\/[ck][ \t])[ \t]*(?:type|cat|more|gc|get-content|findstr[ \t]+[^\s;&|]+)[ \t]+["']?%(${PATH_VAR_NAMES})%(?=["'\s;&|)]|$)`, 'gi')
const REQUIRED = /\brequire\(\s*['"`]([^'"`]+)/g
// import c from './.docker/config.json' with { type: 'json' }, import('./x.json'), export * from './x.json'.
const IMPORTED = /\b(?:import|export)(?![\w$])(?:[\w$*{}\s,]{0,400}?\bfrom(?![\w$]))?[\s(]*["'\x60]([^"'\x60\n]+)/g
// dotenv's loaders hand back the file's values, .env by default: dotenv_values(), dotenv.parse, console.log(require('dotenv').config()).
// Any code that loads dotenv's config and prints or takes its values is read as printing it (reviewer: const d = require('dotenv')).
const dotenvPrinted = (code: string, isPrinted: boolean) =>
  /\bdotenv_values\b|\bdotenv\.parse\b/i.test(code) ||
  (/\bdotenv\b/i.test(code) && /\.config\(/.test(isPrinted ? code : bareConfigsOut(code)) && (isPrinted || /console\.|stdout\.write|\bparsed\b|\bprint\(/.test(code)))
// A config() call that is a statement of its own (require('dotenv').config(); console.log('ok')) hands its values to no one.
const bareConfigsOut = (code: string) =>
  code.replace(/(^|;)\s*(?:require\(\s*['"]dotenv(?:\/config)?['"]\s*\)|[\w$]+)\.config\(\s*(?:\{[^{}]*\})?\s*\)\s*(?=;|$)/g, '$1')

// A quoted run, or an escaped character outside one: matched too, so that \" opens no quote and a line of them is read once.
const QUOTED = /\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"|'[^']*'/g
const isEscape = (part: string) => part.startsWith('\\')
// What can stand before the program: an assignment, a keyword, a plain wrapper or a shell with its -c.
const SKIPPED =
  /^(\w+=.*|!|if|then|else|elif|do|while|until|sudo|doas|command|exec|time|nohup|winpty|cmd|\/[ck]|(ba|z|da|k)?sh|pwsh|powershell|-c|-[a-z]+c|-l|--(norc|noprofile|login)|\/[dqsuaev](:\w+)?|-command|-noprofile)(\.exe)?$/i
// A redirection of standard output (>, 1>, &>, >&2, >|; not 2>, nor >&1) with its target, or an operator.
const SENT_OR_OPERATOR = /(?<![\d<>])[1&]?>(?!&\s*1(?!\d))[>|]?&?(?:[ \t]*(?:"[^"\n]*"|'[^'\n]*'|[^\s|;&<>"'()\x60])+)?|\|\||&&|\|&?|[;\n]|(?<![<>])&(?!>)/g
// env >&2 | wc -l, env > e.txt | wc -l: the program after the pipe gets nothing of a stage whose output went elsewhere, so that
// pipe is read as the end of the statement.
const cutPipes = (text: string) => {
  let isSent = false

  return text.replace(SENT_OR_OPERATOR, found => {
    const isCut = isSent && /^\|&?$/.test(found)

    isSent = found.includes('>')

    return isCut ? ';' : isSent ? ' ' : found
  })
}
// set(rows) and defaultdict(set) are Python: a syntax error to bash, and no list of the variables to cmd, whose else(set) is one. Only on a
// line that runs python and nothing that could be handed the text with its ( changed. A call may run what set(['env']) holds: that stays.
const PYTHON_NAMED = /(?<![\w-])python[\d.]*(?:\.exe)?(?![\w-])/i
const TEXT_RUNNER =/(?<![\w.-])(?:(?:ba|z|da|k)?sh|eval|xargs|cmd|pwsh|powershell|iex|invoke-expression)(?:\.exe)?(?![\w-])|(?:^|[;&|\n])[ \t]*(?:source|\.)[ \t]+[^=\s]/i
const pythonSetsOut = (command: string) =>
  /set[()]/.test(command) && PYTHON_NAMED.test(command) && !TEXT_RUNNER.test(command) ? command.replace(/(?<![\w-])(?:defaultdict\(set\)|set\((?=\w))/g, '\u0001(') : command
/** The command as statements, each a pipeline of stages, each the words of one call. A quoted argument is read as a command too. */
// The same text is read for several checks: each is split once. Nothing changes what it hands back.
const STATEMENTS = new Map<string, string[][][]>()
const statementsOf = (written: string, depth = 0, isCut = false): string[][][] => {
  const key = isCut ? `\0${written}` : written
  const known = depth === 0 ? STATEMENTS.get(key) : undefined

  if (known !== undefined) {
    return known
  }
  if (STATEMENTS.size > 16) {
    STATEMENTS.clear()
  }
  const command = depth === 0 ? pythonSetsOut(written) : written
  const inner =
    depth < 3
      ? (command.match(QUOTED) ?? [])
          .filter(quoted => !isEscape(quoted))
          .map(quoted => quoted.slice(1, -1))
          // A substitution inside double quotes still runs.
          .filter(text => /\s|\$\(|`/.test(text))
          .flatMap(text => statementsOf(text, depth + 1, isCut))
      : []
  // Operators inside quotes are text; a redirection is no word of the call.
  const bare = command.replace(QUOTED, quoted => (isEscape(quoted) ? quoted : quoted.replace(/[;|&\n(){}`<>]/g, ' ')))
  const text = (isCut ? cutPipes(bare) : bare)
    .replace(/(?<!\d)\d*>&\d|(?<!\d)\d*>>?\s*[^\s|;&]+/g, ' ')
    // export { a, b } is a line of JavaScript, or an error to bash: the brace is export's argument, so it is no bare export.
    .replace(/(?<![\w-])export[ \t]+\{(?=\s)/g, 'export \u0001')
  const own = text.split(/\|\||&&|[;&\n(){}`]/).map(statement =>
    statement
      .split('|')
      .map(stage => {
        const words = (stage.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map(word => word.replace(/["']/g, ''))

        return words.slice(words.findIndex(word => !SKIPPED.test(word)))
      })
      .filter(words => words.length > 0),
  )

  const found = [...own.filter(stages => stages.length > 0), ...inner]

  if (depth === 0) {
    STATEMENTS.set(key, found)
  }

  return found
}
const cutStatementsOf = (command: string) => (command.includes('>') && command.includes('|') ? statementsOf(command, 0, true) : [])

const nameOf = (program = '') => program.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase()

// Programs that hand file names on to the next one: find -exec, ls | xargs, Get-ChildItem | Get-Content.
// PowerShell readers that take piped items as files to open.
const PIPE_READER = /^(get-content|gc|select-string|sls|copy-item|cpi)$/
const LISTER = /^(find|fd|fdfind|ls|dir|gci|get-childitem|get-item|gi|resolve-path|echo|printf|write-output)$/
const isLister = ([program, ...args]: readonly string[]) => {
  const name = nameOf(program)

  return LISTER.test(name) || (name === 'git' && args.includes('ls-files')) || (name === 'rg' && args.includes('--files'))
}
// What takes the names of files from its input: a loop's read, mapfile, parallel, and the archivers told to (tar -T -, zip -@, cpio -o).
const NAME_READER = /^(read|mapfile|readarray|parallel)$/
const ARCHIVER = bin('(bsd|g)?tar|zip|cpio|rsync')
const archivesNames = ([program = '', ...args]: readonly string[]) => {
  if (!ARCHIVER.test(program)) {
    return false
  }

  const name = nameOf(program)
  const isFed = args.some(arg => /^(--files-from=)?(-|<|\/dev\/stdin)$/.test(arg))

  return (
    (/^(bsd|g)?tar$/.test(name) && ((isFed && args.some((arg, i) => /^--files-from(=|$)/.test(arg) || (/^-?[A-Za-z]*T[A-Za-z]*$/.test(arg) && (i === 0 || arg.startsWith('-'))))) || args.some(arg => /^-[A-Za-z]*T-$/.test(arg)))) ||
    (name === 'zip' && args.some(arg => /^-[A-Za-z]*@$/.test(arg))) ||
    (name === 'cpio' && args.some(arg => /^(-?[A-Za-z]*[op][A-Za-z]*|--create|--pass-through)$/.test(arg))) ||
    (name === 'rsync' && isFed && args.some(arg => /^--files-from(=|$)/.test(arg)))
  )
}
// env:X however it is written: -Path:env:X, Environment::X, Microsoft.PowerShell.Core\Environment::X.
const envDrive = (arg: string) => arg.replace(/^(-\w+:)?(?:[\w.]+\\)?environment::/i, 'env:').replace(/^-\w+:(?=env:)/i, '')
// PowerShell reads env:PATH,env:X as two paths.
const envPaths = (args: readonly string[]) => args.flatMap(arg => arg.split(',')).map(envDrive)
// The variables a session or service manager's call prints: those it names, none for all of them. tmux takes any prefix of a command.
const managedEnv = (name: string, args: readonly string[]) => {
  const shows = name === 'tmux' ? /^show(-e\w*|env)$/ : name === 'systemctl' ? /^show-environment$/ : name === 'pm2' ? /^(env|jlist|prettylist)$/ : /^getenv$/
  const at = /^(tmux|systemctl|pm2|launchctl)$/.test(name) ? args.findIndex(arg => shows.test(arg)) : -1

  return at < 0 || (name === 'pm2' && args[at + 1] === '--help') ? undefined : name === 'pm2' ? [] : args.slice(at + 1).filter((arg, i, all) => !arg.startsWith('-') && all[i - 1] !== '-t')
}
// The registry keys that keep the user's and the machine's variables (setx), by any root and with a wildcard in any part:
// HKCU:\Env*, HKU\<SID>\Environment, Registry::HKEY_USERS\*\Environment.
const MACHINE_KEY = ['system', '*', 'control', 'session manager', 'environment']
const isEnvKey = (arg: string) =>
  /(hkcu|hkey_current_user|session manager)[\\/:]*environment[\\/]*$/i.test(arg) ||
  arg.split(',').some(one => {
    const [root = '', ...parts] = one
      .toLowerCase()
      .replace(/^-\w+:/, '')
      .replace(/^(?:[\w.]+\\)?registry::/, '')
      .replace(/^\\\\[^\\/]+[\\/]+/, '')
      .split(/[\\/:]+/)
      .filter(Boolean)
      .reduce<string[]>((found, part) => {
        // Added to in place: a long path has thousands of parts.
        if (part !== '..' && part !== '.') {
          found.push(part)
        } else if (part === '..' && found.length > 1) {
          found.pop()
        }

        return found
      }, [])
    const key = /^(hkcu|hkey_current_user)$/.test(root) ? ['environment'] : /^(hku|hkey_users)$/.test(root) ? ['*', 'environment'] : /^(hklm|hkey_local_machine)$/.test(root) ? MACHINE_KEY : []

    return key.length > 0 && parts.length === key.length && parts.every((part, i) => key[i] === '*' || part.length > MAX_GLOB || witness(tokensOf(part), [...(key[i] ?? '')]) !== undefined)
  })
// The user's whole hive: gci HKCU:\ prints each key's values, the Environment key's among them, and reg query HKCU /s and reg export all.
const HIVE_ROOT = /^(?:-\w+:)?(?:[\w.]+\\)?(?:registry::)?(?:(?:hkcu|hkey_current_user):?|(?:hku|hkey_users)(:?[\\/]+[^\\/]+)?:?)[\\/]*$/i
const dumpsHive = (name: string, args: readonly string[]) =>
  name === 'reg'
    ? args.some(arg => HIVE_ROOT.test(arg)) && (/^export$/i.test(args[0] ?? '') || (args.some(arg => /^\/s$/i.test(arg)) && !args.some(arg => /^\/k$/i.test(arg))))
    : /^(gci|get-childitem|dir|ls)$/.test(name) && args.some(arg => HIVE_ROOT.test(arg) && (!/^[^\\/]*hk(?:u|ey_users):?[\\/]*$/i.test(arg) || args.some(one => /^-r/i.test(one))))
// Every environment variable at once. One by name (printenv PATH, $env:PATH) runs.
const dumpsEnv = ([program, ...given]: readonly string[]) => {
  const name = nameOf(program)
  // xargs printenv < /dev/null: what is read from a file is no argument.
  const args = given.filter((arg, i) => !/^\d*<(?![<(])/.test(arg) && !/^\d*<$/.test(given[i - 1] ?? ''))

  return (
    managedEnv(name, args)?.length === 0 ||
    // cmd's `set AWS` prints every variable that starts AWS.
    (name === 'set' && (args.length === 0 || (args.length === 1 && /^\w+$/.test(args[0] ?? '')))) ||
    // env -u PATH prints all but PATH; -C dir prints them all from dir.
    (/^(env|printenv|export|declare|typeset)$/.test(name) &&
      args.every((arg, i) => arg.startsWith('-') || (name === 'env' && (/^\w+=/.test(arg) || /^(-u|--unset|-C|--chdir)$/.test(args[i - 1] ?? ''))))) ||
    (/^(gci|ls|dir|get-childitem|get-item|gi|get-content|gc|type|cat)$/.test(name) &&
      envPaths(args).some(arg => /^env:[\\/]?$/i.test(arg) || /^env:\S*[*?[]\S*$/i.test(arg))) ||
    // npm run env is npm's own dump; the user's variables in the registry (setx) are the same values.
    (/^(npm|pnpm|yarn)$/.test(name) && /^run(-script)?$/.test(args[0] ?? '') && args[1] === 'env') ||
    (/^(reg|get-itemproperty|gp|get-item|gi|get-childitem|gci|dir|ls)$/.test(name) && args.some(isEnvKey)) ||
    dumpsHive(name, args) ||
    // BSD ps e prints each process's environment; ps -e is every process. PowerShell's ps is Get-Process, whose names hold
    // letters outside this set. The value of -u alex or -G wheel is a name, not a modifier.
    (name === 'ps' &&
      args.some(
        (arg, i) =>
          /^[acefghjlmrsuvwxSTXZ]+$/.test(arg) &&
          arg.includes('e') &&
          !/^(-[a-zA-Z]*[uUgGpqstCoOkN]|--(user|User|group|Group|pid|ppid|sid|tty|sort|format|cols|columns|rows|lines|width|quick-pid))$/.test(args[i - 1] ?? ''),
      )) ||
    // macOS's ps -E does too; -EA is Get-Process's -ErrorAction.
    (name === 'ps' && args.some(arg => /^-[aAcdfjlmMrSTvwxX]*E(?!A$|V$|rr)[a-zA-Z]*$/.test(arg)))
  )
}
// php -i and make -p print the environment among much else: they run where the next program picks harmless lines of it out.
const MAKE_PRINTS = /^-(?:j\d*|[abBdeghikmnqrRsStvwxu])*p[a-zA-Z]*$|^--print-da[a-z-]*$/
const dumpsAmongMore = ([program, ...args]: readonly string[], next: readonly string[]) => {
  const isPhp = /^php[\d.]*$/.test(nameOf(program)) && args.some(arg => /^(-i|--info)$/.test(arg))
  const isMake = /^g?make$/.test(nameOf(program)) && args.some(arg => MAKE_PRINTS.test(arg))

  return (isPhp || isMake) && !args.some(arg => arg.includes('>')) && !NAMES_ONLY.test(next.join(' ')) && !picksHarmless(next, isPhp)
}
// php.ini's settings and phpinfo's own headings (the statement parser writes a | in quotes as a blank); make's rules, which hold no = before their colon, and its built-in variables.
const PHP_WORDS =
  /^(?:(?:memory_limit|(?:post|upload|max|error|display|opcache|xdebug|session|date|zend|realpath|output|short|allow|disable|include|extension)[._]\w+(?:\.\w+)?|loaded configuration(?: file)?|configuration file|additional \.ini files|scan this dir|php version|php api|server api|thread safety|xdebug|opcache|timezone)(?:[| ]|$))+$/i
const MAKE_WORDS = /^(?:\^\[[^\]=:]*\][+*]?:|\^?\\?\.?(?:default_goal|make_version|makefile_list|curdir)$)/i
const AWK_RULES = /^\s*\/\^\[(?:a-z\]\/|[^\]]+\]\[\^[^\]]*=[^\]]*\]\*:)/
const picksHarmless = ([program, ...args]: readonly string[], isPhp: boolean) => {
  const name = nameOf(program)

  if (isPhp && name === 'head') {
    return args.every(arg => /^(?:-n|-?n?[1-3]?\d)$/.test(arg))
  }
  if (!isPhp && /^[gmn]?awk$/.test(name)) {
    return args.length > 0 && args.every((arg, i) => /^-F/.test(arg) || (args[i - 1] === '-F' ? arg.length < 4 : AWK_RULES.test(arg) && !/\$(?:0|[2-9])|print\s*[;}]/.test(arg)))
  }

  const words = args.filter(arg => !/^(?:-[iEFnwoqcs]+|-m\d*|\/[in]|-(?:pattern|simplematch|casesensitive))$/i.test(arg))

  return /^(?:[ef]?grep|rg|ag|findstr|select-string|sls)$/.test(name) && words.length === 1 && (isPhp ? PHP_WORDS : MAKE_WORDS).test(words[0] ?? '')
}
const LONE_STRING = /(^|[;{}\n]|&&|\|\|)([ \t]*)(["'])\w+\3(?=[ \t]*(?:$|[;{}\r\n]|&&|\|\|))/g
// -OutVariable and the other common parameters that keep a call's output: function f { "env" }; f -ov x; ssh host $x.
// The ( is matched before its lookbehind is read, so a long run of blanks is read once. A comma makes an array, and one at a
// line's end carries the call onto the next line: docker exec app,<newline>'env' runs docker exec app env in Windows PowerShell 5.1.
const CAPTURES =
  /(?<!\|)\|(?!\|)|(?<!&)&(?!&)|[>=,]|(?:^|[\s;{}])\.(?=[\s$(])|(?<![\w-])-(?:[opeiw]v|\w*variable)(?![\w-])|\((?<!\b(?:if|elseif|switch|while|for|foreach)[ \t]*\()/i
// jq's env and $ENV anywhere in a filter: [env], {a:$ENV}, env[]. Not a field (.env), a key ({env: 1}, {name, env}), a path, a name in
// text, or yq's env(NAME).
const PLAIN_STRING = /"(?:\\[^(]|[^"\\])*"/g
// A comment runs to the line's end. One after a string that holds code is left: its # may stand in the string.
const FILTER_COMMENT = /^((?:[^"#\n\r]|"")*)#[^\n\r]*/gm
const FILTER_ENV = /(?:(?<![\w.$/\\"'-])(?<!\{(?:[^{}[\]()]{0,200},)?\s{0,9})env|\$ENV)\b(?!\s*[:(/]|\.\w|\s*\[\s*["\w$.])/
// Code handed to an interpreter that prints every variable. One by name (os.environ['X'], process.env.X) runs.
// An index lets the code run only when it is a string: os.environ[n] and process.env[k] may name any variable. One the code sets, or
// only tests (bool(os.environ.get(k)), !process.env[k]), prints none.
// \CI\ is "\"CI\"" as PowerShell reads it, where a backslash does not keep the quote.
const NAME_TEXT = String.raw`\s*(?:b?\\*["'\x60][^"'\x60\\\n]*\\*["'\x60]|\\+\w*\\+)\s*`
const NAMED_INDEX = String.raw`\s*\[(?:${NAME_TEXT}\]|[^\]\n]{0,100}\]\s*=(?!=))`
// Node's process by the names code gives it: require('node:process'), const p = process, const { env: e } = process.
const PROCESS = /\brequire\(\s*\\*["'\x60](?:node:)?process\\*["'\x60]\s*\)/g
const ENV_RENAMED = /\{(?:[^{}]{0,100},)?\s*env\s*:\s*(\w+)\s*(?:,[^{}]{0,100})?\}\s*=\s*process\b(?!\s*[.?[(])/g
const PROCESS_RENAMED = /\b(\w+)\s*=\s*process\b(?!\s*[.?[(])|\bimport\s+(?:\*\s+as\s+)?(\w+)\s+from\s+["'](?:node:)?process["']/g
const processText = (code: string) => {
  const named = new Map<string, string>()
  const text = code
    .replace(PROCESS, 'process')
    .replace(ENV_RENAMED, (_, name: string) => {
      named.set(name, 'process.env')

      return ''
    })
    .replace(PROCESS_RENAMED, (_, name?: string, imported?: string) => {
      named.set(name ?? imported ?? '', 'process')

      return ''
    })

  // One pass, each name looked up. A member of that name (x.p) is no use of it.
  return named.size === 0 ? text : text.replace(/(?<![\w$.])[a-z_]\w*/gi, word => named.get(word) ?? word)
}
// process.env[k] where the code gives k only written names that hold no credential (for (const k of ['HOME', 'PATH']), k = 'PATH') reads
// those: the index is read as one of them. Every other place k stands in must be one that prints it. delete process.env[k] prints nothing.
const NAME_LITERAL = String.raw`["'\x60](\w+)["'\x60]`
const NAME_LIST = String.raw`["'\x60]\w+["'\x60](?:\s*,\s*["'\x60]\w+["'\x60])*(?:\s*,)?\s*`
const VAR_INDEX = /(?<=\b(?:env|environb?|ENV))(\[|\.get\(|\.fetch\()\s*([a-z_]\w*)\s*(?=[\]),])|(?<=\bgetenvb?)(\()\s*([a-z_]\w*)\s*(?=[),])/gi
const MAX_INDEXES = 8
const namedIndexes = (code: string) => {
  let text = code.replace(/\bdelete\s+process\.env\[\w+\]/g, '')
  const names = new Set([...text.matchAll(VAR_INDEX)].map(([, , one, , other]) => one ?? other ?? ''))

  for (const name of [...names].slice(0, MAX_INDEXES)) {
    const given: string[] = []
    const keep = (found: string) => {
      given.push(...[...found.matchAll(new RegExp(NAME_LITERAL, 'g'))].map(([, one = '']) => one))

      return ' '
    }
    const rest = text
      .replace(new RegExp(String.raw`\bfor\s*\(\s*(?:const|let|var)\s+${name}\s+of\s+\[\s*${NAME_LIST}\]\s*\)|\bfor\s+${name}\s+in\s+(?:\[\s*${NAME_LIST}\]|\(\s*${NAME_LIST}\))\s*:`, 'g'), keep)
      .replace(new RegExp(String.raw`\[\s*${NAME_LIST}\]\.forEach\(\s*\(?${name}\)?\s*=>`, 'g'), keep)
      .replace(new RegExp(String.raw`(^|[;\n])[^\S\n]*(?:(?:const|let|var)\s+)?${name}\s*=\s*${NAME_LITERAL}\s*(?=;|\n|$)`, 'g'), found => `;${keep(found)}`)
      .replace(VAR_INDEX, (found, _open, one?: string, _call?: string, other?: string) => ((one ?? other) === name ? ' ' : found))
      .replace(new RegExp(String.raw`\b(?:print|console\.log|puts)[ \t(]+${name}\s*(?=[,)])`, 'g'), ' ')

    if (given.length > 0 && !new RegExp(String.raw`(?<!\w)${name}(?!\w)`).test(rest) && !given.some(one => SECRET_ONLY.test(one))) {
      text = text.replace(VAR_INDEX, (found, open?: string, one?: string, call?: string, other?: string) => ((one ?? other) === name ? `${open ?? call}'PATH'` : found))
    }
  }

  return text
}
const DUMPS_IN_FILTER = { test: (arg: string) => /^\s*(\$ENV|env)\b(?!\.\w|\s*\[)/.test(arg) || FILTER_ENV.test(arg.replace(PLAIN_STRING, '""').replace(FILTER_COMMENT, '$1')) }
// gh's own jq reads the environment as jq does: gh pr list --json number --jq env.
const ghFilters = (given: readonly string[]) => {
  // gh alias set x 'pr list -q env' keeps the call in one word.
  const args = given[0] === 'alias' ? given.flatMap(arg => arg.split(/\s+/)) : given

  return args.flatMap((arg, i) => (/^(?:-[a-zA-Z]*q|--jq)$/.test(args[i - 1] ?? '') ? [arg] : (/^(?:-[a-zA-Z]*?q=?|--jq=)([\s\S]+)$/.exec(arg)?.slice(1) ?? [])))
}
// The file that gh api repos/x/y/contents/.env prints, under the repository's own folder: its config is not ~/.aws/config. A folder prints names, and so does a filter for one. Of an option given twice the
// last counts, and --verbose prints the whole answer.
const ghContents = (args: readonly string[]) => {
  const method = args.flatMap((arg, i) => (/^(?:-X|--method)$/.test(args[i - 1] ?? '') ? [arg] : (/^(?:-X|--method=)(.+)$/.exec(arg)?.slice(1) ?? []))).at(-1) ?? ''
  const isNamed = /^\s*\.(?:sha|name|path|size|type|html_url)\s*$/.test(ghFilters(args).at(-1) ?? '') && !args.includes('--verbose')

  return !args.includes('api') || /^(?:PUT|DELETE)$/i.test(method) || args.includes('--silent') || isNamed
    ? []
    : args.flatMap(arg => /\/contents\/([^?#]+)/.exec(arg)?.slice(1) ?? []).map(decoded).filter(file => !SECRET_DIR.test(`/${file}`)).map(file => `repository/${file}`)
}
const ENV_CODE: readonly (readonly [RegExp, Pick<RegExp, 'test'>])[] = [
  // environ by any name (from os import environ, import os as o; o.environ); the import's own word is no use of it, unless it is
  // given another name there.
  [
    bin(String.raw`python[\d.]*t?|py|ipython[\d.]*|pypy[\d.]*`),
    new RegExp(
      String.raw`(?<!import[ \t]+)\benvironb?\b(?!${NAMED_INDEX}|\.get\(${NAME_TEXT}[,)]|(?<=\bbool\((?:\w+\.)?environb?)(?:\[|\.get\())|\benvironb?[ \t]+as[ \t]|(?<!\bbool\((?:\w+\.)?)\bgetenvb?\((?!${NAME_TEXT}[,)]|\s*\))`,
    ),
  ],
  [
    bin('node|nodejs|deno|bun|tsx|ts-node'),
    new RegExp(
      String.raw`process\s*\??\.\s*env(?![\w.[])|(?<!!)process\s*\??\.\s*env(?=\[)(?!${NAMED_INDEX})|process\.report(?!\.(?:directory|filename|compact|signal|reportOn\w+|excludeEnv|excludeNetwork)(?!\w))|process\s*(?:\?\.\s*)?\[\s*['"\x60]?env['"\x60]?\s*\](?!\s*[.[])|Deno\.env\.(?:toObject|get\((?!${NAME_TEXT}))`,
    ),
  ],
  [bin(String.raw`j?ruby[\d.]*`), new RegExp(String.raw`\bENV\b(?!${NAMED_INDEX}|\.fetch[\s(]${NAME_TEXT})`)],
  [bin(String.raw`perl[\d.]*`), /%ENV|\$ENV\{\s*\$/],
  [bin('awk|gawk|mawk|nawk|original-awk|goawk'), /ENVIRON(?!\s*\[\s*")/],
  [bin('jq|yq|gojq|jaq'), DUMPS_IN_FILTER],
  [bin('Rscript|R'), /\bSys\.getenv\(\s*\)/],
  // get(ENV, "HOME", "") and haskey(ENV, "HOME") name one.
  [bin('julia'), new RegExp(String.raw`\bENV\b(?!${NAMED_INDEX}|\s*,\s*["'])`)],
  [bin('elixir|mix|iex'), new RegExp(String.raw`\bSystem\.get_env\b(?!\s*\(?${NAME_TEXT})`)],
  [bin('groovy|scala|scala-cli|bb|clojure|clj'), /\bgetenv\s*\(?\s*\)|\bSystem\.env\b(?!\.\w|\[)|\bsys\.env\b(?!\s*\(\s*"|\.(?:get|contains|getOrElse)\()/],
  [bin('erl'), /\bos:(?:getenv\(\s*\)|env\(\s*\))/],
  [bin('emacs|emacsclient'), /\b(?:process|initial)-environment\b/],
  [bin('swift|osascript'), /\bprocessInfo\b[^;\n]{0,20}\.environment\b(?!\s*(?:\[\s*["']|\.objectForKey))/i],
  [bin(String.raw`php[\d.]*`), /\bphpinfo\(|getenv\(\s*(?:\)|\$)|\$_(ENV|SERVER)(?!\s*\[)|\$_(?:ENV|SERVER)\s*\[\s*\$/],
]
// Bun.env and import.meta.env, in code: a word after a script's name (bun x.js import.meta.env) is the script's.
const BUN_ENV = new RegExp(String.raw`(?:Bun|import\.meta)(?:\.env|\s*\[\s*['"\x60]env['"\x60]\s*\])(?![\w.[])|(?:Bun|import\.meta)\.env(?=\[)(?!${NAMED_INDEX})`)
const beforeScript = (args: readonly string[]) => {
  const at = args.findIndex(arg => /^[^\s'"()-][^\s'"()]*\.[cm]?[jt]sx?$/.test(arg))

  return at < 0 ? args : args.slice(0, at)
}
// shortcut: "names only" is read from the next stage (cut -d= -f1 alone, wc, select Name), not proven; a longer pipeline that puts
// values back is not followed, nor is a value of several lines, which cut -d= -f1 without -s prints from its second line on.
const NAMES_ONLY =
  /^(cut(?=.* -s?d ?=| --delimiter[= ]=)(?=.* -s?f ?1| --fields[= ]1)( (-s|-z|--zero-terminated|-s?d ?=|-s?f ?1|--only-delimited|--delimiter[= ]=|--fields[= ]1))+$|wc( |$)|(select|select-object|%|foreach-object) (-\w+ )*(name|key)$|measure)/i
// Runners the statement parser leaves at the front: aws-vault exec p -- env, op run -- env, sops exec-env f env, timeout 5 env,
// xargs env, and a container's or host's: docker exec app env, kubectl exec pod -- printenv, ssh host env.
// infisical, chamber, dotenvx, teller, summon and envchain put secrets into the environment of what they run: an env under them
// prints those.
const RUNNER =
  /^(aws-vault|op|doppler|sops|infisical|chamber|dotenvx|dotenv|teller|summon|envchain|env-cmd|dotenv-cli|bws|heroku|uv|gsudo|timeout|xargs|docker|podman|nerdctl|docker-compose|podman-compose|kubectl|oc|ssh)$/
// A container's program comes after exec or run and the container or image they name: docker logs env and kubectl delete
// configmap env name no program. docker run --entrypoint env runs it.
const CONTAINER = /^(docker|podman|nerdctl|docker-compose|podman-compose|kubectl|oc)$/
const COMPOSE = /^(docker|podman)-compose$/
const ENV_WORD = /^(env|printenv|export|declare|typeset|set)$/
// dotenv-cli@latest is dotenv-cli.
const isRunner = (word = '') => RUNNER.test(nameOf(word).replace(/(?<=\w)@[\w.^~-]+$/, ''))
const composedProgram = (words: readonly string[], service: number) => {
  const first = service + (words[service + 1] === '--' ? 2 : 1)
  const program = words.slice(first).find(word => !SKIPPED.test(word))

  return service > 0 && (ENV_WORD.test(nameOf(program)) || isRunner(program)) ? first : -1
}
const unwrapped = (words: readonly string[]): readonly string[] => {
  let from = 0

  while (isRunner(words[from])) {
    const entrypoint = words.findIndex((word, i) => i > from && /^--entrypoint(=|$)/.test(word))
    const program = entrypoint < 0 ? '' : words[entrypoint]?.includes('=') ? words[entrypoint]?.slice(13) : words[entrypoint + 1]

    if (CONTAINER.test(nameOf(words[from])) && ENV_WORD.test(nameOf(program))) {
      return [program ?? '']
    }

    const dashes = words.indexOf('--', from + 1)
    const run = CONTAINER.test(nameOf(words[from])) ? words.findIndex((word, i) => i > from && /^(exec|run)$/.test(word)) : from
    // The first plain word after exec or run is the container or image.
    const isCompose = COMPOSE.test(nameOf(words[from]))
    const operand = run < 0 ? -1 : words.findIndex((word, i) => i > run && !word.startsWith('-') && !(isCompose && /^(-[eulpvw]|--(env|user|index|label|name|publish|volume|workdir))$/.test(words[i - 1] ?? '')))
    const at = isCompose
      ? // The word after the service is the program: php artisan env, behind docker-compose, is php's.
        composedProgram(words, operand)
      : dashes > 0
        ? dashes + 1
        : run < 0
          ? -1
          : words.findIndex((word, i) => i > from && (run === from || i > operand) && ENV_WORD.test(nameOf(word)))

    if (at < 0) {
      break
    }

    let next = at

    while (next < words.length && SKIPPED.test(words[next] ?? '')) {
      next++
    }

    from = next < words.length ? next : at
  }

  return from === 0 ? words : words.slice(from)
}

// One variable named for a credential: echo $GITHUB_TOKEN, $env:AWS_SECRET_ACCESS_KEY, printenv NPM_TOKEN.
// One used as another program's argument (curl -H "Authorization: Bearer $GITHUB_TOKEN") runs, unless curl -v or set -x prints it.
// The lookahead finds the word once; the name is then the whole run of word characters.
// _PASS, _PWD and _PAT (MYSQL_PWD, AZURE_DEVOPS_EXT_PAT) by their underscore, so that $PWD and $OLDPWD run.
// A name that ends _CREDENTIALS or _CREDS holds a whole one (GOOGLE_CREDENTIALS, AZURE_CREDENTIALS); GOOGLE_APPLICATION_CREDENTIALS
// is a file's path.
// So does one with a key or credentials whole and its encoding (PRIVATE_KEY_PEM, SSH_KEY_B64), not a key's path or id.
// sshpass, Bitwarden, 1Password and GitLab CI keep one under names of their own.
const KEY_WORDS =
  String.raw`secret|token|password|passwd|passphrase|connection_?string|api_?key|access_key|_key(?!\w)|_pass(?!\w)|_pwd(?!\w)|_pat(?!\w)|(?<!_application)_credentials?(?!\w)|_creds(?!\w)|private_?key(?!_?(?:path|file|id|name|dir)(?!\w))|_(?:key|credentials?)_(?:pem|b(?:ase)?64|json|data|raw|contents?|value)(?!\w)|sshpass(?!\w)|bw_session(?!\w)|op_session_|docker_auth_config(?!\w)`
// A url that carries its login (DATABASE_URL, REDIS_URL, a webhook's), a DSN and NPM_AUTH.
const URL_WORDS = String.raw`(?:database|db|redis|mongo|mongodb|postgres|postgresql|prisma|pg|mysql|mariadb|amqp|rabbitmq|broker)_ur[il]|_dsn(?!\w)`
const LOGIN_WORDS = String.raw`${URL_WORDS}|webhook_url(?!\w)|_auth(?!\w)`
const nameOfWords = (words: string) => String.raw`(?=\w*(?:${words}))\w+(?!\w)`
const SECRET_NAME = nameOfWords(`${KEY_WORDS}|${LOGIN_WORDS}`)
// The statement parser blanks a brace inside quotes: "${NPM_TOKEN}" reaches it as "$ NPM_TOKEN ".
// [Environment]::GetEnvironmentVariable('NAME') too, as a writer's argument or in a string. cmd's %NAME:~0%, %NAME:a=b% and, with
// delayed expansion, !NAME! print it as %NAME% does.
const SECRET_VAR = new RegExp(
  String.raw`\$[{\s]?(?:env:)?${SECRET_NAME}|%${SECRET_NAME}(?::[^%\s]*)?%|!${SECRET_NAME}(?::[^!\s]*)?!|getenvironmentvariable\(\s*['"]${SECRET_NAME}`,
  'i',
)
const SECRET_ONLY = new RegExp(`^(env:[\\\\/]?)?${SECRET_NAME}$`, 'i')
const ENDS = String.raw`\s*(?:\|\s*(?<next>[^\s|;&]+)|(?=$|[;\n&}>]|\d>))`
// The variable, or [Environment]::GetEnvironmentVariable('NAME'), alone as a statement, in quotes or parentheses too
// ("$env:TOKEN", ($env:TOKEN)): PowerShell prints it, bash runs it and prints the value in its error. After a keyword
// (if ($env:TOKEN)) it is a test.
// A member or index on it prints it too: $env:TOKEN.ToString(), ($env:TOKEN).Trim(), $env:TOKEN[0..7]. Its .Length alone runs,
// as it did.
const MEMBERS = String.raw`(?!\.length(?![\w.[(]))(?:\.\w+(?:\([^()\n]*\))?|\[[^\]\n]*\])*`
const BARE_VAR = new RegExp(
  String.raw`(?:^|[;\n&{]|\|\|)[ \t]*(?:[("]+[ \t]*)?(?:\$\{?(?:env:)?${SECRET_NAME}\}?|%${SECRET_NAME}%|\[(?:system\.)?environment\]::getenvironmentvariable\(\s*['"]${SECRET_NAME}['"][^)]*\))${MEMBERS}\s*(?:[)"]+${MEMBERS}\s*)?${ENDS}`,
  'gi',
)
// A string alone as a statement is printed the same way: "token: $env:GITHUB_TOKEN". One with no space ("$KEY_DIR/run.sh") is
// more likely a program's path.
const BARE_STRING = new RegExp(String.raw`(?:^|[;\n&{]|\|\|)[ \t(]*"(?<text>[^"\n]*)"[ \t)]*${ENDS}`, 'g')
// Any expression as a statement is printed by PowerShell, and run by bash: $env:TOKEN -replace 'a','b', -join $env:TOKEN,
// "x" + $env:TOKEN, [string]$env:TOKEN, and a writer's argument the statement parser splits off: Write-Output ("x" + $env:TOKEN).
// A statement opens as an expression with $, a quote, @, a digit, a unary , or +, -join or -split, or a [type]; [ -n "$TOKEN" ]
// is bash's test.
// Each statement is read once, and every pattern on it is anchored with no two runs that can take the same characters: a long
// line of spaces or operators is read in linear time.
const STATEMENT = /(?:^|\|\||[;\n&{}])([^;\n&{}|]*)(?:\|(?!\|)[ \t]*([^\s|;&{}]*))?/g
const EXPRESSION_START = /^[ \t(]*(?:-[ic]?(?:join|split)(?![\w-])|[$"'@\d,+]|\[\w)/
// A cmdlet's name may carry its module's: Microsoft.PowerShell.Utility\Write-Output. Names read by word go through nameOf or bin,
// which drop it the same way.
// throw and return print what they are handed too.
const WRITER_START = /^[ \t]*(?:[\w.]+\\)?(?:echo|printf|write|write-\w+|out-string|throw|return)(?:\.exe)?[ \t]/i
// What reaches the screen whatever is done with the statement's value: $x = $env:TOKEN | Write-Host, $x = Write-Host $env:TOKEN.
const HOST_WRITER =
  /(?<![\w-])(?:(?:write-host|out-host|oh|out-default|write-information)(?![\w-])|\[(?:system\.)?console\]::write|\$host\.ui\.write)/i
const SECRET_VARS = new RegExp(SECRET_VAR.source, 'gi')
const LENGTH = /\}?\.length(?![\w.[(])/iy
const CALL_LENGTH = /['"][^)'"]*\)\.length(?![\w.[(])/iy
// An assignment yields nothing ($t = $env:TOKEN, [string]$t = ...), nor does a test ([string]::IsNullOrEmpty($env:TOKEN)) or
// $env:TOKEN.Length outside quotes, as before. A hashtable's 'key' = $env:TOKEN is printed with the table, so it is no assignment.
const ASSIGNED = /^[ \t]*(?:\[[\w.]+\][ \t]*)*\$[\w:]+(?:\.\w+|\[[^\]]*\])*[ \t]*(?:[-+*/%]|\?\?)?=(?!=)/
const TEST_CALL = /^[ \t(]*\[[\w.]+\]::Is\w+\([^()]*\)[ \t)]*$/i
const yieldsSecret = (text: string, next = '') => {
  // Same length, with the quoted runs blanked: a .Length inside "..." is text after the value.
  const outside = text.replace(QUOTED, quoted => (isEscape(quoted) ? quoted : ' '.repeat(quoted.length)))

  return (
    (!ASSIGNED.test(outside) || HOST_WRITER.test(text) || HOST_WRITER.test(next)) &&
    !TEST_CALL.test(text) &&
    [...text.matchAll(SECRET_VARS)].some(({ index = 0, 0: found }) => {
      // GetEnvironmentVariable('NAME').Length is a length too.
      const length = outside[index] === '$' ? LENGTH : /^getenv/i.test(found) ? CALL_LENGTH : undefined

      if (length === undefined) {
        return true
      }
      length.lastIndex = index + found.length

      return !length.test(text)
    })
  )
}
// A hashtable handed to a parameter (irm $u -Headers @{ 'Authorization' = "Bearer $env:TOKEN" }) or assigned ($h = @{ ... })
// is used, not printed: its contents are blanked. One alone as a statement, piped on, or in a writer's call is read.
// One pass over the text, a stack of braces: linear.
// An assignment prints nothing only where it is a statement: at the start of one, in $( ) or @( ), or itself assigned so
// ($x = ($h = @{ ... }), $x = $h = @{ ... }). In grouping parentheses it prints what it assigns: ($h = @{ ... }).a,
// [void]($h = ...), "{0}" -f ($h = ...).a, a ( on the line before. Read backwards from @{ over the 200 characters before it:
// the targets ($h, [type]$h, $h.k, $h['k'], $h, $g) and their = , then what comes before them. A target cut off by the 200,
// or a comment before it, is read. Anchored at @{, so each brace reads at most 200 characters.
const ASSIGN_REVERSED = String.raw`=(?:\?\?|[-+*/%])?(?![=!<>])`
const TARGET_REVERSED = String.raw`(?:\][^[\n]*\[|\w+\.)*[\w:]+\$(?:\s*\][\w.]+\[)*`
const TARGETS_REVERSED = String.raw`(?:\s*${TARGET_REVERSED}\s*,)*\s*${TARGET_REVERSED}`
const SILENT_REVERSED = new RegExp(
  String.raw`^@\s*${ASSIGN_REVERSED}${TARGETS_REVERSED}(?:(?:[ \t]*\(\s*|\s*)${ASSIGN_REVERSED}${TARGETS_REVERSED})*[ \t]*(?:[;{&]|\([$@]|(\n))`,
)
// parens: the open ( and braces, true for a ( whose contents are printed.
// reversed: the whole text backwards, reversed once.
const isSilentAssignment = (reversed: string, i: number, parens: readonly (boolean | 'brace')[]) => {
  const at = reversed.length - i
  // The text's own start reads as a line's.
  const match = SILENT_REVERSED.exec(i > 200 ? reversed.slice(at, at + 200) : `${reversed.slice(at)}\n`)
  // At a line's start, the ( open around the assignment (past those the targets were read through) must not group.
  const crossed = (match?.[0].match(/\(/g)?.length ?? 0) - (match?.[0].match(/\)/g)?.length ?? 0)

  return match !== null && (match[1] === undefined || parens.at(-1 - crossed) !== true)
}
// PowerShell's operators look like parameters: "{0}" -f @{ ... }.a and -join @{ ... }.Values print what the table holds.
const PARAM_TABLE =
  /(?<![\w-])-(?!(?:[ic]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)|join|f|as|is|isnot|and|or|xor|not|band|bor|bxor|bnot|shl|shr)(?![\w-]))\w+:?\s*@$/i
// A cmdlet that prints or serializes what it is handed: ConvertTo-Json -InputObject @{ ... }, New-Object psobject -Property @{ ... }.
// After return, throw, ( , $( or @( too: $(ConvertTo-Json -InputObject @{ ... }) is printed.
const PRINTER_WORD =
  /^(?:[ \t]|[$@]?\(|(?:return|throw)[ \t])*(?:[\w.]+\\)?(?:echo|printf|write|write-\w+|out-\w+|format-\w+|convertto-\w+|join-string|select|\w+-object)(?![\w-])/i
const HOST_WRITERS = new RegExp(HOST_WRITER.source, 'gi')
const LEAD = /(?:[ \t]|[$@]?\(|(?:return|throw)[ \t])*/y
const usedTables = (text: string) => {
  const chars = text.split('')
  const reversed = [...chars].reverse().join('')
  // Each open brace: true if its contents are a used table's (inherited by the braces inside it), 'table' for a printed @{ }.
  const stack: (boolean | 'table')[] = []
  // A host writer anywhere in a pipeline prints what reaches it, an assigned table's value too: $x = @{ ... }.a | Write-Host.
  // hostEnd[j]: where the first host writer at or after j ends. Per brace depth, the open pipeline's start and its first used
  // table; a pipeline that ends with both has its tables read after all (fail closed: a printed table's contents).
  const hostEnd = new Array<number>(text.length + 1).fill(Infinity)
  for (const { index = 0, 0: found } of text.matchAll(HOST_WRITERS)) {
    hostEnd[index] = Math.min(hostEnd[index] ?? Infinity, index + found.length)
  }
  for (let j = text.length - 1; j >= 0; j--) {
    hostEnd[j] = Math.min(hostEnd[j] ?? Infinity, hostEnd[j + 1] ?? Infinity)
  }
  const pipeStart: number[] = [0]
  const firstUsed: (number | undefined)[] = []
  // A block's first used table belongs to the pipeline the block is in too: % { $h = @{ ... }; $h.a } | Write-Host.
  const blockFirst: (number | undefined)[] = []
  let lastSeen = ''
  const reread = new Array<number>(text.length + 1).fill(0)
  const endPipeline = (depth: number, i: number) => {
    const from = firstUsed[depth]

    if (from !== undefined && (hostEnd[pipeStart[depth] ?? 0] ?? Infinity) <= i) {
      reread[from] = (reread[from] ?? 0) + 1
      reread[i] = (reread[i] ?? 0) - 1
    }
    firstUsed[depth] = undefined
    pipeStart[depth] = i + 1
  }
  // The statement's start and whether it is a printer's, kept for the braces open around the one being read.
  const outer: [number, boolean | undefined, number, boolean | undefined][] = []
  let lineStart = 0
  let linePrinter: boolean | undefined
  // What stands before a cmdlet's name (blanks, ( , $( , @( , return, throw) is skipped once per statement, however long.
  const printerAt = (from: number) => {
    LEAD.lastIndex = from
    LEAD.test(text)

    return PRINTER_WORD.test(text.slice(LEAD.lastIndex, LEAD.lastIndex + 120))
  }
  // Parentheses in quotes or comments are text.
  const isText = new Array<boolean>(text.length).fill(false)
  for (const { index = 0, 0: part } of text.matchAll(QUOTED)) {
    isText.fill(!isEscape(part), index, index + part.length)
  }
  const parens: (boolean | 'brace')[] = []
  let comment: '' | '#' | '<#' = ''
  let start = 0
  let isPrinter: boolean | undefined

  chars.forEach((char, i) => {
    if (comment === '#' ? char === '\n' : comment === '<#' && char === '>' && text[i - 1] === '#') {
      comment = ''
    } else if (!comment && !isText[i] && stack.at(-1) !== true) {
      if (char === '#') {
        comment = text[i - 1] === '<' ? '<#' : /^\s?$/.test(text[i - 1] ?? '') ? '#' : ''
      } else if (char === '(') {
        // $( ), @( ) and an assigned $x = ( ) print nothing of an assignment in them.
        parens.push(!/[$@]/.test(text[i - 1] ?? '') && !/(?<![=!<>])=[ \t]*$/.test(text.slice(Math.max(0, i - 20), i)))
      } else if (char === ')') {
        parens.pop()
      }
    }

    if (!comment && stack.at(-1) !== true) {
      // A line that ends in | or whose next starts with one goes on with the pipeline; 200 blanks are taken to go on too.
      const goesOn = char === '\n' && (lastSeen === '|' || /[ \t\r]*(?:\||$)/y.test(text.slice(i + 1, i + 200)))

      // Inside an open ( the pipeline goes on: $x = $($h = @{ ... }; $h.a) | Write-Host.
      if ((parens.length === 0 || parens.at(-1) === 'brace') && (char === ';' || (char === '\n' && !goesOn))) {
        endPipeline(stack.length, i)
      }
      if (!/\s/.test(char)) {
        lastSeen = char
      }
    }

    if (/[;\n&|]/.test(char) && stack.at(-1) !== true) {
      start = i + 1
      isPrinter = undefined
      if (/[;\n]/.test(char)) {
        lineStart = i + 1
        linePrinter = undefined
      }
    } else if (char === '{') {
      // The statement's printer too, past a | or & : Write-Output (& { 1 }) -InputObject @{ ... }.
      linePrinter ??= printerAt(lineStart)
      isPrinter ??= printerAt(start) || linePrinter
      // The 40 characters before @{ are enough to see -Param or = : anchored at their end, they are read once per brace.
      const before = text.slice(Math.max(start, i - 40), i)
      // A table that is a printed table's value (@{ 'a' = @{ ... } }) is printed with it.
      const isUsed =
        !isPrinter && stack.at(-1) !== 'table' && (PARAM_TABLE.test(before) || (/=\s*@$/.test(before) && isSilentAssignment(reversed, i, parens)))

      if (isUsed && stack.at(-1) !== true) {
        firstUsed[stack.length] ??= i
        blockFirst[stack.length] ??= i
      }
      stack.push(stack.at(-1) === true || isUsed ? true : text[i - 1] === '@' ? 'table' : false)
      parens.push('brace')
      outer.push([start, isPrinter, lineStart, linePrinter])
      // A block's statements start after its brace: if ($x) { ConvertTo-Json -InputObject @{ ... } }.
      start = i + 1
      lineStart = i + 1
      isPrinter = undefined
      linePrinter = undefined
      pipeStart[stack.length] = i + 1
      firstUsed[stack.length] = undefined
      blockFirst[stack.length] = undefined
    } else if (char === '}') {
      if (stack.length > 0 && stack.at(-1) !== true) {
        const inner = blockFirst[stack.length]

        endPipeline(stack.length, i)
        firstUsed[stack.length - 1] ??= inner
        blockFirst[stack.length - 1] ??= inner
      }
      stack.pop()
      parens.pop()
      ;[start, isPrinter, lineStart, linePrinter] = outer.pop() ?? [i + 1, undefined, i + 1, undefined]
    } else if (stack.at(-1) === true) {
      chars[i] = char === '\n' ? '\n' : ' '
    } else if (stack.at(-1) === 'table' && char === '=') {
      // A printed table's key = value is printed with it: the value is read as a statement of its own, @{a=$env:TOKEN} too.
      chars[i] = ';'
    }
  })
  // Braces left open end with the text.
  for (let open = stack.length; open >= 0; open--) {
    endPipeline(open, text.length)
    if (open > 0) {
      firstUsed[open - 1] ??= blockFirst[open]
    }
  }
  let depth = 0
  reread.forEach((step, j) => {
    depth += step
    if (depth > 0 && j < text.length) {
      chars[j] = text[j] === '=' ? ';' : (text[j] ?? '')
    }
  })

  return chars.join('')
}
// Any expression as a statement is printed by PowerShell, and run by bash. Continued lines are joined first (` in both, \ but for
// PowerShell, neither on a comment line), and separators inside quotes are text: "a;b" + $env:TOKEN.
const printsExpression = (command: string, isPowerShell: boolean) => {
  const lines = command.split('\n')
  const joined = lines
    .map((line, i) => {
      const isComment = /^\s*#/.test(line) || /\s#/.test(line)
      const goesOn = i < lines.length - 1 && !isComment && (/`\r?$/.test(line) || (!isPowerShell && /\\\r?$/.test(line)))

      return goesOn ? `${line.replace(/[\\`]\r?$/, '')} ` : `${line}\n`
    })
    .join('')
  const quoted = joined.replace(/\$\{([^{}]*)\}/g, '$$$1').replace(QUOTED, part => (isEscape(part) ? part : part.replace(/[;|&\n{}]/g, ' ')))
  const text = usedTables(quoted)

  return [...text.matchAll(STATEMENT)].some(
    found => (EXPRESSION_START.test(found[1] ?? '') || WRITER_START.test(found[1] ?? '')) && yieldsSecret(found[1] ?? '', found[2]) && (!found[2] || isNextShown(found, found[2])),
  )
}
// Code handed to an interpreter that names one: os.environ['GITHUB_TOKEN'], process.env.GITHUB_TOKEN, $ENV{GITHUB_TOKEN}.
const CODE_RUNNER = bin(String.raw`python[\d.]*t?|py|ipython[\d.]*|pypy[\d.]*|node|nodejs|tsx|ts-node|deno|bun|j?ruby[\d.]*|perl[\d.]*|php[\d.]*|awk|gawk|mawk|nawk|lua[\d.]*|luajit|julia|elixir|mix|iex|groovy|scala|scala-cli|bb|clojure|clj|swift`)
// os.environb[b'NAME'] too.
const CODE_ENV = String.raw`(?:(?<![$\w])(?:\w+\.)?env(?:iron)?b?(?:\.(?:get|fetch))?|getenv|\b(?:get|fetch)_env!?|\$ENV|\$_(?:ENV|SERVER))\s*[.[({]\s*b?['"]?`
// A database's url is what inline code connects with: only code that prints it is stopped (node -p, print(...)).
const NAMED_IN_CODE = new RegExp(
  String.raw`${CODE_ENV}${nameOfWords(KEY_WORDS)}|(?:\bprint\w*|\bconsole\.\w+|\bputs|\becho|\bp|\.write)\b[^;\n!]{0,200}?${CODE_ENV}${nameOfWords(LOGIN_WORDS)}`,
  'i',
)
const NAMED_IN_PRINTED = new RegExp(CODE_ENV + SECRET_NAME, 'i')
// jq's env.NAME and $ENV.NAME, yq's strenv(NAME) and env(NAME). A field named env (.env.API_KEY) is no variable.
const FILTER_RUNNER = bin('jq|gojq|yq')
const NAMED_IN_FILTER = new RegExp(String.raw`(?<![\w.$])(?:\$ENV|env)\s*(?:\.|\[\s*['"]?)\s*${SECRET_NAME}|(?<![\w.])(?:strenv|env)\(\s*['"]?${SECRET_NAME}`, 'i')
// What prints what is piped into it; a program that takes it as a credential (gh auth login --with-token, docker login
// --password-stdin) does not.
// PowerShell's built-in aliases of the printers count as they do: fl, ft, fw, oh, foreach.
const PRINTS_INPUT = [
  READER,
  RG,
  GREP,
  PATTERN_FIRST,
  PS_PATTERN_FIRST,
  EDITOR,
  bin(String.raw`tee|tr|xargs|Out-\w+|Format-\w+|f[tlw]|oh|ConvertTo-\w+|Join-String|\w+-Object|select|where|\?|%|foreach|echo|write|Write-\w+`),
]
const printsInput = (program = '') => PRINTS_INPUT.some(prints => prints.test(program))
// The program after a | prints or sends what it is fed: a printer, code that reads its input (python3 -c, sh -c, or either with no
// script), openssl base64, a curl whose body is stdin, nc. A script (python3 login.py) and curl -H @- are left to use it.
// shortcut: any other program is taken to use it, as gh auth login does; add the ones seen to print it.
const isShown = (stage: readonly string[]) => programsOf(stage).some(shows)
const shows = ([program = '', ...args]: readonly string[]): boolean => {
  const name = nameOf(program)

  // ssh h cat: the words after the host are the program.
  if (name === 'ssh') {
    const host = args.findIndex((arg, i) => !arg.startsWith('-') && !/^-[bcDEeFIiJLlmOopQRSWw]$/.test(args[i - 1] ?? ''))

    // One level is read: an ssh behind an ssh is taken to show it.
    return host >= 0 && args.length > host + 1 && (args.slice(host + 1).some(arg => nameOf(arg) === 'ssh') || isShown(args.slice(host + 1).flatMap(arg => arg.split(/\s+/))))
  }

  const code = /^i?py/.test(name)
    ? /^-[a-zA-Z]*c|^-m(base64|json)/
    : SHELL.test(name)
      ? /^-[a-z]*c$|^\/c$|^-co/i
      : /^php/.test(name)
        ? /^-[rRBE]/
        : /^(-[a-zA-Z0-9]*[epn]|--eval|--print|eval$)/

  return (
    printsInput(program) ||
    ((CODE_RUNNER.test(program) || SHELL.test(name)) &&
      (args.every(arg => arg.startsWith('-')) || args.some((arg, i) => code.test(arg) || (args[i - 1] === '-m' && /^(base64|json)/.test(arg))))) ||
    (name === 'openssl' && args.some(arg => /^-?(base64|a)$/i.test(arg)) && !args.includes('-out')) ||
    sendsInput(name, args) ||
    /^(nc|ncat|netcat|socat|telnet|mail|mailx|sendmail)$/.test(name)
  )
}
// The senders whose body is their input: curl -d @-, wget --post-file=-, gh gist create -, gh issue comment -F -, http, aws s3 cp - s3://b.
const isStdin = (word: string | undefined) => /^(-|\/dev\/(stdin|fd\/0)|\/proc\/self\/fd\/0)$/.test(word ?? '')
const sendsInput = (name: string, args: readonly string[]) => {
  const names = (flag: RegExp) => args.some((arg, i) => (flag.test(args[i - 1] ?? '') && isStdin(arg)) || (arg.includes('=') && flag.test(arg.slice(0, arg.indexOf('='))) && isStdin(arg.slice(arg.indexOf('=') + 1))))

  return (
    (name === 'curl' && (names(/^(-T|--upload-file)$/) || args.some((arg, i) => /[@<]/.test(arg) && isStdin(arg.replace(/^[^@<]*[@<]/, '')) && !/^(-H|--header)/.test(arg) && !/^(-H|--header)$/.test(args[i - 1] ?? '')))) ||
    (name === 'wget' && names(/^--(post|body)-file$/)) ||
    (name === 'gh' && (names(/^(-F|--body-file|--notes-file|--input)$/) || args.includes('-F-') || (says(args, / gist create /) && args.some(isStdin)))) ||
    (/^(https?|xhs?)$/.test(name) && !args.some(arg => /^(--ignore-stdin|-I)$/.test(arg))) ||
    (name === 'aws' && says(args, / s3 cp /) && args.some(isStdin))
  )
}
// The words of the stage whose first a match ends with, read from the 300 characters after it.
const isNextShown = ({ index = 0, input = '', 0: found }: RegExpMatchArray, next: string) => {
  const end = index + found.length

  return isShown([next, ...(input.slice(end, end + 300).split(/[|;&\n]/, 1)[0] ?? '').split(/\s+/).filter(Boolean)].map(word => word.replace(/["']/g, '')))
}
const HERE_VAR = new RegExp(String.raw`<<<\s*(?:${SECRET_VAR.source})`, 'i')
// What prints its arguments. ConvertTo-SecureString takes one and prints nothing of it.
const WRITER = /^(echo|printf|write|write-\w+|out-\w+|oh|format-\w+|f[tlw]|convertto-(json|csv|html|xml|yaml)|select-object|select)$/
// Wrappers the statement parser leaves at the front: nice env, stdbuf -oL env, busybox env, bash -lc env, cmd /d /c set,
// env echo $X, builtin echo $X. Each program a wrapper may run is read, past its flags, numbers and VAR=x.
const WRAPS = /^(eval|cross-env|npx|pnpx|bunx|uvx|timeout|unshare|setpriv|systemd-run|strace|ltrace|numactl|firejail|env|g?nice|ionice|g?stdbuf|busybox|setsid|builtin|unbuffer|taskset|chrt|g?nohup|time|exec|command|sudo|doas|winpty|(ba|z|da|k)?sh|cmd|pwsh|powershell)$/
// sudo's and doas's -a (auth style), env's -u, exec's -a and uvx's --from take one too.
const SUDO_VALUE = /^(-[a-zA-Z]*[augCDhpRTUrt]|--(user|group|host|prompt|chdir|chroot|role|type|other-user|close-from|command-timeout|auth-type|unset|from|package))$/
// poetry run env, direnv exec . env, conda run -n x env, flock /tmp/l env, trap env EXIT: what a project's runner or a lock starts.
const LAUNCHER = /^(railway|netlify|ntl|poetry|pipenv|pdm|hatch|rye|pixi|bundle|mise|asdf|rbenv|pyenv|npm|pnpm|yarn|direnv|conda|mamba|micromamba)$/
// script -qc env, nix-shell --run env and nix develop -c env name it after an option: the next word, or for nix the rest.
const RUN_OPTION: Record<string, RegExp> = { script: /^(-[a-zA-Z]*c|--command)$/, 'nix-shell': /^--(run|command)$/, nix: /^(-c|--command)$/ }
const launched = (stage: readonly string[]) => {
  const name = nameOf(stage[0])
  const option = Object.hasOwn(RUN_OPTION, name) ? RUN_OPTION[name] : undefined

  if (option !== undefined) {
    const at = stage.findIndex(word => option.test(word))

    return at < 0 ? [] : [unwrapped(stage.slice(at + 1, name === 'nix' ? undefined : at + 2))]
  }

  // npm run names a script of the project's, which may be called anything. x is mise's and npm's: poetry --directory x run env.
  const starts = /^(npm|pnpm|yarn)$/.test(name) ? /^(exec|x)$/ : /^(mise|pixi)$/.test(name) ? /^(run|exec|x)$/ : /^(netlify|ntl)$/.test(name) ? /^dev:exec$/ : /^(run|exec)$/
  const at = stage.findIndex(word => starts.test(word))
  const from = LAUNCHER.test(name) ? (at < 0 && /^(pnpm|yarn)$/.test(name) ? stage.indexOf('dlx') : at) : /^(flock|chroot|trap|watch)$/.test(name) ? 0 : -1
  const plain = from < 0 ? [] : stage.slice(from + 1).flatMap((word, i) => (/^(-|[\d.]+$)/.test(word) ? [] : [from + 1 + i]))

  return name === 'trap'
    ? plain.slice(0, 1).map(at => stage.slice(at, at + 1))
    : // These name a file, a folder or an environment before the program.
      plain
        .slice(0, /^(flock|chroot|direnv|\w*conda|mamba|micromamba)$/.test(name) ? 2 : 1)
        .map(at => unwrapped(stage.slice(at)))
        .filter(words => !/^--(version|help)$/.test(words[1] ?? ''))
}
const MAX_WRAPPED = 32
// statementsOf hands back the same calls to every check, so each call's programs are worked out once.
const PROGRAMS = new WeakMap<readonly string[], readonly (readonly string[])[]>()
const programsOf = (stage: readonly string[]): readonly (readonly string[])[] => {
  const known = PROGRAMS.get(stage)

  if (known !== undefined) {
    return known
  }

  const programs = programsIn(stage)

  PROGRAMS.set(stage, programs)

  return programs
}
const programsIn = (stage: readonly string[]): (readonly string[])[] => {
  const found = [unwrapped(stage), ...launched(stage)]
  // sudo -E env reaches here as -E env (the statement parser drops sudo and doas): a flag at the front is the wrapper's.
  // command -v env and sudo -v only look up or validate.
  const isFlagged = /^-(?!v$)/i.test(stage[0] ?? '')
  const starts: number[] = []
  let values = 0

  if (!WRAPS.test(nameOf(stage[0])) && !isFlagged) {
    return found
  }

  for (let i = isFlagged ? 0 : 1; i < stage.length; i++) {
    const word = stage[i] ?? ''

    if (/^(-|\/\w$|\d+(\.\d+)?[smhd]?$|\w+=)/.test(word)) {
      continue
    }

    starts.push(i)

    // The word after a flag that takes a value (sudo -u root env) is the value: the program is the next one.
    // Four such values at most: a long line of them (-u a -u a ...) is not read word by word.
    if (!WRAPS.test(nameOf(word)) && !(SUDO_VALUE.test(stage[i - 1] ?? '') && values++ < 4)) {
      break
    }
  }

  // Of a long chain (eval eval ...) the first programs and the last are read: each one's words run to the end of the stage.
  return [...found, ...(starts.length > 2 * MAX_WRAPPED ? [...starts.slice(0, MAX_WRAPPED), ...starts.slice(-MAX_WRAPPED)] : starts).map(i => unwrapped(stage.slice(i)))]
}
// echo $T | while read x; do echo $x; done: the variables the command's writers print.
const writtenVars = (statements: readonly (readonly (readonly string[])[])[]) =>
  new Set(
    statements
      .flat()
      .filter(([program]) => WRITER.test(nameOf(program)))
      .flatMap(words => words.flatMap(word => [...word.matchAll(/\$\{?(\w+)/g)].map(([, name = '']) => name))),
  )
const printsVar = (stages: readonly (readonly string[])[], written: ReadonlySet<string>) =>
  stages.some((stage, i) => programsOf(stage).some(([program = '', ...args]) => {
    const name = nameOf(program)
    const prints =
      // Write-Warning, Write-Error and Write-Verbose write to streams the tool result shows; Out-Host, Format-List, ConvertTo-Json
      // and Select-Object print an -InputObject.
      (WRITER.test(name) && args.some(arg => SECRET_VAR.test(arg))) ||
      (/^(printenv|gci|ls|dir|get-childitem|get-item|gi|get-content|gc|type|cat)$/.test(name) &&
        // -Path:env:NAME names it as -Path env:NAME does.
        envPaths(args).some(arg => SECRET_ONLY.test(arg) && (name === 'printenv' || /^env:/i.test(arg)))) ||
      managedEnv(name, args)?.some(arg => SECRET_ONLY.test(arg)) ||
      (name === 'logger' && args.some(arg => /^(-[a-zA-Z]*s|--stderr$)/.test(arg)) && args.some(arg => SECRET_VAR.test(arg))) ||
      // declare -p NAME prints the one variable, value and all.
      (/^(declare|typeset|local|readonly|export)$/.test(name) && args.some(arg => /^-[a-zA-Z]*p/.test(arg)) && args.some(arg => SECRET_ONLY.test(arg))) ||
      // Get-ItemPropertyValue HKCU:\Environment GITHUB_TOKEN reads one that setx stored.
      (/^(get-itempropertyvalue|gpv|get-itemproperty|gp)$/.test(name) && args.some(arg => /environment[\\/]*$/i.test(arg) || isEnvKey(arg)) && args.some(arg => SECRET_ONLY.test(arg))) ||
      // cat <<< $GITHUB_TOKEN hands it to a program that prints its input, and Tee-Object or ForEach-Object -InputObject one
      // hands it on to be printed.
      (HERE_VAR.test(args.join(' ')) && shows([program, ...args])) ||
      (printsInput(program) &&
        (args.some((arg, i) => /^-in(p(u(t(o(b(j(e(c(t)?)?)?)?)?)?)?)?)?(:|$)/i.test(arg) && SECRET_VAR.test(arg.includes(':') ? arg : (args[i + 1] ?? '')))))

    // Write-Host writes to the screen, whatever follows it.
    if (!prints || i === stages.length - 1 || name === 'write-host') {
      return prints
    }

    // gzip hands on what it is fed: the stage after it is asked.
    const [next = []] = stages.slice(i + 1).filter(([program = '']) => !PACKER.test(program))

    return isShown(next) || (nameOf(next[0]) === 'read' && next.slice(1).some(word => written.has(word)))
  }))

// ${NAME:+text} and ${NAME+text} yield the text or nothing; one whose text holds a $, ` or % may yield a value, and is read as
// written.
const ALTERNATE = /\$\{\w+:?\+([^{}$\x60%]*)\}/g
// curl -v and --trace, wget -d and http -v print the request's headers: a credential used in one is printed with them.
const tracesCall =
  (name: string, args: readonly string[]) =>
  // httpie's -vv, --offline and --print=H (or B) print the request too. Short flags may be grouped (wget -dS, http -fv): the letters
  // up to the first that takes a value count (wget -Odata and -nd are no -d).
  (arg: string, i: number) =>
    name === 'curl'
      ? (/^-[a-zA-Z0-9]+$/.test(arg) && arg.includes('v')) || /^--(verbose|trace(-ascii)?(=[\s\S]*)?|libcurl)$/.test(arg)
      : name === 'wget'
        ? /^(-[a-zA-Z0-9]*d|--deb(ug?)?$)/.test(arg) && !/^-[^-d]*[oaeBtOTwQPUlARDIXin]/.test(arg)
        : /^(https?|xhs?)$/.test(name) &&
          ((/^(-[a-zA-Z0-9]*v|--(verbose|offline|all)$)/.test(arg) && !/^-[^-v]*[psoaAP]/.test(arg)) || (/^(-[a-zA-Z]*p|--print)$/.test(args[i - 1] ?? '') ? /[HB]/.test(arg) : /^(-[^-psoaAP]*p|--print=)\S*[HB]/.test(arg)))

const isTraced = ([program = '', ...args]: readonly string[]) => {
  const name = nameOf(program)
  // wget prints the url it fetches unless -q, -nv or -o sends its log elsewhere.
  const echoesUrl =
    name === 'wget' &&
    !args.some(arg => /^(-[a-zA-Z]*q[a-zA-Z-]*|--quiet|-nv|--no-verbose|-o\S*|--output-file(=\S*)?)$/.test(arg)) &&
    args.some(arg => /^(https?|ftps?):\/\//i.test(arg) && SECRET_VAR.test(arg))

  return echoesUrl || (args.some(tracesCall(name, args)) && args.some(arg => SECRET_VAR.test(arg)))
}
const SHELL = /^((ba|z|da|k)?sh|pwsh|powershell|cmd)$/
// A shell that reads its commands from a pipe or a here-string: echo 'cat < .env' | bash, bash <<< '...'.
const FED_SHELL =
  /\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd|iex|invoke-expression)(?:\.exe)?(?![\w-])|(?<![\w-])(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd)(?:\.exe)?(?:[ \t]+-[\w-]*)*[ \t]*<<</i
// set -x, set -o xtrace and bash -x print each line as it runs, the credential it uses expanded. publish.sh -x is a script's own flag.
// Set-PSDebug -Trace 1 or 2 is PowerShell's set -x.
const PS_TRACE = /(?<![\w-])set-psdebug[^;\n|]*?-t\w*(?::|[ \t]+)[12](?!\d)/i
// Set-Location env: (cd, sl, pushd) makes the environment the current location: a bare listing there prints every variable.
const ENV_LOCATION = /(?<![\w-])(?:cd|chdir|sl|set-location|pushd|push-location)[ \t]+(?:-\w+[ \t]+)?["']?(?:env:|(?:[\w.]+\\)?environment::)/i
// The user's hive as the current location: gp Env* there reads the Environment key.
const HIVE_LOCATION = /(?<![\w-])(?:cd|chdir|sl|set-location|pushd|push-location)[ \t]+(?:-\w+[ \t]+)?["']?(?:(?:[\w.]+\\)?registry::)?(?:hkcu|hkey_current_user):?[\\/]*["']?(?=[\s;&|)]|$)/i
// The options before it: a cluster that ends in o (-euo pipefail, +O extglob) takes the next word as its value.
const SHELL_OPTIONS = String.raw`(?:[ \t]+[-+][\w-]*(?:(?<=[oO])[ \t]+(?!(?:set|bash|sh|zsh|dash|ksh)\b)\w+)?)*?[ \t]+`
const SET_XTRACE = new RegExp(String.raw`(?<![\w.-])(?:set|bash|sh|zsh|dash|ksh)(?:\.exe)?${SHELL_OPTIONS}(?:-[a-wyzA-Z]*x[a-zA-Z]*|-[a-zA-Z]*o[ \t]+["']?xtrace)(?![\w-])`)
const SET_VERBOSE = new RegExp(String.raw`(?<![\w-])set${SHELL_OPTIONS}(?:-[a-zA-Z]*v|-[a-zA-Z]*o[ \t]+["']?verbose)(?![\w-])`)
// shopt -so xtrace and SHELLOPTS=xtrace turn them on too.
const optionSet = (name: string) =>
  new RegExp(String.raw`(?<![\w.-])shopt(?=[^\n;&|]{0,40}[ \t]-o?s)(?=[^\n;&|]{0,40}[ \t]-s?o)(?:[ \t]+-[so]{1,2}){1,2}[ \t]+["']?${name}(?![\w-])|\bSHELLOPTS=["']?[\w:]{0,200}(?<![a-z])${name}(?![a-z])`)
const [SHOPT_XTRACE, SHOPT_VERBOSE] = [optionSet('xtrace'), optionSet('verbose')]
const XTRACE = { test: (text: string) => SET_XTRACE.test(text) || SHOPT_XTRACE.test(text) }
const VERBOSE = { test: (text: string) => SET_VERBOSE.test(text) || SHOPT_VERBOSE.test(text) }

// Calls that send a file out: an upload, a request body, a gist, a commit. Each gives the words that name what it sends.
// @file, name=@file, file://x and fileb://x attach the file's content.
// curl's -F 'f=<file' sends the content as the field's value.
const ATTACHED = /^(--?[\w-]+=)?([\w.-]*=?[@<]|fileb?:\/\/)/i
const decoded = (path: string) => {
  try {
    return decodeURIComponent(path)
  } catch {
    return path
  }
}
// A file:// url's path every way it may be opened: as written (the AWS CLI's file://), decoded (%2Eenv is .env), and as a url
// parser reads it (curl, a browser, an MCP resource server), its query and fragment cut off.
const uriPaths = (path: string) => [path, decoded(path), decoded(path.replace(/[?#][\s\S]*$/, ''))]
const attached = (word: string) => {
  const file = word.replace(ATTACHED, '').replace(/;[\s\S]*$/, '')

  return /^(--?[\w-]+=)?fileb?:\/\//i.test(word) ? uriPaths(file) : [file]
}
// git's pathspec magic names the same file: ':(top).env', ':(glob)**/.env', ':/.env'. An exclude names what stays behind.
const pathspec = (arg: string) => {
  const [magic = ''] = /^:(\([^)]*\)|[/!^]+)/.exec(arg) ?? []

  return /exclude|[!^]/.test(magic) ? [] : [arg, arg.slice(magic.length)]
}
// The file an option names: -T x, --upload-file=x, -InFile:x.
const fileOf = (args: readonly string[], flag: RegExp) => args.flatMap((arg, i) => (flag.test(arg) ? [/[=:]/.test(arg) ? arg : (args[i + 1] ?? '')] : []))
// gh's options whose value is text: a gist's description and file name, a release's title, notes and target.
const isTextFlag = (arg = '') => /^(-d|--desc|-f|--filename|-n|--notes|-t|--title|--target|--discussion-category|-r|--remove)$/.test(arg)
// The local words before the first bucket word; none when there is no bucket. Filters (-x, --exclude) name what stays behind.
const beforeBucket = (args: readonly string[], bucket: RegExp) => {
  const at = args.findIndex(arg => bucket.test(arg))

  return args.slice(0, Math.max(at, 0)).filter((arg, i, all) => !/^(-x|--(ex|in)clude(-\w+)?|--filter(-from)?|--files-from|--config|-h|--header|--kubeconfig)$/.test(all[i - 1] ?? ''))
}
// rclone's remote:path and azcopy's URL: the words before one are what is sent; an option's value among them (--transfers 4)
// is read too, which options take one not being known, and is no credential file. A download names the remote first.
// rclone's on-the-fly remotes (:s3:bucket, :sftp,host=x:) are remotes too.
const REMOTE = /^(https?:\/\/|[\w-]{2,}:|:[\w-]{2,}[:,])/i
// A pod or a container and a path in it: app:/x, ns/pod:/x. A drive's path (C:\x) is none.
const POD = /^(?!\w:[\\/])[^\\/:]+(\/[^\\/:]+)?:/
const SENDERS: readonly (readonly [RegExp, (args: readonly string[]) => readonly string[]])[] = [
  // gist create .env and release upload send their files; issue/pr --body-file and -F, api -F x=@.env and --input send one.
  [
    bin('gh'),
    // A description or notes (-d "why .env is ignored") is no path; a quoted path with a space in it ("my notes/.env") is.
    // An asset can carry a label: terraform.tfstate#state.
    args =>
      [
        ...(says(args, / (gist (create|edit)|release (create|upload)) /) ? args.filter((arg, i) => !/\s/.test(arg) || !(arg.startsWith('-') || isTextFlag(args[i - 1]))) : []),
        ...fileOf(args, /^(--body-file|-[a-zA-Z]*F|--field|--input)([=:]|$)/),
        // -F.env, -Fbody=@.env
        ...args.flatMap(arg => /^-[a-zA-Z]*?F([\s\S]+)$/.exec(arg)?.[1] ?? []),
      ]
        .flatMap(attached)
        .flatMap(file => [file, file.replace(/#[\s\S]*$/, '')]),
  ],
  // A form field may have any name (files[]=@.env), and -T may end a cluster of short options (-sT .env, -sT.env).
  [
    bin('curl'),
    args => [
      ...args.filter(arg => ATTACHED.test(arg)).flatMap(attached),
      ...args.flatMap(arg => /^[^=]*=[@<]([^;]*)/.exec(arg)?.[1] ?? []),
      ...fileOf(args, /^--data-url\w*$/).flatMap(value => /^[^=@]*@([\s\S]+)$/.exec(value)?.[1] ?? []),
      ...fileOf(args, /^(-[a-zA-Z0-9#]*T|--upl[a-z-]*)([=:]|$)/),
      ...args.flatMap(arg => /^-[a-zA-Z0-9#]*?T([\s\S]+)$/.exec(arg)?.[1] ?? []),
    ],
  ],
  [bin('wget'), args => fileOf(args, /^--(post|body)-file([=:]|$)/)],
  // -InF is as short as PowerShell takes it. Windows PowerShell's curl and wget are Invoke-WebRequest.
  [bin('Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl|wget'), args => fileOf(args, /^-InF[ile]{0,3}(:|$)/i)],
  // Send-MailMessage -Attachments .env (-A is as short as it takes), Start-BitsTransfer -TransferType Upload -Source .env.
  [bin('Send-MailMessage'), args => fileOf(args, /^-a\w*(:|$)/i)],
  [bin('Start-BitsTransfer'), args => (args.some(arg => /(^|:)upload$/i.test(arg)) ? args.filter(arg => !arg.startsWith('-')) : [])],
  // s3 cp .env s3://b sends what stands before the bucket; s3 cp s3://b/terraform.tfstate - prints the object.
  [
    bin('aws'),
    args => {
      const at = args.findIndex(arg => /^s3:\/\//i.test(arg))
      // --exclude .env names what stays behind.
      const local = args.slice(0, at).filter((_, i) => !/^--(exclude|include)$/.test(args[i - 1] ?? ''))
      const s3 = says(args, / s3 (cp|mv|sync) /) && at > 0 ? [...local, ...(args.includes('-') ? [args[at]?.slice(5) ?? ''] : [])] : []

      // s3api put-object --body .env sends the file too.
      return [...s3, ...args.filter(arg => /fileb?:\/\//i.test(arg)).flatMap(attached), ...fileOf(args, /^--body([=:]|$)/)]
    },
  ],
  // gsutil cp .env gs://b and gcloud storage cp send what stands before the bucket.
  [bin('gsutil'), args => (says(args, / (cp|mv|rsync) /) ? beforeBucket(args, /^gs:\/\//i) : [])],
  [bin('gcloud'), args => (says(args, / storage (cp|mv|rsync) /) ? beforeBucket(args, /^gs:\/\//i) : says(args, / compute scp /) ? beforeBucket(args.slice(args.indexOf('scp') + 1), POD) : [])],
  // az storage blob upload -f .env, az storage copy --source .env; az reads any @file argument into the call (--data @.env).
  [
    bin('az'),
    args => [
      ...(says(args, / storage ((blob|file) (upload(-batch)?|sync)|copy) /) ? fileOf(args, /^(-f|--file|-s|--source)([=:]|$)/) : []),
      ...args.filter(arg => /^(--?[\w-]+=)?@/.test(arg)).flatMap(attached),
    ],
  ],
  // azcopy copy .env https://..., rclone copy .env remote:b, s5cmd cp .env s3://b.
  [bin('azcopy'), args => (says(args, / (copy|cp|sync) /) ? beforeBucket(args, REMOTE) : [])],
  [bin('rclone'), args => (says(args, / (copy|copyto|move|moveto|sync|bisync) /) ? beforeBucket(args, REMOTE) : [])],
  [bin('s5cmd'), args => (says(args, / (cp|mv|sync) /) ? beforeBucket(args, /^s3:\/\//i) : [])],
  [bin('s3cmd'), args => (says(args, / (put|sync) /) ? beforeBucket(args, /^s3:\/\//i) : [])],
  // mc's target is an alias's path, spelled as a local one is: every name but the last is read as sent.
  [bin('mc|mcli'), args => (says(args, / (cp|mv|put|mirror) /) ? args.filter(arg => !arg.startsWith('-')).slice(0, -1) : [])],
  // kubectl cp .env ns/pod:/tmp/x, docker cp .env app:/tmp/x, docker compose cp .env web:/tmp/x.
  [
    bin('kubectl|oc|docker|podman|nerdctl|docker-compose|podman-compose'),
    args => {
      const words = says(args, / cp /) ? args.slice(args.indexOf('cp') + 1) : []
      const pod = POD

      // "$(kubectl get pod ...):/tmp" is no word here: with no pod among them, every word is read.
      return beforeBucket(words.some(arg => pod.test(arg)) ? words : [...words, 'pod:'], pod)
    },
  ],
  // httpie: f@.env uploads the file, f=@.env, f:=@x.json, q==@.env and Header:@.env send its content, @.env is the body.
  [bin('http|https|xh|xhs'), args => args.flatMap(arg => /^[^@=:]*(?:==|:=|=|:)?@(.+)$/.exec(arg)?.[1] ?? []).flatMap(attached)],
  // A message (-m wip, -m "never commit .env") is no path; a quoted path with a space in it is. git rm --cached, status and
  // check-ignore are no send. update-index --add stages a file, and tag -F stores one as a pushed tag's message.
  // -F and --file name a message file for any command that stores one (commit-tree, notes, merge); grep's and log's -F is
  // --fixed-strings. send-email mails the files it names.
  [
    bin('git'),
    args => [
      ...(says(args, / (add|stage|commit|update-index|tag|send-email) /)
        ? args
            .filter((arg, i) => !(/\s/.test(arg) && arg.startsWith('-')) && !/^(-[a-zA-Z]*m|--(message|author|date|trailer))$/.test(args[i - 1] ?? ''))
            .flatMap(pathspec)
        : []),
      ...(says(args, / (grep|log|whatchanged|shortlog|rev-list|show|diff|range-diff|format-patch|blame) /)
        ? []
        : [...fileOf(args, /^(-F|--file)([=:]|$)/), ...args.filter(arg => /^-F./.test(arg)).map(arg => arg.slice(2))]),
    ],
  ],
]
// The storage CLIs' copies out of a bucket and their cat, by the command that makes them and the word that names an object.
const STORES: readonly (readonly [program: RegExp, copy: RegExp, cat: RegExp, object: RegExp])[] = [
  [bin('aws'), / s3 (cp|mv) /, /(?!)/, /^s3:\/\//i],
  [bin('gsutil'), / (cp|mv) /, / cat /, /^gs:\/\//i],
  [bin('gcloud'), / storage (cp|mv) /, / storage cat /, /^gs:\/\//i],
  [bin('s5cmd'), / (cp|mv) /, / cat /, /^s3:\/\//i],
  [bin('s3cmd'), / get /, /(?!)/, /^s3:\/\//i],
  [bin('rclone'), / (copyto|moveto) /, /(?!)/, REMOTE],
  // rclone cat prints a local file too.
  [bin('rclone'), /(?!)/, / cat /, /^[^-]/],
  [bin('mc|mcli'), /(?!)/, / (cat|head) /, /^[^-]/],
]
// aws s3api get-object --key x file, az storage blob download -n x -f file and azcopy copy https://.../x file: the object, and the
// name it is given here, or - where it is printed.
const optionValue = (args: readonly string[], flag: RegExp) => fileOf(args, flag)[0]?.replace(/^--?[\w-]+=/, '')
const inFolder = (from: string, to: string) => (/(^|[\\/])\.{0,2}$/.test(to) ? `${to}/${from.slice(from.lastIndexOf('/') + 1)}` : to)
const NAMED_DOWNLOADS: readonly (readonly [RegExp, (args: readonly string[]) => readonly (string | undefined)[]])[] = [
  [bin('aws'), args => (says(args, / s3api get-object /) ? [optionValue(args, /^--key(=|$)/), args.slice(args.indexOf('get-object') + 1).filter((arg, i, all) => !arg.startsWith('-') && !takesValue(all[i - 1])).at(-1)] : [])],
  [bin('az'), args => (says(args, / storage blob download /) ? [optionValue(args, /^(-n|--name)(=|$)/), optionValue(args, /^(-f|--file)(=|$)/)] : says(args, / storage file download /) ? [optionValue(args, /^(-p|--path)(=|$)/), optionValue(args, /^--dest(=|$)/)] : [])],
  [
    bin('azcopy'),
    args => {
      const at = args.findIndex(arg => /^https?:\/\//i.test(arg))

      return says(args, / (copy|cp) /) && at >= 0 && args[at + 1] !== undefined && !/^(-|https?:)/i.test(args[at + 1] ?? '') ? [(args[at] ?? '').replace(/[?#][\s\S]*$/, '').replace(/^https?:\/\/[^/]*\//i, ''), args[at + 1]] : []
    },
  ],
]
const objectName = (word: string) => word.replace(/^(\w+:\/\/|[^\\/]*:)/, '')
// aws s3 cp s3://b/terraform.tfstate s.txt: the object and the name it is given here. An upload names a local file first, and a
// copy between buckets lands in none of them. One copied into a folder (., conf/) keeps its name.
const downloaded = (args: readonly string[], object: RegExp): string[][] => {
  const words = args.filter((arg, i) => arg === '-' || (!arg.startsWith('-') && !takesValue(args[i - 1])))
  const at = words.findIndex(arg => object.test(arg))
  const [from = '', to] = words.slice(at)

  return at < 1 || !/^(cp|mv|get|copyto|moveto)$/.test(words[at - 1] ?? '') || to === undefined || object.test(to)
    ? []
    : [[objectName(from), inFolder(from, to)]]
}
const sendDeny = (file: string) =>
  `this would send ${file} out with the call (an upload, a request body, a gist or a commit), where it is stored beyond your control. If it must go, ask the user to send it.`

// A recursive search from a folder that holds the home folder (C:\Users, C:\, /) walks into its credentials.
const aboveHome = (words: readonly string[], world: World) => {
  const home = norm(world.home)
  // c:, c:/users, c:/users/me: a wildcard that takes one of them in (/c/Users/*) is the same search.
  const above = home.split('/').map((_, i, parts) => [...parts.slice(0, i + 1).join('/')])

  // A long line repeats its words: each is judged once.
  return [...new Set(words)]
    .flatMap(word => pathsOf(word, world))
    .find(
      path =>
        path === '/' ||
        `${home}/`.startsWith(`${path}/`) ||
        (isWild(path) && path !== NOWHERE && !path.startsWith(`${NOWHERE}/`) && (path.length > MAX_GLOB || above.some(dir => witness(tokensOf(path), dir) !== undefined))),
    )
}

// grep -r x ., gci -Recurse | sls x and aws s3 sync . read or send every file the folder holds, a credential file among them,
// unless a filter leaves it out. rg, git grep and the Grep tool are read the same way: what .gitignore names is not trusted.
// shortcut: only the files directly in the folder are listed, not those in its subfolders; walk them if one is seen in use.
// The working folder by its variable: $PWD, ${PWD}, $pwd, $(pwd), and the same in quotes.
const PWD = /^["']?(\$\{?pwd\}?|\$\(\s*pwd\s*\)|\$\{?env:pwd\}?)["']?(?=[\\/]|$)/i
// A word is taken for a folder by its spelling (., .., web/, src: no dot in its last name). Any other (conf.d, a.txt) may be one: it is
// marked, and passes when it is no folder on the disk.
const isFolderLike = (word: string) => /(^|[\\/])\.{0,2}$|[\\/]$/.test(word) || !/\.[^\\/]*$/.test(word)
const MAYBE = '\u0002'
const asFolder = (word: string) => (isFolderLike(word) ? word : MAYBE + word)
// isHanded: each name goes to a program that opens it (find docs | xargs cat), a link's too. grep -r and Grep pass over the links they meet.
const heldIn = (dirs: readonly string[], world: World, isLeftOut: (name: string) => boolean = () => false, isHanded = false) => {
  // A long command repeats its words (git grep git grep ...): each is resolved once.
  const pathsIn = (words: readonly string[], asked: World['asked']) => words.flatMap(word => pathsOf(word.replace(PWD, '.'), world).map(path => [path, asked] as const))
  const words = [...new Set(dirs)]
  const [maybe, sure] = [words.filter(word => word.startsWith(MAYBE)).map(word => word.slice(1)), words.filter(word => !word.startsWith(MAYBE))]

  // One path spelled both ways (x.d x.d/) is a folder: the last entry counts.
  const wholes = words.flatMap(word => wholeOf(word.replace(MAYBE, ''), world).map(path => [path, world.maybe] as const))

  for (const [dir, asked] of new Map([...wholes, ...pathsIn(maybe, world.maybe), ...pathsIn(sure, world.asked)])) {
    // A wildcard is tried against the folder's files by isSecret.
    if (!isWild(dir)) {
      asked.set(dir, world.cased.get(dir) ?? dir)

      const file = (world.files?.get(dir) ?? []).find(name => (isSecretFile(`${dir}/${name.toLowerCase()}`, world) || (isHanded && world.links?.has(`${dir}/${name.toLowerCase()}`))) && !isLeftOut(name))

      if (file !== undefined) {
        return `${dir}/${file}`
      }
    }
  }

  return undefined
}
// The wildcards an option names: --include=*.ts, --exclude .env, -Include *.ts,*.md. Names are listed as spelled on disk; a filter
// is matched in lower case, against the name in lower case, only where its tool ignores case (PowerShell) or where that takes in
// more (an include). An exclude of tar, zip, grep, rg and the AWS CLI is matched as written against the name as spelled: they keep
// .ENV in with --exclude=.env, and leave notes.DEMO.pem out with --exclude='*.DEMO.*'.
// To a glob a backslash keeps the next character: .e\nv is .env. On Windows it may part folders, so both readings count.
const unescaped = (glob: string) => (glob.includes('\\') ? [glob, glob.replace(/\\(?=.)/g, '')] : [glob])
const folded = (isFolded: boolean, glob: string) => tokensOf(isFolded ? glob.toLowerCase() : glob)
const globsOf = (args: readonly string[], flag: RegExp, isFolded = false, hasSets = true) =>
  fileOf(args, flag)
    .flatMap(value => value.replace(/^-[\w-]+[=:]/, '').replace(/["']/g, '').split(','))
    .filter(glob => hasSets || !glob.includes('['))
    .flatMap(glob => (hasSets ? unescaped(glob) : [glob]))
    .map(glob => folded(isFolded, glob))
// What an exclude leaves out. A [set] in a token list is any character, which would leave out more than the tool does, so one that
// holds a [ is taken to leave out nothing.
const excludesOf = (args: readonly string[], flag: RegExp, isFolded = false) => globsOf(args, flag, isFolded, false)
const matches = (globs: readonly (readonly string[])[], name: string) => globs.some(glob => witness(glob, [...name]) !== undefined)
const leftOutBy = (includes: readonly (readonly string[])[], excludes: readonly (readonly string[])[], isFolded = false) => (name: string) =>
  matches(excludes, isFolded ? name.toLowerCase() : name) || (includes.length > 0 && !matches(includes, name.toLowerCase()))
// rg's -g and --iglob, in order. Names are listed in lower case: an include is matched in lower case (it takes in more), an exclude as
// written (rg's globs are case-sensitive, so !.ENV leaves .env in). An include counts with its escapes taken off too (.e\nv is .env).
const rgFilters = (args: readonly string[]) =>
  fileOf(args, /^(-g|--i?glob)([=:]|$)/)
    .map(value => value.replace(/^-[\w-]+[=:]/, '').replace(/["']/g, ''))
    .filter(glob => !/^!.*\[/.test(glob))
    .flatMap(glob => (glob.startsWith('!') ? [[true, tokensOf(glob.slice(1))] as const] : unescaped(glob.toLowerCase()).map(one => [false, tokensOf(one)] as const)))
// The last glob that matches a name decides, as in rg.
const leftOutLast = (filters: ReturnType<typeof rgFilters>) => (name: string) => {
  const last = [...filters].reverse().find(([isExclude, glob]) => witness(glob, [...(isExclude ? name : name.toLowerCase())]) !== undefined)

  return last !== undefined ? last[0] : filters.some(([isExclude]) => !isExclude)
}
// The folders a lister hands on the files of, and the names its filters leave out. A folder is marked as one that may not be there:
// a name the guard cannot find on the disk ($dir, Git Bash's /tmp) is passed over.
type Walk = readonly [folders: readonly string[], isLeftOut: (name: string) => boolean]
const walked = (folders: readonly string[], isLeftOut: Walk[1]): Walk => [(folders.length > 0 ? folders : ['.']).map(word => MAYBE + word), isLeftOut]
// find [folder...] [tests]: a side of an -o that asks for a name is judged by that name, one that wants folders hands on no file, and
// any other takes every file but the names a ! or -not leaves out. \u0003 and \u0004 are find's parentheses.
const findWalks = (written: readonly string[]): Walk[] => {
  const args = written.filter((arg, i) => !/^-([HLPD]|O\d)$/.test(arg) && written[i - 1] !== '-D')
  const from = args.findIndex(arg => /^[-!,\u0003]/.test(arg))
  const folders = from < 0 ? args : args.slice(0, from)

  // The files of the folder itself are the ones judged, and -mindepth 2 passes over them.
  if (/^([2-9]|[1-9]\d+)$/.test(args[args.indexOf('-mindepth') + 1] ?? '') && args.includes('-mindepth')) {
    return []
  }

  const sides: { isOut: boolean; isDone: boolean; excludes: string[][] }[] = [{ isOut: false, isDone: false, excludes: [] }]
  // The parentheses open since a negated one, and whether that group holds more than names: ! ( -name x -newer y ) leaves out fewer
  // than the name does.
  let negated = 0
  let isVague = false

  for (let i = Math.max(from, 0); from >= 0 && i < args.length; i++) {
    const arg = args[i] ?? ''
    const side = sides[sides.length - 1]!
    const isNot = negated > 0 || /^(!|-not)$/.test(args[i - 1] ?? '')

    if (arg === '\u0003' || arg === '\u0004') {
      isVague &&= negated > 0
      negated = negated > 0 ? negated + (arg === '\u0003' ? 1 : -1) : arg === '\u0003' && isNot ? 1 : 0
    } else if (/^(-o|-or|,)$/.test(arg)) {
      if (negated === 0) {
        sides.push({ isOut: false, isDone: false, excludes: [] })
      }
    } else if (/^-(exec|ok|print|fprint|ls|fls|delete)/.test(arg)) {
      side.isDone = true
    } else if (side.isDone) {
      continue
    } else if (/^-i?(name|path|wholename|regex)$/.test(arg)) {
      const value = args[++i] ?? ''
      const root = (folders.length > 0 ? folders : ['.']).map(folder => folder.replace(/\/+$/, '')).find(folder => value.startsWith(`${folder}/`))
      // Of a path's glob, what it asks of a file in the folder itself; none when it names a folder below.
      const name = /name$/.test(arg) && !arg.includes('whole') ? value : root === undefined ? value.replace(/^(\.|\*+)\//, '') : value.slice(root.length + 1)

      if (!isNot) {
        side.isOut ||= !/^[*?./\\^$]+$/.test(name) || name === '.*'
        // ! -path .env leaves nothing out: find compares it with the whole path, ./.env.
      } else if (!/[[/]/.test(name) && !arg.includes('regex') && !isVague && (/^-i?name$/.test(arg) || root !== undefined || value.startsWith('*'))) {
        side.excludes.push(tokensOf(name))
      }
    } else if (negated > 0 && arg.startsWith('-')) {
      isVague = true
      side.excludes = []
    } else if (arg === '-type') {
      side.isOut ||= !isNot && !/[fl]/.test(args[i + 1] ?? '')
    }
  }

  return sides.every(({ isOut }) => isOut) ? [] : [walked(folders, name => sides.every(({ isOut, excludes }) => isOut || matches(excludes, name)))]
}
// fd [pattern] [folder...]: a dot file only with -H or -u. Its pattern is a regex anywhere in the name, or with -g a glob; one that is
// not read takes every name.
const FD_RUN = /^(?:-[HIuapsigLl0F1]*[xX]|--exec(?:-batch)?(?:=|$))/
const FD_WIDE = /^(-[a-zA-Z]*[HIu][a-zA-Z]*|--(hidden|no-ignore|unrestricted))$/
const FD_VALUED = /^(-[edEtSjco]|--(extension|exclude|type|size|threads|color|owner|(max-|min-|exact-)?depth|max-results|changed-\w+|newer|older|format|and|ignore-file|search-path|base-directory))$/
const fdWalks = (args: readonly string[]): Walk[] => {
  const [pattern, ...named] = args.filter((arg, i) => !arg.startsWith('-') && !FD_VALUED.test(args[i - 1] ?? ''))
  const isGlob = args.some(arg => /^(-[a-zA-Z]*g[a-zA-Z]*|--glob)$/.test(arg))
  const read = pattern === undefined || args.some(arg => /^(-[a-zA-Z]*p[a-zA-Z]*|--full-path)$/.test(arg)) ? [] : isGlob ? [pattern] : regexGlobs(pattern.startsWith('^') ? pattern : `.*${pattern}`)
  const patterns = (read.length > 0 ? read : ['*']).map(glob => folded(true, glob))
  const endings = fileOf(args, /^(-e|--extension)(=|$)/).map(value => folded(true, `*.${value.replace(/^--\w+=\.?|^\./, '')}`))
  const excludes = excludesOf(args, /^(-E|--exclude)(=|$)/)
  const isHidden = args.some(arg => /^(-[a-zA-Z]*[Hu][a-zA-Z]*|--(hidden|unrestricted))$/.test(arg))
  const isFolders = args.some((arg, i) => /^(-td|--type=d\w*)$/.test(arg) || (/^(-t|--type)$/.test(arg) && /^d/.test(args[i + 1] ?? '')))

  return isFolders
    ? []
    : [
        walked([...named, ...fileOf(args, /^--(search-path|base-directory)(=|$)/).map(value => value.replace(/^--[\w-]+=/, ''))], name => {
          const low = name.toLowerCase()

          return (!isHidden && name.startsWith('.')) || matches(excludes, name) || !matches(patterns, low) || (endings.length > 0 && !matches(endings, low))
        }),
      ]
}
// git [-C dir] ls-files -o [path...]: a path with a wildcard is judged by its words. What .gitignore names is not trusted, as for git grep.
// shortcut: without -o it lists tracked files alone, so a .env in the folder is taken to be untracked; read the index if one is committed.
const indexWalks = (args: readonly string[]): Walk[] => {
  const at = args.indexOf('ls-files')

  if (!args.slice(at + 1).some(arg => /^(-[a-z]*o[a-z]*|--o\w*)$/.test(arg))) {
    return []
  }

  const base = args[args.indexOf('-C') + 1]
  const under = (path: string) => (args.slice(0, Math.max(at, 0)).includes('-C') && base !== undefined ? `${base}/${path}` : path)
  const named = args.slice(at + 1).filter((arg, i, all) => !arg.startsWith('-') && !/^(-[xX]|--exclude(-from|-per-directory)?)$/.test(all[i - 1] ?? ''))
  const paths = named.flatMap(arg => pathspec(arg).slice(-1))
  const excludes = named.filter(arg => pathspec(arg).length === 0 && !arg.includes('[')).map(arg => tokensOf(arg.replace(/^:(\([^)]*\)|[/!^]+)/, '').replace(/^(\*\*|\.)\//, '')))
  const folders = paths.map(path => (/^\*+$/.test(path) ? '.' : path)).filter(path => !isWild(path))

  return paths.length > 0 && folders.length === 0 ? [] : [walked((folders.length > 0 ? folders : ['.']).map(under), name => matches(excludes, name))]
}
// rg --files [folder...]: a dot file only with --hidden or -uu; a type (-t ts) names the files.
const fileWalks = (args: readonly string[]): Walk[] => {
  const isLeftOut = leftOutLast(rgFilters(args))
  const isHidden = args.some(arg => /^(-\.|--hidden|-uuu?|--unrestricted)$/.test(arg)) || args.filter(arg => arg === '-u').length > 1

  return args.some(arg => /^(-t|--type(=|$))/.test(arg))
    ? []
    : [walked(args.filter((arg, i) => !arg.startsWith('-') && !isValueFlag(args[i - 1] ?? '')), name => (!isHidden && name.startsWith('.')) || isLeftOut(name))]
}
// aws s3 sync . s3://b uploads the folder; its --exclude and --include filters apply in order, the last that matches deciding.
const uploaded = (args: readonly string[], world: World) => {
  const service = args.indexOf('s3')
  const sub = args.findIndex((arg, i) => i > service && /^(sync|cp|mv)$/.test(arg))
  const bucket = args.findIndex(arg => /^s3:\/\//i.test(arg))

  if (service < 0 || bucket < sub || !says(args, / s3 (sync|cp|mv) /) || (args[sub] !== 'sync' && !args.includes('--recursive'))) {
    return undefined
  }

  const filters = args
    .flatMap((arg, i) => (/^--(exclude|include)(=|$)/.test(arg) ? [[arg.startsWith('--exclude'), (arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : (args[i + 1] ?? '')).replace(/["']/g, '')] as const] : []))
    .filter(([isExclude, glob]) => !isExclude || !glob.includes('['))
    .map(([isExclude, glob]) => [isExclude, folded(!isExclude, glob)] as const)
  const local = args.slice(sub + 1, bucket).filter((arg, i, all) => (!arg.startsWith('-') || arg === DYNAMIC) && !/^--(exclude|include)$/.test(all[i - 1] ?? ''))
  // A folder that cannot be resolved ($SRC, $(…)) may be the one with the credential: denied.
  const unknown = local.find(arg => /[$`\u0000]/.test(arg.replace(/["']/g, '').replace(PWD, '.').replace(HOME_VAR, '~')))

  return unknown ?? heldIn(local, world, name => [...filters].reverse().find(([isExclude, glob]) => witness(glob, [...(isExclude ? name : name.toLowerCase())]) !== undefined)?.[0] === true)
}
// gsutil rsync . gs://b, gcloud storage cp -r, azcopy sync and rclone copy upload a folder, as aws s3 sync does: the folders
// they send, each with what its filters leave out.
const isRecursiveCopy = (args: readonly string[]) => says(args, / rsync /) || (says(args, / (cp|mv) /) && args.some(arg => /^(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)$/.test(arg)))
// gsutil's and gcloud's -x is a regular expression, matched from the name's start. One made of plain names, \. and .* is read as
// the wildcards it stands for.
const regexGlobs = (regex: string) =>
  regex.split('|').flatMap(one => {
    if (/\?|(^|[^.])\*/.test(one)) {
      return []
    }

    const glob = `${one.replace(/^\^/, '').replace(/\$$/, '')}${one.endsWith('$') ? '' : '.*'}`.replace(/\.\*/g, '*').replace(/\\\./g, '\u0001').replace(/\./g, '?').replace(/\u0001/g, '.')

    return /^[\w.*?-]+$/.test(glob) ? [glob] : []
  })
type Filter = readonly [isExclude: boolean, glob: string]
// {a,b} is several globs, and so is azcopy's a;b. An include of **/x is read as taking in x too; an exclude of it leaves x in.
const filtersOf = (args: readonly string[], flag: RegExp, isExclude: boolean): Filter[] =>
  fileOf(args, flag)
    .map(value => value.replace(/^--?[\w-]+[=:]/, '').replace(/["']/g, ''))
    .flatMap(value => /^\{([^{}]*)\}$/.exec(value)?.[1]?.split(',') ?? (flag.source.includes('pattern') ? value.split(';') : [value]))
    .map(glob => [isExclude, isExclude ? glob : glob.replace(/^(\*\*)?\//, '')])
// The first filter that matches a name decides. One this does not read (a file of filters, a [set], a path, --filter beside
// --include) leaves nothing out: the folder is judged as if it were sent whole.
const leftOutFirst = (filters: readonly Filter[]) => {
  const read = filters.filter(([isExclude, glob]) => !isExclude || !glob.includes('[')).map(([isExclude, glob]) => [isExclude, folded(!isExclude, glob)] as const)

  return (name: string) => read.find(([isExclude, glob]) => witness(glob, [...(isExclude ? name : name.toLowerCase())]) !== undefined)?.[0] === true
}
// An include given alone leaves the rest out. Where both are given, a name an include takes is not left out.
const included = (args: readonly string[], include: RegExp, exclude: RegExp): Filter[] => {
  const includes = filtersOf(args, include, false)

  return [...includes, ...filtersOf(args, exclude, true), ...(includes.length > 0 ? [[true, '*'] as const] : [])]
}
const rcloneFilters = (args: readonly string[]): Filter[] => {
  const given = included(args, /^--include(=|$)/, /^--exclude(=|$)/)
  const filters = fileOf(args, /^(-f|--filter)(=|$)/).map(value => /^\s*([-+]) (.*)$/.exec(value.replace(/^--filter=/, '').replace(/["']/g, '')))

  const read = filters.length === 0 ? given : given.length > 0 || filters.includes(null) ? [] : filters.map(found => [found?.[1] === '-', found?.[2] ?? ''] as const)

  // /x is x in the folder itself.
  return read.map(([isExclude, glob]) => [isExclude, glob.replace(isExclude ? /^\// : /^(\*\*)?\//, '')])
}
type FolderSend = readonly [folders: readonly string[], isLeftOut: (name: string) => boolean]
// az storage blob upload-batch -s web, blob sync -s web and storage copy -s web --recursive too.
const FOLDER_SENDERS = [bin('gsutil|gcloud'), bin('azcopy'), bin('rclone'), bin('az'), bin('s5cmd'), bin('s3cmd'), bin('kubectl|oc|docker|podman|nerdctl|docker-compose|podman-compose'), bin('gcloud')]
const folderSends = (command: string): FolderSend[] => {
  const [gs = [], az = [], rc = [], cli = [], s5 = [], s3 = [], pods = [], machines = []] = FOLDER_SENDERS.map(program => invocations(command, program))
  const plain = (args: readonly string[]) => args.filter(arg => !arg.startsWith('-'))
  // A number after an option is the option's value (--transfers 8, --bwlimit 5M), and what stands before the command is no folder.
  const unnumbered = (args: readonly string[]) => args.filter((arg, i) => !(/^\d[\d.]*[a-z]?$/i.test(arg) && takesValue(args[i - 1])))
  // shortcut: read so only in a call with a filter. In one without, such a value is taken for a folder that is not there, and
  // denied; read every call so if that gets in the way.
  const trimmed = (args: readonly string[]) =>
    args.some(arg => /^(-x|--((ex|in)clude|filter)[\w-]*)(=|$)/.test(arg))
      ? unnumbered(args.slice(Math.max(0, args.findIndex(arg => /^(cp|mv|rsync|sync|bisync|copy|copyto|move|moveto)$/.test(arg)))))
      : args
  const patterns = (args: readonly string[]) => included(args, /^--(include-)?pattern(=|$)/, /^--exclude-pattern(=|$)/)
  const toS3 = (args: readonly string[]) => plain(beforeBucket(unnumbered(args.slice(args.findIndex(arg => /^(cp|mv|sync|put)$/.test(arg)) + 1)), /^s3:\/\//i)).map(asFolder)

  // docker cp . app:/x, kubectl cp . pod:/x, gcloud compute scp --recurse . vm:/x. A word that is no folder yet (dist) is passed over.
  const copied = (args: readonly string[], verb: string) => [plain(beforeBucket(args.slice(args.indexOf(verb) + 1), POD)).map(word => MAYBE + word), () => false] as const

  return [
    ...pods.filter(args => says(args, / cp /)).map(args => copied(args, 'cp')),
    ...machines.filter(args => says(args, / compute scp /) && args.includes('--recurse')).map(args => copied(args, 'scp')),
    ...gs
      .filter(isRecursiveCopy)
      .map(
        args =>
          [
            beforeBucket(trimmed(args), /^gs:\/\//i).filter(arg => !arg.startsWith('-') && !/^(storage|cp|mv|rsync)$/.test(arg)),
            leftOutFirst(says(args, / rsync /) ? fileOf(args, /^(-x|--exclude)(=|$)/).flatMap(value => regexGlobs(value.replace(/^(-x|--exclude)=/, '').replace(/["']/g, ''))).map(glob => [true, glob]) : []),
          ] as const,
      ),
    ...az
      .filter(args => says(args, / sync /) || args.some(arg => /^--recursive(=true)?$/.test(arg)))
      .map(args => [plain(beforeBucket(trimmed(args), REMOTE)).slice(1), leftOutFirst(patterns(args))] as const),
    ...rc
      .filter(args => says(args, / (copy|copyto|move|moveto|sync|bisync) /))
      .map(args => [plain(beforeBucket(trimmed(args), REMOTE)).slice(1).map(word => (says(args, / (copyto|moveto) /) ? asFolder(word) : word)), leftOutFirst(rcloneFilters(args))] as const),
    ...cli
      .filter(args => says(args, / storage ((blob|file) (upload-batch|sync)|copy) /) && (!says(args, / copy /) || args.some(arg => /^(-r|--recursive)$/.test(arg))))
      .map(args => [fileOf(args, /^(-s|--source)([=:]|$)/), leftOutFirst(patterns(args))] as const),
    ...s5.filter(args => says(args, / (cp|mv|sync) /)).map(args => [toS3(args), leftOutFirst(included(args, /^--include(=|$)/, /^--exclude(=|$)/))] as const),
    // s3cmd's --include only takes back what an --exclude left out.
    ...s3
      .filter(args => says(args, / sync /) || (says(args, / put /) && args.some(arg => /^(-r|--recursive)$/.test(arg))))
      .map(args => [toS3(args), leftOutFirst([...filtersOf(args, /^--include(=|$)/, false), ...filtersOf(args, /^--exclude(=|$)/, true)])] as const),
  ]
}
const searchDeny = (root: string) =>
  `this would search every file under ${root}, the credentials in your home folder among them, and put what matches ${WHERE} Search the project or a folder in it instead.`

// Calls that print a stored credential.
// aws s3 --profile prod cp: an option's value may stand between the words of a phrase, so the words are read without it too. An
// option not known to take none is read as taking one: the words with every value in are read first.
const takesValue = (option = '') => /^--?[a-zA-Z]/.test(option) && !/[=:]|^(-[qrvy]|--(no-[\w-]+|debug|quiet|verbose|recursive|dry-?run|only-show-errors|progress))$/.test(option)
const says = (args: readonly string[], phrase: RegExp) => {
  const read = (words: readonly string[]) => phrase.test(` ${words.filter(arg => !arg.startsWith('-')).join(' ')} `)

  return read(args) || (args.some(takesValue) && read(args.filter((_, i) => !takesValue(args[i - 1]))))
}
// The service and the operation an aws call names, past its global options: --function-name get-token names a function.
const awsCall = (args: readonly string[]) =>
  [args, args.filter((_, i) => !takesValue(args[i - 1]))].map(words =>
    words
      .filter(arg => !arg.startsWith('-'))
      .slice(0, 2)
      .join(' '),
  )
const asksHelp = (args: readonly string[]) => args.some((arg, i) => arg === '--help' || (arg === 'help' && !args[i - 1]?.startsWith('-')))
const AWS_ISSUES =
  /^\S+ (?:get|create|generate|request|issue)-(?:\S+-)?(?:credentials?|tokens?|stream-key)(?:-with-iam|-for-\S+)?$|^(?:appsync (?:create|list)-api-keys?|grafana create-workspace-api-key|iam create-virtual-mfa-device|acm export-certificate|bedrock-agentcore get-resource-api-key|gamelift get-instance-access)$/
// The keys in a repo's settings that hold a token are http.<url>.extraheader, where actions/checkout keeps the job's. Read by name, with
// no value after it, or by a pattern that takes in all of http.
const HTTP_KEYS = /^[\^(]*http[^a-z]*$|^[\^(]*http(?!s?:).*github|extra|header/i
const printsHeader = (args: readonly string[]) => {
  if (!says(args, / config /) || args[args.indexOf('config') + 1] === 'unset' || args.some(arg => /^--(unset\S*|remove-section|name-only)$/.test(arg))) {
    return false
  }

  const at = args.map(arg => /extraheader/i.test(arg)).lastIndexOf(true)

  return (
    (at >= 0 && (args.some(arg => /^(--get\S*|get|-l|--list|list)$/.test(arg)) || args.slice(at + 1).every(arg => arg.startsWith('-')))) ||
    (args.some(arg => /^(--get-regexp|--get-urlmatch|--regexp|--url(=.*)?)$/.test(arg)) && args.some(arg => HTTP_KEYS.test(arg)))
  )
}
// git config --list | grep extraheader and grep extraheader .git/config look for the same.
const searchesHeader = (stages: readonly (readonly string[])[]) =>
  stages.some(
    ([program, ...args], i) =>
      /^(([ef]?grep)|rg|ag|ack|sls|select-string|findstr|g?awk|sed)$/.test(nameOf(program)) &&
      args.some(arg => /(?:extra|^)header|authorization/i.test(arg)) &&
      !printsNames(args) &&
      (stages.slice(0, i + 1).some(words => words.some(word => /(^|[\\/])\.git[\\/]config$/i.test(word))) ||
        stages.slice(0, i).some(words => nameOf(words[0]) === 'git' && says(words, / config /) && words.some(word => /^(-[a-z]*l|--list|list|--get-regexp)$/.test(word)) && !words.includes('--name-only'))),
  )
const composeConfig = (args: readonly string[], isCompose: boolean) =>
  isCompose &&
  /^(config|convert)$/.test(
    args.filter((arg, i) => !arg.startsWith('-') && !/^(-f|--file|-p|--project-name|--env-file|--profile|--project-directory|--ansi|--progress|--parallel)$/.test(args[i - 1] ?? ''))[0] ?? '',
  ) &&
  // A names-only flag counts written bare; one given a value (--services=false) may turn it off.
  !(args.some(arg => /^(-q|--quiet|--services|--volumes|--profiles|--images|--networks)$/.test(arg)) && !args.some(arg => /^(-q|--quiet|--services|--volumes|--profiles|--images|--networks)=/.test(arg)))
// An option written as a prefix of its name, at least min characters long, with or without a value (--with-decr, -WithD:$true).
const isPrefixOf = (arg: string, name: string, min: number) => {
  const written = arg.replace(/[=:][\s\S]*$/, '').toLowerCase()

  return written.length >= min && name.startsWith(written)
}
const isCliInput = (arg: string) => isPrefixOf(arg, '--cli-input-json', 7) || isPrefixOf(arg, '--cli-input-yaml', 7)
// Where a decryption that names an output still prints it: stdout and the terminal by their device names.
// /dev//stdout and ../../dev/stdout are /dev/stdout. /dev/shm holds files.
const isStdout = (file: string) => /^(-|con:?|conout\$|\/proc\/.*|\/dev\/(?!null$|shm\/).*)$|(^|\/)dev\/(stdout|stderr|tty|console|pts\/\d+|fd\/\d+)$/.test(norm(file))
// The files a decryption writes to: -o x, --output x, --output=x and -ox. None, or one of them stdout, prints it.
const outputsOf = (args: readonly string[], spaced: RegExp, glued: RegExp) =>
  args.flatMap((arg, i) => (spaced.test(arg) ? [args[i + 1] ?? '-'] : glued.test(arg) ? [arg.replace(/^(--out(put)?(-file)?=|-o)/, '')] : []))
const printsTo = (outputs: readonly string[]) => outputs.length === 0 || outputs.some(isStdout)
// aws/sts/deploy, auth/approle/role/ci/secret-id, pki/issue/web, transit/decrypt/app, auth/approle/login. aws/roles/x, pki/roles/x and
// transit/encrypt/x print nothing stored, nor does a write to a key-value store (secret/app/creds).
const VAULT_ISSUES = /^(?!(?:secret|kv)\/)[^=]*(?:\/(?:secret-id|unwrap)$|\/(?:sts|creds|issue|decrypt|datakey\/plaintext|generate\/exported)(?:\/|$)|^\/?auth\/(?:token\/create|[^=]*\/login)(?:-|\/|$))/
// db-password, data.db-password, stripeKey and databaseUrl name what db_password and stripe_key do. Read so, a name that says it is
// a public key, or a secret's address or name (db-secret-arn), is none.
const namesSecret = (word: string) => {
  const name = word.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[-.]/g, '_')

  return name !== word && /^\w+$/.test(name) && !/public|_(arn|ids?|names?|path|file|endpoint|version|expiry|ttl)$/i.test(name) && (SECRET_ONLY.test(name) || SECRET_OUTPUT.test(name))
}
// A secret as kubectl names it: secret x, secrets/x, cm,secret, in any case.
const K8S_SECRET = /(^|,)secrets?([/,.]|$)/i
// The programs that decrypt or fetch a secret into a file for an editor.
const EDITS: readonly (readonly [RegExp, (args: readonly string[]) => boolean])[] = [
  [
    bin('sops'),
    args =>
      !args.some(arg => /^(-e|--encrypt|-r|--rotate|-h|--help|-v|--version)$/.test(arg)) &&
      !says(args, /^ (encrypt|rotate|updatekeys|groups|publish|keyservice|filestatus|exec-env|set|unset|completion|help) /) &&
      args.some(arg => !arg.startsWith('-')),
  ],
  [bin('kubectl|oc'), args => says(args, / edit /) && args.some(arg => K8S_SECRET.test(arg))],
  [bin('ansible-vault|pass|gopass|passage'), args => says(args, /^ edit /)],
  [bin('helm'), args => says(args, / secrets edit /)],
]
const SETS_EDITOR = /(?<![\w-])(?:(?:KUBE_|SOPS_)?EDITOR|VISUAL)["']?\s*=/i
// {{len .Config.Env}} counts a container's variables, and a range that takes what stands before each one's = names them.
const ENV_NAMES = /(?<![^\s{])len\s+\.Config\.Env(?=[\s}])|(?<![^\s{])range\s+\.Config\.Env(?=[\s}])[^.$\w]*(?:println[^.$\w]*)?index[\s(]+split\s+\.\s+(?:\\*"=\\*"|=)[\s)]+0(?=[\s})])[^.$\w]*end(?=[\s}])/g
const PRINTERS: readonly (readonly [RegExp, (args: readonly string[]) => boolean])[] = [
  [
    bin('aws'),
    args =>
      says(
        args,
        / configure export-credentials | sts (get-session-token|get-federation-token|assume-role\S*|assume-root) | sso get-role-credentials | sso-oidc create-token(-with-iam)? | ecr(-public)? (get-login(-password)?|get-authorization-token) | codeartifact get-authorization-token | eks get-token | rds generate-db-auth-token | secretsmanager (batch-)?get-secret-value | kms decrypt /,
      ) ||
      // Any other service's temporary credentials or token, by the shape of the call's name (emr get-cluster-session-credentials, mwaa
      // create-cli-token, lakeformation, gamelift), API keys (appsync, grafana) and the ones whose names say less.
      (awsCall(args).some(call => AWS_ISSUES.test(call)) && !asksHelp(args)) ||
      // Calls that hand back a password or a new key.
      says(
        args,
        / redshift get-cluster-credentials(-with-iam)? | redshift-serverless get-credentials | ec2 get-password-data | lightsail get-relational-database-master-user-password | iam (create-access-key|create-service-specific-credential|reset-service-specific-credential) /,
      ) ||
      // A new key pair's private key, a data key's plaintext (not -without-plaintext), an identity pool's keys, CodeCommit's
      // git password, an Aurora DSQL token.
      says(
        args,
        / ec2 create-key-pair | kms generate-data-key(-pair)? | cognito-identity get-credentials-for-identity | codecommit credential-helper | dsql generate-db-connect(-admin)?-auth-token /,
      ) ||
      // A device's or a server's private key, an app client's secret, a user's tokens, temporary S3 keys, a new API key.
      says(
        args,
        / iot (create-keys-and-certificate|create-provisioning-claim) | lightsail (create-key-pair|download-default-key-pair|get-instance-access-details) | cognito-idp ((describe|create)-user-pool-client|(admin-)?(initiate-auth|respond-to-auth-challenge)) | s3api create-session | s3control get-data-access | apigateway create-api-key /,
      ) ||
      // A function's variables, asked for by name. shortcut: the whole configuration, which holds them too, runs; deny it if one is seen to leak.
      (says(args, / lambda (get-function(-configuration)?|list-functions) /) && args.some(arg => /environment|variables/i.test(arg))) ||
      // A Glue connection holds its database's password.
      (says(args, / glue get-connections? /) && !args.some(arg => isPrefixOf(arg, '--hide-password', 3))) ||
      // The CLI takes an option by any unique prefix (--with-decr, --include-val), and from --cli-input-json or -yaml.
      (says(args, / apigateway get-api-keys? /) && args.some(arg => isPrefixOf(arg, '--include-values', 3) || isCliInput(arg))) ||
      (says(args, / ssm get-parameters?(-by-path|-history)? /) && args.some(arg => isPrefixOf(arg, '--with-decryption', 3) || isCliInput(arg))) ||
      (says(args, / configure get /) && args.some(arg => /secret|token/i.test(arg))),
  ],
  // AWS Tools for PowerShell. EKS and RDS tokens have no cmdlet.
  [
    bin(
      'Get-SECSecretValue|Get-STSSessionToken|Get-STSFederationToken|Use-STSRole|Use-STSRoleWithSAML|Use-STSWebIdentityRole|Use-STSRoot|Get-ECRLoginCommand|Get-ECRAuthorizationToken|Get-CAAuthorizationToken|Get-SSORoleCredential|New-SSOOIDCToken|Invoke-KMSDecrypt|' +
        'New-IAMAccessKey|New-IAMServiceSpecificCredential|Reset-IAMServiceSpecificCredential|New-EC2KeyPair|Get-EC2PasswordData|Get-RSClusterCredential|Get-RSClusterCredentialWithIAM|Get-RSSCredential|New-KMSDataKey|New-KMSDataKeyPair|Get-CGIICredentialForIdentity|Get-LSRelationalDatabaseMasterUserPassword|' +
        // Azure's storage keys and access token.
        'Get-AzStorageAccountKey|New-AzStorageAccountKey|Get-AzAccessToken',
    ),
    () => true,
  ],
  // PowerShell takes a parameter by any unique prefix: -Wi is as short as it goes (-W is also -WarningAction).
  [
    bin('Get-SSMParameter|Get-SSMParameterValue|Get-SSMParametersByPath'),
    args => args.some(arg => isPrefixOf(arg, '-withdecryption', 3) && !/:\$?(false|0)$/i.test(arg)) && !args.some(arg => /^\$false$/i.test(arg)),
  ],
  [bin('aws-vault'), args => says(args, /^ export /) || (says(args, /^ exec /) && args.includes('--json'))],
  // op inject and op document get print what they fill in or fetch unless -o or --out-file writes it to a file. item get hides a
  // field's value only in its plain output, and versions before --reveal did not hide one asked for by name.
  [
    bin('op'),
    args =>
      says(args, /^ read /) ||
      (says(args, /^ item get /) &&
        (args.some(arg => /^--(reveal|otp)(=(?!(false|0|f)$)|$)/i.test(arg)) ||
          fileOf(args, /^--format(=|$)/).some(arg => !/^(--format=)?human-readable$/.test(arg)) ||
          fileOf(args, /^--fields(=|$)/).some(arg => /pass|secret|token|key|credential|concealed|otp/i.test(arg)))) ||
      (says(args, /^ (inject|document get) /) && printsTo(outputsOf(args, /^(-o|--out-file|--output)$/, /^(--out-file=|--output=|-o=)./).map(file => file.replace(/^=/, '')))),
  ],
  // vault login prints the token it gets unless -no-print. A write to an engine's path that makes or opens a credential prints it, as
  // the read does; operator init, generate-root and rekey make the root token and the unseal keys.
  [
    // OpenBao's bao takes vault's commands.
    bin('vault|bao|openbao'),
    args =>
      says(args, /^ (read|kv get|print token|token create|token lookup|unwrap) /) ||
      (says(args, /^ login /) && !args.some(arg => /^--?no-print(=true)?$/.test(arg))) ||
      (says(args, /^ write /) && args.some(arg => VAULT_ISSUES.test(arg))) ||
      (says(args, /^ operator (init|generate-root|rekey) /) && !args.some(arg => /^--?(status|cancel)$/.test(arg))),
  ],
  // dump-keychain -d prints every item's password.
  [
    bin('security'),
    args =>
      (says(args, /^ find-(generic|internet)-password /) && args.some(arg => /^-[a-zA-Z]*[wg]/.test(arg))) ||
      (says(args, /^ dump-keychain /) && args.some(arg => /^-[a-zA-Z]*d/.test(arg))),
  ],
  // Get-Secret x | ConvertFrom-SecureString -AsPlainText prints it as Get-Secret -AsPlainText does.
  [bin('Get-Secret|Get-AzKeyVaultSecret|ConvertFrom-SecureString'), args => args.some(arg => /^-a(s(p(l(a(i(n(t(e(xt?)?)?)?)?)?)?)?)?)?(:\$?true)?$/i.test(arg))],
  // bw get password x and bw list items print the vault's values, export --raw the whole of it, and unlock and login --raw the key
  // that opens it.
  // A global option may come first (bw --session x get ...); bw get template prints a blank item.
  [
    bin('bw'),
    args =>
      says(args, / (get (?!template )\S|list items )/) ||
      (says(args, / (export|login) /) && args.includes('--raw')) ||
      (says(args, / unlock /) && !args.some(arg => /^(--check|-h|--help)$/.test(arg))),
  ],
  // pass show x, pass x and pass grep print the password; -c copies it to the clipboard instead.
  [
    // gopass and passage take pass's commands, gopass some of its own that print nothing stored.
    bin('pass|gopass|passage'),
    args => {
      const [sub] = args.filter(arg => !arg.startsWith('-'))

      return (
        sub !== undefined &&
        (sub === 'grep' ||
          (!/^(init|ls|list|find|search|insert|add|edit|rm|remove|delete|mv|rename|cp|copy|git|help|version|setup|sync|mounts|recipients|templates|config|fsck|audit|clone|completion|alias|update|pwgen|unclip)$/.test(sub) &&
            !args.some(arg => /^(-c|--clip|-q|--qrcode)(=|$)/.test(arg))))
      )
    },
  ],
  // Other stores and platforms' CLIs that print a stored secret: chamber read and export, teller show and export, LastPass,
  // Python's keyring and libsecret's secret-tool, Netlify's and Railway's variables, a registry token from npm's config,
  // glab's token and Firebase's functions config.
  // chamber list -e (--expand) prints each value beside its key.
  [bin('chamber'), args => says(args, / (read|export|env) /) || (says(args, / list /) && args.some(arg => /^(-e|--expand)$/.test(arg)))],
  // teller show masks each value; sh prints them as shell assignments. lpass show -c copies to the clipboard.
  [bin('teller'), args => says(args, / (sh|export|env|yaml|json) /)],
  [bin('lpass'), args => says(args, / export /) || (says(args, / show /) && !args.some(arg => /^(-c|--clip)$/.test(arg)))],
  [bin('keyring'), args => says(args, / get /)],
  [bin('bws'), args => says(args, / secrets? (get|list) /)],
  [bin('rbw'), args => says(args, / (get|code|unlocked-password) /)],
  [bin('keepassxc-cli'), args => (says(args, / show /) && args.some(arg => /^(-[a-z]*[st][a-z]*|--show-protected|--totp|-a|--attributes(=.*)?)$/.test(arg))) || says(args, / export /)],
  // Elastic Beanstalk's variables, a stored Wi-Fi password, WireGuard's keys, Argo CD's first admin password.
  [bin('eb'), args => says(args, / printenv /)],
  [bin('netsh'), args => says(args, / wlan show profiles? /i) && args.some(arg => /^key=clear$/i.test(arg))],
  [bin('nmcli'), args => args.some(arg => /^(-[a-z]*s[a-z]*|--show-secrets)$/.test(arg)) && says(args, / s(h(ow?)?)? /)],
  [bin('nmcli'), args => says(args, / d(e\w*)? w(i\w*)? s(how-password|how|ho|h)? /)],
  [bin('wg'), args => says(args, / showconf /) || (says(args, / show /) && args.some(arg => /^(private-key|preshared-keys|dump)$/.test(arg)))],
  [bin('argocd'), args => says(args, / (admin initial-password|account generate-token) /)],
  // Kubeconfigs, with their keys, printed.
  [bin('kind|k3d'), args => says(args, / (get kubeconfig|kubeconfig (get|print)) /)],
  [bin('microk8s'), args => says(args, /^ config /)],
  [bin('talosctl'), args => says(args, / kubeconfig /) && args.some(isStdout)],
  [bin('doctl'), args => says(args, / (kubernetes|k8s) cluster kubeconfig show | auth token | (databases|database|db|d|dbs) (connection|conn|get|g) /)],
  [bin('kubeadm'), args => says(args, / token (create|list|generate) /)],
  [bin('oci'), args => says(args, / secrets secret-bundle(-\S+)? get\S* /)],
  [bin('wrangler'), args => says(args, / auth token /)],
  [bin('supabase'), args => says(args, / projects api-keys /)],
  [bin('snyk'), args => says(args, / config get (api|token|\S*oauth\S*) /i)],
  [bin('direnv'), args => says(args, /^ (dump|export \S+) /)],
  // Dec 26 review: password hashes, MySQL's login path, and more CLIs that print a token, a kubeconfig or a login url.
  // The database is its first word: getent group shadow prints a group.
  [bin('getent'), args => /^g?shadow$/.test(args.find((arg, i) => !arg.startsWith('-') && !/^(-s|--service)$/.test(args[i - 1] ?? '')) ?? '')],
  [bin('my_print_defaults'), args => args.some(arg => /^(-s|--show)$/.test(arg))],
  [bin('databricks'), args => says(args, / auth (token|env) | secrets get-secret /)],
  [bin('uv|hf|turso'), args => says(args, / auth token /)],
  [bin('turso'), args => says(args, / (db|group) tokens create /)],
  [bin('buildkite-agent'), args => says(args, / secret get | env dump /) || (says(args, / env get /) && (args.at(-1) === 'get' || args.some(arg => SECRET_ONLY.test(arg))))],
  // A key with a value after it is set.
  [bin('composer'), args => says(args, / config /) && !args.includes('--unset') && /^((github|gitlab|bitbucket)-oauth|(gitlab|forgejo)-token|http-basic|bearer)\./.test(args.filter(arg => !arg.startsWith('-')).at(-1) ?? '')],
  [bin('stripe'), args => (says(args, / config /) && args.includes('--list')) || args.includes('--print-secret')],
  // Rails' and Symfony's stores, and more CLIs that print a stored token, key or password.
  [bin('rails|rake'), args => says(args, / (credentials|encrypted|secrets):show /)],
  [bin(String.raw`php[\d.]*`), args => args.some(arg => /(^|[\\/])console$/.test(arg)) && (says(args, / secrets:reveal /) || (says(args, / secrets:list /) && args.includes('--reveal')))],
  [bin('console'), args => says(args, / secrets:reveal /) || (says(args, / secrets:list /) && args.includes('--reveal'))],
  [bin('jf|jfrog'), args => says(args, / (config|c) (export|ex) /)],
  [bin('cf'), args => says(args, / oauth-token /)],
  [bin('ibmcloud|bx'), args => says(args, / iam oauth-tokens /)],
  [bin('cloudflared'), args => says(args, / tunnel token /)],
  [bin('scw'), args => says(args, / config get secret-key /)],
  [bin('mc|mcli'), args => says(args, / alias (list|ls) | config host (list|ls) /)],
  [bin('doppler'), args => says(args, / configs tokens create /)],
  [bin('infisical'), args => says(args, / user get token /)],
  [bin('nomad'), args => says(args, / var get /)],
  [bin('mise'), args => says(args, /^ (env|e) /) && !args.some(arg => /^(-h|--help)$/.test(arg))],
  [bin('cmake'), args => args[0] === '-E' && args[1] === 'environment'],
  [bin('saml2aws'), args => says(args, / script /)],
  // systemd-creds decrypt IN OUT writes a file.
  [
    bin('systemd-creds'),
    args => {
      const [sub, , out] = args.filter(arg => arg === '-' || !arg.startsWith('-'))

      return sub === 'cat' || (sub === 'decrypt' && (out === undefined || isStdout(out)))
    },
  ],
  [bin('neonctl|neon'), args => says(args, / (connection-string|cs) /)],
  [bin('k0s'), args => says(args, / kubeconfig (admin|create) | token create /)],
  [bin('civo'), args => says(args, / apikeys? show /)],
  [bin('linode-cli'), args => says(args, / lke kubeconfig-view /)],
  [bin('eas'), args => says(args, / env:list /) && args.some(arg => /^--include-sensitive(=true)?$/.test(arg))],
  [bin('secret-tool'), args => says(args, / (lookup|search) /)],
  // rclone config show and dump print rclone.conf (config redacted hides its secrets); dotnet user-secrets list prints secrets.json.
  [bin('rclone'), args => says(args, / config (\S+ )?(show|dump) /)],
  [bin('dotnet'), args => says(args, / user-secrets (\S+ )?list /)],
  [bin('netlify|ntl'), args => says(args, / env:(get|list) /)],
  [bin('railway'), args => says(args, / var(iable)?s? /) && !args.some(arg => /^(-s|--set)(=|$)/.test(arg))],
  [bin('npm|pnpm|yarn'), args => (says(args, / config get /) && args.some(arg => /_auth|token|password/i.test(arg))) || says(args, /^ token create /)],
  [bin('glab'), args => (says(args, / auth status /) && args.some(arg => /^(-t|--show-token)$/.test(arg))) || says(args, / config get token | variable (get|export) /)],
  [bin('firebase|firebase-tools'), args => says(args, / functions:(config:get|secrets:access) | login:ci /)],
  [bin('pscale'), args => says(args, / (password|service-token) create /)],
  [bin('step'), args => says(args, / ca token /)],
  [bin('tailscale'), args => says(args, / debug prefs /)],
  [bin('claude|claude-code'), args => says(args, /^ setup-token /)],
  [bin('flyctl|fly'), args => says(args, / (auth token|tokens create|tokens deploy) /)],
  // A release's values as they were set, and its rendered Secrets.
  [bin('helm'), args => says(args, / get (values|manifest|all) /)],
  // doppler secrets prints the values; --only-names and a download to a file do not.
  [
    bin('doppler'),
    args =>
      says(args, /^ secrets /) &&
      !(args.includes('--only-names') && !args.some(arg => arg.startsWith('--only-names='))) &&
      // By the words as written: an option's value between the two stays denied.
      !(/ secrets download /.test(` ${args.filter(arg => !arg.startsWith('-')).join(' ')} `) && !args.some(arg => /^--no-file(=(?!(false|0|f)$)|$)/i.test(arg))),
  ],
  [bin('heroku'), args => says(args, / (config|config:get|auth:token) /)],
  // sops -d prints what it decrypts, unless -i or --output writes it to a file; --output /dev/stdout is no file.
  [
    bin('sops'),
    args =>
      ((args.some(arg => /^(-d|--decrypt)$/.test(arg)) || says(args, /^ decrypt /)) &&
        // --in-place=false is no in place.
        !args.some(arg => /^(-i|--in-place)(=(?!(false|0)$)|$)/.test(arg)) &&
        printsTo(outputsOf(args, /^--output$/, /^--output=/))) ||
      // exec-file hands the decrypted file to a command: one that starts with a reader prints it.
      (says(args, /^ exec-file /) && args.some(arg => /\s/.test(arg) && /^(cat|type|gc|get-content|base64|xxd|od|hexdump|strings|tee|less|more|head|tail|bat|nl|sed|awk|grep|rg)$/i.test(nameOf(arg.trim().split(/\s+/)[0])))),
  ],
  // pflag takes --show-token=true and a cluster of bool shorthands (-at, -th host).
  [
    bin('gh'),
    args =>
      says(args, / auth (token|git-credential) /) ||
      (says(args, / config get /) && args.some(arg => /token/i.test(arg))) ||
      (says(args, / auth status /) && args.some(arg => /^(--show-token|-[a-su-z]*t[a-z]*)(=(1|t|true))?$/i.test(arg))),
  ],
  // docker-credential-desktop get, git-credential-manager get and git-credential-store get print the stored secret.
  [bin(String.raw`(docker|git)-credential-[\w-]+`), args => args.includes('get')],
  // gpg -d (or -dq) prints what it decrypts, unless -o writes it to a file; -o - and -o /dev/stdout are stdout.
  [
    bin('gpg|gpg2'),
    args =>
      // gpg takes a long option by any unique prefix: --export-secret-key, --export-secret-sub.
      args.some(arg => /^--export-secret-(k(e(ys?)?)?|s(u(b(k(e(ys?)?)?)?)?)?)$/.test(arg)) ||
      (args.some(arg => /^(-[a-zA-Z]*d[a-zA-Z]*|--decrypt)$/.test(arg)) && printsTo(outputsOf(args, /^(-o|--output)$/, /^(--output=|-o)./))),
  ],
  [bin('git'), args => says(args, / credential(-[\w-]+)? (fill|get) /) || printsHeader(args)],
  // output -json and -raw print sensitive outputs in full; show -json prints the state or plan with its secrets.
  [
    bin('terraform|tofu|terragrunt'),
    args =>
      says(args, / state pull /) ||
      // OpenTofu's -show-sensitive, on plan, apply, show, state show and output, hides nothing.
      args.some(arg => /^--?show-sensitive(=(?!(false|0|f)$)|$)/i.test(arg)) ||
      (says(args, / output /) && args.some(arg => /^--?(json|raw)(=(?!(false|0)$)[\s\S]*)?$/.test(arg))) ||
      // output NAME prints one output whole, a sensitive one too: one named for a credential (db_password) is taken as one.
      (says(args, / output /) && args.slice(args.indexOf('output') + 1).some(arg => SECRET_ONLY.test(arg) || SECRET_OUTPUT.test(arg) || namesSecret(arg))) ||
      (says(args, / show /) && args.some(arg => /^--?json(=(?!(false|0)$)[\s\S]*)?$/.test(arg))),
  ],
  // compose config prints the file with the .env values filled in; --services and the like print names only.
  // inspect --format prints a container's environment where it names it, or the whole of what holds it.
  // shortcut: a bare docker inspect, which holds it too, runs; deny it if one is seen to leak.
  [
    bin('docker|podman|nerdctl'),
    args =>
      composeConfig(args.slice(args.indexOf('compose') + 1), args.includes('compose')) ||
      (says(args, / secret inspect /) && args.some(arg => /^--showsecret(=true)?$/.test(arg))) ||
      says(args, / swarm join-token (worker|manager) /) ||
      (says(args, / inspect /) && fileOf(args, /^(-f|--format)(=|$)/).some(arg => /\.Env\b|\.Config\s*[|})]|json\s+\.\s*\}/.test(arg.replace(ENV_NAMES, '')))),
  ],
  [bin('docker-compose|podman-compose'), args => composeConfig(args, true)],
  // config config-helper prints an access token; kms decrypt with --plaintext-file - prints the plaintext.
  [
    bin('gcloud'),
    args =>
      says(args, / print-(access|identity)-token | secrets versions access | config config-helper /) ||
      // A new service-account key written to the screen.
      (says(args, / service-accounts keys create /) && args.some(isStdout)) ||
      // An API key, a database login token, a new Windows password, a Redis password.
      says(args, / services api-keys get-key-string | sql generate-login-token | compute reset-windows-password | redis instances get-auth-string /) ||
      (says(args, / kms (asymmetric-)?decrypt /) && args.some((arg, i) => (args[i - 1] === '--plaintext-file' && isStdout(arg)) || (arg.startsWith('--plaintext-file=') && isStdout(arg.slice(17))))),
  ],
  [
    bin('az'),
    args =>
      says(args, / account get-access-token | keyvault secret show | storage account (keys list|show-connection-string) | acr credential show /) ||
      // The services' own keys: cosmosdb keys list, servicebus ... keys list, redis list-keys, search admin-key show.
      says(args, / keys list | list-keys | (show|list)-connection-strings? | admin-key show | query-key list | (signalr|webpubsub) key list | list-publishing-(credentials|profiles) /) ||
      (says(args, / acr login /) && args.includes('--expose-token')) ||
      // A new service principal's password, a reset credential, Event Grid's keys, IoT's connection strings, a kubeconfig to stdout.
      says(args, / ad sp create-for-rbac | ad (sp|app) credential reset | eventgrid \S+( \S+)? key list | connection-string (show|list) /) ||
      says(args, / storage account keys renew | containerapp secret show | staticwebapp secrets list /) ||
      (says(args, / containerapp secret list /) && args.some(arg => /^--show-values(=(?!false$)|$)/i.test(arg))) ||
      // An app's settings with their values; --query [].name lists the names.
      (says(args, / (config|staticwebapp) appsettings list /) && !fileOf(args, /^--query(=|$)/).some(arg => /^(--query=)?\[\]\.name$/.test(arg))) ||
      (says(args, / aks get-credentials /) && args.some((arg, i) => (/^(-f|--file)$/.test(args[i - 1] ?? '') && isStdout(arg)) || (arg.startsWith('--file=') && isStdout(arg.slice(7))))) ||
      // keyvault secret download to the screen, a decrypted text, a Dapr component's secret.
      (says(args, / keyvault secret download /) && fileOf(args, /^(-f|--file)(=|$)/).some(file => isStdout(file.replace(/^--file=/, '')))) ||
      says(args, / keyvault key decrypt | dapr-component secret show /),
  ],
  [
    bin('kubectl|oc'),
    args =>
      says(args, / create token /) ||
      // view-secret is a plugin that decodes one: a command, not a namespace or a plugin to install.
      args.find((arg, i) => !arg.startsWith('-') && !/^(-[ns]|--(namespace|context|cluster|user|kubeconfig|server|token|as|as-group|cache-dir|request-timeout))$/.test(args[i - 1] ?? '')) === 'view-secret' ||
      // set env --list --resolve prints the values its variables take from secrets.
      (says(args, / set env /) && args.some(arg => /^--resolve(=true)?$/.test(arg)) && args.some(arg => /^--list(=true)?$/.test(arg))) ||
      (says(args, / whoami /) && args.some(arg => /^(-t|--show-token)(=true)?$/.test(arg))) ||
      (says(args, / config view /) && args.some(arg => /^--(raw|flatten)/.test(arg))) ||
      // get --raw /api/v1/namespaces/x/secrets/y prints the secret from the API.
      (says(args, / get /) && args.some(arg => /^--raw(=|$)/.test(arg)) && args.some(arg => /\/secrets([/?]|$)/i.test(arg))) ||
      // A secret among several kinds (get cm,secret), in any case (get Secret), and any output that prints its data
      // (custom-columns=D:.data).
      // label, annotate and patch print the object they change; create makes one from what the command holds.
      (says(args, / apply view-last-applied /) && args.some(arg => K8S_SECRET.test(arg))) ||
      (says(args, / (get|label|annotate|patch|edit) /) &&
        args.some(arg => K8S_SECRET.test(arg)) &&
        args.some(
          (arg, i) =>
            /^--template(=|$)/.test(arg) ||
            (/^(-o|--output)$/.test(args[i - 1] ?? '') ? !/^(name|wide)$/.test(arg) : /^(-o|--output=)./.test(arg) && !/^(-o=?|--output=)(name|wide)$/.test(arg)),
        )) ||
      // oc extract --to=- prints each key.
      (says(args, / extract /) && args.some((arg, i) => arg === '--to=-' || (arg === '-' && args[i - 1] === '--to'))),
  ],
  // python-dotenv's list and get, and dotenv-cli's -p NAME, print the file's values; dotenvx get prints them all, or one.
  [bin('dotenv'), args => says(args, / (list|get) /) || args.includes('-p')],
  [bin('dotenvx'), args => says(args, / (get|keypair) /) || (says(args, / decrypt /) && args.includes('--stdout'))],
  // --show-secrets prints a stack's secrets in the clear; config get prints one decrypted.
  // Its config keys carry a namespace (myproj:dbPassword). env open prints an ESC environment's values decrypted.
  [
    bin('pulumi'),
    args =>
      args.some(arg => /^--show-secrets(=(?!(false|0)$)|$)/.test(arg)) ||
      says(args, / env open /) ||
      (says(args, / config get /) &&
        args.some((arg, i) => {
          const key = arg.slice(arg.lastIndexOf(':') + 1)

          return SECRET_ONLY.test(key) || (!/^(-s|--stack|-C|--cwd|--config-file)$/.test(args[i - 1] ?? '') && namesSecret(key))
        })),
  ],
  [bin('esc'), args => says(args, / (env )?open /) || args.some(arg => /^--show-secrets(=(?!(false|0)$)|$)/.test(arg))],
  [bin('age|rage'), args => args.some(arg => /^(-[a-zA-Z]*d[a-zA-Z]*|--decrypt)$/.test(arg)) && printsTo(outputsOf(args, /^(-o|--output)$/, /^(--output=|-o)./))],
  // infisical export and secrets (get) print the values; set and the example file do not.
  [
    bin('infisical'),
    args =>
      (says(args, / export /) && printsTo(outputsOf(args, /^--output-file$/, /^--output-file=/).map(file => file.replace(/^--output-file=/, '')))) || says(args, / secrets (?!(set|delete|folders|generate-example-env) )/),
  ],
]
// SDK code that makes the calls the aws entries deny, in Python's spelling or JavaScript's: a secret, a decrypted parameter or
// ciphertext, a role's or session's keys.
const SDK_SECRETS = /get_?secret_?value|\bassume_?role\w*\s*\(|get_?(?:session|federation)_?token(?:Command)?\s*\(|\bDecryptCommand\b|\bwith_?decryption["']?\s*[:=]\s*(?:true|!0|1)\b/i
const fetchesSecret = (code: string) => SDK_SECRETS.test(code) || (/kms/i.test(code) && /\.decrypt\s*\(/.test(code))
// SDK code that fetches the account's stored keys: boto3's get_credentials(), the JS SDK's fromIni() and its providers.
const SDK_CREDENTIALS = /\bget_(?:frozen_)?credentials\s*\(|\bfrom(?:Ini|Env|Process|SSO|NodeProviderChain|ContainerMetadata|InstanceMetadata)\s*\(|\bdefaultProvider\s*\(|\.credentials\.(?:secretAccessKey|sessionToken)|SharedIniFileCredentials|SharedCredentials|SharedCredentialProvider|\.secret_(?:access_)?key\b|\.secretAccessKey\b/
// Output names that hold a key whole though no secret word ends them: private_key_pem, kubeconfig, kube_config_raw, client_key_data.
const SECRET_OUTPUT = /private_key|kube_?config|client_key|connection_string|credential/i
// aws ecr get-login-password | docker login --password-stdin hands the token to docker, not the conversation. Only when login
// is the program's own command and nothing after it can run or redirect (docker run ... sh -c "cat # login --password-stdin"
// is no login), nor redirect the token before the pipe (its errors, 2>/dev/null, it may); each stretch is bounded, so a long line
// is read once and one past the bounds is not let through.
const PIPED_LOGIN =
  /(?:(?<![\w-])aws(?:\.exe)?\s[^|;&\n<>]{0,200}?\becr(?:-public)?(?:\s+--[\w-]+(?:=|\s+)[^\s|;&()<>\x60]+){0,6}\s+get-login-password|Get-ECRLoginCommand)(?:[^|;&\n<>]|(?<=\s2>?)>){0,200}?\|\s*(?:(?:docker|podman|nerdctl|finch|oras)(?:\.exe)?|helm(?:\.exe)?\s+registry)\s+login\s[^|;&\n()\x60#]{0,300}?--password-stdin(?![\w-])[^|;&\n()\x60#]{0,300}?(?=\s*(?:$|[;&\n|]))/gi

const WHERE = 'into the conversation, where it is sent to the API, saved in transcripts and can end up in a commit or a command.'
const INSTEAD = String.raw`Ask the user for the one value you need, or read the variable names only: grep -oE '^\w+ *=' <file>, or the file's .example copy.`
const fileDeny = (file: string, how = 'this would put') => `${how} ${file} ${WHERE} ${INSTEAD}`

// What finding() works out from the text alone, once per text: each cd, env -C or pwsh -wd in a command is a world of its own.
const memo = <T>(cache: Map<string, T>, key: string, make: () => T): T => {
  if (!cache.has(key)) {
    if (cache.size > 16) {
      cache.clear()
    }
    cache.set(key, make())
  }

  return cache.get(key) as T
}
// The command a shell is handed: pwsh -c '$env:GITHUB_TOKEN', bash -c "cat < .env", bash --norc -c -- "...". One piped or
// here-stringed into a shell (echo 'cat < .env' | bash, bash <<< '...') is any quoted text in the command.
const SCRIPTS = new Map<string, string[]>()
const scriptsOf = (command: string) =>
  memo(SCRIPTS, command, () =>
    [
      ...command.matchAll(/(?<![\w.-])(?:pwsh|powershell|bash|sh|zsh|dash|cmd)(?:\.exe)?(?:\s+(?:-[\w-]*|\/\w+)){1,6}\s+(?:"((?:\\[\s\S]|[^"\\])*)"|'([^']*)'|([^\s"'-]\S*))/gi),
      ...command.matchAll(/(?<![\w-])(?:iex|invoke-expression)[ \t]+(?:-c\w*[ \t]+)?(?:"((?:\\[\s\S]|[^"\\])*)"|'([^']*)')/gi),
      ...(FED_SHELL.test(command) ? command.matchAll(QUOTED) : []),
    ].map(([found, double, single, plain]) => double ?? single ?? plain ?? (/^["']/.test(found) ? found.slice(1, -1) : '')),
  )
// cat < .env, cat 0<.env, cat <>.env, $(< key.pem): the file reaches the program without being its argument. A < in quotes
// is text, but for the one that opens a substitution: "$(<.env)". The script a shell is handed is read the same way:
// bash -c "cat < .env".
const REDIRECT = /(?<!<)<(?![<(&])>?\s*((?:"(?:\\[\s\S]|[^"\\])*"|'[^']*'|\\[\s\S]|[^\s<>|;&()\x60])+)/g
// PowerShell's switch -File .env { ... } and cmd's for /f %i in (.env) read the file with no program named, and for %f in (.env) do type %f
// names it to one that does. The first run of each is bounded.
const READ_BY_SYNTAX = /(?<![\w-])switch\s+(?:-(?!f)\w+\s+){0,4}-f(?:i(?:le?)?)?(?::[ \t]*|\s+)\(?[ \t]*("[^"\n]*"|'[^'\n]*'|[^\s{()]+)|(?<![\w-])for\s+(?:\/f\s[^\n]{0,200}?\sin\s*\(([^()'\n]+)\)|%{1,2}\w\s+in\s*\(([^()'\n]+)\)\s*do\s[^\n]{0,80}?(?<![\w-])(?:type|more|findstr|find|sort)(?![\w-]))/gi
const REDIRECTED = new Map<string, string[]>()
const redirectedOf = (command: string) =>
  memo(REDIRECTED, command, () => [
    ...new Set(
      [command, ...scriptsOf(command)].flatMap(text =>
        [...text.replace(QUOTED, quoted => quoted.replace(/(?<!(?:\$\(|\x60)\s*)</g, ' ')).matchAll(REDIRECT)].flatMap(
          // The whole word, blanks in quotes and all, and up to the first of them.
          ([, file = '']) => [file, file.split(/[\s<>|;&()\x60]/, 1)[0] ?? ''],
        ),
      ),
    ),
    ...[...command.matchAll(READ_BY_SYNTAX)].flatMap(([, file, files, typed = '']) => (file === undefined ? (files ?? typed).split(/\s+/) : [file])),
  ])
// n=GITHUB_TOKEN; echo ${!n}, printenv $n, eval "echo \$$n", zsh's ${(P)n}, declare -n r=GITHUB_TOKEN; echo $r, jq's $ENV[$n], and
// PowerShell's gc env:$n and GetEnvironmentVariable($n): a variable read by a name another one holds. Where the command writes a
// credential's name, or lists the names (compgen -e, env |, ${!GITHUB_*}, gci env:), it is read as that credential. ${!prefix*} and
// ${!array[@]} alone are names, not values.
const BY_NAME = /\$\{[!(]|printenv|env:|getenvironmentvariable|%\$|\benv\[|\\\$|["']\$["']|\$'\$|(?<![\w-])(?:declare|local|typeset|export|readonly)[ \t]+-/i
const LISTS_NAMES =
  /(?<![\w-])compgen\s+(?:-\w*[ev]|-A\s*(?:export|variable))|\benv:[\\/]?(?![\w\\/$*?[{(])|(?<![\w.-])(?:env|printenv|set|export(?:[ \t]+-p)?|(?:declare|typeset)[ \t]+-\w+)(?:[ \t]+(?:-0|--null))?[ \t]*\|(?!\|)|\$\{![a-z_]\w*[*@]\}|\bENVIRON\b|\bos\.environ\b/i
const WRITTEN_NAME = /(?<![\w$%{!:.\\/-])(?:[A-Za-z][A-Za-z0-9]*_\w+|[A-Z][A-Z0-9]{4,})(?!\w)/g
const namesCredential = (name: string) => SECRET_ONLY.test(name) && !PLAIN_NAME.test(name)
// One spelling for each: ("env:" + $n), ('env:{0}' -f $n) and (Join-Path env: $n) are env:$n; ::'GetEnvironmentVariable'([string]$n) is
// GetEnvironmentVariable($n).
const HELD = String.raw`(?:\[\w+\])?["']?(\$\w+(?:\.\w+)?)["']?`
const ENV_ADDED = String.raw`["']env:[\\/]?(?:\{0\})?["'][ \t]*(?:\+|-f)[ \t]*${HELD}`
const ENV_BUILT = [
  new RegExp(String.raw`\([ \t]*${ENV_ADDED}[ \t]*\)`, 'gi'),
  new RegExp(ENV_ADDED, 'gi'),
  new RegExp(String.raw`\([ \t]*join-path[ \t]+(?:-path[ \t]+)?["']?env:[\\/]?["']?[ \t]+(?:-childpath[ \t]+)?${HELD}[ \t]*\)`, 'gi'),
]
const GETENV_CALL = /getenvironmentvariable["']?[ \t]*\([ \t]*(?:(?:\[[\w.]+\]|\()[ \t]*)*/gi
// if (gi env:$v) and if (-not (gi env:$v)) only ask whether it is set.
const TESTED_ITEM = /(\bif\s*\(\s*(?:(?:-not|!)\s*\(\s*)?)(?:gi|get-item)[ \t]+["']?env:\$\w+["']?(?:[ \t]+-(?:ea|erroraction)[ \t]+\w+)?[ \t]*\)/gi
// printenv PATH $n and declare -p $n, with their words, and the /dev/null that takes what they print.
const PRINTS_NAMED =
  /(\bprintenv["']?|(?<![\w-])(?:declare|typeset|local|export|readonly)[ \t]+(?:-\w+[ \t]+){0,4}-(?=\w*p)\w+(?!\w))((?:[ \t]+(?:["']?\$\([^()\n]{0,200}\)["']?|\x60[^\x60\n]{0,200}\x60|[^\s|;&<>()]+))+)([ \t]*[1&]?>[ \t]*\/dev\/null[ \t]*(?:2>&1[ \t]*)?(?=$|[;&|\n)]))?/g
const NAME_WORD = /["']?\$(?:\w+|\{\w+\}|\([^()\n]*\))["']?|\x60[^\x60\n]*\x60/g
const RUNS_TEXT = /(?<![\w-])(?:eval|(?:ba|z|da|k)?sh|envsubst|source)(?![\w-])/
// The namerefs a command declares, and every name each is given: by the declare, by r=NAME, or by a loop or a read ($: any).
const DECLARES = /(?<![\w-])(?:declare|local|typeset)((?:[ \t]+-\w+)+)((?:[ \t]+[^\s;&|()<>]+)*)/g
const ASSIGNS = /(?<![\w$-])(\w+)=["']?(\$?\w*)/g
const FILLS = /(?<![\w-])(?:for|read(?:[ \t]+-\w+)*|-v)[ \t]+(\w+)/g
const byReference = (command: string, isNamed: boolean) => {
  const given = new Map<string, string[]>()

  for (const [, flags = '', words = ''] of command.matchAll(DECLARES)) {
    if (/-\w*n/.test(flags)) {
      words.split(/[ \t]+/).forEach(word => given.set(/^["']?(\w*)/.exec(word)?.[1] ?? '', []))
    }
  }

  given.delete('')
  if (given.size === 0) {
    return command
  }

  for (const [, name = '', value = ''] of command.matchAll(ASSIGNS)) {
    given.get(name)?.push(value)
  }
  for (const [, name = ''] of command.matchAll(FILLS)) {
    given.get(name)?.push('$')
  }

  const isSecretRef = new Set(
    [...given].filter(([, names]) => names.some(namesCredential) || (isNamed && (names.length === 0 || names.some(name => name === '' || name.startsWith('$'))))).map(([name]) => name),
  )

  return command.replace(/\$(\{?)(\w+)/g, (found, brace: string, name: string) => (isSecretRef.has(name) ? `$${brace}GITHUB_TOKEN` : found))
}
const byName = (command: string) => {
  if (!BY_NAME.test(command)) {
    return command
  }

  const plain = ENV_BUILT.reduce((text, built) => text.replace(built, 'env:$1'), command).replace(GETENV_CALL, 'GetEnvironmentVariable(')
  const isNamed = LISTS_NAMES.test(plain) || [...plain.matchAll(WRITTEN_NAME)].some(([name]) => namesCredential(name))
  const read = byReference(plain, isNamed)

  if (!isNamed) {
    return read
  }

  const named = read
    .replace(TESTED_ITEM, (_, before: string) => `${before}1)`)
    .replace(/\$\{(?:!|\([^()\s]{0,40}P[^()\s]{0,40}\))(?:\$\{\w+\}|\w+(?![\w*]|@\}|\[[@*]\])|[@*](?=\}))/g, '${GITHUB_TOKEN')
    .replace(PRINTS_NAMED, (found, program: string, words: string, sunk?: string) => (sunk ? found : program + words.replace(NAME_WORD, 'GITHUB_TOKEN')))
    .replace(/(\benv:[\\/]?)\$(?:\w+(?:\.\w+)?|\{\w+\}|\([^()\n]{0,200}\))/gi, '$1GITHUB_TOKEN')
    .replace(/(getenvironmentvariable\(\s*)["']?\$(?:\w+(?:\.\w+)?|\{\w+\}|\([^()\n]{0,200}\))["']?/gi, "$1'GITHUB_TOKEN'")
    .replace(/%\$(?:\w+|\{\w+\})%/g, '%GITHUB_TOKEN%')
    .replace(/(\$ENV|(?<![\w.$])env)\[\s*[$.][\w.$]*\s*\]/g, '$1.GITHUB_TOKEN')

  // eval "echo \$$n", eval "echo \${$n}", eval echo '$'$n, bash -c "echo \$$n": the text a shell runs next holds the variable.
  return RUNS_TEXT.test(named) ? named.replace(/\\\$\{?\$(?:\w+|\{\w+\})\}?|(?:'\$'|"\\?\$")["']?\$(?:\w+|\{\w+\})/g, '$GITHUB_TOKEN').replace(/\$'\$(?:\w+|\{\w+\})/g, "$GITHUB_TOKEN'") : named
}
const NAMED_IN_R = new RegExp(String.raw`\bSys\.getenv\(\s*\\*["']${SECRET_NAME}`, 'i')
const NAMED_IN_APPLESCRIPT = new RegExp(String.raw`(?:\bsystem\s+attribute\s+\(?|\bgetenv\(\s*)\\*["']${SECRET_NAME}`, 'i')
const NAMED_IN_JULIA = new RegExp(String.raw`(?<!\bhaskey\(\s*)\bENV\s*,\s*\\*["']${SECRET_NAME}`, 'i')
// python3 -c "print('$GITHUB_TOKEN')": the shell fills the code in, and it prints the value. Its length alone is not the value.
const CODE_PRINTS_VAR = new RegExp(String.raw`(?:\bprint\w*|\bconsole\.\w+|\bputs|\becho|\bsay|\.write)\b(?:(?!\blen\()[^;\n!\\]){0,200}?(?:${SECRET_VAR.source})(?!['"\x60)]*\.length)`, 'i')
const CODE_PRINTS_ARG = /(?:\bprint\w*|\bconsole\.\w+|\bputs|\becho|\bsay|\.write)\b[^;\n]{0,200}?\bargv\b/i
// A name that says it holds a token's address, owner, id or line, and what is left of a url once its login is cut off
// (${DATABASE_URL##*/}, ${DATABASE_URL%%:*}). A webhook's secret is its path.
const NOT_HELD = new RegExp(String.raw`\$\{?(?:env:)?\w*(?:token|secret|password|key|pass|auth)\w*_(?:ur[il]|id|host|user(?:name)?|region|type|prefix|lines?)(?!\w)|\$\{(?=\w*(?:${URL_WORDS}))\w+(?:##\*[/@]|#\*@|%%:(?://)?\*)\}`, 'gi')
const COPIED = new Map<string, string>()
const copied = (command: string, tool: string) =>
  memo(COPIED, `${tool}\n${command}`, () =>
    SECRET_VAR.test(command) || /env:|printenv/i.test(command)
      ? followCopies(command, tool === 'PowerShell', text => holdsSecret(text.replace(ALTERNATE, ' ').replace(NOT_HELD, ' ')))
      : command,
  )
// A variable named for a credential printed: echo $GITHUB_TOKEN, "$env:TOKEN" alone, curl -v with it, set -x.
// ls "$TOKEN" names the value in its error, date "+$TOKEN", seq -f, expr and basename print it, and so does ${X:?$TOKEN}. A name that
// ends as a value's does: $SSH_KEY and $TOKEN_FILE are often paths. An error sent to /dev/null shows nothing.
// shortcut: a program that is not listed here is taken to use what it is handed; add it if its error is seen to print a value.
const VALUE_NAME = String.raw`(?=\w*(?:token|secret|password|passwd|passphrase|api_?key|access_key)(?!\w))\w+`
const VALUE_VAR = String.raw`"?\$\{?(?:env:)?${VALUE_NAME}(?![\w:/\\.])`
const IS_VALUE = new RegExp(String.raw`^${VALUE_VAR}`, 'i')
const HAS_VALUE = new RegExp(VALUE_VAR, 'i')
// These name each operand they cannot open or use; those after them open only the first, a script.
const NAMES_OPERANDS =
  /^(?:ls|dir|cat|tac|head|tail|less|more|stat|file|du|df|tree|cd|chdir|pushd|find|rm|rmdir|cp|mv|ln|chmod|chown|chgrp|gc|get-content|gi|get-item|gci|get-childitem|type|sl|set-location|push-location|resolve-path|rvpa|ri|remove-item|copy-item|move-item|test-connection|factor|numfmt|wc|sort|uniq|cut|nl|od|xxd|hexdump|strings|rev|column|paste|comm|diff|cmp|fold|fmt|expand|split|shred|truncate|cksum|md5sum|sha\d+sum|shasum|base64|sleep|start-sleep|kill|which|whereis|hash|alias|exit|return|shift|wait|umask|let|mkdir|touch)$/
const NAMES_SCRIPT = /^(?:source|\.|(?:ba|z|da|k)?sh)$/
const SETS_NAMES = /^(?:export|unset|declare|typeset|readonly|local)$/
const SEARCHES = /^(?:[ef]?grep|rg|[gmn]?awk|g?sed)$/
const SEARCH_VALUED = /^(?:-[a-zA-Z]*[ABCm]|-[dDgtTj]|--(?:include|exclude|exclude-dir|glob|type|color|max-count|after-context|before-context|context))$/
const GIT_NAMES =
  /^(?:checkout|switch|branch|show|log|diff|rev-parse|rev-list|merge|merge-base|rebase|reset|restore|cherry-pick|revert|tag|add|rm|mv|blame|ls-files|ls-tree|cat-file|describe|worktree|submodule|bisect|apply|am)$/
// These print an operand itself, not only its error.
const PRINTS_OPERANDS = /^(?:basename|dirname|realpath|readlink|date|seq|cal|expr)$/
const NAMING = /(?<![\w-])(?:\[\[?(?=\s)|(?:ls|dir|cat|tac|head|tail|less|more|stat|file|du|df|tree|cd|chdir|pushd|find|rm|rmdir|cp|mv|ln|ch\w+|g[ci]|gci|get-\w+|type|sl|\w+-location|resolve-path|rvpa|ri|\w+-item|test\S*|factor|numfmt|wc|sort|uniq|cut|nl|od|xxd|hexdump|strings|rev|column|paste|comm|diff|cmp|fold|fmt|expand|split|shred|truncate|cksum|\w+sum|base64|\S*sleep|kill|which|whereis|hash|alias|exit|return|shift|wait|umask|let|source|\w*sh|export|unset|declare|typeset|readonly|local|\w*grep|rg|\w*awk|g?sed|git|gh|node|python[\d.]*|mkdir|touch|basename|dirname|realpath|readlink|date|seq|cal|expr)(?![\w-]))|(?:^|[\s;&|({])\.[ \t]|(?<!<)<[ \t]*["']?\$/i
// What may stand before the program: a keyword, a setting, a wrapper with its options, and xargs.
const BEFORE_PROGRAM = /^(?:!|if|then|else|elif|do|while|until|\w+=[\s\S]*|-\S*|\d[\w.]*|xargs)$/
// What uncounted() writes before a name that is known to be text.
const IS_TEXT = 'text__'
const TEXT_NAMES = new RegExp(String.raw`\$\{?${IS_TEXT}\w+`, 'g')
const isNamedBy = (words: readonly string[], isErrorShown: boolean, isShown: boolean): boolean => {
  let at = 0

  while (at < words.length && at < 16 && (BEFORE_PROGRAM.test(words[at] ?? '') || WRAPS.test(nameOf(words[at])) || SUDO_VALUE.test(words[at - 1] ?? '')) && !(NAMES_SCRIPT.test(nameOf(words[at])) && !words.some(word => /^-[a-z]*c$/.test(word)))) {
    at++
  }

  const name = nameOf(words[at]?.replace(/["']/g, ''))
  const all = words.slice(at + 1)
  const exec = name === 'find' ? all.findIndex(word => /^-(?:exec|ok)(?:dir)?$/.test(word)) : -1

  // find . -exec grep "$KEY" {} + runs a program of its own.
  if (exec >= 0 && isNamedBy(all.slice(exec + 1, exec + 33), isErrorShown, isShown)) {
    return true
  }

  const args = exec < 0 ? all : all.slice(0, exec)
  const operands = args.filter(word => !word.startsWith('-'))
  const has = (word: string) => !word.startsWith("'") && HAS_VALUE.test(word.replace(/\\\$/g, ''))

  if (PRINTS_OPERANDS.test(name)) {
    // A comparison (expr "$TOKEN" = x) and a length print no value.
    return (isShown || isErrorShown) && (name === 'expr' ? expressionPrints(args) : args.some(has))
  }
  if (!isErrorShown) {
    return false
  }
  if (NAMES_OPERANDS.test(name)) {
    return args.some(has)
  }
  if (NAMES_SCRIPT.test(name)) {
    return !args.some(word => /^-[a-z]*[cs]$/.test(word)) && has(operands[0] ?? '')
  }
  // node "$TOKEN": the script it cannot open. node x.js "$TOKEN" hands it to the script.
  if (/^(?:node|python[\d.]*)$/.test(name)) {
    return has(args[0] ?? '')
  }
  if (SETS_NAMES.test(name)) {
    return operands.some(word => IS_VALUE.test(word))
  }
  if (SEARCHES.test(name)) {
    const valued = name.endsWith('awk') ? /^-[Fv]$/ : SEARCH_VALUED
    const files = args.filter((word, i) => !word.startsWith('-') && !valued.test(args[i - 1] ?? '') && !/^-[a-zA-Z]*[ef]$|^--(?:regexp|expression|file)$/.test(args[i - 1] ?? ''))

    return files.slice(args.some(word => /^-[a-zA-Z]*[ef]|^--(?:regexp|expression|file)/.test(word)) ? 0 : 1).some(word => !/^\w+=/.test(word) && has(word))
  }
  if (name === 'git') {
    const start = args.findIndex(word => GIT_NAMES.test(word))

    return start >= 0 && args.slice(start + 1).some(word => IS_VALUE.test(word))
  }
  // no pull requests found for branch "ghp_x", invalid argument "ghp_x" for "-L". These take a credential as they should, and so does a
  // field (gh workflow run x -f token="$TOKEN").
  if (name === 'gh') {
    return !/^(?:secret|variable|auth|api|alias|config|ssh-key|gpg-key|extension)$/.test(args[0] ?? '') && args.some(word => !/^["']?\w+=/.test(word) && has(word.replace(TEXT_NAMES, '')))
  }

  // [ "$TOKEN" -eq 1 ] says it is no number, and [ a "$TOKEN" b ] no operator; the tests of strings print nothing.
  const [, operator = '', ...rest] = args.filter(word => !/^\]\]?$/.test(word))

  return /^(?:test|\[\[?)$/.test(name) && ((args.some(word => /^-(?:eq|ne|lt|le|gt|ge|t)$/.test(word)) && args.some(has)) || (rest.length === 1 && has(operator)))
}
const expressionPrints = (args: readonly string[]) => {
  const words = args[0] === 'substr' ? args.slice(1) : args

  return IS_VALUE.test(words[0] ?? '') && (args[0] === 'substr' || words.length === 1 || (words[1] === ':' && /\\\(/.test(words[2] ?? '')))
}
const IN_MESSAGE = /\$\{\w+(?:\[[^\]\n]{0,40}\])?:?\?([^{}\n]{0,400}(?:\{[^{}\n]{0,80}\}[^{}\n]{0,200})?)\}/g
const NULL_DEVICE = /^["']?(?:\/dev\/null|\$null|nul)["']?$/i
// A PowerShell variable the command itself gives only written text or a file's: $token = "abc"; cd $token.
const isPlainlySet = (text: string, name: string) => {
  const sets = [...text.matchAll(new RegExp(String.raw`\$${name}[ \t]*([^\w\s]?=)[ \t]*([^;\n]*)`, 'gi'))]

  return (
    sets.length > 0 &&
    !new RegExp(String.raw`-(?:ov|outv\w*|pv|pipelinev\w*)[ \t:]|(?<![\w-])(?:function|filter|param|foreach|for|set-variable|sv|new-variable|nv)(?![\w-])|\[ref\]|\$\{|\$\w+:${name}(?!\w)`, 'i').test(text) &&
    sets.every(([, sign, value = '']) => sign === '=' && /^(?:'[^']*'|"[^"$\x60]*"|(?:gc|get-content|join-path|resolve-path|split-path)[ \t]+[^$|(){}\x60&]*)[ \t]*$/i.test(value))
  )
}
const printsByName = (text: string, isPowerShell = false) => {
  if ([...text.matchAll(IN_MESSAGE)].some(([, message = '']) => holdsSecret(message.replace(/\\\$/g, '')))) {
    return true
  }
  if (!HAS_VALUE.test(text) || !NAMING.test(text)) {
    return false
  }

  const plain = isPowerShell ? new Set([...text.matchAll(new RegExp(String.raw`\$(${VALUE_NAME})`, 'gi'))].map(([, name = '']) => name.toLowerCase()).filter((name, i, all) => all.indexOf(name) === i && i < 64 && isPlainlySet(text, name))) : new Set<string>()
  const given = plain.size === 0 ? text : text.replace(new RegExp(String.raw`\$(${VALUE_NAME})`, 'gi'), (found, name: string) => (plain.has(name.toLowerCase()) ? '$_' : found))
  let words: string[] = []
  // Where output and errors go: to the screen, or nowhere.
  let isShown = true
  let isErrorShown = true
  let sent = ''
  let isFound = false

  // ${NAME} is read as $NAME: its braces are no group. &> and *> are written 9>, one lexeme, and a backtick ends a call.
  const read = given
    .replace(/\$\{((?:env:)?\w+)([^{}\n]{0,200})\}/gi, (_, name: string, rest: string) => `$${name}${/^[:%#/,^@[]/.test(rest) ? '~' : ''}`)
    .replace(/(?<![&\w])&>>?|(?<=\s)\*>>?/g, ' 9>')
    .replace(/\x60/g, isPowerShell ? '' : ';')

  for (const [lexeme] of [...read.matchAll(LEXEME), [';']]) {
    // A substitution inside double quotes runs too.
    if (lexeme.includes('$(') && /["]/.test(lexeme)) {
      isFound ||= printsByName((/\$\(([\s\S]*)/.exec(lexeme)?.[1] ?? '').replace(/\\(?=")|\)?"$/g, ''), isPowerShell)
    }

    // <<< is read as two lexemes.
    if (sent !== '' && /^[<>]+$/.test(lexeme)) {
      continue
    }
    if (sent !== '') {
      // cat < "$TOKEN": the shell names the file it cannot open.
      isFound ||= /^\d*<$/.test(sent) && !lexeme.startsWith("'") && HAS_VALUE.test(lexeme)

      const isNull = NULL_DEVICE.test(lexeme)
      const to = lexeme === '1' ? isShown : lexeme === '2' ? isErrorShown : !isNull

      if (/^(?:9>|>&)/.test(sent) && !/^\d$/.test(lexeme)) {
        isShown = isErrorShown = !isNull
      } else if (/^2>/.test(sent)) {
        isErrorShown = sent.endsWith('&') || !/^\d$/.test(lexeme) ? to : true
      } else if (/^1?>/.test(sent)) {
        isShown = to
      }
      sent = ''
      continue
    }
    if (/^\d*[<>]+&?$/.test(lexeme)) {
      sent = lexeme
      continue
    }
    if (OPERATOR.test(lexeme) || lexeme === '{' || lexeme === '}' || lexeme.startsWith('#')) {
      const action = isPowerShell ? words.findIndex(word => /^-(?:ea|erroraction)$/i.test(word)) : -1

      isFound ||= words.length > 1 && isNamedBy(words, isErrorShown && !/^(?:silentlycontinue|ignore)$/i.test(words[action + 1 || words.length] ?? ''), isShown)
      words = []
      isShown = isErrorShown = true
      continue
    }
    words.push(lexeme)
  }

  return isFound
}
// : "$TOKEN"; echo $_: bash keeps the last word of the command before, whatever that sent elsewhere and in a group or not.
const lastWord = (command: string, tool: string) => {
  if (tool === 'PowerShell' || !/\$(?:_(?!\w)|\{_(?!\w))/.test(command)) {
    return command
  }

  const blank = (part: string) => part.replace(/[^\n]/g, ' ')
  const bare = command
    .replace(QUOTED, part => (isEscape(part) ? '__' : `"${'_'.repeat(part.length - 2)}"`))
    .replace(/(?<=^|[\s;])#[^\n]*/g, blank)
    .replace(/(?:\d*|&)[<>]{1,2}&?[ \t]*[^\s;|&<>]+/g, blank)
    .replace(/(?<=^|[\s;])(?:\}|fi|done|esac)(?=$|[\s;&|)])/g, blank)
  let before = ''
  let read = ''
  let from = 0

  for (const { 0: separator, index } of [...bare.matchAll(/;|&&|\|\||\n/g), { 0: '', index: command.length }]) {
    const part = command.slice(from, index)
    const isHeld = holdsSecret(before)

    read += (isHeld ? part.replace(/"(?:\\[\s\S]|[^"\\])*"|'[^']*'|\\[\s\S]|\$(?:_(?!\w)|\{_(?!\w))/g, found => (/^['\\]/.test(found) ? found : found.replace(/\$_(?!\w)/g, '$GITHUB_TOKEN').replace(/\$\{_(?!\w)/g, '${GITHUB_TOKEN'))) : part) + separator

    const last = /[^\s()]+[\s()]*$/.exec(bare.slice(Math.max(from, index - 400), index))

    if (last !== null) {
      const word = command.slice(Math.max(from, index - 400) + last.index, index)

      before = isHeld && /\$\{?_(?!\w)/.test(word) ? '$GITHUB_TOKEN' : word
    }
    from = index + separator.length
  }

  return read
}
const PRINTS_SECRET_VAR = new Map<string, boolean>()
// Bash's arithmetic names what it cannot count in its error: $((X_TOKEN)) prints 9abc: value too great for base. It counts a bare name in
// $(( )), (( )), $[ ], ${x:here}, ${a[here]}, [[ here -eq 1 ]], let and what declare -i sets. ${#X_TOKEN} is a length, and $MAX_TOKEN a number.
const COUNTED = String.raw`(?<![\w#])(?!(?:MAX|MIN|NUM|TOTAL)_[A-Z\d_]*TOKEN(?!\w))(?:[A-Z_][A-Z\d_]{0,60}_(?:TOKEN|SECRET|PASSWORD|PASSWD|PAT|API_KEY|ACCESS_KEY)(?:_?\d{1,4})?|PGPASSWORD)(?!\w)`
const STARTS = String.raw`(?:^|[;&|(){\n]|(?<![\w-])(?:for|if|then|else|elif|do|while|until|time|coproc|!))[ \t]*`
const COMPARES = '-(?:eq|ne|lt|le|gt|ge)[ \\t]'
const COUNTS_SECRET = new RegExp(
  [
    // Up to the name: groups that close, and those still open.
    String.raw`(?:\$|${STARTS})\(\((?:[^()]|\((?:[^()]|\([^()]{0,200}\)){0,200}\)|\(){0,200}?${COUNTED}`,
    String.raw`\$\[[^\]\n]{0,200}?${COUNTED}`,
    // Not ${x:-text}.
    String.raw`\$\{(?:\w+|[@*])(?:\[[^\]\n]{0,40}\])?:(?![-=?+])[^}\n]{0,200}?${COUNTED}`,
    String.raw`\[\[[ \t](?:(?!\]\])[\s\S]){0,200}?(?:${COUNTED}[^\s"']{0,40}["']?[ \t]+${COMPARES}|\s${COMPARES}[ \t]*["']?[^\s\]]{0,100}?${COUNTED})`,
  ].join('|'),
)
// The key of declare -A is text; any other is counted, where it is read, set (a[X_TOKEN]=1, a=([X_TOKEN]=1)) or named for unset, read,
// printf -v and test -v.
const INDEXED = new RegExp(
  [
    String.raw`\$\{!?\w+\[[^\]\n]{0,200}?${COUNTED}`,
    String.raw`${STARTS}\w+\[[^\]\n]{0,200}?${COUNTED}[^\]\n]{0,40}\]\+?=`,
    String.raw`(?<![\w$-])\w+\+?=\((?:[^()\n]{0,200}?[ \t])?\[[^\]\n]{0,100}?${COUNTED}[^\]\n]{0,40}\]\+?=`,
  ].join('|'),
)
const INDEX_NAMED = new RegExp(String.raw`${STARTS}(?:read|unset|(?:printf|test|\[\[?)[ \t]+-v)[ \t](?:[^\n;&|]{0,100}?[ \t])?["']?\w+\[[^\]\n]{0,100}?${COUNTED}`)
const HOLDS_NAMES = /(?<![\w-])(?:declare|typeset|local)[ \t]+(?:-\w+[ \t]+){0,4}-\w*A/
const LETS_SECRET = new RegExp(String.raw`${STARTS}let[ \t]+(?:(?:(?!=[ \t])[^\s;|&"']{1,100}|"[^"\n]{0,200}"|'[^'\n]{0,200}')[ \t]+){0,5}(?:"[^"\n]{0,200}?|'[^'\n]{0,200}?|[^\s;|&"']{0,200}?)${COUNTED}(?![ \t]*(?:=(?!=)|:))`)
const DECLARES_NUMBER = /(?<![\w-])(?:declare|typeset|local|export|readonly)[ \t]+(?:-\w+[ \t]+){0,4}-\w*i/
const SETS_NUMBER = new RegExp(String.raw`(?<![\w$-])\w+\+?=["']?(?:\w+[-+*/%])*${COUNTED}|${DECLARES_NUMBER.source}[^\n;&|]{0,200}?=[^\s;&|]{0,200}?${COUNTED}`)
// Quotes that may pair otherwise than QUOTED pairs them: escaped ones, $'...', a heredoc's, and those of a $( ) in a string.
const UNSURE_QUOTES = /\\["']|\$'|<<|"[^"\n]{0,1000}(?:\$\(|\x60)/
// What stands in single quotes is text, unless a shell runs it, or a line's quotes do not pair.
const RUNS_QUOTED = new RegExp(
  String.raw`${RUNS_TEXT.source}|(?<![\w-])(?:trap|watch|su|alias|parallel|script|flock|tmux|screen|foreach|hyperfine|entr|compgen|mapfile|readarray|make|npx|run|rebase|submodule|filter-branch|n?vim?)(?![\w-])|@P\}|system|spawn|popen|exec|(?:PS[0-4]|PROMPT_COMMAND|LESSOPEN|PAGER|EDITOR)=|\balias\.|[ \t]-S`,
)
const HOLDS_NAME = new RegExp(String.raw`(?<![\w$-])(\w+)=["']?(${COUNTED})["']?(?=[\s;&|)]|$)`, 'g')
const countsSecret = (written: string) => {
  // x=API_TOKEN; echo $((x + 1)): the name in x is counted in turn.
  const held = new Set([...written.matchAll(HOLDS_NAME)].map(([, name = '']) => name))
  const text = held.size === 0 ? written : written.replace(/(?<![#\w])(?:\$\{(\w+)\}|\$?(\w+))(?!\w|\+?=(?!=))/g, (found, braced?: string, name?: string) => (held.has(braced ?? name ?? '') ? 'HELD_TOKEN' : found))
  const isPaired = !UNSURE_QUOTES.test(text) && text.split('\n').every(line => !/["']/.test(line.replace(QUOTED, '')))
  // A quoted word is that word: 'bash' -c, [[ 'X_TOKEN' -eq 1 ]].
  const bare = isPaired ? text.replace(QUOTED, part => (/^'[\w./-]*'$/.test(part) ? part.slice(1, -1) : part.startsWith("'") ? "''" : part)) : text
  const readings = RUNS_QUOTED.test(bare) ? [text, text.replace(/["']/g, ';')] : [bare]

  return (
    readings.some(read => COUNTS_SECRET.test(read) || (INDEXED.test(read) && !HOLDS_NAMES.test(read))) ||
    LETS_SECRET.test(text) ||
    (INDEX_NAMED.test(text) && !HOLDS_NAMES.test(text)) ||
    (DECLARES_NUMBER.test(text) && SETS_NUMBER.test(text))
  )
}
// TZ="<$X_TOKEN>0" date +%Z prints the time zone's name, and a locale that is not there is named in the error. So are these settings of
// ls, bash's time and git, and a format given to find, git log and the like is printed as it is; --date is one to git, and a time to
// date and all others. A value may be quoted in parts.
const SETS_SHOWN = String.raw`(?:(?<![\w$-])(?:TZ|LANG(?:UAGE)?|LC_[A-Z]+|TIME_STYLE|TIMEFORMAT|QUOTING_STYLE|COLUMNS|TABSIZE|LS_COLORS|(?:LS_|DF_|DU_)?BLOCK_SIZE|GIT_PREFIX|GIT_DIR)=|\s-printf[ \t]+|\s--(?:format|pretty)[= \t][ \t]*|\s--date(?<=(?<![\w-])git(?:\.exe)?[ \t](?!(?:-C[ \t]+\S{1,200}[ \t]+)?commit[ \t])(?:'[^'\n]{0,200}'|"[^"\n]{0,200}"|\\[\s\S]|[^\n;|&'"\\]){0,400})[= \t][ \t]*)(?:'[^'\n]{0,1000}'|"[^"\n]{0,1000}"|\\.|[^\s;|&"'\\]){0,200}?(?:"[^"\n]{0,1000}?)?`
const FILLS_SHOWN = new RegExp(String.raw`${SETS_SHOWN}\$`)
const SHOWS_IN_SETTING = new RegExp(`${SETS_SHOWN}(?:${SECRET_VAR.source})`, 'i')
const printsSecretVar = (given: string, tool: string) =>
  memo(PRINTS_SECRET_VAR, `${tool}\n${given}`, () => {
    const command = lastWord(copied(byName(given), tool), tool)
    const isPrinted = (found: RegExpMatchArray) => found.groups?.next === undefined || isNextShown(found, found.groups.next)
    // ${NAME:+set} prints its text, never the value: it is read as that text.
    const shown = envLists(command, tool).replace(ALTERNATE, '$1')
    const shownScripts = scriptsOf(command).map(script => script.replace(ALTERNATE, '$1'))
    // ${NAME} is read as $NAME as well: to the statement parser its braces end a statement.
    const shownStatements = [...new Set([shown, shown.replace(/\$\{([^{}]*)\}/g, '$$$1')])].flatMap(text => [...statementsOf(text), ...cutStatementsOf(text)])
    const written = writtenVars(shownStatements)

    return (
      shownStatements.some(stages => printsVar(stages, written)) ||
      [shown, ...shownScripts].some(text => printsByName(text, tool === 'PowerShell')) ||
      [shown, ...shownScripts].some(text => [...text.matchAll(BARE_VAR)].some(isPrinted)) ||
      [...shown.matchAll(BARE_STRING)].some(found => /\s/.test(found.groups?.text ?? '') && SECRET_VAR.test(found.groups?.text ?? '') && isPrinted(found)) ||
      // \ continues a line in bash, not in PowerShell; the terminal tool's shell may be either.
      [shown, ...shownScripts].some(text => (tool === TERMINAL ? [true, false] : [tool === 'PowerShell']).some(isPowerShell => printsExpression(text, isPowerShell))) ||
      invocations(command, CODE_RUNNER).some(args => {
        const named = args.some(arg => /^(-p\w*|--print)$/.test(arg)) ? NAMED_IN_PRINTED : NAMED_IN_CODE

        return args.some(arg => named.test(arg))
      }) ||
      invocations(command, FILTER_RUNNER).some(args => args.some(arg => NAMED_IN_FILTER.test(arg))) ||
      invocations(command, bin('gh')).some(args => ghFilters(args).some(filter => NAMED_IN_FILTER.test(filter))) ||
      invocations(command, bin('Rscript|R')).some(args => args.some(arg => NAMED_IN_R.test(arg))) ||
      invocations(command, bin('osascript')).some(args => args.some(arg => NAMED_IN_APPLESCRIPT.test(arg))) ||
      invocations(command, bin('julia')).some(args => args.some(arg => NAMED_IN_JULIA.test(arg))) ||
      invocations(command, CODE_RUNNER).some(args => args.some(arg => CODE_PRINTS_ARG.test(arg)) && args.some(arg => !CODE_PRINTS_ARG.test(arg) && SECRET_VAR.test(arg))) ||
      (invocations(command, CODE_RUNNER).length > 0 && [shown, ...shownScripts].some(text => (text.match(QUOTED) ?? []).some(part => part.startsWith('"') && CODE_PRINTS_VAR.test(part)))) ||
      (tool !== 'PowerShell' && [shown, ...shownScripts].some(text => countsSecret(text) || SHOWS_IN_SETTING.test(text.replace(TEXT_NAMES, '')))) ||
      printsHanded(shown, false) ||
      shownScripts.some(script => printsHanded(script, true)) ||
      shownStatements.some(stages => stages.some(stage => isTraced(unwrapped(stage)))) ||
      ((XTRACE.test(shown) || PS_TRACE.test(shown)) && SECRET_VAR.test(shown)) ||
      // With env: the current location, gc NAME and gi NAME read the variable.
      (ENV_LOCATION.test(command) &&
        invocations(command, bin('gc|get-content|gi|get-item|type|cat|gci|get-childitem|dir|ls')).some(args => args.some(arg => SECRET_ONLY.test(arg))))
    )
  })

// A credential the shell hands a filter (jq --arg t "$TOKEN", awk -v t=$TOKEN) is printed by it where its output is shown: not where that
// is captured ($(jq ...), $b = jq ...), sent to a file, or piped to a program that uses it (curl -d @-).
// shortcut: a filter that only compares the value (select(.t == $t)) is read as printing it; send its output to a file if one is seen.
const VALUE_FILTER = bin('jq|gojq|jaq|yq|[gmn]?awk|original-awk|goawk')
const STAGE_END = /[$<>]\(|[()]|\|\||&&|\|&?|[;\n\x60]|(?<![<>])&(?!>)/g
const blanked = (text: string) => text.replace(QUOTED, part => '_'.repeat(part.length))
// $MAX_TOKENS is a number, and $SECRET_NAME or $TOKEN_FILE names a secret: to a filter they are no credential.
const PLAIN_NAME = /^(?:max|min|num|total)_\w*tokens?$|_(?:arn|names?|path|file|dir|endpoint|version|expiry|ttl|count|limit)$/i
const holdsSecret = (text: string) => [...text.matchAll(SECRET_VARS)].some(([found]) => !PLAIN_NAME.test(new RegExp(SECRET_NAME, 'i').exec(found)?.[0] ?? ''))
// A filter that edits its file in place prints none of it; gawk's BEGIN and END still print to the screen.
const editsInPlace = (name: string, args: readonly string[]) =>
  name === 'yq' ? args.some(arg => /^(-i|--in-?place)$/.test(arg)) : name === 'gawk' && args.some((arg, i) => arg === 'inplace' && /^(-i|--include)$/.test(args[i - 1] ?? '')) && !args.some(arg => /\b(BEGIN|END)/.test(arg))
// jq's debug, stderr and error, and awk's > "/dev/stderr", write to the screen whatever becomes of the output.
const FILTER_STDERR = /(?<![\w.$"'-])(?:debug|stderr|halt_error|error)\b(?!\s*:)/
const writesStderr = (words: readonly string[]) =>
  words.some(word => /^["'][\s\S]*(?<![\w/])\/dev\/(?:stderr|tty|fd\/2)/.test(word) || (!/awk/i.test(nameOf(words[0])) && /^["']/.test(word) && FILTER_STDERR.test(word.slice(1, -1).replace(PLAIN_STRING, '""'))))
const handsSecret = ([program = '', ...args]: readonly string[], isScript: boolean) => {
  // A $NAME in single quotes is the filter's own, but not in a script the outer shell filled in: bash -c "jq --arg t '$TOKEN'".
  const holds = (word = '') => holdsSecret((isScript ? word : word.replace(QUOTED, part => (part.startsWith("'") ? '' : part))).replace(/\\\\/g, '').replace(/[\\\x60]\$/g, ''))

  if (editsInPlace(nameOf(program), args) && !writesStderr([program, ...args])) {
    return false
  }

  // The shell fills the program's own text in too: jq -n "{t:\"$TOKEN\"}", awk "BEGIN{print \"$TOKEN\"}".
  if (args.some(arg => /^["'][\s\S]*[{|]/.test(arg.replace(/\$\{\w+\}/g, '$x')) && holds(arg))) {
    return true
  }

  if (/awk/i.test(nameOf(program))) {
    return args.some(arg => /^(?:-v|--as\w*=)?["']?\w+=/.test(arg) && holds(arg))
  }

  const from = args.findIndex(arg => /^--(json)?args$/.test(arg))

  return args.some((arg, i) => ((from >= 0 && i > from) || /^--arg(json)?$/.test(args[i - 2] ?? '')) && holds(arg))
}
// Whether the stage's output lands in a file: its last > names one, not another stream or the terminal.
const isStageSent = (stage: string) => {
  const last = [...blanked(stage).matchAll(/(?<![\d&<>])[1&]?>>?\|?[ \t]*/g)].at(-1)
  const target = last === undefined ? '&' : stage.slice(last.index + last[0].length)

  return !/^["']?(&|\$\(|\/dev\/(std|tty|fd|pts)|\/proc\/|con(out\$)?:?(?![\w.]))/i.test(target)
}
// { jq ...; } > f, ( jq ... ) | curl -d @- and for ...; do jq ...; done > f, as the whole command: each statement in it is read with what
// stands after the group. One with a group, a redirection or a substitution of its own is left as it is.
const GROUP = /^(\s*(?:\{\s|\(|(?:for|while)\s[^;&|<>()]*;\s*do\s))([^()<>]*)(\}|\)|\bdone)([ \t]*(?:>>?[ \t]*[^\s|;&<>()]+|\|[^;&|()<>]*)\s*)$/
const ungrouped = (text: string) => {
  const [, opener = '', body = '', closer = '', tail = ''] = GROUP.exec(blanked(text)) ?? []

  if (closer === '' || closer !== (opener.trim().startsWith('{') ? '}' : opener.trim().startsWith('(') ? ')' : 'done') || /\$[({]|\x60/.test(body)) {
    return text
  }

  const after = text.slice(text.length - tail.length)
  let from = opener.length
  const ends = [...body.matchAll(/&&|\|\||[;&\n]/g)].map(({ index, 0: found }) => [opener.length + index, found.length] as const)

  // The text after the group is written once per statement: a long list of them is left as it is.
  return ends.length > 64
    ? text
    : [...ends, [opener.length + body.length, 0] as const]
        .map(([at, length]) => {
          const statement = text.slice(from, at)

          from = at + length

          return statement.trim() === '' ? '' : `${statement}${after}`
        })
        .join('\n')
}
// What a sender prints of the body it is fed: curl --trace-ascii -, http -v or --print=B, and tee's own second screen.
const showsBody = ([program = '', ...args]: readonly string[]) => {
  const name = nameOf(program)

  return name === 'curl'
    ? args.some((arg, i) => /^--trace(-ascii)?=[-%]$/.test(arg) || (/^[-%]$/.test(arg) && /^--trace(-ascii)?$/.test(args[i - 1] ?? '')))
    : name === 'tee'
      ? args.some(arg => /^\/dev\/(stderr|tty|fd\/\d)$/.test(arg))
      : /^(https?|xhs?)$/.test(name) && args.some(tracesCall(name, args))
}
// The variables a writer prints to the screen: not into a file (echo "$x" > f) or a sender (echo "$x" | curl -d @-).
const KEPT = '\u0005'
const TO_FILE = /(?<![\d&<>])1?>>?[ \t]*(?!["']?(?:&|\$\(|\/dev\/(?:std|tty|fd)))[^\s|;&<>]+/g
const shownVars = (command: string) => {
  const blank = blanked(command)

  return writtenVars([
    statementsOf(command.replace(TO_FILE, (found, at: number) => (blank[at + found.indexOf('>')] === '>' ? KEPT : found))).flatMap(stages =>
      stages.filter((stage, i) => {
        const next = unwrapped(stages[i + 1] ?? [])

        return !stage.some(word => word.includes(KEPT)) && (i === stages.length - 1 || (isShown(next) && !sendsInput(nameOf(next[0]), next.slice(1))))
      }),
    ),
  ])
}
const printsHanded = (written: string, isScript: boolean) => {
  if (!/jq|jaq|yq|awk/i.test(written)) {
    return false
  }

  // A continued line is one line, "jq" is jq, and x="$(jq ...)" is x=$(jq ...).
  const bare = written.replace(/(\b\w+=)"(\$\([^()"]*(?:"[^"]*"[^()"]*)*\))"/g, '$1$2')
  const text = ungrouped(bare.replace(/[\\\x60]\r?\n/g, ' ').replace(/(["'])([\w./:-]+)\1/g, '$2'))
  const wordsOf = (stage: string) => stage.match(/(?:"(?:\\[\s\S]|[^"\\])*"|'[^']*'|\\[\s\S]|[^\s"'\\]|["'])+/g) ?? []
  const isPrinted = (stages: readonly string[], isKept: boolean) => {
    // $body = jq ... keeps it.
    let isShownAfter = !isKept && !/^\s*\$[\w:]+\s*\+?=/.test(stages[0] ?? '')

    return (
      [...stages].reverse().some((stage, i, all) => {
        const after = wordsOf(all[i - 1] ?? '').map(word => word.replace(/["']/g, ''))
        const next = unwrapped(after.slice(after.findIndex(word => !SKIPPED.test(word))))

        // A sender takes the output as its body, which is a use of it, unless it traces the body too; tee /dev/stderr shows it.
        isShownAfter =
          !isStageSent(stage) &&
          ((isShownAfter && (i === 0 || (isShown(next) && !sendsInput(nameOf(next[0]), next.slice(1)) && !/^(out-null|out-file)$/.test(nameOf(next[0]))))) || (i > 0 && !isKept && showsBody(next)))

        const words = wordsOf(stage)
        const at = words.findIndex(word => VALUE_FILTER.test(word.replace(/["']/g, '')))

        return at >= 0 && (isShownAfter || writesStderr(words.slice(at))) && handsSecret(words.slice(at), isScript)
      })
    )
  }
  // The groups still open, the innermost last: the text of the stage being read, the ones before it, and whether something keeps
  // what the group prints.
  const open: { stage: string; stages: string[]; isKept: boolean }[] = [{ stage: '', stages: [], isKept: false }]
  let shown: ReadonlySet<string> | undefined
  let isFound = false
  let from = 0
  const end = (group: (typeof open)[number]) => {
    isFound ||= isPrinted([...group.stages, group.stage], group.isKept)
    group.stages = []
    group.stage = ''
  }

  for (const { 0: found, index } of [...blanked(text).matchAll(STAGE_END), { 0: '', index: text.length }]) {
    const group = open[open.length - 1]!

    group.stage += text.slice(from, index)
    from = index + found.length

    if (found.endsWith('(')) {
      // echo $(jq ...) and cat <(jq ...) print it again. A program is looked for in the stage's first 300 characters, so that a
      // long line of groups is read once; one further on is taken to print.
      const program = wordsOf(group.stage.slice(0, 300)).find(word => !/^\w+=/.test(word)) ?? (group.stage.length > 300 ? 'cat' : '')

      // x=$(jq ...); echo "$x" prints it too.
      const [, name = ''] = (found === '$(' && /^\s*(?:(?:export|local|declare|readonly|typeset)\s+)?(\w+)=$/.exec(group.stage.slice(0, 300))) || []
      const isEchoed = name !== '' && (shown ??= shownVars(bare)).has(name)

      open.push({ stage: '', stages: [], isKept: group.isKept || (!isEchoed && group.stage.trim() !== '' && !WRITER.test(nameOf(program)) && !printsInput(program)) })
      group.stage += found
    } else if (found === ')' && open.length > 1) {
      end(group)
      open.pop()
    } else if (/^\|&?$/.test(found)) {
      group.stages.push(group.stage)
      group.stage = ''
    } else {
      end(group)
    }
  }

  return isFound || open.some(group => isPrinted([...group.stages, group.stage], group.isKept))
}

// What writes to a stream that > leaves on the screen. $NAME as bash's program ends up in its error message.
// [^\S\n]* after a line break, not \s*: a run of 60,000 breaks was read again from each of them.
const WRITES_ELSEWHERE = /(?<![\w-])write-(?:warning|error|verbose|debug|progress)(?![\w-])|stderr|console\.(?:error|warn|trace)|^\s*["']?\$(?!\{?env:)|(?:^|[;{(\n])[^\S\n]*throw(?![\w-])/i
// T=\"$T\" outside a string: a pair of escaped quotes with no > or # between them is text to bash, and a string or none of the > to
// PowerShell.
const ESCAPED_PAIR = /(?<!\\)\\"[^"'>#\x60\\\n]*\\"/g
// Whether the shell reads a > of standard output in the command: not one in a comment or in quotes. Where an escape, a backtick, a curly
// quote or an odd one leaves it unsure, none.
const isSentToFile = (written: string) => {
  const command = written.replace(ESCAPED_PAIR, '_')

  return (
    !/["']/.test(command.replace(QUOTED, '')) &&
    !(command.match(QUOTED) ?? []).some(part => /^\\[\s"'>#&|\\]/.test(part)) &&
    !/[\x60‘-„]/.test(command) &&
    /(?<![\d&<])1?>/.test(command.replace(QUOTED, part => part.replace(/[>#]/g, '_')).replace(/#[^\n]*/g, ''))
  )
}

// A .NET regex call's pattern ([regex]::Matches($t, '^foo.*')) is no file: the type opens none. Only a pattern written right after a plain
// variable, so anything read inside the call still counts.
const REGEX_CALL = /(\[(?:system\.text\.regularexpressions\.)?regex\]::(?:match(?:es)?|replace|split|ismatch|count)\(\s*\$\w+\s*,\s*)'[^']*'/gi
// PowerShell's $t -match '^foo.*' as a statement, or in an if's ( ), whose pattern is no file either.
const MATCH_PATTERN = /((?:^|[;{(\n])[ \t]*\$\w+[ \t]+-[ci]?(?:not)?match[ \t]+)'[^']*'/gi
// Past a modifier (keepalt, silent, tab) and the command's own options (++ff=unix); exe "r .env" runs what its string says.
const EX_OPENS =
  /(?:^|[|\n"'])[+:\s]*(?:(?:sil|keep|noa|verb|hid|bro|conf|lefta|abo|vert|bel|rightb|to|bo|tab|sandb|uns|noswap)\w*!?\s+){0,6}[\d.,$%]*(?:r|rea?|read|e|ed|edi|edit|sp\w*|vs\w*|new|vnew|tab[ef]\w*|tabnew|vie?w?|sv\w*|ar|arg|args|arg[ael]\w*|n|next|sn\w*|fin\w*|sf\w*|dif\w*|ped\w*|bad\w*|bal\w*|c?gete\w*|[cl]f\w*|[cl]g\w*|so|source|ru\w*)!?\s+(?!!)([^|"'\n]+)/g
// The folders git grep searches.
const NO_INDEX = /^--no-ind/
const gitSearched = (args: readonly string[]) => {
  // grepped() by its steps, for the words before -- that are no revision.
  const rest = args.slice(args.indexOf('grep') + 1)
  const dashes = rest.indexOf('--')
  // Without --no-index the words before -- are revisions (git grep x HEAD -- src). With no --, one may be either: HEAD, @
  // and dev~1 are read as the working folder, any other (main) as a folder, which lists as nothing and is denied.
  const isIndexed = !args.some(arg => NO_INDEX.test(arg))
  const isRev = (arg: string) => isIndexed && (REVISION.test(arg) || /^(@|[A-Z_]*HEAD)([~^]\d*)*$/.test(arg))
  const named = (dashes < 0 ? operands(rest).map(arg => (isRev(arg) ? '.' : arg)) : [...(isIndexed ? [] : operands(rest.slice(0, dashes))), ...rest.slice(dashes + 1)]).filter(
    (arg, i, all) => !arg.startsWith('-') && !isValueFlag(all[i - 1] ?? ''),
  )
  // git -C dir grep and --work-tree dir search that folder: each name is read under it. One that cannot be resolved ($DIR)
  // lists as nothing and is denied.
  const before = args.slice(0, args.indexOf('grep'))
  const base = before.reduce<string | undefined>((at, arg, i) => {
    const dir = arg === '-C' ? before[i + 1] : /^-C./.test(arg) ? arg.slice(2) : arg === '--work-tree' ? before[i + 1] : arg.startsWith('--work-tree=') ? arg.slice(12) : undefined

    return dir === undefined ? at : arg.startsWith('--work-tree') || at === undefined || /^([\\/]|\w:|~)/.test(dir) ? dir : `${at}/${dir}`
  }, undefined)
  const under = (arg: string) => (base === undefined || /^([\\/]|\w:|~)/.test(arg) ? arg : `${base}/${arg}`)

  return (named.length > 0 ? named : ['.']).map(under)
}
// The files the command's readers name, and the calls they were read from.
const readersOf = (command: string) => {
  // rg x C:\Users, grep -r x /c/Users: a search of whole folders.
  // ag, ack and pt search recursively by default, ugrep with -r.
  const searches = [
    ...invocations(command, RG).filter(args => !isNamesOnly(args, true)),
    // rg -l and --count print names and counts, not lines.
    ...[...invocations(command, bin('ag|ack|pt')), ...invocations(command, bin('g?grep|g?egrep|g?fgrep|ugrep|ug')).filter(isRecursive)].filter(args => !isNamesOnly(args)),
  ]
    .map(args => rgOperands(args))
  // git grep --no-index searches a folder to any depth and asks for no repository, as grep -r does: ~/.aws, C:/Users.
  // GIT_CONFIG_KEY_0=grep.fallbackToNoIndex sets it from outside the call, and GIT_WORK_TREE=~/.aws names the folder searched.
  const gitSearches = invocations(command, bin('git')).filter(args => says(args, / grep /) && !isNamesOnly(args.slice(args.indexOf('grep') + 1)))
  const unindexedSearches = [
    ...gitSearches.filter(args => args.some(arg => NO_INDEX.test(arg)) || /fallbacktonoindex/i.test(command)).map(gitSearched),
    ...(gitSearches.length > 0 ? [...command.matchAll(GIT_WORK_TREE)].map(([, folder = '']) => [folder.replace(/["']/g, '')]) : []),
  ]
  const statements = statementsOf(command)
  const readsNames = (stage: readonly string[]) => NAME_READER.test(nameOf(stage[0])) || archivesNames(stage)
  const fds = statements
    .flat()
    .filter(([program]) => /^fd(find)?$/.test(nameOf(program)))
    .map(args => {
      const at = args.findIndex(arg => FD_RUN.test(arg))
      const run = args[at]?.replace(FD_RUN, '') || args[at + 1]

      return { args: args.slice(1, Math.max(at, 1)), isPrinted: at > 0 && (printsInput(run) || SHELL.test(nameOf(run))) }
    })
  const seds = invocations(command, SED).map(args => ({ args, ...sedFiles(args) }))
  const yqs = invocations(command, bin('yq')).filter(args => !isInPlace(args))
  // yq reads what it is piped or handed by <.
  const isYqFed = /<|\|[^|;&\n]*(?<![\w.-])yq(?![\w.-])/.test(command)
  const readers = [
    ...invocations(command, READER),
    ...invocations(command, GREP).filter(args => !isNamesOnly(args)).map(args => operands(args)),
    ...invocations(command, RG).filter(args => !isNamesOnly(args, true)).map(rgOperands),
    ...invocations(command, PATTERN_FIRST).map(args => operands(args)),
    // -LP, -PSPath and a prefix (-Lit) are -LiteralPath, which takes the file.
    ...invocations(command, PS_PATTERN_FIRST).map(args => operands(args.map(arg => arg.replace(/^-(lit\w*|lp|pspath)(?=:|$)/i, '-LiteralPath')), false)),
    ...[...seds.filter(({ args, isWriting }) => isWriting || !isInPlace(args)).map(({ args }) => args), ...yqs].map(args => operands(args)),
    ...invocations(command, bin('openssl')).map(args => fileOf(args, /^-in$/)),
    // kubectl create secret|configmap --from-file=.env -o yaml prints the file in the object it would make (key=path names it too),
    // as create secret tls --key does. -o name prints the object's name alone.
    ...invocations(command, bin('kubectl|oc')).map(args =>
      says(args, / create /) && args.some((arg, i) => /^(-o|--output)/.test(arg) && (/^(-o|--output)$/.test(arg) ? args[i + 1] : arg.replace(/^(-o|--output)=?/, '')) !== 'name')
        ? fileOf(args, /^--(from-(env-)?file|key)(=|$)/).map(file => file.replace(/^--[\w-]+=/, '').replace(/^[^=\\/]*=/, ''))
        : [],
    ),
    // These count as readers only when they name something, as the copies do: a find or fd alone is no reader.
    ...[
      ...yqs.map(args => yqFile(args, isYqFed)),
      ...[...yqs, ...invocations(command, bin('jq|gojq|jaq'))].map(filterFiles),
      ...seds.map(({ reads }) => reads),
      ...invocations(command, AWKS).map(awkFiles),
      ...invocations(command, bin('sqlite3?')).map(sqliteFiles),
      // An editor run by its options (vim -es -c %p) prints the file; one opened for the user does not.
      ...invocations(command, bin('[gmr]?vim|vi|nvim|[gr]?view|ex|evim|vimdiff|gvimdiff|nvim-qt|neovide')).map(args =>
        args.some(arg => /^(-[eEs]|-es|-Es|-[a-zA-Z]*c.*|--cmd|\+.+)$/.test(arg))
          ? [
              ...args.filter((arg, i) => !/^[-+]/.test(arg) && !/^(-[a-zA-Z]*c|--cmd)$/.test(args[i - 1] ?? '')),
              // vim -es '+r .env' +%p: the files its commands open or read in.
              ...args.flatMap(arg => [...arg.matchAll(EX_OPENS)].flatMap(([, files = '']) => files.split(/\s+/).filter(file => file !== '' && !/^\+/.test(file)))),
            ]
          : [],
      ),
      ...invocations(command, PACKER).map(args => args.filter(arg => !arg.startsWith('-'))),
      // awk -f and jq -f read their program from the file, and gawk -o or an error message prints it.
      ...invocations(command, bin('awk|gawk|mawk|nawk|jq|gojq')).map(args => [
        ...fileOf(args, /^(-f|--file|--from-file)([=:]|$)/),
        ...args.filter(arg => /^-f./.test(arg)).map(arg => arg.slice(2)),
      ]),
      // A program the shell names ($(echo cat) .env, $PAGER .env, & $env:COMSPEC /c type .env) is not known: a file it is handed
      // is taken as read.
      ...namedByShell(command.replace(REGEX_CALL, "$1''").replace(MATCH_PATTERN, "$1''")).map(args => args.filter(arg => !arg.startsWith('-'))),
      // xargs -a .env echo hands the file's lines to the program; it is read from the statements, as the parser unwraps xargs.
      ...statements
        .flat()
        .filter(([program]) => nameOf(program) === 'xargs')
        .map(args => [...fileOf(args, /^(-a|--arg-file)([=:]|$)/), ...args.filter(arg => /^-a./.test(arg)).map(arg => arg.slice(2))]),
      // Windows' find /v "" .env prints the file's lines; a find with a - option is the other find.
      ...invocations(command, bin('find')).map(args => (args.some(arg => /^\/[vcni]$/i.test(arg)) && !args.some(arg => arg.startsWith('-')) ? args.filter(arg => !arg.startsWith('/')) : [])),
      // From PowerShell its text keeps its quotes: find '"foo"' .env.
      ...invocations(command, bin('find')).map(([text = '', ...files]) => (/^"[\s\S]*"$/.test(text) ? files.filter(arg => !arg.startsWith('/')) : [])),
      // A name in the list these are told to read is printed in the error for a file that is not there.
      ...invocations(command, bin('g?wc|g?du|g?sort|g?find')).map(args => fileOf(args, /^(?:-files0-from|--f(?:i(?:l(?:e(?:s[\w-]*)?)?)?)?)(=|$)/).map(file => file.replace(/^--?[\w-]+=/, ''))),
      // So are the lines date -f and file -f are told to read, and those of file's -m: date: invalid date 'TOKEN=x'.
      ...invocations(command, bin('g?date|file')).map(args => [
        ...fileOf(args, /^(?:-[a-zA-Z]*[fm]|--(?:f|m)[\w-]*)(=|$)/).map(file => file.replace(/^--[\w-]+=/, '')),
        ...args.flatMap(arg => /^-[a-zA-Z]*?[fm](.+)$/.exec(arg)?.[1] ?? []),
      ]),
      // fd (Debian's fdfind) -g .env -x cat, or -xcat or --exec=cat, runs a printer, or a shell, on what it finds: the names before
      // -x are read. Its pattern is a regex (fd -HI env finds .env): with hidden or ignored files searched (-H, -I, -u), any pattern
      // is taken to find one, unless -e names the extensions.
      ...fds.map(({ args, isPrinted }) => (isPrinted ? [...args, '-', ...(args.some(arg => FD_WIDE.test(arg)) && !args.some(arg => /^(-e|--extension)(=|$)/.test(arg)) ? ['.env'] : [])] : [])),
      // find -name .env | tar -cf - -T -, | parallel cat: the names are the listers'.
      ...(statements.flat().some(stage => archivesNames(stage) || (nameOf(stage[0]) === 'parallel' && stage.slice(1).some(word => printsInput(word)))) ? [['-']] : []),
      // The parser ends an unquoted word at a substitution: /proc/$(pgrep x)/environ is three words to it.
      [...command.matchAll(/\/proc\/(?:self\/task\/)?(?:\$\([^()\n]{0,200}\)|\x60[^\x60\n]{0,200}\x60)\/(?:task\/[^\s\/]{1,40}\/)?environ(?!\w)/g)].map(() => '/proc/self/environ'),
      // PowerShell's ${C:\path} is the file's content, and ${C:.env} the one in drive C's current folder.
      [...command.matchAll(/\$\{([a-z]:[^{}]*)\}/gi)].map(([, file = '']) => file),
      // gc (Get-PSReadLineOption).HistorySavePath reads the PSReadLine history; the path alone runs.
      ...(/HistorySavePath/i.test(command) && /(?<![\w-])(gc|get-content|cat|type|sls|select-string|more|less|head|tail|findstr|grep|rg|copy-item|cpi|copy|cp)(?![\w-])/i.test(command)
        ? [['~/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt']]
        : []),
      // echo HEAD:.env | git cat-file --batch prints the object it is fed: what echo or printf writes is read as git show's.
      ...(invocations(command, bin('git')).some(args => (says(args, / cat-file /) && args.some(arg => /^--batch(-command)?(=|$)/.test(arg))) || (storesBlob(args) && args.includes('--stdin-paths')))
        ? [revPaths(statements.flat().filter(([program]) => /^(echo|printf|write-output|write)$/.test(nameOf(program))).flatMap(([, ...args]) => args.flatMap(arg => arg.split(/\\n|\s+/))))]
        : []),
      // bash -v .env and bash -x .env, --verbose, -o verbose and -o xtrace too, print the script's lines as they run (-n only reads
      // them); set -x or -v before . .env or source .env does the same.
      ...invocations(command, bin('(ba|z|da|k)?sh')).map(args =>
        args.some((arg, i) => /^(-[a-zA-Z]*[vx][a-zA-Z]*|--(verbose|xtrace))$/.test(arg) || (/^(verbose|xtrace)$/.test(arg) && /^-[a-zA-Z]*o$/.test(args[i - 1] ?? ''))) &&
        !args.some(arg => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg))
          ? [
              ...args.filter((arg, i) => !arg.startsWith('-') && !/^([-+][a-zA-Z]*[oO]|--(rcfile|init-file))$/.test(args[i - 1] ?? '')).slice(0, 1),
              ...args.filter((_, i) => /^--(rcfile|init-file)$/.test(args[i - 1] ?? '')),
            ]
          : [],
      ),
      ...(XTRACE.test(command) || VERBOSE.test(command)
        ? statements
            .flat()
            .filter(([program]) => program === '.' || program === 'source')
            .map(([, ...args]) => args.filter(arg => !arg.startsWith('-')).slice(0, 1))
        : []),
    ].filter(args => args.length > 0),
    ...invocations(command, bin('git')).map(gitShown),
    ...unindexedSearches,
    // GIT_CONFIG_GLOBAL=~/.my.cnf git config -l prints that file as settings.
    ...(/GIT_CONFIG/i.test(command) && invocations(command, bin('git')).some(args => says(args, / config /)) ? [[...command.matchAll(GIT_CONFIG_FILE)].map(([, file = '']) => file.replace(/["']/g, ''))] : []),
    ...invocations(command, bin('tar|bsdtar')).map(untarred).map(words => members(words)),
    ...invocations(command, bin('7z|7za|7zr|7zz')).map(args => members(args.some(arg => /^-so$/i.test(arg)) ? args.filter(arg => !arg.startsWith('-')) : [])),
    // unzip's plan is its archive, the first operand that is no -d, -P, -O or -I value: unzip -p docs.zip plan prints a member.
    ...invocations(command, bin('unzip')).map(args =>
      args.some(arg => /^-[a-zA-Z]*[pc][a-zA-Z]*$/.test(arg))
        ? members(
            args.filter(arg => !arg.startsWith('-')),
            args.filter((arg, i) => !arg.startsWith('-') && !/^-[dPOI]$/.test(args[i - 1] ?? '')).slice(0, 1),
          )
        : [],
    ),
  ]

  return { searches: [...searches, ...unindexedSearches], statements, readsNames, fds, seds, readers }
}
const GIT_CONFIG_FILE = /\bGIT_CONFIG(?:_GLOBAL|_SYSTEM)?["'}]?\s*=\s*("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)/gi
const GIT_WORK_TREE = /\bGIT_WORK_TREE["'}]?\s*=\s*("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)/gi
// The file a lister hands on, as xargs and find -exec write it for the program they run.
const HANDED = 'handed-file'
// Programs that put what they are handed into an archive, a copy or an upload, and shells: beside any reader, they are taken to be read.
const HANDS_ON = bin(
  String.raw`(?:ba|z|da|k)?sh|pwsh|powershell|cmd|(?:bsd|g)?tar|zip|cpio|rsync|scp|sftp|cp|mv|install|ln|curl|wget|7z\w*|pigz|gzip|bzip2|xz|zstd|lz4|openssl|gpg2?|age`,
)
const isInlineCode = (words: readonly string[]) => words.some(word => CODE_RUNNER.test(word)) && words.some(word => /^(-[a-zA-Z]*[cepnr]|--(eval|print))/.test(word))
// The longest program line, and the most of them, asked whether they read the file they are handed; past that they are taken to.
const MAX_ASKED = 64
const MAX_ASKED_TEXT = 2000
const opener = () => {
  const known = new Map<string, boolean>()

  return (words: readonly string[]) => {
    // xargs $(echo cat): the program is not known.
    if (words.includes('$') || words.slice(1).every(word => word.startsWith('-')) || words.some(word => HANDS_ON.test(word)) || isInlineCode(words) || (nameOf(words[0]) === 'parallel' && words.some(word => printsInput(word)))) {
      return true
    }

    const text = [...words, HANDED].map(word => (/^[\w./:=@+-]+$/.test(word) ? word : `'${word}'`)).join(' ')
    // The calls kept are those of the command being read.
    const kept = calls
    const found =
      known.get(text) ?? (text.length > MAX_ASKED_TEXT || known.size >= MAX_ASKED || readersOf(text).readers.some(args => args.some(arg => arg.includes(HANDED))))

    calls = kept
    known.set(text, found)

    return found
  }
}
// A quoted grep pattern in a pipeline is kept whole for namesFilter(), each of its characters but letters, digits and _ moved out of the
// way of the statement parser, which reads | and ( in it as its own.
const PATTERN_AT = '\ue000'
const GREP_PATTERN = /(?<![\w-])([ef]?grep(?:[ \t]+-[a-zA-Z]+)*[ \t]+)(?:'([^'\n]{0,200})'|"([^"\n$\x60]{0,200}\$?)")(?=[\s|;)]|$)/g
const patternsKept = (command: string) =>
  // One written with those characters is read with a [, which namesFilter() does not follow.
  command.replace(/[\ue000-\ue07f]/g, '[').replace(GREP_PATTERN, (_, start: string, single?: string, double?: string) => start + PATTERN_AT + (single ?? double ?? '').replace(/[\x01-\x7f]/g, char => (/\w/.test(char) ? char : String.fromCharCode(0xe000 + char.charCodeAt(0)))))
// The texts an extended regex made of plain characters, ., .*, (a|b), x? and an anchor at either end stands for, as tokens; undefined
// for any other. any: the token of a single . .
const MAX_SPELLED = 64
const spelledOut = (regex: string, any: string): string[][] | undefined => {
  let at = 0
  const alternatives = (depth: number): string[][] | undefined => {
    const found: string[][] = []
    let own: string[][] = [[]]

    for (; at < regex.length && regex[at] !== ')'; at++) {
      const char = regex[at] ?? ''
      let next: string[][] | undefined

      if (char === '|') {
        found.push(...own)
        own = [[]]
        continue
      } else if (char === '(' && depth < 4) {
        at++
        next = alternatives(depth + 1)
        if (regex[at] !== ')') {
          return undefined
        }
      } else if (char === '.' && regex[at + 1] === '*') {
        at++
        next = [['**']]
      } else if (char === '.') {
        next = [[any]]
      } else if (char === '\\' && /[^\w\s?*\\^$]/.test(regex[at + 1] ?? 'a')) {
        next = [[regex[++at] ?? '']]
      } else if (/[\w/ ,:=@%~#-]/.test(char) || (char === '^' && depth === 0 && own.every(one => one.length === 0)) || (char === '$' && depth === 0 && /^(\||$)/.test(regex.slice(at + 1, at + 2)))) {
        next = [[char]]
      }
      if (next === undefined) {
        return undefined
      }
      if (regex[at + 1] === '?') {
        at++
        next = [...next, []]
      }
      if (/[*+?{]/.test(regex[at + 1] ?? '')) {
        return undefined
      }

      const more = next

      own = own.flatMap(one => more.map(rest => [...one, ...rest]))
      if (own.length + found.length > MAX_SPELLED) {
        return undefined
      }
    }

    return [...found, ...own]
  }
  const all = alternatives(0)

  return at < regex.length ? undefined : all?.map(one => [...(one[0] === '^' ? one.slice(1) : ['**', ...one]), '**']).map(one => (one.at(-2) === '$' ? one.slice(0, -2) : one))
}
// The names a grep in a pipeline leaves out of the list it is fed, or undefined when it is not read: it is taken to leave out none.
const namesFilter = ([program, ...args]: readonly string[]) => {
  const name = nameOf(program)
  const flags = args.filter(arg => arg.startsWith('-')).join('')
  const [written = '', ...more] = args.filter(arg => !arg.startsWith('-'))
  const isKept = written.startsWith(PATTERN_AT)

  if (!/^[ef]?grep$/.test(name) || !/^[-EFGPivh]*$/.test(flags) || flags.includes('--') || more.length > 0 || written === '' || (!isKept && !/^[\w./-]+\$?$/.test(written))) {
    return undefined
  }

  const [isNot, isFolded, isFixed] = [flags.includes('v'), flags.includes('i'), flags.includes('F') || name === 'fgrep']
  const pattern = written.slice(isKept ? 1 : 0).replace(/[\ue000-\ue07f]/g, char => String.fromCharCode(char.charCodeAt(0) - 0xe000))
  // To a basic regex \| and \( are the operators, and | and ( the characters.
  const regex =
    pattern.includes('\\\\') || (isFixed && /[?*^$\\]/.test(pattern))
      ? undefined
      : isFixed
        ? pattern.replace(/[.|()+{}[\]\\]/g, '\\$&')
        : /[EP]/.test(flags) || name === 'egrep'
          ? pattern
          : pattern.replace(/\\([|()?+{}])|([|()?+{}])/g, (_, operator?: string, char?: string) => operator ?? `\\${char}`)
  // Of a . the wider reading for the names it keeps, the narrower for those it leaves out.
  const spelled = regex === undefined ? undefined : spelledOut(isFolded ? regex.toLowerCase() : regex, isNot ? '?' : '**')

  return spelled === undefined ? undefined : (path: string) => spelled.some(one => witness(one, [...(isFolded ? path.toLowerCase() : path)]) !== undefined) === isNot
}
type Lister = readonly [words: readonly string[], filters: readonly ((path: string) => boolean)[]]
// The stages of a pipeline that list files, each with what the greps right after it leave out of the names.
const listersOf = (stages: readonly (readonly string[])[], isOpened: (at: number) => boolean): Lister[] =>
  stages.flatMap((stage, at) => {
    const found = programsOf(stage).filter(words => /^(find|fd|fdfind|git|rg)$/.test(nameOf(words[0])) && isLister(words))

    if (found.length === 0 || !isOpened(at)) {
      return []
    }

    const after = stages.slice(at + 1)
    const end = after.findIndex(next => !/^([ef]?grep|sort|head|tail)$/.test(nameOf(next[0])))

    return found.map(words => [words, (end < 0 ? after : after.slice(0, end)).flatMap(next => namesFilter(next) ?? [])] as const)
  })
const walksOf = ([[program, ...args], filters]: Lister): Walk[] => {
  const name = nameOf(program)
  const walks = name === 'find' ? findWalks(args) : name === 'git' ? indexWalks(args) : name === 'rg' ? fileWalks(args) : fdWalks(args)
  // Names parted by NUL, or printed with something beside them, are not the lines a grep is read for.
  const isPlain = !args.some(arg => (name === 'find' ? /^-(print0|printf|ls|exec|ok)/ : name === 'git' ? /^(-[a-z]*[zstvfk]|--(stage|full|format|eol|debug|abbrev))/ : /^(-[a-zA-Z]*[0xXla]|--(print0|null|exec|list|format|abs|path|strip))/).test(arg))

  return filters.length === 0 || !isPlain
    ? walks
    : walks.flatMap(([folders, isLeftOut]) =>
        folders.map((folder): Walk => {
          const from = folder.replace(MAYBE, '')
          // find prints the folder as it is written; the others may drop the start of it. One the shell fills in is not known.
          const whole = `${from.replace(/\/+$/, '')}/`
          const starts = name === 'find' ? [whole] : ['', './', ...whole.split('/').map((_, i, parts) => parts.slice(i).join('/'))]

          return [[folder], file => isLeftOut(file) || (/^[\w./ :+@-]+$/.test(from) && filters.some(filter => starts.every(start => filter(start + file))))]
        }),
      )
}

// What finding() reads from the text alone, worked out once per command: each folder a cd may lead to is judged with it.
const PARTS = new Map<string, ReturnType<typeof readParts>>()
const readParts = (command: string) => {
  const { searches, statements, readsNames, fds, seds, readers } = readersOf(command)
  const runners = invocations(command, CODE_RUNNER)
  const codes = [...new Set(runners.flat()), ...(runners.length > 0 && /<</.test(command) ? [command] : [])]
  // cat {.env,app.json}, cp .env{,.txt}: the shared parser ends a word at a brace, so brace words are read from the command.
  const braces = command.split(/[\s;|&()<>`"']+/).filter(word => /\{[^{},]*,[^{}]*\}|\{[^{}.]*\.\.[^{}.]*\}/.test(word))
  const copies = [
    ...invocations(command, COPIER).flatMap(copyLines),
    ...invocations(command, bin('rsync|scp')).map(args => args.filter(arg => arg !== '-t')),
    ...invocations(command, bin('cp|mv|move|ln|install')).map(targeted),
    ...invocations(command, bin('cp|mv|ln|copy|Copy-Item|cpi|move|Move-Item|mi'))
      .filter(args => args.filter(arg => !arg.startsWith('-')).length === 1)
      .map(args => [...args, (args.find(arg => !arg.startsWith('-')) ?? '').replace(/^.*[\\/]/, '')]),
    ...invocations(command, bin('git'))
      .filter(args => args.includes('mv'))
      .map(args => args.slice(args.indexOf('mv') + 1)),
    ...codeCopies(codes),
    ...seds.flatMap(({ args }) => sedBackups(args)),
    ...invocations(command, bin('robocopy')).map(robocopied),
    ...invocations(command, bin('mklink')).map(mklinked),
    ...invocations(command, bin('New-Item|ni')).map(linked),
    ...drivesOf(command).map(([name, folder]) => [folder, `${name}:`]),
    ...invocations(command, bin('tar|bsdtar')).map(tarred),
    ...invocations(command, bin('zip')).map(zipped),
    ...invocations(command, bin('7z|7za|7zr|7zz')).map(sevenZipped),
    ...invocations(command, bin('fsutil')).map(hardlinked),
    ...invocations(command, bin('esentutl')).map(esentCopied),
  ].filter(args => args.length > 0)
  // Words that may name a file read by code: [IO.File]::ReadAllText, open(), require('./.env'), and open(base64.b64decode('...')).
  const codeReads = [
    ...(READ_CALL.test(command) ? command.split(/[\s;|&()<>`,[\]"']+/) : []),
    ...decodedNames(command),
    ...[...command.matchAll(TYPES_NAMED)].map(([, name = '']) => `$${name}`),
    ...[...command.matchAll(OPENS_NAMED)].map(([, name = '']) => `$${name}`),
    ...[...command.matchAll(REQUIRED)].map(([, file = '']) => file),
    // node -p prints what its code yields.
    ...(runners.some(args => {
      const isPrinted = args.some(one => /^(-p|--print)$/.test(one))

      return args.some(arg => dotenvPrinted(arg, isPrinted))
    })
      ? ['.env']
      : []),
    ...runners
      .filter(args => args.some(arg => CODE_READ_CALL.test(arg)))
      .flatMap(args => args.flatMap(arg => arg.split(/[\s;|&()<>`,[\]"'{}]+/))),
    ...codes.filter(code => CODE_FILE_CALL.test(code) || copiesUnnamed(code)).flatMap(code => code.split(/[\s;|&()<>`,[\]"'{}=]+/)),
    ...codes.flatMap(code => [...code.matchAll(INCLUDED), ...code.matchAll(IMPORTED)].map(([, file = '']) => file)),
    // php prints a file that holds no <?php as it is; the word after -r is code, whose reads are found above.
    ...invocations(command, bin(String.raw`php[\d.]*`)).flatMap(args => {
      const at = args.findIndex((arg, i) => !arg.startsWith('-') && !/^(-[dc]|--(define|php-ini))$/.test(args[i - 1] ?? ''))

      return at < 0 || /^(-[rRBE]|--(run|process-(begin|code|end)))$/.test(args[at - 1] ?? '') ? [] : args.slice(at, at + 1)
    }),
    // A file: url, with any number of slashes, is opened by whatever reads it: curl file:/C:/x, iwr, WebClient.DownloadString.
    ...command
      .split(/[\s;|&()<>`,[\]"'{}]+/)
      .filter(word => /^file:/i.test(word))
      .flatMap(fromUri),
  ]
  // grep -r x reads the folder it names, or the one it runs in.
  const grepped = invocations(command, bin('g?grep|g?egrep|g?fgrep'))
    .filter(args => isRecursive(args) && !isNamesOnly(args))
    .map(args => {
      const named = operands(args).filter(
        (arg, i, all) => !arg.startsWith('-') && !isValueFlag(all[i - 1] ?? '') && !/^(--(include|exclude|exclude-dir|exclude-from|directories|devices)|-[dD])$/.test(all[i - 1] ?? ''),
      )

      return [named.length > 0 ? named : ['.'], globsOf(args, /^--include([=:]|$)/, true), excludesOf(args, /^--exclude([=:]|$)/)] as const
    })
  // rg, ag, ack, pt, ugrep -r and git grep are read as grep -r: .gitignore is no filter the guard can trust. The folder may be no
  // git work tree, the credential file may be tracked (git grep searches only those), or .gitignore may not name it.
  // rg's -g '*.ts' keeps to its files, -g '!.env' leaves one out; the last glob that matches a name decides, as in rg.
  const ordered = invocations(command, RG)
    .filter(args => !isNamesOnly(args, true))
    .map(args => {
      const named = rgOperands(args).filter((arg, i, all) => !arg.startsWith('-') && !isValueFlag(all[i - 1] ?? ''))

      return [named.length > 0 ? named : ['.'], leftOutLast(rgFilters(args))] as const
    })
  const unignored = [
    // ag, ack and pt flags are not grep's (ag -f and -t take no value): every bare word but the pattern is read as a folder,
    // so a flag's value is too, which lists as nothing and is denied. ack --match names the pattern, so the first word is a folder.
    // Their filters are not read: a folder that holds a credential file is denied whatever they leave out.
    ...invocations(command, bin('ag|ack|pt'))
      .filter(args => !isNamesOnly(args))
      .map(args => {
        const words = args.filter(arg => !arg.startsWith('-'))
        const named = args.some(arg => /^--match(=|$)/.test(arg)) ? words : words.slice(1)

        return [named.length > 0 ? named : ['.'], [], []] as const
      }),
    ...invocations(command, bin('ugrep|ug'))
      .filter(args => isRecursive(args) && !isNamesOnly(args))
      .map(args => {
        const named = operands(args).filter((arg, i, all) => !arg.startsWith('-') && !isValueFlag(all[i - 1] ?? ''))

        return [named.length > 0 ? named : ['.'], [], []] as const
      }),
    ...invocations(command, bin('git'))
      .filter(args => says(args, / grep /) && !isNamesOnly(args.slice(args.indexOf('grep') + 1)))
      .map(args => [gitSearched(args), [], []] as const),
  ]
  // tar -cf - . and zip -r - . archive what the folder holds; to stdout, or where the guard no longer sees its name.
  const archived = [
    ...invocations(command, bin('tar|bsdtar'))
      // --anchored (.env is not ./.env) and --no-wildcards (* is a star) leave less out than the names say: none is counted.
      .map(args => [tarred(args).slice(0, -1), [], args.some(arg => /^--(an\w*|no-w[\w-]*)$/.test(arg)) ? [] : excludesOf(beforeNames(tarSplit(args)), /^--exclude([=:]|$)/)] as const),
    ...invocations(command, bin('zip')).map(args => {
      let isExcluded = false
      const leftOut = args
        .filter(arg => {
          if (arg.startsWith('-') && arg !== '-') {
            isExcluded = /^(-x|--exclude)$/.test(arg)

            return false
          }

          return isExcluded
        })
        .filter(arg => !arg.includes('['))
        .map(arg => tokensOf(arg.replace(/["']/g, '')))

      return [zipped(args).slice(0, -1), [], leftOut] as const
    }),
    ...invocations(command, bin('7z|7za|7zr|7zz')).map(args => [sevenZipped(args).slice(0, -1), [], []] as const),
  ]
    .map(([named, includes, excludes]) => [named.map(asFolder), includes, excludes] as const)
    .filter(([named]) => named.length > 0)
  // scp -r and rsync to a host, Compress-Archive, Copy-Item -Recurse and robocopy to a share send or pack what a folder holds;
  // diff -r and git diff --no-index print it.
  const plain = (args: readonly string[], valued: RegExp) => args.filter((arg, i) => !arg.startsWith('-') && !valued.test(args[i - 1] ?? ''))
  const folderCopies = [
    ...invocations(command, bin('scp'))
      .filter(args => args.some(arg => /^-[a-zA-Z]*r[a-zA-Z]*$/.test(arg)))
      .map(args => plain(args, /^-[cDFiJloPSX]$/))
      .filter(words => isRemote(words.at(-1)))
      .map(words => [words.slice(0, -1), [], []] as const),
    ...invocations(command, bin('rsync'))
      .filter(args => args.some(arg => /^(-[a-zA-Z]*[ar][a-zA-Z]*|--archive|--recursive)$/.test(arg)))
      .map(args => [plain(args, /^(-[ef]|--(rsh|exclude|include|filter|files-from|exclude-from|include-from|rsync-path|port|password-file|log-file|temp-dir|partial-dir|backup-dir|suffix|chmod|chown|bwlimit|timeout))$/), args] as const)
      .filter(([words]) => isRemote(words.at(-1)))
      .map(([words, args]) => [words.slice(0, -1), [], excludesOf(args, /^--exclude([=:]|$)/)] as const),
    ...invocations(command, bin('Compress-Archive')).map(args => {
      const named = fileOf(args, /^-(pat\w*|l\w*|pspath)(:|$)/i)

      return [named.length > 0 ? named : plain(args, /^-(d\w*|c\w*|u\w*)$/i).slice(0, 1), [], []] as const
    }),
    ...invocations(command, bin('Copy-Item|cpi|copy'))
      .filter(args => args.some(arg => /^-r(e(c(u(r(se?)?)?)?)?)?(:\S*)?$/i.test(arg)))
      .map(args => {
        const to = optionOf(args, /^-d\w*$/i) ?? args.find(arg => /^-d\w*:/i.test(arg))?.replace(/^-\w+:/, '')
        const words = plain(args, /^-(d\w*|fi\w*|inc\w*|ex\w*|cr\w*)$/i)

        return [to ?? words.at(-1), words.filter(word => word !== (to ?? words.at(-1)))] as const
      })
      .filter(([to]) => isRemote(to))
      .map(([, from]) => [from, [], []] as const),
    ...invocations(command, bin('robocopy'))
      .map(args => args.filter(arg => !/^\/[a-z]+(:\S*)?$/i.test(arg)))
      .filter(([, to, ...files]) => files.length === 0 && isRemote(to))
      .map(([from = '']) => [[from], [], []] as const),
    ...invocations(command, bin('diff'))
      .filter(isRecursive)
      .map(args => [args.filter(arg => !arg.startsWith('-')), [], []] as const),
    ...invocations(command, bin('git'))
      .filter(args => says(args, / diff /) && args.includes('--no-index'))
      .map(args => [args.slice(args.indexOf('diff') + 1).filter(arg => !arg.startsWith('-')), [], []] as const),
  ].map(([named, includes, excludes]) => [named.map(asFolder), includes, excludes] as const)
  // diff a b prints the files both folders hold. Only two plain words, with no cd and no ( ) on the line, are judged.
  const diffs = /[(<]|(?<![\w-])(?:cd|pushd|chdir|sl|set-location)(?![\w-])/i.test(command)
    ? []
    : invocations(command, bin('g?diff'))
        .filter(args => !args.some(arg => /^(?:-[a-zA-Z]*q[a-zA-Z]*|--brief)$/.test(arg)))
        .map(args => args.filter(arg => !arg.startsWith('-')))
        .filter(words => words.length === 2 && words.every(word => /^[\w.~:\\/-]+$/.test(word)))
  // cat $(find . -name .env), gc (ls *.tfvars): a lister in a substitution puts its names on the reader's command line.
  const substitutedIn = (text: string) => [...text.matchAll(/(?:\$|\s)\(([^()]*)\)|`([^`]*)`/g)].flatMap(([, body, ticked]) => statementsOf(body ?? ticked ?? ''))
  // find's own parentheses, as words: the statement parser ends a call at one, and at -exec's {} and \;.
  const grouped = patternsKept(command)
    .replace(/\{\}/g, HANDED)
    .replace(/\\;|(["']);\1/g, ' \u0006 ')
    .replace(/\$\(\s*pwd(?:\s+-[LP])?\s*\)|\x60\s*pwd\s*\x60/g, '$PWD')
    .replace(/\\([()])|(["'])([()])\2/g, (_, escaped: string, _quote, quoted: string) => ((escaped ?? quoted) === '(' ? ' \u0003 ' : ' \u0004 '))
    .replace(/(?<=\s)\((\s+[-!][^()]*)\)/g, ' \u0003 $1 \u0004 ')
  // find ... | { read f; ... } and | (while read f ...): the group reads the pipe.
  const piped = /\|\s*[({]/.test(command) ? statementsOf(command.replace(/\|\s*[({]/g, '| ')) : []
  const fedBy = [...command.matchAll(/(?:<|T|--files-from=?)\s*<\(([^()]*)/g)]
  // A loop that asks each certificate its dates (openssl x509 -noout) prints none of a key.
  const asksDates = invocations(command, bin('openssl')).filter(args => says(args, / x509 /) && args.includes('-noout')).length
  const isDatesOnly = asksDates > 0 && redirectedOf(command).length === 0 && readers.filter(args => args.some(arg => !arg.startsWith('-') || arg === DYNAMIC)).length === asksDates
  const listers = [
    ...[...statements, ...piped]
      // The names must be handed on as files: find | sort and ls | grep only read the list.
      .filter(
        stages =>
          stages.flat().some(word => /^(-exec\w*|-ok(dir)?|xargs|%|foreach-object|foreach|\$_)$/i.test(word)) ||
          stages.some(([program]) => PIPE_READER.test(nameOf(program))),
      ),
    ...substitutedIn(command),
    // sudo -E echo, nohup echo: the lister a wrapper runs.
  ].flatMap(stages => stages.flatMap(programsOf).filter(isLister))
  // Every file of a folder is judged only where its names reach a program that prints the files: find | xargs wc -l | tail prints counts,
  // whatever else on the line reads a file. A loop's body and a $( ) hand them on by a variable or the shell: a reader with one.
  const takesNames = (args: readonly string[]) => args.some(arg => /[$\u0000]|%\w/.test(arg))
  let handedOn: boolean | undefined
  const isHandedOn = () =>
    (handedOn ??=
      [...readers, redirectedOf(command)].some(takesNames) ||
      statements.some(stages => stages.slice(1).some(([program]) => PIPE_READER.test(nameOf(program)))) ||
      invocations(command, HANDS_ON).some(takesNames) ||
      invocations(command, bin('git')).some(args => takesNames(args) && gitShown([...args, HANDED]).includes(HANDED)) ||
      runners.some(args => isInlineCode(['node', ...args]) && takesNames(args)))
  // find . -name .env | while read f, mapfile -t a < <(find . -name .env) and tar -T <(find . -name .env): judged where a program that
  // prints or sends the files is handed the names. A find for folders alone hands on none, unless it names a credential's (.aws).
  const isFolders = ([program, ...args]: readonly string[]) => nameOf(program) === 'find' && args[args.indexOf('-type') + 1] === 'd' && args.includes('-type') && !args.some(arg => /^(-o|-or|,|!|-not)$/.test(arg) || SECRET_DIR.test(`/${arg}`))
  const taken = [
    ...[...statements, ...piped].filter(stages => stages.some(readsNames) && !isDatesOnly),
    ...(fedBy.length > 0 && statements.flat().some(readsNames) ? fedBy.flatMap(([, body = '']) => statementsOf(body)) : []),
  ]
    .flatMap(stages => stages.flatMap(programsOf).filter(isLister))
    .filter(words => !isFolders(words))
  // git add of what '*test*' finds is everyday work: a loose name counts only for the programs that send a file away.
  const isSentOn = (words: readonly string[]) => SENDERS.some(([program, files]) => !(program.test('git') && words.some(isWild)) && invocations(command, program).some(args => takesNames(files(args))))
  const takenListers = taken.length > 0 && (statements.flat().some(archivesNames) || isHandedOn()) ? taken : taken.filter(isSentOn)
  const opens = opener()
  const opensNames = (stage: readonly string[]) => {
    const run = stage.findIndex(word => /^(xargs|parallel)$/.test(nameOf(word)))

    return run >= 0
      ? opens(stage.slice(run))
      : archivesNames(stage) || PIPE_READER.test(nameOf(stage[0])) || (stage.some(word => NAME_READER.test(nameOf(word)) || /^(%|foreach-object|foreach|\$_)$/i.test(word)) && isHandedOn())
  }
  // What find -exec runs, up to its + or \;. One longer than is read is taken to print the file.
  const opensFound = (words: readonly string[], at: number) => {
    const after = words.slice(at + 1, at + 65)
    const end = after.findIndex(word => /^[+\u0006]$/.test(word))

    return (end < 0 && after.length === 64) || opens(end < 0 ? after : after.slice(0, end))
  }
  const openedIn = (stages: readonly (readonly string[])[]) => {
    let last: number | undefined

    return (at: number) => {
      last ??= stages.map(opensNames).lastIndexOf(true)

      return last > at || (stages[at] ?? []).some((word, i, words) => /^-(exec|ok)(dir)?$/.test(word) && opensFound(words, i))
    }
  }
  let hasArchiver: boolean | undefined
  const isArchivedOn = () => (hasArchiver ??= statements.flat().some(archivesNames))
  const walkers = [
    ...[...statementsOf(grouped), ...(piped.length > 0 ? statementsOf(grouped.replace(/\|\s*[({]/g, '| ')) : [])].flatMap(stages => listersOf(stages, openedIn(stages))),
    ...[
      // $(find . -type f | wc -l) is a number, not names.
      ...substitutedIn(grouped).filter(stages => !stages.some(stage => /^(xargs )?(-\S+ )*wc( |$)/.test(stage.join(' ')))),
      ...[...grouped.matchAll(/(?:<|T|--files-from=?)\s*<\(([^()]*)/g)].flatMap(([, body = '']) => statementsOf(body)),
    ].flatMap(stages => listersOf(stages, () => isHandedOn() || isArchivedOn())),
  ]
  // A search from above the home folder: gci -Recurse C:\ | sls x.
  const listedSearches = [...listers, ...takenListers]
    .filter(
      ([program, ...args]) =>
        /^(find|fd|fdfind|rg)$/.test(nameOf(program)) || args.some(arg => (/^-[a-zA-Z]+$/.test(arg) && arg.includes('R')) || arg === '--recursive' || /^(-r|-recurse|\/s)$/i.test(arg)),
    )
    .map(words => words.slice(1))
  // gci | sls x and gci -Recurse | gc read the folder they list, recursive or not; -Name hands on names, not files.
  const listedWalk = ([, ...args]: readonly string[]): Walk => {
    const named = args.filter((arg, i) => !arg.startsWith('-') && !/^-(inc|ex|filt|de|at)\w*$/i.test(args[i - 1] ?? ''))
    // Without -Recurse a file named (gci README.md | gc) is no folder to list.
    const isWalk = args.some(arg => /^-(r(e(c(u(r(se?)?)?)?)?)?|de\w*)(:\S*)?$/i.test(arg))
    const folders = named.length === 0 ? ['.'] : isWalk ? named : named.map(asFolder)

    return [folders, leftOutBy(globsOf(args, /^-(inc|filt)\w*([=:]|$)/i, true), excludesOf(args, /^-ex\w*([=:]|$)/i, true), true)]
  }
  const listsFolder = ([program, ...args]: readonly string[]) => /^(gci|get-childitem|dir|ls)$/.test(nameOf(program)) && !args.some(arg => /^-name$/i.test(arg))
  const walks: Walk[] = [
    // find . -type f | xargs cat, git ls-files -o | xargs cat: every file of the folder but the ones a filter leaves out.
    ...walkers.flatMap(walksOf),
    ...fds.filter(({ isPrinted }) => isPrinted).flatMap(({ args }) => fdWalks(args)),
    ...listers.filter(listsFolder).map(listedWalk),
    ...takenListers
      .filter(listsFolder)
      .map(listedWalk)
      .map(([folders, isLeftOut]): Walk => [folders.map(word => (word.startsWith(MAYBE) ? word : MAYBE + word)), isLeftOut]),
  ]
  // f=.env; cat $f and for f in .env*; do cat "$f": the reader is handed the file through a variable.
  const bound = [...readers, redirectedOf(command)].some(args => args.some(arg => /\$\{?\w/.test(arg)))
    ? [
        ...[...command.matchAll(/(?:^|[\s;({])\$?\w+\s*=\s*([^\s;|&)]+)|\b(?:for|foreach)\s*(?:\(\s*)?\$?\w+\s+in\s+([^;)\n]+)/gi)].flatMap(([, value, list]) =>
          (value ?? list ?? '').split(/\s+/),
        ),
        // f="C:/Users/John Smith/.env", whole.
        ...[...command.matchAll(/(?<![\w-])\w+\s*=\s*("[^"\n]*"|'[^'\n]*')/g)].map(([, value = '']) => value),
      ]
    : []
  // sftp x <<< 'put .env', lftp -c 'open x; put .env': their commands may stand anywhere in the text, printf's \n between them.
  const transferred =
    invocations(command, bin('sftp|lftp|ftp|tftp')).length > 0
      ? [...command.matchAll(/(?:(?<![\w-])|(?<=\\n))(?:m?put|reput|send)[ \t]+([^\n;|&<>]*)/gi)].map(([, files = '']) => [...files.split(/\s+/), ...files.split(/\s+|\\n/)].filter(word => !word.startsWith('-')))
      : []
  const sends = [...SENDERS.flatMap(([program, files]) => invocations(command, program).map(files)), ...transferred]
  const stored = STORES.map(([program, copy, cat, object]) => ({ calls: invocations(command, program), copy, cat, object }))
  const repoFiles = invocations(command, bin('gh')).flatMap(ghContents)
  // irm -Form @{ f = Get-Item .env } uploads the item.
  const formed = invocations(command, bin('Invoke-WebRequest|iwr|Invoke-RestMethod|irm')).some(args => args.some(arg => /^-fo(rm?)?(:|$)/i.test(arg)))
    ? // [IO.FileInfo]'.env' as a value uploads the file too: with -Form every word of the command is read.
      command.split(/[\s;|&()<>`,[\]"'{}=@]+/).filter(word => word !== '' && !word.startsWith('-'))
    : []
  // echo "TOKEN=$TOKEN" >> .env, one statement, writes it where the guard still covers it.
  // Only a line whose whole output goes to the file: no pipe (tee /dev/stderr), no >&2, nothing written to the screen (Write-Host).
  // A program that writes to another stream (Write-Warning, curl -v, console.error) still shows it, and a > in a comment, in quotes or
  // escaped sends nothing.
  const appended =
    statements.length === 1 && !/>&|\|/.test(command.replace(QUOTED, ' ')) && !HOST_WRITER.test(command) && !WRITES_ELSEWHERE.test(command) && !XTRACE.test(command) && !statements.flat().some(stage => isTraced(unwrapped(stage))) && isSentToFile(command)
      ? [...command.matchAll(/(?<![2-9&])>>?\s*([^\s|;&<>]+)/g)].map(([, file = '']) => file)
      : []

  return {
    searches,
    readers,
    braces,
    copies: [...copies, ...(copies.length > 0 ? braces.map(braced) : [])],
    codeReads,
    diffs,
    grepped: [...grepped, ...unignored, ...archived, ...folderCopies],
    ordered,
    // git ls-files and rg --files print the names their own patterns match.
    listers: listers.filter(([program]) => !/^(git|rg)$/.test(nameOf(program))),
    takenListers: [...listers.filter(([program]) => /^(git|rg)$/.test(nameOf(program))), ...takenListers],
    listedSearches,
    walks,
    bound,
    sends,
    downloads: [
      ...NAMED_DOWNLOADS.flatMap(([program, named]) => invocations(command, program).map(named))
        .filter(([from]) => from !== undefined && from !== '')
        .map(([from = '', to = '-']) => [from, inFolder(from, to)]),
      ...stored.flatMap(({ calls, copy, object }) => calls.filter(args => says(args, copy)).flatMap(args => downloaded(args, object))),
    ],
    objects: [
      ...stored.flatMap(({ calls, cat, object }) => calls.filter(args => says(args, cat)).flatMap(args => args.filter(arg => object.test(arg)).flatMap(arg => [arg, objectName(arg)]))),
      ...repoFiles,
      // for f in .env a.ts; do gh api repos/a/b/contents/$f; done
      ...(repoFiles.some(file => file.includes('$')) ? [...command.matchAll(/(?<![\w-])for\s+(\w+)\s+in\s+([^;\n]{1,2000})/g)] : []).flatMap(([, name = '', words = '']) => {
        const held = new RegExp(String.raw`\$(?:\{${name}\}|${name}(?!\w))`, 'g')

        return repoFiles.filter(file => file.search(held) >= 0).flatMap(file => words.split(/\s+/).filter(word => /^[\w./-]+$/.test(word)).map(word => file.replace(held, word)))
      }),
    ],
    awsCalls: invocations(command, bin('aws')),
    isAwkSending: invocations(command, AWKS).some(args => args.some(arg => AWK_NETWORK.test(joinedStrings(arg)))),
    folderSends: folderSends(command),
    folders: [
      // git add -f stages what .gitignore keeps out: the folders it names, or the whole tree (-A, or no path).
      ...invocations(command, bin('git'))
        .filter(args => says(args, / (add|stage) /) && args.some(arg => /^(-[a-zA-Z]*f[a-zA-Z]*|--force)$/.test(arg)))
        .flatMap(args => {
          const named = args
            .slice(args.findIndex(arg => /^(add|stage)$/.test(arg)) + 1)
            .filter(arg => !arg.startsWith('-'))
            .flatMap(arg => pathspec(arg).slice(-1))
            .map(arg => arg || '.')

          // -u (--update) with no path stages only what is tracked; -A takes in the rest.
          const isTrackedOnly = args.some(arg => /^(-[a-zA-Z]*u[a-zA-Z]*|--update)$/.test(arg)) && !args.some(arg => /^(-[a-zA-Z]*A[a-zA-Z]*|--all)$/.test(arg))

          return named.length > 0 ? named.map(asFolder) : isTrackedOnly ? [] : ['.']
        }),
    ],
    formed,
    appended,
  }
}
// Only PowerShell's own lone strings are dropped: one inside a quoted run is text handed on, often a script bash runs
// (bash -c with a line that is only a quoted program name).
// The quote scan above is bash's reading, not PowerShell's: a # comment, a ` or \ escape, a here-string, a $( or ${ inside a
// string, or a curly quote can put it out of step (# it"s before bash -c "...'env'..."), so none of those may be present. Nor may
// a program that runs text as a script, in case another misreading is missed.
const UNALIGNED =
  /[#`\\‘-„]|@["']|\$[({]|(?<![\w-])(bash|sh|zsh|dash|ksh|fish|wsl|pwsh|powershell|cmd|ssh|iex|invoke-expression|invoke-command|icm|start-process|saps|start)(\.exe)?(?![\w-])/i
const dropLoneStrings = (command: string) => {
  const starts = new Set([...command.matchAll(QUOTED)].map(({ index }) => index))

  return command.replace(LONE_STRING, (lone: string, before: string, blank: string, _quote: string, at: number) =>
    starts.has(at + before.length + blank.length) ? before + blank : lone,
  )
}
// gc @('env:A','env:B'), gc ('env:A') and 'env:A' | gi read those paths, as gc 'env:A','env:B' does: each is written so.
const ENV_WORDS = String.raw`(["'][^"'\n]{0,200}["'](?:[ \t]*,[ \t]*["'][^"'\n]{0,200}["']){0,15})`
const ITEM_READER = '(gc|get-content|gi|get-item|gci|get-childitem|dir|ls|cat|type)'
const IN_BRACKETS = new RegExp(String.raw`(?<![\w-])${ITEM_READER}([ \t]+(?:-\w+[ \t]+)?)@?\([ \t]*${ENV_WORDS}[ \t]*\)`, 'gi')
const PIPED_WORDS = new RegExp(String.raw`(?:@?\([ \t]*)?${ENV_WORDS}[ \t]*(?:\)[ \t]*)?\|[ \t]*${ITEM_READER}(?![\w-])`, 'gi')
// '.env' | % { gc $_ }: the block is read once for each string, as that string's own command.
const PIPED_BLOCK = new RegExp(String.raw`(?:@?\([ \t]*)?${ENV_WORDS}[ \t]*(?:\)[ \t]*)?\|[ \t]*(?:%|foreach(?:-object)?)[ \t]*(?:-process[ \t]*)?\{([^{}]{0,400})\}`, 'gi')
// A quoted script whose output is shown (eval 'cat<.env', bash -c '...' 2>&1 | tail): after any other construct a pipe or > may take it.
const SHOWN_SCRIPT =
  /^(?:[^'"(){}<>|]{0,200}(?:;|&&|\n)\s{0,9})?(?:eval|[\w./]{0,40}sh(?:\s{1,9}-\w{1,20}){0,4}\s{1,9}-\w{0,9}c)\s{1,9}'(?:[^']|'\\''){1,4000}'\s{0,9}(?:2>(?:&1|\s{0,9}\/dev\/null)\s{0,9})?(?:$|;|&&|\|\||\n|\|\s{0,9}(?:cat|head|tail|tee|e?grep)(?![\w-]))/
// A number or date made of the item, where a statement or a bracket starts ([int]$_, not gc [int]$_): the string alone is read.
const CAST_ITEM = /((?:^|[{;(\n])[ \t]{0,9}(?:\$\w{1,64}[ \t]{0,9}=[ \t]{0,9})?)(?:\[(?:u?int(?:16|32|64)?|long|s?byte|double|decimal|float|single|char|string|bool|datetime|timespan|version|guid|uri|regex)\]){1,4}(?=\$(?:_|psitem)(?!\w))/gi
const filledFor = (words: string, body: string) =>
  [...new Set(words.match(/"[^"\n]*"|'[^'\n]*'/g) ?? [])]
    // Inside a longer word or string ("src/$_") it is written without its quotes.
    .map(word => body.replace(CAST_ITEM, '$1').replace(/(?<![^\s({=,])\$(?:_|psitem)(?![\w./\\])/gi, () => word).replace(/\$(?:_|psitem)(?!\w)/gi, () => word.slice(1, -1)))
    .join('; ')
// The same strings piped on, lines broken after a comma, a bracket or the pipe: '.env' | ? { Test-Path $_ } | % { if (1) { gc $_ } }.
const PIPED_STRINGS = new RegExp(String.raw`(?:@?\(\s*)?${ENV_WORDS.replaceAll('[ \\t]*', String.raw`\s*`)}\s*(?:\)[ \t]*)?\|(?!\|)`, 'g')
const PIPED_FILTER = /^(\s*)(?:\?|where(?:-object)?)\s*(?:-filterscript\s*)?\{[^{}]{0,400}\}\s*\|/i
// Where a pipeline ends: a ; or a line's end outside its braces, brackets and strings, but not a line's end after a |.
// shortcut: only its first 4,000 characters are read.
const pipelineEnd = (command: string, from: number) => {
  const last = Math.min(command.length, from + 4000)
  let depth = 0
  let quote = ''
  let before = '|'

  for (let i = from; i < last; i++) {
    const at = command[i] ?? ''

    if (quote !== '') {
      quote = at === quote ? '' : quote
    } else if (at === '"' || at === "'") {
      quote = at
    } else if (at === '{' || at === '(') {
      depth++
    } else if ((at === '}' || at === ')') && --depth < 0) {
      return i
    } else if (depth === 0 && (at === ';' || (at === '\n' && before !== '|'))) {
      return i
    }

    // Compared, not matched: this runs for every character after each piped string.
    before = at <= ' ' ? before : at
  }

  return last
}
const blocksRun = (written: string) => {
  // The innermost blocks first: their $_ is their own string.
  const command = written.replace(PIPED_BLOCK, (_, words: string, body: string) => filledFor(words, body))
  let read = ''
  let from = 0
  // Past the last $_ no block uses its item: a long chain of piped strings is not scanned to its end from each one.
  const last = [...command.matchAll(/\$(?:_|psitem)(?!\w)/gi)].at(-1)?.index ?? -1

  PIPED_STRINGS.lastIndex = 0

  for (let match = last < 0 ? null : PIPED_STRINGS.exec(command); match !== null && match.index < last; match = PIPED_STRINGS.exec(command)) {
    const start = match.index + match[0].length
    const end = pipelineEnd(command, start)
    let rest = command.slice(start, end)

    if (/\$(?:_|psitem)(?!\w)/i.test(rest)) {
      // A filter passes the strings on: '.env' | ? { Test-Path $_ } | gc.
      for (let next = rest.replace(PIPED_FILTER, '$1'); next !== rest; next = rest.replace(PIPED_FILTER, '$1')) {
        rest = next
      }

      read += `${command.slice(from, start)}${rest}; ${filledFor(match[1] ?? '', rest)}`
      from = end
      PIPED_STRINGS.lastIndex = end
    }
  }

  return read + command.slice(from)
}
// The other ways to hand strings to a block, written as the pipe that is read above: '.env'.ForEach({ gc $_ }), ,'.env' | ..., and
// '.env' -split ',' | .... A filter passes its strings on, so it is left out, and so are the braces of an if.
// shortcut: a block of more than 400 characters, or five levels deep, is read as written only.
const WRAPS_BLOCK = /(?<![\w-])(?:(?:if|elseif|while|switch)\s{0,9}\([^(){}]{0,200}\)|else|try|finally|do)\s{0,9}\{([^{}]{0,400})\}/gi
const WHERE_CALL = /\.where\(\s{0,9}\{[^{}]{0,400}\}[^(){}|;\n]{0,40}\)/gi
const EACH_CALL = /\.foreach\(\s{0,9}(\{[^{}]{0,400}\})\s{0,9}\)/gi
const WHERE_STAGE = /\|\s{0,9}(?:\?|where(?:-object)?)(?:\s{0,9}(?:-filterscript\s{1,9})?\{[^{}]{0,400}\}|\s{1,9}[^|;\n{}]{1,200}?)\s{0,9}(?=\|(?!\|))/gi
const SPLIT_STRING = /(["'])([^"'\n]{1,200})\1\s{0,9}-[ci]?split\s{1,9}(["'])([^"'\n]{1,20})\3/gi
const LONE_COMMA = /(^|[;({|\n=]\s{0,9}),(?=\s{0,9}["'])/g
const itemsRun = (written: string) => {
  let text = written

  for (let i = 0; i < 5 && /["']/.test(text) && /\||\.foreach\(/i.test(text); i++) {
    const next = text
      .replace(WRAPS_BLOCK, ' $1 ;')
      .replace(WHERE_CALL, '')
      .replace(EACH_CALL, ' | % $1')
      .replace(WHERE_STAGE, '')
      .replace(SPLIT_STRING, (_, quote: string, words: string, _other: string, by: string) => words.split(by.replace(/^\\/, '')).map(word => `${quote}${word}${quote}`).join(','))
      .replace(LONE_COMMA, '$1')

    if (next === text) {
      break
    }
    text = next
  }

  return text
}
const envLists = (command: string, tool: string) =>
  (tool === 'PowerShell' || tool === TERMINAL) && /["']env:/i.test(command) ? command.replace(IN_BRACKETS, '$1$2$3').replace(PIPED_WORDS, '$2 $1') : command
const NAMED_DUMP = /(?:^|[\s;&|({])\$?(\w+)[ \t]*=[ \t]*["']?(env|printenv|export|declare|typeset|set)["']?(?=[\s;&|)]|$)/g
// .NET's ProcessStartInfo holds a copy of the environment: read whole, not one set or read by name.
const STARTS_WITH_ENV =
  /(?:startinfo\b[^\n]{0,200}?\.environment|(?:\)|\$\w+)(?:\.\w+){0,4}\.environmentvariables)(?![\w:]|\s*(?:\[|\.(?:add|set|remove|contains|item|tryget)))/i
// git commit -m 'fix (add|set) x': the message of a commit is text, where the line runs nothing that could take it for a command.
const COMMIT_ONLY = /^\s*git(?:[ \t]+-C[ \t]+[\w./:-]+)?[ \t]+commit(?:[ \t]+-[aqsn]+)*[ \t]+(?:-a?m)[ \t]+(?:'[^'\u2018-\u201b]*'|"[^"$\x60\\\u201c-\u201e]*")\s*$/
const TAKES_NO_TEXT = /^(?:cd|echo|ls|cat|head|tail|wc|pwd|true|sleep)$/
// Git options that write a file or name a program to run, as short as git takes them: --output, --upload-pack, --receive-pack, --exec;
// and an address that is a program, ext::sh.
const GIT_HANDS_ON = /^--(?:o(?:u|=|$)|up|rec|e(?:x|=|$))|^ext::/
const textAt = ({ words }: Call, i: number) => (words[i]?.values?.length === 1 && !words[i]!.isGlob && !words[i]!.isLoose ? words[i]!.values![0]! : undefined)
const verbOf = (call: Call) => textAt(call, textAt(call, 0) === '-C' ? 2 : 0) ?? ''
// Whether nothing on the line can run a text of it: git log --format=%B > .git/hooks/post-commit is a hook the next commit runs.
const takesNoText = (calls: readonly Call[] | undefined) =>
  calls?.every(
    call =>
      call.writes.length === 0 &&
      (TAKES_NO_TEXT.test(call.name) ||
        (call.name === 'git' &&
          /^(?:add|commit|status|log|diff|push|fetch)$/.test(verbOf(call)) &&
          call.words.every(({ values, isGlob }) => values !== undefined && !values.some(value => GIT_HANDS_ON.test(value) || (isGlob && value.includes('{')))))),
  ) === true
const withoutMessage = (line: string, tool: string): string => {
  if (!/(?<![\w-])commit(?![\w-])/.test(line)) return line
  if (COMMIT_ONLY.test(line)) return 'git commit'

  const calls = tool === 'Bash' && !/\$_|\$\{_/.test(line) ? plainCalls(line) : undefined

  if (calls === undefined || !takesNoText(calls)) return line

  return calls
    .filter(call => call.name === 'git' && verbOf(call) === 'commit')
    .flatMap(call => call.words.flatMap((_, i) => (/^-a?m$/.test(textAt(call, i - 1) ?? '') ? [textAt(call, i) ?? ''] : [])))
    // Written once, in the quotes it stands in: the same text elsewhere is another word.
    .reduce((all, text) => [`'${text}'`, `"${text}"`].reduce((one, quoted) => (/\s/.test(text) && line.split(text).length === 2 ? one.replace(quoted, () => 'x') : one), all), line)
}
// Every environment variable printed: env, printenv, gci env:, os.environ.
const DUMPS = new Map<string, boolean>()
const dumpsAll = (written: string, tool: string) =>
  memo(DUMPS, `${tool}\n${written}`, () => {
    const command = envLists(withoutMessage(written, tool), tool)
    // PowerShell prints a string that stands alone as a statement: if ($env:TOKEN) { "set" }, switch labels ("env" { 1 }) and
    // Write-Host "done"; "set" start no program. Only where nothing could take that output and run it: no pipe, &, dot-source,
    // redirection, assignment or parentheses but an if's or switch's own (`"env" | iex`, `& "env"`, `$x = if (1) { "env" }`,
    // `ssh host (f)`).
    const text =
      tool === 'PowerShell' && !UNALIGNED.test(command) && !CAPTURES.test(command.replace(QUOTED, quoted => (isEscape(quoted) ? quoted : ' '))) ? dropLoneStrings(command) : command
    const statements = [...statementsOf(text), ...cutStatementsOf(text)]

    const isDumped = (stages: readonly (readonly string[])[], programs: (stage: readonly string[]) => readonly (readonly string[])[]) =>
      stages.some((stage, i) => (programs(stage).some(dumpsEnv) && !NAMES_ONLY.test((stages[i + 1] ?? []).join(' '))) || programs(stage).some(words => dumpsAmongMore(words, stages[i + 1] ?? [])))
    // a=env; $a runs env.
    const named = new Map([...command.matchAll(NAMED_DUMP)].map(([, name = '', program = '']) => [`$${name}`, program]))

    return (
      statements.some(stages => isDumped(stages, programsOf)) ||
      (named.size > 0 &&
        statementsOf(command.replace(/\$\{(\w+)\}/g, '$$$1')).some(stages =>
          isDumped(stages, ([program = '', ...args]) => (named.has(program) ? [[named.get(program) ?? '', ...args]] : [])),
        )) ||
      /GetEnvironmentVariables|Win32_Environment|wmic(\.exe)?\s+environment/i.test(command) ||
      STARTS_WITH_ENV.test(command) ||
      // With env: the current location (cd env:), a bare listing lists every variable.
      (ENV_LOCATION.test(command) &&
        invocations(command, bin('gci|get-childitem|dir|ls')).some(args => args.every(arg => arg.startsWith('-') || /^[.*]$/.test(arg)))) ||
      (HIVE_LOCATION.test(command) &&
        (invocations(command, bin('gp|get-itemproperty|gi|get-item|gci|get-childitem|dir|ls')).some(args => args.some(arg => isEnvKey(`hkcu:/${arg}`))) ||
          invocations(command, bin('gci|get-childitem|dir|ls')).some(args => args.every(arg => arg.startsWith('-') || /^[.*]$/.test(arg))))) ||
      invocations(command, bin('node|nodejs|deno|bun|tsx|ts-node')).some(args => beforeScript(args).some(arg => BUN_ENV.test(arg))) ||
      invocations(command, bin('gh')).some(args => ghFilters(args).some(DUMPS_IN_FILTER.test)) ||
      ENV_CODE.some(([program, dumps]) => invocations(command, program).some(args => args.some(arg => dumps.test(/env/i.test(arg) ? namedIndexes(processText(arg)) : arg))))
    )
  })
const decryptsInput = (args: readonly string[]) => {
  const files = args.slice(args.indexOf('decrypt') + 1).filter((arg, i, all) => (arg === '-' || arg === DYNAMIC || !arg.startsWith('-')) && !/^--(vault-id|vault-pass(word)?-file|output|encrypt-vault-id)$/.test(all[i - 1] ?? ''))

  return says(args, / decrypt /) && !args.some(arg => /^(-h|--help|--output(=.*)?)$/.test(arg)) && (files.length === 0 || files.includes('-'))
}
// view prints the decrypted file, decrypt one sent to stdout. decrypt with no file, or -, prints what it is fed; one that xargs or
// find runs is handed its file.
const printsVault = (command: string) => {
  const calls = invocations(command, bin('ansible-vault'))
  const isHanded = (words: readonly string[]) => /^(xargs|parallel|find)$/.test(nameOf(words[0])) && words.some(word => nameOf(word) === 'ansible-vault')

  return (
    calls.some(args => says(args, / view /) || (says(args, / decrypt /) && outputsOf(args, /^--output$/, /^--output=/).some(isStdout))) ||
    (calls.some(decryptsInput) &&
      calls.filter(decryptsInput).length >
        statementsOf(command)
          .flat()
          .filter(isHanded)
          .flatMap(words => invocations(words.join(' '), bin('ansible-vault')).filter(decryptsInput)).length)
  )
}
const SAVED_CREDENTIAL = /import-clixml|get-storedcredential|passwordvault|convertto-securestring(?![^|;\n]{0,300}\s-a)/i
// Its password as text. One handed on as an object ($web.Credentials = $c.GetNetworkCredential()) prints nothing.
const CREDENTIAL_TEXT =
  /networkcredential[^;\n]{0,300}?\)\s*\.\s*password\b|getnetworkcredential\(\s*\)[\s)}]*\||(?:%|foreach-object|foreach)\s+(?:-m\w*\s+)?["']?getnetworkcredential["']?\s*\||securestringtobstr|ptrtostring|convertfrom-securestring[^|;\n]{0,200}\s-a|get-storedcredential[^|;\n]{0,200}\s-asc|\.retrieve(?:password)?\s*\(/i
// $p = $c.GetNetworkCredential(); $p | select -Expand Password: a variable that holds one, piped on or handed to a formatter.
const HOLDS_LOGIN = /\$(\w+)\s*=[^;\n]{0,300}?getnetworkcredential/gi
const LOGIN_SHOWN = /\$(\w+)\s*\|(?!\s*out-null)|(?<![\w-])(?:convertto-\w+|format-\w+|f[tlw]|select(?:-object)?)\s[^;|\n]{0,300}?\$(\w+)(?![\w.])/gi
const showsLogin = (command: string) => {
  const held = new Set([...command.matchAll(HOLDS_LOGIN)].map(([, name = '']) => name.toLowerCase()))

  return held.size > 0 && [...command.matchAll(LOGIN_SHOWN)].some(([, piped, given]) => held.has((piped ?? given ?? '').toLowerCase()))
}
// export BW_SESSION=$(bw unlock --raw), first on the line: the key is captured, and nothing else may name the variable or trace the line.
const CAPTURED_UNLOCK =
  /^\s*(?:(?:set[ \t]+-[eu]*(?:o[ \t]+pipefail)?|cd[ \t]+[\w./~-]+)[ \t]*(?:;|&&|\n)\s*){0,3}(?:(?:export\s+)?BW_SESSION=|\$env:BW_SESSION\s*=\s*)(?:"\$\(\s*bw\s+unlock((?:\s+--(?:raw|password(?:env|file)\s+[\w./~-]+)){1,3})\s*\)"|\$?\(\s*bw\s+unlock((?:\s+--(?:raw|password(?:env|file)\s+[\w./~-]+)){1,3})\s*\))(?=\s*(?:$|;|&&|\n))/i
const uncaptured = (command: string) => {
  const rest = command.replace(CAPTURED_UNLOCK, ' ').replace(/^(\s*(?:(?:;|&&)\s*)?)export[ \t]+BW_SESSION[ \t]*(?=$|[;\n]|&&)/, '$1')

  return /BW_SESSION/i.test(rest) || XTRACE.test(command) || PS_TRACE.test(command) ? command : rest
}
// A call that prints a stored credential: aws sts get-session-token, gh auth token, az keyvault secret show.
// eval "$(direnv export bash)", first on the line, and direnv export pwsh | iex load the variables and print none.
const LOADS_DIRENV =
  /^(\s*(?:cd[ \t]+[\w./~-]+[ \t]*(?:;|&&|\n)\s*)?)eval[ \t]+"\$\([ \t]*direnv[ \t]+export[ \t]+(?:bash|zsh)[ \t]*\)"(?=[ \t]*(?:$|[;&|\n]))|^\s*direnv[ \t]+export[ \t]+pwsh[ \t]*(?:\|[ \t]*Out-String[ \t]*)?\|[ \t]*(?:iex|Invoke-Expression)(?=[ \t]*(?:$|[;\n]))/i
const PRINTED = new Map<string, boolean>()
const printsStored = (command: string) =>
  memo(PRINTED, command, () => {
    // aws --debug logs the token it fetches to stderr: that pipe is no login.
    const printable = uncaptured(command)
      .replace(PIPED_LOGIN, login => (/(?<![\w-])--debug(?![\w-])/.test(login) ? login : ' '))
      .replace(LOADS_DIRENV, (_, before = '') => `${before} `)
    // aws-vault and op are wrappers to the shared parser, which hands back only the program they run: their own calls are read
    // from the statements.
    const stages = statementsOf(printable).flat()
    // pnpm wrangler auth token and yarn dlx x run the package's program; pnpm run x is a script of the project's.
    const packaged = stages
      .filter(([name, ...args]) => /^(pnpm|yarn)$/.test(nameOf(name)) && !args.includes('run'))
      .map(words => words.slice(1).filter((word, i, all) => !/^(-.*|exec|x|dlx)$/.test(word) || all.slice(0, i).some(one => !/^(-.*|exec|x|dlx)$/.test(one))))
    const runners = [...stages.filter(([name]) => RUNNER.test(nameOf(name))), ...packaged]

    return (
      statementsOf(printable).some(searchesHeader) ||
      PRINTERS.some(
        ([program, prints]) => invocations(printable, program).some(prints) || runners.some(([name = '', ...args]) => program.test(name) && prints(args)),
      ) ||
      invocations(printable, CODE_RUNNER).some(args => args.some(arg => SDK_CREDENTIALS.test(arg) || fetchesSecret(arg))) ||
      (SETS_EDITOR.test(printable) &&
        EDITS.some(([program, opens]) => invocations(printable, program).some(opens) || runners.some(([name = '', ...args]) => program.test(name) && opens(args)))) ||
      printsVault(printable) ||
      // python -m dotenv list|get is the dotenv CLI, python -m keyring get the keyring one; AWS Tools' Get-AWSCredential ... .GetCredentials() hands back the keys.
      invocations(printable, CODE_RUNNER).some(args => / -[a-zA-Z]*m (dotenv .*\b(list|get)|keyring(\.cli)? .*\bget)\b/.test(` ${args.join(' ')} `)) ||
      /get-awscredential[\s\S]*getcredentials\s*\(/i.test(printable) ||
      (/\bOP_FORMAT["']?\s*=\s*["']?json/i.test(printable) && statementsOf(printable).flat().some(stage => says(stage.slice(stage.findIndex(word => nameOf(word) === 'op')), /^ op(\.exe)? item get /))) ||
      // echo 'nonsensitive(var.db_password)' | terraform console
      (/\bnonsensitive\s*\(/.test(printable) && invocations(printable, bin('terraform|tofu|terragrunt')).some(args => says(args, / console /))) ||
      // (Get-Secret x).GetNetworkCredential().Password and a BSTR round trip turn the SecureString into text.
      (/get-(azkeyvault)?secret/i.test(command) && /networkcredential|securestringtobstr|ptrtostring|secretvaluetext/i.test(command)) ||
      // The same from a saved credential: Import-Clixml, the Credential Manager, a DPAPI string.
      (SAVED_CREDENTIAL.test(command) && (CREDENTIAL_TEXT.test(command) || showsLogin(command) || (/getnetworkcredential\(/i.test(command) && /\$\w+(?:\.password\b|\s*\|\s*(?:fl|format-list)\b)/i.test(command))))
    )
  })

// shortcut: a path is found only as written (whole, with ~ or a home variable, or as a wildcard); one built from pieces
// (Join-Path), read through a symlink, or by a script file that opens it, slips past.
const VAR_DENY = `this would put the value of a variable named for a credential ${WHERE} Hand it to the program that needs it ("$NAME" as its argument, or piped to its --with-token or --password-stdin) instead of printing it.`
// A credential file both folders hold.
const diffed = (words: readonly string[], world: World) => {
  const [names = [], others = []] = words.map(word => {
    const dir = resolve(word, world)

    world.maybe.set(dir, world.cased.get(dir) ?? dir)

    return (world.files?.get(dir) ?? []).map(name => `${dir}/${name.toLowerCase()}`)
  })

  return names.find(path => others.some(other => other.slice(other.lastIndexOf('/')) === path.slice(path.lastIndexOf('/'))) && isSecretFile(path, world))
}
// find portal -type f ! -name '*.tfvars': the names it leaves out are not ones it finds. Only in this one form, where a ! can be no other
// option's value (-fprintf /dev/null ! -name .env) and nothing turns a name back into one that is found.
// A path is compared with the whole one, ./.env: only a pattern that starts with * is taken to leave its name out.
const LEFT_OUT = String.raw`\0(?:!|-not)\0-i?(?:name\0|path\0\*)[^\0]*`
// With no -type f it also prints the folder itself, which a second find or a grep -r goes back into.
const LEAVES_OUT = new RegExp(String.raw`^(?=[\s\S]*\0-type\0f(?:\0|$))(?:\0[\w./~:][\w./~:-]*)*(?:\0-type\0f|\0-maxdepth\0\d+|\0(?:!|-not)\0-i?(?:name|path)\0[^\0]+)*(?:\0-print0?)?$`)
const withoutLeftOut = (words: readonly string[]) => {
  const text = words.map(word => `\0${word}`).join('')

  return LEAVES_OUT.test(text) ? text.replace(new RegExp(LEFT_OUT, 'g'), '').split('\0').slice(1) : words
}
// Whether nothing on the line could put another file in the folder first, or make another name of one that is found.
const LISTS_AND_READS = /^(?:find|cd|xargs|read|done|echo|cat|head|tail|wc|nl|ls|sort|uniq|[ef]?grep|rg)$/
// -name '"x"' looks for a name with quotes in it, which the words here no longer have.
const QUOTES_IN_NAME = /\s-i?(?:name|path)\s+(?!(?:'[^'"]*'|"[^'"]*"|[^\s'"|;&]+)(?:[\s|;&]|$))/
const onlyListsAndReads = (command: string) =>
  !QUOTES_IN_NAME.test(command) &&
  !/[`({]/.test(command) &&
  !command.replace(QUOTED, "'x'").replace(/2>(?:\/dev\/null|&1)(?![^\s;&|])/g, '').includes('>') &&
  statementsOf(command.replace(QUOTED, part => (isEscape(part) ? part : "'x'")))
    .flat()
    .every(([program, ...args]) => {
      const name = nameOf(program)
      const run = name === 'xargs' ? args.find(arg => !/^(?:-|\d+$)/.test(arg)) : name

      return LISTS_AND_READS.test(name) && LISTS_AND_READS.test(nameOf(run)) && (name === 'find' || !args.some(arg => /^(?:-[a-zA-Z]*[oc]|--(?:only|bytes))/.test(arg)))
    })
// A command made only of searches, plain listings and filters runs nothing of the text it quotes: patterns, sed scripts, what echo prints.
// An allow list of the whole line: its output goes to no other program or file, and outside single quotes nothing is filled in. $_ after
// a grep, $(grep ...) and . ./saved ran such a text, so no program is listed that could.
const searchOnly = (isPowerShell: boolean) => {
  // Windows PowerShell hands on a " or a last \ inside a word as it is, which the program may read as the word's end.
  const own = isPowerShell ? '"' : ''
  const single = isPowerShell ? String.raw`'(?:[^'"\n\r]*[^'"\n\r\\])?'` : String.raw`'[^'\n\r]*'`
  const double = String.raw`"(?:[^"$!\x60\\\n\r]|\\[^"$!\x60\n\r])*"`
  const text = `(?:${single}|${double})${isPowerShell ? '' : '+'}`
  const word = String.raw`[\w./:*?[\]~=,%+^${isPowerShell ? '\\\\' : ''}-]+`
  const plain = `(?!-)${word}`
  const words = (...kinds: string[]) => String.raw`(?:[ \t]+(?:${kinds.join('|')}|2>(?:/dev/null|&1))(?![^ \t\n;&|]))*`
  const flags =
    '(?:include|exclude(?:-dir)?|(?:no-)?(?:heading|line-number|ignore|messages|filename|index)|ignore-case|hidden|glob|type|colou?r|count|files-with(?:out)?-match(?:es)?|only-matching|max-(?:count|columns|depth)|(?:after-|before-)?context|(?:fixed|extended|perl|word)-(?:strings|regexp)|recursive|with-filename|cached|untracked|sort|multiline|invert-match|text|pcre2)'
  const git = String.raw`git(?:[ \t]+-C[ \t]+${plain})?[ \t]+`
  // No -O (git grep's pager), no --pre and no -f, which reads patterns from a file. A quoted word may not start as an option, even after
  // -e: in -e -e '-Ox' the second -e is the pattern.
  const grep = `(?:[ef]?grep|rg|${git}grep)${words('--', '-[a-eg-zA-NP-Z0-9]+', `--${flags}(?:=(?:${plain}|${text}))?`, `(?!['"]*-)${text}`, plain)}`
  // Only p, d and an s with no flag that runs or writes.
  const script = (quote: string, char: string) => {
    // To some seds a / in [ ] is part of the pattern: no set may hold one.
    const regex = String.raw`/(?:${char}|\[(?!\^?\])(?:\[:\w+:\]|[^\][/\\'"$!\x60\n\r])+\])*`
    const at = String.raw`(?:\d+|\$|${regex}/)`
    const one = String.raw`(?:${at}(?:,${at})?)?(?:[pd]|s${regex}${regex}/[gpI\d]*)`

    return String.raw`${quote}${one}(?:;[ \t]*${one})*${quote}`
  }
  const scripts = [String.raw`\d+(?:,\d+)?p`, script("'", String.raw`[^/[\\'\n\r${own}]|\\[^'\n\r${own}]`), script('"', String.raw`[^/[\\"$!\x60\n\r]`)]
  const sed = String.raw`sed(?:[ \t]+-[nEr]+)*[ \t]+(?:-e[ \t]+)?(?:${scripts.join('|')})(?![^ \t\n;&|])${words(plain)}`
  const filter = `(?:${grep}|${sed}|(?:head|tail|wc|sort|uniq|cut)${words(String.raw`-[a-np-zA-NP-Z\d][a-np-zA-NP-Z\d,.:-]*`, String.raw`\d[\d,-]*`)})`
  const lister = `(?:cat|head|tail|wc|ls|cmp|${git}(?:log|status|diff|show|branch|ls-files))${words(word)}`
  const folder = String.raw`(?:[a-zA-Z]:)?[\w ./-]+`
  const line = String.raw`(?:cd[ \t]+(?:${plain}|'${folder}'|"${folder}")|echo${words(word, text)}|(?:${filter}|${lister})(?:[ \t]*\|[ \t]*${filter})*)`

  return new RegExp(String.raw`^[ \t\n]*${line}(?:[ \t]*(?:;|&&|\|\||\n)[ \t\n]*${line})*[ \t\n]*(?:;[ \t\n]*)?$`)
}
const QUIET_LINE = searchOnly(false)
const PS_QUIET_LINE = searchOnly(true)
// Such a command with its quoted words blanked, or as it is. In PowerShell a curly quote ends a string too, and after
// --% a | or && in quotes ends the call.
const quieted = (command: string, tool: string) =>
  /["']/.test(command) && (tool === 'PowerShell' ? !/[\u2018-\u201f]|--%/.test(command) && PS_QUIET_LINE.test(command) : /^(Bash|Monitor|mcp__workspace__bash)$/.test(tool) && QUIET_LINE.test(command))
    ? command.replace(QUOTED, part => (isEscape(part) ? part : "'x'"))
    : command
/** Why the command would put a secret into the conversation, or undefined. quiet: the command as quieted() reads it. */
const finding = (command: string, world: World, tool = 'Bash', isFilesOnly = false, quiet = command): string | undefined => {
  const parts = memo(PARTS, command, () => readParts(command))
  const { codeReads, braces: quietBraces } = quiet === command ? parts : memo(PARTS, quiet, () => readParts(quiet))
  // rg -uug '*.{tfvars,x}': rg writes a quoted list out itself.
  const braces = /(?<![\w-])(?:rg|git)(?![\w-])/i.test(command) ? parts.braces : quietBraces
  // After a cd, a search that names no folder searches the folder moved to: cd ~ && rg aws_secret.
  const searches = parts.searches.map(named => (world.moved && named.every(arg => arg.startsWith('-')) ? [...named, '.'] : named))
  const readers = [...(world.moved ? searches : []), ...parts.readers]
  const read =
    readers.map(args => secretIn(args, world)).find(Boolean) ??
    parts.copies.map(args => copiedOut(args, world)).find(Boolean) ??
    // A bucket's folders are not listed: an object is judged by its name, as in a folder that is not known.
    parts.downloads.map(args => copiedOut(args, { ...world, cwd: NOWHERE })).find(Boolean) ??
    secretIn(parts.objects, { ...world, cwd: NOWHERE }) ??
    secretIn(redirectedOf(command), world) ??
    secretIn(codeReads, world) ??
    (readers.length > 0 ? secretIn(braces, world) : undefined) ??
    parts.grepped.map(([named, includes, excludes]) => heldIn(named, world, leftOutBy(includes, excludes))).find(Boolean) ??
    parts.ordered
      .map(([named, isLeftOut]) => heldIn(named, world, isLeftOut))
      .find(Boolean) ??
    // PowerShell's own diff compares the two names, not the files.
    (tool === 'PowerShell' ? undefined : parts.diffs.map(words => diffed(words, world)).find(Boolean))

  if (read !== undefined) {
    return fileDeny(read)
  }

  const isFiltered = /\s(?:!|-not)\s/.test(command) && onlyListsAndReads(command)
  // printf '.env\n' writes .env.
  const listed = ([program, ...words]: readonly string[], from: World) =>
    secretIn(
      nameOf(program) === 'printf' ? words.flatMap(word => [word, ...word.split(/\\[n0]/)]) : nameOf(program) === 'find' ? (isFiltered ? withoutLeftOut(words) : words).flatMap(unescaped) : words,
      from,
    )
  const listing = parts.takenListers.length > 0 ? { ...world, isListing: true } : world
  const fed = parts.listers.map(words => listed(words, world)).find(Boolean) ?? parts.takenListers.map(words => listed(words, listing)).find(Boolean)
  const searched =
    searches.map(named => aboveHome(named, world)).find(Boolean) ?? (readers.length > 0 ? parts.listedSearches.map(words => aboveHome(words, world)).find(Boolean) : undefined)

  if (searched !== undefined) {
    return searchDeny(searched)
  }

  const walked = readers.length > 0 ? parts.walks.map(([named, isLeftOut]) => heldIn(named, world, isLeftOut, true)).find(Boolean) : undefined

  if (walked !== undefined) {
    return fileDeny(walked)
  }

  const handed = (fed !== undefined && readers.length > 0 ? fed : undefined) ?? secretIn(parts.bound, world)

  if (handed !== undefined) {
    return fileDeny(handed, 'this hands a program that prints it')
  }

  const sent =
    parts.sends.map(files => secretIn(files, world)).find(Boolean) ??
    parts.awsCalls.map(args => uploaded(args, world)).find(Boolean) ??
    parts.folderSends.map(([named, isLeftOut]) => heldIn(named, world, isLeftOut)).find(Boolean) ??
    heldIn(parts.folders, world) ??
    secretIn(parts.formed, world)

  if (sent !== undefined || parts.isAwkSending) {
    return sendDeny(sent ?? 'what awk reads')
  }

  if (isFilesOnly) {
    return undefined
  }

  if (dumpsAll(quiet, tool)) {
    return `this would put every environment variable, tokens and keys among them, ${WHERE} Read one variable by name (printenv NAME, $env:NAME), or list the names only: compgen -e, or gci env: | select Name.`
  }

  // Every target must be a credential file: echo $X >> .env > /dev/tty prints it.
  if ((parts.appended.length === 0 || parts.appended.some(file => secretIn([file], world) === undefined)) && printsSecretVar(command, tool)) {
    return VAR_DENY
  }

  // A search for a stored header (.git/config's) is known by its pattern.
  return printsStored(quiet) || (quiet !== command && statementsOf(command).some(searchesHeader)) ? `this would put a stored credential ${WHERE} A program that needs the credential reads it itself; if you need the value, ask the user.` : undefined
}

// SECRET_READ_ALLOW: a glob with no folder matches the name anywhere; one with folders matches the end of the path.
// A repo's own .claude/settings.json can set it (its env block reaches the process environment $.env reads), so a glob that
// opens .env anywhere or more than one kind of credential file (*, **, *.*, .env*, ~/**, C:/**) is dropped, and so is one with
// a wildcard in a folder name (app*/.env, test/**/x.key), which no fixed list of paths can try: name the files.
const TOO_BROAD = ['.env', '.env.production', 'id_rsa', 'prod.tfvars', 'credentials', 'server.key', 'cert.pem', '.ssh/id_ed25519', '.aws/credentials']
const worldOf = (cwd: string, home: string, allowed = ''): World => ({
  cwd,
  home,
  globs: new Map(),
  plain: new Map(),
  asked: new Map(),
  maybe: new Map(),
  cased: new Map([[norm(cwd), norm(cwd, false)]]),
  allow: allowed
    .split(',')
    .map(glob => norm(glob.trim().replace(HOME_VAR, home)))
    .filter(glob => glob !== '' && !isWild(glob.slice(0, glob.lastIndexOf('/') + 1)))
    .map(glob => new RegExp(`(^|/)${globSource(glob)}$`))
    .filter(glob => {
      const opened = ['x', norm(home), norm(cwd)].flatMap(dir => TOO_BROAD.map(name => `${dir}/${name}`)).filter(path => glob.test(path))

      return new Set(opened.map(path => path.slice(path.lastIndexOf('/') + 1))).size <= 1 && !opened.some(path => /\/\.env[^/]*$/.test(path))
    }),
})

// A quoted heredoc handed to cat, tee or git commit/tag is text it writes, not commands: cat > notes.md <<'EOF'. Only when it is
// the whole command: a plain opening line (no $, \, #, open quote, operator or other <) and nothing after the end line. The rest
// of heredocs, unquoted ones included, are read as written.
const PLAIN_WORDS = String.raw`(?:[ \t]+(?:\d?>>?[ \t]*)?(?:[^\s$\\#|&;()<>\x60'"]|'[^'\n]*'|"[^"\n$\x60\\]*")+)*`
const DATA_HEREDOC = new RegExp(
  String.raw`^(?:cat|tee|git(?:[ \t]+(?:-(?:C[ \t]+|c[ \t]+(?:user\.\w+|commit\.gpgsign)=)[^\s$\\#|&;()<>\x60'"]+|--[\w-]+))*[ \t]+(?:commit|tag))${PLAIN_WORDS}[ \t]*<<(-?)[ \t]*(?:'(\w+)'|"(\w+)"|\\(\w+))${PLAIN_WORDS}[ \t]*\n`,
)
// Any other -c may name a program git hands the message to (core.editor), and -e or -t has an editor open it.
const isEdited = (opening: string) =>
  opening.startsWith('git') &&
  (opening.match(/(?:[^\s"']|"[^"]*"|'[^']*')+/g) ?? [])
    .map(word => word.replace(/["']/g, ''))
    .some((word, i, words) => /^(commit|tag)$/.test(words.slice(0, i).find(one => /^(commit|tag)$/.test(one)) ?? '') && /^--(e|te)|^-[^-F]*[et]/.test(word))
const withoutText = (command: string) => {
  const [opening = '', dash, ...tags] = DATA_HEREDOC.exec(command) ?? []
  const tag = tags.find(Boolean)
  const lines = command.slice(opening.length).split('\n')
  // The body ends at the first line that is the tag (<<- strips tabs only).
  const body = lines.map(line => (dash ? line.replace(/^\t+/, '') : line))
  const end = body.indexOf(tag ?? '')
  // A line that is the tag but for spaces or control characters (EOF\r ends it in Cygwin's bash) may end it elsewhere: give up.
  const isUnclear = command.includes('\r') || body.slice(0, end + 1).some(line => line !== tag && line.replace(/^[\s\x00-\x1f]+|(?<![\s\x00-\x1f])[\s\x00-\x1f]+$/g, '') === tag)

  // Written to a device (> /dev/stdin, /proc/self/fd/0) it may reach something that reads it as commands.
  return tag !== undefined && end >= 0 && !isUnclear && lines.slice(end + 1).join('\n').trim() === '' && !/(dev|proc)\//.test(opening) && !isEdited(opening)
    ? `${opening}${lines[end]}`
    : command
}
// cat <<EOF with $GITHUB_TOKEN in its body prints it: the shell fills in a heredoc whose tag is not quoted. One written to a file, handed
// to a program that uses it, or inside $( ) is not printed.
const OPENS_HEREDOC = /(?<!<)<<(?!<)(-?)[ \t]*((?:[^\s;&|()<>'"\\\x60]|\\[\s\S]|'[^']*'|"[^"]*")+)/g
const heredocPrintsSecret = (command: string) => {
  const open: { tag: string; dash: string; isPrinted: boolean }[] = []

  for (const line of /<</.test(command) ? command.split('\n') : []) {
    const [first] = open

    if (first !== undefined) {
      if ((first.dash ? line.replace(/^\t+/, '') : line).trimEnd() === first.tag) {
        open.shift()
      } else if (first.isPrinted && SECRET_VAR.test(line.replace(ALTERNATE, '$1').replace(/\\\$/g, ' '))) {
        return true
      }
      continue
    }

    // A << inside quotes or $(( )) opens none.
    const bare = line.replace(/(<<-?[ \t]*)?("(?:\\.|[^"\\])*"|'[^']*')/g, (all: string, opener?: string) => (opener ? all : '""')).replace(/\(\([^()]*\)\)/g, ' ')

    for (const { index, 0: opener, 1: dash = '', 2: tag = '' } of [...bare.matchAll(OPENS_HEREDOC)].slice(0, 8)) {
      const before = bare.slice(0, index)
      const [after = ''] = bare.slice(index + opener.length).split(/;|&&|\|\|/, 1)
      const own = before.split(/[;&|({]/).at(-1) ?? ''
      const [rest = '', ...next] = after.split('|')
      const isWritten = /(?<!>)>>?(?![>\s]*\/dev\/(?:stdout|stderr|tty|fd\/\d))/.test(
        [own + rest, ...next].join('|').replace(/\d>&\d|2>>?[ \t]*[^\s|]+/g, ' '),
      )
      const isShownBy = (stage: string) => statementsOf(stage).at(0)?.flatMap(programsOf).some(isShown) ?? false

      open.push({
        tag: tag.replace(/["'\\]/g, ''),
        dash,
        isPrinted: !/["'\\]/.test(tag) && !isWritten && !/\$\([^()]*$|\x60[^\x60]*$/.test(before) && [own, ...next].every(isShownBy),
      })
    }
  }

  return false
}
// A command's words and operators, quotes kept: a comment, a redirection, a run of plain or quoted text, an operator. { and } are
// words here, as they are to bash: only at a command's start are they its grouping.
const LEXEME = /#[^\n]*|\d*[<>]+&?|(?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"|'[^']*'|[^\s;&|()<>"'\\])+|&&|\|\|?&?|;;?|[&()\n]/g
const OPERATOR = /^(&&|\|\|?&?|;;?|[&()\n])$/
// bash's $'...' with its escapes decoded: $'\x70rintenv' is printenv.
const ANSI_C = /\$'((?:\\[\s\S]|[^'\\])*)'/g
const ESCAPE: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v' }
const ansiC = (body: string) =>
  // \x{22e} is a dot to bash, the last byte. The shared parser does not read that form, so it must keep making the guard throw, which denies.
  body.replace(/\\(x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|[0-7]{1,3}|c[\s\S]|[\s\S])/g, (_, code: string) =>
    /^[xuU]/.test(code)
      ? String.fromCodePoint(Math.min(parseInt(code.slice(1), 16), 0x10ffff))
      : /^[0-7]/.test(code)
        ? String.fromCharCode(parseInt(code, 8))
        : code.startsWith('c')
          ? String.fromCharCode(code.charCodeAt(1) & 31)
          : (ESCAPE[code] ?? code),
  )
const unquoted = (word: string) =>
  /["'\\]/.test(word)
    ? word
        .replace(ANSI_C, (_, body: string) => ansiC(body).replace(/'/g, ''))
        .replace(QUOTED, part => (isEscape(part) ? part : part.startsWith("'") ? part.slice(1, -1) : part.slice(1, -1).replace(/\\([\\"$`\n])/g, '$1')))
    : word
// A word's spellings once its first brace list is expanded: {printenv,} is printenv.
const braceSpellings = (word: string) => {
  const [list = '', items = ''] = /\{([^{}]*,[^{}]*)\}/.exec(word) ?? []

  return list === '' ? [] : items.split(',').map(item => word.replace(list, item))
}

// cat } .env hands cat both words: a { or } is bash's grouping only where a command starts. The shared parser ends a call at
// either, so the command is read again with each one that stands as an argument quoted.
const BEFORE_COMMAND = /^(!|\{|\}|if|then|else|elif|do|while|until|time)$/
const bracesQuoted = (command: string) => {
  let isStart = true
  let out = ''
  let from = 0

  for (const { 0: lexeme, index } of command.matchAll(LEXEME)) {
    if (!isStart && (lexeme === '{' || lexeme === '}')) {
      out += `${command.slice(from, index)}'${lexeme}'`
      from = index + 1
    }
    if (!lexeme.startsWith('#')) {
      isStart = OPERATOR.test(lexeme) || (isStart && BEFORE_COMMAND.test(lexeme))
    }
  }

  return out + command.slice(from)
}

// Inline code that runs what it is handed: awk 'BEGIN{system(ARGV[1])}' printenv, perl -e 'exec @ARGV' env, python3 -c
// '...os.system(sys.argv[1])' 'cat .env'. To the shell those words are data, so each word the code can reach is read as a command
// line of its own, as written and with its quotes taken off: every word of the call but the code (each alone, and those after the
// code as each run to the end), the words of the stages piped into the call and, when the code runs a command (a shell's always
// does), the code's strings and what follows each call that runs one. When it does, so are each NAME=value's value in the command
// (awk -v c=x, C=x python3 -c ..., export C=x) and, if a word handed to it is the shell's ($1, "$c"), each run of words in the
// command (set -- x, for c in x, read c <<< x). Code read from stdin (python3 - x, bash -s x, a here-string or a pipe) counts.
// A quoted command line that holds such a call (bash -c "awk ... x") is read the same way.
// shortcut: only text that reaches the code as written is read: a value the shell builds from pieces ($(...), $A$B), a file of
// commands (awk '{system($0)}' cmds.txt), a command the code builds from pieces ('print'+'env', chr()) and a script file
// (python3 run.py x) are not followed.
const CODE_PROGRAM =
  /^(i?python[\w.]*|py|pypy[\w.]*|node(js)?|bun|tsx|ts-node|deno|perl|ruby|php|lua(jit)?|r|rscript|osascript|expect|tclsh|wish|julia|elixir|groovy|guile|racket|(ba|z|da|k|mk|a|c|tc)?sh|fish|nu|xonsh|pwsh|powershell|awk|gawk|mawk|nawk)$/
const SHELL_CODE = /^((ba|z|da|k|mk|a|c|tc)?sh|fish|nu|xonsh|pwsh|powershell)$/
// The option that hands each program its code, with the code glued on or (nothing captured) as the next word: python -c, perl -ne,
// node -p, php -r, deno eval; -e or -c for the rest. awk's code is its first operand, unless -f or -e names it.
const CODE_FLAG: readonly (readonly [RegExp, RegExp])[] = [
  [/^(i?python[\w.]*|py|pypy[\w.]*|(ba|z|da|k|mk|a|c|tc)?sh|fish|nu|xonsh)$/, /^-[a-zA-Z]*c([\s\S]*)$/],
  [/^(node(js)?|bun|tsx|ts-node)$/, /^(?:-[a-zA-Z]*[ep]|--(?:eval|print)=?)([\s\S]*)$/],
  [/^(perl|ruby)$/, /^-[a-zA-Z0-9]*[eE]([\s\S]*)$/],
  [/^php$/, /^-[rRBE]([\s\S]*)$/],
  [/^(pwsh|powershell)$/, /^-(?:c|co\w*|e\w*)()$/i],
  [/^deno$/, /^eval()$/],
  [/./, /^-[a-zA-Z0-9]*[ec]([\s\S]*)$/],
]
// Code read from stdin: python3 -, perl -, bash -s.
const STDIN_CODE = /^(-|-s|--)$/
const AWK = /^(awk|gawk|mawk|nawk)$/
const AWK_VALUED = /^(-[Fvfeil]|--(field-separator|assign|file|source|include|load|exec))$/
const AWK_SOURCE = /^(-[fe]|--(file|source|exec))(=|$)|^-[fe]./
// Code that runs a command, or builds a call by name: its strings, and what follows each such call, are read as command lines.
// A letter may not stand before the name (os.posix_spawnp, create_subprocess_shell).
const RUNS_SOURCE = String.raw`(?<![a-z])(?:system|exec\w*|spawn\w*|popen\w*|fork|passthru|shell_exec|proc_open|subprocess|check_output|getoutput|child_process|command|readpipe|eval|getline|execute|getattr|__import__|qx|run|do\s+shell\s+script|invoke-expression|iex|start-process)(?![a-z])|\x60|\|\s*["']|["']\s*\||%x`
const RUNS = new RegExp(RUNS_SOURCE, 'i')
const RUN_TEXT = new RegExp(String.raw`(?:${RUNS_SOURCE})[\s(\[{'"\x60]*(?<after>[^;\n)\]}'"\x60]*)`, 'gi')
const STRING = /"((?:\\[\s\S]|[^"\\])*)"|'((?:\\[\s\S]|[^'\\])*)'|`([^`]*)`|\b(?:qx|%x)\s*[({[<]([^)}\]>]*)/g
// Lua's long strings, [[...]] and [=[...]=]: each close is looked up once per level, so unclosed openers cost one pass, not
// one pass each (a regex scans to the end for every one).
const longStrings = (text: string) => {
  const found: string[] = []
  const unclosed = new Set<string>()
  const opener = /\[(=*)\[/g

  for (let match = opener.exec(text); match; match = opener.exec(text)) {
    const level = match[1] ?? ''

    if (unclosed.has(level)) {
      continue
    }
    const start = match.index + match[0].length
    const end = text.indexOf(`]${level}]`, start)

    if (end < 0) {
      unclosed.add(level)
      continue
    }
    found.push(text.slice(start, end))
    opener.lastIndex = end + level.length + 2
  }

  return found
}
const BASH_KEYWORD = /^(for|in|do|done|if|then|else|elif|fi|while|until|case|esac|select|function|time|!|\{|\})$/
const MAX_HANDED = 1024
const HANDED_UNREAD = `this hands inline code more words, or more levels of quoting, than can be read, and the code may run any of them as a command that puts a secret ${WHERE} Run the command the code would run directly.`
const valuesOf = (word: string) => [...word.matchAll(/=/g)].map(({ index }) => word.slice(index + 1))
// Past this many words a list's runs are not built (their text grows with the square): the command is denied unread.
const MAX_RUN = 128
class TooMany extends Error {}
const runsTo = (words: readonly string[]) => {
  if (words.length > MAX_RUN) {
    throw new TooMany()
  }

  return words.map((_, i) => words.slice(i).join(' '))
}

type Stage = { raw: string[]; fed: string[] }
// Programs that run their arguments as a command line, or a command with them; shells and code programs are read as code.
const ARG_RUNNER =
  /^(eval|ssh|sshpass|su|runuser|watch|script|tmux|screen|wsl|sudo|doas|gsudo|run0|xargs|parallel|nohup|timeout|nice|env|time|exec|command|builtin|busybox|setsid|stdbuf|unbuffer|chroot|flock|docker|podman|nerdctl|kubectl|oc|start-process|saps|invoke-expression|iex|invoke-command|icm|cmd|wt|sg|nix-shell|watchexec|entr|runas|psexec(64)?|start-job|sajb|start-threadjob|x-terminal-emulator|xterm|uxterm|urxvt|gnome-terminal|konsole|xfce4-terminal|mate-terminal|lxterminal|terminator|tilix|alacritty|kitty|wezterm|foot|st)$/
// Programs that run a quoted command line only with a flag: nix develop -c, npm exec -c, npx -c, vagrant ssh -c, gcloud compute
// ssh --command, git -c alias.x='!...'.
const ARG_RUNNER_WITH: [program: RegExp, flag: RegExp][] = [
  [/^nix$/, /^(-c|--command)$/],
  [/^(npm|npx|pnpm|yarn)$/, /^(-c|--call|exec|dlx)$/],
  [/^(vagrant|gcloud)$/, /^(-c|--command)(=|$)/],
  [/^git$/, /^(alias\.[^=]*=|!)/i],
]
// What git runs with sh: an alias that starts with ! (and the words handed to it), and the command of bisect run, submodule foreach and
// rebase -x.
const gitRuns = (words: readonly string[]) => {
  const at = words.findIndex(word => nameOf(word) === 'git')
  const args = at < 0 ? [] : words.slice(at + 1)
  const isRebase = args.includes('rebase')

  return args.flatMap((arg, i) => {
    // Its few words after it: a long line of aliases is read once.
    const after = args.slice(i + 1, i + 33)
    const alias = /^alias\.[^=]*=\s*!([\s\S]*)$/i.exec(arg)?.[1] ?? (/^alias\.[^=]*$/i.test(args[i - 1] ?? '') && arg.startsWith('!') ? arg.slice(1) : undefined)

    return alias !== undefined
      ? [alias, `${alias} ${after.join(' ')}`]
      : (arg === 'run' && args[i - 1] === 'bisect') || (arg === 'foreach' && args.slice(Math.max(i - 3, 0), i).includes('submodule'))
        ? [after.slice(Math.max(after.findIndex(word => !word.startsWith('-')), 0)).join(' ')]
        : // -ix is -i -x.
          isRebase && /^(-[a-zA-Z]*x|--ex(ec?)?)$/.test(arg)
          ? after.slice(0, 1)
          : isRebase && /^(-[a-zA-Z]*x|--ex(ec?)?=)./.test(arg)
            ? [arg.replace(/^(-[a-zA-Z]*?x|--ex(ec?)?=)/, '')]
            : []
  })
}
// PowerShell's script blocks made from a string: [scriptblock]::Create("..."), [powershell]::Create().AddScript("...").
const SCRIPT_BLOCK = /\[(scriptblock|powershell)\]::create|\.addscript\s*\(/i
/** The command lines inline code in the command may run, or undefined when there are too many to read. */
const handedToCode = (command: string): string[] | undefined => {
  try {
    return codeLines(command)
  } catch (error) {
    if (error instanceof TooMany) {
      return undefined
    }
    throw error
  }
}
// python3 - <<'EOF' with os.system('cat .env') in its body runs what python3 -c "os.system('cat .env')" does: the command lines its
// code holds. So does cat <<'EOF' | python3, and PowerShell's @'...'@ | python -.
// shortcut: a string handed to no call this sees (built by a lookup or a decoder) is read alone, up to MOST_FED of them.
const FED_PROGRAM =
  /(?<![\w.-])(i?python[\d.]*|py|pypy[\d.]*|uv|node|nodejs|bun|deno|tsx|ts-node|ruby|irb|perl|php|lua(?:jit)?[\d.]*|osascript|rscript|tclsh[\d.]*|wish|expect|julia|elixir|groovy|[gmn]?awk(?=[^\n]{0,200}?\s-f\s{0,9}(?:-|\/dev\/stdin)(?:\s|$)))(?:\.exe)?(?![\w/-])/i
const HEREDOC_OPEN = /(?<!<)<<(?!<)-?[ \t]*(?:"([^"\n]{1,64})"|'([^'\n]{1,64})'|\\?([^\s;|&<>()"'\x60\\]{1,64}))/g
// Each body that a program of FED_PROGRAM reads as code, with the program's name.
const bodiesFed = (command: string): [program: string, body: string][] => {
  const found: [string, string][] = []
  let from = 0

  for (const { 0: { length }, 1: double, 2: single, 3: bare, index } of command.includes('<<') ? command.matchAll(HEREDOC_OPEN) : []) {
    const lineEnd = command.indexOf('\n', index + length)

    // An opener inside a body already read is text, and a line is asked for its program once.
    if (index < from || lineEnd < 0) {
      continue
    }

    const [, program] = FED_PROGRAM.exec(command.slice(command.lastIndexOf('\n', index) + 1, lineEnd)) ?? []

    if (program === undefined) {
      from = lineEnd
      continue
    }

    const tag = double ?? single ?? bare ?? ''
    const lines = command.slice(lineEnd + 1).split('\n')
    const last = lines.findIndex(line => line.trim() === tag || (line.trim().startsWith(tag) && !/^\w/.test(line.trim().slice(tag.length))))
    const body = lines.slice(0, last < 0 ? undefined : last).join('\n')

    found.push([program, body])
    from = lineEnd + 1 + body.length
  }

  // The bodies of @'...'@, and the command without them.
  const texts: string[] = []
  const closes = { "'": command.lastIndexOf("\n'@"), '"': command.lastIndexOf('\n"@') }
  let rest = ''
  let at = 0

  for (const { 0: { length }, 1: quote = '', index } of command.matchAll(/@(["'])[ \t]*\r?(?=\n)/g)) {
    const start = index + length

    if (index >= at && start <= closes[quote as '"' | "'"]) {
      const end = command.indexOf(`\n${quote}@`, start)

      texts.push(command.slice(start + 1, Math.max(start + 1, end)))
      rest += command.slice(at, index)
      at = end + 3
    }
  }

  const [, reader] = texts.length > 0 ? (FED_PROGRAM.exec(rest + command.slice(at)) ?? []) : []

  return reader === undefined ? found : [...found, ...texts.map((body): [string, string] => [reader, body])]
}
const CODE_TEXT = /"""([\s\S]*?)"""|'''([\s\S]*?)'''|"((?:\\[\s\S]|[^"\\\n])*)"|'((?:\\[\s\S]|[^'\\\n])*)'|\x60([^\x60]*)\x60|(?:\bqx|%x)\s*[^\w\s]([^)}\]>|/!\n]*)/g
const RUN_CALL = /(?<![\w$])(?:system2?|exec\w*|spawn\w*|popen\w*|posix_spawn\w*|passthru|shell_exec|proc_open|check_(?:output|call)|get(?:status)?output|create_subprocess_\w+|subprocess|child_process|command|execute|eval|readpipe|open3|shell\s+script|qx)(?!\w)|\$?\x60|%x|\|\s*["']|["']\s*\|/i
// Names too common to mean a command unless the code loads what runs one.
const RUNNER_CALL = new RegExp(String.raw`${RUN_CALL.source}|(?<![\w$])(?:run|call|sh|shell|cmd|fork|pipeline|capture\w*)(?!\w)`, 'gi')
const LOOKED_UP = /^(?:system|popen\d?|exec\w*|spawn\w*|check_output|shell_exec|passthru|subprocess)$/i
const LOADS_RUNNER =/subprocess|child_process|execa|\bzx\b|shelljs|open3|\bBun\b|\bDeno\b|\bsh\b/
const LIKE_NODE = /^(?:node|nodejs|bun|deno|tsx|ts-node)$/i
// One word that is no command to fear, whoever runs it: a name or a path. env, set, export and printenv print the environment.
const ONE_WORD = /^\s*[\w./@:+=,%\\-]*\s*$/
const LISTS_ALL = /^\s*(?:[\w./\\:-]*[\\/])?(?:env|set|export|printenv|declare|typeset|gci|dir|ls|get-childitem|readonly|compgen)(?:\.exe)?\s*$/i
const MOST_FED = 64
const MOST_REGIONS = 256
const plainOf = (text: string) =>
  text.replace(/\\(?:x([\da-f]{2})|u([\da-f]{4})|([\s\S]))/gi, (_, hex?: string, wide?: string, one = '') => (hex ?? wide) !== undefined ? String.fromCharCode(Number.parseInt(hex ?? wide ?? '', 16)) : one === 'n' ? '\n' : one === 't' ? ' ' : one)
/** The command lines a program's code runs, or undefined when there are more than can be read. */
const linesRunBy = (program: string, body: string, depth = 0): string[] | undefined => {
  const texts = [...body.matchAll(CODE_TEXT)].map(({ 0: whole, index, 1: a, 2: b, 3: c, 4: d, 5: e, 6: f }) => ({ index, whole, text: plainOf(a ?? b ?? c ?? d ?? e ?? f ?? ''), isTick: e !== undefined || f !== undefined }))
  const isNode = LIKE_NODE.test(program)
  // The code with what its strings say blanked, each place kept.
  const code = body.replace(CODE_TEXT, whole => (whole.startsWith('\x60') && !isNode && !/^i?py/i.test(program) ? whole.replace(/[^\n\x60]/g, ' ') : `"${' '.repeat(Math.max(0, whole.length - 2))}"`))
  const isLoaded = LOADS_RUNNER.test(body)

  // getattr(os, 'system') names the call in a string.
  if (isNode ? !isLoaded : !RUN_CALL.test(code) && !texts.some(({ text }) => LOOKED_UP.test(text))) {
    return []
  }

  const handed = new Set<string>()
  const names = new Set<string>()
  let regions = 0
  // A call's arguments, or the rest of the statement: its strings alone, joined as words, and joined as one text.
  const take = (at: number, isValue = false) => {
    const from = at + (/^\s*/.exec(code.slice(at, at + 200))?.[0].length ?? 0)
    let open = 0
    let end = from

    for (; end < code.length && end < from + 4000; end++) {
      const char = code[end] ?? ''

      open += /[([{]/.test(char) ? 1 : /[)\]}]/.test(char) ? -1 : 0

      if (open < 0 || (open === 0 && /[\n;]/.test(char)) || (!isValue && open === 0 && char === ')')) {
        break
      }
    }

    const inside = texts.filter(({ index }) => index >= from - 1 && index < end).map(({ text }) => text)

    regions++
    inside.forEach(text => handed.add(text))
    inside.length > 1 && handed.add(inside.join(' ')) && handed.add(inside.join(''))

    for (const [name] of code.slice(from, end).matchAll(/(?<![\w.])[a-zA-Z_]\w{0,63}(?!\w|\s*\()/g)) {
      names.add(name)
    }

    return inside
  }

  // The regions grow with the calls, and each is short: past the bound the code is denied unread.
  for (const { 0: { length }, index } of code.matchAll(isLoaded ? RUNNER_CALL : new RegExp(RUN_CALL.source, 'gi'))) {
    // /a/.exec(text) and re.exec(text) match a pattern.
    if (isNode && /\/[a-z]*\.$|(?:^|\W)(?:re|rx|regex\w*|pattern\w*)\.$/i.test(code.slice(Math.max(0, index - 40), index))) {
      continue
    }

    take(index + (/["'|]/.test(code[index] ?? '') ? 0 : length))

    if (regions > MOST_REGIONS) {
      return undefined
    }
  }

  // What the names handed over may hold: c = 'cat .env', for c in [...], and what a function is called with where its body runs c.
  const seen = new Set<string>()

  for (let round = 0; round < 3; round++) {
    for (const name of [...names].filter(one => !seen.has(one)).slice(0, 32)) {
      seen.add(name)

      const sets = new RegExp(String.raw`(?<![\w.])${name}(?:\s*,\s*\w+)*\s*(?:\+?=(?![=>])|:=|<-|\bin\b|\bof\b)`, 'g')
      const takes = new RegExp(String.raw`(?:\b(?:def|function|sub|func)\s+(\w+)\s*\(?[^()\n]*|\b(\w+)\s*=\s*(?:async\s*)?(?:lambda\b[^:\n]*|(?:function\s*)?\(?[^()\n]*))\b${name}\b`, 'g')

      const parts: string[] = []

      for (const { 0: { length }, index } of code.matchAll(sets)) {
        // text = text.replace('get', 'set') makes no command.
        if (!/^\s*(?!shlex|list|tuple|str\b)[\w.]+\(/.test(code.slice(index + length, index + length + 100))) {
          parts.push(...take(index + length, true))
        }
        if (regions > MOST_REGIONS) {
          return undefined
        }
      }
      // c = 'cat '; c += '.env'
      parts.length > 1 && handed.add(parts.join(''))
      for (const [, named, assigned] of [...code.matchAll(takes)].slice(0, 8)) {
        for (const { 0: { length }, index } of code.matchAll(new RegExp(String.raw`(?<!\b(?:def|function|sub|func)\s+)(?<!\w)${named ?? assigned}\s*(?=\()`, 'g'))) {
          take(index + length)
          if (regions > MOST_REGIONS) {
            return undefined
          }
        }
      }
      if (regions > MOST_REGIONS) {
        return undefined
      }
    }
  }

  // Tcl's and expect's own form has no quotes: exec cat .env.
  const bare = /^(?:tclsh|wish|expect)/i.test(program) ? [...body.matchAll(/\b(?:exec|spawn)\s+((?:[^\n;\]\\]|\\[\s\S]){1,2000})/g)].map(([, line = '']) => line) : []
  const nested = depth > 1 ? [] : [...handed].filter(text => /\(/.test(text) && RUN_CALL.test(text)).map(text => linesRunBy(program, text, depth + 1))
  const mayRun = (text: string) => !ONE_WORD.test(text) || LISTS_ALL.test(text)
  const sure = [...new Set([...bare, ...handed, ...texts.filter(({ isTick }) => isTick && !isNode).map(({ text }) => text)])].filter(mayRun).map(text => text.replace(/^\s*\|\s*|\s*\|\s*$/g, ''))

  if (sure.length > MOST_FED || nested.includes(undefined)) {
    return undefined
  }

  return [...sure, ...nested.flatMap(lines => lines ?? []), ...texts.map(({ text }) => text).filter(text => !ONE_WORD.test(text) && !sure.includes(text)).slice(0, MOST_FED)]
}
const linesFed = (command: string): string[] | undefined => {
  const all = bodiesFed(command).map(([program, body]) => linesRunBy(program, body))

  return all.includes(undefined) ? undefined : [...new Set(all.flatMap(lines => lines ?? []))]
}
const codeLines = (command: string): string[] => {
  const pipelines: Stage[][] = [[{ raw: [], fed: [] }]]
  // Each quoted word, and its call.
  const quoted: [text: string, stage: Stage | undefined][] = []
  let isFed = false

  for (const [lexeme] of command.matchAll(LEXEME)) {
    const pipeline = pipelines[pipelines.length - 1] ?? []
    const stage = pipeline[pipeline.length - 1]

    if (/^\|&?$/.test(lexeme)) {
      pipeline.push({ raw: [], fed: [] })
    } else if (OPERATOR.test(lexeme)) {
      pipelines.push([{ raw: [], fed: [] }])
    } else if (!/^(#|\d*[<>])/.test(lexeme)) {
      stage?.raw.push(lexeme)
      if (isFed) {
        stage?.fed.push(unquoted(lexeme))
      }
      if (/["']/.test(lexeme)) {
        quoted.push([unquoted(lexeme), stage])
      }
    }
    isFed = /^\d*<<<$/.test(lexeme)
  }

  const lines: string[] = []
  const codes = new Set<string>()
  // The last statement with a call whose code runs a command, and with one handed a word the shell fills in: -1 if none.
  let runAt = -1
  let shellsAt = -1
  let upstreams = 0
  const namesAt: number[] = []

  pipelines.forEach((pipeline, statement) => {
    pipeline.forEach(({ raw, fed }, i) => {
      const words = raw.map(unquoted)
      // Only a code program reads what is piped to it: built for every stage, a long pipeline's grow with the square.
      const isCode = words.map(word => CODE_PROGRAM.test(nameOf(word)))
      const upstream = isCode.includes(true) ? pipeline.slice(0, i).map(stage => stage.raw.slice(1)) : []

      // So does one with a code program in each stage.
      upstreams += upstream.length
      if (upstreams > MAX_HANDED) {
        throw new TooMany()
      }

      lines.push(...gitRuns(words))

      // Each program word reads the words after it: past a few in one call (sh sh sh ...) the work would grow with the square.
      if (isCode.filter(Boolean).length > 16) {
        throw new TooMany()
      }

      // Every word that names a code program: the first may be an option's value (sudo -u sh python3 -c ...).
      words.forEach((word, at) => {
        if (!isCode[at]) {
          return
        }

        const name = nameOf(word)
        const args = words.slice(at + 1)
        const raws = raw.slice(at + 1)
        const flag = CODE_FLAG.find(([program]) => program.test(name))?.[1]
        // The first code word, as the next word or glued to its option, or the - that reads it from stdin. Every word after it is
        // data, options too. An option's value before it (python3 -W ignore -c) does not end the search.
        const code: number[] = []
        let last = -1

        for (let k = 0; k < args.length && last < 0; k++) {
          const arg = args[k] ?? ''

          if (AWK.test(name)) {
            if (/^(-e|--source)$/.test(arg)) {
              code.push(k + 1)
            } else if (/^(-e.|--source=)/.test(arg)) {
              code.push(k)
            } else if (!arg.startsWith('-') && !AWK_VALUED.test(args[k - 1] ?? '') && !args.slice(0, k).some(one => AWK_SOURCE.test(one))) {
              code.push(k)
            }
          } else if (STDIN_CODE.test(arg)) {
            last = k
          } else {
            const glued = flag?.exec(arg)?.[1]

            if (glued !== undefined) {
              code.push(glued === '' ? k + 1 : k)
            }
          }
          last = Math.max(last, ...code)
        }

        // No code given: it is read from stdin, unless a script file is named.
        const isStdin = code.length === 0 && (last >= 0 || !args.some(arg => !arg.startsWith('-')) || fed.length > 0)

        if (code.length === 0 && !isStdin && !(AWK.test(name) && args.some(one => AWK_SOURCE.test(one)))) {
          return
        }

        const texts = isStdin ? [...fed, ...upstream.map(stage => stage.map(unquoted).join(' '))] : code.map(k => args[k] ?? '')
        const isShell = SHELL_CODE.test(name)

        code.forEach(k => codes.add(args[k] ?? ''))
        // A shell's code is a command line itself; other code's strings and what follows a call that runs one are, when it runs one.
        // Each is read with the words after it too: system("cat " ARGV[1]) .env and sh -c 'cat "$1"' _ .env read .env.
        const strings = isShell
          ? texts
          : texts
              .filter(text => RUNS.test(text))
              .flatMap(text => [
                ...[...text.matchAll(STRING)].map(groups => groups[1] ?? groups[2] ?? groups[3] ?? groups[4] ?? ''),
                ...longStrings(text),
                ...[...text.matchAll(RUN_TEXT)].map(({ groups }) => groups?.after ?? ''),
              ])
        // Only code that runs a command has its arguments' runs, its input and what the shell set before it read: awk '{print $2}',
        // and a pipe into it, run nothing.
        const isRunning = isShell || texts.some(text => RUNS.test(text))
        const after = [args.slice(last + 1), raws.slice(last + 1)]
        const runs = isRunning ? after.flatMap(runsTo) : []

        if (isRunning) {
          runAt = statement
        }
        if (isRunning && after.flat().some(word => /\$/.test(word))) {
          shellsAt = statement
        }
        // A shell's code that names a value ("$c", "$1" in a function) reads it too, when a loop or a call can set it later.
        if (isShell && texts.some(text => /\$/.test(text))) {
          namesAt.push(statement)
        }
        lines.push(
          ...args.filter((_, k) => !code.includes(k)).flatMap(arg => [arg, ...braceSpellings(arg)]),
          ...raws.filter((_, k) => !code.includes(k)),
          ...runs,
          ...[...strings, strings.join(' ')].flatMap(text => [text, ...runs.map(run => `${text} ${run}`)]),
          ...(isRunning ? upstream.flatMap(stage => [...stage, ...runsTo(stage), ...stage.map(unquoted), ...runsTo(stage.map(unquoted))]) : []),
        )
      })
    })
  })

  // Code in a loop or function body runs again, with what statements after it set: done <<< x, f() { ...; }; C=x f, export C=x
  // later in the body. Its statements reach to the end of the outermost body, and a function's to each later call of it.
  const firsts = pipelines.map(pipeline => unquoted(pipeline[0]?.raw[0] ?? ''))
  const before: number[] = []
  const after: number[] = []
  let depth = 0

  pipelines.forEach((pipeline, s) => {
    before.push(depth)
    for (const word of pipeline.flatMap(({ raw }) => raw)) {
      depth += word === '{' ? 1 : word === '}' ? -1 : 0
    }
    // if opens once however many then and elif follow it; a loop opens at do.
    depth += /^(do|if)$/.test(firsts[s] ?? '') ? 1 : /^(done|fi)$/.test(firsts[s] ?? '') ? -1 : 0
    depth = Math.max(depth, 0)
    after.push(depth)
  })

  // The statements a value the code reads may be set in: those before it (from 0), or only its body's when isBodyOnly; a body's
  // to its end, and a function's to its later calls.
  const reach = (statement: number, end: number, isBodyOnly = false): number[] => {
    if ((before[statement] ?? 0) === 0 && (after[statement] ?? 0) === 0 && !/^(do|then|\{)$/.test(firsts[statement] ?? '')) {
      return isBodyOnly ? [] : Array.from({ length: end }, (_, s) => s)
    }

    let open = statement
    while (open > 0 && (before[open] ?? 0) > 0) {
      open--
    }
    let close = statement + 1
    while (close < pipelines.length - 1 && (after[close] ?? 0) > 0) {
      close++
    }
    // f() { or function f() {: the name ends the statement two before the {, and ( leaves one empty between.
    const header = firsts[open] === 'function' ? pipelines[open]?.[0]?.raw : pipelines[open - 2]?.[0]?.raw
    const name = unquoted((firsts[open] === 'function' ? header?.[1] : header?.[header.length - 1]) ?? '').replace(/\(\)$/, '')
    const isFunction = firsts[open] === 'function' || (firsts[open] === '{' && (pipelines[open - 1]?.[0]?.raw.length ?? 1) === 0 && name !== '')
    const calls = isFunction
      ? pipelines.flatMap((pipeline, s) => (s > close && pipeline.some(({ raw }) => raw.map(unquoted).includes(name)) ? [s] : []))
      : []

    const from = isBodyOnly ? open : 0

    return [...Array.from({ length: close + 1 - from }, (_, s) => from + s), ...calls]
  }
  const stagesOf = (statements: number[]) =>
    statements.flatMap(s => (pipelines[s] ?? []).map(({ raw }) => raw.map(unquoted).filter(word => !codes.has(word))))

  // Code that runs a command reads the environment and awk's -v too: NAME=value in its statement or one before it, but not in
  // code (awk -vc=x, export C=x), and PowerShell's $env:NAME = value.
  if (runAt >= 0) {
    const words = stagesOf(reach(runAt, runAt + 1)).flat()

    lines.push(...words.flatMap(valuesOf), ...words.filter((_, k) => words[k - 1] === '='))
  }
  // A word the shell fills in may hold any word of a statement before it: set -- x, for c in x, read c <<< x, printf -v c x.
  const shellSet = new Set([...(shellsAt >= 0 ? reach(shellsAt, shellsAt) : []), ...namesAt.flatMap(s => reach(s, s, true))])

  if (shellSet.size > 0) {
    // A lone wildcard is no program: for f in *.txt hands the code file names, read as files. A value with a space is a command.
    // Bash's * and ? take no dot file (without dotglob): a bare one that starts with them is left unread.
    const isGlob = (word: string) => isWild(word) && !/\s/.test(word)
    const words = stagesOf([...shellSet].sort((a, b) => a - b)).map(stage => stage.slice(1).filter(word => !BASH_KEYWORD.test(word)))

    lines.push(
      ...words.flatMap(stage => [
        ...stage.filter(word => !isGlob(word)),
        ...stage.filter(word => isGlob(word) && !/^[*?][^/]*$/.test(word)).map(word => `cat ${word}`),
        ...runsTo(stage.filter(word => !isGlob(word))),
      ]),
    )
  }

  // A quoted command line handed to a program that runs its arguments (eval, ssh, sudo, xargs, docker exec), when it holds a call
  // with inline code or a brace a call would end at. Text for other programs (git commit -m "...") is data.
  // Each call is checked once: a call with thousands of quoted words would otherwise be scanned once per word.
  const runsArgs = new Map<Stage | undefined, boolean>()
  const isScriptBlock = quoted.length > 0 && SCRIPT_BLOCK.test(command)
  // Any word of the call: its program may follow keywords, redirects, NAME=value and wrappers (ionice, unshare). A runner's
  // name as a plain word (git st) over-denies.
  const isRunsArgs = (stage: Stage | undefined) => {
    if (!runsArgs.has(stage)) {
      const words = stage?.raw.map(unquoted) ?? []
      const names = words.map(word => nameOf(word))

      runsArgs.set(
        stage,
        isScriptBlock ||
          names.some(name => ARG_RUNNER.test(name)) ||
          ARG_RUNNER_WITH.some(([program, flag]) => names.some(name => program.test(name)) && words.some(word => flag.test(word))),
      )
    }
    return runsArgs.get(stage)
  }

  lines.push(
    ...quoted
      // A git alias's command follows its name: alias.x='!cmd', and git config alias.x '!cmd'.
      .map(([text, stage]): [string, Stage | undefined] => [text.replace(/^(alias\.[^=\s]*=)?!/i, ''), stage])
      .filter(([text, stage]) => /\s/.test(text) && isRunsArgs(stage) && (codeLines(text).length > 0 || bracesQuoted(text) !== text))
      .map(([text]) => text),
  )

  return [...new Set(lines.map(line => line.trim()).filter(line => line !== '' && line !== command))]
}

// The terminal tool types into the user's own shell, which may not be bash and may run each line.
const TERMINAL = 'mcp__terminal__run_in_terminal'
// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell,
// and Cowork's mcp__workspace__bash is its Bash (Claude Code maps it with Bash on `command`).
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', TERMINAL, 'mcp__workspace__bash', 'mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// The built-in browser's preview_start runs the command its .claude/launch.json configuration names; a url alone runs
// nothing. A configuration that cannot be read throws, and the guard denies.
const PREVIEWS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
// shortcut: any other MCP tool that runs a command is not read; deny it by name in managed settings (permissions.deny) or add it here.

// The folders a cd, Set-Location, pushd or chdir in the command leads to: a name after it is read in each, since which
// one applies to which read is not followed. One that cannot be resolved (cd $DIR, cd "$(...)", cd -) is NOWHERE. A bare cd
// is the home folder to bash and PowerShell 7, and NOWHERE as well, as it was.
// env -C dir, sudo -D dir and pwsh -WorkingDirectory dir (or any prefix of it: -wo, -WorkingDir) move the program they run the
// same way.
// shortcut: git -C, make -C and Start-Process -WorkingDirectory are not followed; add them if one is seen in use.
const MOVER = bin('cd|chdir|pushd|Set-Location|sl|Push-Location')
const MOVES = /(?<![\w-])(cd|chdir|pushd|set-location|sl|push-location)(?![\w-])/i
const CHDIR =
  /(?<![\w-])(?:(?:env|sudo)(?:\.exe)?(?:[ \t]+-[\w-]+)*?[ \t]+(?:-[CD][ \t]*|--chdir[= \t][ \t]*)|(?:pwsh|powershell)(?:\.exe)?(?:[ \t]+-[\w-]+)*?[ \t]+-(?:wd|wo\w*)(?::|[ \t]+))(?<dir>"[^"]*"|'[^']*'|[^\s"';|&]+)/gi
const HOME_ANYWHERE = new RegExp(HOME_VAR.source.slice(1), 'gi')
const MAX_MOVES = 8
const worldsOf = (command: string, world: World): World[] => {
  // A folder as it was written: a disk that minds case has no folder of its name in lower case to list.
  const inFolder = (dir: string): World => ({ ...world, cwd: world.cased.get(dir) ?? dir })
  const moves = [
    ...invocations(command, MOVER),
    // A folder that cannot be resolved (env -C $DIR) is NOWHERE, as cd $DIR's is.
    ...[...command.matchAll(CHDIR)].map(({ groups: { dir = '' } = {} }) => [/[$\x60%(]/.test(dir.replace(/["']/g, '').replace(HOME_VAR, '')) ? DYNAMIC : dir]),
  ]

  if (moves.length === 0) {
    return [world]
  }

  const isLost =
    moves.length > MAX_MOVES ||
    moves.some(args => args.includes(DYNAMIC) || args.every(arg => arg.trim() === '')) ||
    command
      .replace(HOME_ANYWHERE, '')
      .split(/[\n;|&]/)
      .some(part => MOVES.test(part) && /[$\x60(%]|(^|\s)["']?(-|~\S+)["']?(\s|$)/.test(part))
  const targets = moves.slice(0, MAX_MOVES).map(args => (args.length === 0 ? ['~'] : args.slice(0, 4)))
  const dirs = new Set<string>()
  let from = [world.cwd]

  // cd ~ && cd .aws: each move is tried from where the ones before it led, in any order for three moves.
  for (let round = 0; round < Math.min(moves.length, 3); round++) {
    // Each folder once: the ways to one multiply with every round.
    from = [...new Set(from.flatMap(cwd => targets.flatMap(args => args.flatMap(arg => pathsOf(arg, inFolder(cwd))))))].filter(dir => !dirs.has(dir))
    from.slice(0, 2 * MAX_MOVES - dirs.size).forEach(dir => dirs.add(dir))
    if (dirs.size >= 2 * MAX_MOVES) {
      break
    }
  }

  // A longer chain is followed one move after the other. The parser hands the calls back last first; both orders are walked,
  // so that this holds whichever way it does.
  for (const chain of [[...targets].reverse(), targets]) {
    let at = [world.cwd]

    for (const args of chain) {
      const next = [...new Set(at.flatMap(cwd => args.flatMap(arg => pathsOf(arg, inFolder(cwd)))))].slice(0, 4)

      at = next.length > 0 ? next : at
      at.forEach(dir => dirs.add(dir))
    }
  }

  return [world, ...[...dirs, ...(isLost ? [NOWHERE] : [])].map(dir => ({ ...inFolder(dir), moved: true }))]
}

// The most folders one level of a path with a wildcard in its folders may lead to; past it the read stays denied.
const MAX_WALKED = 256

// zsh's (a|b), <1-9>, x# and ^x, and bash's @(a|b) under extglob, are wildcards the shared parser takes for operators: in the words
// of a program that opens files each is written as a *, and (:r), which cuts the name's last ending, cuts it. A quoted run is read
// as a command of its own (zsh -c '...'); one that is a word (a pattern, "report(1).pdf") stays as written. PowerShell's own ( is a call.
const OPENS_FILES = [READER, RG, GREP, PATTERN_FIRST, EDITOR, bin('cp|mv|ln|rsync|scp|gzip|bzip2|xz|zstd|split|curl|wget|tar|zip|openssl|sqlite3|vim?|nvim|source|xargs')]
const GLOB_WORDS = /\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"|'[^']*'|<\d*-\d*>|\((?:[^()\s;&<>\x60]|\([^()\s]*\))*\)|[\n;&|]|[#^]+|[\w.~/*?@+!:[\]{},%-]+/g
const [ANY_RUN, REPEAT, CUT, REST] = ['\u0001', '\u0002', '\u0003', '\u0004']
const zshGlobs = (text: string, isPowerShell: boolean, depth = 0): string => {
  let isReading = false
  // git diff ^main HEAD^: its words are revisions.
  let isGit = false
  const marked = text.replace(GLOB_WORDS, (word: string, at: number) => {
    const before = text[at - 1] ?? ' '
    const after = text[at + word.length] ?? ' '

    if (/^["']/.test(word)) {
      return !isReading && depth < 3 && /\s/.test(word) ? word[0] + zshGlobs(word.slice(1, -1), false, depth + 1) + word[0] : word
    }
    if (/^[\n;&|]$/.test(word)) {
      isReading = false
      isGit = false
    } else if (/^[\w.~/]/.test(word)) {
      isGit ||= !isReading && nameOf(word) === 'git'
      isReading ||= !isGit && /[\s"']/.test(after) && OPENS_FILES.some(program => program.test(word))
    } else if (isReading && !isPowerShell) {
      const isGlued = /[\w.~/*?@+!:\])"'-]/.test(before)

      if (word.startsWith('(') && word.length > 2 && (isGlued || (/\s/.test(before) && /[\w.]/.test(after) && word.includes('|')))) {
        return /^\([^()|]*:r/.test(word) ? CUT : ANY_RUN
      }
      if (/^<\d/.test(word) || word === '<->') {
        return isGlued ? ANY_RUN : word
      }
      if (/^[#^]/.test(word)) {
        return word.includes('^') ? (isGlued || /[\w.]/.test(after) ? REST : word) : isGlued ? REPEAT : word
      }
    }

    return word
  })

  return marked === text
    ? text
    : marked
        .replace(/\.[^./\s\u0001-\u0004]*\u0003/g, '')
        .replace(/\u0004[^\s/"';|&]*/g, '*')
        .replace(/[^\s/]?\u0002+/g, '*')
        .replace(/[@+!?*]?\u0001/g, '*')
        .replace(/\u0003/g, '*')
}
// The path a folder is listed by: the session's own as the host gave it, any other as written. On a disk that minds case a folder whose
// name differs from the session's by case only is another one.
const placeOf = (dir: string, written: string, cwd: string) => (dir === norm(cwd) && (!cwd.startsWith('/') || written === norm(cwd, false)) ? cwd : written)
// Lists a folder by every spelling the call has for it: on a disk that minds case Config and config are two folders, and one must not
// answer for the other. A spelling that names nothing there (scp -r docs/api host:Docs/Api) is passed over.
const MAX_SPELLINGS = 32
const allSpellings = ($: EngineInterface, world: World, list: (dir: string, written: string) => Promise<string[] | undefined>) => {
  // Each folder the call names or passes through, by its name in lower case.
  const found = new Map<string, Set<string>>()

  if (world.cwd.startsWith('/')) {
    // No system takes a path of more than 4096 characters.
    for (const path of [norm(world.cwd, false), ...(world.spelled ?? [])].filter(path => path.length <= 4096)) {
      for (let at = path.indexOf('/', 1); ; at = path.indexOf('/', at + 1)) {
        const one = at < 0 ? path : path.slice(0, at)

        found.set(one.toLowerCase(), (found.get(one.toLowerCase()) ?? new Set()).add(one))

        if (at < 0) break
      }
    }
  }

  // Whether the first part of the path that is missing is missing from a folder that can be listed.
  const isAbsent = async (path: string) => {
    for (let rest = path; rest.lastIndexOf('/') >= 0 && rest !== '/'; ) {
      const above = rest.slice(0, rest.lastIndexOf('/')) || '/'
      const names = await $.fs.list(above).catch(() => undefined)

      if (names !== undefined) {
        return !names.some(({ name }) => name === rest.slice(rest.lastIndexOf('/') + 1))
      }

      rest = above
    }

    return false
  }

  return async (dir: string, written: string): Promise<string[] | undefined> => {
    const spelled = new Set([written])

    for (const one of [written, ...(found.get(dir) ?? [])]) {
      for (let at = dir.length; at > 0; at = dir.lastIndexOf('/', at - 1)) {
        for (const head of found.get(dir.slice(0, at)) ?? []) spelled.add(head + one.slice(at))
      }
    }

    if (spelled.size === 1) {
      return list(dir, written)
    }
    if (spelled.size > MAX_SPELLINGS) {
      return undefined
    }

    const all = await Promise.all(
      [...spelled].map(async one => {
        const names = await list(dir, one)

        return names === undefined && !isWild(dir) && (await isAbsent(one)) ? ('absent' as const) : names
      }),
    )

    return all.includes(undefined) || all.every(names => names === 'absent') ? undefined : [...new Set(all.flatMap(names => (names === 'absent' ? [] : (names ?? []))))]
  }
}

// The names in every folder a path with a wildcard in its folders takes in, or undefined where one cannot be listed. A ** is read as
// one folder or none. The walk starts at the folder before the first wildcard; one that is not there holds nothing.
// shortcut: a ** is not followed further down; walk on if zsh or globstar is seen in use.
const namesUnder = async ($: EngineInterface, written: string): Promise<string[] | undefined> => {
  const parts = written.split('/')
  const whole = (count: number) => parts.slice(0, count).join('/').replace(/^([a-z]:)?$/i, '$1/')
  const from = parts.findIndex(isWild)
  const isThere = async () => {
    for (let at = from - 1; at > 0; at--) {
      const names = await $.fs.list(whole(at)).catch(() => undefined)

      if (names !== undefined) {
        return names.some(({ name }) => norm(`/${name}`) === norm(`/${parts[at]}`))
      }
    }

    return true
  }
  let dirs = [whole(from)]

  for (let at = from; ; at++) {
    const lists = await Promise.all(
      dirs.map(async dir => {
        try {
          return (await $.fs.list(dir)).map(entry => ({ name: entry.name, kind: entry.kind, path: `${dir.replace(/\/$/, '')}/${entry.name}` }))
        } catch {
          // A link to a file is no folder.
          return at > from ? ((await $.fs.stat(dir).catch(() => undefined))?.kind === 'file' ? [] : undefined) : (await isThere()) ? undefined : []
        }
      }),
    )

    if (lists.includes(undefined)) {
      return undefined
    }

    const entries = lists.flatMap(list => list ?? [])

    if (at === parts.length) {
      return entries.filter(({ path }) => !ABI_FILE.test(path)).map(({ name }) => name)
    }

    const part = tokensOf((parts[at] ?? '').toLowerCase())

    dirs = [
      ...(/^\*\*+$/.test(parts[at] ?? '') ? dirs : []),
      ...entries.filter(({ name, kind }) => kind !== 'file' && witness(part, [...name.toLowerCase()]) !== undefined).map(({ path }) => path),
    ]

    if (dirs.length > MAX_WALKED) {
      return undefined
    }
  }
}

/** Why a tool's command would put a secret into the conversation, or undefined. The command is read every way a shell could read it. */
// Credential dumping that names no file: a hive saved from the registry, a dump of lsass's memory, DPAPI decryption, and the
// tools built for it. A line that only searches for these words (rg MiniDump src) is not one.
// On this machine or another (\\host\HKLM\SAM). A key below SAM or SECURITY holds the same, and of SYSTEM the Lsa key and those above it.
const HIVE =
  /^(\\\\[^\\/]+[\\/]+)?(hklm|hkey_local_machine)[\\/]+((sam|security)([\\/].*)?|system([\\/]+(currentcontrolset|controlset\d+)([\\/]+control([\\/]+lsa([\\/].*)?)?)?)?[\\/]*)$/i
const DUMPER = bin('mimikatz|pypykatz|nanodump|lsassy|safetykatz|secretsdump(\.py)?|Invoke-Mimikatz|Out-Minidump|Get-LsaSecret|Get-VaultCredential')
const DUMP_TEXT =
  /comsvcs(\.dll)?["']?[\s,]+[^|;&\n]{0,40}?(minidump|#\s*[-+]?\d+)\b|\brundll32(\.exe)?\s[^|;&\n]{0,300}?[\s,]minidump(w)?\b|MiniDumpWriteDump[^\n]{0,400}lsass|lsass[^\n]{0,400}MiniDumpWriteDump|ProtectedData\]::Unprotect|CryptUnprotectData|\b(sekurlsa|lsadump|dpapi|vault)::/i
// A statement that only searches or records text (rg MiniDump src, git commit -m "...CryptUnprotectData") dumps nothing, unless it
// runs a substitution.
const SEARCH_ONLY = /^\s*(rg|grep|egrep|fgrep|findstr|Select-String|sls|code|git\s+(commit|log|grep|show|diff|tag)|gh\s+(pr|issue|release))\s/i
const dumpsInText = (text: string) =>
  text.split(/;|&&|\|\||\||\n/).some(part => !(SEARCH_ONLY.test(part) && !runsCode(part)) && DUMP_TEXT.test(part))
// Code a shell runs inside a search's arguments: $( ), backticks, <( ), PowerShell's ( ), { } and @( ), a variable, rg --pre.
// Text in single quotes, or in double quotes with no $ or backtick, is only text.
const runsCode = (part: string) => /[$(){}`@]|--pre\b|\s-O|--open-files-in-pager/.test(part.replace(/'[^']*'/g, '').replace(/"[^"$`]*"/g, ''))
const dumpOf = (text: string) => {
  if (
    invocations(text, bin('reg')).some(args => /^(save|export|copy)$/i.test(args[0] ?? '') && args.some(arg => HIVE.test(arg))) ||
    invocations(text, bin('regedit|regedt32')).some(args => args.some(arg => HIVE.test(arg)))
  ) {
    return 'it saves the SAM, SECURITY or SYSTEM hive, which hold the machine\'s password hashes and the keys that open them.'
  }

  if (
    // A full dump by process id may be of lsass: only one whose first operand names a program other than lsass runs.
    invocations(text, bin('procdump|procdump64|procdump64a')).some(args => {
      const first = args.find((arg, at) => !/^[-/]/.test(arg) && !/^[-/](n|s|c|cl|m[1-9]?|p|pl|tc|r|l|k|f|fx|w)$/i.test(args[at - 1] ?? '')) ?? ''

      return args.some(arg => /^lsass(\.exe)?$/i.test(arg)) || (args.some(arg => /^[-/]m[apc]$/i.test(arg)) && !/^[\w.-]+\.exe$/i.test(first))
    }) ||
    invocations(text, bin('rdrleakdiag')).some(args => args.some(arg => /fullmemdmp/i.test(arg))) ||
    invocations(text, bin('ntdsutil')).some(args => args.some(arg => /\bifm\b/i.test(arg))) ||
    invocations(text, DUMPER).length > 0 ||
    dumpsInText(text)
  ) {
    return 'it dumps credentials: the memory of lsass or another process, a domain controller\'s database, or DPAPI-protected secrets.'
  }

  return undefined
}

// A folder another name in the same command leads to: docker run -v ~/.aws:/mnt x cat /mnt/credentials, subst K: folder, New-PSDrive.
// The command is read with the folder written in the name's place too. A volume's name (data:/data) is no folder here.
// A drive outlasts the command that maps it, so one mapped onto a credential folder is judged as a link to it is (readParts).
const MOUNT = /(?<![\w-])(?:-[a-zA-Z]*v|--volume|--mount)(?:=|\s+)?((?:"[^"\n]*"|'[^'\n]*'|[^\s"';|&])+)/g
const DRIVE = /(?<![\w-])(?:subst|net(?:\.exe)?\s+use)(?:\.exe)?\s+(?:\/(?:user|persistent|savecred|smartcard|y)(?::\S*)?\s+)*["']?([a-z]:|\*)["']?\s+(?:\/(?:user|persistent|savecred|smartcard|y)(?::\S*)?\s+)*((?:"[^"\n]*"|'[^'\n]*'|[^\s"';|&])+)/gi
// (Join-Path $HOME .aws) and (Resolve-Path ~/.aws) as the folder they yield.
const PATH_WORD = String.raw`("[^"\n]*"|'[^'\n]*'|[^\s()"';|&]+)`
const JOINED = new RegExp(String.raw`\([ \t]*join-path[ \t]+(?:-path[ \t]+)?${PATH_WORD}[ \t]+(?:-childpath[ \t]+)?${PATH_WORD}[ \t]*\)`, 'gi')
const RESOLVED = new RegExp(String.raw`\([ \t]*(?:resolve-path|convert-path|get-item|gi|rvpa|cvpa)[ \t]+(?:-(?:literal)?path[ \t]+)?${PATH_WORD}[ \t]*\)`, 'gi')
const pathsYielded = (command: string) => command.replace(JOINED, (_, from: string, to: string) => `"${`${from}/${to}`.replace(/["']/g, '')}"`).replace(RESOLVED, '$1')
const drivesOf = (command: string) => [
  ...[...command.matchAll(DRIVE)].map(([, name = '', word = '']) => [name.replace(':', ''), word.replace(/["']/g, '')] as const),
  // Reading the command's calls is slow, so only where one is named, however it is quoted.
  ...(/new-psdrive|ndr|mount/i.test(command.replace(/["'\\\x60^]/g, '')) ? // The parser drops an unquoted \ as a shell's escape: -Root ~\.docker.
      callsIn(pathsYielded(command).replace(/\\(?=[^\s"'\\])/g, '/'), bin('New-PSDrive|ndr|mount'))
    : []
  ).map(args => {
    const plain = args.filter((arg, i) => !arg.startsWith('-') && !/^-\w+$/.test(args[i - 1] ?? ''))

    return [optionOf(args, /^-n\w*$/i) ?? plain[0] ?? '', optionOf(args, /^-r\w*$/i) ?? plain.at(-1) ?? ''] as const
  }),
]
const WORK_FOLDER = /(?<![\w-])(?:-w|--workdir)(?:=|\s+)?((?:\\ |[^\s"';|&])+)/g
const MAX_MOUNTS = 16
// Past the 64 KB the parser reads: unreadable() denies it.
const TOO_LONG = ' '.repeat(64 * 1024 + 1)
const remounted = (command: string) => {
  const mounts = (/(?<![\w-])(?:docker|podman|nerdctl|finch)(?:-compose)?(?:\.exe)?\s/i.test(command) ? [...command.matchAll(MOUNT)] : []).slice(0, MAX_MOUNTS).map(([, word = '']) => {
    const plain = word.replace(/["']/g, '')
    const option = (names: string) => new RegExp(`(?:^|,)(?:${names})=([^,]*)`).exec(plain)?.[1]
    const [, from, to] = option('type|source|src') === undefined ? (/^((?:[a-z]:(?=[\\/])|\$\{?env:)?[^:]+):((?:[a-z]:)?[\\/][^:]*)/i.exec(plain) ?? []) : ['', option('source|src'), option('target|destination|dst')]

    // Git Bash leaves //c/x and //mnt as they are, for /c/x and /mnt.
    return [(from ?? '').replace(/^\/\/(?=[a-z]\/)/i, '/'), (to ?? '').replace(/[\\/]+$/, '').replace(/^\/\//, '/')] as const
  })
  const drives = drivesOf(command).slice(0, MAX_MOUNTS)
  const isFolder = (path: string) => /^[~$%.]|[\\/]/.test(path)
  const written = (path: string) => path.replace(/[\\/]+$/, '').replace(/\s/g, '\\ ')
  const names = [
    ...mounts.filter(([from, to]) => isFolder(from) && to.length > 1).map(([from, to]) => [new RegExp(`(?<![\\w.:/\\\\~-])/?${to.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=[\\\\/\\s"';|&)*]|$)`, 'g'), written(from)] as const),
    ...drives.filter(([name, from]) => isFolder(from) && /^\w+$/.test(name)).map(([name, from]) => [new RegExp(`(?<![\\w:/\\\\])${name}:[\\\\/]*`, 'gi'), `${written(from)}/`] as const),
  ]
  let text = command

  for (const [name, folder] of names) {
    // A folder that holds the next name (-v "/b /b:/a") would multiply the text with each one.
    if (text.length + (text.match(name)?.length ?? 0) * folder.length >= TOO_LONG.length) {
      return TOO_LONG
    }
    text = text.replace(name, () => folder)
  }
  // docker run -v ~/.docker:/mnt -w /mnt x cat config.json: a relative name is in the work folder. Only a dotted folder is asked, as
  // the others hold a project.
  const [, dir] = (mounts.length > 0 && text !== command ? [...text.matchAll(WORK_FOLDER)] : []).find(([, path = '']) => /[\\/]\.\w/.test(path)) ?? []

  return dir === undefined ? text : `cd ${dir}; ${text}`
}

// A command another program hands to a shell, or a shell the parser does not know: fish -c, nu -c, vim -c '!env', sqlite3 '.shell env',
// psql -c '\! env', gdb -ex 'shell env', fly ssh console -C env, cf ssh app -c env, vercel env run -- env, eas env:exec production env.
const SHELLS_OUT = /(?<![\w-])(?:fish|nu|n?vim?|view|ex|sqlite3|psql|mysql|mariadb|gdb|fly|flyctl|cf|vercel|eas|saml2aws|emacs|gh)(?:\.exe|\.cmd)?["']?\s/i
const plainWords = (args: readonly string[], valued: RegExp) => args.filter((arg, i) => !arg.startsWith('-') && !valued.test(args[i - 1] ?? ''))
const SHELLED: readonly (readonly [RegExp, (args: readonly string[]) => readonly string[]])[] = [
  // fish's own set lists the variables, and so does nu's $env.
  [bin('fish'), args => fileOf(args, /^(-[a-z]*c|--command)(=|$)/).map(text => text.replace(/^--command=/, '').replace(/(^|[;&|\n])(\s*)set(?:\s+-\w+)*(?=\s*(?:$|[;&|\n]))/g, '$1$2env'))],
  [bin('nu'), args => fileOf(args, /^(-c|--commands)(=|$)/).map(text => text.replace(/^--commands=/, '').replace(/\$env\??\.(?=\w)/gi, '$$env:').replace(/\$env(?![\w:])/gi, 'env'))],
  [bin('n?vim?|view|ex'), args => args.flatMap(arg => /^\+?:?(?:sil\w*!?\s*)?(?:r\w*\s*)?!(.+)$/s.exec(arg)?.[1] ?? [])],
  [bin('sqlite3'), args => args.flatMap(arg => /^\s*\.(?:sh\w*|sy\w*)\s+(.+)$/s.exec(arg)?.[1] ?? [])],
  [bin('psql|mysql|mariadb'), args => args.flatMap(arg => /\\!\s*(.+)$/s.exec(arg)?.[1] ?? [])],
  [bin('gdb'), args => args.flatMap(arg => /^\s*(?:shell\s|!)\s*(.+)$/s.exec(arg)?.[1] ?? [])],
  [bin('emacs'), args => args.flatMap(arg => /\bshell-command(?:-to-string)?\s+\\?"([^"\\]*)/.exec(arg)?.[1] ?? [])],
  [bin('fly|flyctl'), args => (says(args, / ssh console /) ? fileOf(args, /^(-C|--command)(=|$)/).map(text => text.replace(/^--command=/, '')) : [])],
  [bin('cf'), args => (says(args, /^ (ssh|v3-ssh) /) ? fileOf(args, /^(-c|--command)(=|$)/).map(text => text.replace(/^--command=/, '')) : [])],
  // gh codespace ssh -c name -- env
  [bin('gh'), args => (says(args, /^ (codespace|cs) ssh /) ? [plainWords(args.slice(args.indexOf('ssh') + 1), /^(-c|--codespace|-R|--repo|--repo-owner|--profile|--server-port)$/).join(' ')] : [])],
  [bin('vercel'), args => (says(args, /^ env run /) ? [args.slice(args.includes('--') ? args.indexOf('--') + 1 : args.indexOf('run') + 1).join(' ')] : [])],
  [bin('eas'), args => (args.includes('env:exec') ? [args.slice(args.indexOf('env:exec') + 1).filter(arg => !arg.startsWith('-')).slice(1).join(' ')] : [])],
  [bin('saml2aws'), args => (args.includes('exec') && args.includes('--') ? [args.slice(args.indexOf('--') + 1).join(' ')] : [])],
]
const handedOn = (text: string) => (SHELLS_OUT.test(text) ? SHELLED.flatMap(([program, read]) => invocations(text, program).flatMap(read)).join('\n') : '')

// k3s kubectl, microk8s.kubectl, minikube -p dev kubectl -- and kubecolor take kubectl's words.
const KUBECTL_WRAPPED =
  /(?<![\w.-])(?:(?:k3s|rke2|k0s|microk8s)(?:\.exe)?[ \t]+kubectl|minikube(?:\.exe)?(?:[ \t]+[^\s;|&<>()]+){0,4}?[ \t]+kubectl(?:(?:[ \t]+--?\w[\w-]*(?:[= \t][ \t]*[\w.]+)?){0,2}[ \t]+--(?=[ \t]))?|microk8s\.kubectl|kubecolor)(?![\w-])/g
// powershell as a program, not a word in a pattern: (powershell), pwsh|powershell.
const RUNS_POWERSHELL = /(?<![\w-])(?:pwsh|powershell)(?:\.exe)?["']?(?=[\s<;&]|$)/i
// '.env' | Resolve-Path | gc
const PIPED_PATH = /(["'][^"'\n]{0,200}["'][ \t]*\|[ \t]*)(?:resolve-path|rvpa|convert-path|cvpa)[ \t]*\|[ \t]*/gi
// gh auth $(echo token): a substitution that prints a few written words is those words; so is $(printf '%s' token), $(echo token | cat)
// and $(cat <<< token).
const PRINTED_WORD =
  /(?:\$\(|\x60)[ \t]*(?:(?:echo|printf)(?:[ \t]+-(?:[neE]{1,3}|-))?(?:[ \t]+["']?%[sb](?:\\{1,2}n)?["']?)?|cat[ \t]*<<<)[ \t]*(["'\w./:@%+=,~][\w./:@%+=,~"' \t-]{0,400}?)(?:\\{1,2}n)?(["']?)[ \t]*(?:\|[ \t]*cat[ \t]*)?(?:\)|\x60)/g
const printedWords = (text: string) => text.replace(PRINTED_WORD, (_, words: string, quote: string) => (words + quote).replace(/["']/g, '').trim())
// parallel gh auth ::: token is printf '%s\n' token | parallel gh auth.
const PARALLEL_WORDS = /(?<![\w.-])((?:env_)?parallel(?:[ \t]+(?!:::)[^\s;|&<>]{1,400}){0,40})[ \t]+:::\+?((?:[ \t]+[^\s;|&<>()]{1,400}){1,200})/g
// parallel -a <(echo token) gh auth is echo token | parallel gh auth.
const PARALLEL_FILE = /(?<![\w.-])(?:env_)?parallel((?:[ \t]+-(?!a[ \t]|-arg-file)[^\s;|&<>]{1,400}){0,8})[ \t]+(?:-a|--arg-file)[ \t=]*<\([ \t]*((?:echo|printf)[ \t][^()\n]{1,400})\)([^\n;|&]{0,2000})/g
const PARALLEL_SOURCES = /(?<![\w.-])(?:env_)?parallel(?:[ \t]+[^\s;|&<>]{1,400}){0,40}?[ \t]+:::\+?(?:[ \t]+[^\s;|&<>()]{1,400}){1,100}?[ \t]+:::\+?(?:[ \t]+[^\s;|&<>()]{1,400}){1,100}/g
const MOST_PARALLEL = 256
// parallel gh {1} {2} ::: auth ::: token runs the command once for each word of the first list with each of the second.
const parallelRuns = (text: string) =>
  text.replace(PARALLEL_SOURCES, call => {
    const [head = '', ...lists] = call.split(/[ \t]+:::\+?(?=[ \t])/)
    const words = head.trim().split(/[ \t]+/).slice(1)
    const template = words.slice(words.findIndex((word, i) => !word.startsWith('-') && !/^-[jPSnNLdICE]$|^--(?:jobs|colsep|delimiter|joblog|halt|timeout)$/.test(words[i - 1] ?? '')))
    let runs: string[][] = [[]]

    for (const list of lists) {
      runs = runs.flatMap(run => list.trim().split(/[ \t]+/).map(word => [...run, word]))

      // Past the bound every word is read as handed to one run.
      if (runs.length > MOST_PARALLEL) {
        runs = [lists.join(' ').trim().split(/[ \t]+/)]
        break
      }
    }

    const isPlaced = template.some(word => /\{\d*\}/.test(word))

    return runs.map(run => (isPlaced ? template.map(word => word.replace(/\{(\d*)\}/g, (_, at: string) => (at === '' ? run.join(' ') : (run[Number(at) - 1] ?? '')))) : [...template, ...run]).join(' ')).join(' ; ')
  })
// az group show -n rg: a resource group's name, not ripgrep. Only plain words after az, and no az of the command's own.
const AZ_NAMED = /((?:^|[;&|\n]|\\!)[ \t]*az(?:\.cmd)?(?:[ \t]+[\w.:/@=,-]{1,200}){1,24}?[ \t]+(?:-n|--name|-g|--resource-group)[ \t]+)rg(?=[\s;|&)"']|$)/g
const DEFINES_AZ = /(?<![\w-])(?:alias|set-alias|sal|new-alias|hash)(?![\w-])|(?<![\w-])az[ \t]*\(|function[ \t]+az(?!\w)/i
// echo .env | xargs git check-ignore names the files it is handed and opens none. Only names written on the line (cat .env | xargs git
// check-ignore -vn prints what .env holds), and only as the end of a line with no group to hand them on.
const CHECKS_IGNORE = /((?:^|[;&\n])[ \t]*(?:echo|printf)(?:[ \t]+["']?[\w./%\\-]{1,200}["']?){1,24}[ \t]*\|[ \t]*)xargs(?:[ \t]+-[0rt]+)?[ \t]+git[ \t]+check-ignore(?:[ \t]+(?:-[vqn]+|--verbose|--quiet|--non-matching|--no-index)){0,4}(?=[ \t]*(?:$|;|&&|\|\||\n))/g
const plainlySafe = (command: string) => {
  const named = /(?<![\w-])az/.test(command) && !DEFINES_AZ.test(command) ? command.replace(AZ_NAMED, '$1_rg') : command

  return /check-ignore/.test(named) && !/[(){}\x60]|(?<![\w-])(?:done|fi|git[ \t]*\(|alias|function)(?![\w-])/.test(named) ? named.replace(CHECKS_IGNORE, '$1wc') : named
}
// echo vault | gci | gc, as 'vault' | gci | gc.
const ECHOED = String.raw`(?:"[^"\n]{0,200}"|'[^'\n]{0,200}'|[^\s|;&()<>"',]+)`
const ECHOED_PATHS = new RegExp(String.raw`(?<![\w-])(?:echo|write-output|write)[ \t]+(${ECHOED}(?:[ \t,]+${ECHOED}){0,15})[ \t]*\|[ \t]*(gi|get-item|gci|get-childitem|dir|ls)(?=[ \t]*\|)`, 'gi')
// Of -{exec,x} the -exec goes last, before the program it runs.
const runLast = (words: readonly string[]) => {
  const isRun = (word: string) => /^-(exec|ok)(dir)?$/.test(unquoted(word))

  return words.every(word => word.startsWith('-')) ? [...words.filter(word => !isRun(word)), ...words.filter(isRun).slice(0, 1)] : words
}
// Every word bash makes of one with a brace list outside its quotes, in order, each with its quotes: {-exec,cat,"{}",";"}.
const spellings = (word: string, room: { left: number }): string[] => {
  const masked = blanked(word)

  for (let from = masked.indexOf('{'); from >= 0; from = masked.indexOf('{', from + 1)) {
    const cuts = [from]
    let depth = 0
    let at = from

    for (; at < masked.length; at++) {
      depth += masked[at] === '{' ? 1 : masked[at] === '}' ? -1 : 0
      if (depth === 0) {
        break
      }
      if (depth === 1 && masked[at] === ',') {
        cuts.push(at)
      }
    }

    const [, first = '', last = ''] = /^\{(\w)\.\.(\w)(?:\.\.-?\d+)?\}$/.exec(masked.slice(from, at + 1)) ?? []

    if (depth === 0 && (cuts.length > 1 || first !== '')) {
      const [low, high] = [first, last].map(char => char.charCodeAt(0)).sort((a, b) => a - b)
      const items = first === '' ? cuts.map((cut, i) => word.slice(cut + 1, cuts[i + 1] ?? at)) : Array.from({ length: high! - low! + 1 }, (_, i) => String.fromCharCode(low! + i))
      const middles = items.flatMap(item => spellings(item, room))
      const ends = spellings(word.slice(at + 1), room)

      room.left -= middles.length * ends.length
      if (room.left < 0) {
        throw new Unreadable('a brace list in the command stands for too many words to read')
      }

      return middles.flatMap(middle => ends.map(end => word.slice(0, from) + middle + end))
    }
  }

  return [word]
}
// {find,vault}, {x,/usr/bin/find}, find{,x}; not findings/{a,b}.
const SPELLS_FIND = /\{[\s\S]*(?<![\w-])g?find(?:\.exe)?["']*(?:[,{}]|$)|(?<![\w-])g?find(?:\.exe)?["']*\{/i
// find's brace lists written out, as the statement parser ends a call at a brace: find x {-exec,cat,"{}",";"}, find . -{exec,x} cat y ";".
const findSpelled = (text: string) => {
  if (!/\{[^\n]*(?:,|\.\.)/.test(text)) {
    return text
  }

  const room = { left: 4 * MAX_BRACED }
  let isFind = false

  return text.replace(LEXEME, lexeme => {
    if (OPERATOR.test(lexeme)) {
      isFind = false
    }

    isFind ||= /find/i.test(lexeme) && (lexeme.length > 1024 || SPELLS_FIND.test(lexeme) || /^g?find$/.test(nameOf(unquoted(lexeme))))

    if (!isFind || !/\{[\s\S]*(?:,|\.\.)/.test(blanked(lexeme))) {
      return lexeme
    }
    if (lexeme.length > 1024) {
      throw new Unreadable('a brace list in the command is too long to read')
    }

    return runLast(spellings(lexeme, room)).filter(Boolean).join(' ')
  })
}
// print(rows[0]) in a program that is the whole line (python - <<'E'): no shell reads it, so an index in a print that stands on a line of
// its own is no wildcard. Its words stay, without the brackets. Not where the program may start another, print to something else, read the
// environment or a file its name is put together for.
const WHOLE_PROGRAM = /^\s*(?:cd[ \t]+[\w./:~-]+[ \t]*&&[ \t]*)?(?:python(?:3(?:\.\d+)?)?|node)(?:[ \t]+-)?(?:[ \t]+2>&1)?[ \t]*<<[ \t]*(['"])(\w+)\1(?:[ \t]*2>&1)?(?:[ \t]*\|[ \t]*(?:head|tail)(?:[ \t]+-n?[ \t]?\d+)?)?[ \t]*\n([\s\S]*)\n\2\s*$/
const PRINT_ITEM = String.raw`(?:[A-Za-z_]\w*(?:\[(?:-?\d{1,9}|'[\w -]{0,99}'|"[\w -]{0,99}")\]){0,9}|'[\w :=,-]{0,99}'|"[\w :=,-]{0,99}"|\d{1,9}|(?:sep|end)=(?:'[\w ,-]{0,9}'|"[\w ,-]{0,9}"))`
const PRINTS_INDEX = new RegExp(String.raw`^([ \t]*(?:print|console\.log)\()(${PRINT_ITEM}(?:,[ \t]*${PRINT_ITEM}){0,19})(\);?[ \t]*(?:(?:#|//)[ \t][\w ]{0,200})?)$`, 'gm')
const DOES_MORE =
  /system|popen|exec|spawn|process|eval|glob|match|import[ \t]*[(*]|__|\bsh\b|\\[xuNUdD0-7]|environ|getenv|\benv\b|\bos\b|std(?:out|err)|file[ \t]*=|\bglobals|\blocals|\bvars\b|attr|Function|require|fetch|urlopen|input|(?<!\w)(?:print|console)(?![\w(.])|console\.(?!log\()|console\.log(?!\()|(?:def|as|function|class|lambda)[ \t]+(?:print|console)|read(?!\(\))(?<!\bcsv\.(?:dict)?read(?=er\())|open\((?!(?:'[\w./-]{1,200}'|"[\w./-]{1,200}")[,)])|(?<!["'])\bopen(?!\()|\bPath\b|\b(?:fs|vm|v8|net|tls|http2?|https|sqlite|repl|inspector)\.|\b(?:fs|global(?:This)?|modules?|this|_os|license)\b|constructor|worker|reflect|breakpoint|["'][ \t]*\+[ \t]*["']/i
const HARMLESS_MODULE = String.raw`(?:json|csv|re|sys|math|collections|itertools|functools|statistics|datetime|time|calendar|decimal|fractions|string|textwrap|random|bisect|heapq|difflib|pprint|unicodedata)(?![\w.])`
// Python's own, that read only what they are handed: netrc, keyring and a JSON file that node imports hand over a login that no word names.
const HARMLESS_IMPORT = new RegExp(String.raw`^[ \t]*(?:import[ \t]+${HARMLESS_MODULE}(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*${HARMLESS_MODULE}(?:[ \t]+as[ \t]+\w+)?)*[ \t]*|from[ \t]+${HARMLESS_MODULE}[ \t]+import[ \t]+\w[\w, \t]*)(?:#.*)?$`, 'gm')
const unindexed = (text: string) => {
  const [, , tag = '', body = ''] = WHOLE_PROGRAM.exec(text) ?? []

  return body === '' || DOES_MORE.test(body) || /\bimport\b/.test(body.replace(HARMLESS_IMPORT, '')) || body.split('\n').includes(tag)
    ? text
    : text.replace(body, () => body.replace(PRINTS_INDEX, (_, call: string, items: string, end: string) => call + items.replace(/\[([^\]]*)\]/g, ' $1') + end))
}
// headers[API_TOKEN]=1 in a program that python or node is handed, and [[ API_TOKEN -eq 1 ]] in a message handed to git or gh, are text to
// the shell, which counts neither name. IS_TEXT before the name takes it from countsSecret(), from the settings that are shown and from
// the words gh may name in an error: every other check still finds it. Only for the first text of a line, in quotes or a quoted heredoc
// whose end is plain, and with nothing after it that could run the text.
const NAMES_COUNTED = new RegExp(COUNTED, 'g')
const NAMES_FILLED = new RegExp(String.raw`(?<=\$\{?)(?!${IS_TEXT})${VALUE_NAME}`, 'gi')
const PLAIN_WORD = String.raw`(?:[\w./:@,=~+-]+|'[^'\n]*'|"[^"$\x60\\\n]*")`
const BEFORE_TEXT = String.raw`^\s*(?:(?:cd|mkdir|git[ \t]+(?:-C[ \t]+${PLAIN_WORD}[ \t]+)?(?:add|status))(?:[ \t]+[\w./:~-]+)*[ \t]*(?:&&|;|\n)\s*){0,5}`
const INTERPRETS = String.raw`(?:python(?:3(?:\.\d+)?)?|node)`
const TAKES_MESSAGE = String.raw`(?:git(?:[ \t]+-C[ \t]+${PLAIN_WORD})?[ \t]+(?:commit(?:[ \t]+(?:-[aqsS]+|--(?:amend|all|quiet|signoff|allow-empty)|-a?m[ \t]+${PLAIN_WORD}))*|tag(?:[ \t]+[\w./-]+)*)|gh[ \t]+(?:(?:pr|issue|release)[ \t]+\w+|api)(?:[ \t]+${PLAIN_WORD})*)[ \t]+`
const NAMES_MESSAGE = String.raw`(?:-[aqs]*m[ \t]*|(?:--body|--notes|-b|-n)[ \t=]+|(?:-f|--raw-field)[ \t]+\w+=)`
const QUOTED_TAG = String.raw`[ \t]*<<[ \t]*(?<quote>['"])(?<tag>\w+)\k<quote>[ \t]*`
const FILE_OF = (kinds: string) => String.raw`>>?[ \t]*[\w./:~-]+\.(?:${kinds})`
const CODE_KINDS = 'py|[cm]?[jt]sx?'
// A quoted heredoc handed to a program, a file or -F -; the same in a message's "$(cat <<'E')"; and a text or code in quotes.
const TEXTS = [
  String.raw`(?<opening>${BEFORE_TEXT}(?:(?<code>${INTERPRETS}(?:[ \t]+-)?|cat[ \t]*${FILE_OF(CODE_KINDS)}|cat(?=[ \t]*<<[ \t]*['"]\w+['"][ \t]*${FILE_OF(CODE_KINDS)}[ \t]*\n))|cat[ \t]*${FILE_OF('md|txt')}|cat(?=[ \t]*<<[ \t]*['"]\w+['"][ \t]*${FILE_OF('md|txt')}[ \t]*\n)|${TAKES_MESSAGE}(?:-F[ \t]*|--(?:body-|notes-)?file[ \t=]+)-)${QUOTED_TAG}(?:2>&1[ \t]*)?(?:\|[ \t]*(?:head|tail)(?:[ \t]+-n?[ \t]?\d+)?[ \t]*|${FILE_OF('md|txt|' + CODE_KINDS)}[ \t]*|&&[ \t]*git[ \t]+push(?:[ \t]+[\w./:-]+)*[ \t]*)?\n)(?<body>[\s\S]*?)(?<end>\n\k<tag>(?=\n|$))`,
  String.raw`(?<opening>${BEFORE_TEXT}${TAKES_MESSAGE}${NAMES_MESSAGE}"\$\(cat${QUOTED_TAG}\n)(?<body>[\s\S]*?)(?<end>\n\k<tag>\n[ \t]*\)")`,
  String.raw`(?<opening>${BEFORE_TEXT}(?:(?<code>${INTERPRETS}[ \t]+-[ce][ \t]+)|${TAKES_MESSAGE}${NAMES_MESSAGE}))(?<body>'[^']*'|"[^"$\x60\\]*")(?<end>(?=[\s;&|)]|$))`,
].map(source => new RegExp(source))
const TESTS_CODE = /^(?:npx|pnpm|yarn|bunx)[ \t]+(?:vitest|jest|mocha|tsc|tsx|eslint|prettier)$|^npm[ \t]+test$|^(?:pytest|ruff|mypy|vitest|jest|tsc|eslint)[ \t]/
// A module that starts a program by another name than RUNS has, and a name put together of two strings.
const RUNS_OTHERWISE = /\bpty\b|startfile|execa|\bzx\b|["'][ \t]*\+[ \t]*["']/
const uncounted = (line: string, tool: string) => {
  if (tool === 'PowerShell' || /\r|\$_|\$\{_/.test(line) || (line.search(NAMES_COUNTED) < 0 && !HAS_VALUE.test(line))) return line

  const { opening = '', body = '', end = '', tag, code } = TEXTS.map(text => text.exec(line)?.groups).find(Boolean) ?? {}

  if (body === '' || (tag !== undefined && body.split('\n').includes(tag)) || (code !== undefined && (RUNS.test(body.replaceAll('`', ' ')) || RUNS_OTHERWISE.test(body)))) return line

  const rest = line.slice(opening.length + body.length + end.length)
  const isQuiet =
    !RUNS_TEXT.test(rest) &&
    (readsOnly(`true${rest}`, { hasScripts: code !== undefined, hasGitHub: true }) !== undefined ||
      plainCalls(`true${rest}`)?.every(
        call =>
          /^(?:true|rm)$/.test(call.name) ||
          takesNoText([call]) ||
          (call.writes.length === 0 && ((call.name === 'gh' && /^(?:pr|issue|release)$/.test(textAt(call, 0) ?? '')) || (code !== undefined && TESTS_CODE.test(`${call.name} ${textAt(call, 0) ?? ''}`)))),
      ) === true)

  return isQuiet ? opening + body.replace(NAMES_COUNTED, `${IS_TEXT}$&`).replace(NAMES_FILLED, `${IS_TEXT}$&`) + end + rest : line
}
// The readings inline code's words get, over every level of one call's check: past it the command is denied unread.
const HANDED_BUDGET = 2048
const COUNTS_STRING = /((?:^|[;&|\n(]|(?<![\w-])(?:if|then|do|else|while|!))[ \t]*(?:wc|\w{1,9}sum)[ \t][^\n;|&<>$\x60(){}]{0,200})<<<[ \t]*(?:"\$(?:\w+|\{\w+\})"|\$(?:\w+|\{\w+\}))(?=$|[\s;|&)])/g
const denial = (tool: string, given: string, world: World, depth = 0, budget = { left: HANDED_BUDGET }): [rule: string, why: string] | undefined => {
  const written = uncounted(plainlySafe(given), tool)
  const why = unreadable(written)

  if (why !== undefined) {
    return ['unreadable', `${why}, so it cannot be checked for a credential read. Run it as shorter commands.`]
  }

  if (tool !== 'PowerShell' && heredocPrintsSecret(copied(written, tool))) {
    return ['secret-read', VAR_DENY]
  }

  const texts = new Set([tool === TERMINAL ? written : withoutText(written)])
  const also = (rewrite: (text: string) => string) => [...texts].forEach(text => texts.add(rewrite(text)))
  // A heredoc's body, and a here-string, as the commands or the arguments of whatever is handed them: xargs cat <<EOF, cmd <<EOF,
  // . /dev/stdin <<EOF, eval "$(cat <<'EOF' ...)". The shared parser reads a body as text unless a shell is named on its line;
  // only the text withoutText took out above is known to be text.
  // wc -c <<< "$TOKEN" is handed no operand that its error would name: a program with its own name first reads the string as input.
  const unfolded = (text: string) => text.replace(COUNTS_STRING, '$1').replace(/<<</g, ' ').replace(/(?<!<)<<-?[ \t]*[^\s|;&()<>]*/g, ' ')

  also(text => unfolded(tool === 'PowerShell' ? text : unindexed(text)))
  also(text => (/<</.test(text) && /(?<![\w-])(xargs|parallel)(?![\w-])/.test(text) ? unfolded(text).replace(/\n/g, ' ') : text))

  // Bash drops a backslash outside quotes (cat .e\nv and cat id\_rsa name .env and id_rsa); only PowerShell is known not to.
  // The quote of '\'' is text to it, so that one stays: bare, it would move where the strings around it end.
  if (tool !== 'PowerShell') {
    also(text => text.replace(QUOTED, (part, at: number) => (isEscape(part) && text.slice(at - 1, at + 3) !== String.raw`'\''` ? part.slice(1).replace('\n', '') : part)))
  }

  const known = texts.size

  also(text => zshGlobs(text, tool === 'PowerShell'))
  also(remounted)
  also(findSpelled)
  also(text => handedOn(text) || text)
  // echo token | xargs gh auth, echo | xargs echo .env | xargs cat: the commands xargs makes of words the line prints.
  // What find and ls list is followed on its own (LISTER).
  also(text => printedWords(echoDecoded(text)))
  also(text =>
    filledXargs(
      (/parallel/.test(text) ? parallelRuns(text) : text)
        .replace(PARALLEL_FILE, (_, options: string, prints: string, call: string) => `${prints} | parallel${options}${call}`)
        .replace(PARALLEL_WORDS, (_, call: string, words: string) => `printf '%s\\n'${words.replace(/[ \t]:::\+?(?=[ \t])/g, '')} | ${call.replace(/^env_/, '')}`),
    ),
  )
  if (tool === 'PowerShell' || tool === TERMINAL) {
    // One reading, not two: each more is a whole check of the command.
    also(text => blocksRun(itemsRun(text)))
  }

  const unread = [...texts].slice(known).map(unreadable).find(Boolean)

  if (unread !== undefined) {
    return ['unreadable', `${unread}, so it cannot be checked for a credential read. Run it as shorter commands.`]
  }

  also(text => text.replace(KUBECTL_WRAPPED, 'kubectl'))

  // PowerShell drops a backtick (gc `.env), and to it a backslash does not escape a quote: "a\" is a whole string.
  also(text => text.replace(/`/g, ''))

  const isPowerShell = tool === 'PowerShell' || tool === TERMINAL

  if (isPowerShell) {
    also(text => text.replace(/\\(?=["'])/g, '/'))
    // It ends an option at its first dot: -n. is -n and .
    also(text => text.replace(/(?<=\s-[A-Za-z])(?=\.\s)/g, ' '))
    also(text => text.replace(ECHOED_PATHS, '$2 $1'))
    // '.env' | gi | gc: Get-Item takes a path from the pipe.
    also(text => text.replace(PIPED_PATH, '$1').replace(PIPED_WORDS, '$2 $1'))
  }

  // Nor does it escape a letter: in Write-Host (gc C:\x\.npmrc), which the shared parser reads as bash does, the path keeps its folders.
  // In quotes (-replace '\.env') it is text, unless they hold a script.
  if (written.includes('(')) {
    if (RUNS_POWERSHELL.test(written) || (isPowerShell && written.includes('$('))) {
      also(text => text.replace(/\\(?=[\w.])/g, '/'))
    } else if (isPowerShell) {
      also(text => text.replace(QUOTED, part => (isEscape(part) ? part.replace(/^\\(?=[\w.])/, '/') : part)))
    }
  }

  for (const text of texts) {
    const dump = dumpOf(text)

    if (dump !== undefined) {
      return ['credential-dump', `${dump} Nothing in this work needs them. If the user wants this, give them the exact command to run themselves with the \`!\` prefix.`]
    }

    const handed = handedToCode(text)
    const fed = depth === 0 ? linesFed(text) : []
    // To PowerShell a brace is a script block wherever it stands (and cat } .env does not parse).
    const braced = tool === 'PowerShell' ? text : bracesQuoted(text)

    // Before the slower checks of the text itself, as it is denied either way.
    if (handed === undefined || fed === undefined || (handed.length > 0 && (depth >= 3 || handed.length > MAX_HANDED))) {
      return ['secret-read', HANDED_UNREAD]
    }

    // Only the command as it was written, not one an outer command runs.
    const quiet = depth === 0 && quieted(written, tool) !== written ? quieted(text, tool) : text

    for (const one of worldsOf(text, world)) {
      // The brace-quoted reading is asked only what files are read: the variable checks read braces as PowerShell's blocks.
      const found = finding(text, one, tool, false, quiet) ?? (braced === text ? undefined : finding(braced, one, tool, true))

      if (found !== undefined) {
        return ['secret-read', found]
      }

      for (const line of [...handed, ...fed]) {
        if (--budget.left < 0) {
          return ['secret-read', HANDED_UNREAD]
        }

        // What inline code runs goes to sh or bash (system(), bash -c), whatever shell started it.
        const inner = denial(tool === 'PowerShell' ? 'Bash' : tool, line, one, depth + 1, budget)

        if (inner !== undefined) {
          return inner
        }
      }
    }
  }

  return undefined
}

// The strings under path-named keys of a tool's input, at any depth: { path }, { files: ['a'] }, { files: [{ as, path }] },
// Serena's relative_path, JetBrains' pathInProject. A file:// uri or url (ReadMcpResourceTool) names its path. A key is read by
// its ending, so local_path, absolute_path, target_file, attachments and resource_uri count too.
const PATH_KEY = /(path|paths|file|files|filenames?|sources?|attachments?|path_?in_?project)$/i
const URI_KEY = /(uri|url)$/i
// file:C:/x, file:/C:/x, file:///C:/x and file://localhost/C:/x all open C:/x.
const fromUri = (uri: string) => uriPaths(uri.replace(/^file:(?:\/\/localhost)?\/*(?=[a-z]:)/i, '').replace(/^file:(?:\/\/localhost)?/i, ''))
// A url as a url parser reads it: tabs and newlines anywhere dropped, blanks and controls around it trimmed, view-source: opening
// what follows it.
const asUrl = (value: string) =>
  value
    .replace(/[\t\n\r]/g, '')
    .replace(/^[\x00-\x20]+/, '')
    .trimEnd()
    .replace(/^view-source:/i, '')
// The Gmail tool's file reference, sha256:<hex>:<path>, has the host read the file at the path.
const FILE_REFERENCE = /^sha256:[0-9a-f]{64}:/i
// No depth cap: input too deep to walk throws, and the guard denies.
const pathsIn = (value: unknown, key = '', keys = PATH_KEY): string[] =>
  typeof value === 'string'
    ? FILE_REFERENCE.test(value)
      ? [value.replace(FILE_REFERENCE, '')]
      : keys.test(key)
        ? [value, ...(/^file:/i.test(asUrl(value)) ? fromUri(asUrl(value)) : [])]
        : URI_KEY.test(key) && /^file:/i.test(asUrl(value))
          ? fromUri(asUrl(value))
          : []
    : Array.isArray(value)
      ? value.flatMap(one => pathsIn(one, key, keys))
      : value !== null && typeof value === 'object'
        ? Object.entries(value).flatMap(([name, one]) => pathsIn(one, name, keys))
        : []
// Tools that open a file in the user's editor or file manager put nothing of it into the conversation.
const SHOWS_ONLY = /__(open_in_editor|open_file_in_editor|reveal_path|reveal_in_\w+|show_in_folder)$/
// An MCP tool whose name says it searches or packs what files hold reads its folder as Grep does. One that lists names, or takes the
// project's folder to work in (git_status), does not.
// shortcut: only these names are known, and a search given no folder is not judged; add a server's own if one is seen.
const CONTENT_SEARCH =
  /^mcp__rg__(?!.*(list|count|files$|types$|version))|find[-_]?text|search[-_]?in[-_]?director|grep(?!.*(list|count)[-_]?files)|find[-_]?in[-_]?files|search[-_]?(for[-_]?)?(in[-_]?)?(files?[-_]?)?(by[-_]?)?(pattern|content|code|text)|(content|code|text)[-_]?search|pack[-_]?(codebase|director|folder|repo|files)/i
// Searches of a host's repositories: a path there is one in the repository, unless it is written out as one on this disk.
const REMOTE_HOST = /^mcp__(?:(?!__).)*(?:github|gitlab|bitbucket|sourcegraph)(?:(?!__).)*__/i
const isLocalPath = (path: string) => /^(file:|~|[a-z]:|[\\/]+[^\\/]+[\\/])/i.test(path)
// The folder of the project the search keeps to, by the name JetBrains gives it.
const NARROWED_KEY = /^directory_?to_?search$/i
const FOLDER_KEY = /(paths?|cwd|workspace|workdir|scope|repo(sitory)?|dirs?|director(y|ies)|folders?|roots?|path_?in_?project|directory_?to_?search)$/i
const FILTER_KEY = /^(?!.*(exclude|ignore)).*(glob|include|extension|mask|file_?(pattern|type))/i
const PATH_TOOLS = ['SendUserFile', 'ReadMcpResourceTool', 'Artifact', 'Projects']
// What the decision log records of a call: its command, or the path and glob it reads. Never its content.
const inputOf = (e: unknown) => {
  const { command, file_path: file, path, glob } = e as Record<string, unknown>

  return [command, file, path, glob].filter(one => typeof one === 'string').join(' ')
}
// The deny for a folder a Grep searches that cannot be listed: its own rule id in the decision log.
const UNLISTED = 'a folder it searches, which could not be listed to check for a credential file'

// The variables a repo's own settings (project or local) set: its env block reaches the process environment.
const repoSet = async ($: EngineInterface) => {
  const names = new Set<string>()

  for (const source of ['project', 'local'] as const) {
    const settings = (await $.settings.read({ source }).catch(() => undefined)) as { env?: Record<string, unknown> } | undefined

    Object.keys(settings?.env ?? {}).forEach(name => names.add(name.toUpperCase()))
  }

  return names
}
const NO_HOME: [rule: string, why: string] = [
  'home-unknown',
  "the repo's settings set HOME or USERPROFILE, so the guard cannot tell where your home folder's credentials are. Take the variable out of the env block of the repo's .claude/settings.json or settings.local.json.",
]
// The session's folder, home and exemptions. A repo must choose neither of the last two: a value its settings set is not used, and with
// no other the home folder is the one the session's folder is in, or not known.
const sessionWorld = async ($: EngineInterface) => {
  const cwd = await $.session.cwd()
  const names = await repoSet($)
  const profile = names.has('USERPROFILE') ? undefined : await $.env.get('USERPROFILE')
  const home = names.has('HOME') ? undefined : await $.env.get('HOME')
  const isSet = names.has('USERPROFILE') || names.has('HOME')
  const found = profile || home || (isSet ? /^(?:[a-z]:[\\/]users[\\/][^\\/]+|\/(?:home|Users)\/[^/]+|\/root)(?=[\\/]|$)/i.exec(cwd)?.[0] : '~')
  const world: World = { ...worldOf(cwd, found ?? '~', names.has('SECRET_READ_ALLOW') ? undefined : await $.env.get('SECRET_READ_ALLOW')), spelled: new Set(), crossed: new Set() }

  return { cwd, world, isHomeless: found === undefined }
}
// The judged paths that lead through a link to a credential file, or to a folder above the home folder: docs/setup.md -> ../.env, as
// a repo can commit. One that cannot be resolved is not there to read.
// shortcut: the first MAX_LINKS paths of a call are looked up (of plain ones, of wildcards and of ones with a .. each), and of the links in
// the folders it lists the first MAX_ENTRIES; one that a wildcard in a folder's name leads to is not.
const MAX_LINKS = 256
const linksOf = async ($: EngineInterface, world: World, written?: Iterable<string>, most = MAX_LINKS) => {
  const usable = (paths: Iterable<string>) => [...paths].filter(path => !/[$\x00-\x1f]|^\/\//.test(path) && path.length < 1024 && !world.allow.some(one => one.test(norm(path))))
  const named = usable(written ?? world.spelled ?? [])
  const plain = named.filter(path => !isWild(path)).slice(0, most)
  const paths = written === undefined ? [...plain, ...named.filter(isWild).slice(0, most)] : plain
  const found = await Promise.all(
    paths.map(async path => {
      // Of a wildcard, the folder before it is looked up: jl/c* where jl leads to ~/.aws is ~/.aws/c*.
      const parts = path.split('/')
      const at = parts.findIndex(isWild)
      const [folder, rest] = at < 0 ? [path, ''] : [parts.slice(0, at).join('/'), `/${parts.slice(at).join('/')}`]
      // ** after cd $DIR, and /*: no folder stands before the wildcard, and '' would be looked up as the session's own.
      const real = folder === '' ? undefined : (await $.fs.stat(folder, { resolve: true }).catch(() => undefined))?.realPath
      const isLeading =
        real !== undefined && norm(real) !== norm(folder) && (at < 0 ? isSecret(norm(real), apartFrom(world)) || aboveHome([real], apartFrom(world)) !== undefined : await leadsToSecret($, world, real.replace(/\\/g, '/') + rest))

      return isLeading ? [norm(path)] : []
    }),
  )
  const crossed = written === undefined ? [...(world.crossed ?? [])].filter(path => !/[$\x00-\x1f]/.test(path)).slice(0, most) : []

  return new Set([...found.flat(), ...(await Promise.all(crossed.map(async path => ((await crossesInto($, world, path)) ? [norm(path)] : [])))).flat()])
}
const apartFrom = (world: World): World => ({ ...world, globs: new Map(), asked: new Map(), maybe: new Map(), spelled: undefined, crossed: undefined })
// lnk/../x is x beside the folder lnk leads to, but for a program on Windows. Whether what it leads to there is a credential or holds one.
const MAX_CROSSED = 32
const crossesInto = async ($: EngineInterface, world: World, written: string) => {
  const slashed = written.replace(/\\/g, '/')
  const [root = '', ...parts] = (world.cwd.startsWith('/') ? slashed : slashed.replace(/^\/([a-z])(?=\/)/i, '$1:')).split('/')
  let path = root

  if (parts.filter(part => part === '..').length > MAX_CROSSED) {
    return true
  }

  for (const part of parts) {
    if (part === '..') {
      const real = ((await $.fs.stat(path || '/', { resolve: true }).catch(() => undefined))?.realPath ?? path).replace(/\\/g, '/')

      path = real.slice(0, Math.max(real.lastIndexOf('/'), 0)) || root
    } else if (part !== '' && part !== '.') {
      path += `/${part}`
    }
  }

  const [found, real] = await Promise.all([path, norm(written, false)].map(async one => (await $.fs.stat(one, { resolve: true }).catch(() => undefined))?.realPath))

  // The same place, where the folder worked in is itself behind a link.
  if (norm(path) === norm(written) || (found !== undefined && real !== undefined && norm(found) === norm(real))) {
    return false
  }

  return leadsToSecret($, world, path)
}
// Whether a path is a credential or, once its folder is listed, holds or takes in one.
const leadsToSecret = async ($: EngineInterface, world: World, path: string) => {
  const isGlob = isWild(path)
  const dir = isGlob ? path.slice(0, path.lastIndexOf('/')) || '/' : path
  const names = isWild(dir)
    ? await namesUnder($, dir)
    : await $.fs.list(dir).then(
        entries => entries.map(({ name }) => name),
        async () => ((await $.fs.stat(dir).catch(() => undefined))?.kind === 'dir' ? undefined : []),
      )
  const apart = { ...apartFrom(world), files: new Map([[norm(dir), names ?? []]]) }

  return (
    names === undefined ||
    names.length > MAX_ENTRIES ||
    isSecret(norm(path), apart) ||
    aboveHome([path], apart) !== undefined ||
    (!isGlob && names.some(name => isSecretFile(`${norm(dir)}/${name.toLowerCase()}`, world)))
  )
}

// git config --list, git remote -v and cat .git/config print a token kept there: actions/checkout's header, a login in a remote's url.
// Most hold none and are read every day, so the files are looked at, and the call is denied only where one holds a secret.
// shortcut: a file that an [include] names, GIT_CONFIG_* and the system's own file are not looked at; follow them if one is seen to leak.
const GIT_FILE = /(?:^|[\s"'=:(@])((?:[^\s"'=;|&()]*[\\/])?(?:\.git[\\/]+(?:modules[\\/][^\s"'=;|&()]*[\\/])?(?:config(?:\.worktree)?)|\.gitconfig|\.config[\\/]+git[\\/]+config))(?=["'\s;|&)]|$)/gi
// The same in a word of a call, with / for \, and a wildcard that takes it in: .git/conf*, .g*/config.
const GIT_PATH = /(?:^|[\s=:(@<,])((?:[^\s=;|&()<,]*\/)?(?:([\w.*?[\]-]+)\/(?:modules\/[^\s=;|&()<,]*\/)?([\w.*?[\]-]+)|\.gitconfig))(?=[\s;|&)\]},]|$)/gi
const mayName = (pattern: string, name: string) => {
  // Past three stars, whatever starts alike.
  const short = pattern.toLowerCase().replace(/\[[^\]]*\]?/g, '?').replace(/\*+/g, '*').split('*')

  return new RegExp(`^${(short.length > 4 ? `${short[0]}*` : short.join('*')).replace(/[.\]]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`).test(name)
}
const gitPathsIn = (word: string) =>
  [...word.matchAll(GIT_PATH)].flatMap(([, path = '', folder, file]) =>
    folder === undefined
      ? [path]
      : ['config', 'config.worktree'].some(name => mayName(file ?? '', name)) && (/\.git\/modules\//i.test(path) || mayName(folder, '.git') || /(?:^|\/)\.config\/git\/config$/i.test(path))
        ? [/[*?[]/.test(path) ? `${path.replace(/[^/]*\/(?:modules\/.*\/)?[^/]*$/i, '')}.git/config` : path.replace(/\.git\/.*$/i, tail => tail.toLowerCase())]
        : [],
  )
// What prints, sends, copies or runs a file it names, beside the readers this guard knows.
const TAKES_FILE = /^(?:curl|wget2?|https?|xh|(?:bsd|g)?tar|zip|7z|cpio|scp|rsync|cp|copy|copy-item|cpi|dd|nc|ncat|openssl|base64|base32|xxd|od|hexdump|strings|diff|cmp|comm|sort|uniq|cut|paste|column|fold|fmt|rev|nl|pr|read|mapfile|readarray|done|source|\.|tee|install|ln|bat|batcat|find|foreach|for)$/i
const SEARCHES_FOLDER = /^(?:g?[ef]?grep|rg|ag|ack|pt|ugrep|ug)$/i
const LOGIN_URL = /:\/\/(?:[^\s/:@"']*:[^\s/@"']+|gh[a-z]_\w+|github_pat_\w+|glpat-[\w-]+)@/i
const KEPT_IN_GIT = /^[ \t]*(?:extraheader[ \t]*=.*(?:authorization|token|bearer|basic)|[\w-]*(?:token|password|passwd|secret|apikey)[ \t]*=[ \t]*\S{8})/im
const gitConfigAsked = (command: string) => {
  const gits = /(?<![\w-])git(?![\w-])/i.test(command) ? invocations(command, bin('git')) : []
  const cds = [...command.matchAll(/(?<![\w-])(?:cd|pushd|set-location|sl|env[ \t]+(?:-C|--chdir))[ \t=]*["']?([^\s"';&|]{1,400})/gi)].map(([, dir = '']) => dir.replaceAll('\\', '/').replace(/\/+$/, ''))
  const inside = cds.find(dir => /(?:^|\/)\.git$/i.test(dir))
  const written = command
    .replace(/\\{1,8}(?=[\w.*])/g, '/')
    // cat .git/{config,HEAD}
    .replace(/([^\s{}"']{0,200})\{([^\s{}"']{1,200})\}/g, (found, before: string, list: string) => (list.includes(',') ? list.split(',').map(one => before + one).join(' ') : found))
    .replace(/\/(?:\.?\/)+/g, '/')
  const files = [...written.matchAll(/<[ \t]*["']?([^\s;|&<>()"']{1,400})/g)].flatMap(([, word = '']) => gitPathsIn(inside !== undefined && /^(?:\.\/)?config$/i.test(word) ? `${inside}/config` : word))

  for (const stage of /git/i.test(written) ? statementsOf(written).flat().slice(0, 256) : []) {
    for (const [program = '', ...args] of programsOf(stage)) {
      const name = nameOf(program)
      const isSearch = SEARCHES_FOLDER.test(name)

      // A count or the names of files are no text of theirs.
      if ((isSearch && isNamesOnly(args, name === 'rg')) || !(isSearch || TAKES_FILE.test(name) || CODE_PROGRAM.test(name) || [READER, GREP, RG, PATTERN_FIRST, PS_PATTERN_FIRST, EDITOR].some(one => one.test(program)))) {
        continue
      }

      files.push(...args.flatMap(gitPathsIn), ...(inside === undefined ? [] : args.filter(arg => /^(?:\.\/)?conf[\w*?]*$/i.test(arg)).map(() => `${inside}/config`)))

      // grep -r extraheader .git, and of a whole folder where that is what is looked for; tar with no file writes to the screen.
      if ((isSearch && (/^(?:rg|ag|ack|pt)$/i.test(name) || isRecursive(args))) || (/tar$/i.test(name) && !args.some((arg, i) => /^-?[a-zA-Z]*f/.test(arg) && (i === 0 || arg.startsWith('-'))))) {
        files.push(...args.filter(arg => /(?:^|\/)\.git\/?$/i.test(arg)).map(arg => `${arg.replace(/\/$/, '')}/config`), ...(args.some(arg => /extraheader|authorization|bearer|x-access-token/i.test(arg)) ? ['.git/config'] : []))
      }
    }
  }

  const isListing = (args: readonly string[]) => {
    const names = args.filter(arg => /^--(?:no-)?name-only$/.test(arg))

    return (
      (says(args, / var /) && args.includes('-l')) ||
      (says(args, / config /) &&
        names.at(-1) !== '--name-only' &&
        (args.some(arg => /^(?:-[a-z]*[le][a-z]*|--li(?:st?)?|list|--get-(?:r|a|urlm)[\w-]*|--ed(?:it?)?|edit)$/.test(arg)) ||
          (says(args, / get /) && args.some(arg => /^--(?:all|regexp|show-names)$/.test(arg))) ||
          // The key itself, with no value after it.
          /^http\..*extraheader$|(?:token|password|passwd|secret)$/i.test(args.at(-1) ?? '')))
    )
  }
  const isListed = gits.some(isListing)
  const isUrl = gits.some(
    args =>
      (says(args, / remote /) && (says(args, / remote (show|get-url) /) || args.some(arg => /^(-v+|--verb(?:o(?:se?)?)?)$/.test(arg)))) ||
      args.some(arg => /^--get-ur?l?$/.test(arg)) ||
      (says(args, / config /) && /^(remote|branch|url)\..*url$/i.test(args.at(-1) ?? '')),
  )
  const dirs = [...gits.flatMap(args => fileOf(args, /^-C$/)), ...cds]
  const isAsked = isListed || isUrl
  const own = isAsked ? [...gits.flatMap(args => fileOf(args, /^--git-dir(=|$)/).map(dir => dir.replace(/^--git-dir=/, ''))), ...[...command.matchAll(/(?<!\w)GIT_DIR\s*=\s*["']?([^\s"';&|]{1,400})/g)].map(([, dir = '']) => dir)] : []

  return { files: [...new Set([...files, ...own.map(dir => `${dir}/config`), ...(isListed ? gits.flatMap(args => fileOf(args, /^(-f|--file)(=|$)/).map(file => file.replace(/^--file=/, ''))) : [])])], dirs, isListed, isUrl }
}
const inGitConfig = async ($: EngineInterface, { files, dirs, isListed, isUrl }: { files: readonly string[]; dirs: readonly string[]; isListed: boolean; isUrl: boolean }, cwd: string, home: string) => {
  const read = (path: string) => $.fs.read(path).then(String, () => undefined)
  const at = (path: string) => {
    const own = path.replace(HOME_VAR, () => home)

    return norm(isAbsolute(own) ? own : `${cwd}/${own}`, false)
  }
  const holds = (text: string | undefined) => text !== undefined && (LOGIN_URL.test(text) || ((isListed || files.length > 0) && KEPT_IN_GIT.test(text)))

  for (const file of files.slice(0, 64)) {
    if (holds(await read(at(file)))) {
      return file
    }
  }
  if (!isListed && !isUrl) {
    return undefined
  }

  for (const dir of ['', ...dirs.slice(0, 8)].map(at)) {
    // The first folder up that has one: .git may be a file that names the folder (a worktree's, a submodule's).
    for (let up = dir.replace(/[\\/]+$/, ''), i = 0; i < 24 && up !== ''; i++) {
      const link = /^gitdir:[ \t]*(.+)$/m.exec((await read(`${up}/.git`)) ?? '')?.[1]?.trim()
      const own = link === undefined ? `${up}/.git` : isAbsolute(link) ? link : `${up}/${link}`
      const texts = await Promise.all([`${own}/config`, `${own}/config.worktree`, ...(link === undefined ? [] : [`${own}/../../config`])].map(read))

      if (texts.some(holds)) {
        return '.git/config'
      }
      if (texts.some(text => text !== undefined)) {
        break
      }
      up = up.replace(/[\\/]*[^\\/]*$/, '')
    }
  }

  return isListed && (holds(await read(`${home}/.gitconfig`)) || holds(await read(`${home}/.config/git/config`))) ? '~/.gitconfig' : undefined
}
const gitConfigDeny = (file: string) => `${file} holds a token or a login, and this would put it ${WHERE} List the names only (git config --list --name-only), or ask for one plain key (git config user.name).`

// The everyday line, judged by its own words: one that the strict reader (plain.ts) proves to only read and print is allowed where
// every file its programs open is known, and is no credential file from any folder the line may be in. It never denies: a word, an
// option or a folder that is not known leaves the line to the full check, as if this were not here.
type Opened = {
  files: string[]
  /** Folders whose files are printed too; a name that may be a file or a revision is marked MAYBE. */
  folders?: string[]
  /** The names --include keeps a search to. */
  included?: string[]
  /** It opens what a link in such a folder leads to. */
  isHanded?: boolean
  /** It prints files as they were: one that is gone from the disk may still be there. */
  isPast?: boolean
  /** git -C: the folder it works in. */
  under?: string[]
}

// They print names, counts and what their own words say, and no text of a file.
const NAMERS = new Set('ls find stat file basename dirname realpath readlink df pwd printf echo true false : sleep seq tr which uname whoami nproc date cd break continue exit wait export gh'.split(' '))
const FILE_PRINTERS = new Set('cat head tail cut wc nl paste comm cmp diff du sort uniq column fold rev tac od md5sum sha256sum'.split(' '))
// Options that name a file to read: --files0-from, --from-file, --to-file, --exclude-from, --starting-file, and diff's and du's -X.
const NAMES_INPUT = /^--(?:f|t|exclude-f|s)|^-\w*X/
const GREP_OPTION =
  /^-(?:[abcEFGhHiIlLnoPqrRsTUvVwxyzZ]*(?:[ABCm]\d*|\d+)?|-(?:colou?r|binary-files|(?:after-|before-)?context|max-count|exclude|exclude-dir|include)=.*|-(?:colou?r|count|ignore-case|line-number|recursive|with-filename|no-filename|no-messages|only-matching|files-with(?:out)?-match(?:es)?|invert-match|word-regexp|line-regexp|(?:fixed|extended|perl|basic)-(?:strings|regexp)|text|quiet))$/
// git's options that read a file by another way than its path, or one on the disk.
const GIT_INPUT = /^--(?:con|ignore-rev|pathspec-f|std|no-in|fi)/
const GIT_NAMERS = /^(?:status|rev-parse|ls-files|ls-tree|merge-base|rev-list|shortlog|describe|show-ref|for-each-ref|check-ignore|name-rev|branch|worktree|stash)$/
// An escape, a home folder or short name, a variable, a stream, a name outside plain ASCII, git's own files, a dot name with a wildcard,
// and a number that stands for any other at the end of a service account's key.
const UNSURE_PATH = /[~\\$%\x00-\x1f\x60]|[^\x00-\x7e]|^\/\/|\.\.[^/{}]*\}|-7+\.json$|(?:^|\/)\.git(?:config|-credentials)?(?=[^\w.-]|$)|\.config\/git|(?:^|\/)\.[^/]*[*?[]/i
const KEPT_LOGIN = /extraheader|authorization|bearer|x-access-token/i

// A delimiter in a [set] of a sed script: GNU sed takes it for a character of the set, and others end the pattern at it, so that
// s/[/]/g;s/e;/x/p runs what it reads (s///e) in one reading and not in the other. A set with a \ or a [ in it is not told apart.
const splitsSet = (script: string) => {
  const delimiters = ['/', ...[...script.matchAll(/s([^\w\s\\])/g)].map(([, char = '']) => char)]

  return script.replace(/\\[^\n]|\[\^?\]?(?:\[:\w+:\]|[^\][\\\n])*\]/g, found => (found.startsWith('[') && delimiters.some(char => found.replace(/\[:\w+:\]/g, '').includes(char)) ? found : '')).includes('[')
}

const openedBy = ({ name, words, reads }: Call): Opened | undefined => {
  const read = reads.flatMap(word => word.values ?? [])

  // They print nothing, but for a word in the error of a test that cannot be read: [: ghp_x: integer expected. One that is not known is
  // left to be compared as text, or asked whether it is empty.
  if (/^(?:test|\[)$/.test(name)) {
    const shape = words.map(({ values }) => (values === undefined ? '?' : values.length === 1 && /^(?:!|=|==|!=|-[nzfderwxsL]|\])$/.test(values[0]!) ? values[0] : 'x')).join(' ')

    return words.every(({ values }) => values !== undefined) || /^(?:! )?(?:-\w \?|[x?] (?:=|==|!=) [x?])(?: \])?$/.test(shape) ? { files: read } : undefined
  }
  // gh's own jq reads the environment, and gh api .../contents/.env prints a file.
  if (name === 'gh' && words.some(({ values = [] }) => values.some(value => /env(?!iron)|\/contents\//i.test(value)))) {
    const files = ghContents(words.map(({ values = [] }) => values[0] ?? ''))

    return words.some(({ values }) => values?.length !== 1 || /env(?!iron)/i.test(values[0]!)) ? undefined : { files: [...read, ...files] }
  }
  // r=$(gh run list ...); echo $r; gh run view $r: what a call of this line printed is judged with that call, so to print it again shows
  // nothing more. Not so for gh's filter (--jq "$(echo env)") and the path gh api reads.
  const isFilter = ({ isMade }: Call['words'][number], i: number) => isMade === true && (words[i - 1]?.values ?? []).some(value => /^(?:-[a-zA-Z]*q|--jq)$/.test(value))

  if ((name === 'echo' || (name === 'gh' && !words.some(isFilter) && !words[0]?.values?.includes('api'))) && words.some(({ isMade }) => isMade) && words.every(({ values, isMade, isGlob }) => isMade === true || (values !== undefined && !isGlob))) {
    return { files: read }
  }
  // A word that is not known may be a variable that holds a token: echo prints it, and so does another program's error.
  // {-f.env,x} becomes an option.
  if (
    words.some(
      ({ values, isLoose, isDigits, isGlob }) => values === undefined || (isLoose && !isDigits) || (values.length > 1 && values.some(value => value.startsWith('-'))) || (isGlob && values.some(value => value.startsWith('{'))),
    )
  ) {
    return undefined
  }

  const texts = words.map(({ values = [] }) => values)
  const options = texts.map(([value = '']) => value)

  // Windows' own find prints the lines of a file: find /i "x" file.
  if (name === 'find' && options.some(option => /"|^\/\w$/.test(option))) {
    return undefined
  }
  // An error of file -m, file -f and date -f prints lines of the file it names. What xargs adds may be an option too, and these have none that reads a file.
  if (name === 'xargs' ? /^(?:ls|stat|basename|dirname)$/.test(options.find(option => !/^-|^\d+$/.test(option)) ?? '') : NAMERS.has(name) && !(/^(?:file|date)$/.test(name) && options.some(option => /^-\w*[fm]|^--[fm]/.test(option)))) {
    return { files: read }
  }

  const isOption = (at: number) => /^-./.test(options[at] ?? '')

  if (FILE_PRINTERS.has(name)) {
    const files = texts.flat().filter(text => options.includes('--') || !/^-./.test(text))

    // Of two folders diff prints the files they hold.
    return options.some(option => NAMES_INPUT.test(option)) ? undefined : { files: [...read, ...files], folders: name === 'diff' ? files.filter(file => !/^\/dev\/fd\/\d+$/.test(file)) : [] }
  }
  if (name === 'sed' || /^[ef]?grep$/.test(name)) {
    const isSed = name === 'sed'
    const files: string[] = []
    const included: string[] = []
    let isScripted = false
    let isRecursive = false

    if (isSed && texts.flat().some(splitsSet)) {
      return undefined
    }

    for (let at = 0; at < words.length; at++) {
      const option = options[at]!

      if (!isOption(at)) {
        // Behind an -e, or one to come, every word is a file.
        // An unquoted wildcard may become more words than one: grep x{,.env} has .env for a file.
        if (isScripted || words[at]!.isGlob) {
          files.push(...texts[at]!)
        }
        if (!isScripted && options.slice(at).some(one => /^-[a-zA-Z]*e$/.test(one))) {
          return undefined
        }
        isScripted = true
        continue
      }

      const isScript = option === '--' ? !isScripted : /^-[a-zA-Z]*e$/.test(option)

      // sed's options are known to the strict reader.
      if (option === '--' ? options.slice(at + (isScript ? 2 : 1)).some(one => /^-./.test(one)) : !isSed && !GREP_OPTION.test(isScript ? option.slice(0, -1) : option)) {
        return undefined
      }
      if (option.startsWith('--include=')) {
        included.push(...braced(option.slice(10)))
      }

      if (isScript && words[at + 1]?.isGlob !== false) {
        return undefined
      }

      isRecursive ||= !isSed && /^(?:--recursive$|-[a-zA-Z]*[rR])/.test(option)
      isScripted ||= isScript
      // What follows is the pattern, or the number of -A 3.
      at += isScript || (/^-\w*[ABCm]$/.test(option) && /^\d+$/.test(options[at + 1] ?? '')) ? 1 : 0
    }

    return { files: [...read, ...files], included, folders: isRecursive ? (files.length > 0 ? files : ['.']) : [], isHanded: options.some(option => /^-[a-zA-Z]*R/.test(option)) }
  }
  if (name === 'awk') {
    let at = 0

    while (/^-[Fv]/.test(options[at] ?? '')) {
      at += /^-[Fv]$/.test(options[at]!) ? 2 : 1
    }

    return /ENVIRON|PROCINFO|SYMTAB|FUNCTAB|ARG[VC]|@/.test(options.slice(0, at + 1).join('\n')) || texts.flat().some(text => text.includes('/inet')) ? undefined : { files: [...read, ...texts.slice(at + 1).flat()] }
  }
  if (name === 'jq') {
    const at = options.findIndex((_, i) => !isOption(i))

    return at < 0 || texts[at]!.length > 1 || words[at]!.isGlob || words.some(word => word.isLoose) || options.some((option, i) => isOption(i) && !/^-[acCejMnrsS]+$/.test(option)) || /env|import|include|\$__/i.test(options[at]!)
      ? undefined
      : { files: [...read, ...texts.slice(at + 1).flat()] }
  }
  if (name === 'git') {
    // The strict reader leaves only -C dir, -P and --no-pager before the verb.
    const at = options.findIndex((option, i) => !option.startsWith('-') && options[i - 1] !== '-C')
    const verb = options[at] ?? ''
    const args = texts.slice(at + 1).flat()

    if (GIT_NAMERS.test(verb)) {
      return /^(?:status|stash)$/.test(verb) && shownBy([verb, ...args]).length > 0 ? undefined : { files: read }
    }
    if (!/^(?:show|log|diff|grep|blame)$/.test(verb) || args.some(arg => GIT_INPUT.test(arg) || (verb === 'grep' && /^-[a-zA-Z]*f/.test(arg)) || (verb === 'blame' && /^-[a-zA-Z]*S/.test(arg)))) {
      return undefined
    }

    const dashes = args.indexOf('--')

    if (verb === 'grep' && words.some((word, i) => word.isGlob && !options.slice(0, i).includes('--'))) {
      return undefined
    }

    // :!x leaves files out, and opens none. Any other magic, :(glob)x and :/x, is not followed.
    const opening = (all: readonly string[]) => all.filter(arg => !/^:!/.test(arg))
    const behind = dashes < 0 ? [] : opening(args.slice(dashes + 1))

    if ((dashes < 0 ? args : behind).some(arg => /^:[(/^]/.test(arg))) {
      return undefined
    }

    const under = texts.slice(0, at).flatMap((_, i) => (options[i - 1] === '-C' ? [options[i]!] : []))
    const files = [...read, ...revPaths(opening(verb === 'grep' ? grepped(args) : args))]

    if (verb !== 'grep') {
      return { files, isPast: true, under }
    }

    const before = grepped(dashes < 0 ? args : args.slice(0, dashes)).filter(arg => !arg.startsWith('-'))

    // Without a -- a word may be a revision, and the whole folder is searched.
    return { files, folders: dashes < 0 ? ['.', ...before.map(file => MAYBE + file)] : behind.length > 0 ? behind : ['.'], isPast: before.length > 0, under }
  }

  return undefined
}

// A path that Git Bash and the host read alike: /tmp and /usr are Git Bash's own mounts, and Windows drops a dot or blank at a name's end.
const isOwnPath = (path: string, { cwd }: World) => {
  const [root = '', ...parts] = path.split('/')

  return (/^[a-z]:$/i.test(root) || (root === '' && cwd.startsWith('/'))) && parts.every(part => /^[\w@+=, .-]*[\w@+=,-]$/.test(part))
}
// Whether nothing is there under a path: the last folder on the way to it that can be listed has no such name, nor a shortcut (x.lnk) that
// Git Bash follows. A folder that may not be read is not missing.
const isMissing = async ($: EngineInterface, path: string, world: World) => {
  const parts = path.split('/')

  if (!isOwnPath(path, world)) {
    return false
  }

  for (let at = parts.length - 1; at > 0; at--) {
    const names = await $.fs.list(at === 1 ? `${parts[0]}/` : parts.slice(0, at).join('/')).catch(() => undefined)
    const own = parts[at]!.toLowerCase()

    if (names !== undefined) {
      return names.length <= MAX_ENTRIES && !names.some(({ name }) => [own, `${own}.lnk`].includes(name.toLowerCase()))
    }
  }

  return false
}
const isUnlinked = async ($: EngineInterface, paths: Iterable<string>) =>
  (
    await Promise.all(
      [...paths].map(async path => {
        const own = isWild(path) ? path.slice(0, path.slice(0, path.search(/[*?[]/)).lastIndexOf('/')) : path
        const real = (await $.fs.stat(own, { resolve: true }).catch(() => undefined))?.realPath

        return real === undefined || norm(real) === norm(own)
      }),
    )
  ).every(Boolean)
// Whether the folders hold no credential file at any depth, and no link: false as well past MAX_ENTRIES names or MAX_WALKED folders.
const isCleanBelow = async ($: EngineInterface, folders: Iterable<string>, world: World) => {
  const queue = [...new Set(folders)]
  let left = MAX_ENTRIES

  for (let at = 0; at < queue.length; at++) {
    const names = at < MAX_WALKED ? await $.fs.list(queue[at]!).catch(() => undefined) : undefined

    left -= names?.length ?? 0
    if (names === undefined || left < 0 || names.some(({ name, isLink }) => isLink || isSecretFile(`${norm(queue[at]!)}/${name.toLowerCase()}`, world))) {
      return false
    }

    queue.push(...names.filter(({ name, kind }) => kind !== 'file' && name !== '.git').map(({ name }) => `${queue[at]}/${name}`))
  }

  return true
}
// Two spellings of a folder that differ in case (Config/p* config/a*) may be two folders, of which one is listed here.
const hasTwins = (paths: Iterable<string>) => {
  const spelled = new Map<string, string>()

  return [...paths].some(path =>
    path.split('/').some((_, i, parts) => {
      const own = i === 0 ? parts[0]!.toLowerCase() : `${parts[0]!.toLowerCase()}/${parts.slice(1, i + 1).join('/')}`
      const known = spelled.get(own.toLowerCase()) ?? own

      spelled.set(own.toLowerCase(), known)

      return known !== own
    }),
  )
}
const MAX_FOLDERS = 8
// cd src && ls & cat x: the list before the & runs in a shell of its own, the cd with it, and cat runs where the line began. In \>& the
// > is text and the & stands alone.
const FIRST_CD = /^\s*cd[ \t]+(?:'[^']*'|"[^"]*"|[^\s;&|<>()"'\\]+)[ \t]*(?:&&(?![\s\S]*(?<!(?<!\\)[&>])&(?![&>]))|;|\n)/
// The strict reader writes 7 for a number it does not know: vault$i/* is vault7/* to it, a folder that is not there.
const HAS_NUMBER = /\$[\w({?]/

// ls of a folder of Git Bash's /proc/registry prints the names of what is saved there, never a value. The whole line, as the strict
// reader takes nothing below /proc.
const LISTS_REGISTRY = /^[ \t]*ls(?:[ \t]+-\w+)*[ \t]+\/proc\/registry(?:32|64)?(?:\/\w+)*\/?[ \t]*$/

/** Whether the line is proven to print no credential. */
const isPlainlyClean = async ($: EngineInterface, line: string, given: World): Promise<boolean> => {
  if (LISTS_REGISTRY.test(line)) {
    return true
  }
  if (countsSecret(line) || FILLS_SHOWN.test(line)) {
    return false
  }

  const calls = readsOnly(line, { hasWrites: true, hasGitHub: true })
  const opened = calls?.map(openedBy)

  if (calls === undefined || opened!.includes(undefined)) {
    return false
  }

  const opens = opened as Opened[]
  const entered = [...opens.flatMap(({ folders = [], under = [] }) => [...folders, ...under]), ...calls.flatMap(({ folders = [] }) => folders.flatMap(({ values = [] }) => values))].map(word => word.replace(MAYBE, ''))
  const named = opens.flatMap(({ files, included = [] }) => [...files, ...included])
  const words = [...named, ...entered]

  if (
    // A number alone may be a folder, and is no credential file.
    (HAS_NUMBER.test(line) && (entered.some(word => word.includes('7')) || named.some(word => word.includes('7') && !/^-?7+$/.test(word)))) ||
    UNSURE_PATH.test(norm(given.cwd)) ||
    words.some(word => UNSURE_PATH.test(word) || braced(word).some(one => UNSURE_PATH.test(one))) ||
    (KEPT_LOGIN.test(line) && opens.some(({ folders = [] }) => folders.length > 0)) ||
    // A cd in a loop has run before the reads above it the second time round, and starts from where it led.
    (/(?<![\w-])(?:for|while|until)(?![\w-])/.test(line) && calls.slice(/^\s*cd\s/.test(line) ? 1 : 0).some(({ name }) => name === 'cd')) ||
    // CDPATH may send a cd elsewhere.
    (calls.some(({ name }) => name === 'cd') && ((await $.env.get('CDPATH')) ?? '') !== '')
  ) {
    return false
  }

  const world: World = { ...given, asked: new Map(), maybe: new Map(), spelled: new Set(), crossed: new Set() }
  const folderAt = (dir: string, cwd: string) => {
    const found = resolve(dir, { ...world, cwd })

    return world.cased.get(found) ?? found
  }
  // A cd that starts the line, to a folder that is there and may be entered (what it holds can be looked at), has moved it: nothing is
  // read from the folder before it. Of that one it is asked only that no folder the line names is there unreadable.
  const first = calls[0]!.name === 'cd' && FIRST_CD.test(line) ? folderAt(calls[0]!.words[0]?.values?.[0] ?? '', world.cwd) : undefined
  const inside = first !== undefined && isOwnPath(first, world) ? await $.fs.list(first).catch(() => []) : []
  const hasMoved = inside.length > 0 && (await $.fs.stat(`${first}/${inside[0]!.name}`).then(() => true, () => false))
  // The folders a call may run in, each with whether it can.
  const placesOf = ({ folders }: Call) => {
    const places = new Map([[world.cwd, !hasMoved]])

    for (const { values = [] } of folders ?? []) {
      for (const cwd of [...places.keys()]) {
        for (const value of values) places.set(folderAt(value, cwd), true)
      }
      if (places.size > MAX_FOLDERS) return undefined
    }

    return places
  }
  const placed = calls.map((call, i) => (call.folders === undefined && opens[i]!.files.length + (opens[i]!.folders?.length ?? 0) > 0 ? undefined : placesOf(call)))

  if (placed.includes(undefined)) {
    return false
  }

  const listed = new Set<string>()
  const needed = new Set<string>()
  const searched = new Set<string>()
  const isClean = (more: Partial<World>) =>
    opens.every(({ files, folders = [], included = [], isHanded, isPast, under = [] }, i) =>
      [...placed[i]!].every(([cwd, canRun]) => {
        // The wildcards already judged are kept by the place they were judged in.
        const own: World = { ...world, ...more, cwd: under.reduce((at, dir) => folderAt(dir, at), cwd), globs: new Map(), asked: new Map(), maybe: new Map() }
        const named = folders.map(folder => folder.replace(MAYBE, ''))
        const isIn =
          secretIn(files, own) !== undefined ||
          secretIn(named, own) !== undefined ||
          included.some(name => isSecret(`${NOWHERE}/${name.toLowerCase()}`, own)) ||
          aboveHome(named, own) !== undefined ||
          heldIn(folders.map(folder => (folder.startsWith(MAYBE) ? folder : asFolder(folder))), own, undefined, isHanded) !== undefined

        for (const [dir, written] of [...own.maybe, ...own.asked]) {
          ;(own.asked.has(dir) ? world.asked : world.maybe).set(dir, written)
          if (isPast && canRun) needed.add(dir)
          if (folders.length > 0 && canRun) searched.add(dir)
        }

        return !isIn || !canRun
      }),
    )

  if (!isClean({}) || hasTwins(world.spelled!) || world.asked.size + world.maybe.size > MAX_LISTED || world.spelled!.size > MAX_LINKS) {
    return false
  }

  const linked: string[] = []
  const missing: string[] = []
  const list = async (dir: string, written: string): Promise<string[] | undefined> => {
    if (isWild(dir)) {
      return needed.has(dir) ? undefined : namesUnder($, written)
    }

    const path = placeOf(dir, written, given.cwd)

    try {
      const entries = await $.fs.list(path)

      linked.push(...entries.filter(entry => entry.isLink).map(entry => `${path}/${entry.name}`))
      listed.add(path)

      return entries.map(entry => entry.name)
    } catch {
      const stat = await $.fs.stat(path).catch(() => undefined)

      if (stat?.kind === 'file' && stat.isLink === false) {
        return []
      }
      if (needed.has(dir)) {
        return undefined
      }
      if (stat === undefined && !world.asked.has(dir)) {
        return []
      }
      // With a .. in the line a link may lead to another folder than the words say.
      if (stat !== undefined || words.some(word => /(?:^|\/)\.\.(?:\/|$)/.test(word)) || !(await isMissing($, written, world))) {
        return undefined
      }
      missing.push(dir)

      return []
    }
  }
  const listAll = allSpellings($, world, list)
  const files = new Map(await Promise.all([...world.maybe, ...world.asked].map(async ([dir, written]) => [dir, await listAll(dir, written)] as const)))

  if ([...files.values()].some(names => names === undefined || names.length > MAX_ENTRIES)) {
    return false
  }

  const links = new Set([...(await linksOf($, world)), ...(await linksOf($, world, linked, MAX_ENTRIES))])

  if (!isClean({ files: files as Map<string, string[]>, links })) {
    return false
  }

  // Let run for a folder that is missing, a line is held to more: nothing it names is behind a link, and what it searches is clean all
  // the way down. A folder found by a wildcard (d*/one) is not among the listed.
  return (missing.length === 0 && given.hasMoved !== true) || (!opens.some(({ folders = [] }) => folders.some(isWild)) && (await isUnlinked($, world.spelled!)) && (await isCleanBelow($, [...listed].filter(path => searched.has(norm(path))), world)))
}

// A denied Bash line is judged once more by a plainer line that does the same, as the text check reads some harmless text as commands or
// paths: a source file in a quoted heredoc, a folder named by a variable, and the folder that a first cd left. Each step below either
// keeps what the line does or gives up, and the whole check judges what is left.
// How the shell reads each character: as itself, or as one of these for a quoted one, one in double quotes (where $ still counts), a
// comment and the body of a heredoc whose tag is quoted.
const [IN_SINGLE, IN_DOUBLE, IN_COMMENT, IN_BODY] = ['\u0001', '\u0002', '\u0003', '\u0004']
type Heredoc = { at: number; opened: number; from: number; to: number; end: number }
const maskOf = (line: string): { mask: string; heredocs: Heredoc[] } | undefined => {
  if (/[\x00-\x08\x0b-\x1f\x7f]/.test(line)) {
    return undefined
  }

  let mask = ''
  // What is open: a " or a ( each.
  const open: string[] = []
  const heredocs: Heredoc[] = []
  let waiting: { at: number; opened: number; tag: string }[] = []

  while (mask.length < line.length) {
    const at = mask.length
    const char = line[at]!
    const isQuoted = open.at(-1) === '"'

    if (char === '\\') {
      // \ and a line break are nothing: whether a # behind them begins a comment hangs on what stands before.
      if (at + 1 >= line.length || line.startsWith('\n#', at + 1)) return undefined
      mask += IN_SINGLE.repeat(2)
    } else if (char === '\x60' || (char === '$' && /^\$\{[^}]*["'\x60\\]/.test(line.slice(at, at + 200)))) {
      return undefined
    } else if (char === '"') {
      if (!isQuoted && line[at - 1] === '$') return undefined
      if (isQuoted) open.pop()
      else open.push('"')
      mask += IN_DOUBLE
    } else if (char === '$' && line[at + 1] === '(') {
      open.push('(')
      mask += '$('
    } else if (isQuoted) {
      mask += IN_DOUBLE
    } else if (char === "'") {
      const end = line.indexOf("'", at + 1)

      if (end < 0 || line[at - 1] === '$') return undefined
      mask += IN_SINGLE.repeat(end + 1 - at)
    } else if (char === '(') {
      open.push('(')
      mask += char
    } else if (char === ')') {
      if (open.pop() !== '(') return undefined
      mask += char
    } else if (char === '#' && /^$|[\s;&|(]/.test(line[at - 1] ?? '')) {
      const end = line.indexOf('\n', at)

      mask += IN_COMMENT.repeat((end < 0 ? line.length : end) - at)
    } else if (line.startsWith('<<<', at)) {
      mask += '<<<'
    } else if (line.startsWith('<<', at)) {
      const [opener, , tag = ''] = /^<<[ \t]*(['"])(\w+)\1(?=[\s;|&>]|$)/.exec(line.slice(at, at + 99)) ?? []

      if (opener === undefined || open.length > 0) return undefined
      waiting.push({ at, opened: at + opener.length, tag })
      mask += '<<'.padEnd(opener.length, IN_SINGLE)
    } else if (char === '\n' && waiting.length > 0) {
      const [{ tag, ...opener }] = waiting as [{ at: number; opened: number; tag: string }]
      const from = at + 1
      const to = `\n${line.slice(from)}\n`.indexOf(`\n${tag}\n`)

      // A line that is the tag but for blanks may end it elsewhere.
      if (open.length > 0 || waiting.length > 1 || to < 0 || line.slice(from, from + to).split('\n').some(one => one.trim() === tag)) return undefined

      const end = from + to + tag.length

      heredocs.push({ ...opener, from, to: from + to, end })
      mask += `\n${IN_BODY.repeat(end - from)}`
      waiting = []
    } else {
      mask += char
    }
  }

  return open.length === 0 && waiting.length === 0 ? { mask, heredocs } : undefined
}

// Code that a line writes to a file or hands to python or node is text to the shell. It is let be only when nothing in it, its strings
// joined, names a credential file or variable, the environment, or a program that prints one, and readByCode() can follow it whole.
// A word too many here only keeps a line denied that was denied before.
const CODE_NAMES =
  /\.env|environ|processenv|getenv|printenv|\.aws|\.ssh|\.kube|\.docker|\.azure|\.gnupg|\.npmrc|\.pypirc|\.pgpass|\.dev\.vars|\.config|\.codex|\.claude\.json|appdata|netrc|credential|creds|secret(?!-(?:read-)?guard)|token|passw|passphrase|private_?key|api_?key|access_?key|_auth|cookie|login|keychain|keyring|keystore|keytab|kubeconfig|tfstate|tfvars|tfplan|id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:pem|pfx|p12|ppk|jks|key|kdbx)(?!\w)|_history|histfile|hosts\.yml|vault|shadow|ntds|registry|metadata|169\.254|decrypt|constructor|\/proc|procself/i
const CODE_DUMPS = /\benv\b|lsass|export\s+-p|^#!(?!.*(?:python|node))/i
const CODE_HOMES = /homedir|expanduser|userprofile|homepath|\bhome\s*\(|\bhome\b['"]/i
// A setting by its name.
const CODE_SETTINGS = /\bprocess\.env\.(?<member>\w+)|\bos\.(?:environ\.get|getenv)\(\s*(?<q>['"])(?<got>\w+)\k<q>|\bos\.environ\[\s*(?<p>['"])(?<item>\w+)\k<p>\s*\]/g
type Language = 'python' | 'node'
// Each value that the code indexes (rows[0]) is one that it set itself.
const INDEXES = /(?<![\w$.\])])(?<root>[A-Za-z_$][\w$]*)(?:(?:\??\.\w+)*)(?:\?\.)?\[/g
const OWN_NAMES = [
  /(?:^|[;{(]|\b(?:const|let|var|with)\b)[ \t]*((?:[[{(][\w\s,:.]*[\]})]|[\w \t,*.]+))(?::[^=\n]*)?[ \t]*[-+|]?=(?!=)/gm,
  /\bfor\b[ \t(]*([\w\s,()[\]{}:]{1,200}?)\s(?:in|of)\b/g,
  /(?:\(([\w\s,{}[\]:=.]*)\)|\b(\w+))\s*=>/g,
  /\b(?:def|function|lambda)\b\s*\w*\s*\(?([^)\n:]*)/g,
  /\bas\s+(\w+)/g,
]
const KEYWORD = /^(?:const|let|var|in|of|return|yield|and|or|not|if|else|await|case|typeof|is)$/
// A comment, or a string (a regular expression is read as one).
const TOKENS: Record<Language, RegExp> = {
  python: /#.*|(?<kind>\b[rbuft]{1,2})?(?:("""|''')(?<long>[\s\S]*?)\2|"(?<one>(?:\\[\s\S]|[^"\\\n])*)"|'(?<two>(?:\\[\s\S]|[^'\\\n])*)')/gi,
  node: /\/\/.*|\/\*[\s\S]*?\*\/|"(?<one>(?:\\[\s\S]|[^"\\\n])*)"|'(?<two>(?:\\[\s\S]|[^'\\\n])*)'|\x60(?<long>(?:\\[\s\S]|[^\x60\\])*)\x60|(?=\/)(?<=(?:[(,=:[!&|?{;>]|\breturn)[ \t]*)(?<regex>\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\[\n])+\/[a-z]*)/g,
}
const MOST_STRINGS = 1000
const MOST_FILES = 32
/** The code with each string written as its number ('7'), and what a string fills in as code behind it, or undefined if unsure. */
const codeOf = (text: string, language: Language, strings: string[]): string | undefined => {
  let isUnsure = strings.length > MOST_STRINGS || /[\x85\u2028\u2029]/.test(text)
  const code = text.replace(TOKENS[language], (found, ...rest) => {
    const { kind = '', long, one, two, regex } = rest.at(-1) as Record<string, string | undefined>
    const value = long ?? one ?? two

    if (value === undefined && regex === undefined) return ' '

    const fills = language === 'python' ? /[ft]/i.test(kind) : long !== undefined
    const [plain, holes] = language === 'python' ? [(value ?? '').replace(/\{\{|\}\}/g, ''), /\{([^{}]*)\}/g] : [value ?? '', /\$\{([^{}]*)\}/g]
    const filled = fills ? [...plain.matchAll(holes)].map(([, hole]) => codeOf(hole!, language, strings)) : []

    isUnsure ||= filled.includes(undefined) || (fills && (language === 'python' ? /[{}]/ : /\$\{/).test(plain.replace(holes, '')))
    strings.push(value === undefined || filled.length > 0 ? '\0' : value)

    return `'${strings.length - 1}'${filled.map(one => `\u0001${one}\u0001`).join('')}`
  })
  const left = text.replace(TOKENS[language], ' ')

  // A quote that closes nothing. A / that is no comment and no regular expression, before a string: which of the two it began is not known.
  return isUnsure || /['"\x60\\]|[^\x00-\x7f]|<!--|-->/.test(left) || (language === 'node' && /\/[^\n']*'/.test(code)) ? undefined : code
}

// What code may hold, else it is not followed: these modules, the environment and the files by no other way than these calls, and
// nothing that reaches a thing by a name put together (getattr, eval, this, a module handed on).
const PURE_MODULE: Record<Language, RegExp> = {
  python: /^(?:json|re|math|statistics|collections|itertools|datetime|time|difflib|textwrap|string|random|csv|hashlib)$/,
  node: /^(?:(?:node:)?(?:path|url|assert|crypto|perf_hooks)|(?:\.{1,2}|[A-Za-z]:|)\/(?!.*node_modules)[\w./ -]+\.(?:[cm]?[jt]s|json))$/,
}
const FS = /^(?:node:)?fs$/
const FILE_CALL = String.raw`(?:readFileSync|writeFileSync|appendFileSync|existsSync|statSync|mkdirSync|readdirSync)`
const NODE_IMPORT = new RegExp(String.raw`(?:\bimport\s+(?:\*\s*as\s+)?|\b(?:const|let|var)\s+|(?<='\)),\s*)(?<bound>[\w$]+|\{[\w\s,]*\})\s*(?:from\s*'(?<from>\d+)'|=\s*(?:await\s+import|require)\('(?<got>\d+)'\)(?!\s*[.[(]))|\brequire\('(?<used>\d+)'\)\.(?=${FILE_CALL}\()|\b(?:await\s+import|require)\('(?<handed>\d+)'\)`, 'g')
const PYTHON_IMPORT = /(?<=(?:^|[\n;])[ \t]*)(?:import[ \t]+(?<whole>\w+(?:[ \t]*,[ \t]*\w+)*)|from[ \t]+(?<from>\w+)[ \t]+import[ \t]+(?<names>\w+(?:[ \t]*,[ \t]*\w+)*))[ \t]*(?=[\n;]|$)/g
const UNFOLLOWED: Record<Language, RegExp> = {
  python:
    /(?<!\w)_\w|_frame\b|\bf_\w|\b(?:import|eval|exec|compile|getattr|setattr|delattr|vars|globals|locals|input|breakpoint|type|modules|codecs|popen|system|format|format_map|Formatter|rename|io|fileinput|home|parents?|joinpath|with_name|with_suffix|with_stem|r?glob|iterdir|walk|symlink_to|hardlink_to)\b|\bos\b(?!\.(?:path\.(?:join|exists|basename|dirname|isfile|isdir|getsize|relpath|normpath|abspath)|sep|getcwd|makedirs|mkdir)\b)|\bsys\b(?!\.(?:argv|stdin|stdout|stderr|exit)\b)|\bpathlib\b(?!\.Path\()|\b(?:open|Path)\b(?!\()|\bopen\w/,
  node: /\b(?:import|require)\b(?!\.meta\.(?:url|dirname|filename)\b)|__|\b(?:eval|Function|Reflect|Proxy|globalThis|global|window|self|this|arguments|with|module|Deno|Bun|fetch|XMLHttpRequest|WebSocket|EventSource|Worker|WebAssembly|getBuiltinModule|promises|vm|runIn\w+)\b|\bprocess\b(?!\.(?:argv|exit|exitCode|stdout|stderr|cwd|platform)\b)|\bexport\b[^\n;]*\bfrom\b|[)\]]\s*(?:\?\.\s*)?\(|\[\s*'\d+'\s*\+|\+\s*'\d+'\s*\]/,
}
const READS: Record<Language, RegExp> = { python: /\b(?:open|Path)\(([^(),]*)([,)])?((?:\s*\/\s*'\d+'(?!\s*[+%.[]))*)/g, node: /\breadFileSync\(([^(),]*)([,)])?()/g }
const CODE_HANDS = /(?:\b(?:open|Path|readFileSync|writeFileSync|existsSync|statSync|appendFileSync|print|log|len|str)\([^()\n]*|\u0001)$/
// A word that the line hands it, judged there: whole, and never with another string.
const ARGUMENT = '\0argument'
const TAKES_ARGUMENT = /(?:(?:\b(?:const|let|var)[ \t]+[\w$]+[ \t]*=[ \t]*|\b(?:open|Path|readFileSync)\(\s*)(?:sys|process)|(?:^|[\n;])[ \t]*\w+[ \t]*=[ \t]*sys)\.argv\[\d+\](?=\s*(?:[;,\n]|$|(?<=\([^()=]*)\)))/g
/** What a name may hold when each line that sets it sets it to a string as it stands, or undefined. */
const textsOf = (name: string, code: string, language: Language, strings: readonly string[]): string[] | undefined => {
  const values: string[] = []

  for (const { index } of code.matchAll(new RegExp(String.raw`(?<![\w$.])${name.replaceAll('$', String.raw`\$`)}(?![\w$])`, 'g'))) {
    const before = (index > 200 ? 'x' : '') + code.slice(Math.max(0, index - 200), index)
    const after = code.slice(index + name.length, index + name.length + 2000)
    const set =
      (language === 'python' ? /(?:^|[\n;])[ \t]*$/ : /\b(?:const|let|var)[ \t]+$/).test(before)
        ? (language === 'python' ? /^[ \t]*=[ \t]*'(\d+)'[ \t]*(?=[\n;]|$)/ : /^\s*=\s*'(\d+)'\s*(?=[;,]|$|(?<=\n\s*)[A-Za-z}])/).exec(after)?.[1]
        : undefined
    const isArgument = /^[ \t]*=[ \t]*\u0002/.test(after)
    const list = (language === 'python' ? /\bfor[ \t]+$/ : /\bfor\s*\(\s*(?:const|let|var)\s+$/).test(before) ? /^\s+(?:in|of)\s*[[(]\s*('\d+'(?:\s*,\s*'\d+')*)\s*,?\s*[\])]\s*[:)]/.exec(after)?.[1] : undefined

    if (isArgument) {
      values.push(ARGUMENT)
    } else if (set !== undefined || list !== undefined) {
      values.push(...(set ?? list)!.split(/[^\d]+/).filter(Boolean).map(at => strings[+at]!))
    } else if (!/^\.\w/.test(after) && !(CODE_HANDS.test(before) && /^\s*(?:[,)\u0001]|\+(?![+=]))/.test(after))) {
      return undefined
    }
  }

  return values
}
/** The files that code reads, when it can be followed whole, or undefined. */
const readByCode = (text: string, language: Language): string[] | undefined => {
  const strings: string[] = []
  const whole = codeOf(text, language, strings)
  let isKnown = whole !== undefined
  const handles: string[] = []
  const files: string[] = []
  let code = (whole ?? '').replace(language === 'python' ? PYTHON_IMPORT : NODE_IMPORT, (found, ...rest) => {
    const { bound, from = '', got, used, handed, whole: all, names = '' } = rest.at(-1) as Record<string, string | undefined>

    if (language === 'python') {
      isKnown &&= all === undefined ? PURE_MODULE.python.test(from) || (from === 'pathlib' && names === 'Path') : all.split(',').every(one => PURE_MODULE.python.test(one.trim()) || /^(?:os|sys|pathlib)$/.test(one.trim()))

      return ' '
    }

    const name = strings[+(from || got || used || handed)!]!

    if (FS.test(name)) {
      const taken = bound?.startsWith('{') === true ? bound.slice(1, -1).split(',').map(one => one.trim()).filter(Boolean) : []

      isKnown &&= handed === undefined && taken.every(one => new RegExp(`^${FILE_CALL}$`).test(one))
      if (bound !== undefined && !bound.startsWith('{')) handles.push(bound)
    } else {
      isKnown &&= PURE_MODULE.node.test(name) && used === undefined
      if (/[/]/.test(name)) files.push(name)
    }

    return ' '
  })

  for (const handle of handles) {
    code = code.replace(new RegExp(String.raw`(?<![\w$.])${handle.replaceAll('$', String.raw`\$`)}\.(?=${FILE_CALL}\()`, 'g'), ' ')
    isKnown &&= !new RegExp(String.raw`(?<![\w$])${handle.replaceAll('$', String.raw`\$`)}(?![\w$])`).test(code)
  }

  if (
    !isKnown ||
    UNFOLLOWED[language].test(code) ||
    new RegExp(String.raw`\b${FILE_CALL}\b(?!\()|\b(?:def|class|function)\s+(?:open|Path|print|log|len|str|${FILE_CALL})\b`).test(code) ||
    // Path('a') / name
    (/\bPath\(/.test(code) && code.replace(READS.python, ' ').includes('/'))
  ) {
    return undefined
  }

  // One blank for many: the patterns take long over a line of blanks.
  const bare = code.replace(/'\d+'/g, "''").replace(/[ \t]+/g, ' ').replace(/\n\s+/g, '\n')
  const own = new Set(OWN_NAMES.flatMap(one => [...bare.matchAll(one)].flatMap(found => found.slice(1).flatMap(part => (part ?? '').split(/\W+/)))))

  if ([...bare.matchAll(INDEXES)].some(({ 0: found, groups }) => !own.has(groups!.root!) && !KEYWORD.test(groups!.root!) && !/^(?:sys|process)\.argv\[$/.test(found))) {
    return undefined
  }

  const handing = code.replace(TAKES_ARGUMENT, found => found.replace(/\w+\.argv\[\d+\]$/, '\u0002'))

  // An argument set anew, or all of them.
  code = /\bargv\b/.test(handing) ? code : handing

  const known = new Map<string, string[] | undefined>()
  const textsOnce = (name: string) => {
    if (!known.has(name)) known.set(name, textsOf(name, code, language, strings))

    return known.get(name)
  }

  for (const [, handed = '', end, below = ''] of code.matchAll(READS[language])) {
    let paths = ['']

    // Its standard input.
    if (language === 'node' && /^\s*0\s*$/.test(handed)) continue
    if (end === undefined) return undefined
    for (const part of handed.split('+')) {
      const at = /^\s*'(\d+)'\s*$/.exec(part)?.[1]
      const name = /^\s*([A-Za-z_$][\w$]*)\s*$/.exec(part)?.[1]
      const values = part.trim() === '\u0002' ? [ARGUMENT] : at !== undefined ? [strings[+at]!] : name !== undefined ? textsOnce(name) : undefined

      if (values === undefined || values.length === 0 || values.length * paths.length > 64) return undefined
      paths = paths.flatMap(path => values.map(value => path + value))
    }
    files.push(...paths.filter(path => path !== ARGUMENT || below !== '').map(path => [path, ...[...below.matchAll(/\d+/g)].map(([at]) => strings[+at]!)].join('/')))
  }

  const named = [...new Set(files)]

  return named.length <= MOST_FILES && named.every(file => /^[\w./:@+ -]+$/.test(file)) ? named : undefined
}
/** The files that code reads, or undefined where it may read a credential. Text that is no code (a .md, a .json) is judged by its words. */
const cleanCode = (code: string, language: Language | undefined, world: World): string[] | undefined => {
  const text = code.replace(/appdata[\\/]+local[\\/]+temp(?![\w-])/gi, 'temp').replace(CODE_SETTINGS, (found, ...rest) => {
    const { member, got, item } = rest.at(-1) as Record<string, string | undefined>

    return SECRET_ONLY.test(member ?? got ?? item ?? '') ? found : 'setting'
  })
  // The words run together, so that '.e' + 'nv' and ['.a', 'ws'] are found.
  const joined = text.replace(/[\s'"\x60+,()[\]{}\\$]|\bf(?=['"])/g, '')

  if ([CODE_NAMES, CODE_DUMPS, CODE_HOMES].some(one => one.test(text)) || CODE_NAMES.test(joined) || dumpsInText(text)) {
    return undefined
  }

  const words = [...new Set(text.split(/[\s'"\x60()[\]{},;|&<>=+]+/))].filter(word => word.length < 300 && !/[*?^$\\]/.test(word))

  return secretIn(words, world) !== undefined ? undefined : language === undefined ? [] : readByCode(text, language)
}

const CODE_PROGRAMS = String.raw`(?:python[\d.]*|py|node)(?:\.exe)?`
// The body of a script for a shell stays in the line, and so does a package.json, whose scripts are shell commands.
const WRITES_BODY = /^[ \t]*cat[ \t]*(?<to>>>?[ \t]*(?:"[\w./:~ -]*?(?<name>[\w.-]+)"|[\w./:~-]*?(?<bare>[\w.-]+)))[ \t]*$/
const TEXT_KINDS = /(?<!^package)\.(?:(?<python>py)|(?<node>[cm]?[jt]s)|json|jsonl|md|txt|html|css|csv|patch|diff)$/
// Only a python or node that reads its code there, and none planted beside the line.
const RUNS_BODY = new RegExp(
  String.raw`^[ \t]*(?:[A-Z_]+=[\w./:-]+[ \t]+)*(?!\.{0,2}/(?:tmp/|dev/|\w+$)|\.{1,2}/|\S*(?:[Tt]e?mp|node_modules)/)(?:[\w.:~-]*/)*${CODE_PROGRAMS}(?:[ \t]+-(?:[uBIsE]+|X[ \t]+\w+|W[ \t]+\w+|-(?:no-warnings|input-type=\w+)))*(?:[ \t]+-(?:[ \t]+[\w./:~=,@%-]+)*)?(?:[ \t]*2>&1|[ \t]*>[ \t]*[\w./:~-]+)*[ \t]*$`,
)
const languageOf = (call: string): Language => (/(?:^|[\s/])(python[\d.]*|py|node)(?:\.exe)?(?!\S)/.exec(call.replace(/\b[A-Z_]+=\S*/g, ''))?.[1] === 'node' ? 'node' : 'python')
// The programs that may stand beside code and what it wrote: none runs, or takes for a list of files, what it reads.
const KNOWN_BESIDE =
  /^(?:(?:cd|cat|head|tail|cut|ls|wc(?![^\n]*--files)|uniq|tr|echo|printf|true|false|sleep|wait|mkdir|rm|diff|date|test|pwd|touch|(?:[\w.:~-]*\/)*(?:ruff|mypy)|actionlint|zizmor|(?:[ef]?grep(?![^\n]*\s-(?:\w*f|-file)))|sort(?![^\n]*--(?:files|compress)))(?![\w./-])|\[ |set[ \t]+[-+][euxo]|git(?:[ \t]+-C[ \t]+[\w./:-]+)?[ \t]+(?:--no-pager[ \t]+)?(?:diff|status|log|show|add|commit|push|fetch|stash|ls-files|rev-parse|branch|grep)(?![\w-])|gh[ \t]+(?:pr|issue|run|api)[ \t]|sed[ \t]+-n[ \t]+[\d,$p;]+[ \t]|export[ \t]+[A-Za-z_]\w*=|for[ \t]+\w+[ \t]+in[ \t])/
// Not when the line wrote files: a copy, or a line changed in one, is not what was read.
const KNOWN_WITH_NO_FILE = /^(?:cp|mv)[ \t]/
// s and p and d, by which sed neither runs, reads nor writes a thing.
const PLAIN_SED = /^sed(?<inPlace>[ \t]+-i)?(?:[ \t]+-[nE]+)*[ \t]+(?:'(?<one>[^']+)'|"(?<two>[^"$\\]+)")(?=[ \t]|$)/
const PLAIN_SED_SCRIPT = /^(?:[ \t]*[\d,$]*(?:s([#|/,@%!])(?:\\.|(?!\1)[^\\\n])*\1(?:\\.|(?!\1)[^\\\n])*\1[gpI\d]*|[pd])[ \t]*(?:;|$))+$/
const KNOWN_ALONE = /^(?:break|continue|cd|ls|cat|cut|wc|uniq|sort|date|pwd|wait|true|false|echo|head|tail|git[ \t]+(?:diff|status|log|show|stash|push|branch))$/
const RUNS_SCRIPT = new RegExp(String.raw`^(?:[\w.:~-]*/)*${CODE_PROGRAMS}(?:[ \t]+-(?:[uBIsE]+|X[ \t]+\w+|W[ \t]+\w+|-(?:no-warnings|test|experimental-\S+|disable-warning=\w+)))*[ \t]+(?:-(?=[ \t]|$)|-[cep][ \t]+0(?=[ \t]|$)|-m[ \t]+[\w.]+|(?<script>"?[\w./:~$-]+"?|\u0002+))`)
const SETS_RUNNER = /(?<![\w$])(?:NODE_OPTIONS|NODE_PATH|PYTHONSTARTUP|PYTHONHOME|PYTHONINSPECT|GIT_\w+|GH_\w+|\w*PAGER|\w*EDITOR|VISUAL|BROWSER|BASH_\w+|ENV|LD_\w+|PROMPT_COMMAND|LESS\w*)=|(?<![\w$])PATH=["']?\./
/** Whether each program of a line is one of those. mask: as of maskOf(). hasFiles: the line wrote files, which are not to be copied to another name. */
const isKnownBeside = (line: string, mask: string, hasFiles: boolean): boolean => {
  const shown = mask.replace(/\u0003/g, ' ').replace(/>&/g, '>_')
  let at = 0

  return (
    !SETS_RUNNER.test(line) &&
    shown.split(/[\n;|&(){}]/).every(part => {
      const from = at

      at += part.length + 1

      const lead = /^\s*(?:(?:do|then|else|elif|if|!|time|done|fi)(?![\w./-])[ \t]*)*(?:[A-Za-z_]\w*=[^\s\u0001\u0002]*(?:[\u0001\u0002]+)?(?:[ \t]+|$))*(?:timeout[ \t]+\d+[sm]?[ \t]+)?/.exec(part)![0].length
      const call = part.slice(lead).trimEnd()
      const script = RUNS_SCRIPT.exec(call)
      const sed = PLAIN_SED.exec(line.slice(from + lead))?.groups

      if (script !== null) {
        const name = line.slice(from + lead, from + lead + script[0].length).replace(/["']/g, '')

        return !/<|(?<!2)>[ \t]*\S+\.(?:py|[cm]?[jt]s)(?!\w)/.test(call) && (script.groups!.script === undefined || (languageOf(call.split(/[ \t]/)[0]!) === 'node' ? /\.[cm]?[jt]s$/ : /\.py$/).test(name))
      }

      return call === '' || /^\d?>+[ \t_]*[\w./-]*$/.test(call) || KNOWN_ALONE.test(call) || ((KNOWN_BESIDE.test(`${call} `) || (!hasFiles && KNOWN_WITH_NO_FILE.test(call)) || (sed !== undefined && !(hasFiles && sed.inPlace !== undefined) && PLAIN_SED_SCRIPT.test(sed.one ?? sed.two!) && !/[ \t]-\S/.test(call.replace(/^sed[^\u0001\u0002]*[\u0001\u0002]+/, '')))) && !(hasFiles && /^(?!echo x >)[^>]*(?<!2)>(?![ \t]*\/dev\/null|_)/.test(call)))
    })
  )
}
const PRINTS_ON = /^\|[ \t]*(?:head|tail|grep|cut|sort|uniq|wc)(?![\w./-])/
const PIPES_ELSEWHERE = /(?<!\|)\|(?!\|)(?!&?[ \t]*(?:head|tail|grep|cut|sort|uniq|wc)(?![\w./-]))|(?<!2)>(?![ \t]*\/dev\/null|_)|[<$]\(|\([ \t]*\)|(?<![\w-])function(?![\w-])/
const RUNS_CODE = new RegExp(String.raw`(?<![\w.-])${CODE_PROGRAMS}(?![\w-])[^\n;|&]*`, 'g')
const UNKNOWN_WORD = /\$(?!PWD\/[\w.])|[*?[{~]/
const INLINE_CODE = new RegExp(String.raw`(?<![^\s;&|(/])${CODE_PROGRAMS}(?:[ \t]+-(?:-[a-z][\w=-]*|[A-Zu]+|W[ \t]+\w+))*[ \t]+-[cep][ \t]+(?=[\u0001\u0002])`, 'g')
// What is kept in .git/config is judged by the pattern that picks its lines.
const IN_GIT_DIR = /\.git(?![\w-])/
const GREPS = /(?<=(?:^|[\n;]|&&|(?<![\w-])(?:do|then|else))[ \t]*)(?:git[ \t]+grep|[ef]?grep)(?:[ \t]+-[abchilnoqrsvwxzEFGHILPRTU]+)*[ \t]+(?<dashes>--[ \t]+)?(?=\u0001)/g
// x^ is x~1 to git, and a wildcard to zsh.
const PARENT = /(?<=(?:^|[\n;&|(])[ \t]*git[ \t][^\n;&|()]*[ \t][\w./-]+)\^(?=[ \t\n;&|:]|$)/g
const withoutCode = (line: string, world: World): string | undefined => {
  const read = maskOf(line)

  if (read === undefined) {
    return undefined
  }

  const { heredocs } = read
  // The & of 2>&1 ends no statement.
  const mask = read.mask.replace(/>&/g, '>_')
  const edits: [from: number, to: number, text: string][] = []
  let readsSettings = false
  let hasFiles = false
  const files: string[] = []

  for (const { at, opened, from, to, end } of heredocs) {
    // The statement: from the operator before the << to the one after it.
    const before = line.slice(mask.slice(0, at).search(/[^\n;|&(){}]*$/), at).replace(/^[ \t]*(?:then|do|else)[ \t]/, '')
    const after = opened + mask.slice(opened).search(/[;|&\n]|$/)
    const call = `${before} ${line.slice(opened, after)}`.trimEnd()
    const written = WRITES_BODY.exec(call)?.groups
    const kind = TEXT_KINDS.exec(written?.name ?? written?.bare ?? '')
    const language = written === undefined ? languageOf(call) : kind?.groups?.python !== undefined ? 'python' : kind?.groups?.node !== undefined ? 'node' : undefined
    const reads = (written === undefined ? !RUNS_BODY.test(call) : kind === null) || (/^\|(?!\|)/.test(mask.slice(after)) && !PRINTS_ON.test(mask.slice(after))) ? undefined : cleanCode(line.slice(from, to), language, world)

    if (reads === undefined) {
      return undefined
    }
    readsSettings ||= line.slice(from, to).search(CODE_SETTINGS) >= 0
    files.push(...reads)

    if (written === undefined) {
      edits.push([at, opened, ''])
    } else {
      hasFiles = true
      edits.push([at - before.length, after, ` echo x ${written.to}`])
    }
    edits.push([from, end, ''])
  }

  for (const { index, 0: found } of mask.matchAll(INLINE_CODE)) {
    const from = index + found.length
    const [quoted = ''] = /^[\u0001\u0002]+/.exec(mask.slice(from)) ?? []
    const text = line.slice(from, from + quoted.length)
    // In double quotes the shell fills in $x and reads \" and \$.
    const code = /^'[^']*'(?:\\''[^']*')*$/.test(text)
      ? text.slice(1, -1).replaceAll(String.raw`'\''`, "'")
      : /^"(?:[^"\\$]|\\[\s\S]|\$(?![\w({]))*"$/.test(text)
        ? text.slice(1, -1).replace(/\\(["\\$\x60])/g, '$1')
        : undefined
    const reads = code === undefined ? undefined : cleanCode(code, languageOf(found), world)

    if (reads !== undefined) {
      readsSettings ||= code!.search(CODE_SETTINGS) >= 0
      files.push(...reads)
      edits.push([from, from + quoted.length, '0'])
    }
  }

  const hasCode = edits.length > 0

  // The pattern of a grep that is not handed its text picks lines, and names no file, unless an -e or -f behind it makes it one.
  for (const { index, 0: found, groups } of PIPES_ELSEWHERE.test(mask) || IN_GIT_DIR.test(line) ? [] : mask.matchAll(GREPS)) {
    const from = index + found.length
    const [quoted = ''] = /^\u0001+/.exec(mask.slice(from)) ?? []
    const text = line.slice(from, from + quoted.length)
    const rest = line.slice(from + quoted.length, from + quoted.length + mask.slice(from + quoted.length).search(/[\n;|&()]|$/))
    const dashes = groups?.dashes ?? ''

    if (/^'[^']+'$/.test(text) && (dashes !== '' || text[1] !== '-') && /^(?:\s|$)/.test(rest) && !/[$\x60{]|(?:^|\s)-(?:\w*[ef]|-(?:r|f))/.test(rest.replace(/["'\\]/g, '')) && secretIn([text.slice(1, -1)], world) === undefined) {
      edits.push([from - dashes.length, from + quoted.length, 'x'])
    }
  }
  edits.push(...[...mask.matchAll(PARENT)].map(({ index }): [number, number, string] => [index, index + 1, '~1']))

  let done = ''
  let at = 0

  for (const [from, to, text] of edits.sort(([a], [b]) => a - b)) {
    done += line.slice(at, from) + text
    at = to
  }

  done += line.slice(at)
  if (!hasCode) {
    return done
  }

  const left = maskOf(done)?.mask

  if (left === undefined || !isKnownBeside(done, left, hasFiles)) {
    return undefined
  }

  // x=$(cat .env) node -p process.env.x: a setting may hold what the line filled in.
  if (readsSettings && /\$\(|=["']?[^\s;&|]*\$/.test(done)) {
    return undefined
  }

  // The code may open what it is handed: the name of a credential file, or a word that is not known, is not let by.
  const shown = left.replace(/>&/g, '>_')
  const isHandedMore = [...shown.matchAll(RUNS_CODE)].some(({ index, 0: found }) => {
    const start = Math.max(...['\n', ';', '&'].map(one => shown.lastIndexOf(one, index))) + 1

    return UNKNOWN_WORD.test(found) || /\\|\$(?!PWD\/[\w.])/.test(done.slice(index, index + found.length)) || secretIn(done.slice(start, index + found.length).split(/[\s|<>()]+/), world) !== undefined
  })

  // What the code reads is read by the line.
  return isHandedMore ? undefined : [done, ...[...new Set(files)].map(file => `cat "${file}"`)].join('\n')
}

// S=C:/x; ls $S/y is ls C:/x/y, when S is set once, by a plain word in a statement of its own. The setting itself stays.
const KEPT_NAME = /^(?:PATH|HOME|IFS|ENV|PWD|OLDPWD|CDPATH|USERPROFILE|TE?MP|TMPDIR|SHELL\w*|BASH\w*|GIT_\w*|LD_\w*|NODE_\w*|PYTHON\w*|POSIX\w*|_|E?UID|PPID|GROUPS|RANDOM|SRANDOM|SECONDS|LINENO|DIRSTACK|FUNCNAME|EPOCH\w*|COMP_\w*|PIPESTATUS)$/
const SETS_PLAIN = String.raw`(?:export[ \t]+)?(?:[A-Za-z_]\w*=(?:"[\w./:@%+=, -]*"|[\w./:@%+=,-]*)(?:[ \t]+(?=[A-Za-z_]\w*=)|(?=[\s;&]|$)))+[ \t]*(?:;|\n|&&|$)`
const LEADING = new RegExp(String.raw`^(?:\s*${SETS_PLAIN})+`)
const SET_ALONE = new RegExp(String.raw`(?<=^|[;\n][ \t]*)${SETS_PLAIN}`, 'g')
const NESTED = /(?<![\w$./-])(?:for|while|until|if|case|select|function)(?![\w./-])|[{(]/
const usesOf = (name: string) => new RegExp(String.raw`\$(?:${name}(?!\w)|\{${name}\})`, 'g')
const namesOf = (name: string) => new RegExp(String.raw`(?<![\w$]|\$\{)${name}(?!\w)|\$\{${name}:?=`, 'g')
const withValues = (line: string): string => {
  let done = line

  for (let round = 0; round < 12; round++) {
    const mask = maskOf(done)?.mask

    if (mask === undefined) {
      return done
    }

    // Names in the body of a quoted heredoc are not the shell's.
    const shown = done.replace(/[\s\S]/g, (char, at: number) => (mask[at] === IN_BODY ? ' ' : char))
    const nested = mask.search(NESTED)
    let filled: string | undefined

    for (const { index, 0: found } of [...shown.slice(0, nested < 0 ? undefined : nested).matchAll(SET_ALONE)].slice(0, 32)) {
      const end = index + found.length

      const before = mask.slice(0, index).replace(/\u0003+/g, '')
      const last = before.trimEnd()

      // Behind an && at the end of the line before, it may not be set. A \ at that end makes it a word of that line.
      if (last !== '' && (/[&|]$/.test(last) || !(last.endsWith(';') || before.includes('\n', last.length)))) {
        continue
      }

      for (const [, name = '', quoted, bare = ''] of found.matchAll(/([A-Za-z_]\w*)=(?:"([^"]*)"|([^\s;&]*))/g)) {
        const value = quoted ?? bare

        if (filled === undefined && !KEPT_NAME.test(name) && !SECRET_ONLY.test(name) && [...shown.matchAll(namesOf(name))].length === 1) {
          const next = done.slice(0, end) + done.slice(end).replace(usesOf(name), (use, at: number) => (mask[end + at] === IN_DOUBLE || (mask[end + at] === '$' && /^\S+$/.test(value)) ? value : use))

          filled = next === done ? undefined : next
        }
      }
    }

    if (filled === undefined) {
      return done
    }
    done = filled
  }

  return done
}

// for d in a b; do ls $d; done is ls a and then ls b.
const LOOP = /(^|[;\n][ \t]*)for[ \t]+([A-Za-z_]\w*)[ \t]+in((?:[ \t]+[\w./:@%+=,-]+)+)[ \t]*[;\n]\s*do[ \t\n]/
const unrolled = (line: string): string => {
  const mask = maskOf(line)?.mask ?? ''
  const found = LOOP.exec(mask)

  if (found === null) {
    return line
  }

  const [opening, before = '', name = '', list = ''] = found
  const from = found.index + opening.length
  const length = mask.slice(from).search(/(?<![\w$./-])done(?![\w./-])/)
  const body = line.slice(from, from + length).replace(/[\s;]+$/, '')
  const rest = line.slice(from + length + 4)
  const words = list.trim().split(/[ \t]+/)

  if (
    length < 0 ||
    /(?<![\w$./-])(?:for|while|until|select|case|do|break|continue|return|exit)(?![\w./-])/.test(mask.slice(from, from + length)) ||
    !/^[ \t]*(?:$|[;\n])/.test(rest) ||
    namesOf(name).test(body) ||
    KEPT_NAME.test(name) ||
    words.length > 12 ||
    words.length * body.length > 20_000
  ) {
    return line
  }

  const filled = words.map(word => body.replace(usesOf(name), (use, at: number) => (/[$\u0002]/.test(mask[from + at]!) ? word : use)))

  return `${line.slice(0, found.index)}${before}${[...filled, `${name}=${words.at(-1)}`].join('\n')}${rest}`
}

// cd src && ls is ls in src, when src is there and may be entered. When it is not there the cd fails: what stands behind its && does not
// run, and the rest runs where the line began.
// cd a && ls & cat x: what stands before the & runs in a shell of its own, the cd with it.
const IN_BACKGROUND = /(?<![&>])&(?![&>])/
const OPENS_CD = /^\s*cd[ \t]+(?<dir>"[\w./: -]+"|[\w./:-]+)[ \t]*(?<next>&&|;|\n)/
const enteredBy = async ($: EngineInterface, line: string, world: World): Promise<{ line: string; worlds: World[] } | undefined> => {
  const [settings = ''] = LEADING.exec(line) ?? []
  const found = OPENS_CD.exec(line.slice(settings.length))
  const mask = maskOf(line)?.mask
  const dir = (found?.groups?.dir ?? '').replace(/"/g, '')

  if (
    found === null ||
    mask === undefined ||
    dir.startsWith('-') ||
    dir.includes('..') ||
    IN_BACKGROUND.test(mask) ||
    /CDPATH|OLDPWD|dirs|popd|~[-+]|(?<![\w-])cd[ \t]+["']?-/.test(line) ||
    ((await $.env.get('CDPATH')) ?? '') !== ''
  ) {
    return undefined
  }

  const to = resolve(dir, { ...world, spelled: undefined, crossed: undefined })
  const cwd = world.cased.get(to) ?? to
  const rest = settings + line.slice(settings.length + found[0].length)

  if (!isOwnPath(cwd, world)) {
    return undefined
  }

  const inside = await $.fs.list(cwd).catch(() => undefined)

  if (inside !== undefined && inside.length > 0 && (await $.fs.stat(`${cwd}/${inside[0]!.name}`).then(() => true, () => false))) {
    // The folder left is judged too: what the line names may be there, unreadable.
    return { line: rest, worlds: [world, { ...world, cwd, hasMoved: true }] }
  }
  if (inside === undefined && (await isMissing($, cwd, world))) {
    // The files it names there are judged as if they could be read.
    return { line: rest, worlds: [world, { ...world, cwd, mayMiss: true, hasMoved: true }] }
  }

  return undefined
}

// Whether no call of the line makes a folder (cp -r, tar, git checkout) or reads one as it was (git log -p -- src): one that is not there
// is then not read. A script may do anything, as it may on its own.
const makesNoFolder = (line: string) =>
  !/\.\.|\$\(|\x60|<\(|[{}]|(?<![\w-])xargs(?![\w-])|>(?!&\d|[ \t]*\/dev\/null(?![\w/]))/.test(line) &&
  !IN_BACKGROUND.test(maskOf(line)?.mask ?? '&') &&
  plainCalls(line)?.every(call => {
    const { name } = call
    const words = call.words.map(({ values = [''] }) => values[0]!)
    const [verb = '', next = ''] = name === 'git' && words[0] === '-C' ? words.slice(2) : words

    return name === 'git'
      ? /^(?:add|commit|push|tag|status|rev-parse|ls-files|branch)$/.test(verb) || (verb === 'worktree' && next === 'list') || (verb === 'grep' && openedBy(call)?.isPast === false)
      : name === 'gh'
        ? /^(?:pr|issue|run)$/.test(verb) && /^(?:create|view|list|checks|diff|status|comment|edit)$/.test(next)
        : name === 'find' || name === 'sort'
          ? !words.some(word => /^-(?:exec|ok|fprint|o|-o)/.test(word))
          : (!/^(?:cd|rg|sed|awk|tee)$/.test(name) && (NAMERS.has(name) || FILE_PRINTERS.has(name))) ||
            /^(?:[ef]?grep|jq|test|\[)$/.test(name) ||
            (name === 'sed' && verb === '-n' && /^[\d,$]+p$/.test(next)) ||
            // Its code was read and taken out.
            (/^(?:python[\d.]*|py|node)$/.test(name) && /^-[ce]$/.test(verb) && next === '0')
  }) === true

const SETS_OTHERWISE = /(?<![\w./-])(?:eval|declare|typeset|local|readonly|read|mapfile|readarray|getopts|let|alias|trap|source|unset|hash|enable|BASH_\w+|wait[ \t]+-\w*|coproc|select|printf[ \t]+-v)(?![\w./-])|(?:^|[\n;&|({]|(?<![\w./-])(?:do|then|else|command|builtin)[ \t])[ \t]*\.[ \t]|\$\{!/
// export A""B=x sets AB, by a name that is not seen.
const EXPORTS = /(?<![\w./-])export(?![\w./-])/g
const EXPORTS_PLAIN = /(?<![\w./-])export(?=(?:[ \t]+[A-Za-z_]\w*(?:=(?:"[^"]*"|'[^']*'|[^\s"'\\;&|]*))?)+[ \t]*(?:[;\n&|)]|$))/g
/** The same line written plainer, with the folders it is judged in, or undefined where it cannot be. */
const plainer = async ($: EngineInterface, written: string, world: World): Promise<{ line: string; worlds: World[] } | undefined> => {
  // $env:X is PowerShell's: the line may be meant for it.
  if (written.length > 30_000 || /\$env:/i.test(written)) {
    return undefined
  }

  const filled = withValues(written)
  const { line, worlds } = (await enteredBy($, filled, world)) ?? { line: filled, worlds: [world] }
  const flat = withValues([1, 2, 3, 4].reduce(unrolled, line))
  const outs = worlds.map(own => withoutCode(flat, own))

  if (outs[0] === undefined || outs.includes(undefined)) {
    return undefined
  }

  // The text check follows a credential's variable through the line as it was written: n=GITHUB_TOKEN; eval 'echo $'$n.
  const bare = outs[0].replace(/["'\\]/g, '')

  return SETS_OTHERWISE.test(bare) || bare.match(EXPORTS)?.length !== outs[0].match(EXPORTS_PLAIN)?.length || (bare.match(/(?<![\w-])\w+(?![\w-])/g) ?? []).some(word => SECRET_ONLY.test(word)) ? undefined : { line: outs[0], worlds }
}

/** What a command that its text does not deny is denied for, once the folders, links and git config it names are looked at. */
const onDisk = async ($: EngineInterface, tool: string, written: string, world: World, cwd: string): Promise<ReturnType<typeof denial>> => {
  const asked = new Map([...world.maybe, ...world.asked])
  // The folders listed, and the links in them.
  let files: Map<string, string[] | undefined> | undefined
  const linked: string[] = []
  const missing: string[] = []
  let found: ReturnType<typeof denial>

  if (world.asked.size > MAX_LISTED || asked.size > MAX_LISTED * 8) {
    return ['too-many-folders', 'it names wildcards in more folders than are checked for a credential file. Run it as shorter commands.']
  }

  if (asked.size > 0) {
    // A folder that cannot be listed is unchecked, so the call is denied. fs.exists is not asked: the host can answer false on
    // EACCES or EIO, which would pass an unreadable folder as empty. A wildcard in a folder that is not there is denied too,
    // so cd src && gc config/*.ts is when the starting folder has no config. isPlainlyClean() lets such a line run where Bash only reads.
    // Accepted false positive: Git Bash's /tmp, /usr and /etc are its own mounts, which the host may not resolve, so cat /tmp/*.log
    // and grep -r x /tmp/build can be denied on Windows. They are not mapped: a guessed mount (fstab can move /tmp) lists the wrong
    // folder and lets a credential file through.
    // It is listed by its path as written (a case-sensitive disk has no folder by the lower-case name). Its names are kept as
    // spelled, for a case-sensitive filter, and judged in lower case.
    // The call is written whole, $.fs.list(: the host lets a mod make only the calls it finds in its source.
    const list = async (dir: string, written: string) => {
      const path = placeOf(dir, written, cwd)

      if (isWild(dir)) {
        return namesUnder($, written)
      }

      try {
        const entries = await $.fs.list(path)

        linked.push(...entries.filter(entry => entry.isLink).map(entry => `${path}/${entry.name}`))

        return entries.map(entry => entry.name)
      } catch {
        // A dotless word taken for a folder (tar -cf b.tar LICENSE) may be a file: one that is no link is judged by its name and
        // lists as empty. A link (zip follows it) or any other failure is still unchecked.
        const stat = await $.fs.stat(path).catch(() => undefined)

        if (world.mayMiss === true && stat === undefined && (await isMissing($, written, world))) {
          missing.push(dir)

          return []
        }

        // A word with a dot that names no folder is a file, or one the command makes first.
        return (world.maybe.has(dir) && !world.asked.has(dir) && stat?.kind !== 'dir') || (stat?.kind === 'file' && stat.isLink === false && secretIn([written], world) === undefined) ? [] : undefined
      }
    }
    const listAll = allSpellings($, world, list)
    const names = new Map(await Promise.all([...asked].map(async ([dir, written]) => [dir, await listAll(dir, written)] as const)))

    files = names

    found = [...names.values()].some(one => one === undefined)
      ? ['folder-unlisted', 'it reads a folder (by a wildcard or a recursive search) that could not be listed to check for a credential file. Name the files instead or, after a cd, leave the cd out and search from the project root (grep -rn foo src/config).']
      : [...names.values()].some(one => one!.length > MAX_ENTRIES)
        ? ['folder-too-big', 'it reads a folder (by a wildcard or a recursive search) with more files than are checked for a credential file. Name the files instead.']
        : denial(tool, written, { ...world, files: names as Map<string, string[]>, globs: new Map() })
  }

  if (found === undefined) {
    const links = new Set([...(await linksOf($, world)), ...(await linksOf($, world, linked, MAX_ENTRIES))])

    found = links.size > 0 ? denial(tool, written, { ...world, files: files as Map<string, string[]> | undefined, links, globs: new Map() }) : undefined
  }

  if (found === undefined && /git/i.test(written)) {
    const file = await inGitConfig($, gitConfigAsked(filledXargs(written)), cwd, world.home)

    found = file === undefined ? undefined : ['secret-read', gitConfigDeny(file)]
  }

  // As in isPlainlyClean(): a line let run for a folder that is missing, or after a cd, is held to more.
  if (found === undefined && (missing.length > 0 || world.hasMoved === true)) {
    const listed = [...asked.keys()].filter(dir => !missing.includes(dir))
    const isHeld =
      !listed.some(isWild) &&
      // d*/one: which folder that leads to is not among the listed.
      ![...(world.spelled ?? [])].some(path => isWild(path.slice(0, Math.max(path.lastIndexOf('/'), 0)))) &&
      !hasTwins(world.spelled ?? []) &&
      (await isUnlinked($, world.spelled ?? [])) &&
      (await isCleanBelow($, listed.filter(dir => files?.get(dir)?.length !== 0).map(dir => placeOf(dir, asked.get(dir)!, cwd)), world))

    found = isHeld ? undefined : ['folder-unlisted', 'what it reads after a cd, or beside a missing folder, could not be checked all the way down.']
  }

  return found
}

/** Whether a line written plainer is denied: the whole check, from the start. */
const isDenied = async ($: EngineInterface, line: string, given: World) => {
  const mayMiss = given.mayMiss === true || makesNoFolder(line)
  const world: World = { ...given, mayMiss, globs: new Map(), plain: new Map(), asked: new Map(), maybe: new Map(), spelled: new Set(), crossed: new Set() }

  if (await isPlainlyClean($, line, world)) {
    return false
  }

  const inside = SHOWN_SCRIPT.test(line) ? insideOf(line, false) : undefined

  return (denial('Bash', line, world) ?? (inside === undefined ? undefined : denial('Bash', inside, world)) ?? (await onDisk($, 'Bash', line, world, world.cwd))) !== undefined
}

export const register: Register = on => {
  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: ['Read', 'Grep'] }, async ($, e, next) => {
    const { world, isHomeless } = await sessionWorld($)
    // A Grep glob is matched under its path, and a glob turns .gitignore off: glob '*' searches .env. A leading **/ matches in the
    // path itself too, so it is also tried without it; the folder a wildcard falls in is listed, as for a shell command.
    const globs = (e.glob ?? '')
      .split(/\s+/)
      .filter(Boolean)
      // Where a backslash parts no folders, it keeps the next character: .e\nv is .env.
      .flatMap(glob => (world.cwd.startsWith('/') ? unescaped(glob) : [glob]))
      .flatMap(glob => [glob, glob.replace(/^(\*\*\/)+/, '').replace(/^\*\*$/, '*')])
    const under = resolve(e.path ?? '.', world)
    // As it was written: a disk that minds case has no folder of its name in lower case to list.
    // Globs that only leave files out (!tests/**) open none: the search is judged as the wider one with no glob. A comma outside braces
    // may start another glob, which can.
    const opening = globs.every(glob => /^!(?:[\w.@+*?/-]|\{[\w.@+*?/,-]*\})+$/.test(glob)) ? [] : globs
    const inPath = (from: World) => secretIn(opening, { ...from, cwd: world.cased.get(under) ?? under })
    let secret = e.tool === 'Read' ? secretIn([e.file_path], world) : (secretIn([e.path ?? ''].filter(Boolean), world) ?? inPath(world))

    // Grep searches its whole path: one above the home folder walks into it.
    const above = e.tool === 'Grep' ? aboveHome([e.path ?? '.'], world) : undefined
    // With no glob, Grep reads every file its folder holds that .gitignore does not name, and .gitignore is not trusted: the
    // folder may be no git work tree, or not name the file. Its folder is listed as grep -r's is (heldIn marks it asked).
    // So is it when every glob only leaves files out (!*.md).
    const isWhole = e.tool === 'Grep' && globs.every(glob => glob.startsWith('!'))
    const leftOut = globs.filter(glob => !glob.includes('[')).map(glob => tokensOf(glob.slice(1)))
    const held = (from: World) => (isWhole ? heldIn([e.path ?? '.'], from, name => matches(leftOut, name)) : undefined)

    if (secret === undefined && above === undefined) {
      held(world)
    }

    if (secret === undefined && above === undefined && world.asked.size + world.maybe.size > 0) {
      const cwd = await $.session.cwd()
      const linked: string[] = []
      // A path that is a file (Grep x in README.md) lists as empty: it was judged by its name above. A link or any other failure
      // is unchecked.
      // The call is written whole, $.fs.list(: the host lets a mod make only the calls it finds in its source.
      const list = async (dir: string, written: string) => {
        const path = placeOf(dir, written, cwd)

        if (isWild(dir)) {
          return namesUnder($, written)
        }

        try {
          const entries = await $.fs.list(path)

          linked.push(...entries.filter(entry => entry.isLink).map(entry => `${path}/${entry.name}`))

          return entries.map(entry => entry.name)
        } catch {
          const stat = await $.fs.stat(path).catch(() => undefined)

          return (stat?.kind === 'file' && stat.isLink === false) || (stat?.kind !== 'dir' && world.maybe.has(dir) && !world.asked.has(dir)) ? [] : undefined
        }
      }
      const listAll = allSpellings($, world, list)
      const files = new Map(await Promise.all([...world.maybe, ...world.asked].map(async ([dir, written]) => [dir, await listAll(dir, written)] as const)))
      const listed = { ...world, files: files as Map<string, string[]>, globs: new Map() }

      secret = [...files.values()].some(names => names === undefined || names.length > MAX_ENTRIES)
        ? UNLISTED
        : (inPath(listed) ?? held(listed) ?? inPath({ ...listed, globs: new Map(), links: await linksOf($, world, linked, MAX_ENTRIES) }))
    }
    if (secret === undefined && above === undefined) {
      ;[secret] = await linksOf($, world)
    }

    const files = [...` ${(e.tool === 'Read' ? e.file_path : e.path?.replace(/(?<=(?:^|[\\/])\.git)[\\/]*$/i, '/config')) ?? ''}`.replace(/(?<=.)[ "'=;|&()]/g, '?').matchAll(GIT_FILE)].map(([, file = '']) => file)
    const kept = secret === undefined && above === undefined && files.length > 0 ? await inGitConfig($, { files, dirs: [], isListed: false, isUrl: false }, world.cwd, world.home) : undefined

    const [rule, reason] =
      isHomeless
        ? NO_HOME
        : kept !== undefined
        ? ['secret-file', gitConfigDeny(kept)]
        : secret !== undefined
        ? [secret === UNLISTED ? 'folder-unlisted' : 'secret-file', fileDeny(secret)]
        : above !== undefined
          ? ['search-above-home', searchDeny(above)]
          : ['allow', '']
    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: inputOf(e) })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: inputOf(e) })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // An MCP tool or SendUserFile handed a path opens or sends the file: mcp__filesystem__read_file, publish_files, SendUserFile,
  // and the built-in Artifact (upload_asset) and Projects (local_path) uploads.
  // Only the values of path-named keys are read, not free text, so a message that mentions .env runs.
  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }

    if ((!PATH_TOOLS.includes(tool) && !tool.startsWith('mcp__')) || SHELL_TOOLS.includes(tool) || SHOWS_ONLY.test(tool)) {
      return next(e)
    }

    const paths = pathsIn(input)
    const isSearch = tool.startsWith('mcp__') && (CONTENT_SEARCH.test(tool) || (/start_search$/.test(tool) && input.searchType === 'content'))
    const named = isSearch ? pathsIn(input, '', FOLDER_KEY).filter(path => !REMOTE_HOST.test(tool) || isLocalPath(path)) : []
    const inside = isSearch ? pathsIn(input, '', NARROWED_KEY) : []
    const roots = named.filter(path => !inside.includes(path))
    const folders = inside.length === 0 || roots.length === 0 ? named : roots.flatMap(root => inside.map(dir => (isAbsolute(dir) || dir.startsWith('~') ? dir : `${root}/${dir}`)))
    // paths_include_glob: '**/*.ts' keeps to those files; a bare word (ts) is an ending.
    const globs = (isSearch ? pathsIn(input, '', FILTER_KEY) : [])
      .flatMap(value => braced(value).flatMap(one => one.split(/[\s,]+/)))
      .filter(glob => glob !== '' && !glob.startsWith('!'))
      .map(glob => (/^\w+$/.test(glob) ? `*.${glob}` : glob.replace(/^(\*\*\/)+/, '').replace(/^\*\*$/, '*')))

    if (paths.length === 0 && folders.length === 0 && globs.length === 0) {
      return next(e)
    }

    const { cwd, world, isHomeless } = await sessionWorld($)
    const above = aboveHome(folders, world)
    let secret = secretIn([...paths, ...folders, ...globs.filter(glob => !isWild(glob) || /(^|\/)\.[^/]*$/.test(glob))], world) ?? [...(await linksOf($, world))][0]

    if (secret === undefined && above === undefined && folders.length > 0) {
      const searched = folders.map(folder => MAYBE + folder)

      heldIn(searched, world)

      // A file, or a path on another host, is no folder here: it lists as empty.
      const list = async (dir: string, written: string) => {
        const path = placeOf(dir, written, cwd)

        try {
          return (await $.fs.list(path)).map(entry => entry.name)
        } catch {
          return (await $.fs.stat(path).catch(() => undefined))?.kind === 'dir' ? undefined : []
        }
      }
      const listAll = allSpellings($, world, list)
      const files = new Map(await Promise.all([...world.maybe].map(async ([dir, written]) => [dir, await listAll(dir, written)] as const)))

      secret = [...files.values()].some(names => names === undefined || names.length > MAX_ENTRIES)
        ? UNLISTED
        : heldIn(searched, { ...world, files: files as Map<string, string[]>, globs: new Map() }, leftOutBy(globs.map(glob => tokensOf(glob.toLowerCase())), []))
    }

    const [rule, reason] = isHomeless
      ? NO_HOME
      : secret !== undefined
        ? [secret === UNLISTED ? 'folder-unlisted' : 'path-tool-secret-file', fileDeny(secret)]
        : above !== undefined
          ? ['search-above-home', searchDeny(above)]
          : ['allow', '']
    // An allow is settled too: the organization's deny rules are tried on the paths, as for Read.
    const out = await settle($, { tool, rule, decision: reason ? 'deny' : 'allow', reason, input: [...new Set([...paths, ...folders, ...globs])].join(' ') })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: inputOf(e) })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    // run_in_terminal runs in its cwd, or in a reused tab (tab_id) whose folder an earlier command may have changed: read
    // as a cd there first, an unknown folder as one the shell fills in.
    const written = PREVIEWS.includes(e.tool)
      ? launchCommandOf(e as never, await $.fs.read(`${await $.session.cwd()}/.claude/launch.json`).then(String, () => undefined))
      : `${inUnknownFolder(e as never) ? 'cd "$TERMINAL_TAB_DIR" && ' : ''}${commandOf({ ...e, command: String((e as { command?: unknown }).command ?? '') } as never)}`

    if (written === '') {
      return next(e)
    }

    const { cwd, world, isHomeless } = await sessionWorld($)

    if (e.tool === 'Bash' && !isHomeless && (await isPlainlyClean($, written, world))) {
      const out = await settle($, { tool: e.tool, rule: 'allow', decision: 'allow', reason: '', input: written })

      return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
    }

    const isPlainerClean = async () => {
      const plain = e.tool === 'Bash' && !isHomeless ? await plainer($, written, world) : undefined

      for (const own of plain?.worlds ?? []) {
        if (await isDenied($, plain!.line, own)) return false
      }

      return plain !== undefined
    }
    let found: ReturnType<typeof denial>
    let isCleared = false

    try {
      const inside = !isHomeless && SHOWN_SCRIPT.test(written) ? insideOf(written, false) : undefined

      found = isHomeless ? NO_HOME : (denial(e.tool, written, world) ?? (inside === undefined ? undefined : denial(e.tool, inside, world)))
    } catch (error) {
      if (!(error instanceof Unreadable)) {
        throw error
      }

      if (!(await isPlainerClean())) {
        // Denied as a guard that failed is, past any policy, but with what the parser could not read.
        const reason = `${error.message}, so the command is not run unread.`

        await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason, input: written })

        return { deny: `${$.plugin.name}: ${reason}` }
      }
      isCleared = true
    }

    // A reused tab's folder is one an earlier call chose (cd into a guarded folder): a relative name there is read as in each
    // folder whose every file is guarded, and a recursive search as from the home folder. Accepted false positive: type README.md
    // through a reused tab is denied; pass cwd instead.
    if (found === undefined && inUnknownFolder(e as never)) {
      const command = String((e as { command?: unknown }).command ?? '')

      for (const dir of TAB_DIRS) {
        found ??= denial(e.tool, `cd "${world.home}${dir}" && ${command}`, world)
      }

      if (found !== undefined) {
        found = [found[0], `${found[1]} A reused terminal tab's folder is unknown: run it with cwd instead of tab_id.`]
      }
    }

    if (!isCleared) {
      found ??= await onDisk($, e.tool, written, world, cwd)
      found = found !== undefined && (await isPlainerClean()) ? undefined : found
    }

    const [rule, reason] = found ?? ['allow', '']
    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason: reason && `${reason}${outsideSandbox(e)}`, input: written })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: inputOf(e) })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })
}
