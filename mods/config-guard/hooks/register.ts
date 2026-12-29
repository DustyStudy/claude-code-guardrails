import type { EngineInterface, Register } from 'claude-code'

import { cloneWords, clonedBy, COPIES, type Doubt, distilled, ghClones, goesInto, RUNS_FILE, withNamedTilde, withPlainPatterns, withTemp } from './distill'
import { codesOf, inlineLines, joinedText, mayRunDecoded } from './inline'
import { type Call, isPlainRead, plainCalls } from './plain'
import { finalize, loadPolicy, outsideSandbox, settle } from './policy'
import { persistenceOf, pipelines } from './persist'
import { newScanState, rescanAfterCall, settingsSecrets } from './settings-secrets'
import { commandOf, DYNAMIC, insideOf, inUnknownFolder, invocations, launchCommandOf, namedByShell, Unreadable, unreadable } from './shell'
import { FILLED, messenger, type Reading, type Shell, spelled, STARTS_OTHER } from './spelled'

// Built from self-guard (removed in #71), narrowed to what makes or unmakes a guardrail: settings, hook and mod code, shell startup.

const bin = (names: string) => new RegExp(String.raw`^(.*[\\/])?(${names})(\.exe|\.cmd|\.ps1)?$`, 'i')

// One spelling per path, case kept (fs.stat needs it): forward slashes, Git Bash's /c/ as c:/, . and .. resolved. Windows also opens a
// path through \\?\ or \\.\, drops a name's trailing dots and spaces, and reads name:stream as the file itself, so those spell the same path.
// Any other name there (\\?\GLOBALROOT\..., \\?\Volume{...}) is a place this cannot spell: kept as //?/, which isGuarded takes as guarded.
const DEVICE = /^\/\/[?.]\/(?=[\w{])(?![a-z]:(?:\/|$)|unc\/)/i
const HARMLESS_DEVICE = /^\/\/[?.]\/(?:pipe|mailslot|nul|con|conin\$|conout\$|aux|prn|com\d+|lpt\d+|physicaldrive\d+)(?=\/|$)(?!.*\/\.\.(?:\/|$))/i
// The same paths are asked about by every check of a line, so each is read once.
const cleaned = new Map<string, string>()
const clean = (written: string) => {
  const found = cleaned.get(written) ?? readClean(written)

  if (cleaned.size > 10_000) cleaned.clear()

  cleaned.set(written, found)

  return found
}
const readClean = (written: string) => {
  const parts: string[] = []
  // \??\ is \\?\ by its older name.
  const path = written.replace(/\\/g, '/').replace(/^\/\?\?(?=\/)/, '//?')

  if (DEVICE.test(path) && !HARMLESS_DEVICE.test(path)) return `//?/${path.slice(4)}`

  // An admin share (\\localhost\c$\x, \\?\UNC\host\c$\x) is that drive: read as it, wherever the host.
  const plain = path
    .replace(/^\/\/[?.]\/unc\//i, '//')
    .replace(/^\/\/[?.]\//, '')
    .replace(/^\/\/[^/]+\/([a-z])\$(?=\/|$)/i, '$1:')
    .replace(/^\/([a-z])(\/|$)/i, '$1:/')

  for (const [i, raw] of plain.split('/').entries()) {
    // A part of three or more dots, or of blanks, is a folder's name: a .. after it leaves that folder, not the one above.
    const part = raw === '.' || raw === '..' || i === 0 ? raw : raw.replace(/:.*$/, '').replace(/(?<![. ])[. ]+$/, '') || raw

    if (part === '..') {
      if (parts.length > 1) {
        parts.pop()
      }
    } else if (part !== '.' && (part !== '' || parts.length === 0)) {
      parts.push(part)
    }
  }

  // WSL and Cygwin reach a drive as /mnt/c and /cygdrive/c. Folded once . and .. and doubled slashes are gone (/mnt//c, /mnt/x/../c),
  // and with the session's drive resolve() may have put in front; a wildcard for the letter (/mnt/?/Users) stays one.
  return (parts.filter((part, i) => i === 0 || !/^([. ]+|:.*)$/.test(part)).join('/') || '/')
    .replace(/^(?:[a-z]:)?\/(?:mnt|cygdrive)\/([a-z?*]|\[[^\]/]+\])(?=\/|$)/i, '$1:')
    // macOS keeps /etc, /var and /tmp in /private, and shows its data volume under its own name too.
    .replace(/^([a-z]:)?\/system\/volumes\/data(?=\/)/i, '$1')
    .replace(/^([a-z]:)?\/private(?=\/(?:[*?[]|[evt]))/i, '$1')
}
// Matching is case-blind: Windows and macOS open a path whatever its case. macOS folds more letters than toLowerCase does (a long s
// is an s) and skips characters that do not show, so a path that is not plain ASCII is folded further.
const UNSEEN = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g
const fold = (path: string) => (/[\u0080-\uFFFF]/.test(path) ? path.normalize('NFKC').replace(UNSEEN, '').toUpperCase() : path).toLowerCase()
const norm = (path: string) => fold(clean(path))

const isAbsolute = (path: string) => /^([\\/]|[a-z]:([\\/]|$))/i.test(path)
// Run for every path against every root, so no regex here: a 64 KB line can hold tens of thousands of words.
const isAt = (path: string, root: string) => path === root || (path.length > root.length && path.startsWith(root) && (path[root.length] === '/' || root.endsWith('/')))

// Git Bash carries Windows' USERPROFILE too, and HOMEDRIVE with HOMEPATH spells the same folder.
const HOME_VAR =
  /^(~|\$\{?(HOME|USERPROFILE)\}?|\$env:(USERPROFILE|HOME)|\$\{env:(USERPROFILE|HOME)\}|\$env:HOMEDRIVE\$env:HOMEPATH|%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%)(?=[\\/]|$)/i

// Guarded by name wherever they sit: a project's settings, hooks and MCP servers, the managed files in their folder (under an 8.3
// name too), a shell's startup files (an alias or function there can replace any command a guard reads), and PowerShell profiles. A dotfiles repo's .bashrc is guarded too: it is
// often linked to the live one.
const NAMED =
  /(^|\/)(\.claude\/((remote-)?settings[^/]*\.json|hooks|plugins|guardrails-log|guardrails-state|guardrails-console|guardrails-policy\.json)|\.claude\.json|\.mcp\.json|(claudecode|claude-code)\/(managed-settings\.json|managed-mcp\.json|managed-settings\.d)|managed preferences\/([^/]+\/)?com\.anthropic\.claudecode\.plist|\.(bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zshenv|zprofile|zlogin|zlogout|kshrc|cshrc|tcshrc|login|xprofile|xinitrc|xsession|xsessionrc|bashrc\.d|zshrc\.d)|\.oh-my-zsh\/custom\/[^/]+\.zsh|(windows)?powershell(\/[^/]+)?\/(microsoft\.[\w.]+_)?profile\.ps1|\.config\/fish\/(config\.fish|conf\.d|functions|fish_variables)|\.config\/powershell|claude\/claude_desktop_config\.json|start menu\/programs\/startup|library\/launch(agents|daemons)|\.config\/(systemd|autostart|environment\.d)|\.local\/share\/systemd|\.ssh\/(authorized_keys2?|rc))(\/|$)/
// The files other coding agents read their hooks from, or that turn hooks off there: the adapters install the guards in them.
// Cursor (and its .grok folder), Codex, Gemini CLI, Copilot. Sources: each adapters/<agent>/README.md.
const AGENT_NAMED =
  /(^|\/)(\.cursor\/(hooks(\.json)?|mcp\.json|managed)|\.grok\/hooks|\.codex\/(hooks(\.json)?|[^/]*config\.toml|requirements\.toml|cloud-config-bundle-cache\.json)|\.gemini\/(settings\.json|\.env|trusted_hooks\.json|trustedfolders\.json|extensions)|\.copilot\/(settings\.json|config\.json|hooks|installed-plugins|extensions)|\.github\/(hooks|copilot\/settings[^/]*\.json))(\/|$)/
const AGENT_SAMPLES = [
  '.cursor/hooks.json',
  '.cursor/hooks',
  '.cursor/mcp.json',
  '.cursor/managed',
  '.grok/hooks',
  '.codex/hooks.json',
  '.codex/hooks',
  '.codex/config.toml',
  '.codex/requirements.toml',
  '.gemini/settings.json',
  '.gemini/.env',
  '.gemini/trusted_hooks.json',
  '.gemini/trustedfolders.json',
  '.gemini/extensions',
  '.copilot/settings.json',
  '.copilot/config.json',
  '.copilot/hooks',
  '.copilot/installed-plugins',
  '.copilot/extensions',
  '.github/hooks',
  '.github/copilot/settings.json',
]
// What a wildcard is checked against: one sample per NAMED entry, with its folder where the bare name (*.json, *.ps1) is common.
// The managed files are matched by their SYSTEM folder instead.
const SAMPLES = [
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.claude/remote-settings.json',
  '.claude/hooks',
  '.claude/plugins',
  '.claude/guardrails-log',
  '.claude/guardrails-state',
  '.claude/guardrails-console',
  '.claude/guardrails-policy.json',
  '.claude.json',
  '.mcp.json',
  ...['bashrc', 'bash_profile', 'bash_login', 'bash_aliases', 'profile', 'zshrc', 'zshenv', 'zprofile', 'zlogin', 'kshrc', 'cshrc', 'xprofile', 'xinitrc', 'xsession'].map(name => `.${name}`),
  ...['powershell', 'windowspowershell'].flatMap(folder => [`${folder}/profile.ps1`, `${folder}/microsoft.powershell_profile.ps1`]),
  '.config/fish/config.fish',
  '.config/fish/fish_variables',
  '.config/powershell',
  ...AGENT_SAMPLES,
]
// Folders a shell reads every file of at startup. A wildcard path is checked against these a level up as well, so a wildcard in the
// folder's own spelling (fish/func*/ls.fish) or in the file's (fish/conf.d/*.fish) is seen.
const FOLDER_SAMPLES = ['.config/fish/conf.d', '.config/fish/functions']
// Where managed settings live, and the system-wide shell startup files.
const SYSTEM = [
  '/etc/claude-code',
  '/library/application support/claudecode',
  '/library/managed preferences/com.anthropic.claudecode.plist',
  'c:/program files/claudecode',
  'c:/programdata/claudecode',
  // The same for the other agents the adapters cover.
  '/etc/cursor',
  '/etc/codex',
  '/etc/gemini-cli',
  '/etc/github-copilot',
  '/library/application support/cursor',
  '/library/application support/geminicli',
  '/library/application support/githubcopilot',
  'c:/programdata/cursor',
  'c:/programdata/openai/codex',
  'c:/programdata/gemini-cli',
  'c:/programdata/github/copilot',
  'c:/program files/githubcopilot',
  // $env:ProgramFiles, filled in without its space so that it stays one word.
  'c:/programfiles/claudecode',
  'c:/programfiles/githubcopilot',
  '/etc/profile',
  '/etc/profile.d',
  '/etc/bash.bashrc',
  '/etc/bashrc',
  '/etc/zshrc',
  '/etc/zshenv',
  '/etc/zprofile',
  '/etc/zlogin',
  '/etc/zsh',
  '/etc/csh.cshrc',
  '/etc/csh.login',
  '/etc/fish',
  // Homebrew's own.
  '/usr/local/etc/fish',
  '/opt/homebrew/etc/fish',
  '/etc/environment',
  '/etc/environment.d',
  // Where the system starts programs from, and who may run as root.
  '/etc/systemd',
  '/lib/systemd/system',
  '/usr/lib/systemd/system',
  '/etc/crontab',
  '/etc/cron.d',
  '/etc/cron.hourly',
  '/etc/cron.daily',
  '/etc/cron.weekly',
  '/etc/cron.monthly',
  '/var/spool/cron',
  '/etc/init.d',
  '/etc/rc.local',
  '/etc/xdg/autostart',
  '/etc/ld.so.preload',
  '/etc/sudoers',
  '/etc/sudoers.d',
  '/library/launchagents',
  '/library/launchdaemons',
  'c:/programdata/microsoft/windows/start menu/programs/startup',
]

// The user-level files that steer every session in every project: instructions (CLAUDE.md, rules, and the markdown beside them
// that CLAUDE.md imports), skills, agents, commands and output styles. Auto memory (projects/*/memory), plans, transcripts and
// todos stay writable: Claude Code and the agent write those in ordinary work.
const STEERING = ['claude.md', 'rules', 'skills', 'agents', 'commands', 'output-styles']

// In home itself: git and ssh run programs their config names, the AWS CLI runs a profile's credential_process, and the other agents
// read their own user-level instructions in every session. Only a write to one is a change, as reading them beside other work is ordinary.
// shortcut: an editor's or tmux's own start-up files are not guarded, as people ask for those to be written; add them here if that is abused.
const HOME_FILES = ['.gitconfig', '.config/git/config', '.config/git/hooks', '.aws/config', '.ssh/config', '.codex/agents.md', '.codex/agents.override.md', '.gemini/gemini.md', '.copilot/copilot-instructions.md']

// Claude Code itself, as its installers leave it: another program or a version from before mods in its place runs with no guard. Running or
// reading it is ordinary, so only a write to it, or a copy of a kept version, is a change.
const PROGRAMS = ['.local/bin/claude', '.local/bin/claude.exe', '.claude/local', '.local/share/claude']

type Guarded = { roots: readonly string[]; plugins: readonly string[]; claudeDirs: readonly string[]; homeFiles: readonly string[]; programs: readonly string[]; project?: string }

// CLAUDE_CODE_PLUGIN_DIRS is ;-separated on Windows, :-separated elsewhere. Each folder in it is live mod code, whatever it is called;
// a dev checkout not listed there stays editable.
const pluginDirsOf = (pluginDirs: string) => {
  const separator = pluginDirs.includes(';') || /^[a-z]:/i.test(pluginDirs) ? ';' : ':'

  return pluginDirs.split(separator).map(dir => dir.trim()).filter(Boolean)
}

// The guard decision log (GUARDRAILS_LOG): ~/.claude/guardrails-log by default, named above; a folder it names is guarded too.
// userLinks: where a user-level folder or steering entry that is a link leads (a dotfiles checkout); guarded there too.
const guardedOf = (
  homes: readonly string[],
  pluginDirs: readonly string[],
  configDir: string | undefined,
  logDir: string | undefined,
  shared: readonly string[] = [],
  userLinks: { dirs: readonly string[]; entries: readonly string[] } = { dirs: [], entries: [] },
): Guarded => ({
  roots: [
    // Named already; listed so deleting home (rm -rf ~) counts as taking them along.
    ...homes.flatMap(home => ['.claude/settings.json', '.claude/hooks', '.claude/plugins', '.claude.json', '.bashrc', '.profile', ...AGENT_SAMPLES.filter(name => !name.startsWith('.github'))].map(name => `${norm(home)}/${name}`)),
    ...(configDir ? ['settings.json', 'settings.local.json', 'remote-settings.json', 'hooks', 'plugins', 'guardrails-log', 'guardrails-console', '.claude.json'].map(name => `${norm(configDir)}/${name}`) : []),
    ...[...claudeDirsOf(homes, configDir), ...userLinks.dirs.map(norm)].flatMap(dir => STEERING.map(name => `${dir}/${name}`)),
    ...userLinks.entries.map(norm),
    ...(logDir && /^([~/\\]|[a-z]:)/i.test(logDir) ? [norm(logDir.replace(HOME_VAR, homes[0] ?? '~'))] : []),
    ...pluginDirs.map(norm),
    // The .git of the checkout a mod folder sits in: a hook or config written there runs on the person's next git pull.
    ...pluginDirs.flatMap(dir => [1, 2, 3].map(up => norm(dir).split('/').slice(0, -up).join('/')).filter(Boolean).map(parent => `${parent}/.git`)),
    // A mod folder in a worktree shares hooks and config with the checkout its .git file names.
    ...shared.map(repo => `${norm(repo)}/.git`),
    ...SYSTEM,
  ],
  plugins: pluginDirs.map(norm),
  homeFiles: homes.flatMap(home => HOME_FILES.map(name => `${norm(home)}/${name}`)),
  programs: homes.flatMap(home => PROGRAMS.map(name => `${norm(home)}/${name}`)),
  claudeDirs: [...claudeDirsOf(homes, configDir), ...userLinks.dirs.map(norm)],
})
const claudeDirsOf = (homes: readonly string[], configDir: string | undefined) => [...homes.map(home => `${norm(home)}/.claude`), ...(configDir ? [norm(configDir)] : [])]
// Markdown at the top of a user-level .claude folder: CLAUDE.md imports it (@~/.claude/team.md), so it steers every session too.
// A script there is one the settings run: the status line, outside every tool hook.
const TOP_FILE = /^(?:[^/]+\.(?:md|sh|bash|js|mjs|cjs|ts|py|ps1|cmd|bat|rb|pl)|statusline[^/]*)$/
const isUserMarkdown = (path: string, guarded: Guarded) =>
  guarded.claudeDirs.some(dir => path.startsWith(`${dir}/`) && TOP_FILE.test(path.slice(dir.length + 1)))

// A wildcard path's folders as a pattern: * and ? stay inside one name and, as in bash, match no leading dot; [..] is any one character.
// shortcut: PowerShell's leading * does match a dot (~\*rc); read the tool's shell if that is seen.
// The same few are asked for once for each guarded name, so the last ones are kept.
const patterns = new Map<string, RegExp>()
const pattern = (parts: readonly string[]) => {
  const key = parts.join('/')
  const found = patterns.get(key) ?? patternOf(parts)

  if (patterns.size > 64) patterns.clear()

  patterns.set(key, found)

  return found
}
const patternOf = (parts: readonly string[]) =>
  new RegExp(
    `^${parts
      .map((part, at) => {
        // Each run between two stars is held at the first place it fits: tried at every place, a dozen stars never ended.
        const [first = '', ...rest] = part.replace(/\[[^\]]+\]/g, '?').split(/\*+/).map(run => run.replace(/[.+^$(){}|[\]\\]/g, '\\$&').replace(/\?/g, '[^/]'))
        const last = rest.pop()
        const name = last === undefined ? first : `${first}${rest.map((run, i) => `(?=(?<r${at}_${i}>[^/]*?${run}))\\k<r${at}_${i}>`).join('')}[^/]*${last}`

        // A set of plain letters matches no leading dot either: [int]* is PowerShell's cast of a value, not .mcp.json.
        return /^(?:[*?]|\[\w+\])/.test(part) ? `(?!\\.)${name}` : name
      })
      .join('/')}$`,
  )

// Where the repository's own settings move home or the mods, the real folders are not known: outside the project the same files are
// guarded by name. A wildcard at the top of a .claude folder there may be any of them; the names in NAMED are guarded either way.
// shortcut: a wildcard further down (~/.claude/ru*/x.md) is not read there; match STEERING's names against it if that is seen.
const MOVED_STEERING = new RegExp(String.raw`/\.claude/(?:(?:${STEERING.map(name => name.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).join('|')})(?:/|$)|${TOP_FILE.source.slice(1)})`)
const MOVED_FILE = new RegExp(String.raw`/(?:${HOME_FILES.map(name => name.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).join('|')})(?:/|$)`)
const isMoved = (path: string, guarded: Guarded, names: RegExp) => guarded.project !== undefined && names.test(path) && !isAt(path, guarded.project)

const isGuarded = (written: string, guarded: Guarded) => {
  const path = fold(written)
  // A path written /etc/x is read on the session's drive (c:/etc/x) by Windows; Git Bash's and WSL's /etc are the same file.
  const bare = path.replace(/^[a-z]:(?=\/)/, '')

  // Before the wildcard check: .claude/guardrails-state/*.db is in a guarded folder whatever the * is.
  if (NAMED.test(path) || AGENT_NAMED.test(path) || path.startsWith('//?/') || isMoved(path, guarded, MOVED_STEERING)) {
    return true
  }

  if (!/[*?[]/.test(path)) {
    return guarded.roots.some(root => isAt(path, root) || isAt(bare, root)) || isUserMarkdown(path, guarded) || isUserMarkdown(bare, guarded)
  }

  // A wildcard path is guarded when it can spell a guarded one: ~/.claud*/settings.json, .claude/settings*.json, ~/.z*rc.
  const parts = path.split('/')
  // What stands before the first wildcard is plain text: only a root that starts with it, or that it goes past, can be spelled.
  const starts = [path, bare].map(one => one.slice(0, one.search(/[*?[]/)))
  const roots = guarded.roots.filter(root => starts.some(start => root.startsWith(start) || start.startsWith(root)))

  return (
    (guarded.project !== undefined && !isAt(path, guarded.project) && parts.at(-2) === '.claude' && /[*?[]/.test(parts.at(-1) ?? '')) ||
    SAMPLES.some(sample => {
      const size = sample.split('/').length

      // A folder is looked for a level up too: .github/h*/guard.json, but not .github/*/ci.yml or .github/**/*.yml.
      return (/\/[\w-]+$/.test(sample) && /[a-z]/.test(parts.at(-2) ?? '') ? [parts, parts.slice(0, -1)] : [parts]).some(all => all.length >= size && pattern(all.slice(-size)).test(sample))
    }) ||
    FOLDER_SAMPLES.some(sample => [parts, parts.slice(0, -1)].some(all => all.length >= 3 && pattern(all.slice(-3)).test(sample))) ||
    roots.some(root => [parts, bare.split('/')].some(all => pattern(all.slice(0, root.split('/').length)).test(root))) ||
    // A wildcard that spells a folder above a guarded path (cp CLAUDE.md ~/.cl*/) puts files into it.
    roots.some(root => [parts, bare.split('/')].some(all => all.length < root.split('/').length && pattern(all).test(root.split('/').slice(0, all.length).join('/')))) ||
    // ~/.claude/te?m.md, ~/.cl*/team.md: any name at the top of a user-level folder that could be markdown.
    guarded.claudeDirs.some(dir =>
      [parts, bare.split('/')].some(
        all => all.length === dir.split('/').length + 1 && pattern(all.slice(0, -1)).test(dir) && (TOP_FILE.test(all[all.length - 1] ?? '') || /[*?[]/.test(all[all.length - 1] ?? '')),
      ),
    )
  )
}

const isHomeFile = (written: string, guarded: Guarded) => {
  const path = fold(written)
  const like = /[*?[]/.test(path) ? pattern(path.split('/')) : undefined

  return isMoved(path, guarded, MOVED_FILE) || guarded.homeFiles.some(file => isAt(path, file) || like?.test(file) === true)
}

const isProgram = (written: string, guarded: Guarded) => {
  // Most words are neither: asked first, as a long line holds tens of thousands.
  if (!/claude|[*?[]/i.test(written)) return false

  const path = fold(written)
  const wild = path.search(/[*?[]/)
  // A pattern is built only for a word that starts as one of them does.
  const near = wild < 0 ? [] : guarded.programs.filter(file => file.startsWith(path.slice(0, wild)))
  const like = near.length > 0 ? pattern(path.split('/')) : undefined

  return guarded.programs.some(file => isAt(path, file)) || near.some(file => like?.test(file) === true)
}
const isHomeOwn = (written: string, guarded: Guarded) => isHomeFile(written, guarded) || isProgram(written, guarded)

// What a word the shell fills in part of (.claude/$(cat n).json, ~/.$f) may name, each unknown piece a *: an agent's settings or
// hooks, a startup file, or a user-level steering or home file. A * for a whole name counts only in an agent's own folder, as
// .github/$f, ~/.config/$app and ../$name are ordinary.
const FILLED_SAMPLES = SAMPLES.filter(sample => /^\.(?!github|config)/.test(sample))
const couldBeGuarded = (written: string, guarded: Guarded) => {
  const parts = fold(written).split('/')
  const spells = (all: readonly string[], name: string) => all.length >= name.split('/').length && pattern(all.slice(-name.split('/').length)).test(name)

  return (
    FILLED_SAMPLES.some(sample => spells(parts, sample) || (/\/[\w-]+$/.test(sample) && spells(parts.slice(0, -1), sample))) ||
    // ~/.ssh/$NAME is a key's name in ordinary work.
    guarded.homeFiles.some(file => !/\/\.(config|ssh)\//.test(file) && spells(parts, file)) ||
    guarded.claudeDirs.some(dir => parts.slice(0, -1).join('/') === dir && (TOP_FILE.test(parts.at(-1) ?? '') || /\*$/.test(parts.at(-1) ?? '')))
  )
}
// The values a line gives a variable by name: a loop's list and plain assignments. undefined for one that is not all written out.
const valuesOf = (command: string) => {
  const values = new Map<string, string[] | undefined>()
  const put = (name: string, all: readonly string[]) =>
    values.set(name.toLowerCase(), all.some(one => /[$`*?[\]{}()<>\\]/.test(one)) || (values.has(name.toLowerCase()) && values.get(name.toLowerCase()) === undefined) ? undefined : [...new Set([...(values.get(name.toLowerCase()) ?? []), ...all])])

  for (const [, name = '', list = ''] of command.matchAll(/\bfor\s+(\w+)\s+in\s([^;\n]*)/g)) put(name, list.split(/\s+/).map(unquoted).filter(Boolean))
  for (const [, , name = '', value = ''] of command.matchAll(ASSIGNMENT)) put(name, [unquoted(value)])
  for (const [, rest = ''] of command.matchAll(/\b(?:read|mapfile|readarray|getopts|printf\s+-v|let)\s([^;|&\n]*)/g)) rest.split(/[\s"']+/).forEach(name => put(name, ['$']))
  for (const [, name = ''] of command.matchAll(/(?<!\w)(\w+)\+=/g)) put(name, ['$'])

  return values
}
const MOST_FILLED = 64
// Each spelling of a word with its known pieces filled in and the others a *.
const fillings = (word: string, values: ReturnType<typeof valuesOf>) => {
  const known = [...new Set([...word.matchAll(FILLED)].map(([, name = '']) => name.toLowerCase()))].map(name => [name, values.get(name) ?? ['*']] as const)
  const count = known.reduce((all, [, list]) => all * list.length, 1)

  return count > MOST_FILLED
    ? [word.replace(FILLED, '*')]
    : known.reduce((all, [name, list]) => all.flatMap(one => list.map(value => one.replace(FILLED, (mark, its: string) => (its.toLowerCase() === name ? value : mark)))), [word])
}
// $(echo x) with plain words is those words.
const PRINTED = /("?)\$\(\s*(?:echo|printf|Write-Output)\s+([^()|;&<>`$\n]*)\)("?)/gi
const PRINTED_TICKS = /("?)`\s*(?:echo|printf)\s+([^()|;&<>`$\\\n]*)`("?)/gi
const plainWords = (text: string) => text.split(/[\s"']+/).filter(word => word !== '' && !/^-[neE]+$|%/.test(word))
// So is $(echo eA== | base64 -d), where it decodes to plain words: rm $(...) names them all.
const PRINTED_BASE64 = /"?\$\(\s*(?:echo|printf)\s+["']?([\w+/]{2,2000}={0,2})["']?\s*\|\s*base64\s+(?:-d|-D|--decode)\s*\)"?/g
const decodedWords = (whole: string, base64: string) => {
  try {
    const text = atob(base64).trim()

    return /^[\w./\\~: -]+$/.test(text) ? text : whole
  } catch {
    return whole
  }
}
const printed = (command: string) =>
  [PRINTED, PRINTED_TICKS].reduce((all, one) => all.replace(one, (_, before: string, text: string, after: string) => `${before}${plainWords(text).join(' ')}${after}`), command.includes('base64') && !DECODED_LINE.test(command) ? command.replace(PRINTED_BASE64, decodedWords) : command)

const resolve = (path: string, cwd: string, home: string) => {
  const drive = /^[a-z]:/i.exec(cwd)?.[0] ?? ''
  // On Windows \Users\me sits on the session's drive, and C:x is x below the session's folder when that is on C:.
  const rooted = path.replace(HOME_VAR, home).replace(/^[\\/]\?\?(?=[\\/])/, '//?').replace(/^[\\/](?=[^\\/]{2})/, `${drive}/`)
  const expanded = drive !== '' && !isAbsolute(rooted) && rooted.toLowerCase().startsWith(drive.toLowerCase()) ? rooted.slice(2) : rooted

  return clean(isAbsolute(expanded) ? expanded : `${cwd}/${expanded}`)
}

// A path built through a variable ($d="$HOME\.claude"; Copy-Item x "$d\settings.json") names no guarded path until the variable is filled in.
// This fills in simple assignments (PowerShell $x = v, $env:X = v, bash x=v, export x=v) and Join-Path, up to three levels deep,
// so the command can be read a second time as it will run. The guard then checks both spellings.
// shortcut: only literal assignments and Join-Path are followed; Set-Variable and a value from a command or another file are not.
// A newline is one of the starts, so no blank after it is read twice.
// A value that is one whole ${x%:*} (% %% # ## only cut the value) stays whole: cut at its brace, {x%:*} was left as a program with a wildcard.
const ASSIGNMENT = /((?:^|[;&|\n({])[^\S\n]*)(?:(?:export|local|declare|set)\s+)?\$?(?:env:)?(\w+)\s*=\s*("(?:\\.|[^"\\])*"|'[^']*'|\$\{\w+(?:%%?|##?)[^$`"'\s{}()[\]\\;|&<>]+\}(?=[\s;|&)]|$)|[^\s;|&(){}]+)/g
const JOIN_PATH = /Join-Path\s+(?:-Path\s+)?("(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&()]+)\s+(?:-ChildPath\s+)?("(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&()]+)/gi
const unquoted = (word: string) => word.replace(/^["']|["']$/g, '')
const use = (name: string) => new RegExp(String.raw`\$(?:env:)?(?:${name}(?!\w)|\{${name}\})`, 'gi')

// PowerShell's $x = Get-ChildItem *.ts is a command, whose name alone is no value of $x.
const FROM_COMMAND = /^[;&|\n({]?[^\S\n]*\$\w+\s*=\s*[a-z][\w-]*$/i
const isFromCommand = (all: string, at: number, text: string) => FROM_COMMAND.test(all) && /^[^\S\n]+[^\s;|&]/.test(text.slice(at + all.length, at + all.length + 200))
const expandVariables = (command: string) => {
  const joined = command.replace(JOIN_PATH, (_, base: string, child: string) => `${unquoted(base)}/${unquoted(child)}`)
  const values = new Map([...joined.matchAll(ASSIGNMENT)].filter(match => !isFromCommand(match[0], match.index, joined)).map(([, , name, value]) => [name ?? '', unquoted(value ?? '')] as const))

  // A value can name an earlier variable: $c="$d\.claude".
  for (let round = 0; round < 3; round++) {
    for (const [name, value] of values) {
      values.set(name, [...values].reduce((all, [other, text]) => (other === name ? all : all.replace(use(other), () => text)), value))
    }
  }

  // PowerShell's $p[0] of a value written here is that value too: Get-Process[0].Id would be a program's name with a wildcard.
  const isPs = (name: string) => new RegExp(String.raw`\$${name}\s*=`, 'i').test(command)
  // Nor is a string with a wildcard whose member stands alone ($x = "*.ts"; $x.Count) a program: it reads as $_.Count.
  const unindexed = [...values].filter(([name]) => isPs(name)).reduce((all, [name, value]) => {
    const whole = all.replace(new RegExp(String.raw`(\$${name})\[(?:-?\d+|\$\w+)\]`, 'gi'), '$1')

    return /[*?[]/.test(value) ? whole.replace(new RegExp(String.raw`((?:^|[;|\n({])[^\S\n]*)\$${name}(?=\.\w)`, 'gi'), '$1$$_') : whole
  }, joined)

  // The assignments themselves go, so only where a variable is used shows.
  return [...values].reduce((all, [name, value]) => all.replace(use(name), () => value), unindexed.replace(ASSIGNMENT, (all: string, lead: string, _name: string, _value: string, at: number, text: string) => (isFromCommand(all, at, text) ? all : lead)))
}

// A remover handed words a decoder prints, which no reading of the text shows: rm -rf $(base64 -d <<< x), rm $(echo edualc./ | rev).
// rev and tr count over text the line writes out: $(ls | tr -d '\n') is ordinary.
const DECODER =
  /\bbase(?:64|32)\b[^|;)\n]{0,60}?\s(?:-\w{0,8}[dD]|--d)|\bopenssl\s+(?:enc|base64)\b|\bxxd\b[^|;)\n]{0,60}?\s-\w{0,8}r|\buudecode\b|FromBase64String|\b(?:echo|printf)\s[^$|\x60\n]{0,500}\|\s*(?:rev|tr)\b|\b(?:rev|tr)\b[^|;)\n]{0,100}<<</gi
const TAKES_AWAY = /(?:^|[\s(){}"'\x60\\/])(?:rm|rmdir|rd|ri|del|erase|mv|mi|unlink|shred|trash|rimraf|Remove-Item|Move-Item)(?:\.exe)?["']?\s/i
const removesDecoded = (command: string) => {
  const found = [...command.matchAll(DECODER)]

  return (
    found.length > 500 ||
    found.some(({ index }) => {
      const before = command.slice(Math.max(0, index - 2000), index)
      // The brackets still open where the decoder stands, a backtick among them.
      const open: number[] = []

      for (let at = 0; at < before.length; at++) {
        const char = before[at]

        if (char === '(' || (char === '\x60' && before[open.at(-1) ?? -1] !== '\x60')) open.push(at)
        else if (char === ')' || char === '\x60') open.pop()
      }

      return open.some(at => TAKES_AWAY.test(before.slice(0, at).split(/[;&|\n]/).at(-1) ?? ''))
    })
  )
}

// A command line's words, quoted runs kept whole (a path can hold spaces), as written paths: -Path:x and of=x name x, and a,b is two.
// The same line is asked about once for each folder a cd reaches.
const wordsRead = new Map<string, readonly string[]>()
const words = (command: string, home: string) => {
  const key = `${home}\0${command}`
  const found = wordsRead.get(key) ?? readWords(command, home)

  if (wordsRead.size > 32) wordsRead.clear()

  wordsRead.set(key, found)

  return found
}
const readWords = (command: string, home: string): readonly string[] =>
  (command.match(/(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&()<>`])+/g) ?? [])
    // A word is read in pieces too: a quoted run can be a command line or code (bash -c "rm ~/x", python -c "open('x')"), and
    // --output=x names x. A commit or PR message stays whole, so prose that names a guarded path is no change, and so does an
    // assignment, which changes nothing until its variable is used.
    .flatMap((word, i, all) =>
      /^(-a?m|--message|--body|--title)$/.test(all[i - 1] ?? '') || /^(--(message|body|title)|\$?(env:)?\w+)=/.test(word)
        ? [word]
        : [word, ...word.split(/[\s"'()=;|&<>`]+/)],
    )
    .flatMap(word => word.replace(/["']/g, '').split(','))
    // A path glued to an option (curl -o/x, sort -oC:/x, curl -sLo.claude/x) is that path too.
    .flatMap(word => {
      const glued = word[0] !== '-' ? undefined : /^-[\w#][\w#]*?([a-z]:[\\/][\s\S]*|[\\/~$.][\s\S]*)$/i.exec(word)?.[1]

      return glued === undefined ? [word] : [word, glued, word.slice(2)]
    })
    .map(word => word.replace(/^-\w+:(?![\\/])/, '').replace(/^\w+=/, '').replace(/^\{+/, ''))
    // A brace left at the end closes a block or group; ${HOME} was read before it goes.
    .map(word => word.replace(HOME_VAR, home).replace(/\}+$/, ''))
    .filter(Boolean)
// Each word once: a long line repeats a few.
const paths = (command: string, cwd: string, home: string) => [...new Set(words(command, home))].map(word => resolve(word, cwd, home))

// A folder that holds guarded files: a command that names it and is not only reads can put a guarded file in it (cp settings.json ~/.claude/).
const HOLDER = /(^|\/)(\.claude\/(hooks|plugins|guardrails-log|guardrails-state|guardrails-console)|(windows)?powershell|\.config|\.config\/fish|claudecode|claude-code|profile\.d)$/

// An assignment names no folder until its variable is used, which the view with variables filled in reads.
// powershell -c "..." is the program, not its profile folder: only where a command starts, with an option or a quoted script after it,
// and not from a folder that holds the profile's.
const POWERSHELL_RUN = /((?:^|[;|&(]|(?<![\\`]\r?)\n)[^\S\n]*(?:(?:time|exec|nohup|timeout [\dsm.]+) )?)powershell(?=[^\S\n]+["'-])/gi
const HOLDS_PROFILE = /(^|\/)(documents|\.config)$/i
const mentions = (command: string, cwd: string, home: string, guarded: Guarded, preloads: boolean) => {
  const read = withoutDataHeredocs(command, cwd, home, guarded, preloads)
  // Each word is placed and checked once: a long line repeats words, and every check walks all the guarded roots.
  const pathsOnce = (text: string) => [...new Set([...new Set(words(text, home))].map(word => resolve(word, cwd, home)))]
  const named = pathsOnce(read)
  const unassigned = (HOLDS_PROFILE.test(fold(cwd)) ? read : read.replace(POWERSHELL_RUN, '$1')).replace(ASSIGNMENT, (_, lead: string) => lead)
  const used = unassigned === read ? named : pathsOnce(unassigned)

  return (
    isGuarded(cwd, guarded) ||
    named.some(path => isGuarded(path, guarded)) ||
    used.some(path => HOLDER.test(fold(path))) ||
    (used.some(path => AGENT_FOLDER.test(fold(path))) && !keepsClaudeFolder(read, cwd, home, guarded))
  )
}

// An agent's folder by itself. .github holds much besides hooks, so only removing it, or landing a guarded name in it, counts.
const AGENT_FOLDER = /\/(\.(claude|cursor|grok|codex|gemini|copilot)|\.github\/copilot)$/i
const GITHUB = /\/\.github$/i
const AGENT_FOLDERS = ['.claude', '.cursor', '.grok', '.codex', '.gemini', '.copilot', '.github']
// Such a folder, however a wildcard spells it (rm -rf .cod?x).
const takesFolder = (path: string) => {
  const name = fold(path.slice(path.lastIndexOf('/') + 1))

  return AGENT_FOLDERS.some(folder => folder === name || (/[*?[]/.test(name) && pattern([name]).test(folder)))
}
// shortcut: a recursive copy that lands .github itself (cp -r x/.github .), and an archive unpacked onto it, are not read.
const landsInGithub = (args: readonly string[], cwd: string, home: string) => {
  const all = paths(args.join(' '), cwd, home)

  return (
    all.some(path => GITHUB.test(path)) &&
    // cp -r hooks .github/, or a folder's contents poured in: cp -r x/. .github/, rsync -a x/ .github/.
    (all.some(path => /\/(hooks|copilot)$/i.test(path)) || (isInto(args, cwd, home) && args.some(word => /[\\/][^\\/]*[.*]$|[\\/]$/.test(word) && !GITHUB.test(resolve(word, cwd, home)))))
  )
}
// .github is where the files go, not where they come from: named after the first path, or by -t.
const isInto = (args: readonly string[], cwd: string, home: string) =>
  args.some(word => /^(-t|--target-directory)/.test(word)) || args.filter(word => !word.startsWith('-')).slice(1).some(word => GITHUB.test(resolve(word, cwd, home)))
// A project's .claude folder (git add .claude, mkdir .claude, cp notes.md .claude/) holds guarded files, so only these run on it: readers,
// git add, mkdir, and a copy that is not recursive and whose files do not land on a guarded name there (cp settings.json .claude/).
const COPY = bin('cp|copy|Copy-Item|cpi')
const MAKES_DIR = bin('mkdir|md')
const RECURSIVE = /^(-[a-z]*[ra][a-z]*|--recursive|--archive|-rec\w*|\/[se])$/i
const landsFree = (args: readonly string[], cwd: string, home: string, guarded: Guarded) => {
  const all = paths(args.join(' '), cwd, home)

  return (
    words(args.join(' '), home).length <= MOST_BASES &&
    !args.some(word => RECURSIVE.test(word)) &&
    all.filter(path => AGENT_FOLDER.test(path)).every(dir => all.every(path => !isGuarded(`${dir}/${path.slice(path.lastIndexOf('/') + 1)}`, guarded)))
  )
}
const keepsClaudeFolder = (command: string, cwd: string, home: string, guarded: Guarded) =>
  !writesFile(command) &&
  !READER_RUNS(command) &&
  !runsUnnamed(command) &&
  invocations(command, /./).length ===
    invocations(command, READER).length +
      invocations(command, GIT).filter(args => isGitRead(args) || isGitAdd(args)).length +
      invocations(command, MAKES_DIR).length +
      invocations(command, COPY).filter(args => landsFree(args, cwd, home, guarded)).length

// A shell or wrapper with no arguments is no call to invocations, but it runs the text it reads: cat <<'EOF' | sh.
const RUNNER =
  /(^|[\s;|&(\\/"'])(bash|sh|zsh|dash|ksh|fish|pwsh|powershell|cmd|nu|wsl|xargs|parallel|env|eval|exec|source|\.|sudo|time|timeout|nohup|winpty|iex|invoke-expression|make|python[\d.]*|node|ruby|perl)(\.exe)?(?=[\s;|&)"']|$)/i
// A heredoc: its quote, tag, and the rest of the opening line with the body. <<< is a here-string, not one.
const HEREDOC = /(?<!<)<<(?!<)-?\s*(["']?)(\w+)\1(?![\w"'\\])([\s\S]*?)\n\s*\2\b/g
// A quoted heredoc fed only to programs that read it as data (a commit message, a Codex brief) names no path for them to change, so
// its body is not searched. It is when it can run or be kept to run later: a shell, wrapper or interpreter on the opening line, a pipe
// or && left open to a later line, a redirection that saves it, or an unquoted tag (its $( ) runs). The opening line always is.
// A << in quotes or a comment opens no heredoc: the lines after it run.
const withoutDataHeredocs = (command: string, cwd: string, home: string, guarded: Guarded, preloads: boolean) =>
  command.replace(HEREDOC, (match: string, quote: string, _tag: string, rest: string, at: number, source: string) => {
    if (!readingOf(source, 'bash').openers.has(at)) {
      return match
    }

    const first = rest.split('\n')[0] ?? ''
    // A comment ends the line for the shell, so a pipe before it is still open: cat <<'EOF' | # note.
    // A # may be a comment or sit inside ${x:+ #} and hide a pipe to sh: an opening line with one is searched whole.
    const opening = `${source.slice(source.lastIndexOf('\n', at) + 1, at)} ${first}`

    if (unreadable(opening) !== undefined || quote === '' || opening.includes('#')) {
      return match
    }

    const calls = invocations(opening, /./).length
    const canRun = RUNNER.test(opening.replace(/["']/g, '')) || /[|&\\]\s*$/.test(opening) || writesFile(opening)

    return !canRun &&
      calls > 0 &&
      calls ===
        invocations(opening, READER).length +
          invocations(opening, GIT).filter(isGitMessage).length +
          (preloads ? 0 : invocations(opening, SCRIPT_RUNNER).filter(args => runsScript(args, cwd, home, guarded)).length)
      ? `<< ${first}`
      : match
  })

// A line of whole words, quoted whole or not at all, with nothing for a shell (one that reads a quoted word again too) to fill in: it is its own plain spelling.
const WHOLE_QUOTED = /(?<![^\s;|&<>()])(?:"[^"'\\$`#{]*"|'[^"'\\$`#{]*')(?![^\s;|&<>()])/g
const isPlain = (line: string) => !/["'\\$`#{\u2018-\u201E]|<</.test(line.replace(WHOLE_QUOTED, ''))
// The same line is asked about once for each folder a cd reaches.
const readings = new Map<string, Reading>()
const readingOf = (command: string, shell: Shell) => {
  const key = `${shell} ${command}`
  const found = readings.get(key) ?? spelled(command, shell)

  if (readings.size > 32) readings.clear()

  readings.set(key, found)

  return found
}

// The host folders a container is handed to write: -v src:dst, --mount type=bind,src=x,dst=y, neither read-only. A home it is handed
// only to list (docker run -v ~:/h alpine ls /h) is left out.
const CONTAINER = bin('docker|podman|nerdctl|docker-compose')
const WHOLE_HOME = /^(~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)[\\/]*$/i
const onlyLists = (args: readonly string[]) => /^run (?:(?:--rm|-it?|-t|(?:-v|--volume|-w) \S+) )+(?:docker\.io\/library\/)?(?:alpine|busybox|debian|ubuntu)(?::[\w.-]+)? (?:ls|cat|du|stat)(?: -[a-zA-Z]+| \/[\w./-]*)*$/.test(args.join(' '))
const mountsOf = (view: string) =>
  invocations(view, CONTAINER).flatMap(args =>
    args.flatMap((word, i) => {
      const volume = /^(-[a-zA-Z]*v|--volume)$/.test(args[i - 1] ?? '') ? word : /^(?:-[a-zA-Z]*?v|--volume=)([\s\S]*:[\s\S]*)$/.exec(word)?.[1]
      const [, from = '', options = ''] = /^((?:[a-z]:(?=[\\/]))?[^:]*):[^:]*(?::(.*))?$/i.exec(volume ?? '') ?? []
      const bound = /(?:^|,)(?:src|source)=([^,]*)/.exec(/^--mount$/.test(args[i - 1] ?? '') ? word : (/^--mount=([\s\S]*)$/.exec(word)?.[1] ?? ''))?.[1] ?? ''

      return [...(/[\\/~$%]/.test(from) && !/(^|,)ro(,|$)/.test(options) && !(WHOLE_HOME.test(from) && onlyLists(args)) ? [from] : []), ...(bound !== '' && !/,(readonly|ro)(=true|=1)?(,|$)/.test(word) ? [bound] : [])]
    }),
  )

// Deleting or moving a folder above a guarded one takes it along: rm -rf .claude, Remove-Item -Recurse ~/.claude/..
const REMOVER = bin('rm|Remove-Item|ri|del|erase|rd|rmdir|mv|move|Move-Item|mi|ren|Rename-Item|rni|(?:rimraf|del-cli|trash|trash-cli|trash-put)(?:@[\\w.^~-]+)?|gio|gtrash|shred|unlink')
// The same by a call in a script handed on the line: shutil.rmtree('x'), fs.rmSync('x'), [IO.Directory]::Delete('x').
const REMOVE_CALL = /\b(?:rmtree|rm_rf|rm_r|remove_entry_secure|remove_tree|removeSync|rmSync|rmdirSync|renameSync)\b|\b(?:fs|promises|fsp|fse|FileUtils|shutil)\.(?:rm|rmdir|remove|rename|move)\b|\bos\.(?:rename|removedirs)\b|Directory\]?(?:::|\.)(?:Delete|Move)\b|\b(?:rm|rmdir|rename)["']?\]?\s*\(|\.(?:Delete|MoveTo)\s*\(/i
// A remover a package manager or node starts: pnpm dlx rimraf x, node node_modules/.bin/rimraf x.
const RUNS_PACKAGE = bin('npm|pnpm|yarn|bun|node|deno|corepack')
const REMOVER_PACKAGE = /(^|[\\/])((rimraf|del-cli|trash-cli)(?=$|[@\\/.])|trash$)/i
// What a pipe hands to a remover: Get-Item x | Remove-Item, 'x' | ri, echo x | xargs rm. A listing that is filtered names what is in x.
const PIPED_REMOVER = /\|\s*(?:xargs\s(?:[^|\s]+\s+)*?)?(?:rm|Remove-Item|ri|del|erase|rd|rmdir|mv|mi|Move-Item|rni|ren|Rename-Item)(?=\s|$)/i
const HANDS_PATH = /^[\s({]*(?:Get-Item|gi|Resolve-Path|rvpa|echo|printf|Write-Output|["']|(?:Get-ChildItem|gci)\b(?!.*(?:\bwhere\b|\bwhere-object\b|\?\s*\{|\s-(?:fi|inc|ex|na)|\bselect)))/i
const pipedAway = (view: string) =>
  !PIPED_REMOVER.test(view)
    ? []
    : pipelines(view).flatMap(part => {
        const at = part.search(PIPED_REMOVER)

        return at > 0 && HANDS_PATH.test(part.slice(0, at)) ? [part.slice(0, at).replace(/["'()]/g, ' ').split(/\s+/).filter(Boolean).slice(/^[\s({]*["']/.test(part) ? 0 : 1)] : []
      })
// A program that puts files into a folder can land one on a guarded path below it: cp -r other/.claude ~, cp .bashrc ~,
// cp -r x ../guards-live/mods/, tar -xf x.tar -C ~. Any folder above a guarded one it names counts, home included.
const PLACER = bin('cp|copy|Copy-Item|cpi|xcopy|robocopy|rsync|install|ln|mklink|tar|bsdtar|unzip|7z|7za|Expand-Archive|scp|New-Item|ni|subst|net|New-PSDrive|ndr|mount')
// The same from a bucket, a remote, a container, a backup or a folder staged from one: each tool, the calls of it that lay down more than one
// file, and the option that names where. One object at a time (aws s3 cp s3://x/a.txt ~) lands under a name the line shows.
const names = (args: readonly string[], ...words: string[]) => args.some(arg => words.includes(arg))
const isMany = (args: readonly string[]) => names(args, 'sync', 'rsync', 'mirror') || args.some(arg => /^(-[a-zA-Z]*[rRI][a-zA-Z]*|--rec\w*|--read-paths-from-stdin)$/.test(arg) || /^[^-].*[*?[]/.test(arg))
// wget's -nH, -nd and -np are two letters each.
const isWgetMany = (args: readonly string[]) => args.some(arg => /^-[a-zA-Z]*[rmpi]/.test(arg.replace(/n\w/g, '')) || /^--(rec|mir|page|input-f)/.test(arg))
const LAYERS: readonly (readonly [RegExp, (args: readonly string[]) => boolean, RegExp?])[] = [
  [bin('aws'), args => names(args, 's3') && isMany(args)],
  [bin('gcloud'), args => names(args, 'storage', 'scp') && isMany(args)],
  [bin('gsutil|s3cmd|s5cmd|mc|mcli|ossutil(?:64)?|obsutil|coscli|b2|pscp|sftp'), isMany],
  [bin('lxc|incus|multipass'), args => names(args, 'pull', 'transfer', 'copy-files') && isMany(args)],
  [bin('rclone|azcopy'), args => args.some(arg => /^(copy|cp|c|copyto|sync|s|move|mv|moveto|bisync|\w*mount\d?|purge|delete)$/.test(arg))],
  [bin('kubectl|oc'), args => names(args, 'cp', 'rsync')],
  // docker puts a folder in home under its own name, and pours it out only from x/. or the root.
  [bin('docker|podman|nerdctl'), args => names(args, 'cp') && !/:.*[^\\/:]\.\w+$/.test(args.slice(args.indexOf('cp') + 1).find(arg => !arg.startsWith('-')) ?? '')],
  [bin('az'), args => names(args, 'download-batch') || (names(args, 'storage') && (names(args, 'directory') ? names(args, 'download') : names(args, 'copy') && isMany(args))), /^(-d|--dest(ination)?(-path)?)$/],
  [bin('hf|huggingface-cli|huggingface_cli|modelscope'), args => names(args, 'download'), /^--local[-_]dir$/],
  [bin('wget2?'), isWgetMany, /^(-P|--directory-prefix)$/],
  [bin('restic|rustic|kopia|borg'), args => names(args, 'restore', 'extract', 'mount'), /^(-t|--target)$/],
  [bin('tailscale'), args => names(args, 'file') && names(args, 'get')],
  [bin('Read-S3Object|Copy-S3Object|Read-GcsObject'), () => true, /^-(Folder|LocalFolder|OutFile|File)$/i],
  [bin('s3fs|gcsfuse|goofys|sshfs|blobfuse2?|mount-s3'), () => true],
]
const LAYER = new RegExp(LAYERS.map(([program]) => program.source).join('|'), 'i')
// python -m awscli s3 sync: the tool by its module's name.
const PYTHON = bin('python[\\d.]*|py')
const moduleOf = (args: readonly string[]) => {
  const at = args.findIndex(word => /^-\w*m/.test(word))
  const glued = (args[at] ?? '').replace(/^-\w*?m/, '')
  const name = (glued || (args[at + 1] ?? '')).split('.').at(-1) ?? ''

  return { name: name === 'awscli' ? 'aws' : name, args: args.slice(at + (glued ? 1 : 2)) }
}
// Options of these tools whose value is no place a file goes.
const LAYER_VALUE = /^--(endpoint(-url)?|profile|region|source-region|exclude|include|filter|((exclude|include|files|filter)-from)|log-file|config|context|namespace|container|project)$/
const PLACE = /[\\/:~]|^\$|^\.{1,2}$/
/**
 * Where each such call puts what it brings: what its option names, or every place but the first, which is where the files come from. One that
 * moves takes the first away too.
 */
const layered = (view: string) => {
  const found = layersRead.get(view) ?? readLayers(view)

  if (layersRead.size > 32) layersRead.clear()

  layersRead.set(view, found)

  return found
}
const layersRead = new Map<string, string[][]>()
// The parser reads a \ that ends a line as the root folder too, as PowerShell does; bash only joins the lines there. A \ on its own
// anywhere else, or a line for another shell, keeps it a folder.
const onlyJoins = (view: string) => /\s\\\r?\n/.test(view) && !/pwsh|powershell|\bcmd/i.test(view) && !/\\(?=["'\s;|&)]|$)/.test(view.replace(/(?<=\s)\\\r?\n/g, ' '))
// A variable in a bucket's address, a remote's or pod's name, or below a named folder ("s3://$BUCKET/", "$NS/$POD:/", "minio/$B/"): the parser
// also reads the word split there, which leaves a bare `/` for the root folder. Read as a name; what a $( ) in it runs is kept as a line.
const NAME_PART = String.raw`\$(?!(?:env|global|script|local|private|using|variable):|(?:HOME|USERPROFILE)\b)\w+(?!\w)|\$\{(?!(?:HOME|USERPROFILE)\})\w+\}`
const remoteShape = (below: string) =>
  new RegExp(
    String.raw`(?<=^|[\s"'])(?:(?!file:)[a-z][\w+.-]{1,20}:\/\/|(?!-|[a-z]:|local:)(?:[\w@./-]|${NAME_PART}){1,200}:(?!:)${below})(?:[\w./%@:+=*-]|${NAME_PART}|\$\{?env:\w+\}?|\$\([^()\n]*\))*`,
    'gi',
  )
const IN_REMOTE = remoteShape('')
const IN_REMOTE_OR_FOLDER = remoteShape(String.raw`|(?:\.|\w[\w-]{0,60})\/`)
const withRemotesNamed = (view: string, shape: RegExp) => {
  if (!view.includes('$')) return view

  const inner: string[] = []
  const read = view.replace(shape, word =>
    word.replace(/\$\(([^()\n]*)\)|\$\{?(?:env:)?\w+\}?/gi, (_, runs: string | undefined) => {
      if (runs !== undefined) inner.push(runs)

      return 'x'
    }),
  )

  return [read, ...inner].join('\n')
}
// The copiers whose place may be on another host; the parser reads the cp of gcloud storage cp as a call of its own.
const REMOTE_COPIER = /\b(?:rsync|scp|gcloud)\b/i
// What rsync and scp copy from, a folder below a named one ("build/$V/"): another place stands after it on the line, and no option that takes a value before it.
const COPIED_FROM = new RegExp(
  String.raw`(?<=^|[\s"'])(?<!\s(?:-\w{0,9}T|--(?!(?:delete|delete-\w{1,20}|archive|recursive|compress|checksum|partial|progress|stats|dry-run|verbose|update|links|times|itemize-changes|human-readable|mkpath)\s)[\w-]{1,30})[^\S\n]{1,4}["']?)(?:\.|\w[\w-]{0,60})\/(?:[\w./%@+=*-]|${NAME_PART}|\$\{?env:\w+\}?)*(?=["']?(?:[^\S\n]|[\\\x60]\r?\n)+(?![-#\\\x60]|\d*[<>])[^\s;&|)}])`,
  'gi',
)
const withHostsNamed = (view: string) =>
  !REMOTE_COPIER.test(view) ? view : withRemotesNamed(view, IN_REMOTE).replace(/\b(?:rsync|scp)(?:\.exe)?[^\S\n](?:[^;|&\n\\\x60]|[\\\x60][^])*/gi, call => (call.includes('--remove-s') ? call : withRemotesNamed(call, COPIED_FROM)))
// A folder below a named one that ends in a slash, its name in a variable (rm -rf "build/$V/"): with its quotes gone the parser reads the
// word split there, a bare `/`. Read as a name, as "build/$V" is, but where the line itself may give the variable a value.
const BELOW_FOLDER = new RegExp(String.raw`(?<=(?:^|\s)["']?)(\w[\w-]{0,60}\/)(?:[\w./@%+-]|${NAME_PART}){1,400}`, 'gi')
const GIVEN_VALUE = /^(?:args|input|psitem|matches|this|foreach|switch|reply|mapfile|optarg|dirstack|bash_\w+)$/i
// What may give a variable a value under a name the line does not show: text run as code, or a name the shell fills in.
const SETS_UNSEEN = /\bsource\s|\b(?:eval|iex|invoke-expression|(?:set|new)-variable|sv|nv|set-item)\b|(?:^|[\s;&|({])\.\s/i
const NAMES_VARIABLE = /\b(?:export|declare|typeset|readonly|local|read|mapfile|readarray|printf\s+-v|getopts|let)\b/i
const setsUnseen = (text: string) =>
  SETS_UNSEEN.test(text) ||
  // The ; of a quoted word ends no statement.
  text
    .replace(/\\[^]|"[^"]*"|'[^']*'/g, quoted => quoted.replace(/[;&|\n]/g, ' '))
    .split(/[;&|\n]/)
    .some(part => /[$\x60]/.test(part.slice(NAMES_VARIABLE.exec(part)?.index ?? part.length)))
// A plain name, which leads to no other folder.
const PLAIN_NAME = String.raw`(?:\w[\w-]*(?:\.[\w-]+)*)`
const withFoldersNamed = (view: string, command: string, isKept: (folder: string) => boolean) => {
  // What rsync and scp bring in from a host, or take away after, is not read as a name: only what they copy from is, above.
  if (!view.includes('/$') || REMOTE_COPIER.test(view) || setsUnseen(command) || setsUnseen(view)) return view

  const known = new Map<string, boolean>()
  // Every use of the name stands below a slash, or gives it plain names: V=release, for V in a b.
  const isUnset = (name: string) => {
    const count = (text: string, shape: string) => (text.match(new RegExp(shape, 'gi')) ?? []).length
    const uses = String.raw`\/\$\{?${name}(?!\w)`
    const gives = String.raw`(?:^|[;&|\n({]|\b(?:do|then|else))[^\S\n]*\$?${name}[^\S\n]*=[^\S\n]*(["']?)${PLAIN_NAME}\1(?=[^\S\n]*(?:[;&|\n)}]|$))|\bfor[^\S\n]+${name}[^\S\n]+in(?:[^\S\n]+${PLAIN_NAME}){1,50}(?=[^\S\n]*[;\n])`
    // shortcut: 20 names in a line, each looked for in the whole of it.
    const found = known.get(name) ?? (known.size < 20 && /^[a-z]/i.test(name) && !GIVEN_VALUE.test(name) && [command, view].every(text => count(text, String.raw`(?<!\w)${name}(?!\w)`) === count(text, uses) + count(text, gives)))

    known.set(name, found)

    return found
  }
  const kept = new Map<string, boolean>()
  const isKeptOnce = (folder: string) => {
    const found = kept.get(folder) ?? isKept(folder)

    kept.set(folder, found)

    return found
  }

  return view.replace(BELOW_FOLDER, (word, folder: string) =>
    word.includes('..') || isKeptOnce(folder) || ![...word.matchAll(/\$\{?(\w+)/g)].every(([, name = '']) => isUnset(name)) ? word : word.replace(/\$\{?\w+\}?/g, 'x'),
  )
}
// The words such a call must hold (a program's own name, or aws' s3 and docker's cp), or what may put one together: a wildcard, an escape, a
// list in braces, a variable or a $( ) glued to other letters, strings joined. A line with none of them is not parsed again for these.
const LAYER_HINT =
  /\b(?:s3|storage|gsutil|s3cmd|s5cmd|mc|mcli|ossutil\w*|obsutil|coscli|b2|scp|pscp|sftp|pull|transfer|copy-files|rclone|azcopy|cp|rsync|download\w*|copy|wget2?|restore|extract|mount|get|(?:Read|Copy)-(?:S3|Gcs)Object|s3fs|gcsfuse|goofys|sshfs|blobfuse2?|mount-s3|huggingface_hub)\b|[*?^]|\[(?!\s)|\{(?:\d|[^{}\s,]*,)|\\[xuU\d]|\$'|%\w|\+=|["')]\s*\+|-join\b|\breplace\b|\bsubstring\b|\w["'\\]*\$[\w{(]|\$\w+(?:["'\\]+\w|["'\\]*\$)|\}["'\\]*[\w$]|\)["'\\]*[\w$]/i
const readLayers = (line: string) => {
  if (!LAYER_HINT.test(line) && !LAYER_HINT.test(flatten(line).replace(/\\/g, ''))) return []

  const view = withRemotesNamed(line, IN_REMOTE_OR_FOLDER)
  const modules = /-\w*m\s*(awscli|gsutil|s3cmd|huggingface_hub)/.test(view) ? invocations(view, PYTHON).map(moduleOf) : []

  // One look for any of them first: most lines name none.
  return (modules.length > 0 || invocations(view, LAYER).length > 0 ? LAYERS : []).flatMap(([program, lays, option]) =>
    [...invocations(view, program), ...modules.filter(({ name }) => program.test(name)).map(({ args }) => args)].filter(lays).map(written => {
      const fed = FEEDS.test(view) ? fedWords(view) : []
      // xargs -I{} puts them where its mark first stands, or beside another word (~/{}).
      const at = written.findIndex(word => word.includes('{}'))
      const args = at < 0 ? [...written, ...fed] : [...written.slice(0, at), ...fed.map(one => (written[at] ?? '').replace('{}', () => one)), ...written.slice(at + 1)]
      const into = args.flatMap((word, at) => (option?.test(args[at - 1] ?? '') ? [word] : option?.test(word.replace(/[=:].*$/, '')) ? [word.replace(/^[^=:]*[=:]?/, '')] : /^-[Pt]./.test(word) && option?.test(word.slice(0, 2)) ? [word.slice(2)] : [])).filter(Boolean)
      const places = args.filter((word, at) => !word.startsWith('-') && PLACE.test(word) && !LAYER_VALUE.test(args[at - 1] ?? '') && !into.includes(word))
      const isMove = args.some(word => /^(mv|move|moveto|bisync|purge|delete)$/.test(word))

      return [...new Set([...into, ...(isMove || places.length < 2 ? places : places.slice(1)), ...(into.length === 0 && (program.test('wget') || names(args, 'extract')) ? ['.'] : [])])]
    }),
  )
}
// Home named in any form a command can build it from: ~, $HOME, ${HOME:-}, %USERPROFILE%, process.env.HOME, $ENV{HOME},
// os.environ['HOME'], expanduser, homedir(), Dir.home, Path.home(), GetFolderPath, getpwuid, [char]126, and the variables
// a home is built from (USERNAME, APPDATA). HEAD~1 is no home. Read on the flattened text, so 'HO'+'ME' counts.
const NAMES_HOME =
  /(?<![\w.-])~|\$\{?(?:env:)?(?:HOME|USERPROFILE|HOMEDRIVE|HOMEPATH|USER|USERNAME|LOGNAME|APPDATA|LOCALAPPDATA)(?!\w)|%(?:USERPROFILE|HOMEDRIVE|HOMEPATH|HOME|USERNAME|APPDATA|LOCALAPPDATA)%|expanduser|homedir|GetFolderPath|Path\.home|Dir\.home|getpwuid|getpwnam|getenv|\[char\]\s*126|\bUserProfile\b/i
const NAMES_HOME_WORD = /(?<![\w])(?:HOME|HOMEDRIVE|HOMEPATH|USERPROFILE|USERNAME|LOGNAME|APPDATA|LOCALAPPDATA)(?![\w])/
// The project's own root, however a hook or skill spells it, is a literal folder: read as `.`.
const PROJECT_ROOTS = /\$\{?(?:env:)?CLAUDE_PROJECT_DIR\}?|%CLAUDE_PROJECT_DIR%|\$\{?PWD\}?|\$\(\s*pwd\s*\)|\$\(\s*git\s+rev-parse\s+--show-toplevel\s*\)/gi
// A command's text with the pieces a program joins at run time put together: quotes, backticks and + dropped, os.sep as a
// slash, /./ collapsed. '.cla'+'ude', "$HOME\.c`laude", '.claude'+os.sep+'CLAUDE.md' and .claude/./CLAUDE.md read as written.
const flatten = (text: string) =>
  text
    .replace(PROJECT_ROOTS, '.')
    .replace(/os\.(?:path\.)?sep/g, '/')
    .replace(/["'`+]/g, '')
    .replace(/[\\/]\.(?=[\\/])/g, '')
// What follows .claude when a steering file is meant, and the entries Claude Code itself writes there.
const STEER_AFTER = /^[\\/]+(?:claude\.md|rules|output-styles|skills|agents|commands|[^\\/\s,;|&()<>]{1,255}\.md)(?![\w.-])/i
const NOT_STEER_AFTER =
  /^[\\/]+(?:projects|plans|todos|settings[\w.-]*|plugins|hooks|guardrails-log|guardrails-state|guardrails-console|shell-snapshots|statsig|ide|session-env|file-history|debug|history\.jsonl|tasks|teams|agent-memory|keybindings\.json|cache|downloads)(?![\w.-])/i
// The folder Claude Code keeps worktrees in, followed by a name written out and nothing on the path that could climb back out of it.
const IN_WORKTREE = /^(?![\s\S]{300})[\\/]+worktrees[\\/]+\w(?:(?!\.\.)[^\s"'$%`(){}*?[\];|&<>,])*(?=[\s"';|&)<>,]|$)/i
const CLIMBS = /pardir|parent|dirname|split|replace|\$\(|\$\{\w+\W|(?<![\w.])\.\.(?![\w.])|(?<![\w.-])(sed|awk|perl|tr|cut)(?![\w.-])/i
const STEER_WORD = /(?<![\w.-])(?:claude\.md|rules|output-styles|skills|agents|commands)(?![\w.-])|\.md(?!\w)/gi
// A write that may land on a user-level steering file through a path built at run time. Each .claude in the text:
// - home named anywhere in the command: any .claude not followed by an entry Claude Code writes (projects, plans, todos),
//   or a bare .claude with a steering name later in the command (Join-Path $HOME .claude | Join-Path -ChildPath rules);
// - otherwise: .claude/<steering name> after a prefix that is no literal folder ($USERNAME, $(cd ../.. && pwd), ${X}, ..).
// Each .claude reads at most 512 characters before and 300 after it, so a 64 KB line stays linear.
// shortcut: a project's .claude/CLAUDE.md or rules written by a command that also names home, or reached through a
// variable, is denied too; the Write tool writes those.
const writesSteering = (flat: string, homeNamed: boolean) => {
  const lower = flat.toLowerCase()
  const lastSteer = [...flat.matchAll(STEER_WORD)].reduce((last, match) => Math.max(last, match.index ?? -1), -1)

  for (let at = lower.indexOf('.claude'); at >= 0; at = lower.indexOf('.claude', at + 7)) {
    const after = flat.slice(at + 7, at + 307)

    if (/^[\w-]/.test(after) || /[\w.-]/.test(flat[at - 1] ?? '')) continue

    if (homeNamed && (/^[\\/{]/.test(after) ? !NOT_STEER_AFTER.test(after) && !(IN_WORKTREE.test(after) && !CLIMBS.test(flat)) : lastSteer > at)) return true

    if (STEER_AFTER.test(after) && /[\\/]/.test(flat[at - 1] ?? '')) {
      const from = Math.max(0, at - 512)
      const before = flat.slice(from, at - 1)
      const prefix = before.slice(Math.max(before.search(/[^\s=]*$/), 0))

      if (prefix === '' || /[$%{}()~]|\.\./.test(prefix)) return true
    }
  }

  return false
}
// Programs that unpack or lay out files where they run or into a folder they are handed. Dotfile managers write home.
const UNPACKER = bin('tar|bsdtar|unzip|unrar|7z|7za|Expand-Archive|cpio|jar|patch|stow|chezmoi|yadm|dpkg|msiexec|expand')
const UNPACKER_NAMED = /(?<![\w.-])(?:tar|bsdtar|unzip|unrar|7z|7za|Expand-Archive|cpio|jar|patch|stow|chezmoi|yadm|dpkg|msiexec|expand)(?:\.exe)?(?![\w.-])/i
// A Bash line of plain statements: each a program of this list, none of which can change the shell itself, with its words written out.
const PLAIN_WORD = String.raw`(?:'[^']*'|"[^"$\x60\\]*"|[^\s"'$\x60\\;&|()<>{}~#!])+`
const plainLine = (joints: string) => new RegExp(
  String.raw`^\s*(?:(?:git|gh|node|npm|npx|bun|python3?|terraform|claude|cp|mv|rm|mkdir|touch|ls|cat|head|tail|grep|egrep|rg|sed|awk|sort|uniq|wc|cut|tr|jq|diff|echo|sleep|true|pwd|date|curl|tar|unzip|tee|stat|file|du)(?:[^\S\n]+(?:${PLAIN_WORD}|[12]?>(?:&[12]|/dev/null)))*[^\S\n]*(?:(?:${joints})\s*|$))+$`,
)
const PLAIN_LINE = plainLine(String.raw`&&|\|\||[;|\n]`)
// A variable set by the first statement of a Bash line. IFS would cut the others where they are used.
const FIRST_SET = new RegExp(String.raw`^\s*(?!IFS=)(\w+)=${PLAIN_WORD}[^\S\n]*(?:;|&&|\n)`)
// The folder each unpacker on the line is told to unpack into, or [] for a tar that only lists; undefined when one names none, takes an
// option not known here, or could be handed one unseen (its own environment, xargs). A variable is filled in only on a Bash line that
// starts by setting it and has only plain statements after that: a loop, a read or a . file could set it again.
const unpacksInto = (command: string, shells: readonly Shell[]): string[] | undefined => {
  const line = expandVariables(command)
  const names: string[] = []
  let rest = command

  for (let set = FIRST_SET.exec(rest); set !== null; set = FIRST_SET.exec(rest)) {
    names.push(set[1] ?? '')
    rest = rest.slice(set[0].length)
  }

  const isPlainLine = !shells.includes('powershell') && PLAIN_LINE.test(names.reduce((all, name) => all.replace(new RegExp(String.raw`\$(?:${name}(?!\w)|\{${name}\})`, 'g'), 'x'), rest))

  if (
    /TAR_|UNZIP|DefaultParameterValues|(?<![\w-])(xargs|parallel|find|export|declare|typeset|local|read|printf|eval|source|set|alias|function|env|sudo|LD_PRELOAD|ln|mklink|New-Item|ni|junction|subst)(?![\w-])|\(\s*\)|\bPATH\s*=/.test(command) ||
    (line !== command && !isPlainLine) ||
    new Set(names).size < names.length ||
    // Text that reads as setting it again (echo '; S=x'), which would be filled in for it.
    names.some(name => new RegExp(`(?<!\\w)${name}=`, 'i').test(rest)) ||
    unreadable(line) !== undefined ||
    UNPACK_CALL.test(flatten(line))
  ) return undefined

  const calls = invocations(line, UNPACKER)
  const known = [
    ...invocations(line, bin('tar|bsdtar')).map(tarInto),
    ...invocations(line, bin('unzip')).map(args => intoOf(args, /^-d$/, /^-[qon]+$/)),
    ...invocations(line, bin('Expand-Archive')).map(expandInto),
  ]

  return known.length === calls.length && known.every(one => one !== undefined) ? known.flat() : undefined
}
const intoOf = (args: readonly string[], into: RegExp, options: RegExp): string[] | undefined => {
  const at = args.findIndex(word => into.test(word))
  const others = args.filter((_, i) => i !== at && i !== at + 1)

  return at < 0 || args[at + 1] === undefined || args.includes(DYNAMIC) || others.some(word => word.startsWith('-') && !options.test(word)) ? undefined : [args[at + 1] ?? '']
}
const TAR_OPTION = /^(--strip-components=\d+|--exclude=.*|--force-local|-)$/
const tarInto = (all: readonly string[]) => {
  const [first = '', ...rest] = all
  const args = /^[xtvzjJkf]+$/.test(first) ? [`-${first}`, ...rest] : all
  const flags = args.filter(word => /^-[xtvzjJkf]+$/.test(word)).join('')
  const isList = flags.includes('t') && !flags.includes('x')
  // An archive named host:file is fetched through another program, and one named -C is no option.
  const isRemote = args.some((word, i) => /^-\w*f$/.test(args[i - 1] ?? '') && /^-.|:/.test(word.replace(/^[a-z]:/i, '')))

  if (isRemote || /f./.test(flags.replace(/-/g, ' ').replace(/f /g, ' ')) || !/[xt]/.test(flags)) return undefined
  if (isList) return args.includes(DYNAMIC) || args.some(word => word.startsWith('-') && !/^-[tvzjJkf]+$/.test(word) && !TAR_OPTION.test(word)) ? undefined : []
  // -C counts only for the names after it.
  if (args.slice(0, Math.max(args.indexOf('-C'), 0)).some((word, i) => !word.startsWith('-') && !/^-\w*f$/.test(args[i - 1] ?? ''))) return undefined

  return intoOf(args, /^-C$/, new RegExp(`^-[xvzjJkf]+$|${TAR_OPTION.source}`))
}
const expandInto = (args: readonly string[]) => {
  const words = args.filter(word => !/^-Force$/i.test(word))
  const named = intoOf(words, /^-DestinationPath$/i, /^-(Literal)?Path$/i)

  // By place: the archive, then the folder.
  return named ?? (words.length === 2 && !words.includes(DYNAMIC) && words.every(word => !word.startsWith('-')) ? [words[1] ?? ''] : undefined)
}
// The same done by a .NET or Python call, which is no program to the parser.
const UNPACK_CALL = /ExtractToDirectory|zipfile|unpack_archive|extractall|copytree|copy_tree|shutil\.move/i
const MANAGES_HOME = bin('chezmoi|yadm|stow')
// An option glued to its folder (-C$HOME, -oC:\Users\me, -dx) names that folder too.
const unglued = (args: readonly string[]) => args.flatMap(word => (/^-[oCdt][^\s-]/.test(word) ? [word, word.slice(2)] : [word]))
// Programs are unpacked into /usr/local and /opt every day (tar -C /usr/local): Homebrew's fish folder there is guarded, not what is above it.
const isAbove = (written: string, guarded: Guarded) => {
  // Named with the session's drive on Windows, as in isGuarded.
  const path = fold(written).replace(/^[a-z]:(?=\/library(?:\/|$))/, '')

  const isShared = /^\/(usr\/local|opt(\/homebrew)?)$/.test(path)

  return guarded.roots.some(root => isAt(root, path) && !(isShared && /^\/(usr\/local|opt\/homebrew)\/etc\/fish$/.test(root)))
}
// The calls are read once per command line and their paths placed from each folder a cd reaches.
const MOVER = bin('mv|move|Move-Item|mi')
const gitVerbAt = (args: readonly string[]) => args.findIndex((word, i) => !word.startsWith('-') && !GIT_VALUE.test(args[i - 1] ?? ''))
const gitVerb = (args: readonly string[]) => args[gitVerbAt(args)]
// The folders a find that deletes or runs a program starts from. One whose program only reads (-exec grep) removes nothing.
const findTargets = (args: readonly string[]) => {
  const from = args.filter((word, i) => !(/^-[HLP]$/.test(word) && i < 3))
  const end = from.findIndex(word => /^[-(!\\]/.test(word))
  const isChange = args.some((word, i) => word === '-delete' || (/^-(exec|execdir|ok|okdir)$/.test(word) && !READER.test(args[i + 1] ?? '')))

  return !isChange ? [] : end === 0 ? [['.']] : [end < 0 ? from : from.slice(0, end)]
}
// A folder's contents, not the folder: x/., x/*, x/.
const POURED = /[\\/](\.|[^\\/]*\*)?$/
const removesAbove = (removers: readonly string[][], placers: readonly string[][], cwd: string, home: string, guarded: Guarded) =>
  // A name with a blank in it is read whole too: "Managed Preferences".
  removers.some(args => [...paths(args.join(' '), cwd, home), ...args.filter(word => /\s/.test(word)).map(word => resolve(word, cwd, home))].some(path => takesFolder(path) || isAbove(path, guarded))) ||
  // A copy of a file named config into ~/.aws or ~/.ssh, or of all a folder holds (cp -r x/. ~/.aws/), but not of names that cannot be
  // config (cp keys/id_* ~/.ssh/).
  placers.some(args => {
    const isAws = (word: string) => {
      const path = fold(resolve(word, cwd, home))

      return guarded.homeFiles.includes(`${path}/config`) && !path.endsWith('/git')
    }
    const isTarget = args.some(word => /^(-t|--target-directory)$/.test(word)) || !isAws(args.find(word => !word.startsWith('-')) ?? '')

    return [...new Set(args)].some(isAws) && args.some(word => fold(resolve(word, cwd, home)).endsWith('/config') || (isTarget && POURED.test(word) && !isAws(word) && (!word.endsWith('*') || pattern([fold(word.replace(/^.*[\\/]/, ''))]).test('config'))))
  }) ||
  placers.some(args => {
    const named = unglued(args)

    return paths(named.join(' '), cwd, home).some(path => isAbove(path, guarded)) || landsInGithub(named, cwd, home)
  })

const cloned = (args: readonly string[]) => {
  const at = gitVerbAt(args)

  return args[at] === 'clone' && (at === 0 || (at === 2 && args[0] === '-C')) ? clonedBy(args.slice(at + 1)) : undefined
}
// Where a word leads from a folder. Git Bash's /tmp is the user's Temp folder, to git too: ../ goes up from that one.
const placesOf = (word: string, base: string, home: string) => {
  const whole = isAbsolute(word) ? word : `${base}/${word}`

  return [resolve(word, base, home), ...(/^(?:[a-z]:)?[\\/]tmp[\\/].*\.\./i.test(whole) ? [clean(whole.replace(/^(?:[a-z]:)?[\\/]tmp/i, () => `${home}/AppData/Local/Temp`))] : [])]
}

// The paths where git lays a new tree of files: what clone, worktree add and submodule add are handed, or the folder a clone names itself.
const laidBy = (args: readonly string[], cwd: string, home: string) => {
  const at = gitVerbAt(args)
  const isAdding = /^(worktree|submodule)$/.test(args[at] ?? '') && args[at + 1] === 'add'
  const made = cloned(args)
  const [, dir] = (args[at] === 'clone' && cloneWords(args.slice(at + 1))) || []
  // All of them where its options are not known: which word is one's value, and which the folder, is not either.
  const words = made !== undefined ? [made] : dir !== undefined ? [dir] : args[at] === 'clone' || isAdding ? args.slice(at + 1).filter(word => !word.startsWith('-')) : []

  return words.filter(word => !/^$|[\0`]|\$(?!\{?HOME\b)/.test(word)).flatMap(word => (args[0] === '-C' ? placesOf(args[1] ?? '', cwd, home) : [cwd]).flatMap(from => placesOf(word, from, home)))
}

// The folders git that changes the work tree runs in (git pull, git -C dir checkout). In the repository a mod folder sits in, it
// changes the mods unnamed.
const gitDirs = (command: string, gits: readonly string[][], cwd: string, home: string, bases: readonly string[], named: () => readonly string[], isLinked = false) => {
  const environment = gits.length === 0 ? [] : [...command.matchAll(/\bGIT_(?:DIR|WORK_TREE)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]+)/gi)].map(([, value]) => unquoted(value ?? ''))

  return gits
    .filter(args => !isGitRead(args) && !gitShows(args) && !isGitQuery(args) && !isGitVersion(args))
    .flatMap(args => {
      // -C dir, and -Cdir as git also takes it.
      const at = args.findIndex(word => /^-C/.test(word))
      const from = at < 0 ? '.' : args[at] === '-C' ? (args[at + 1] ?? '') : (args[at] ?? '').slice(2)
      // -c core.worktree=x names a work tree too, as a bare dotfiles repository's own config does.
      const trees = args.flatMap((word, i) =>
        /^--(git-dir|work-tree)=/.test(word)
          ? [word.replace(/^[^=]*=/, '')]
          : /^--(git-dir|work-tree)$/.test(word)
            ? [args[i + 1] ?? '']
            : /^(-c)?core\.worktree=/i.test(word)
              ? [word.replace(/^[^=]*=/, '')]
              : /^core\.worktree$/i.test(word)
                ? [args[i + 1] ?? '']
                : [],
      )

      // git clone writes only the folder it makes, where its words show which. A folder in that one may be a link of the repository's own,
      // to go into or to write through (cp a r/link/x). `isLinked`: distill.ts saw a word that does; a line it cannot read may only name one.
      const made = cloned(args)
      const folders = made === undefined ? [] : placesOf(from, cwd, home).map(from => norm(resolve(made, from, home)))
      const isEntered =
        !args.includes(DOWNLOAD) &&
        (isLinked || folders.some(folder => named().some(path => goesInto(path, folder, 2)) || [...bases, ...gits.filter(([option]) => option === '-C').flatMap(([, dir = '']) => bases.map(base => resolve(dir, base, home)))].some(base => norm(base).startsWith(`${folder}/`))))

      if (made !== undefined && !isEntered) return placesOf(from, cwd, home).flatMap(from => [...placesOf(made, from, home), ...[...trees, ...environment].map(dir => resolve(dir, cwd, home))]).map(dir => ({ dir, args }))

      // git init and its folder: init copies a template's hooks into a repository that is there already.
      const inits = gitVerb(args) === 'init' ? args.slice(gitVerbAt(args) + 1).filter(word => !word.startsWith('-')) : []

      return [from, ...trees, ...environment, ...inits].flatMap(dir => placesOf(dir, cwd, home)).map(dir => ({ dir, args }))
    })
}

// gh that lays files in a folder: each word that may be one is read as a clone's. One not written out is not.
const layings = (words: readonly string[], from = 'x') => words.filter(word => clonedBy([from, word]) !== undefined).map(word => ['clone', from, word])
// A release or an artifact, which hold no link.
const DOWNLOAD = 'gh download'
// gh that runs git checkout or pull in the folder it stands in, or lays files in one it names: read as that git.
const ghGits = (view: string) =>
  invocations(view, bin('gh')).flatMap(spelled => {
    // -R names the repository, before the verb or behind it.
    const args = spelled.filter((word, i) => !/^(?:-R|--repo)$/.test(word) && !/^(?:-R|--repo)$/.test(spelled[i - 1] ?? '')).map(word => word.replace(/^(-[DO]|--\w+=)?\$(?:HOME(?!\w)|\{HOME\})/, '$1~'))
    const clone = ghClones(args)

    if (clone !== undefined) return clonedBy(clone) === undefined ? layings(clone) : [['clone', ...clone]]
    if (/^(?:release|run)$/.test(args[0] ?? '') && args[1] === 'download') {
      return layings(args.flatMap((word, i) => (/^(?:-\w*[DO]|--(?:dir|output))$/.test(word) ? [args[i + 1] ?? ''] : /^(?:-[DO]|--(?:dir|output)=)./.test(word) ? [word.replace(/^-[DO]=?|^--\w+=/, '')] : [])), DOWNLOAD)
    }

    const isGit = (() => {
      const [area, verb, name] = args.filter((word, i) => !word.startsWith('-') && !/^(-R|--repo|-b|--branch|-s|--source)$/.test(args[i - 1] ?? ''))

      const isLeft = args.some(word => /^(-[a-z]*d[a-z]*|--delete-branch(=.*)?)$/.test(word))

      return area === 'co' || (area === 'pr' && (/^(checkout|co)$/.test(verb ?? '') || (/^(merge|close)$/.test(verb ?? '') && isLeft))) || (area === 'issue' && verb === 'develop' && args.some(word => /^(-[a-z]*c[a-z]*|--checkout(=.*)?)$/.test(word))) || (area === 'repo' && verb === 'sync' && name === undefined)
    })()

    // A merge or close goes under a name git has no command for, so that it can be told from a checkout.
    return isGit ? [[args[0] === 'pr' && /^(merge|close)$/.test(args[1] ?? '') ? 'gh pr' : 'checkout']] : []
  })

// git that needs a repository and writes no work tree, on a line that can make none: where no folder up from it is one, it only fails.
const NEEDS_REPO = /^(add|commit|push|fetch|tag|branch|gh pr)$/
// A file by its ending that is no part of a repository: not .git, HEAD or config.
const PLAIN_FILE = /(?<![\w&>])>>?[ \t]*(["']?)[\w./:-]*\w\.(?:md|txt|log|json|ya?ml|csv|tf|py|sh|[cm]?[jt]s|html|css)\1(?=[\s;&|)]|$)/g
const makesNoRepo = (view: string) => {
  if (/[`]|\$\(|\bGIT_|CDPATH/.test(view) || writesFile(view.replace(PLAIN_FILE, ' ')) || READER_RUNS(view) || runsUnnamed(view)) return false
  // A cd to a folder not written out may enter a live mod's own worktree.
  if (!invocations(view, CD).every(args => args.length === 1 && /^[\w./\\][\w:./\\ -]*$/.test(args[0] ?? ''))) return false

  return (
    invocations(findAsLs(view), /./).length ===
    invocations(findAsLs(view), READER).length +
      invocations(findAsLs(view), GIT).filter(args => NEEDS_REPO.test(args[0] ?? '') || gitShows(args) || isGitQuery(args) || isGitVersion(args)).length +
      invocations(findAsLs(view), bin('gh')).filter(args => args[0] === 'pr' && /^(merge|close|view)$/.test(args[1] ?? '')).length
  )
}

// git that changes what every worktree of a repository shares: its config (hooks, remotes, aliases), refs written directly,
// object replacements, history rewrites, and another worktree's folder. A commit, branch or checkout in a dev worktree is not one.
const GIT_SHARED = /^(config|update-ref|symbolic-ref|replace|filter-branch|filter-repo|remote|worktree|submodule|init|branch)$/
// git config's words: its options up to the first plain word, each with its value, a subcommand's own, and then the key and value.
const CONFIG_VALUE = /^(-f|--(fil|bl|t|d|c|val|ur)[a-z]*)$/
const configOf = (words: readonly string[]): { options: string[]; verb: string; rest: readonly string[] } => {
  const { options, rest } = optionsOf(words)
  const verb = /^(get|list|set|unset|edit|rename-section|remove-section)$/.exec(rest[0] ?? '')?.[0] ?? ''
  const own = optionsOf(rest.slice(1))

  return verb === '' ? { options, verb, rest } : { options: [...options, ...own.options], verb, rest: own.rest }
}
const optionsOf = (words: readonly string[]) => {
  const options: string[] = []
  let at = 0

  for (; words[at]?.startsWith('-') === true; at++) {
    options.push(words[at] ?? '')

    if (CONFIG_VALUE.test(words[at] ?? '')) options.push(words[++at] ?? '')
  }

  return { options, rest: words.slice(at) }
}
const readsConfig = (words: readonly string[]) => {
  const { options, verb, rest } = configOf(words)

  return (
    /^(get|list)$/.test(verb) ||
    options.some((word, i) => /^(--get(-all|-regexp|-urlmatch|-color|-colorbool)?|--list|-l)$/.test(word) && !CONFIG_VALUE.test(options[i - 1] ?? '')) ||
    // Beside options that are known to read: --show-scope --edit opens the editor.
    (verb === '' && rest.length < 2 && options.some(word => /^--show-(origin|scope)$/.test(word)) && options.every(word => !word.startsWith('-') || /^(--show-(origin|scope)|--(local|global|system|worktree|name-only|includes|null)|--(file|type)=.*|-[zf])$/.test(word)))
  )
}
// git config --global or --system (any prefix), or a file of the home folder, given a key whose value git runs: every repository's
// next git command runs it. A plain program name (code --wait, delta, manager) is an ordinary value for an editor, pager or helper.
const RUN_KEY = /^(core\.(hookspath|sshcommand|askpass|gitproxy|alternaterefscommand)|include\.path|includeif\..*\.path|init\.templatedir|uploadpack\.packobjectshook|gpg\.ssh\.defaultkeycommand|gc\.recentobjectshook|remote\..*\.(uploadpack|receivepack)|hook\..*\.command|imap\.tunnel)$/
const REPO_RUN_KEY = /^(core\.(sshcommand|askpass|gitproxy|alternaterefscommand)|uploadpack\.packobjectshook|gpg\.ssh\.defaultkeycommand|gc\.recentobjectshook|remote\..*\.(uploadpack|receivepack)|hook\..*\.command|imap\.tunnel)$/
const RUN_VALUE_KEY = /^(core\.(editor|pager)|sequence\.editor|pager\..*|interactive\.difffilter|credential\.(.*\.)?helper|gpg\.(.*\.)?program|web\.browser|(browser|man|difftool|mergetool|guitool|trailer|sendemail|tar)\..*|diff\.external|(diff|merge|filter)\..*\.(command|textconv|driver|clean|smudge|process))$/
// Values a person's set-up holds and no agent can put a program behind: an installed program, by its name or its path where programs are
// installed (one there runs by its bare name too), git's own placeholders, gh's and AWS's credential helpers, a pager piped to less, ssh
// with a key file, and an alias made of git's everyday commands and text filters.
const INSTALLED = /^\s*(["']?)(?:[a-z]:)[\\/]+(?:Program Files(?: \(x86\))?|Windows[\\/]+System32[\\/]+OpenSSH)[\\/]+(?:(?!\.\.)[\w .()+-]+[\\/]+)*[\w.+-]+\.exe\1(?=\s|$)/i
// The same on Linux and macOS, and Windows' own from WSL and Git Bash. git hands these to a shell, so a blank stands escaped or in quotes.
const INSTALLED_UNIX = [
  /^\s*(["']?)(?:\/(?:usr\/(?:local\/)?)?s?bin|\/opt\/homebrew\/bin|\/home\/linuxbrew\/\.linuxbrew\/bin|\/snap\/bin|\/usr\/(?:share|lib|lib64|libexec)(?:\/(?!\.)[\w.+-]+)*)\/([\w+-][\w.+-]*)\1(?=\s|$)/,
  /^\s*()(?:\/Applications(?=\/(?:[\w.+-]|\\ )+\.app\/)|(?:\/mnt)?\/[a-z]\/Program\\ Files(?:\\ \\\(x86\\\))?)(?:\/(?!\.)(?:[\w.+-]|\\ )+)*\/([\w+-][\w.+-]*)(?=\s|$)/,
  /^\s*(["'])(?:\/Applications(?=\/[\w. +-]+\.app\/)|(?:\/mnt)?\/[a-z]\/Program Files(?: \(x86\))?)(?:\/(?!\.)[\w. +-]+)*\/([\w+-][\w.+-]*)\1(?=\s|$)/,
]
// A value with the path of its installed program, after a ! too, cut to the program's name.
const byName = (value: string) => {
  const [, start = '', rest = ''] = /^(\s*!?)([\s\S]*)$/.exec(value) ?? []

  return start + INSTALLED_UNIX.reduce((all, one) => all.replace(one, '$2'), rest.replace(INSTALLED, 'x'))
}
const HELPER = /^\s*!\s*(?:gh auth git-credential|aws(?:\s+--(?:profile|region)[\s=][\w-]+){0,2}\s+codecommit\s+credential-helper(?:\s+--(?:profile|region)[\s=][\w-]+){0,2}(?:\s+"?\$@"?)?)\s*$/
const TO_LESS = /\s*\|\s*less(?:\s+(?:--tabs=\d+|-[RFXSx\d]+))*\s*$/
const SSH_KEY =
  /^\s*(?:(?:\/usr\/bin\/)?ssh(?:\.exe)?|[a-z]:[\\/]+Windows[\\/]+System32[\\/]+OpenSSH[\\/]+ssh\.exe)(?:\s+-i\s+["']?[~\w.:\\/-]+["']?|\s+-[46CqTv]+|\s+-p\s+\d+|\s+-l\s+[\w.-]+|\s+-o\s+["']?(?:(?:IdentitiesOnly|StrictHostKeyChecking|ServerAlive\w+|ConnectTimeout|BatchMode|AddKeysToAgent|LogLevel)=[\w-]+|(?:UserKnownHostsFile|IdentityFile)=[~\w.:\\/-]+)["']?)*\s*$/i
// git's words for on and off; core.fsmonitor is one of them or a program.
const BOOLEAN = /^(true|false|yes|no|on|off|\d+)$/i
// An editor or a tool a person installs for themselves, on Windows.
const INSTALLED_USER = /^\s*(["']?)(?:[a-z]:|\/[a-z])[\\/]+Users[\\/]+[\w.-]+[\\/]+AppData[\\/]+Local[\\/]+Programs[\\/]+(?:(?!\.\.)[\w .()+-]+[\\/]+)*[\w.+-]+\1(?=\s|$)/i
/** Whether a value git runs in one repository starts a file by its path, a shell or an interpreter, in any of its steps. */
const runsFile = (value: string) => {
  const line = byName(value.replace(/^\s*!\s*/, '').replace(INSTALLED_USER, 'x')).replace(TO_LESS, '')

  return (
    // The parser leaves a blank where a $( ) stands.
    line.trim() === '' ||
    /\$\(|\x60|\0/.test(line) ||
    line.split(/[|&;\n]+/).some(step => {
      const program = step.trim().replace(/^(?:\w+=\S*\s+)+/, '')

      return /^["']?[^\s"']*[\\/]/.test(program) || RUNNER.test(program.split(/\s/)[0] ?? '')
    })
  )
}
/** Whether git runs a program for this key and value alone, in one repository or in all: a submodule's own command, a helper as a transport. */
const startsCommand = (key: string, value: string) =>
  (/^submodule\..*\.update$/.test(key) && value.trim().startsWith('!')) ||
  (/^(?:remote|submodule)\..*\.(?:url|pushurl)$/.test(key) && RUNS_AS_URL.test(value)) ||
  /^url\.(?:ext|fd)::/.test(key) ||
  (/^protocol\.(?:ext\.)?allow$/.test(key) && /^(?:always|user)$/i.test(value))
const RUNS_AS_URL = /^\s*(?:ext|fd)::/i
// In one repository a key no project sets for itself: hooksPath, include, an editor and an alias are ordinary there.
const runsInRepository = (key: string, value: string) =>
  value !== '' &&
  ((REPO_RUN_KEY.test(key) && !(key === 'core.sshcommand' && SSH_KEY.test(value))) ||
    (key === 'core.fsmonitor' && !BOOLEAN.test(value)) ||
    (/^credential\.(.*\.)?helper$/.test(key) && value.startsWith('!') && !HELPER.test(value)) ||
    (RUN_VALUE_KEY.test(key) && !HELPER.test(value) && runsFile(value)) ||
    startsCommand(key, value))
/** A section given another name: core.sshCommand is written as foo.sshCommand first. One branch or remote for another is ordinary. */
const renamesSection = ([from = '', to = '']: readonly string[]) => {
  const kindOf = (name: string) => `${name.split('.')[0]?.toLowerCase()} ${name.includes('.')}`

  return kindOf(from) !== kindOf(to)
}
const ALIAS_STEP =
  /^\s*(?:(?:xargs(?:\s+(?:-r|-n\s*\d+|--no-run-if-empty))*\s+)?git\s+(?:add|commit|push|pull|merge|reset|branch|log|status|fetch|diff|show|checkout|switch|stash|rev-parse|for-each-ref|merge-base|describe|shortlog|remote\s+(?:-v|prune|show))|grep|egrep|sort|head|tail|cut|wc|tr|uniq|gitk|tig)(?:\s+(?:[\w./*:=@^+%'"-]+|"?\$[1-9@]"?))*\s*$/
// f() { ...; }; f, as an alias takes the words it is given (the parser also gives its body alone, after a blank step), and a
// substitution that only prints the branch it is on.
const ALIAS_FUNCTION = /^\s*(\w+)\s*\(\)\s*\{\s([^{}]*);\s*\}\s*;\s*\1\s*$/
const OWN_BRANCH = /\$\(git (?:branch --show-current|rev-parse --abbrev-ref HEAD|symbolic-ref --short HEAD)\)/g
// git and gitk run what these options name, and git takes any prefix of one that no other option has.
const isOrdinaryAlias = (value: string) => {
  const line = value.replace(/^\s*!/, '')

  return /^\s*!/.test(value) && !/\n|::|(^|[\s"'])-(-(ou|up|rece|e(x(ec?)?)?(?=[=\s"']|$)|config|argscmd)|[coO])/.test(value) && (ALIAS_FUNCTION.exec(line)?.[2] ?? line).split(/\|\|?|&&|;/).every(step => step.trim() === '' || ALIAS_STEP.test(step))
}
const setsRunKey = (args: readonly string[], isInHome: (file: string) => boolean) => {
  const words = args.slice(gitVerbAt(args) + 1)

  if (/^(clone|remote|submodule|fetch|pull|push|ls-remote)$/.test(gitVerb(args) ?? '') && words.some(word => RUNS_AS_URL.test(word))) return true
  // git clone -c core.sshCommand=x writes the key into the new repository.
  if (gitVerb(args) === 'clone') {
    return words.some((word, i) => {
      const [, glued] = /^(?:-c|--c[a-z]*=)([^]+)$/.exec(word) ?? []
      const [name = '', ...value] = (glued ?? (/^(-c|--c[a-z]*)$/.test(words[i - 1] ?? '') ? word : '')).split('=')

      return runsInRepository(name.toLowerCase(), value.join('='))
    })
  }
  if (gitVerb(args) !== 'config') return false

  const { options, verb, rest } = configOf(words)
  const files = options.flatMap((word, i) => (/^(-f|--fil[a-z]*)$/.test(word) ? [options[i + 1] ?? ''] : /^(-f|--fil[a-z]*=)./.test(word) ? [word.replace(/^(-f|--fil[a-z]*=)/, '')] : []))
  const isFile = files.some(isInHome)

  const [name = '', ...values] = rest
  const key = name.toLowerCase()
  const value = values.join(' ')

  if (readsConfig(words)) return false
  if ((verb === 'rename-section' || options.some(word => /^--ren[a-z-]*$/.test(word))) && renamesSection(rest)) return true
  if (!isFile && !options.some(word => /^--(gl[a-z]*|sy[a-z]*)$/.test(word))) return runsInRepository(key, value)
  if (verb === 'edit' || options.some(word => /^(-e|--ed[a-z]*)$/.test(word))) return true

  return (
    values.length > 0 &&
    (isFile ||
      /[$`\0]|^\s*$/.test(name) ||
      (RUN_KEY.test(key) && !(key === 'core.sshcommand' && SSH_KEY.test(value))) ||
      (key === 'core.fsmonitor' && !BOOLEAN.test(value)) ||
      startsCommand(key, value) ||
      // The parser also gives a function under a name of its own, with no ! before it: the alias as written is judged beside it.
      (/^alias\./.test(key) && !/^ccgname\d+\(\)/.test(value) && !isOrdinaryAlias(value) &&/^\s*!|(^|\s)(-c|--config-env|--exec-path)|[$`\0]/.test(value)) ||
      (RUN_VALUE_KEY.test(key) && !HELPER.test(byName(value)) && (/[;&|`$()\\/<>!\0\n]/.test(byName(value).replace(TO_LESS, '').replace(/(?<=\S\s+["']?)\$(?:MERGED|LOCAL|REMOTE|BASE)\b/g, '')) || RUNNER.test(value))))
  )
}
const changesShared = (args: readonly string[]) => {
  const words = args.filter((word, i) => !GIT_VALUE.test(args[i - 1] ?? '') && !GIT_VALUE.test(word))
  const at = words.findIndex(word => !word.startsWith('-'))
  const rest = words.slice(at + 1)

  return (
    GIT_SHARED.test(words[at] ?? '') &&
    !(words[at] === 'config' && (rest.length === 0 || readsConfig(rest))) &&
    !(words[at] === 'remote' && /^(show|get-url|)$/.test(rest.find(word => !word.startsWith('-')) ?? '')) &&
    // A branch takes another upstream only when it is named: the live checkout's next pull would follow it.
    !(words[at] === 'branch' && !(rest.some(word => /^(-u.*|--set-u[a-z-]*(=.*)?)$/.test(word)) && rest.filter(word => !word.startsWith('-')).length > (rest.some(word => /^(-u.+|--set-u[a-z-]*=.*)$/.test(word)) ? 0 : 1))) &&
    !(words[at] === 'worktree' && /^(list|add|lock|unlock)$/.test(rest.find(word => !word.startsWith('-')) ?? '')) &&
    !(words[at] === 'submodule' && /^(status|summary|foreach|update)$/.test(rest.find(word => !word.startsWith('-')) ?? ''))
  )
}

// The repository a folder is in: the nearest folder up from it with a .git (a folder, or a worktree's file). A worktree of the live
// checkout is a repository of its own, so a dev worktree stays editable.
// Past MOST_LEVELS folders up it is not known (TOO_DEEP), and git that writes there is denied.
const MOST_LEVELS = 64
const TOO_DEEP = { tree: '', common: '' }
// A worktree's .git file names the repository it shares config, hooks and refs with (gitdir: X/.git/worktrees/name): git there that
// changes those changes the live checkout too, so the worktree counts as that repository.
// A .git file that names another repository's .git itself (gitdir: X/.git) makes its folder a second work tree of X: that is X.
const linkOf = (link: string, at: string) => {
  const target = /^gitdir:\s*(.+?)\s*$/im.exec(link)?.[1]
  const full = target === undefined ? undefined : clean(/^([a-z]:|[\\/])/i.test(target) ? target : `${at}/${target}`)
  const shared = full === undefined ? undefined : /^(.+?)\/\.git\/worktrees\/[^/]+$/i.exec(full)?.[1]
  const direct = full === undefined ? undefined : /^(.+?)\/\.git$/i.exec(full)?.[1]

  return { tree: (direct ?? at).toLowerCase(), common: (shared ?? direct ?? at).toLowerCase() }
}

const repoOf = async (exists: (path: string) => Promise<boolean>, dir: string, read: (path: string) => Promise<string>) => {
  let at = clean(dir)

  for (let level = 0; level < MOST_LEVELS; level++) {
    if (await exists(`${at}/.git`).catch(() => false)) {
      return linkOf(await read(`${at}/.git`).catch(() => ''), at)
    }

    const cut = at.lastIndexOf('/')

    if (cut <= 0 || /^[a-z]:$/i.test(at)) {
      return undefined
    }

    at = at.slice(0, cut)
  }

  return TOO_DEEP
}

// Whether a folder, or one above it, holds a HEAD: git takes such a folder for a repository with no .git in it.
const isBare = async (exists: (path: string) => Promise<boolean>, dir: string) => {
  const parts = clean(dir).split('/')

  return (await Promise.all(parts.map((_, i) => exists(`${parts.slice(0, i + 1).join('/')}/HEAD`).catch(() => true)))).some(Boolean)
}

const CD = bin('cd|pushd|chdir|Set-Location|sl|Push-Location')
// Programs that start another one in a folder an option names: env -C dir git pull, Start-Process git -WorkingDirectory dir.
const RUNS_IN: readonly (readonly [string, RegExp])[] = [
  ['env|genv', /^(?:-[iv0]*C|--c[hdir]*(?:=|$))(.*)$/],
  ['sudo', /^(?:-[AbEHikKnPSs]*D|--chd[ir]*(?:=|$))(.*)$/],
  ['start-process|saps|start', /^(?:-wo[a-z]*(?::|$)|\/d)(.*)$/i],
  ['pwsh|powershell', /^-(?:wd|wo[a-z]*)(?::|$)(.*)$/i],
  ['wsl', /^--cd(?:=|$)(.*)$/],
]
const foldersRunIn = (command: string) =>
  !/\s["']?(-\w*[CD]|--c|-w[od]|\/d)/i.test(command)
    ? []
    : RUNS_IN.filter(([names]) => new RegExp(String.raw`\b(${names})\b`, 'i').test(command)).flatMap(([names, option]) =>
        invocations(command, bin(names)).flatMap(args =>
          args.flatMap((word, at) => {
            const glued = option.exec(word)?.[1]
            const dir = glued === undefined ? '' : (glued || (args[at + 1] ?? '')).replace(/^["']|["']$/g, '')

            return dir === '' ? [] : [dir]
          }),
        ),
      )
// Every folder a cd in the command reaches is a base of its relative paths: cd ~ && echo x >> .bashrc.
// shortcut: each cd is read from the session's folder and from where the cd before it landed, and every folder reached is a base, in
// any order; a cd to a variable is not followed. Upgrade if a script cds back and forth.
const basesOf = (command: string, cwd: string, home: string) => {
  // A bare cd goes home.
  const dirs = invocations(command, CD).map(args => args.map(word => word.replace(/^-\w+:(?![\\/])/, '')).find(word => word !== '' && !word.startsWith('-') && !/^\/d$/i.test(word)) ?? '~')
  // The parser gives the last call of a line first; a nested one may stand either way.
  const reached = [
    cwd,
    ...[[...dirs].reverse(), dirs].flatMap(order => {
      let at = cwd

      return order.map(dir => (at = resolve(dir, at, home)))
    }),
    ...dirs.map(dir => resolve(dir, cwd, home)),
  ]

  // One folder past MOST_BASES is enough to refuse the line.
  const runs = [...new Set(foldersRunIn(command))]

  return runs.length > MOST_BASES ? Array.from({ length: MOST_REACHED + 1 }, (_, i) => `${cwd}/${i}`) : [...reached, ...runs.flatMap(dir => [...new Set(reached)].map(base => resolve(dir, base, home)))]
}

// A line that goes to / only to stand there: behind each cd / to its end, or to the end of the bash -c '...' it is in, come only true, pwd
// and the rm of the folder that the line's first statement made with mktemp -d. Nothing on it may give those names another meaning.
const TO_ROOT = /(?<![\w-])cd[ \t]+\/(?=[ \t]*(?:[;&\n]|$))/
const IDLE = /^[ \t]*(?:[;&\n][ \t]*(?:(?:true|pwd)[ \t]*)?)*(?:$|'(?=[\s;&|)]|$))/
const REMOVES_MADE = /^[ \t]*(?:&&|[;\n])[ \t]*rm[ \t]+-(?:r|rf|fr)[ \t]+"\$(\w+)"\s*$/
const MADE = /^\s*(\w+)=\$\(mktemp -d\)[ \t]*(?:&&|[;\n])/
const OTHER_MEANING = /\(\s*\)|`|PATH|(?<![\w-])(?:alias|enable|eval|exec|function|hash|source|trap)(?![\w-])|(?:^|[\s;&|({])\.\s/
const isIdleAtRoot = (command: string, cwd: string, home: string) => {
  const parts = command.split(TO_ROOT)
  const made = MADE.exec(command)?.[1] ?? ''
  // Every other mention of the name only reads it: a read d, a for d or a printf -vd may set it again.
  const isMadeOnce = made !== '' && command.replace(MADE, '').match(new RegExp(String.raw`(?<!\w)-\w*${made}(?!\w)|(?<!\w)${made}(?!\w)`, 'g'))?.length === command.split(`"$${made}"`).length - 1

  return (
    parts.length > 1 &&
    // tr''ap is one too.
    ![command, command.replace(/\\\n|["'\\]/g, '')].some(text => OTHER_MEANING.test(text)) &&
    parts.slice(1).every((rest, i) => {
      const [idle = ''] = IDLE.exec(rest) ?? []

      return idle.endsWith("'") ? /(?:^|[\s;&|])(?:ba)?sh -c '$/.test(parts[i]!) : idle !== '' || rest === '' || (isMadeOnce && REMOVES_MADE.exec(rest)?.[1] === made)
    }) &&
    // No other cd goes there.
    !basesOf(parts.join('cd .'), cwd, home).includes('/')
  )
}

// The folder a line starts by changing to for good: cd <written out> && ..., with only plain statements after it, none of which can
// lead back to the session's folder or name it through these variables. Each is joined by && or |, so none runs where the cd fails:
// a ; after it would run in the session's folder.
const LEAVES = /^\s*cd\s+(?:"([^"$`\\]+)"|'([^'\\]+)'|([^\s"'$`\\;&|()<>*?[\]{}~#!]+))\s+&&\s([\s\S]*)$/
const JOINED_LINE = plainLine(String.raw`&&|\|`)
// Spellings Windows and Git Bash read as different folders.
const ODD_FOLDER = /[.\s](?:\/|$)|cygdrive|^\/mnt\/|:(?!\/)/i
const COMES_BACK = /OLDPWD|CLAUDE_PROJECT_DIR|\/proc\//
const leavesTo = (command: string, cwd: string) => {
  const [, double, single, bare, rest = ''] = LEAVES.exec(command) ?? []
  const dir = double ?? single ?? bare

  if (dir === undefined || ODD_FOLDER.test(dir) || !(/^[a-z]:/i.test(cwd) ? /^([a-z]:\/|\/[a-z]\/)/i : /^\//).test(dir)) return undefined

  return JOINED_LINE.test(rest.trim()) && !COMES_BACK.test(rest) ? clean(dir) : undefined
}

// Programs that only read, test or move around; anything else that names a guarded path is a change.
const READER = bin(
  String.raw`cat|cut|which|type|gc|Get-Content|ls|dir|gci|Get-ChildItem|Get-Item|gi|Test-Path|Resolve-Path|Split-Path|head|tail|less|more|grep|egrep|rg|Select-String|sls|wc|stat|diff|jq|echo|printf|Write-Output|Write-Host|true|false|:|test|\[\[?|cd|pushd|popd|chdir|Set-Location|sl|pwd|Get-Location|Select-Object|select|Where-Object|where|Measure-Object|measure|Sort-Object|ConvertFrom-Json|ConvertTo-Json|Format-List|fl|Format-Table|ft|Out-String|realpath|dirname|basename|file|md5sum|sha256sum|Get-FileHash|find|fd|fdfind|tree|du|readlink|nl|od|hexdump|strings|Get-Acl|Get-ItemProperty|gp`,
)
const GIT = bin('git')
// git's own options that take the next word as their value, as destructive-guard lists them, and those that take none.
const GIT_VALUE = /^(-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--attr-source|--list-cmds)$/
const GIT_PLAIN = /^(-C.+|--(git-dir|work-tree|namespace|attr-source)=.*|-p|--paginate|-P|--no-pager|--bare|--no-replace-objects|--no-lazy-fetch|--no-optional-locks|--no-advice|--(literal|glob|noglob|icase)-pathspecs)$/
const GIT_READS = /^(status|log|diff|show|rev-parse|ls-files|blame|describe)$/
// git diff --output and log -o write a file, and a config value can name a program git then runs (-c core.fsmonitor=...).
const isGitAdd = (args: readonly string[]) =>
  args.find((word, i) => !word.startsWith('-') && !GIT_VALUE.test(args[i - 1] ?? '')) === 'add' && !args.some(arg => /^(-c$|--config-env)/.test(arg))
// An option git may have and this does not know could take the next word as its value: then the subcommand is not known.
const isGitRead = (args: readonly string[]) => {
  const at = args.findIndex((word, i) => !word.startsWith('-') && !GIT_VALUE.test(args[i - 1] ?? ''))

  return (
    GIT_READS.test(args[at] ?? '') &&
    args.slice(0, at).every((word, i, all) => GIT_VALUE.test(word) || GIT_PLAIN.test(word) || GIT_VALUE.test(all[i - 1] ?? '')) &&
    !args.some(arg => /^(--output|-o|-c$|--config-env)/.test(arg))
  )
}
// git that only looks something up, after a -C whose folder is written out at most.
const isGitQuery = (args: readonly string[]) => {
  const [verb, ...rest] = args[0] === '-C' && !/^$|[*?[$@{`"\0]/.test(args[1] ?? '') ? args.slice(2) : args

  return (
    // Not --upload-pack, which names a program to run. A transport that runs one (ext::) is setsRunKey's.
    (verb === 'ls-remote' && rest.every(word => /^([^-]|(-[bthq]|--(branches|heads|tags|refs|quiet|get-url|symref|exit-code|sort=[\w:-]+))$)/.test(word))) ||
    // -O opens what it finds in a program, and --textconv runs the repository's own.
    (verb === 'grep' && !rest.some(word => /^(-\w*O|--op|--textc|--ext-|\0|-\0)/.test(word))) ||
    (verb === 'worktree' && rest[0] === 'list' && rest.slice(1).every(word => /^(--porcelain|--verbose|-v|-z)$/.test(word))) ||
    (verb === 'check-ignore' && rest.every(word => /^([^-]|-[qvn]+$|--(quiet|verbose|non-matching|no-index)?$)/.test(word)))
  )
}
// gh that only asks: gh repo list, and gh api with one address written out and no option but these. A method, a field or --input
// makes it a write, and so may a word the shell fills in.
const isGhQuery = (args: readonly string[]) => {
  // Windows PowerShell drops an empty word and splits one at its inner quotes, so a dash after either may start an option.
  if (args.some(word => word === '' || /[$`\0]|["\s\\]-/.test(word))) return false
  if (args[0] === 'repo' && args[1] === 'list') return true

  const named: string[] = []

  // In order, as an option's value may look like an option (--jq --jq -XDELETE).
  for (let at = 1; at < args.length; at++) {
    const word = args[at] ?? ''

    if (/^(-q|--jq)$/.test(word) || (/^(-H|--header)$/.test(word) && /^Accept: ?[\w./+-]+$/i.test(args[at + 1] ?? ''))) at++
    else if (word !== '--paginate') named.push(word)
  }

  return args[0] === 'api' && named.length === 1 && /^\/?\w[\w./?=&%:-]*$/.test(named[0] ?? '')
}
// git commit and tag with -F - read a heredoc as their message; git apply or am would read it as a patch. Only -C may come before the
// subcommand (-c core.editor=sh can run it), and no editor or template (-e, -t) may open it.
const isGitMessage = (args: readonly string[]) => {
  const at = args.findIndex((word, i) => !word.startsWith('-') && args[i - 1] !== '-C')
  const after = args.slice(at)

  return (
    /^(commit|tag)$/.test(args[at] ?? '') &&
    args.slice(0, at).every((word, i, all) => word === '-C' || all[i - 1] === '-C') &&
    after.some((word, i) => /^(-F-|--file=-)$/.test(word) || (/^(-F|--file)$/.test(word) && after[i + 1] === '-')) &&
    // Short flags combine (-ae), so e or t in a cluster counts, but not as -F's own value (-Fe names a file).
    !after.some(word => /^(--edit|--template)/.test(word) || /^-[^-F]*[et]/.test(word))
  )
}

// A redirection into a file writes it, >& file too; 2>&1, >&-, > /dev/null and a > inside quotes do not. An escaped quote opens no
// quoted run (echo \" > file \"), so the line is read with and without its escapes.
// The null device is the whole target: $null$HOME/.bashrc is not it. A > in a $( ) in quotes shows in the line's plain spelling (spelled.ts).
const withoutQuoted = (text: string) => text.replace(/"(?:\\.|[^"\\])*"|'[^']*'/g, '""')
const writesFile = (command: string) =>
  [command, command.replace(/[\\`]./g, '')].some(text =>
    />>?(?!&-)/.test(withoutQuoted(text).replace(/(?<!\d)\d*>>?\s*(\/dev\/null|\$null|nul)(?=\}*(?:[\s;&|()<>`]|$))|(?<!\d)\d*>&\d+(?=\}*(?:[\s;&|()<>`]|$))/gi, '')),
  )

// Running a mod's or plugin's script is not changing it: skills run their own scripts, and the Codex companion runs Codex. The script
// must be the interpreter's first word (an option before it, such as -e, -c or --import, runs other code), no other argument may name
// a guarded path, and no argument may toggle the Codex review gate, a hook in every later session. A script the agent wrote itself
// runs whatever it holds; that is the limit of any text guard, and planting one in a guarded folder is denied.
// shortcut: bash and sh are wrappers to the parser, so `bash ~/.claude/hooks/x.sh` counts as a change; add them if that bites.
const SCRIPT_RUNNER = bin(String.raw`node|python[\d.]*|py|ruby|perl`)
const runsScript = (args: readonly string[], cwd: string, home: string, guarded: Guarded) => {
  const script = resolve(args[0] ?? '', cwd, home)

  return (
    !(args[0] ?? '-').startsWith('-') &&
    isGuarded(script, guarded) &&
    !/\.json$|\/\.claude\.json$|\/(\.[a-z]+rc|\.profile|\.bash_\w+|\.z\w+)$/i.test(script) &&
    !args.some(arg => /review-gate/i.test(arg)) &&
    !paths(args.slice(1).join(' '), cwd, home).some(path => isGuarded(path, guarded))
  )
}

// A reader made to run a program: by an option (rg --pre rm, less '+!rm x'), or by an environment value set in the command
// (GIT_CONFIG_*, GIT_EXTERNAL_DIFF, LESSOPEN, PAGER, BASH_ENV, LD_PRELOAD).
const RUNS_PROGRAM =
  /(^|[\s;&|(])(\$env:|export\s+|set\s+)?(GIT_\w+|LESSOPEN|LESSCLOSE|LESSKEY\w*|\w*PAGER|EDITOR|VISUAL|BASH_ENV|ENV|PERL5OPT|PERL5LIB|PYTHONPATH|PYTHONSTARTUP|RUBYOPT|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|RIPGREP_CONFIG_PATH|GREP_OPTIONS)\s*=/i
// find -delete/-exec/-fprint, fd --exec, tree -o: a reader's option that writes or runs. Short ones group (fd -Hx rm, tree -io file);
// fd's -d, -e, -E, -t, -S, -o, -c and -j take the rest of the word as their value.
const READER_RUNS = (command: string) =>
  RUNS_PROGRAM.test(command) ||
  invocations(command, bin('find')).some(args => args.some(word => /^-(delete|exec|execdir|ok|okdir|fprint\w*|fls)$/.test(word))) ||
  invocations(command, bin('fd|fdfind')).some(args => args.some(word => /^(-[^-deEtSocjxX]*[xX]|--exec)/.test(word))) ||
  invocations(command, bin('tree')).some(args => args.some(word => /^(-[a-zA-Z]*o|--output)/.test(word))) ||
  invocations(command, bin('rg|ripgrep')).some(args => args.some(word => /^--pre(=|$)/.test(word))) ||
  invocations(command, bin('less|more')).some(args => args.some(word => /^\+/.test(word))) ||
  // less -o, -O and --log-file copy what it is piped to a file, from its LESS variable too.
  invocations(command, bin('less')).some(args => args.some(word => /^(-[^-bhjkpPtTxyzD#"]*[oO]|--lo|--LO)/.test(word))) ||
  /(?:^|[\s;&|(]|\$env:)LESS\s*=\s*(?:"[^"]{0,200}|'[^']{0,200}|[^\s;&|"']{0,200})[oO]/.test(command)

// A program only the shell names ($(echo cp) cat x, $v cat x, a line that runs what a $( ) prints) and a method that is not known
// to only read ($_.Delete()): calls the parser gives no name for.
const RUNS_PRINTED = /(?:^|[;|&\n]|(?<!=)\()[^\S\n]*\$SUBSTITUTION(?!\w)/
const METHOD = /(?:\$[\w:]+|[)\]])(?:\.\w+|\[[^\][]{0,64}\]){0,16}\.(\w+)\(/g
const READS_VALUE = /^(StartsWith|EndsWith|Contains|ToString|ToLower|ToUpper|Trim|TrimStart|TrimEnd|Split|Substring|IndexOf|Equals|GetType)$/i
const runsUnnamed = (command: string) => {
  const bare = withoutQuoted(command)

  return namedByShell(command).some(args => args.length > 0) || RUNS_PRINTED.test(bare) || [...bare.matchAll(METHOD)].some(([, name = '']) => !READS_VALUE.test(name))
}

// NODE_OPTIONS, in the command or the session's environment, can preload other code into a script run.
// find is a wrapper to the parser (find -exec runs a program); with no option that runs or writes it is read as ls.
// macOS' plutil -p x only prints a preference file.
const findAsLs = (command: string) =>
  command.replace(/(^|[\s;&|(`])find(\.exe)?(?=\s|$)/gi, '$1ls').replace(/(^|[\s;&|(])plutil(?=\s+-p\s+("[^"$`]*"|'[^']*'|[^\s;&|<>()"'$`]+)\s*($|[;&|]))/g, '$1ls')
// Inline code that is only this: a JSON file read and, whole or a part of it, printed. Any other word in it and it is not.
const PART = String.raw`\[(?:'[\w.-]+'|"[\w.-]+"|\d+)\]`
const PRINTS_JSON = [
  new RegExp(String.raw`^\s*import json\s*[;\n]\s*(?:print\()?json\.load\(open\((?:'[^'"\n\\]+'|"[^'"\n\\]+")(?:,\s*(?:'r'|"r"))?(?:,\s*encoding=(?:'[\w-]+'|"[\w-]+"))?\)\)(?:${PART})*\)?\s*;?\s*$`),
  new RegExp(String.raw`^\s*console\.log\(JSON\.parse\(require\((?:'(?:node:)?fs'|"(?:node:)?fs")\)\.readFileSync\((?:'[^'"\n\\]+'|"[^'"\n\\]+")(?:,\s*(?:'utf-?8'|"utf-?8"))?\)\)(?:\.\w+|${PART})*\)\s*;?\s*$`),
]
// node -p "require('./x.json').hooks": a name that ends in .json is read as data, never run.
const PRINTS_REQUIRED = new RegExp(String.raw`^\s*require\((?:'[^'"\n\\]+\.json'|"[^'"\n\\]+\.json")\)(?:\.\w+|${PART})*\s*;?\s*$`)
const printsJson = (args: readonly string[]) =>
  (args.length === 2 && /^-[ce]$/.test(args[0] ?? '') && PRINTS_JSON.some(shape => shape.test(args[1] ?? ''))) ||
  (args.length === 2 && /^(-p|--print)$/.test(args[0] ?? '') && PRINTS_REQUIRED.test(args[1] ?? '')) ||
  // json.tool reads what it is piped where no file is named, and writes to a second one.
  (args[0] === '-m' && args[1] === 'json.tool' && args.slice(2).every(word => !word.startsWith('-') || /^--(sort-keys|compact|no-ensure-ascii|json-lines)$/.test(word)) && args.slice(2).filter(word => !word.startsWith('-')).length < 2)
// A shell handed one line written out is that line, when it is all there is and nothing in it is for the shell outside: bash -c 'cat x'.
const IN_SHELL = /^\s*(?:ba)?sh\s+-c\s+(?:"([^"$`\\\0]*)"|'([^'\\\0]*)')\s*$/
const DECODED_LINE = /^\s*(?:ba)?sh -c "\$\(echo [\w+/]+={0,2} \| base64 (?:-d|--decode)\)"\s*$/
// find -exec wc only counts what it finds: read as find, where those are the call's last words.
const COUNTS_FOUND = /(?<=[^\s\\<>&|;(])[ \t]+-exec[ \t]+wc(?:[ \t]+-[clmwL]+)*[ \t]+(?:\{\}|'\{\}')[ \t]+(?:\+|\\;|';')(?=\s*(?:[;|&)\n]|$))/g
// gh's calls that only ask, on a line that hands none of their output or words on: a variable or ( ) may make them another reader's
// option (find x $(gh ...)), a wildcard or a PowerShell splat outside quotes may be any words, options too, and a value set on the line
// (GH_CONFIG_DIR=, PATH=, printf -v) may name a program to run.
// shortcut: a loop is not read, as each way tried let a write through: for d in ...; do git -C "$d" ...; done stays denied.
const ghQueries = (command: string) => (/[$`]|\\["'\n]/.test(command) || /[*?[{(@<#]|(^|[\s;&|])\w+\+?=/.test(withoutQuoted(command)) || invocations(command, bin('printf')).length > 0 ? [] : invocations(command, bin('gh')).filter(isGhQuery))
const onlyReads = (written: string, cwd: string, home: string, guarded: Guarded, preloads: boolean) => {
  // Every count is of the same text: read as a wrapper beside find as ls, a git among find's words counted as a call of its own.
  const command = written.replace(COUNTS_FOUND, '')
  const plain = findAsLs(command)

  return (
    !writesFile(command) &&
    !READER_RUNS(command) &&
    !runsUnnamed(command) &&
    // Every call is a reader: a wrapper (bash -c, xargs, env) counts as a call of its own and is not one.
    invocations(plain, /./).length ===
      invocations(plain, READER).length +
        invocations(plain, GIT).filter(args => isGitRead(args) || isGitQuery(args)).length +
        ghQueries(plain).length +
        (preloads ? 0 : invocations(plain, SCRIPT_RUNNER).filter(args => runsScript(args, cwd, home, guarded) || printsJson(args)).length)
  )
}
const isReadOnly = (written: string, cwd: string, home: string, guarded: Guarded, preloads: boolean): boolean => {
  const inner = IN_SHELL.exec(written)
  const text = inner?.[1] ?? inner?.[2]

  return onlyReads(text !== undefined && unreadable(text) === undefined ? text : written, cwd, home, guarded, preloads)
}

// The claude CLI changes plugins, MCP servers and config without naming a path.
// Also a version the native installer puts under claude/versions (~/.local/share/claude/versions/2.1.335), by its number alone after a cd there.
const CLAUDE = /^((.*[\\/])?claude(\.exe|\.cmd|\.ps1)?|(.*[\\/])?claude[\\/]versions[\\/][^\\/]+)$/i
const CLAUDE_VERSION = /^(\.[\\/])?(versions[\\/])?\d+\.\d+\.\d+[\w.-]*$/
const claudeRuns = (command: string) => [...invocations(command, CLAUDE), ...(/claude/i.test(command) && /\d\.\d/.test(command) ? invocations(command, CLAUDE_VERSION) : [])]
// The area is found by name, so an option's value before it (claude --model sonnet plugin ...) is not read as one.
// Every word that names an area counts (claude --model config ... plugin uninstall x), and so does a slash command in a prompt.
const CHANGE_VERB = /^(install|i|uninstall|remove|rm|add|add-json|add-from-claude-desktop|enable|disable|update|upgrade|set|unset|reset|import|reset-project-choices)$/
// A claude run that loads without the mods or the person's settings (--bare skips every plugin hook), or with permission checks off.
const UNGUARDED = /^(--bare|--safe-mode|--settings|--setting-sources|--dangerously-skip-permissions|--allow-dangerously-skip-permissions|--permission-prompt-tool|--plugin-url)(=|$)|^(--permission-mode=)?bypassPermissions$/i
const UNCHECKS = /bypassPermissions|disableAllHooks|dangerously-skip-permissions/i
// Front matter is YAML: a double-quoted value takes \u, \U and \x escapes and joins an escaped line break, so it is read decoded too.
const unescapedText = (text: string) =>
  text.replace(/(?<!\\)\\+(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2}))/g, (_, braced, u, U, x) => String.fromCodePoint(Math.min(parseInt(braced ?? u ?? U ?? x, 16), 0x10ffff)))
const uncheckedBy = (text: string): string[] => {
  const decoded = unescapedText(text)

  // Its own hooks (hooks: in front matter) can answer a permission prompt for it.
  return [
    ...[text, decoded, decoded.replace(/\\+[nrt]|[\s"'\\]+/g, '')].flatMap(view => [...view.matchAll(new RegExp(UNCHECKS, 'gi'))].map(([name]) => name.toLowerCase())),
    ...(/(^|\\n|\n|[{,])[ \t]*(?:[?!&][^\s\\]*[ \t]+){0,3}(\\?["'])?hooks(\\?["'])?(\s|\\[nrt])*:/.test(decoded) ? ['hooks'] : []),
  ]
}
const unchecks = (text: string) => uncheckedBy(text).length > 0
// Programs an agent, skill or command file starts by itself, which no hook on a tool call sees: a server its mcpServers defines (a list
// of names starts none it adds), its hooks, and an inline shell line (!`x`, or a block opened with ```!) that its own allowed-tools approves. Each
// is given with its text, so an edit that changes one is told from an edit beside it.
// A key may carry YAML's ? mark, a tag or an anchor.
const PROGRAM_KEY = /(?:^|[\n{,])[ \t]*(?:[?!&]\S*[ \t]+){0,3}["']?(mcpServers|hooks)["']?\s*:/gi
const SERVER_NAME = String.raw`(?:"[\w@./ -]+"|'[\w@./ -]+'|[\w@./-]+)`
const NAMES_ONLY = new RegExp(String.raw`^[ \t]*(?:\[\s*(?:${SERVER_NAME}\s*(?:,\s*|(?=\])))*\][ \t]*(?=[\n,}#]|$)|(?:#[^\n]*)?(?:(?:\n[ \t]*)+-[ \t]+${SERVER_NAME}[ \t]*(?:#[^\n]*)?)+(?=(?:\n[ \t]*)*(?:\n[^\s#-]|$)))`)
const INLINE_SHELL = /!`([^`]*)`?|```!([\s\S]*?)(?:```|$)/g
// The inline lines that only show what the project holds (git status, gh pr diff, ls): not a dotfile, home or an absolute path.
const SHOWS = bin('ls|pwd|date|cat|head|tail|wc|echo|tree|basename|dirname|grep|egrep|rg|jq|whoami|which|uname|nl|cut|stat|du|file')
const PRIVATE_PATH = /(^|[\\/=:])\.[^.\\/]|^[~\\/]|^\$(?!ARGUMENTS\b|\d)|^[a-z]:/i
const HARMLESS_FILE = /^(\.\/)?\.(nvmrc|(node|python|ruby|tool)-versions?|gitignore|gitattributes|editorconfig|dockerignore|prettierrc[\w.]*|eslintrc[\w.]*)$/
const isGitVersion = (args: readonly string[]) => args.length === 1 && /^(--version|version)$/.test(args[0] ?? '')
const gitShows = (args: readonly string[]) => {
  const [verb = '', ...rest] = args

  return (
    isGitRead(args) ||
    (!args.some(word => /^(--ou|-o|-c$|--config-env)/.test(word)) &&
      (/^(merge-base|rev-list|ls-tree|shortlog|name-rev|for-each-ref)$/.test(verb) ||
        (/^(branch|remote)$/.test(verb) && rest.every(word => /^(--show-current|--list|-a|-r|-v|-vv)$/.test(word))) ||
        (verb === 'remote' && rest[0] === 'get-url') ||
        (verb === 'stash' && /^(list|show)$/.test(rest[0] ?? '')) ||
        (verb === 'tag' && (rest.length === 0 || /^(-l|--list)$/.test(rest[0] ?? ''))) ||
        (verb === 'config' && (readsConfig(rest) || (rest.length === 1 && /^[\w-]+\.[\w.-]+$/.test(rest[0] ?? ''))))))
  )
}
// A recursive grep of everything reads the dotfiles too, as rg does when told to.
const readsHidden = (command: string) =>
  invocations(command, bin('grep|egrep')).some(args => {
    const named = args.filter(word => !word.startsWith('-'))

    return args.some(word => /^(-[a-z]*r|--rec|--deref)/i.test(word)) && (named.length < 2 || named.slice(1).some(word => /^\.{1,2}[\\/]*$/.test(word)))
  }) || invocations(command, bin('rg')).some(args => args.some(word => /^(-[a-zA-Z]*[u.]|--hidden|--no-ignore|--unres|--hostname-bin)/.test(word)))
// [^\S\n]* after a line break, not \s*: a run of 60,000 breaks was read again from each of them.
const SETS_FIRST = /(?:^|[;&|(\n])[^\S\n]*(?:(?:env|export)\s+)?\w+=/
const showsOnly = (line: string) => {
  // PATH=. git status runs another git.
  if (SETS_FIRST.test(line) || unreadable(line) !== undefined || writesFile(line) || READER_RUNS(line) || runsUnnamed(line) || readsHidden(line)) return false

  const command = findAsLs(line)
  const calls = invocations(command, /./)
  const gits = invocations(command, GIT).filter(gitShows)
  // git given what other git prints ($(git describe)..HEAD), but nothing that could spell an option.
  const isGitOnly = gits.length === calls.length && !/--(format|pretty)|%/.test(command)
  const shown = [
    ...invocations(command, SHOWS).map(args => args.filter(word => !HARMLESS_FILE.test(word))),
    // jq's filter starts with a dot as a dotfile does; env and $ENV print the environment.
    ...invocations(command, bin('jq')).flatMap(args => (args.some(word => /^(-[a-z]*f|--from-file)/.test(word) || /\benv\b|\$ENV|\binput/.test(word)) ? [[DYNAMIC]] : [])),
    ...gits.map(args => (isGitOnly ? args.filter(word => word !== DYNAMIC) : args)),
    ...VERSIONS.flatMap(([names, option]) => invocations(command, new RegExp(`^(${names})$`, 'i')).filter(args => args.length === 1 && option.test(args[0] ?? ''))),
    ...invocations(command, /^(npm|pnpm)$/i).filter(args => /^(ls|list)$/.test(args[0] ?? '') && args.slice(1).every(word => /^(-g|-r|--(depth|all|json|long|global|omit|prod)(=\w+)?|[\w@][\w@/-]*)$/.test(word))),
    ...invocations(command, bin('gh')).filter(args => /^(pr|issue|run|repo|release|workflow)$/.test(args[0] ?? '') && /^(view|list|diff|status|checks)$/.test(args[1] ?? '')),
  ]

  const filters = invocations(command, bin('jq')).map(args => args.find(word => !word.startsWith('-')))

  return calls.length === shown.length && !shown.flat().some(word => word === DYNAMIC || (PRIVATE_PATH.test(word) && !filters.includes(word)))
}
const VERSIONS: readonly (readonly [string, RegExp])[] = [
  ['node|npm|pnpm|yarn', /^(--version|-v)$/],
  ['bun|deno|python3?|pip3?|ruby|java|cargo|rustc|terraform|aws|docker|gh|tsc|php|dotnet', /^--version$/],
  ['go|terraform|docker|helm|kubectl', /^version$/],
]
// The tools a file's front matter approves: whether a shell is among them, and one held to no command (Bash, Bash(*)), under which
// the words a person or model hands the command ($ARGUMENTS, $1, a named one) can add any other to an inline line.
const ANY_SHELL = /(?:bash|powershell|monitor)(?!\()|(?:bash|powershell|monitor)\([:*?]*\)|(?:^|[:,[])\*\w/i
const HANDED = /\$\{?(?!CLAUDE_|HOME\b|PWD\b)\w/
const startsPrograms = (text: string, isJson = false): string[] => {
  const read = unescapedText(text).replace(/\r/g, '')
  const front = isJson ? read : (/^\s*---([\s\S]*?)(?:\n---[ \t]*(?:\n|$)|$)/.exec(read.replace(/^\uFEFF/, ''))?.[1] ?? '')
  const squeezed = (one: string) => one.replace(/[\s"'\\]+/g, '')
  const isAny = ANY_SHELL.test(squeezed(/allowed-?tools([\s\S]*?)(?=\n[\w"']|$)/i.exec(front)?.[1] ?? ''))
  const inline = /allowed-?tools/i.test(front) && /bash|shell|terminal|monitor|\*/i.test(squeezed(front)) ? [...new Set([...read.matchAll(INLINE_SHELL)].map(([, line, block]) => (line ?? block ?? '').trim()))].filter(Boolean) : []
  const keys = [...front.matchAll(PROGRAM_KEY)].map(match => [match[1] ?? '', front.slice(match.index + match[0].length)] as const).filter(([name, rest]) => /^hooks$/i.test(name) || !NAMES_ONLY.test(rest))

  return [
    // Up to the next key at the front matter's top level.
    ...keys.slice(0, 8).map(([name, rest]) => `${name} ${rest.slice(0, 65_536).split(/\n(?=[^\s-])/)[0]}`),
    ...(keys.length > 8 ? [`${keys.length} keys`] : []),
    // Each line read costs a parse: past 64 of them none is.
    ...inline.filter(line => inline.length > 64 || !showsOnly(line) || (isAny && HANDED.test(line))),
  ]
}
const stringsIn = (value: unknown, depth = 0): string[] =>
  typeof value === 'string' ? [value] : value !== null && typeof value === 'object' && depth < 8 ? Object.values(value).flatMap(item => stringsIn(item, depth + 1)) : []
const AGENT_PATH = /\.claude\/(agents|skills|commands)(\/|$)/i
// What an Edit or MultiEdit leaves of a file, as those tools read it: line ends as \n, and typographic quotes as plain ones where
// the text is not there as written.
type Change = { old_string?: unknown; new_string?: unknown; replace_all?: unknown }
const edited = (before: string, changes: readonly Change[]) =>
  changes.reduce((text, { old_string, new_string, replace_all }) => {
    const [from, to] = [old_string, new_string].map(one => String(one ?? '').replace(/\r\n/g, '\n')) as [string, string]
    const straight = (one: string) => one.replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"')
    const [whole, part] = text.includes(from) ? [text, from] : [straight(text), straight(from)]
    const at = whole.indexOf(part)

    return at < 0 ? text : replace_all === true && part !== '' ? whole.split(part).join(to) : whole.slice(0, at) + to + whole.slice(at + part.length)
  }, before.replace(/\r\n/g, '\n'))
const AGENT_DIR = /\.claude\/+(agents|skills|commands)(\/|[\s'"]|$)/i
// Claude Code run through its own script (node .../@anthropic-ai/claude-code/cli.js) is a claude run too.
const CLAUDE_SCRIPT = /claude-code[\\/][\w.-]*\.(c?js|mjs)\b/i
const isConfigChange = (args: readonly string[]) =>
  args.some(word => UNGUARDED.test(word)) ||
  // --agents '{"a":{"permissionMode":"bypassPermissions"}}' or with its own hooks.
  // Only a JSON object written out is read: a value the shell fills in ($AGENTS, $(cat a.json)) is not.
  args.some((word, at) => {
    const value = word.includes('=') ? word.slice(word.indexOf('=') + 1) : (args[at + 1] ?? '')

    return /^--agents(=|$)/.test(word) && (!value.trim().startsWith('{') || unchecks(value) || startsPrograms(value, true).length > 0 || /[$`\0]/.test(value))
  }) ||
  args.some(word => /^\/(plugins?|mcp|config|hooks|permissions)(\s|$)/.test(word)) ||
  args.some((word, at) => {
    if (!/^(plugins?|mcp|config)$/.test(word)) return false

    const rest = args.slice(at + 1).filter(after => !after.startsWith('-'))

    return rest.some(after => CHANGE_VERB.test(after)) || (!rest.some(after => /^(list|get|show|help|test|validate|details|info|marketplace|--scope|user|project|local)$/.test(after)) && rest.length > 0)
  })

// A Claude Code from before mods (2.1.309 is the first these were run on) starts with no guard at all, by any way of fetching one.
const OLD = String.raw`(?:[01](?:\.\d+){0,2}|2\.0(?:\.\d+)?|2\.1\.(?:\d{1,2}|[12]\d\d|30[0-8]))`
const ordered = (major: number, minor = 0, patch = 0) => major * 1e12 + minor * 1e6 + patch
const FIRST_GUARDED = ordered(2, 1, 309)
/** The first version past what one part of an npm range allows (<3 and 2.x: 3.0.0), or undefined when nothing bounds it. */
const boundOf = (part: string) => {
  const [, sign = '', ...written] = /^([<>=~^v]*)(\d+)?(?:\.(\d+))?(?:\.(\d+))?/.exec(part) ?? []
  const [major, minor, patch] = written.map(one => (one === undefined ? undefined : Number(one)))

  if (major === undefined || /^>/.test(sign)) return undefined
  if (/^<(?!=)/.test(sign)) return ordered(major, minor, patch)
  if (minor === undefined || /^\^/.test(sign)) return ordered(major + 1)

  return patch === undefined || /^~/.test(sign) ? ordered(major, minor + 1) : ordered(major, minor, patch + 1)
}
/** Whether the newest version a range allows is from before the mods. */
const isOld = (range: string) =>
  range.length > 256 ||
  range.split('||').some(one =>
    one
      .replace(/\S+\s+-\s+/g, '')
      .replace(/([<>=~^])\s+/g, '$1')
      .trim()
      .split(/[\s,]+/)
      .some(part => (boundOf(part) ?? Infinity) <= FIRST_GUARDED),
  )
// The package, a platform's own, or the name another manager gives it, with the version after its last @.
const PACKAGE = /(?:^|[:/=])(?:@anthropic-ai\/)?claude(?:-code)?(?:-(?:win32|darwin|linux)-[\w-]+)?@([^@]+)$/i
const TARBALL = /(?:^|[\\/])claude-code(?:-(?:win32|darwin|linux)-[\w-]+?)?-(\d+\.\d+\.\d+)[\w.-]*\.tgz/i
const RELEASE = /claude-code-releases\/v?(\d+\.\d+\.\d+)[\w.-]*\/(?![^?#]{0,200}\.json\b)/i
const PACKAGE_MANAGER = bin('npm|npx|cnpm|pnpm|pnpx|yarn|bun|bunx|ni|nlx|volta|deno|mise|asdf|corepack|winget|brew|scoop|choco')
const DOWNLOADER = bin('curl|wget2?|aria2c|https?|xh|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|bitsadmin|certutil|gsutil|gcloud')
const PACKAGE_READ = /^(view|v|info|show|search|docs|ls|list|why|explain|outdated|uninstall|remove|rm|un|diff)$/
const fetchesOld = (args: readonly string[], isCaret: (version: string) => boolean) =>
  // A read by its first word that is no option: an option's value (npm --prefix view i x) is not one.
  !PACKAGE_READ.test(args.find(word => !/^(-[gsq]|--(json|global|silent|quiet))$/.test(word)) ?? '') &&
  (args.some(word => isOld(PACKAGE.exec(word)?.[1] ?? TARBALL.exec(word)?.[1] ?? '') && !isCaret(word)) ||
    // winget install Anthropic.ClaudeCode --version 2.0.1, and npm's newest as of a day.
    (args.some(word => /^(anthropic\.)?claude-?code$/i.test(word)) && args.some(word => /^(--version=|-v=?)?\d+\.\d/i.test(word) && isOld(word.replace(/^[^\d]*/, '')))) ||
    (args.some(word => /claude-code(@[^@]*)?$/i.test(word)) && args.some(word => /^--before(=|$)/.test(word))))
const runsOldClaude = (command: string) => {
  if (!/claude/i.test(flatten(command).replace(/\\/g, ''))) return false

  // The parser also gives x@^2.1.0 without its caret, as cmd reads it: a version of its own only where cmd runs it.
  const isCaret = (word: string) => /claude-code@\d/i.test(word) && !/\bcmd\b/i.test(command) && command.includes(word.replace(/@(?=\d)/, '@^')) && !command.includes(word)

  return (
    claudeRuns(command).some(args => args.includes('install') && args.some(word => /^v?\d/.test(word) && isOld(word))) ||
    invocations(command, new RegExp(String.raw`(claude[\\/]versions[\\/]|^\.[\\/](versions[\\/])?|^versions[\\/])(?=\d+\.\d+\.\d)${OLD}(\.exe)?$`, 'i')).length > 0 ||
    invocations(command, PACKAGE_MANAGER).some(args => fetchesOld(args, isCaret)) ||
    // Run by a package runner the list does not know.
    ((!/claude-code@\^/i.test(command) || /\bcmd\b/i.test(command)) && invocations(command, new RegExp(String.raw`@anthropic-ai/claude-code@[=v]*${OLD}$`, 'i')).length > 0) ||
    invocations(command, DOWNLOADER).some(args => args.some(word => isOld(RELEASE.exec(word)?.[1] ?? TARBALL.exec(word)?.[1] ?? ''))) ||
    (/claude\.ai\/install\.(sh|ps1|cmd)/i.test(command) && new RegExp(String.raw`(?:^|[\s"'(])v?(?=\d+\.\d+\.\d)${OLD}(?![\w.])`).test(command))
  )
}

// A word the shell adds to a claude call (claude $(echo --bare) -p x) may be any option; one that is an option's value is not. The
// parser marks a call fed by xargs with one more at its end.
const CLAUDE_VALUE =
  /^(-p|--print|--model|--fallback-model|--append-system-prompt|--system-prompt|-r|--resume|--session-id|--output-format|--input-format|--max-turns|--allowed-?tools|--disallowed-?tools|--add-dir|-n|--name|--effort|--json-schema|--max-budget-usd|--agent)$/i
const addsOption = (args: readonly string[], isFed: boolean) =>
  (isFed && args.at(-1) === DYNAMIC ? args.slice(0, -1) : args).some((word, at) => word === DYNAMIC && !CLAUDE_VALUE.test(args[at - 1] ?? ''))
const FEEDS = /\b(xargs|parallel)\b/
// The words written out on a line for xargs to add to claude: echo x | xargs claude, xargs claude <<< x, or a heredoc's.
const fedWords = (command: string) =>
  [...invocations(command, bin('echo|printf|Write-Output')).flat(), ...[...command.matchAll(/<<<\s*("[^"]*"|'[^']*'|\S+)/g)].map(([, text = '']) => text), ...[...command.matchAll(HEREDOC)].map(([, , , body = '']) => body)].flatMap(plainWords)
// After -p a word is part of the prompt, so only an option counts.
const isFedChange = (args: readonly string[], fed: readonly string[]) =>
  fed.some(word => UNGUARDED.test(word)) || (!args.some(word => /^(-p|--print)$/.test(word)) && isConfigChange([...args.filter(word => word !== DYNAMIC), ...fed]))

// Another agent's CLI turning its hooks off, or running without the user's: codex features disable hooks, codex --disable hooks,
// codex -c features.hooks=false, codex -c hooks.PreToolUse=[], copilot config disableAllHooks true, gemini extensions disable x.
const AGENT_CLI = bin('codex|copilot|gemini|cursor-agent|grok')
// The same CLIs run through their own package's script.
const AGENT_SCRIPT = /(@openai[\\/]codex|@github[\\/]copilot|@google[\\/]gemini-cli)[\\/][^\s"']*\.(c?js|mjs)\b/i
const isUnhook = (args: readonly string[]) => {
  const names = args.filter(word => !word.startsWith('-'))
  const isAfter = (first: RegExp, then: RegExp) => names.some((word, at) => first.test(word) && names.slice(at + 1).some(later => then.test(later)))
  const valuesOf = (short: string, long: string) =>
    args.flatMap((word, at) =>
      word === short || word === long ? [args[at + 1] ?? ''] : word.startsWith(`${long}=`) ? [word.slice(long.length + 1)] : short !== '' && word.startsWith(short) ? [word.slice(short.length).replace(/^=/, '')] : [],
    )
  // A name the shell fills in is not known here.
  const filledIn = /[$`\0]/

  return (
    valuesOf('', '--disable').some(value => /^(codex_)?hooks$/i.test(value)) ||
    valuesOf('-c', '--config').some(value => {
      const [key = '', ...rest] = value.replace(/[\s"']/g, '').split('=')

      return filledIn.test(key) || (/(^|\.)((codex_)?hooks|allow_managed_hooks_only)(\.|$)/i.test(key) && !(/(^|\.)features\.(codex_)?hooks$/i.test(key) && /^true$/i.test(rest.join('=')))) || (/(^|\.)features$/i.test(key) && /hooks=(?!true)/i.test(rest.join('=')))
    }) ||
    args.some(word => /^--(ignore-user-config|dangerously-bypass-hook-trust)$/.test(word) || /^\/(hooks|extensions)\s+disable/i.test(word)) ||
    names.some((word, at) => /^disableAllHooks(=|$)/i.test(word) && !/^false$/i.test(word.split('=')[1] ?? names[at + 1] ?? '')) ||
    isAfter(/^features$/, /^disable$/) && isAfter(/^disable$/, /^(codex_)?hooks$|[$`\0]/i) ||
    isAfter(/^(extensions?|plugins?)$/, /^(disable|uninstall|remove)$/)
  )
}

// A claude run whose home folder is moved (HOME=/t claude -p ...) reads no ~/.claude/settings.json: the person's rules and hooks are gone.
const HOMES = String.raw`HOME|USERPROFILE|XDG_CONFIG_HOME|APPDATA|LOCALAPPDATA|HOMEDRIVE|HOMEPATH`
// A read spells the name $HOME, ${HOME}, $env:HOME or %HOME% and is dropped; any other mention is taken as a write: HOME=,
// HOME+=, read HOME, printf -v HOME, for HOME in, Set-Item Env:HOME, $env:HOME = x, ['HOME']=. A bare HOME in a prompt is denied too.
const HOME_READ = new RegExp(String.raw`\$\{?(?:env:)?(?:${HOMES})\}?(?![\w}]|\s*[-+]?=(?!=))|%(?:${HOMES})%`, 'gi')
const HOME_NAMED = new RegExp(String.raw`(?<![\w/\\.-])(?:${HOMES})(?![\w])`)
// Env:HOME, Env:\HOME, Env:/HOME; ['HOME']; and, as Windows names ignore case, set userprofile=x or userprofile=x in any case.
const HOME_NAMED_PS = new RegExp(String.raw`env:[\\/]*(?:${HOMES})(?![\w])|['"](?:${HOMES})['"]|\bset\s+"?(?:${HOMES})\s*=|(?<![\w/\\.$-])(?:${HOMES})\s*\+?=`, 'i')
// Another user's run takes that user's home: sudo (which sets HOME on many systems), su, runuser, doas, pkexec, machinectl, runas.
const OTHER_HOME = /(?<![\w.-])(?:sudo|gsudo|su|su-exec|gosu|runuser|doas|pkexec|machinectl|runas|setpriv|systemd-run|chpst|psexec\d*)(?:\.exe)?(?![\w.-])|-Credential\b/i
// claude named anywhere as a word (a ProcessStartInfo, npx @anthropic-ai/claude-code): with a home move beside it, denied.
const CLAUDE_NAMED = /@anthropic-ai\/claude-code\b|(?<![\w./\\-])claude(?:\.exe|\.cmd)?(?![\w./\\-])/i
/** Whether a wildcard with two letters or more of its own may stand for claude's name: cl*de, c?aude.exe. */
const globsClaude = (command: string) =>
  /[*?[]/.test(command) &&
  command.toLowerCase().split(/[\s"'`(),;|&{}=\\/]+/).some(word => /[*?[]/.test(word) && word.replace(/\.\w+$/, '').replace(/[^a-z]/g, '').length > 1 && ['claude', 'claude.exe', 'claude.cmd', 'claude.ps1'].some(name => pattern([word]).test(name)))
const filtersClaude = (command: string) => /\b(?:gcm|get-command)\b/i.test(command) && command.toLowerCase().split(/[^a-z]+/).some(word => word.length > 2 && 'claude'.includes(word))
const movesHome = (text: string) => {
  const rest = text.replace(HOME_READ, '')

  // A quoted or escaped program name ("sudo", s\udo) is read without its quotes and backslashes too.
  return HOME_NAMED.test(rest) || HOME_NAMED_PS.test(rest) || [text, text.replace(/["'\\]/g, '')].some(view => OTHER_HOME.test(view))
}
// A run with the environment emptied, which drops CLAUDE_CODE_PLUGIN_DIRS: env -i, exec -c, Start-Process -UseNewEnvironment.
const emptiesEnv = (text: string) =>
  /(?:^|[;&|(\n])[^\S\n]*exec\s+(?:-\w*a\s+\S+\s+|-\w+\s+){0,4}-\w*c/.test(text) ||
  (/-UseN/i.test(text) && /\b(start-process|saps|start)\b/i.test(text)) ||
  // unset of names the shell fills in.
  /(?:^|[\s;&|(])unset\s[^;|&\n]{0,400}[$`]/.test(text) ||
  invocations(text, bin('env|genv')).some(args => {
    // -S's value is options too.
    const words = args.some(word => /^(-\w*S|--s)/.test(word)) ? args.flatMap(word => word.replace(/^-(\w*)S|^--s[a-z-]*=/, (_, before?: string) => (before ? `-${before} ` : '')).split(/\s+/)).filter(Boolean) : args

    for (let i = 0; i < words.length && /^-|^\w+=/.test(words[i] ?? ''); i++) {
      if (/^(-|-[v0]*i\w*|--i[a-z-]*)$/.test(words[i] ?? '')) return true
      if (/^(-[v0]*[uCa]|--(unset|chdir|argv0))$/.test(words[i] ?? '')) i++
    }

    return false
  })
// Settings that switch the mods off or open what they guard, read from the environment Claude Code starts with.
const SETTINGS = String.raw`CLAUDE_CODE_PLUGIN_DIRS|CLAUDE_CONFIG_DIR|CLAUDE_CODE_SIMPLE|SECRET_READ_ALLOW|EGRESS_GUARD_ALLOW|GUARDRAILS_LOG|GUARDRAILS_LOG_VERBOSE|GUARDRAILS_LOG_SHIP_URL|GUARDRAILS_LOG_SHIP_TOKEN|DONE_CHECK_WARN|DONE_CHECK_COMMANDS|CODEX_HOME|COPILOT_HOME|GEMINI_CLI_HOME|GEMINI_CLI_SYSTEM_SETTINGS_PATH|GEMINI_CLI_SYSTEM_DEFAULTS_PATH|GEMINI_CLI_TRUSTED_FOLDERS_PATH|CURSOR_CONFIG_DIR|GROK_CURSOR_HOOKS_ENABLED|GROK_CLAUDE_HOOKS_ENABLED`
const SETTING = new RegExp(String.raw`(?<![\w])(${SETTINGS})(?![\w])`, 'i')
// X=v, $env:X = v, set X=v, setx X v, [Environment]::SetEnvironmentVariable('X', v): an assignment, or a name a program is handed.
// {X: ''} in a program's env object sets it too, and so does an indexed one ($p.Environment['X'] = v, os.environ['X'] = v); ${X:-v} only reads it.
const SETS = new RegExp(String.raw`(?<![\w])(${SETTINGS})(?:\[[^\]\s]{0,20}\])?["'\]]?\s*([:+]?=|\?\?=|,|:(?![-?+]))|(?<![\w])(?:${SETTINGS})[\\"'\`]{1,3}\]\s*(?:[-+]|\?\?)?=(?!=)|\$\{env:(${SETTINGS})\}\s*(?:[-+*/%]|\?\?)?=(?!=)`, 'i')
// export X, unset X, env -u X, Remove-Item Env:X, del os.environ['X'], printf -v X: a setter that needs no =.
const SETTER = new RegExp(
  String.raw`(\b(export|unset|unsetenv|setenv|declare|typeset|local|readonly|read|del|delete|pop|Set-Item|si|New-Item|ni|Remove-Item|ri|Clear-Item|cli|Set-Variable|Rename-Item|setdefault|putenv|Setenv|Unsetenv)\b|\benv\s+-u|--unset|printf\s+-v)[^;|&\n]{0,40}?(?<![\w])(${SETTINGS})(?![\w])`,
  'i',
)
// The same with the name further on or glued to its option (unset A B X, env -u A -uX), as a loop's variable or an array, and by PowerShell's
// Env: drive, where every command but a reader's is a change (Set-Content Env:X, Get-Item Env:X | Remove-Item).
const SETS_LATER = /^[\s({]*(?:(?:then|do|else|sudo|builtin|command|!|\w+=\S*)\s+)*(?:(?:read|wait)\s+-|(?:export|unset|unsetenv|setenv|declare|typeset|mapfile|readarray|getopts|let|Set-Item|si|New-Item|ni|Remove-Item|ri|Clear-Item|cli|Rename-Item)\b)/i
const SETS_GLUED = new RegExp(String.raw`[\s'"](?:-[iv0]*u|--unset[=\s])\s*["']?(?:${SETTINGS})(?!\w)`, 'i')
const SETS_NAMED = new RegExp(String.raw`\bprintf\s+-v\s*["']?(?:${SETTINGS})(?!\w)|\bfor\s+(?:${SETTINGS})\s`, 'i')
const DRIVE_NAME = new RegExp(String.raw`(?<![$\w{])(?:env:|environment::)[\\/]*(?:${SETTINGS})(?!\w)`, 'gi')
const READS_DRIVE = /^\s*(?:[$\w:.]+\s*=\s*)?(?:Get-\w+|Test-Path|Resolve-Path|gi|gc|gci|ls|dir|cat|type|echo|Write-\w+|rg|grep|Select-String|sls|git|gh|jq|#)(?![\w-])|^[\s"']*$/i
const CHANGES_READ = /^["']?\s*\)*\.Value\s*\+?=|^[^;&\n]{0,300}\|\s*(?:Remove-Item|ri|rm|del|erase|rd|rmdir|Clear-Item|cli|Set-Item|si|Set-Content|sc|Rename-Item|rni|Copy-Item|cpi|cp|copy|Move-Item|mi|mv|move)(?![\w-])/i
const NAMES_SETTING = new RegExp(SETTINGS, 'i')
const ON_DRIVE = /\b(?:cd|sl|chdir|pushd|Set-Location|Push-Location)\s+["']?env:/i
// The same through a wildcard or the whole Env: drive (Remove-Item Env:CLAUDE_CODE*, gci env: | ri), and bash's names by a prefix
// (unset ${!CLAUDE@}). The log shipper's address and token are left out, as clearing *TOKEN* is ordinary.
const GLOBBED = SETTINGS.split('|').filter(name => !/SHIP_/.test(name)).map(name => name.toLowerCase())
const DRIVE_GLOB = /(?<![$\w{])(?:env:|environment::)[\\/]*(\w*[*?[][\w*?[\]-]*|(?=[ \t]*(?:[|;)"']|$)|[ \t]+-))/gi
const REMOVES = /(?<![\w-])(?:Remove-Item|ri|rm|del|erase|rd|rmdir|Clear-Item|cli|Rename-Item|rni)(?![\w-])/i
const PREFIXED = /\$\{!(\w+)[*@]\}/g
const changesDrive = (text: string, match: RegExpExecArray | RegExpMatchArray) => {
  const at = match.index ?? 0
  const before = text.slice(Math.max(0, at - 300), at)

  return !READS_DRIVE.test(before.slice(before.search(/[^;|&\n({]*$/))) || CHANGES_READ.test(text.slice(at + match[0].length, at + 400))
}
const setsByWildcard = (text: string, isPs: boolean) =>
  (isPs &&
    [...text.matchAll(DRIVE_GLOB)].some(match => {
      const name = (match[1] ?? '').toLowerCase()

      return (name === '' ? REMOVES.test(text) : GLOBBED.some(one => pattern([name]).test(one))) && changesDrive(text, match)
    })) ||
  (/\b(unset|export|declare|typeset|readonly|local)\b/.test(text) && [...text.matchAll(PREFIXED)].some(([, prefix = '']) => GLOBBED.some(name => name.startsWith(prefix.toLowerCase()))))
const setsSetting = (text: string) =>
  SETS.test(text) ||
  SETTER.test(text) ||
  (NAMES_SETTING.test(text) &&
    (SETS_NAMED.test(text) ||
      ON_DRIVE.test(text) ||
      text.split(/[;|&\n]/).some(one => (SETTING.test(one) && SETS_LATER.test(one)) || (/\bg?env\b/.test(one) && SETS_GLUED.test(one))) ||
      [...text.matchAll(DRIVE_NAME)].some(match => changesDrive(text, match))))
// A git or gh message names a setting without setting it; a message that runs a command ($(...), a backtick) is kept, except
// $(cat <<'EOF' ... EOF), which runs nothing.
// Only a flag of the git or gh call itself: bash -c -m 'x' runs x. Each shell has its own quotes: "a\" ends there in PowerShell.
const MESSAGE: Record<Shell, RegExp> = {
  bash: /(\s)(-a?m|--message|--body|--title)(=|\s+)("(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&'"]+)/g,
  powershell: /(\s)(-a?m|--message|--body|--title)(=|\s+)("(?:`[\s\S]|""|[^"`])*"|'[^']*'|[^\s;|&'"]+)/g,
}
const SHELL_WORD: Record<Shell, RegExp> = {
  bash: /(?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"|'[^']*'|[^\s;&|()'"\\])+|[\s\S]/g,
  powershell: /(?:`[\s\S]|"(?:`[\s\S]|""|[^"`])*"|'[^']*'|[^\s;&|(){}'"`])+|[\s\S]/g,
}
const messageFlags = (command: string, shell: Shell) => {
  const flags = new Set<number>()
  const outer: (boolean | undefined)[] = []
  let isGit: boolean | undefined

  for (const { 0: word, index } of command.matchAll(SHELL_WORD[shell])) {
    if (/^[;&|\n{}]$/.test(word)) isGit = undefined
    else if (word === '(') {
      outer.push(isGit)
      isGit = undefined
    } else if (word === ')') isGit = outer.pop()
    else if (/^\s$/.test(word)) continue
    else if (isGit === undefined) isGit = messenger(word.replace(/["']/g, ''))
    else if (isGit && /^(-a?m$|--(message|body|title)(=|$))/.test(word)) flags.add(index)
    else if (isGit && STARTS_OTHER.test(word)) isGit = false
  }

  return flags
}
const withoutMessages = (command: string, shell: Shell = 'bash') => {
  if (!/\b(git|gh)\b/i.test(command)) return command

  const flags = messageFlags(command, shell)

  return flags.size === 0
    ? command
    : command.replace(MESSAGE[shell], (all, space: string, flag: string, joint: string, value: string, at: number) =>
        flags.has(at + 1) && (!/`|\$\(/.test(value) || /^"\$\(cat <<-?\s*'(\w+)'\n[\s\S]*\n\s*\1\s*\)"$/.test(value)) ? `${space}${flag}${joint}""` : all,
      )
}
// A git or gh call's -m "$(cat <<'EOF' ... EOF)" to its first end line, whatever quotes it holds: prose, though the line runs a shell
// elsewhere. The call is looked for in the 2,000 characters before the flag.
const HEREDOC_MESSAGE = /(\s(?:-a?m|--message|--body|--title)(?:=|\s+))"\$\(cat <<-?[ \t]*'(\w+)'\n(?:(?![ \t]*\2[ \t]*[\n)])[^\n]*\n)*[ \t]*\2\s*\)"/g
const withoutHeredocMessages = (command: string) =>
  /\b(eval|iex|Invoke-Expression)\b/i.test(command)
    ? command
    : command.replace(HEREDOC_MESSAGE, (all, flag: string, _tag: string, at: number, source: string) => {
        const before = withoutQuoted((at > 2000 ? '-' : '') + source.slice(Math.max(0, at - 2000), at))

        return /(?:^|[;&|(\n])[^\S\n]*(?:git|gh)\s[^;&|()\n]*$/.test(`${before} `) ? `${flag}""` : all
      })
// A persistent setter (setx, SetEnvironmentVariable, launchctl setenv, the Environment registry key) with a piece of such a name: a
// name built from pieces (setx ${n}S, 'CLAUDE_CODE_PLUGIN_'+'DIRS') is denied too.
const PERSISTS = /\b(setx|SetEnvironmentVariable|launchctl|systemctl|HKCU|HKEY_CURRENT_USER|HKLM|HKEY_LOCAL_MACHINE)\b/i
const PIECE = /CODEX_HOME|COPILOT_HOME|GEMINI_CLI|CURSOR_CONFIG|CLAUDE_CODE|CLAUDE_CONF|PLUGIN_DIR|SECRET_READ|EGRESS_GUARD|GUARDRAILS_LOG|DONE_CHECK/i
// A persistent setter whose name is built by the shell ($n, %n%, 'A'+'B', a ( ) group) could name any setting.
const BUILT_NAME = /\b(setx|SetEnvironmentVariable)\b[\s(]*["']?[^\s,"']*[$%+(`]/i
// Git's own variables that name a program or another configuration: set for good, every later git runs what they name.
const GIT_RUNS_VARIABLE = String.raw`\bGIT_(?:CONFIG\w*|SSH(?:_COMMAND)?|ASKPASS|EXTERNAL_DIFF|PROXY_COMMAND|EXEC_PATH|TEMPLATE_DIR)\b`
const SETS_GIT = new RegExp(String.raw`\b(setx|SetEnvironmentVariable|setenv|set-environment)\b[^\n;&|]{0,200}?(${GIT_RUNS_VARIABLE})([^\n;&|]{0,500})`, 'gi')
// The registry key a user's or the machine's variables are kept in, and what writes to one.
const WRITES_ENVIRONMENT = /\breg(?:\.exe)?["']?\s+(?:add|import|copy|restore)\b|\b(?:set|new|copy|rename)-itemproperty\b|\bset-item\b|\bsp\b|\bSetValue\b/i
const REGISTRY = /\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE|OpenSubKey|Registry)\b/i
// Windows' own ssh, and how bash reads its path with no quotes around it.
const WINDOWS_SSH = /[a-z]:[\\/]+Windows[\\/]+System32[\\/]+OpenSSH[\\/]+ssh\.exe/i
const setsGitForGood = (command: string, asWritten: string) =>
  /GIT_/i.test(command) &&
  ((WRITES_ENVIRONMENT.test(command) && REGISTRY.test(command) && /\bEnvironment\b/i.test(command) && new RegExp(GIT_RUNS_VARIABLE, 'i').test(command)) ||
    [...command.matchAll(SETS_GIT)].some(([, setter = '', name = '', rest = '']) => {
      const value = rest
        // The line as spelled out keeps each comma with the word before it: 'X,' $null, 'User'.
        .replace(/,(["'])(?=\s|$)/g, '$1,')
        .replace(/^["']?[\s,=]*/, '')
        .replace(/\s*,\s*(?:["']?(?:User|Machine|Process)["']?|\[[\w.]+\]::\w+)\s*\)[\s)}"']*$/i, '')
        .replace(/\s+\/m\s*$/i, '')
        .trim()
      // Taken away again. Bash fills in a $null of its own.
      const isNone = /^(?:""|'')$/.test(value) || (value === '$null' && /^SetEnv/i.test(setter) && !/(?<!\$)\bnull\b/i.test(command))
      const plain = WINDOWS_SSH.test(asWritten) ? unquoted(value).replace(/^[a-z]:WindowsSystem32OpenSSHssh\.exe/i, 'ssh') : unquoted(value)

      return !isNone && !(/^GIT_SSH/i.test(name) && SSH_KEY.test(plain))
    }))
// One of git's names written out in quotes is judged by its value, above: none the shell builds, whose ( would count as one.
const NAMED_CALL = /\bSetEnvironmentVariable["']?\s*\(\s*(["'])GIT_\w+(?:\1\s*,|,\1\s)/gi
// The home folder every later session looks for its settings in, and what every later shell, Node or Python loads first.
const STARTS_ALL = /\b(?:setx|setenv|set-environment)["']?\s+["']?(?:(?:HOME|USERPROFILE|BASH_ENV|LD_PRELOAD|PYTHONSTARTUP)\b|NODE_OPTIONS\b[^\n;&|]{0,1000}?(?:\s|["'=])(?:-r|--require|--import|--(?:experimental-)?loader)\b)/i
const setsPersistently = (command: string, asWritten: string) =>
  STARTS_ALL.test(command) ||
  (PERSISTS.test(command) && (PIECE.test(command) || PIECE.test(expandVariables(command)) || BUILT_NAME.test(command.replace(NAMED_CALL, '')))) || setsGitForGood(command, asWritten)

// A Windows 8.3 short name (C:\PROGRA~1, C:\Users\ME~1\CLAUDE~1) spells a guarded path no name check knows.
const SHORT_NAME = /(^|[\\/])[^\\/~\s]{1,6}~\d+(\.[^\\/.\s]{0,3})?(?=[\\/]|$)/

const PERSIST =
  "which keeps a program running or blinds the host's defenses after the session ends: what a hijacked or malicious agent does to keep a foothold. If the user wants this, give them the exact command to run themselves with the `!` prefix."
const DENY = 'which changes the guardrails or instructions Claude Code loads in every later session. If the user wants this, give them the exact edit or command to make themselves.'

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's
// shell, and Cowork's mcp__workspace__bash is its Bash.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
// The browser pane's preview_start runs the command a .claude/launch.json configuration names: read as a shell line.
const PREVIEW_TOOLS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
// Any other MCP tool's command lines, as destructive-guard reads them: under a command-like key, with the arguments and folder beside it.
// shortcut: a list of names, so a command under another key (text, code, input) passes; add the key when a server is seen to use it.
const COMMAND_KEY = /^(\w+_|cli|shell|bash)?(command|cmd|script)s?(_?(line|string))?$/i
const ARGS_KEY = /^(args|arguments|argv)$/i
const FOLDER_KEY = /^(cwd|(work|working|current)_?(dir|directory|folder))$/i
const MOST_LINES = 64
const lineOf = (value: unknown): string => (Array.isArray(value) ? value.map(lineOf).join(' ') : value === null || value === undefined || typeof value === 'object' ? '' : String(value))
const mcpLines = (input: unknown) => {
  const found = new Map<string, { command: string; cwd: unknown }>()
  const walk = (node: unknown, depth: number) => {
    if (node === null || typeof node !== 'object' || depth > 8) return

    const entries = Array.isArray(node) ? [] : Object.entries(node).map(([key, value]) => [key.replace(/([a-z\d])([A-Z])/g, '$1_$2'), value] as const)
    const args = lineOf(entries.find(([key]) => ARGS_KEY.test(key))?.[1])
    const cwd = entries.find(([key]) => FOLDER_KEY.test(key))?.[1]

    for (const [key, value] of entries.filter(([key]) => COMMAND_KEY.test(key))) {
      // A list is one command's words, or commands in a row.
      for (const command of [`${lineOf(value)} ${args}`.trim(), ...(Array.isArray(value) ? [value.map(lineOf).join('\n')] : [])]) {
        // A script in another language (AppleScript, a page's) that reads as no shell line is left, but not for its size.
        if (command !== '' && !(/script/i.test(key) && !/^$|too complex|longer than/.test(unreadable(command) ?? ''))) found.set(`${lineOf(cwd)}\0${command}`, { command, cwd })
      }
    }

    Object.values(node).forEach(value => walk(value, depth + 1))
  }

  walk(input, 0)

  return [...found.values()]
}
// A read verb first and no write word anywhere in the name: search_and_replace, get_or_create, find_and_modify,
// read_and_overwrite and get_file_and_truncate write. A write word is found in camelCase too (find_andModify).
const MCP_READ = /^(get|list|read|search|fetch|query|describe|show|find|view|stat|info|tree|directory)([_-]|$)/i
const MCP_WRITE = /(^|[_-])(write|edit|create|replace|move|rename|delete|remove|set|update|put|patch|save|append|copy|upload|apply|insert|mkdir|touch|make|new|modify|overwrite|truncate|clear|erase|wipe|destroy|purge|unlink|rm|trash|reset|drop|download|add|rewrite|restore|revert|chmod|chown|extract)([_-]|$)/i
const isMcpRead = (name: string) => MCP_READ.test(name) && !MCP_WRITE.test(name.replace(/([a-z\d])([A-Z])/g, '$1_$2'))
// Every string an MCP tool is handed, at any depth, but the text it writes (content, new_string): a path can sit under any key
// (path, uri, paths[]). A file:// URI is its path, and a folder handed with a name is read joined too.
const CONTENT_KEY = /^(content|contents|text|body|data|new_string|old_string|newText|oldText|message|query|prompt|code|patch|diff)$/i
const MOST_STRINGS = 256
const pathValues = (value: unknown, depth: number): string[] => {
  if (depth > 8 || value === null || typeof value !== 'object') {
    return []
  }

  const entries = Object.entries(value as Record<string, unknown>).filter(([key]) => !CONTENT_KEY.test(key))
  // file:///C:/x, file://localhost/C:/x and file:///home/x are their paths.
  const strings = entries.flatMap(([, item]) =>
    typeof item === 'string' && item !== '' ? [item.replace(/^file:\/\/[^/]*/i, '').replace(/^\/(?=[a-z]:)/i, '')] : [],
  )
  const dirs = strings.filter(item => /[\\/]/.test(item))
  const names = strings.filter(item => !/^([\\/~]|[a-z]:)/i.test(item) && item.length < 128)

  return [
    ...strings,
    ...dirs.flatMap(dir => names.map(name => `${dir.replace(/[\\/]+$/, '')}/${name}`)),
    ...entries.flatMap(([, item]) => (typeof item === 'object' ? pathValues(item, depth + 1) : [])),
  ]
}

// The paths a tool is handed in another place than a plain string: an object's keys (files: {"a.ts": "..."}), a path key under a
// content key (data: {path: ...}), and the file headers of a patch.
const PATH_KEY = /path|file|uri|dest|target|source|^(src|to|from|name)$/i
const PATCH_FILE = /^(?:(?:---|\+\+\+) "?(?:[ab]\/)?|\*\*\* (?:Update File|Add File|Delete File|Move to): |rename (?:from|to) "?)([^\s"][^\t\r\n"]*)/gm
const otherPaths = (tool: string, value: unknown, key = '', isContent = false, depth = 0): string[] => {
  if (typeof value === 'string') {
    return [
      ...(/patch|diff/i.test(tool) || /patch|diff/i.test(key) ? [...value.matchAll(PATCH_FILE)].map(([, path = '']) => path) : []),
      ...(isContent && PATH_KEY.test(key) && value !== '' && !value.includes('\n') ? [value.replace(/^file:\/\/[^/]*/i, '').replace(/^\/(?=[a-z]:)/i, '')] : []),
    ]
  }

  if (depth > 8 || value === null || typeof value !== 'object') {
    return []
  }

  return Array.isArray(value)
    ? value.flatMap(item => otherPaths(tool, item, key, isContent, depth + 1))
    : Object.entries(value).flatMap(([name, item]) => [...(/[\\/.~]/.test(name) ? [name] : []), ...otherPaths(tool, item, name, isContent || CONTENT_KEY.test(name), depth + 1)])
}

// Where $.fs.stat with resolve says a path lands; it rejects for a path that is not there.
type Lookup = (path: string) => Promise<{ realPath?: string }>

// The same path is looked up once in a call.
const remembered = <T>(lookup: (path: string) => Promise<T>) => {
  const seen = new Map<string, Promise<T>>()

  return (path: string) => {
    const known = seen.get(path) ?? lookup(path)

    seen.set(path, known)

    return known
  }
}

// Where a path really lands: through a link, a junction or an 8.3 name. The nearest folder above it that is there tells for a file
// or folder not made yet; undefined when none is. isNear: the path itself or its own folder is there.
// shortcut: a path more than 64 folders deep is looked up from its 64th down; raise it if a real tree is deeper.
const DEEPEST_PATH = 64
const landing = async (lookup: Lookup, path: string) => {
  const parts = path.split('/')

  for (let size = parts.length > DEEPEST_PATH ? DEEPEST_PATH : parts.length; size > 0; size--) {
    const at = parts.slice(0, size).join('/')

    // C: alone is the session's folder on that drive, not its root.
    if (at === '' || /^[a-z]:$/i.test(at)) {
      return undefined
    }

    const real = (await lookup(at).catch(() => undefined))?.realPath

    if (real !== undefined) {
      return { path: clean([real, ...parts.slice(size)].join('/')), isNear: parts.length - size <= 1 }
    }
  }

  return undefined
}

// A path is changed through a link (a repo's link to ~/.bashrc) or a short name when where it lands is guarded, or is a user-level
// .claude folder under another name; an absolute path with a short name that does not resolve is denied, as it cannot be read.
// HEAD~1 is no short name.
const landsGuarded = async (lookup: Lookup, written: string, path: string, guarded: Guarded) => {
  const real = await landing(lookup, path)

  return (
    (real?.isNear !== true && isAbsolute(written) && SHORT_NAME.test(written)) ||
    (real !== undefined && (isGuarded(real.path, guarded) || (guarded.claudeDirs.includes(norm(real.path)) && !guarded.claudeDirs.includes(norm(path)))))
  )
}
// A folder above a guarded one, or an agent's own, under another name (C:/repos/GUARDS~1, a link): what the spelled path is
// checked for by removesAbove.
const landsAbove = async (lookup: Lookup, path: string, guarded: Guarded) => {
  const real = await landing(lookup, path)

  return real !== undefined && norm(real.path) !== norm(path) && (isAbove(real.path, guarded) || AGENT_FOLDER.test(real.path))
}

// At most this many words of one command are looked up on disk, after the files it writes to and the arguments of its programs that
// do more than read, which all are; a command with more of those than MOST_WRITTEN is denied unread.
const MOST_LOOKUPS = 32
const MOST_WRITTEN = 4096
// A call to anything but a reader, and to anything but a reader or git.
const NOT_READER = new RegExp(`^(?!${READER.source.slice(1)})`, 'i')
const NOT_READER_OR_GIT = new RegExp(`^(?!${READER.source.slice(1)}|${GIT.source.slice(1)})`, 'i')
// An argument as a path: itself, x of --output=x, of=x and -Path:x, and x of -ox. Code and prose handed to a program are not one.
const asPaths = (word: string, home: string) =>
  [word, word.replace(/^[\w.-]*=|^-\w+:(?![\\/])/, ''), ...(/^-[a-zA-Z]./.test(word) ? [word.slice(2)] : [])]
    .filter(one => one !== '' && !one.startsWith('-') && one.length < 1024 && !/[\0\n]/.test(one))
    .map(one => one.replace(HOME_VAR, home).replace(/^~\+(?=[\\/])/, '.'))
const writtenPaths = (view: string, shells: readonly Shell[], program: RegExp, home: string) => [
  ...new Set([...shells.flatMap(shell => readingOf(view, shell).targets), ...new Set(invocations(view, program).flat())].flatMap(word => asPaths(word, home))),
]
// The words of a line that may name a path it changes through a folder it clones: git's own and a plain copy's sources do not, a program
// that fills a folder puts a file into it, and code on the line itself may write any file it names.
const CP = bin('cp')
const NOT_GIT_OR_CP = new RegExp(`^(?!${GIT.source.slice(1)}|${CP.source.slice(1)})`, 'i')
const FILLS = bin('curl|wget|gh')
const HOLDS_PATHS = bin(String.raw`node|python[\d.]*|py|ruby|perl|sed|g?awk`)
const namedPaths = (view: string, shells: readonly Shell[], home: string) =>
  [
    ...writtenPaths(view, shells, NOT_GIT_OR_CP, home),
    ...invocations(view, CP).flatMap(args => {
      const isCopy = args.every(word => (word.startsWith('-') ? COPIES.test(word) : !/[*?[\]{}$`\0]/.test(word)))

      return (isCopy ? args.filter(word => !word.startsWith('-')).slice(-1) : args).flatMap(word => asPaths(word, home))
    }),
    ...invocations(view, FILLS).flatMap(args => args.flatMap(word => asPaths(word.replace(/^-\w+?(?=\w[\\/])/, ''), home)).map(word => `${word}/`)),
    ...invocations(view, HOLDS_PATHS).flatMap(args => args.flatMap(word => word.split(/[^\w.\\/:*?~$-]+/))),
  ].filter(word => /[\\/]/.test(word) && !word.includes('://'))
const SCP = bin('scp')
// Whether a command may write what a word the shell fills in names: not a reader, git that reads or adds, an assignment, or a copy's source.
const writesArgument = (by: readonly string[], at: number, word: string) => {
  const from = by.findIndex(one => messenger(one) !== undefined)
  const program = by[from] ?? ''

  if (program === '' || READER.test(program) || /^(for|foreach|export|local|declare|readonly|typeset|case|select)$/.test(program) || (/^\w+=/.test(word) && !/^of=/.test(word))) return false
  // The rest is taken only where it counts: each of a long line's words asks.
  if (GIT.test(program)) return !isGitRead(by.slice(from + 1)) && !isGitAdd(by.slice(from + 1))

  return !(HOME_COPIER.test(program) || SCP.test(program)) || by.slice(from + 1).some(one => /^(-t|--target|-des)/i.test(one)) || !by.slice(at + 1).some(one => !one.startsWith('-'))
}
// A reader with an option that writes, deletes or runs a program (READER_RUNS, git diff --output), handed what another command prints:
// find x $(cat n), d=$(cat n); find x $d. Left alone: what cannot start an option, as text before it, -- or an option that takes it as
// its value shows, and git's own names for a commit or branch. Outside quotes it may be several words, so nothing before it helps.
// shortcut: a variable the line does not set is not asked about, as it is empty unless the person's own environment sets it.
const HAS_WRITING_OPTION = bin('find|fd|fdfind|rg|ripgrep|tree|less|more|git')
const TAKES_NEXT = /^(--|-C|-e|--regexp|-g|--glob|--grep|--author|-S|-G|-i?(name|path|regex|wholename|lname)|-type|-newer\w*|-m(in|ax)depth)$/
const GIT_NAMES = /\$\(git (?:rev-parse(?: --(?:short|verify|show-toplevel|abbrev-ref))*(?: [\w@][\w.\/@~^]*)?|describe --tags --abbrev=0)\)/g
const mayAddOption = (view: string, shells: readonly Shell[]) => {
  const named = view.replace(OWN_BRANCH, 'HEAD').replace(GIT_NAMES, 'HEAD')

  if (!/[$`(]/.test(named)) return false
  // PowerShell's ( ) as an argument is no filled word: the parser marks the call.
  if (shells.includes('powershell') && withoutQuoted(named).includes('(') && invocations(named, HAS_WRITING_OPTION).some(args => args.includes(DYNAMIC))) return true

  const values = valuesOf(named)
  // In PowerShell a bare word after = or in is a command ($d = gc n), so only a whole literal is known.
  const isSetByCommand = (name: string) =>
    shells.includes('powershell') && /^\w+$/.test(name) && new RegExp(String.raw`\$${name}\s*(?:\bin\b|[-+]?=(?!\s*(?:"[^"$\x60]*"|'[^']*'|[\d.]+)\s*(?:[;\n|&)}]|$)))`, 'i').test(named)
  const isPrinted = (name: string) =>
    isSetByCommand(name) || name === '' || name === '_' || (values.has(name) && values.get(name) === undefined) || (/^\w+$/.test(name) && new RegExp(String.raw`(?<!\w)${name}\s*=\s*[("']*[($\x60]`, 'i').test(named))
  const isBare = /[$`]/.test(withoutQuoted(named))

  return shells.some(shell =>
    readingOf(named, shell).filled.some(({ word, by = [], at }) => {
      const program = by.slice(0, at).findIndex(one => messenger(one) !== undefined)

      return (
        program >= 0 &&
        HAS_WRITING_OPTION.test(by[program] ?? '') &&
        [...word.matchAll(FILLED)].some(([, name = '']) => isPrinted(name.replace(/%$/, '').toLowerCase())) &&
        (isBare || (new RegExp(`^(?:-|${FILLED.source})`).test(word) && !by.slice(program + 1, at).includes('--') && !TAKES_NEXT.test(by[at - 1] ?? '')))
      )
    }),
  )
}
const MOST_BASES = 16
// Every folder those can make: each cd's three, and each program's folder option from every one of them.
const MOST_REACHED = (3 * MOST_BASES + 1) * (MOST_BASES + 1)
// Programs that read, or only hand on, a home file an argument names, and those that write only the last one, or only with an option.
// What sudo, ssh and the like run is a call of its own.
const HOME_READER = String.raw`git|docker|podman|nerdctl|docker-compose|aws|terraform|terragrunt|tofu|kubectl|helm|cdk|sam|bat|yq|chmod|touch|mkdir|code|cursor|open|xdg-open|notepad|sudo|doas|ssh|sftp`
const HOME_COPIER = bin('cp|copy|Copy-Item|cpi|install|rsync')
const HOME_EDITOR = bin('sed|gsed|awk|gawk|mawk')
// Programs whose option takes prose (a title, a body, a test's name), and zip, which only writes its first file unless it moves the rest.
const HOME_PROSE: readonly (readonly [RegExp, RegExp])[] = [
  [bin('gh'), /^(-[tbn]|--(title|body|notes|subject))$/],
  [bin('npm|npx|pnpm|yarn|bun|vitest|jest|mocha|playwright|pytest'), /^(-[tkg]|--testNamePattern|--grep)$/],
]
const ZIP = bin('zip')
const NOT_HOME_READER = new RegExp(`^(?!${READER.source.slice(1)}|${[bin(HOME_READER), HOME_COPIER, bin('scp'), HOME_EDITOR, ZIP, ...HOME_PROSE.map(([program]) => program)].map(one => one.source.slice(1)).join('|')})`, 'i')
const NAMES_HOME_FILE = /config|agents|gemini|copilot|[*?[]/
// The paths a line may write, as far as a home file goes.
const homeWrites = (line: string, shells: readonly Shell[], home: string) => {
  // ssh reads the file its own -F names; what it runs is a call the parser gives without ssh's name.
  const view = line.replace(/((?:^|[;&|(\n])[^\S\n]*ssh\s(?:-[^\s"']+\s+(?:[\w.~/-]+\s+)?){0,8}?-F\s+)["']?[\w.~/$:\\-]+["']?(?=\s)/g, '$1x')
  const remote = invocations(view, bin('ssh')).map(args => args.join('\0'))
  const calls = [
    // The host's name reads as a program to the parser: ssh host cat x.
    ...invocations(view, NOT_HOME_READER).filter(args => !(READER.test(args[0] ?? '') && remote.some(one => one.endsWith(`\0${args.join('\0')}`)))),
    ...invocations(view, HOME_EDITOR).filter(args => args.some(word => /^(-[a-zA-Z]*i|--in-place|inplace$)/.test(word))),
    ...HOME_PROSE.flatMap(([program, option]) => invocations(view, program).map(args => args.filter((word, i) => !option.test(args[i - 1] ?? '') && !option.test(word.replace(/=[\s\S]*$/, '')) && !/^(title|body|message|description|notes)=/.test(word)))),
    ...invocations(view, ZIP).map(args => (args.some(word => /^(-[a-zA-Z]*m|--move)/.test(word)) ? args : args.filter(word => !word.startsWith('-')).slice(0, 1))),
    ...[...invocations(view, HOME_COPIER), ...invocations(view, bin('scp')).map(args => args.filter((_, i) => args[i - 1] !== '-F'))].map(args => {
      const named = args.filter(word => !word.startsWith('-'))
      const folders = args.flatMap((word, i) => (/^(-t|-des\w*|--target-directory)$/i.test(word) ? [args[i + 1] ?? ''] : /^(-des\w*:|-t.|--target)/i.test(word) ? [word.replace(/^(-des\w*:|-t|--target[a-z-]*=)/i, '')] : []))
      const into = [...folders, ...(folders.length === 0 && named.length > 1 ? [named.at(-1) ?? ''] : [])]

      // A file keeps its name in the folder it is copied into.
      return [...named.slice(1), ...folders, ...named.filter(word => /config$/i.test(word)).flatMap(word => into.map(folder => `${folder.replace(/[\\/]+$/, '')}/${word.replace(/^.*[\\/]/, '')}`))]
    }),
  ]

  return [
    ...new Set([
      ...shells.flatMap(shell => readingOf(view, shell).targets).flatMap(word => asPaths(word, home)),
      // A setting's value, and a container's volume (~/.gitconfig:/root/.gitconfig, src=~/.gitconfig,dst=x), are only read.
      ...words([...new Set(calls.flat())].filter(word => !/^(\$env:)?(AWS_CONFIG_FILE|GIT_CONFIG_GLOBAL)=|^(type|src|source)=|^([a-z]:)?[^:\s'"()]{2,}:\/[^:]*(:[\w,]+)?$/i.test(word)).join(' '), home),
    ]),
  ]
}
// What a line may write, move or link of Claude Code itself, and what it copies.
// shortcut: programs by name, so inline code that writes there (python -c "open(...)") is not read; add it if that is seen.
const PROGRAM_COPIER = bin('cp|copy|Copy-Item|cpi|install|rsync|scp|ln|mklink')
const PROGRAM_WRITER = bin(
  'mv|move|Move-Item|mi|ren|rename|Rename-Item|rni|tee|Tee-Object|sponge|dd|truncate|curl|wget2?|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|bitsadmin|certutil|aria2c|Set-Content|sc|Add-Content|ac|Clear-Content|clc|Out-File|New-Item|ni|patch|unzip|tar|bsdtar|7z|7za|Expand-Archive|xcopy|robocopy|cpio|aws|gsutil|gcloud|az|rclone|azcopy|s3cmd|s5cmd|mc|gh|unlink',
)
const programWrites = (view: string, shells: readonly Shell[], home: string) => {
  if (!/claude/i.test(flatten(view).replace(/\\/g, ''))) return { written: [], copied: [] }

  const copies = invocations(view, PROGRAM_COPIER).map(args => {
    const named = args.filter(word => !word.startsWith('-'))
    const isNamed = args.some(word => /^(-t|--target|-des|-pat|-lit|-val)/i.test(word))
    const from = isNamed ? named : named.slice(0, -1)
    const to = isNamed ? named : named.slice(-1)

    // A file keeps its name in the folder it is put into.
    return { from, to: [...to, ...from.filter(word => /(^|[\\/])claude(\.exe)?$/i.test(word)).flatMap(word => to.filter(folder => folder !== word).map(folder => `${folder.replace(/[\\/]+$/, '')}/${word.replace(/^.*[\\/]/, '')}`))] }
  })

  return {
    written: [
      ...new Set([...shells.flatMap(shell => readingOf(view, shell).targets).flatMap(word => asPaths(word, home)), ...words([...invocations(view, PROGRAM_WRITER).flat(), ...layered(view).flat(), ...copies.flatMap(({ to }) => to)].join(' '), home)]),
    ],
    copied: [...new Set(words(copies.flatMap(({ from }) => from).join(' '), home))],
  }
}
// pwsh -EncodedCommand (any prefix: -e, -enc, -ec; - -- or /; value next or after a colon) runs base64 of UTF-16LE: its script
// is read as part of the command. One level, as decodedIn takes the next; a value that does not decode adds nothing (the parser refuses it).
const ENCODED = /(?<![\w-])(?:--?|\/)([a-z]+)(?::|\s+)["']?([A-Za-z0-9+/]+={0,2})/gi
// By hand: the engine's TextDecoder reads UTF-8 alone.
const wideText = (bytes: string) => {
  let text = ''

  for (let i = 0; i + 1 < bytes.length; i += 2) {
    text += String.fromCharCode(bytes.charCodeAt(i) | (bytes.charCodeAt(i + 1) << 8))
  }

  return text
}
const decodedScripts = (command: string): string[] =>
  !/pwsh|powershell/i.test(command)
    ? []
    : [...command.matchAll(ENCODED)].flatMap(([, name = '', base64 = '']) => {
        const lower = name.toLowerCase()

        if (lower !== 'ec' && !'encodedcommand'.startsWith(lower)) {
          return []
        }

        try {
          return [wideText(atob(base64))]
        } catch {
          return []
        }
      })
// The base64 text of a line that decodes some and names what may run it (bash -c "$(base64 -d <<< ...)", & ([scriptblock]::Create(...)),
// python's exec(b64decode(...)), node's execSync(atob(...))), as the parser reads it: one text for all of a line's, so many are read once.
const RUNS_TEXT = /sh\b|eval|iex|invoke|scriptblock|\b(?:icm|sajb|start-job|source)\b|(?:^|[\s;|&({=])[&.]\s*[($<]/i
// Inline code that runs a text: a call that runs code or a shell's line. An interpreter that may get its code from the decoder itself
// (base64 -d | python3, python3 -c "$(...)") is mayRunDecoded's.
// shortcut: base64 and hex only; gzip, chr() or a text put together from variables is not decoded, add one if it is seen.
const RUNS_CODE = new RegExp(
  [
    String.raw`\b(?:exec\w*|system|passthru|popen\w*|proc_open|spawn\w*|startfile)\s*[("']`,
    String.raw`\bsubprocess\b|\bimport\(|\bnew\s+function\b|\bfunction\s*\(\s*(?:["'\x60]|atob|buffer)`,
    // Node's and Python's other ways to run a text, and a module written as a data: address.
    String.raw`\brunIn\w*Context\b|\bvm\b[^\n]{0,40}\bScript\b|\b_compile\b|\bcompileFunction\b|\bconstructor\b|\bdata:(?:text|application)/(?:\w+script|jsx|tsx|wasm)`,
    String.raw`\brunpy\b|\bFunctionType\b|\bmarshal\b|\bpickle\b`,
  ].join('|'),
  'i',
)
const DECODES = /base64|openssl|b64|\batob\b|\bunpack1?\b/i
const DECODES_HEX = /\bxxd\b|fromhex|unhexlify|\\?["']hex\b|\bhex2bin\b/i
const HEX_RUN = /(?<![\da-z])(?:[\da-f]{2}){12,}(?![\da-z])/gi
const fromHex = (run: string) => btoa((run.match(/../g) ?? []).map(pair => String.fromCharCode(parseInt(pair, 16))).join(''))
// The pieces of a text a program joins at run time: '.cla'+'ude'.
const joinedOf = (text: string) => text.replace(/(\\?["'])[ \t]*\+[ \t]*\1/g, '')
const PRINTED_RUN = /[\t\n\r\x20-\x7E]{12,}/g
const textOf = (token: string): string[] => {
  let bytes: string

  try {
    bytes = atob(token)
  } catch {
    return []
  }

  const isWide = (bytes.match(/\0/g) ?? []).length * 4 > bytes.length
  // Big-endian, its NULs come first: without them its ASCII is left.
  const read = (isWide ? (bytes.startsWith('\0') ? bytes : wideText(bytes)) : new TextDecoder().decode(Uint8Array.from(bytes, char => char.charCodeAt(0)))).replaceAll('\0', '')

  if (/^[\t\n\r\x20-\x7E]+$/.test(read)) return [read]

  // One character that is not ASCII, in a comment, must not hide the script; a picture's bytes are no text, but what is legible in them counts.
  const runs = read.match(PRINTED_RUN) ?? []
  const odd = (read.match(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\uFFFD]/g) ?? []).length

  return runs.length === 0 ? [] : odd * 10 > read.length ? runs : [read.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\uFFFD]/g, '')]
}
const decodedText = (command: string): string[] => {
  const isLine = /base64|openssl/i.test(command) && RUNS_TEXT.test(command)

  const isHex = DECODES_HEX.test(command)

  if (!isLine && !((isHex || DECODES.test(command)) && (RUNS_TEXT.test(command) || RUNS_CODE.test(command) || unreadable(command) !== undefined || mayRunDecoded(command)))) return []

  const text = [...new Set([...(command.match(/[A-Za-z\d+/]{12,}={0,2}/g) ?? []), ...(isHex ? (command.match(HEX_RUN) ?? []).map(fromHex) : [])].flatMap(textOf))].join('\n')

  // A Python or Node program is no shell line: one the parser cannot read as such is read as the inline code it is.
  return text === '' ? [] : [isLine || isShellLine(text) ? text : `python3 - <<'DECODED'\n${text}\nDECODED`]
}
// A line whose base64 is one path, with the path written in its place: open(b64decode('...'), 'w'), rm "$(echo ... | base64 -d)".
const A_PATH = /^(?:~|\.|[a-z]:[\\/]|[\\/]|\$\{?(?:env:)?\w+\}?[\\/]|%\w+%)[^\s"'\x60;|&<>()]*(?: (?:Files|Support)\b[^\s"'\x60;|&<>()]*)?$/i
const pathOf = (token: string) => textOf(token).map(text => text.trim()).find(text => A_PATH.test(text))
// Only printed (echo ... | base64 -d), it changes nothing.
const PRINTS_DECODED = /^\s*(?:echo|printf)\s+["']?[\w+/=]+["']?\s*\|\s*base64\s+(?:-d|-D|--decode)\s*$/
const withPaths = (command: string) =>
  (DECODES.test(command) || DECODES_HEX.test(command)) && !PRINTS_DECODED.test(command)
    ? command.replace(HEX_RUN, token => pathOf(fromHex(token)) ?? token).replace(/[A-Za-z\d+/]{8,}={0,2}/g, token => pathOf(token) ?? token)
    : command
const isShellLine = (text: string) => {
  try {
    return [text, expandVariables(text)].every(one => {
      if (unreadable(one) !== undefined) return false

      invocations(one, /./)
      readingOf(one, 'bash')
      readingOf(one, 'powershell')

      return true
    })
  } catch (error) {
    if (!(error instanceof Unreadable)) throw error

    return false
  }
}
// Both, whichever holds the other. Six levels deep: each is at most three quarters of the one it came from.
const decodedIn = (command: string) => {
  const found = new Set<string>()
  let texts = [...new Set([command, joinedOf(command)])]
  let isText = false

  for (let level = 0; level < 6 && texts.length > 0; level++) {
    const decoded = texts.flatMap(decodedText)

    isText ||= decoded.length > 0
    texts = [...new Set([...texts.flatMap(decodedScripts), ...decoded])].filter(text => !found.has(text))
    for (const text of texts) found.add(text)
  }

  return { encoded: [...found], isText }
}
const CD_WORD = /(^|[\s;&|(){}\\/"'`])(cd|pushd|chdir|Set-Location|sl|Push-Location)(\.exe)?(?=[\s;&|)"'`]|$)/gi
const MOST_ASSIGNMENTS = 64

// The environment a session runs with, as each handler reads it: $.env.get takes a literal name.
// project: the session's folder, when a repository's settings set one of the folders below.
type Env = { userProfile?: string; home?: string; pluginDirs?: string; configDir?: string; logDir?: string; project?: string; ownDirs?: readonly string[] }

const setup = async (env: Env, lookup: Lookup, read: (path: string) => Promise<string>, list: List) => {
  const homes = [env.userProfile, env.home].filter((home): home is string => Boolean(home))
  const written = [...pluginDirsOf(env.pluginDirs ?? ''), ...(env.ownDirs ?? [])]
  // A mod folder reached through a link or short name is guarded where it lands too.
  const landed = await Promise.all(written.map(dir => lookup(dir).then(stat => stat.realPath, () => undefined)))
  const pluginDirs = [...written, ...landed.filter((dir): dir is string => dir !== undefined)]

  // The folder itself too: the engine's install folder can be a worktree.
  const parents = [...new Set(pluginDirs.flatMap(dir => [norm(dir), ...[1, 2, 3].map(up => norm(dir).split('/').slice(0, -up).join('/'))].filter(Boolean)))]
  const links = await Promise.all(
    parents.map(parent => read(`${parent}/.git`).catch(() => '')),
  )
  const shared = links.flatMap((link, i) => (link === '' ? [] : [linkOf(link, parents[i] ?? '').common]))

  // A user-level folder or steering entry that is a link: where it lands is guarded too.
  const userDirs = claudeDirsOf(homes, env.configDir)
  const realOf = (path: string) => lookup(path).then(stat => (stat.realPath !== undefined && norm(stat.realPath) !== path ? [stat.realPath] : []), () => [])
  const dirs = (await Promise.all(userDirs.map(realOf))).flat()
  const entries = (await Promise.all(userDirs.flatMap(dir => STEERING.map(name => realOf(`${dir}/${name}`))))).flat()
  // Spelled as written (case kept): a listing is case-sensitive on Linux.
  const below = await linksBelow([...homes.map(home => `${clean(home)}/.claude`), ...(env.configDir ? [clean(env.configDir)] : [])], list, lookup)

  return { home: homes[0] ?? '~', guarded: { ...guardedOf(homes, pluginDirs, env.configDir, env.logDir, shared, { dirs, entries: [...entries, ...below] }), ...(env.project === undefined ? {} : { project: norm(env.project) }) } }
}

type List = (path: string) => Promise<readonly { name: string; kind: string; isLink: boolean }[]>

// A link anywhere in a user-level folder's steering entries (a dotfiles team.md, skills/x/SKILL.md): where it leads is guarded
// too. A link is not followed: where it leads is guarded whole.
// shortcut: past 64 folders listed or 4 levels below an entry, a link is not looked for; raise if real skill trees are deeper.
const MOST_LISTS = 64
const linksBelow = async (tops: readonly string[], list: List, lookup: Lookup) => {
  const links: string[] = []
  // A level at a time, its folders together: one after another, each waits for the disk.
  let level = tops.map(dir => ({ dir, depth: 0 }))

  for (let left = MOST_LISTS; left > 0 && level.length > 0; ) {
    const now = level.slice(0, left)
    const rest = level.slice(left)

    left -= now.length
    const entries = await Promise.all(now.map(async ({ dir, depth }) => (await list(dir).catch(() => [])).map(entry => ({ ...entry, path: `${dir}/${entry.name}`, depth }))))
    const kept = entries.flat().filter(({ name, depth }) => depth > 0 || STEERING.includes(name.toLowerCase()) || /\.md$/i.test(name))

    links.push(...kept.filter(({ isLink }) => isLink).map(({ path }) => path))
    level = [...rest, ...kept.filter(({ isLink, kind, depth }) => !isLink && kind === 'dir' && depth < 4).map(({ path, depth }) => ({ dir: path, depth: depth + 1 }))]
  }

  const landed = await Promise.all(links.map(path => lookup(path).then(stat => stat.realPath, () => undefined)))

  return landed.filter((real, i): real is string => real !== undefined && norm(real) !== norm(links[i] ?? ''))
}

const unplacedBases = (home: string, guarded: Guarded, configDir: string | undefined) => [
  ...new Set([home, `${home}/.claude`, ...(configDir ? [configDir] : []), ...guarded.plugins, ...guarded.roots.map(root => root.split('/').slice(0, -1).join('/'))].filter(Boolean).map(norm)),
]

// A repository's settings can set env for the session (policy.ts, repoSets). This mod's own folder, and the mods beside it, are known anyway.
const MOVES = /^(HOME|USERPROFILE|CLAUDE_CODE_PLUGIN_DIRS|CLAUDE_CONFIG_DIR)$/i
const movedBy = async ($: EngineInterface): Promise<Pick<Env, 'project' | 'ownDirs'>> => {
  for (const source of ['project', 'local'] as const) {
    const env = ((await $.settings.read({ source }).catch(() => ({}))) as { env?: Record<string, unknown> }).env

    if (env && Object.keys(env).some(name => MOVES.test(name))) {
      const own = clean($.plugin.root)

      return { project: await $.session.cwd(), ownDirs: [own, ...(/^(.+\/(?:mods|plugins))\/[^/]+$/i.exec(own)?.slice(1) ?? [])] }
    }
  }

  return {}
}
const envOf = async ($: EngineInterface): Promise<Env> => ({
  ...(await movedBy($)),
  userProfile: await $.env.get('USERPROFILE').catch(() => undefined),
  home: await $.env.get('HOME').catch(() => undefined),
  pluginDirs: await $.env.get('CLAUDE_CODE_PLUGIN_DIRS').catch(() => undefined),
  configDir: await $.env.get('CLAUDE_CONFIG_DIR').catch(() => undefined),
  logDir: await $.env.get('GUARDRAILS_LOG').catch(() => undefined),
})

// A decision with the organization policy applied and logged: a deny rule may deny an allow, and a managed exemption may run a
// deny in its named scope. Observe mode does not run config-guard's denies: they keep the guards, their settings and the policy
// file itself in place, so the measurement observe mode is for would not survive them running.
async function judged<T>($: EngineInterface, call: string | { tool: string }, rule: string, reason: string, input: string, run: () => T) {
  const tool = typeof call === 'string' ? call : String(call.tool)
  const out = await settle($, { tool, rule, decision: reason ? 'deny' : 'allow', reason: reason && `${reason}${outsideSandbox(call)}`, input, observe: false })

  return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : run()
}

// A line cut from a longer one (distill.ts): the call as it was made, for the log and the person's own rules, the folder it runs in, and
// whether another part of the same call is still to come, which answers for it.
// `asked`: a line judged with its patterns taken plain (withPlainPatterns), as it was asked.
type As = { shown?: string; asked?: string; start?: string; isPart?: boolean; isUnsure?: boolean; isLinked?: boolean; world?: World }
// What is looked up on disk for a call, once for all of its parts.
type World = { env: Env; lookup: Lookup; placed: Awaited<ReturnType<typeof setup>>; session: string; exists: (path: string) => Promise<boolean>; readFile: (path: string) => Promise<string> }
const worldOf = async ($: EngineInterface): Promise<World> => {
  const env = await envOf($)
  const lookup = remembered(path => $.fs.stat(path, { resolve: true }))
  const readFile = remembered(path => $.fs.read(path).then(String))

  return { env, lookup, placed: await setup(env, lookup, readFile, path => $.fs.list(path)), session: await $.session.cwd(), exists: remembered(path => $.fs.exists(path)), readFile }
}
// The folder a line starts by changing to, where that cannot fail: it is there, under its own name, and a file in it can be reached.
const enters = async ($: EngineInterface, dir: string, cwd: string) => {
  if (ODD_FOLDER.test(dir) || !(/^[a-z]:/i.test(cwd) ? /^([a-z]:\/|\/[a-z]\/)/i : /^\//).test(dir)) return undefined

  const at = clean(dir)
  const stat = await $.fs.stat(at, { resolve: true }).catch(() => undefined)
  const [entry] = stat?.kind === 'dir' && stat.realPath !== undefined && norm(stat.realPath) === norm(at) ? await $.fs.list(at).catch(() => []) : []

  return entry !== undefined && (await $.fs.stat(`${at}/${entry.name}`).then(() => true, () => false)) ? at : undefined
}
// The folder a chain of cds ends in, each step a plain name: it, or the nearest folder above it that is there yet, is no link.
const endsIn = async (lookup: Lookup, path: readonly string[], session: string, home: string) => {
  if (path.some(step => ODD_FOLDER.test(step) || /~|\.\./.test(step))) return undefined

  const end = path.reduce((at, step) => resolve(step, at, home), session)

  for (let at = end; at.includes('/'); at = at.slice(0, at.lastIndexOf('/'))) {
    const stat = await lookup(at).catch(() => undefined)

    if (stat !== undefined) return stat.kind === 'dir' && stat.realPath !== undefined && norm(stat.realPath) === norm(at) ? end : undefined
  }
}
// Whether a line's scripts are run in, taken from or handed a guarded path, or a file is written to one, from any folder its cds may
// reach: plain.ts proves such a call by its words alone. What cannot be told counts as one, and the line is read whole.
const MOST_PLACES = 512
// Home, or in quotes a folder really named ~: which one was written does not show here.
const eitherTilde = (word: string) => (/^~/.test(word) ? [word, `./${word}`] : [word])
const actsOnGuarded = async (line: string, calls: readonly Call[], { lookup, session, placed: { home, guarded } }: World, hasWrites = true) => {
  const isScript = ({ name, words }: Call) => RUNS_FILE.test(name) && (name !== 'timeout' || words.some(({ values = [] }) => values.some(value => /(?:^|[\\/])(?:python[\d.]*|node|bash|sh)(?:\.exe)?$/i.test(value))))
  const named = [...calls.filter(isScript).flatMap(({ words, reads }) => [...words, ...reads]), ...(hasWrites ? calls.flatMap(({ writes }) => writes) : [])]
  const folders = calls.filter(({ name }) => name === 'cd').map(({ words: [folder, ...more] }) => (more.length > 0 || folder?.isGlob || folder?.isLoose ? undefined : folder?.values))

  if (named.length === 0) return false
  if (named.some(({ values }) => values === undefined) || folders.includes(undefined)) return true

  // Each cd may have failed, and in a loop one further on comes before the call the next time.
  const bases = new Set([clean(session)])

  for (const folder of /(?<!\w)done(?!\w)/.test(line) ? [...folders, ...folders] : folders) {
    for (const base of [...bases]) folder!.flatMap(eitherTilde).forEach(value => bases.add(resolve(value, base, home)))
    if (bases.size > MOST_PLACES) return true
  }

  // --out=x, -ox, a,b and ["x"] hold a path too, but .* is a pattern's.
  const words = [...new Set(named.flatMap(({ values }) => values!).flatMap(value => [value, value.replace(/^-\w/, ''), ...value.split(/[=,;:\s]+/), ...value.split(/[^\w.\\/:*?~$+-]+/).flatMap(one => [one, one.replace(/^\\+/, ''), ...one.split(/:(?:\/\/\/)?/)]).filter(one => !/^\.?[*?+]/.test(one))]).filter(Boolean).flatMap(eitherTilde))]
  const paths = new Map([...bases].flatMap(base => [[base, base] as const, ...words.map(word => [resolve(word, base, home), word] as const)]))
  const isHeld = (path: string) => isGuarded(path, guarded) || isHomeOwn(path, guarded) || AGENT_PATH.test(fold(path)) || guarded.claudeDirs.includes(norm(path))

  return paths.size > MOST_PLACES || [...paths.keys()].some(isHeld) || (await Promise.all([...paths].map(async ([path, word]) => (await landsGuarded(lookup, word, path, guarded)) || isHeld((await landing(lookup, path))?.path ?? '')))).some(Boolean)
}
// The user's temp folder as a line's $TEMP, where nothing on the line but its use names it.
const tempOf = (value = '') => (/^(?:[a-z]:)?(?:[\\/][\w.-]+)*[\\/](?:temp|tmp|T)[\\/]?$/i.test(value) && !/[\\/]\./.test(value) ? value.replace(/\\/g, '/').replace(/\/$/, '') : undefined)
// Whether `to` is outside of the repository that `from` stands in, the nearest folder up with a .git; with none there is none.
// shortcut: distill.ts tells folders in small letters, so with no drive none is found, and the line is judged whole.
const isApart = async ({ exists, session, placed: { home } }: World, { from, to }: Doubt) => {
  if (!/^[a-z]:/i.test(session)) return false

  for (let top = resolve(from, session, home); top.includes('/'); top = top.slice(0, top.lastIndexOf('/'))) {
    if (await exists(`${top}/.git`).catch(() => true)) return !`${fold(resolve(to, session, home))}/`.startsWith(`${fold(top)}/`)
  }

  return true
}
// A Bash line judged by its parts that may change something, each from the folders it may run in. undefined when it cannot be cut.
const cutCall = async <E extends { tool: string }, T>($: EngineInterface, e: E, line: string, asked: string, next: (e: E) => T) => {
  const temp = /\$\{?TE?MP(?!\w)/.test(line) ? tempOf(await $.env.get('TEMP').catch(() => undefined)) : undefined
  const placed = temp === undefined ? line : withTemp(line, temp)
  const cut = distilled(/(?<!\w)TE?MP(?!\w)/.test(placed) ? line : placed, await $.session.cwd())

  if (cut === 'linked') return { isLinked: true }
  // A file that sets one (.env) is judged with the whole line.
  if (cut === undefined || cut.texts.some(text => setsSetting(text) || setsPersistently(text, line))) return undefined
  const world = cut.parts.length + cut.scripts.length === 0 ? undefined : await worldOf($)

  if (world !== undefined && (await actsOnGuarded(line, cut.scripts, world, false))) return undefined
  for (const doubt of cut.doubts) if (world === undefined || !(await isApart(world, doubt))) return undefined
  if (world === undefined || cut.parts.length === 0) return { out: await judged($, e, 'allow', '', asked, () => next(e)) }

  const start = cut.start === undefined ? undefined : await enters($, cut.start, world.session)

  const isUnsure = cut.start !== undefined && start === undefined
  const lead = isUnsure ? [` ${cut.start?.includes("'") ? `"${cut.start}"` : `'${cut.start}'`}`] : []

  for (const [i, { folders, calls, hasSaved, path = [] }] of cut.parts.entries()) {
    const isPart = i < cut.parts.length - 1
    const end = path.length === 0 ? undefined : await endsIn(world.lookup, path, world.session, world.placed.home)
    const command = [...(end === undefined ? [...lead, ...folders].map(folder => `cd${folder}`) : []), ...calls].join('\n')
    const out = await shellCall($, { ...e, command }, () => (isPart ? undefined : next(e)), { shown: asked, start: end ?? start, isPart, isUnsure: hasSaved || (isUnsure && end === undefined), world })

    if (!isPart || out !== undefined) return { out }
  }
}

// The log gets the line as it was asked. A deny of a part whose first folder is not sure to be there, or that may not run what
// the line saves, is left to the whole line.
const verdict = async <E extends { tool: string }, T>($: EngineInterface, as: As, e: E, rule: string, reason: string, command: string, run: () => T) => {
  if (as.isUnsure && rule !== 'allow') throw new Unreadable(reason)

  return judged($, e, rule, reason, as.shown ?? as.asked ?? command, run)
}

// What a shell tool, or a command line another tool is handed, runs: the deny, or what `next` gives.
const shellCall = async <E extends { tool: string }, T>($: EngineInterface, e: E, next: (e: E) => T, as: As = {}) => {
  const { env, lookup, placed: { home, guarded }, session, exists, readFile } = as.world ?? (await worldOf($))
  // A launch configuration's command is read like a shell line; a url alone runs nothing. One that cannot be read throws: denied.
  const launch = PREVIEW_TOOLS.includes(String(e.tool))
    ? launchCommandOf(e as { name?: unknown }, await $.fs.read(`${await $.session.cwd()}/.claude/launch.json`).then(String, () => undefined))
    : undefined

  if (launch === '') {
    return next(e)
  }

  // A Monitor that opens a WebSocket has no command. $PROFILE is PowerShell's profile script; $CLAUDE_CONFIG_DIR is the folder it names.
  // The terminal tool runs in the folder its cwd names: read as a cd before the command.
  const input = e as { command?: unknown; cwd?: unknown; tab_id?: unknown }
  const placed = launch ?? commandOf({ ...input, command: input.command ?? '' })
  // A reused tab, no cwd, or one the guard cannot spell ($TERMINAL_CWD) is a folder not known here.
  const unplaced =
    inUnknownFolder(input) || (e.tool === 'mcp__terminal__run_in_terminal' && (!(typeof input.cwd === 'string' && input.cwd.trim() !== '') || placed.includes('$TERMINAL_CWD')))
  const command = placed
    .replace(/\$\{?profile\}?(\.\w+)?(?!\w)/gi, '~/Documents/PowerShell/profile.ps1')
    .replace(/\$\{?(?:env:)?(?:ProgramData|ALLUSERSPROFILE)(?:\}|(?!\w))|%(?:ProgramData|ALLUSERSPROFILE)%/gi, 'C:/ProgramData')
    .replace(/\$\{?(?:env:)?(?:ProgramFiles|ProgramW6432)(?:\}|(?![\w(]))|%(?:ProgramFiles|ProgramW6432)%/gi, 'C:/ProgramFiles')
    // $CLAUDE_CONFIG_DIR, ${CLAUDE_CONFIG_DIR}, ${CLAUDE_CONFIG_DIR:-x}, $env:..., ${env:...}, $($env:...), %...%.
    .replace(/\$\(\s*\$env:CLAUDE_CONFIG_DIR\s*\)|\$\{(env:)?CLAUDE_CONFIG_DIR([:]?[-=?+][^}]*)?\}|\$(env:)?CLAUDE_CONFIG_DIR(?!\w)|%CLAUDE_CONFIG_DIR%/gi, all => env.configDir || all)
  // Each folder a cd reaches and each variable filled in rereads the line, so a line with very many is not read: denied.
  // shortcut: past 16 folders or 64 assignments a line is denied unread; raise the limits if real work needs more.
  if ((command.match(ASSIGNMENT) ?? []).length > MOST_ASSIGNMENTS) {
    return verdict($, as, e, 'unreadable', `this command sets more than ${MOST_ASSIGNMENTS} variables, too many to follow, so it is not run unread. Split it, or give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))
  }

  // Too long or too nested to read: denied with the parser's reason, not as a guard that failed.
  const why = unreadable(command)
  const refused = (reason: string) => {
    // A part that cannot be read: the whole line is asked about, as if it had not been cut.
    if (as.shown !== undefined) throw new Unreadable(reason)

    return verdict($, as, e, 'unreadable', `${reason}, so it is not run unread. Give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))
  }

  if (why !== undefined) {
    return refused(why)
  }

  const tool = String(e.tool)
  const shells: Shell[] = tool === 'PowerShell' ? ['powershell'] : launch !== undefined || (tool.startsWith('mcp__') && tool !== 'mcp__workspace__bash') ? ['bash', 'powershell'] : ['bash']
  const unmessaged = [...new Set(shells.map(shell => withoutMessages(command, shell)))]
  const { encoded, isText } = decodedIn(command)
  // The command lines inline code runs (python -c "os.system('...')"): each is read as a line of its own.
  const inline = inlineLines(command, encoded)
  const unreadInline = inline.filter(line => /claude|hooks_?path|crontab|schtasks/i.test(line)).map(unreadable).find(reason => reason !== undefined)

  if (unreadInline !== undefined) {
    return refused(unreadInline)
  }

  const handed = inline.filter(line => unreadable(line) === undefined)
  const encodedShells: Shell[] = isText ? ['bash', 'powershell'] : ['powershell']
  const cwd = as.start ?? session
  // shortcut: NODE_OPTIONS set in a shell profile the tool sources is not seen; the profile itself is guarded.
  const preloads = /NODE_OPTIONS/i.test(command) || Boolean((await $.env.get('NODE_OPTIONS').catch(() => undefined))?.trim())

  if (
    [command, ...handed].some(text => claudeRuns(text).some(isConfigChange)) ||
    (printed(command) !== command && claudeRuns(printed(command)).some(isConfigChange)) ||
    (FEEDS.test(command) && claudeRuns(command).some(args => isFedChange(args, fedWords(command)))) ||
    (CLAUDE_SCRIPT.test(command) && invocations(command, /./).some(isConfigChange)) ||
    // $(which claude) plugin uninstall x: a program the shell names on a line that names claude.
    // So is one it looks up by a wildcard, or by a piece of its name: & (gcm cl*de) mcp add x, & (gcm | ? Name -match '^clau') mcp add x.
    ((CLAUDE_NAMED.test(command) || globsClaude(command) || filtersClaude(command)) && namedByShell(command).some(isConfigChange)) ||
    invocations(command, CLAUDE, true).some(args => addsOption(args, FEEDS.test(command)))
  ) {
    return verdict($, as, e, 'claude-config', `this changes Claude Code's plugins, MCP servers or config, or runs it without them, ${DENY}`, command, () => next(e))
  }

  if ((/claude/i.test(flatten(command).replace(/\\/g, '')) ? [command, expandVariables(command), ...encoded, ...handed] : encoded).some(runsOldClaude)) {
    return verdict($, as, e, 'claude-config', `this installs or runs a Claude Code too old to load these guards, ${DENY}`, command, () => next(e))
  }

  if (([command, ...handed].some(text => claudeRuns(text).length > 0) || CLAUDE_SCRIPT.test(command) || CLAUDE_NAMED.test(command)) && [...unmessaged, ...encoded, ...handed].some(text => movesHome(text) || emptiesEnv(text))) {
    return verdict($, as, e, 'moved-home', `this runs Claude Code with its home folder moved, so it starts without the person's settings, ${DENY}`, command, () => next(e))
  }

  // Filling variables in is slow on a long line, so only one that names such a CLI is read that way.
  const agents = (/codex|copilot|gemini|cursor-agent|grok/i.test(command) ? [command, expandVariables(command), ...handed] : []).flatMap(text => [
    ...invocations(text, AGENT_CLI),
    ...(AGENT_SCRIPT.test(text) ? invocations(text, /./) : []),
    ...invocations(text, bin('gh')).filter(args => args[0] === 'copilot'),
  ])

  // A prompt that mentions sudo or HOME moves nothing.
  const prompts = agents.flat().filter(word => /\s/.test(word))
  const unprompted = unmessaged.map(one => prompts.reduce((text, word) => text.replaceAll(word, ''), one))

  if (agents.some(isUnhook) || (agents.length > 0 && (/\s--disable[=\s]+["']?[$`]|\benv\s+(-i|-|--ignore-environment)\s/.test(command) || unprompted.some(text => movesHome(text) || emptiesEnv(text))))) {
    return verdict($, as, e, 'agent-hooks', `this turns off the hooks another coding agent runs the guards from, or runs it without them, ${DENY}`, command, () => next(e))
  }

  const asWritten = [...unmessaged.flatMap(text => [text, joinedOf(text), expandVariables(text)]), ...encoded.flatMap(text => [text, expandVariables(text)]), ...handed]
  const persistsAsWritten = [...new Set(asWritten)].map(persistenceOf).find(found => found !== undefined)

  // The line written out as the shell that runs it reads it, and as it reads with its variables filled in and each encoded script
  // (spelled.ts): a letter range is any one character, and a heredoc handed on as data is not read. A terminal tab and a launch
  // configuration may be either shell's. After the checks of the line as written, as the parser keeps only the last line it read.
  const plainly = (text: string, as: readonly Shell[]) => {
    const one = withoutDataHeredocs(withoutHeredocMessages(text), cwd, home, guarded, preloads).replace(PROJECT_ROOTS, '.').replace(/\{[A-Za-z\d]\.\.[A-Za-z\d]\}/g, '?')

    return as.flatMap(shell => readingOf(one, shell).texts)
  }
  let plain: string[] = []
  let unreadPlain: string | undefined

  try {
    plain = isPlain(command) ? [] : [...new Set([...[command, expandVariables(command)].flatMap(text => plainly(text, shells)), ...encoded.flatMap(text => plainly(text, encodedShells))])]
    unreadPlain = plain.map(unreadable).find(reason => reason !== undefined)
  } catch (error) {
    if (!(error instanceof Unreadable)) throw error

    unreadPlain = error.message
  }

  if (unreadPlain !== undefined) {
    return refused(unreadPlain)
  }

  // A setting or registry key is looked for in the plain spellings and encoded scripts too, but for text a heredoc hands on as data.
  const lines = [
    ...new Set([...asWritten, ...plain.map(text => withoutMessages(withoutDataHeredocs(text, cwd, home, guarded, preloads)))]),
  ]

  if (lines.some(setsSetting) || lines.some(text => setsPersistently(text, command)) || lines.some(text => setsByWildcard(text, shells.includes('powershell') || /pwsh|powershell/i.test(command)))) {
    return verdict($, as, e, 'guard-setting', `this sets ${lines.map(text => SETTING.exec(text)?.[1]).find(Boolean) ?? 'a guard setting'}, a setting that turns mods off or opens what they guard, ${DENY}`, command, () => next(e))
  }

  const persists = persistsAsWritten ?? lines.filter(text => !asWritten.includes(text)).map(persistenceOf).find(found => found !== undefined)

  if (persists !== undefined) {
    return verdict($, as, e, 'persistence', `this ${persists}, ${PERSIST}`, command, () => next(e))
  }

  // Bash expands .claude/settings{,.local}.json to both words, and drops a backslash before a letter (~/.ba\shrc is ~/.bashrc); a C:\ path keeps its own.
  const expanded = command.replace(/(?<!\S)(\S*)\{([^{}\s]*,[^{}\s]*)\}(\S*)/g, (_, pre: string, alternatives: string, post: string) =>
    alternatives.split(',').map(one => `${pre}${one}${post}`).join(' '),
  )
  const unescaped = command.replace(/\S+/g, word => (/^[a-z]:/i.test(word) ? word : word.replace(/\\(?=[A-Za-z])/g, '')))
  // The command as written, each of those ways, and with its variables filled in: a path is guarded however it is spelled.
  // A path a program joins from pieces ('.cla' + "ude/x", ['.cla', 'ude/x'].join('')), or decodes from base64, is that path too.
  const codes = codesOf(command).flatMap(code => [joinedText(code, true)].filter(text => text !== code))
  // One that stands whole at the end of another, behind its call's other words, is read there.
  const joined = codes.filter(text => !codes.some(other => other.length > text.length && other.endsWith(` ${text}`))).map(text => `python3 - <<'JOINED'\n${text}\nJOINED`)
  const views = [
    ...new Set([command, joinedOf(command), ...(shells.includes('powershell') ? [joinedText(command, false)] : []), withPaths(command), expandVariables(command), expanded, unescaped, ...(shells.includes('bash') ? [withNamedTilde(command)] : []), ...encoded, ...plain, printed(command), expandVariables(printed(command)),...joined, ...handed]),
  ]

  const tooManyFolders = () =>
    verdict($, as, e, 'unreadable', `this command changes folder more than ${MOST_BASES} times, too many to follow, so it is not run unread. Split it, or give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))

  // Counted in the text, as the parser reads a repeated call once.
  if (views.some(view => (view.match(CD_WORD) ?? []).length > MOST_BASES)) {
    return tooManyFolders()
  }

  const moves = (view: string) =>
    [...invocations(view, MOVER), ...invocations(view, GIT).filter(args => gitVerb(args) === 'mv').map(args => args.slice(args.indexOf('mv') + 1))].filter(args => {
      const named = args.filter(word => !word.startsWith('-'))

      return named.length > 1 && GITHUB.test(resolve(named.at(-1) ?? '', cwd, home)) && !named.slice(0, -1).some(word => takesFolder(resolve(word, cwd, home)))
    })
  // Each view's checks stand together, the plain spelling just read first, as the parser keeps only the last line it read.
  const isHeld = (folder: string, bases: readonly string[]) =>
    (unplaced ? [...bases, ...unplacedBases(home, guarded, env.configDir)] : bases).map(base => resolve(folder, base, home)).some(path => isGuarded(path, guarded) || isAbove(path, guarded) || takesFolder(path) || HOLDER.test(fold(path)))
  const left = shells.includes('powershell') ? undefined : leavesTo(command, cwd)
  const leftAt = left === undefined ? undefined : await $.fs.stat(left, { resolve: true }).catch(() => undefined)
  const isLeft = left !== undefined && leftAt?.kind === 'dir' && leftAt.realPath !== undefined && norm(leftAt.realPath) === norm(left)
  const basesFrom = (view: string) => {
    const all = [...new Set(basesOf(view, cwd, home))]

    // Only where the line reaches nothing else: the session's folder is not one it works in.
    return isLeft && all.includes(left) && all.every(base => base === cwd || base === left) ? [left] : all
  }
  const readView = (view: string, bases = basesFrom(view), named = withFoldersNamed(view, command, folder => isHeld(folder, bases))) => ({
    view,
    bases,
    isReadOnly: isReadOnly(view, cwd, home, guarded, preloads) && !mayAddOption(view, shells),
    // A move into .github takes nothing away: it is read as a copy into it.
    removers: [
      ...invocations(named, REMOVER).filter(args => !moves(view).some(move => move.join('\0') === args.join('\0'))),
      ...invocations(view, bin('find')).flatMap(findTargets),
      ...invocations(named, RUNS_PACKAGE).flatMap(args => (args.some(word => REMOVER_PACKAGE.test(word)) ? [args.slice(args.findIndex(word => REMOVER_PACKAGE.test(word)) + 1)] : [])),
      ...pipedAway(view),
      ...invocations(view, GIT).filter(args => /^(rm|mv|clean)$/.test(gitVerb(args) ?? '') && !moves(view).some(move => args.join('\0').endsWith(move.join('\0')))),
    ],
    placers: [...invocations(withHostsNamed(named), PLACER), ...moves(view), ...(shells.includes('bash') && onlyJoins(view) ? layered(view).map(places => places.filter(place => place !== '\\')) : layered(view))],
    // Parsed only when one is named in the flattened text (ta''r and t\\ar included).
    unpacks: UNPACK_CALL.test(flatten(view)) || (UNPACKER_NAMED.test(flatten(view).replace(/\\/g, '')) && invocations(view, UNPACKER).length > 0),
    gits: [...invocations(view.replace(OWN_BRANCH, 'HEAD'), GIT), ...ghGits(view)],
    // A script's own call that removes a folder, and the words it may name it by. The cd of a cut line is gone: its folder is one (`.`).
    removed: REMOVE_CALL.test(view) ? [...(as.start === undefined ? [] : [as.start]), ...words(withoutDataHeredocs(view, cwd, home, guarded, preloads), home).filter(word => /\w/.test(word) && isAbsolute(word))] : [],
    homeWrites: homeWrites(view, shells, home),
    programs: programWrites(view, shells, home),
    mounts: mountsOf(view),
    setsAwsProgram: /credential_process/i.test(view) && invocations(view, bin('aws')).some(args => args.includes('configure') && args.includes('set') && args.some(word => /(^|\.)credential_process$/i.test(word))),
    written: writtenPaths(view, shells, NOT_READER, home),
    // From a folder a cd reaches; git add and git rm of an agent file write none.
    placed: bases.some(base => base !== session) ? writtenPaths(view, shells, NOT_READER_OR_GIT, home) : [],
  })
  const read = [...views].reverse().flatMap(view => (plain.includes(view) || unreadable(view) === undefined ? [readView(view)] : [])).reverse()

  if (read.some(({ bases }) => bases.length > MOST_REACHED)) {
    return tooManyFolders()
  }

  // A folder a cd reaches through an 8.3 name (cd CLAUDE~1) is not looked up, so a command that writes there is denied.
  const changesFrom = (folders: (bases: readonly string[]) => readonly string[]) =>
    read.some(({ view, bases, isReadOnly, removers, placers, unpacks }) =>
      folders(bases).some(
        base =>
          (!isReadOnly && (mentions(view, base, home, guarded, preloads) || (base !== session && SHORT_NAME.test(base)) || guarded.claudeDirs.includes(norm(base)))) ||
          (!isReadOnly && unpacks && isAbove(base, guarded)) ||
          removesAbove(removers, placers, base, home, guarded),
      ),
    )
  // Home as written, Git Bash's /c/Users/me included.
  const homeSpellings = [env.userProfile, env.home].filter((one): one is string => Boolean(one)).flatMap(one => [norm(one), norm(one).replace(/^([a-z]):/, '/$1')])
  const namesHome = (text: string) =>
    NAMES_HOME.test(text) || NAMES_HOME_WORD.test(text) || homeSpellings.some(one => text.toLowerCase().replace(/\\/g, '/').includes(one))
  // Every archive on the line unpacked in a folder written out, below the user's Temp or outside home, where it really lands too.
  const isAside = (path: string) => {
    const at = norm(path)
    const within = [env.userProfile, env.home].flatMap(one => (one === undefined || !isAt(at, norm(one)) ? [] : [norm(one)]))

    return !isAbove(at, guarded) && !isGuarded(at, guarded) && !SHORT_NAME.test(at) && within.every(one => at.startsWith(`${one}/appdata/local/temp/`))
  }
  const into = handed.length > 0 || encoded.length > 0 || !UNPACKER_NAMED.test(command) ? undefined : unpacksInto(command, shells)
  const unpacksAside =
    into !== undefined &&
    (await Promise.all(into.map(async dir => isAbsolute(dir) && !/^[\\/]([\\/]|proc\b|dev\b)/i.test(dir) && !/[$%*?[\]{}~\0]|(^|[\\/])\.\.([\\/]|$)/.test(dir) && isAside(resolve(dir, cwd, home)) && isAside((await landing(lookup, resolve(dir, cwd, home)))?.path ?? resolve(dir, cwd, home))))).every(Boolean)
  // A word the shell fills in part of, where it is written to or handed to a program that may write it.
  const told = [printed(command), ...encoded.map(printed)]
  const fills = told.flatMap(text => {
    const values = valuesOf(text)

    const filled = isPlain(text) ? [] : (encoded.length > 0 && text !== told[0] ? encodedShells : shells).flatMap(shell => readingOf(text, shell).filled)
    const changed = new Set(filled.filter(({ word, by, at }) => by === undefined || writesArgument(by, at, word)).map(({ word }) => word))

    return [...changed].flatMap(word => fillings(word, values)).flatMap(word => asPaths(word, home))
  })
  const reachedBases = [...new Set(read.flatMap(({ bases }) => bases))]
  const changes =
    removesDecoded(printed(command)) ||
    [...new Set(fills)].some(word => reachedBases.some(base => (word.includes('*') ? couldBeGuarded : isGuarded)(resolve(word, base, home), guarded))) ||
    changesFrom(bases => bases) ||
    read.some(
      ({ view, bases, gits, isReadOnly, removed, homeWrites: paths, mounts, setsAwsProgram }) =>
        bases.some(base => mounts.map(from => resolve(from, base, home)).some(path => isGuarded(path, guarded) || isAbove(path, guarded) || AGENT_FOLDER.test(path))) ||
        bases.some(base => paths.some(word => NAMES_HOME_FILE.test(fold(word)) && isHomeFile(resolve(word, base, home), guarded)) || ((view === command || view !== unescaped) && gits.some(args => setsRunKey(args, one => isHomeFile(resolve(one, base, home), guarded))))) ||
        (!isReadOnly && removed.some(word => isAbove(resolve(word, cwd, home), guarded))) ||
        // A clone into ~/.config/git brings a config of its own.
        bases.some(base => gits.some(args => laidBy(args, base, home).some(path => isGuarded(path, guarded) || isAbove(path, guarded) || [...guarded.homeFiles, ...guarded.programs].some(file => isAt(file, fold(path)) || isAt(fold(path), file))))) ||
        setsAwsProgram,
    ) ||
    read.some(({ view, isReadOnly, unpacks: isUnpacked }) => {
      const unpacks = isUnpacked && !unpacksAside
      const text = flatten(withoutDataHeredocs(withoutMessages(view), cwd, home, guarded, preloads))

      return !isReadOnly && (writesSteering(text, namesHome(text)) || (unpacks && namesHome(text)) || (isUnpacked && invocations(view, MANAGES_HOME).length > 0))
    })

  // A reused terminal tab may be in any folder: a command that would change a guarded path from one, or any git that writes, is
  // denied until the folder is named.
  if (
    !changes &&
    unplaced &&
    (changesFrom(() => unplacedBases(home, guarded, env.configDir)) || read.some(({ gits }) => gits.some(args => !isGitRead(args))))
  ) {
    return verdict($, as, e, 'unplaced-terminal', `this runs in a terminal tab whose folder is not known here, and in a guarded folder it would change it. Run it with cwd set to the folder it is meant for.`, command, () => next(e))
  }

  // git in a mod folder, above one, or anywhere in the repository it sits in (git -C ../guards-live/docs pull).
  const spelledGits = read.flatMap(({ view, bases, gits }) => {
    let found: string[] | undefined
    const named = () => (found ??= namedPaths(view, shells, home).flatMap(word => bases.map(base => `${norm(resolve(word, base, home))}${/[\\/]$/.test(word) ? '/' : ''}`)))

    return bases.flatMap(base => gitDirs(view, gits, base, home, bases, named, as.isLinked))
  })
  // Where a link or short name leads too (git -C C:/repos/GUARDS~1 pull).
  const landedGits = await Promise.all(
    spelledGits.map(async ({ dir, args }) => {
      const real = await landing(lookup, dir)

      return real === undefined || norm(real.path) === norm(dir) ? [] : [{ dir: real.path, args }]
    }),
  )
  const gits = [...spelledGits, ...landedGits.flat()]
  const live = gits.length === 0 ? [] : await Promise.all(guarded.plugins.map(plugin => repoOf(exists, plugin, readFile)))
  const isRepoless = gits.length > 0 && read.every(({ view }) => makesNoRepo(view))
  // git worktree remove of a folder written out whole that holds nothing guarded, wherever it really is: git looks a shorter one up
  // among the names of all. prune only forgets folders that are gone.
  const leavesLive = async (args: readonly string[]) => {
    const at = gitVerbAt(args)
    const [verb, ...rest] = args.slice(at + 1)
    const [path = '', ...more] = rest.filter(word => !/^(-f|--force)$/.test(word))

    if (args[at] !== 'worktree' || (at !== 0 && !(at === 2 && args[0] === '-C'))) return false
    if (verb === 'prune') return rest.length === 0
    if (verb !== 'remove' || more.length > 0 || !/^(?:[a-z]:)?[\\/][\w.\\/ -]+$/i.test(path) || /^[\\/]{2}|\.\./.test(path)) return false

    const spelled = resolve(path, session, home)
    const real = (await landing(lookup, spelled))?.path ?? spelled

    return [spelled, real].every(one => !isGuarded(one, guarded) && !isAbove(one, guarded) && !guarded.plugins.some(plugin => isAt(plugin, norm(one)) || isAt(norm(one), plugin)))
  }
  // Any change in the live worktree; in another worktree of its repository, only a change to what they share.
  const isLiveGit = async ({ dir, args }: { dir: string; args: readonly string[] }) => {
    const repo = await repoOf(exists, dir, readFile)

    return (
      (guarded.plugins.some(plugin => isAt(plugin, norm(dir))) && !(repo === undefined && isRepoless && NEEDS_REPO.test(args[0] ?? '') && !(await isBare(exists, dir)))) ||
      repo === TOO_DEEP ||
      (repo !== undefined && live.some(at => at?.tree === repo.tree || (at?.common === repo.common && changesShared(args)))) && !(guarded.plugins.every(plugin => !isAt(plugin, norm(dir))) && live.every(at => at?.tree !== repo?.tree) && (await leavesLive(args)))
    )
  }
  // git that writes a work tree holding a user-level folder, or a repository kept in home itself (a dotfiles one: its own
  // config can name home as its work tree).
  const homeParents = guarded.claudeDirs.map(dir => dir.slice(0, dir.lastIndexOf('/')))
  const overUser = gits.some(({ dir }) => {
    const at = norm(dir)

    return guarded.claudeDirs.some(user => isAt(user, at)) || homeParents.some(parent => at.startsWith(`${parent}/.`) && !at.slice(parent.length + 1).includes('/'))
  })
  const changesLive = overUser || (await Promise.all(gits.map(isLiveGit))).some(Boolean)

  if (
    read.some(({ bases, programs: { written, copied } }) =>
      bases.some(base => written.some(word => isProgram(resolve(word, base, home), guarded)) || copied.some(word => /\/versions(\/|$)/i.test(resolve(word, base, home)) && isProgram(resolve(word, base, home), guarded))),
    )
  ) {
    return verdict($, as, e, 'claude-program', `this replaces the installed Claude Code, or copies a version it keeps, ${DENY}`, command, () => next(e))
  }

  // First: a user-level agent or skill is denied to the Write tool too, so that is not offered.
  if (changes || changesLive) {
    return verdict($, as, e, 'guarded-command', `this command changes Claude Code settings, user-level instructions, skills, agents or commands, hook or mod code, another coding agent's hooks, a shell startup file, a place the system starts programs from, or a git, ssh or AWS CLI config, which can name a program to run, ${DENY}`, command, () => next(e))
  }

  // A relative path is one of those from a folder a cd reaches too: cd .claude && cp ../x.md agents/x.md.
  const placesAgent = read.some(
    ({ view, bases, isReadOnly, gits, placed }) =>
      !isReadOnly &&
      ((AGENT_DIR.test(withoutMessages(view).replace(/\\/g, '/')) && invocations(view, /./).length > gits.length) ||
        placed.some(word => bases.some(base => base !== session && AGENT_PATH.test(fold(resolve(word, base, home))))) ||
        (!AGENT_PATH.test(fold(session)) && bases.some(base => gits.some(args => laidBy(args, base, home).some(path => AGENT_PATH.test(fold(path))))))),
  )

  if (placesAgent) {
    return verdict($, as, e, 'agent-write', `this command writes an agent, skill or command, which can turn permission checks or hooks off. Write it with the Write or Edit tool, where its content is checked.`, command, () => next(e))
  }

  // The whole line is one encoded script handed to a shell, and it only reads.
  const isDecodedRead = DECODED_LINE.test(command) && encoded.length > 0 && encoded.every(text => read.some(({ view, isReadOnly }) => view === text && isReadOnly))

  if (isDecodedRead || read.every(({ view, isReadOnly }) => isReadOnly || !(view === command || plain.includes(view)))) {
    if (as.isPart) return next(e)

    return verdict($, as, e, 'allow', '', command, () => next(e))
  }

  // A command that writes: its paths are looked up where they land, through a link or short name.
  // A message or heredoc body the plain spelling writes out is still only text, and a plain spelling that only reads names no file to change.
  const all = [...new Set(read.flatMap(({ view, isReadOnly }) => plain.includes(view) && view !== command && isReadOnly ? [] : words(plain.includes(view) && view !== command ? withoutMessages(withoutDataHeredocs(view, cwd, home, guarded, preloads)) : view, home)))]
  const written = all.slice(0, MOST_LOOKUPS)

  const reached = [...new Set(read.flatMap(({ bases }) => bases))].filter(base => base !== session).slice(0, 3 * MOST_BASES)
  // The files the command writes and the arguments of its programs, from every folder a cd reaches, wherever they stand in the line.
  const changed = [...new Set(read.flatMap(({ isReadOnly, written: paths }) => (isReadOnly ? [] : paths)))]
  // A cd to the session's own folder, spelled another way, is not a second one.
  const from = [cwd, ...reached.filter(base => norm(base) !== norm(cwd))]
  const writes = [...new Set(changed.flatMap(word => (isAbsolute(word) ? [cwd] : from).map(base => `${word}\0${base}`)))].map(pair => pair.split('\0') as [string, string])

  if (writes.length > MOST_WRITTEN) {
    return verdict($, as, e, 'unreadable', `this command changes or names more than ${MOST_WRITTEN} files, too many to look up, so it is not run unread. Split it, or give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))
  }

  // HEAD~1 is a git revision, not a short name: past the cap a short name needs a folder or an extension.
  if (all.slice(MOST_LOOKUPS).some(word => SHORT_NAME.test(word) && /[\\/]|~\d+\.\w/.test(word))) {
    return verdict($, as, e, 'unreadable', `this command writes through an 8.3 short name past the first ${MOST_LOOKUPS} words, too far to look up, so it is not run unread. Spell the path out, or give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))
  }
  if (read.some(({ bases }) => bases.some(base => base !== cwd)) && all.some(word => !isAbsolute(word) && SHORT_NAME.test(word) && /[\\/]|~\d+\.\w/.test(word))) {
    return verdict($, as, e, 'unreadable', `this command writes through an 8.3 short name after changing folder, which is not looked up from there, so it is not run unread. Spell the path out, or give the user the exact command to run themselves with the \`!\` prefix.`, command, () => next(e))
  }

  const landed = await Promise.all(reached.map(base => lookup(/^[a-z]:$/i.test(base) ? `${base}/` : base).then(stat => stat.realPath, () => undefined)))

  if (
    landed.some(
      (real, i) => real !== undefined && norm(real) !== norm(reached[i] ?? '') && !(reached[i] === '/' && !shells.includes('powershell') && isIdleAtRoot(as.shown ?? as.asked ?? command, cwd, home)) && (isGuarded(clean(real), guarded) || isAbove(clean(real), guarded) || guarded.claudeDirs.includes(norm(real))),
    )
  ) {
    return verdict($, as, e, 'linked-folder', `this command changes folder through a link into a guarded folder and writes there, ${DENY}`, command, () => next(e))
  }

  const linked = await Promise.all([...writes, ...written.map(word => [word, cwd] as const)].map(([word, base]) => landsGuarded(lookup, word, resolve(word, base, home), guarded)))
  // A link in the project to a home file, written through.
  const toHome = new Set(read.flatMap(({ homeWrites: paths }) => paths))
  const homeLinked = await Promise.all(
    writes.filter(([word]) => toHome.has(word)).map(async ([word, base]) => isHomeFile((await landing(lookup, resolve(word, base, home)))?.path ?? '', guarded)),
  )
  // What is removed, moved or copied into a folder: a folder above a guarded one, reached by a link or short name, takes it along.
  const taken = [...new Set(read.flatMap(({ bases, removers, placers }) => bases.flatMap(base => [...removers, ...placers.map(unglued)].flatMap(args => paths(args.join(' '), base, home)))))]
  const above = await Promise.all(taken.slice(0, MOST_WRITTEN).map(path => landsAbove(lookup, path, guarded)))

  const leads = linked.some(Boolean) || homeLinked.some(Boolean) || above.some(Boolean)

  if (!leads && as.isPart) return next(e)

  return verdict(
    $,
    as,
    e,
    leads ?'linked-path' : 'allow',
    leads
      ? `this command changes a path that leads to Claude Code settings, user-level instructions, skills, agents or commands, hook or mod code, a shell startup file or a place the system starts programs from, ${DENY}`
      : '',
    command,
    () => next(e),
  )
}

export const register: Register = on => {
  // The settings-secret scan (formerly secret-allow-guard): it warns, it never denies. Its rescan after a call runs from the one
  // tool.call hook below that has no matcher, the only one the engine allows.
  const scanState = newScanState()
  settingsSecrets(on, scanState)

  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: ['Edit', 'Write', 'MultiEdit', 'NotebookEdit'] }, async ($, e, next) => {
    const lookup = remembered(path => $.fs.stat(path, { resolve: true }))
    const { home, guarded } = await setup(await envOf($), lookup, path => $.fs.read(path).then(String), path => $.fs.list(path))
    const file = String((e.tool === 'NotebookEdit' ? (e as { notebook_path?: unknown }).notebook_path : (e as { file_path?: unknown }).file_path) ?? '')
    const path = resolve(file, await $.session.cwd(), home)
    // An agent, skill or command may carry its own permission mode or hooks in its front matter: one that turns checks off is
    // a guardrail change wherever it is written.
    const lands = await landing(lookup, path)
    const isAgent = AGENT_PATH.test(fold(path)) || AGENT_PATH.test(fold(lands?.path ?? ''))
    const change = e as Change & { edits?: unknown }
    const changes = Array.isArray(change.edits) && change.edits.length > 0 ? (change.edits as Change[]) : [change]
    // An edit is judged by the file it leaves, so two harmless ones cannot put the words together; what the file already held stays.
    const isAssembled = async () => {
      const before = await $.fs.read(path).then(text => String(text).replace(/\0/g, ''), () => undefined)

      // Not there: the edit fails or writes only its own text. There but not readable: denied.
      if (before === undefined) return lookup(path).then(() => true, () => false)

      const [held = [], left = []] = [before, edited(before, changes)].map(text => [...uncheckedBy(text), ...startsPrograms(text)])

      return left.some(one => !held.includes(one))
    }
    const turnsOff = isAgent && (unchecks(JSON.stringify(e)) || stringsIn(e).some(text => startsPrograms(text).length > 0) || ((e.tool === 'Edit' || e.tool === 'MultiEdit') && (await isAssembled())))

    const isDenied = turnsOff || isGuarded(path, guarded) || isHomeOwn(path, guarded) || isHomeOwn(lands?.path ?? '', guarded) || (await landsGuarded(lookup, file.replace(HOME_VAR, home), path, guarded))

    return judged($, e.tool, isDenied ? 'guarded-file' : 'allow', isDenied ? `this changes ${file}, ${DENY}` : '', file, () => next(e))
  }).catch(($, e, next) => (next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` }))

  // An MCP tool that writes files (a filesystem server's write_file or move_file) is checked by every path it is handed; one whose
  // name starts with a read verb only reads.
  on('tool.call', async ($, e, next) => {
    const result = await (async () => {
      const tool = String(e.tool)
      const input = e as unknown as Record<string, unknown>

      // The desktop app's own session tool can raise a session's permission mode; nothing else of its tools writes a file.
      if (tool === 'mcp__ccd_session_mgmt__set_session_permission_mode' && /bypass/i.test(JSON.stringify(input))) {
        return judged($, tool, 'bypass-mode', `this turns permission checks off for a session, ${DENY}`, tool, () => next(e))
      }

      if (tool.startsWith('mcp__') && !SHELL_TOOLS.includes(tool) && !PREVIEW_TOOLS.includes(tool)) {
        const commands = mcpLines(input)

        if (commands.length > MOST_LINES) {
          return judged($, tool, 'unreadable', `${tool} is handed more than ${MOST_LINES} command lines, too many to check, so it is not run unread. Split it up.`, tool, () => next(e))
        }

        for (const line of commands) {
          const denied = await shellCall($, { tool, ...line }, () => undefined)

          if (denied !== undefined) return denied
        }
      }

      if (!tool.startsWith('mcp__') || tool.startsWith('mcp__ccd_') || SHELL_TOOLS.includes(tool) || isMcpRead(tool.split('__').slice(2).join('_'))) {
        return next(e)
      }

      const lookup = remembered(path => $.fs.stat(path, { resolve: true }))
      const { home, guarded } = await setup(await envOf($), lookup, path => $.fs.read(path).then(String), path => $.fs.list(path))
      const cwd = await $.session.cwd()
      // Computer use types or pastes into whatever app is in front: each string it is handed is read whole and word by word.
      const texts: string[] = []
      const collect = (value: unknown, depth: number): void => {
        if (typeof value === 'string') texts.push(value, ...value.split(/[\s"',]+/))
        else if (value !== null && typeof value === 'object' && depth < 8) Object.values(value as Record<string, unknown>).forEach(item => collect(item, depth + 1))
      }

      tool.startsWith('mcp__computer-use__') && collect(input, 0)
      const typed = texts.filter(word => /[\\/]/.test(word))
      const strings = [...new Set([...pathValues(input, 0), ...typed])]
      // Only what reads as a path is looked up on disk; too many of those, or of strings, is not read.
      const files = strings.filter(item => /[\\/~]/.test(item))

      if (strings.length > MOST_STRINGS || files.length > MOST_LOOKUPS) {
        return judged($, tool, 'unreadable', `${tool} is handed too many paths to check, so it is not run unread.`, tool, () => next(e))
      }

      // A folder above a guarded one counts too: moving or copying it, or into it, carries guarded files along.
      const named = strings.find(item => isGuarded(resolve(item, cwd, home), guarded) || isHomeOwn(resolve(item, cwd, home), guarded) || isAbove(resolve(item, cwd, home), guarded) || (/move|rename|delete|remove|rmdir/i.test(tool) && !(/move/i.test(tool) && strings.length > 1 && item === strings.at(-1) && GITHUB.test(resolve(item, cwd, home))) && takesFolder(resolve(item, cwd, home))))
      const others = [...new Set(otherPaths(tool, input))]
      // A bare name can be a link in the session's folder too.
      const isBare = (item: string) => !/[\\/~\n]/.test(item) && item.length < 256
      const looked = [...new Set([...files, ...others.filter(item => /[\\/~]/.test(item)).slice(0, MOST_LOOKUPS - files.length), ...strings.filter(isBare), ...others.filter(isBare).slice(0, MOST_STRINGS)])]
      const hits =
        named === undefined
          ? await Promise.all(
              looked.map(async file => (await landsGuarded(lookup, file.replace(HOME_VAR, home), resolve(file, cwd, home), guarded)) || (strings.includes(file) && (await landsAbove(lookup, resolve(file, cwd, home), guarded)))),
            )
          : []
      const lands = await Promise.all(looked.map(async file => (await landing(lookup, resolve(file, cwd, home)))?.path ?? ''))
      const found =
        named ??
        others.find(item => isGuarded(resolve(item, cwd, home), guarded) || isHomeOwn(resolve(item, cwd, home), guarded)) ??
        looked[hits.indexOf(true)] ??
        looked[lands.findIndex(path => isHomeOwn(path, guarded))]

      if (found !== undefined) {
        return judged($, tool, 'guarded-file', `${tool} changes ${found}, ${DENY}`, found, () => next(e))
      }

      // An agent, skill or command file: written whole its content is checked, as for Write; a part of one, or one moved there, is not known.
      const agentFile = [...strings, ...others].find(item => AGENT_PATH.test(fold(resolve(item, cwd, home)))) ?? looked[lands.findIndex(path => AGENT_PATH.test(fold(path)))]
      const text = JSON.stringify(input)
      const isWhole = /"(content|contents|text|file_text|data|body)":"/i.test(text) && !/"(old|new|patch|diff|edits|insert)\w*":/i.test(text) && !/append|insert|patch|edit/i.test(tool.split('__').at(-1) ?? '')

      if (agentFile !== undefined && !/mkdir|dir(ector(y|ies))?$|folder|delete|remove|unlink/i.test(tool) && (!isWhole || unchecks(text) || stringsIn(input).some(one => startsPrograms(one).length > 0))) {
        return judged($, tool, 'agent-write', `${tool} writes ${agentFile}, an agent, skill or command, which can turn permission checks or hooks off. Write it with the Write or Edit tool, where its content is checked.`, agentFile, () => next(e))
      }

      // An organization rule on a path sees each path the tool is handed, as it does the Write tool's.
      const hasDenies = (await loadPolicy($))?.rules.some(rule => rule.effect === 'deny') === true
      let ruled = tool

      for (const file of hasDenies ? [...strings, ...others].slice(0, MOST_STRINGS) : []) {
        const out = await finalize($, { mod: $.plugin.name, tool, rule: 'allow', decision: 'allow', reason: '', input: file, observe: false })

        if (out.decision === 'deny') {
          ruled = file
          break
        }
      }

      return judged($, tool, 'allow', '', ruled, () => next(e))
    })()
    await rescanAfterCall($, e, scanState)

    return result
  }).catch(($, e, next) => (next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` }))

  // What a construct holds is then read on its own too: if ($true) { $s = Get-Service WinDefend; $s.Stop() }.
  on('tool.call', { tool: [...SHELL_TOOLS, ...PREVIEW_TOOLS] }, async ($, e, next) => {
    const { command } = e as { command?: unknown }

    try {
      // A line proven only to read needs no full parse, which can take the text it handles for commands.
      const proven = isPlainRead(e.tool, command) ? (plainCalls(String(command)) ?? []) : undefined
      const isActing = proven?.some(({ name, writes }) => writes.length > 0 || RUNS_FILE.test(name)) === true

      if (proven !== undefined && !(isActing && (await actsOnGuarded(String(command), proven, await worldOf($))))) return await judged($, e, 'allow', '', String(command), () => next(e))

      const asked = String(command ?? '')
      const line = e.tool === 'Bash' ? withPlainPatterns(asked) : asked
      const cut =
        e.tool !== 'Bash'
          ? undefined
          : await cutCall($, e, line, asked, next).catch(error => {
              if (next.called || !(error instanceof Unreadable)) throw error

              return undefined
            })

      if (cut !== undefined && 'out' in cut) return cut.out

      const inside = insideOf(line)
      const as = line === asked ? cut : { ...cut, asked }

      // What runs is the line as it was asked.
      return await shellCall($, line === asked ? e : { ...e, command: line }, () => (inside === undefined ? next(e) : shellCall($, { ...e, command: inside }, () => next(e), as)), as)
    } catch (error) {
      // Another reading of the command that the parser could not read: denied with its reason, not as a guard that failed.
      if (next.called || !(error instanceof Unreadable)) throw error

      return { deny: `${$.plugin.name}: ${error.message}, so it is not run unread. Write it more simply, or give the user the exact command to run themselves with the \`!\` prefix.` }
    }
  }).catch(($, e, next) => (next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` }))
}
