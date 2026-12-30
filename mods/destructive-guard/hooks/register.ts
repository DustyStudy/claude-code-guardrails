import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { outsideSandbox, settle } from './policy'
import { commandOf, DYNAMIC, insideOf, inUnknownFolder, invocations, launchCommandOf, namedByShell, unreadable } from './shell'
import { trReadings } from './tr'
import { filledXargs } from './xargs'

type Args = readonly string[]

const USER = 'or give the user the exact command to run themselves with the `!` prefix.'
const ASK = 'Give the user the exact command to run themselves with the `!` prefix.'

// A word the shell fills in: a substitution (DYNAMIC, or a NUL in a quoted one), or a variable.
const isFilled = (word: string) => word === DYNAMIC || word.includes('\0') || /[$%`]/.test(word)
const isFlag = (word: string) => word.startsWith('-') && word !== DYNAMIC && !word.includes('\0')
// git takes any unique prefix of a long option, one letter too (--forc and --f are --force when nothing else starts so); a prefix
// that is not unique is an error in git, so reading it as the option costs nothing.
const isLong = (word: string, ...names: string[]) => {
  const name = /^--([^=]+)/.exec(word)?.[1]

  return name !== undefined && names.some(full => full.startsWith(name))
}
// For an option that makes a command safe (--dry-run, --staged): one letter is not enough to let it run.
const isPlainLong = (word: string, ...names: string[]) => !/^--.(=|$)/.test(word) && isLong(word, ...names)
// Short options as git and coreutils read them: -fu is -f -u; a letter in `valued` takes the rest of the word (or the next word)
// as its value, so -ofoo is not -f.
const shortLetters = (word: string, valued = '') => {
  if (!/^-[^-]/.test(word) || !isFlag(word)) {
    return ''
  }

  let letters = ''

  for (const letter of word.slice(1)) {
    letters += letter

    if (valued.includes(letter)) {
      break
    }
  }

  return letters
}

// ---- git ----

// hub passes a command it does not know on to git (hub push).
const GIT = /^(.*[\\/])?(git|hub)(\.exe)?$/i
// git's own programs, one per command (/usr/lib/git-core/git-push), read as git push: those gitRefusal looks at.
const DASHED_GIT = /^(.*[\\/])?git-[a-z-]+(\.exe)?$/i
const DASHED = [
  'push', 'send-pack', 'reset', 'checkout', 'switch', 'restore', 'clean', 'branch', 'read-tree', 'checkout-index', 'filter-branch', 'reflog', 'gc', 'prune', 'stash', 'worktree',
  'rm', 'submodule', 'update-ref', 'config', 'remote', 'rebase', 'bisect', 'fetch', 'fetch-pack', 'pull', 'clone', 'ls-remote', 'archive', 'difftool', 'grep', 'repack', 'maintenance',
].map(name => [name, new RegExp(String.raw`^(.*[\\/])?git-${name}(\.exe)?$`, 'i')] as const)
// git's own commands, and git-lfs, git-flow and gh's hub additions: any other is an alias or a program of the user's.
const GIT_COMMANDS =
  /^(add|am|annotate|apply|archive|backfill|bisect|blame|branch|bugreport|bundle|cat-file|check-(attr|ignore|mailmap|ref-format)|checkout(-index)?|cherry(-pick)?|citool|clean|clone|column|commit(-graph|-tree)?|config|count-objects|credential(-\w+)*|daemon|describe|diagnose|diff(-files|-index|-pairs|-tree)?|difftool|fast-(export|import)|fetch(-pack)?|filter-(branch|repo)|flow|fmt-merge-msg|for-each-(ref|repo)|format-patch|fsck(-objects)?|fsmonitor--daemon|gc|get-tar-commit-id|grep|gui|hash-object|help|hook|index-pack|init(-db)?|instaweb|interpret-trailers|last-modified|lfs|log|ls-(files|remote|tree)|mailinfo|mailsplit|maintenance|merge(-base|-file|-index|-one-file|-tree)?|mergetool|mktag|mktree|multi-pack-index|mv|name-rev|notes|p4|pack-(objects|redundant|refs)|patch-id|prune(-packed)?|pull|push|quiltimport|range-diff|read-tree|rebase|receive-pack|reflog|refs|remote|repack|replace|replay|repo|request-pull|rerere|reset|restore|rev-(list|parse)|revert|rm|send-(email|pack)|shell|shortlog|show(-branch|-index|-ref)?|sparse-checkout|stage|stash|status|stripspace|submodule|subtree|survey|svn|switch|symbolic-ref|tag|unpack-(file|objects)|update-(index|ref|server-info)|upload-(archive|pack)|var|verify-(commit|pack|tag)|version|whatchanged|worktree|write-tree)$/i
const FILTER_REPO = /^(.*[\\/])?git-filter-repo(\.py|\.exe)?$/i
// git's own options that take the next word as their value.
const GIT_VALUED = /^(-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--attr-source|--list-cmds)$/
// main, master and release branches (release, release/x, release-1.2, releases/x), as a name, heads/x or a full ref.
const PROTECTED = /^((refs\/)?heads\/)?(main|master|release(\/.+|[-_.]?v?\d.*)?|releases\/.+)$/i
// A target the guard cannot name: filled in by the shell, the current branch, or a glob.
const isUnknown = (ref: string) => isFilled(ref) || /^(HEAD|@)$/i.test(ref) || ref.includes('*')
const isGuarded = (ref: string) => isUnknown(ref) || PROTECTED.test(ref)
// A saved push refspec that sends another branch onto a protected one (feature:main): `git push -f origin feature` then lands on main.
const mapsOntoProtected = (refspec: string) => {
  const [source = '', target = source] = refspec.split(':').map(ref => ref.replace(/^(refs\/)?heads\//i, ''))

  return PROTECTED.test(target) && source !== target
}
// Config keys whose value git runs as a command.
const RUNS_COMMAND =
  /^(core\.(sshCommand|pager|editor|askPass|fsmonitor|gitProxy|alternateRefsCommand)|gpg\.ssh\.defaultKeyCommand|sendemail\.(.+\.)?(sendmailCmd|smtpServer|toCmd|ccCmd|headerCmd)|imap\.tunnel|sequence\.editor|diff\.external|gpg(\.\w+)?\.program|remote\..+\.(uploadpack|receivepack)|submodule\..+\.update|credential(\..+)?\.helper|pager\..+|interactive\.diffFilter|uploadpack\.packObjectsHook|(diff|merge|filter|mergetool|difftool|guitool|tar|trailer|hook|man|browser)\..+\.(command|textconv|driver|clean|smudge|process|cmd))$/i

// A path with its . and .. folded away (a/./b/../c is a/c); a .. that climbs past ~, a drive or / leaves /.
const folded = (path: string) => {
  const isAbsolute = path.startsWith('/')
  const parts: string[] = []

  for (const part of path.split('/')) {
    if (part === '' || part === '.') {
      continue
    }

    if (part !== '..' || (parts.length === 0 && !isAbsolute) || parts.at(-1) === '..') {
      parts.push(part)
    } else if (parts.length === 0 || /^(~.*|[a-z]:)$/i.test(parts.at(-1) ?? '')) {
      return '/'
    } else {
      parts.pop()
    }
  }

  return (isAbsolute ? '/' : '') + parts.join('/')
}
// A pathspec that excludes (:!x, :^x, :(exclude)x), and one that names the whole tree: ., :/, :(top), *, *.*, src/.., or ..
// from a subfolder, with any :(magic) taken off.
const isExclude = (spec: string) => /^:[!^]|^:\([^)]*exclude/i.test(spec)
const isWholeTree = (spec: string) => {
  // $PWD is the working folder: at the top of the repository, the whole tree.
  const path = folded(spec.replace(/^:\([^)]*\)|^:[\\/]?/, '').replace(/^\$\{?PWD\}?(?!\w)/, '.').replace(/\\/g, '/'))

  // **/* and */* are every file, or every one below the top folder.
  return path === '' || /(^|\/)\.\.$/.test(path) || /^[*?.]+(\/[*?.]+)*$/.test(path)
}
// A list of only excludes means everything else.
const discardsTree = (specs: Args) => specs.some(spec => !isExclude(spec) && isWholeTree(spec)) || (specs.length > 0 && specs.every(isExclude))

const STASH_FIRST = 'Save the work first with `git stash push -u -m <tag>` or a WIP commit, then reset with `git reset --keep <commit>`, which stops instead of discarding changes,'

// Variables git, or the pager and editor it starts, runs as a command: GIT_EDITOR='...' git commit, export GIT_SSH_COMMAND=..., env "GIT_PAGER=...",
// $env:GIT_ASKPASS = '...', Set-Item Env:GIT_EDITOR '...'. The value is the second or third group.
const RUN_VARIABLE = 'GIT_(?:SSH_COMMAND|SSH|EDITOR|SEQUENCE_EDITOR|PAGER|EXTERNAL_DIFF|ASKPASS|PROXY_COMMAND)|SSH_ASKPASS|PAGER|EDITOR|VISUAL'
const ENV_RUNS = new RegExp(
  String.raw`(["'])(?:${RUN_VARIABLE})=((?:(?!\1)[^\n])+)\1|(?<!\w)(?:(?:${RUN_VARIABLE})["'}]?\s*[=,]|env:[\\/]?(?:${RUN_VARIABLE})["']?\s(?!\s*=))[ \t]*(?:-Value\s+)?((?:'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|[^\s;&|'"\\])+)`,
  'gi',
)

// The words of an alias as git splits them: quotes and backslashes are taken out (push '--force').
const aliasWords = (body: string) => (body.match(/(?:\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|[^\s\\])+/g) ?? []).map(word => word.replace(/'([^']*)'|\\([\s\S])|"/g, '$1$2'))

const gitSplit = (args: Args) => {
  const global: string[] = []

  for (let i = 0; i < args.length; i++) {
    const word = args[i] ?? ''

    if (GIT_VALUED.test(word)) {
      global.push(word, args[i + 1] ?? '')
      i++
    } else if (isFlag(word)) {
      global.push(word)
    } else {
      return { global, sub: word, rest: args.slice(i + 1) }
    }
  }

  return { global, sub: undefined, rest: [] as Args }
}

// What gitRefusal needs of the whole command, worked out once for all its git calls: the aliases it saves (git config alias.p push)
// with every body each is given, how many more may be followed, whether a listing of every tracked or changed file goes into a
// substitution, xargs or git's stdin, and whether anything is piped or redirected at all.
type GitContext = { aliases: ReadonlyMap<string, ReadonlySet<string>>; left: number; listsTree: boolean; treeNames: ReadonlySet<string>; isFed: boolean }
const NO_CONTEXT: GitContext = { aliases: new Map(), left: 0, listsTree: false, treeNames: new Set(), isFed: false }
const gitContextOf = (command: string, calls: readonly Args[]): GitContext => {
  const aliases = new Map<string, Set<string>>()

  for (const { sub, rest } of calls.map(gitSplit)) {
    for (const [i, word] of sub?.toLowerCase() === 'config' ? rest.entries() : []) {
      const name = /^alias\.(.+)$/i.exec(word)?.[1]?.toLowerCase()
      const body = rest[i + 1]

      if (name !== undefined && body !== undefined) {
        aliases.set(name, (aliases.get(name) ?? new Set()).add(body))
      }
    }
  }

  return { aliases, left: 200, listsTree: listsTree(command), treeNames: treeNamesOf(command), isFed: /[|<]/.test(masked(command)) }
}
// git ls-files, git diff --name-only or git status --short of the whole tree. One narrowed by a path, a filter or -d (the deleted ones,
// which hold no work) is not.
// For a delete (rm, not checkout) the untracked and ignored files count too: git ls-files -o | xargs rm is git clean.
const isTreeListing = (words: Args, isForDelete = false) => {
  const { sub, rest } = gitSplit(words.slice(1))

  if (!GIT.test(words[0] ?? '') || rest.some(word => !isFlag(word) && !/^(--|HEAD|@|\.|:\/|\d?>.*|\/dev\/null)$/i.test(word))) {
    return false
  }

  switch (sub?.toLowerCase()) {
    case 'ls-files':
      return !rest.some(
        word =>
          isLong(word, 'deleted', 'unmerged', ...(isForDelete ? [] : ['others', 'ignored'])) || (isForDelete ? /[du]/ : /[doiu]/).test(shortLetters(word, 'xX')),
      )
    case 'diff':
    case 'diff-files':
    case 'diff-index':
      return rest.some(word => isLong(word, 'name-only')) && !rest.some(word => isLong(word, 'diff-filter') || /^-[GS]/.test(word))
    case 'status':
      return rest.some(word => isLong(word, 'short', 'porcelain') || shortLetters(word).includes('s'))
    default:
      return false
  }
}
// Stages that pass every line on; a grep or head between narrows the list.
const PASSES_ALL = /^\s*(?:sort|uniq|tr|cat|cut|awk\s+['"]?\{\s*print)\b/
const listsTree = (command: string, isForDelete = false) => {
  const parts = command.split(/([|;&()\x60\n]+)/)

  return parts.some((part, i) => {
    if (i % 2 === 1 || !isTreeListing(part.replace(/["']/g, '').trim().split(/\s+/), isForDelete)) {
      return false
    }

    let end = i + 1

    while (parts[end] === '|' && PASSES_ALL.test(parts[end + 1] ?? '')) {
      end += 2
    }

    return /^[)\x60]/.test(parts[end] ?? '') || (parts[end] === '|' && /^\s*(?:sudo\s+)?(?:\S*[\\/])?(?:xargs|git|parallel)\b/.test(parts[end + 1] ?? ''))
  })
}
// The names a loop gives to each file of such a listing: for f in $(git ls-files -m), git diff --name-only | while read f, and PowerShell's
// foreach ($f in git ls-files -m) and git ls-files -m | ForEach-Object { ... $_ }.
const treeNamesOf = (command: string, isForDelete = false) => {
  const read = /&?\s*(?:(?:IFS=\S*\s+)?while\s+(?:IFS=\S*\s+)?read\s+([^;&|\n]*)|(?:foreach-object|foreach|%)\s*(?:-\w+\s+){0,3}\{)/iy

  return new Set([
    ...[...command.matchAll(LOOP)].flatMap(({ 1: name, 2: list = '', 3: item = '', 4: items = '' }) =>
      name !== undefined ? (listsTree(list, isForDelete) ? [name] : []) : listsTree(items, isForDelete) ? [item] : [],
    ),
    ...pipesOf(command).flatMap(({ source, pipe }) => {
      read.lastIndex = pipe + 1

      const loop = isTreeListing(source.replace(/["']/g, '').trim().split(/\s+/), isForDelete) ? read.exec(command) : null

      return loop === null ? [] : (loop[1] ?? '_ PSItem').split(/\s+/).filter(word => /^\w+$/.test(word))
    }),
  ])
}
// The values of an option, long (--exec as git abbreviates it, --exe, with = or the next word) or short (-x, also bundled: -ix 'cmd',
// -ixcmd). `isAttached`: the next word is never one.
const optionValues = (rest: Args, long: readonly string[], short: string, isAttached = false) =>
  rest.flatMap((word, i) => {
    const next = isAttached ? '' : (rest[i + 1] ?? '')
    const [, name = '', , value] = /^(--[^=]+)(=([\s\S]*))?$/.exec(word) ?? []

    if (isLong(name, ...long)) {
      return [value ?? next]
    }

    const letters = shortLetters(word, short)

    return short !== '' && letters.endsWith(short) ? [word.slice(letters.length + 1) || next] : []
  })
// An expiry that never comes, or no sooner than git's default (two weeks for objects, 30 days for unreachable reflog entries, else 90); a
// worktree's expiry only drops records of folders already gone.
const keepsGrace = (key: string, value: string) => {
  const [, count = '0', unit = ''] = /^(\d{1,6})[. ](day|week|month|year)s?(?:[. ]ago)?$/i.exec(value) ?? []
  const days = Number(count) * ({ day: 1, week: 7, month: 30, year: 365 }[unit.toLowerCase()] ?? 0)

  return /^never$/i.test(value) || /^gc\.worktreePruneExpire$/i.test(key) || days >= (/^gc\.pruneExpire$/i.test(key) ? 14 : /unreachable$/i.test(key) ? 30 : 90)
}
// Config set for one command (-c, --config-env, clone -c, GIT_CONFIG_KEY_n). `value`: undefined when the guard cannot see it.
const settingRefusal = (key: string, value: string | undefined): string | undefined => {
  if (/^alias\./i.test(key)) {
    return `a git alias set for this one command (-c alias.x=..., GIT_CONFIG_KEY_n) can run any git command. Write the git command out, ${USER}`
  }

  // -c core.sshCommand='rm -rf ~' fetch: a config key git runs as a command is read as one.
  if (RUNS_COMMAND.test(key)) {
    const why = value === undefined ? 'its value is read from a variable the guard cannot see' : refusal(value.replace(/^\s*!/, ''))?.[1]

    return why === undefined ? undefined : `\`-c ${key}\` makes git run a guarded command: ${why}`
  }

  // Any command can start a gc (maintenance run, fetch, commit), which reads the expiry; any shorter than git's own is now too.
  if (/^gc\.(.+\.)?\w*expire\w*$/i.test(key) && !keepsGrace(key, value ?? '')) {
    return `\`${key}\` set for this one command makes the gc it starts delete unreachable commits or reflog entries with no grace period. Run it without that setting, ${USER}`
  }

  // ext:: runs its URL as a shell command once protocol.ext.allow (or protocol.allow) lets it; a hooks folder set for this one call
  // runs whatever that folder holds, and an included file can set any of these keys.
  return (/^protocol\.(ext\.)?allow$/i.test(key) && !/^never$/i.test(value ?? '')) || /^(core\.hooksPath|include(if\..*)?\.path)$/i.test(key)
    ? `protocol.ext.allow, a hooks folder or an included config file set for this one command makes git run a shell command the guard cannot read. ${ASK}`
    : undefined
}
const settingOf = (word: string): [key: string, value: string] => {
  const at = word.indexOf('=')

  return at < 0 ? [word, ''] : [word.slice(0, at), word.slice(at + 1)]
}
// The same config from the environment: GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0='...', and GIT_CONFIG_GLOBAL or GIT_CONFIG_SYSTEM
// naming a file (/dev/null and an empty value name none). A name that only stands in quoted text (a commit message) is not read.
const ENV_CONFIG = /GIT_CONFIG_(KEY_\d+|VALUE_\d+|GLOBAL|SYSTEM|PARAMETERS)["'}]?(?:=|[ \t]+=[ \t]*)/gi
const ENV_VALUE = /(?:'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|[^\s;&|'"\\])*/y
// Nor is what echo prints to a file or the screen, unless the line loads a file into its environment.
const LOADS_ENV = /(?:^|[\s;&|(])(?:source|\.|eval|xargs)\s|\bset\s+-\w*[ao]|\b(?:env|export|declare|typeset)\s[^;&|\n]{0,200}\$/
const envConfigRefusal = (command: string): string | undefined => {
  const isLoaded = LOADS_ENV.test(command)
  const bare = withoutProse(command)
  const text = bare.replace(QUOTED, (quoted, at: number) =>
    /\sGIT_CONFIG_/i.test(quoted) && !/^["']\s*(?:(?:export|env)\s|\w+=)|[;&|\n]/i.test(quoted)
      ? '""'
      : !isLoaded &&
          /^["']GIT_CONFIG_\w+=[^\s;&|]*["']$/i.test(quoted) &&
          /(?:^|[;&|\n])\s*(?:echo|printf)(?:\s+-\w+)*\s+$/.test(bare.slice(Math.max(at - 60, 0), at)) &&
          /^[ \t]*(?:>>?[ \t]*[^\s;&|()]+[ \t]*)?(?:[;&\n]|$)/.test(bare.slice(at + quoted.length, at + quoted.length + 300))
        ? '""'
        : quoted,
  )
  // A new, empty file that nothing in the command fills.
  const isNew = (value: string, name: string) => /^"?\$\(\s*mktemp(?:\s[^()\n;&|\x60]*)?\)(?=[\s;&|"']|$)/.test(value) && !new RegExp(String.raw`\$\{?GIT_CONFIG_${name}\b`, 'i').test(command)
  const keys = new Map<string, string>()
  const values = new Map<string, string[]>()

  for (const { 0: whole, 1: name = '', index } of text.matchAll(ENV_CONFIG)) {
    const quote = /["']/.exec(text[index - 1] ?? '')?.[0]
    const rest = text.slice(index + whole.length, index + whole.length + 1000)
    // env "GIT_CONFIG_VALUE_0=rm -rf ~" ends at its quote; in bash -c "..." the quotes inside may be escaped.
    const inner = (quote === undefined ? rest : (rest.split(quote)[0] ?? '')).replace(/^\\["'][\s\S]*/, escaped => escaped.replace(/\\(["'])/g, '$1'))

    ENV_VALUE.lastIndex = 0

    const value = unquoted(ENV_VALUE.exec(inner)?.[0] ?? '')
    const [kind = '', number = ''] = name.toUpperCase().split('_')

    if (kind === 'KEY') {
      keys.set(number, value)
    } else if (kind === 'VALUE') {
      values.set(number, [...(values.get(number) ?? []), value, ...(quote === undefined ? [] : [inner])])
    } else if (kind === 'PARAMETERS' ? value.split(/['"\s]+/).some(part => settingRefusal(settingOf(part)[0], undefined) !== undefined) : !/^(\/dev\/null|nul)?$/i.test(value) && !isNew(rest, name)) {
      return `GIT_CONFIG_${name} loads git config the guard cannot read, and config can run any command. Run git without it, or with /dev/null, ${USER}`
    }
  }

  for (const [number, key] of keys) {
    const why = (values.get(number) ?? [undefined]).map(value => settingRefusal(key, value)).find(why => why !== undefined)

    if (why !== undefined) {
      return why
    }
  }

  return undefined
}

const pushRefusal = (rest: Args): string | undefined => {
  let isForce = false
  let isDelete = false
  let isAll = false
  const positional: string[] = []

  for (let i = 0; i < rest.length; i++) {
    const word = rest[i] ?? ''

    if (word === '--') {
      positional.push(...rest.slice(i + 1))
      break
    }

    if (!isFlag(word)) {
      positional.push(word)
      continue
    }

    if (isLong(word, 'mirror')) {
      return `\`git push --mirror\` overwrites and deletes every branch on the remote, main too. Push the branches you mean by name, ${USER}`
    }

    const letters = shortLetters(word, 'o')

    // An option whose value is the next word: -o, also bundled (-fo ci.skip), and these by any prefix.
    if ((letters.endsWith('o') && word === `-${letters}`) || (!word.includes('=') && isLong(word, 'repo', 'push-option', 'receive-pack', 'exec', 'recurse-submodules'))) {
      i++
    }

    isForce ||= letters.includes('f') || isLong(word, 'force', 'force-with-lease')
    // --prune deletes remote branches the refspecs do not list.
    isDelete ||= letters.includes('d') || isLong(word, 'delete', 'prune')
    isAll ||= isLong(word, 'all', 'branches')
  }

  // The first word is the remote; with no refspec git pushes the current branch, which can be main.
  const specs = positional.slice(1)
  // The refspec : (+: to force) is every branch that both sides have.
  const isOpen = isAll || specs.length === 0 || specs.some(spec => /^\+?:$/.test(spec))

  if (isDelete && (isOpen || specs.some(isGuarded))) {
    return `this deletes main, master, a release branch, or a branch the guard cannot name. Delete only feature branches, by name, ${USER}`
  }

  const targets = specs.map(spec => {
    const isPlus = spec.startsWith('+')
    const bare = spec.replace(/^\+/, '')
    const at = bare.lastIndexOf(':')
    const source = at < 0 ? bare : bare.slice(0, at)
    const target = at < 0 ? bare : bare.slice(at + 1)

    return { isPlus, isDelete: at >= 0 && source === '', target }
  })

  if (targets.some(one => one.isDelete && isGuarded(one.target))) {
    return `\`:branch\` deletes main, master, a release branch, or a branch the guard cannot name. ${ASK}`
  }

  if ((isForce && (isOpen || targets.some(one => isGuarded(one.target)))) || targets.some(one => one.isPlus && isGuarded(one.target)) || specs.includes('+:')) {
    return `a force push to main, master, a release branch, or a branch the guard cannot name (none given, HEAD, or one the shell fills in) rewrites shared history. Force-push only a feature branch, named outright (\`git push --force-with-lease origin my-branch\`), ${USER}`
  }

  return undefined
}

// git clean's or prune's -n or --dry-run, read in order, the last of them and --no-dry-run winning: a word after clean's -e or
// --exclude, or prune's --expire, is its value, and words after -- are paths.
const isDryRun = (rest: Args) => {
  let isDry = false

  for (let i = 0; i < rest.length; i++) {
    const word = rest[i] ?? ''

    if (word === '--') {
      break
    }

    const letters = shortLetters(word, 'e')

    if (isLong(word, 'no-dry-run')) {
      isDry = false
    } else if (isPlainLong(word, 'dry-run') || letters.includes('n')) {
      isDry = true
    }

    if ((letters.endsWith('e') && word === `-${letters}`) || (isLong(word, 'exclude', 'expire') && !word.includes('='))) {
      i++
    }
  }

  return isDry
}

// Options whose value git runs as a command, long and short: rebase --exec, fetch --upload-pack, clone -u, push --receive-pack.
const UPLOAD_PACK = [['upload-pack', 'exec'], ''] as const
const GIT_RUNS: ReadonlyMap<string, readonly [long: readonly string[], short: string]> = new Map([
  ['rebase', [['exec'], 'x']],
  ['push', [['receive-pack', 'exec'], '']],
  ['send-pack', [['receive-pack', 'exec'], '']],
  ['fetch', UPLOAD_PACK],
  ['fetch-pack', UPLOAD_PACK],
  ['pull', UPLOAD_PACK],
  ['ls-remote', UPLOAD_PACK],
  ['archive', UPLOAD_PACK],
  ['clone', [['upload-pack'], 'u']],
  ['difftool', [['extcmd'], 'x']],
  ['grep', [['open-files-in-pager'], 'O']],
])

const gitRefusal = (args: Args, command: string, context = NO_CONTEXT, depth = 0): string | undefined => {
  const { global, sub, rest } = gitSplit(args)

  // Config set for this call (-c, --config-env, GIT_CONFIG_KEY_n, GIT_CONFIG_PARAMETERS) can make an alias, or turn a push into a
  // mirror or a force push.
  if (/GIT_CONFIG_(KEY_\d+|PARAMETERS)\b[^;&|\n]*alias\./i.test(command)) {
    return settingRefusal('alias.', '')
  }

  const settings = [
    ...global.map((word, i): [string, string | undefined] => {
      const [key, value] = settingOf(word.replace(/^--config-env=/i, ''))

      return [key, global[i - 1] === '--config-env' || word.startsWith('--config-env=') ? undefined : value]
    }),
    // git clone's own -c, set in the new repository before the fetch; no hooks at all (/dev/null) is the safe choice there.
    ...(sub?.toLowerCase() === 'clone' ? optionValues(rest, ['config'], 'c').map(settingOf) : []).filter(([key, value]) => !(/^core\.hooksPath$/i.test(key) && value === '/dev/null')),
  ]
  const why = settings.map(([key, value]) => settingRefusal(key, value)).find(why => why !== undefined)

  if (why !== undefined) {
    return why
  }

  if (args.some(word => /^ext::/i.test(word))) {
    return `an ext:: remote makes git run a shell command the guard cannot read. ${ASK}`
  }

  if (sub === undefined) {
    return undefined
  }

  // An alias saved now and run later in the same command (git config alias.p 'push --force' && git p): read what it runs.
  const alias = sub.toLowerCase() === 'config' ? rest.findIndex(word => /^alias\./i.test(word)) : -1
  const aliased = alias >= 0 ? rest[alias + 1] : undefined

  if (aliased !== undefined) {
    if (/^\s*!/.test(aliased) || isFilled(aliased)) {
      return `a git alias that runs a shell command, or one the shell fills in, can run anything. Write the command out, ${USER}`
    }

    const why = gitRefusal(aliasWords(aliased), '')

    if (why !== undefined) {
      return `the git alias runs a guarded command: ${why}`
    }
  }

  // An alias saved earlier in the same command (git config alias.p push && git p --force): read the call as the alias spells it,
  // and an alias of an alias too, a few levels deep.
  for (const body of context.aliases.get(sub.toLowerCase()) ?? []) {
    if (depth >= 4 || --context.left < 0) {
      return `git aliases nested this deep, or this many, in one command cannot be read. Write the git command out, ${USER}`
    }

    const why = gitRefusal([...global, ...aliasWords(body), ...rest], command, context, depth + 1)

    if (why !== undefined) {
      return `\`git ${sub}\` is an alias set in this command: ${why}`
    }
  }

  if (isFilled(sub)) {
    return `the git subcommand is filled in by the shell, so the guard cannot read it. Write it out, ${USER}`
  }

  // Commands git runs for you: git submodule foreach <cmd>, git bisect run <cmd>, and the options in GIT_RUNS.
  const lower = sub.toLowerCase()
  const first = rest.find(word => !isFlag(word)) ?? ''
  const [runsLong, runsShort] = GIT_RUNS.get(lower) ?? [[], '']
  const run =
    lower === 'submodule' && /^foreach$/i.test(first)
      ? rest.slice(rest.indexOf(first) + 1).filter(word => !/^(--recursive|-q|--quiet)$/.test(word)).join(' ')
      : lower === 'bisect' && /^run$/i.test(first)
        ? rest.slice(rest.indexOf(first) + 1).join(' ')
        : // grep's pager is attached (-Oless): the word after -O is what grep looks for.
          runsLong.length > 0
          ? optionValues(rest, runsLong, runsShort, lower === 'grep').join('\n')
          : ''

  // Each level reads the rest again: past a few, deny rather than read on.
  if (run.trim() !== '' && (command.match(/\bforeach\b|--ex|-[a-z]*x|\bbisect\s+run\b/gi)?.length ?? 0) > 8) {
    return `commands nested this deep under git cannot be read. Run them one at a time, ${USER}`
  }

  if (run.trim() !== '') {
    const inner = refusal(run)

    if (inner !== undefined) {
      return `\`git ${sub}\` runs a guarded command: ${inner[1]}`
    }
  }

  const words = rest.filter(word => !isFlag(word) && word !== '--')
  const letters = rest.map(word => shortLetters(word)).join('')
  const isForced = letters.includes('f') || rest.some(word => isLong(word, 'force', 'discard-changes'))
  // The paths come from a file, or from a listing of the whole tree: git ls-files -m | xargs git checkout --.
  const isListed = rest.some(word => isLong(word, 'pathspec-from-file')) || (context.listsTree && rest.includes(DYNAMIC)) || (context.treeNames.size > 0 && variablesOf(rest).some(name => context.treeNames.has(name)))
  // yes | git checkout -p: every hunk is answered from the pipe. With no path it asks about the whole tree.
  const isAnswered = context.isFed && (letters.includes('p') || rest.some(word => isLong(word, 'patch')))

  switch (sub.toLowerCase()) {
    case 'push':
      return global.some(word => /^(--config-env=)?(remote\.[^=]*\.(mirror|push)|push\.)/i.test(word)) ||
        /GIT_CONFIG_(KEY_\d+|PARAMETERS)\b[^;&|\n]*(remote\.|push\.)/i.test(command)
        ? `remote or push config set for this one command can turn the push into a mirror or a force push. Push without it, ${USER}`
        : pushRefusal(rest)
    case 'send-pack':
      return rest.some(word => isLong(word, 'stdin')) ? `\`git send-pack --stdin\` pushes refs the guard cannot read. Push the branches you mean by name, ${USER}` : pushRefusal(rest)
    case 'update-ref':
      // -d, or a new value of all zeros, deletes the ref and its reflog; refs/stash is every stash.
      return rest.some(word => isLong(word, 'stdin')) ||
        ((letters.includes('d') || /^0{40,}$/.test(words[1] ?? '')) && (isGuarded(words[0] ?? '') || rest.includes(DYNAMIC) || /^refs\/stash$/i.test(words[0] ?? '')))
        ? `this deletes main, master, a release branch, the stash, or a ref the guard cannot name, with its reflog. ${ASK}`
        : undefined
    case 'switch':
      return isForced
        ? `\`git switch --force\` or \`--discard-changes\` discards every uncommitted change for good. ${STASH_FIRST} ${USER}`
        : undefined
    case 'submodule':
      // update --force checks every submodule out again over its changes, or those named; an option's value names none.
      if (
        /^update$/i.test(words[0] ?? '') &&
        isForced &&
        rest.filter((word, i) => !isFlag(word) && !/^(--reference|--depth|--filter|--jobs|-j)$/.test(rest[i - 1] ?? '')).slice(1).every(isWholeTree)
      ) {
        return `\`git submodule update --force\` discards every submodule's uncommitted changes for good. Run \`git submodule update --init --recursive\` without --force, or name the submodule, ${USER}`
      }

      // deinit --force --all removes every submodule's working tree, local changes included.
      // A path of . or :/ (the top folder) names every submodule, like --all.
      return /^deinit$/i.test(words[0] ?? '') && isForced && rest.some(word => isLong(word, 'all') || /^(\.[\\/]?|:\/)$/.test(word))
        ? `\`git submodule deinit --force --all\` removes every submodule's working tree and its uncommitted changes for good. Deinit the one you mean, ${USER}`
        : undefined
    case 'reset':
      // --merge resets a staged file, and the working copy with it, as --hard does.
      return rest.some(word => isLong(word, 'hard', 'merge'))
        ? `\`git reset --hard\` (or \`--merge\`, for what is staged) discards uncommitted changes for good, and the hook cannot see whether there are any. ${STASH_FIRST} ${USER}`
        : undefined
    case 'checkout':
      return isForced || discardsTree(words) || isListed || (isAnswered && (!rest.includes('--') || rest.at(-1) === '--'))
        ? `\`git checkout\` of the whole tree (\`.\`), or with --force, discards every uncommitted change for good. ${STASH_FIRST} or restore single files by name, ${USER}`
        : undefined
    case 'restore': {
      const isStagedOnly =
        rest.some(word => isPlainLong(word, 'staged') || shortLetters(word, 's').includes('S')) &&
        !rest.some(word => isLong(word, 'worktree') || shortLetters(word, 's').includes('W'))

      // The word after -s is the source, not a path.
      return !isStagedOnly && (discardsTree(words) || isListed || (isAnswered && !rest.some((word, i) => !isFlag(word) && word !== '--' && !/^(-\w*s|--so[a-z]*)$/.test(rest[i - 1] ?? ''))))
        ? `\`git restore\` of the whole tree (\`.\`) discards every uncommitted change for good. ${STASH_FIRST} or restore single files by name, ${USER}`
        : undefined
    }
    case 'clean':
      return isDryRun(rest)
        ? undefined
        : `\`git clean\` deletes untracked files (and with -x ignored ones such as .env) for good. Run \`git clean -n\` to list them, then delete the ones you mean by name, ${USER}`
    case 'branch':
      return (letters.includes('D') || ((letters.includes('d') || rest.some(word => isLong(word, 'delete'))) && (letters.includes('f') || rest.some(word => isLong(word, 'force'))))) &&
        words.some(isGuarded)
        ? `this force-deletes main, master, a release branch, or a branch the guard cannot name. ${ASK}`
        : undefined
    case 'read-tree':
      // -u with --reset overwrites the working tree like reset --hard.
      return rest.some(word => shortLetters(word).includes('u')) && rest.some(word => isLong(word, 'reset'))
        ? `\`git read-tree -u --reset\` overwrites uncommitted changes for good. ${STASH_FIRST} ${USER}`
        : undefined
    case 'checkout-index':
      return isForced
        ? `\`git checkout-index -f\` overwrites uncommitted changes for good. ${STASH_FIRST} ${USER}`
        : undefined
    case 'config':
      // Saved now, used by a later push or fetch: a mirror remote, a push refspec that forces (+), deletes (:x) or matches every
      // branch (*), and a key git runs as a command.
      for (const [i, word] of rest.entries()) {
        const value = rest[i + 1]

        if (value === undefined) {
          break
        }

        if (
          (/^remote\..+\.mirror$/i.test(word) && !/^(false|no|off|0)$/i.test(value)) ||
          (/^remote\..+\.push$/i.test(word) && (/^[+:]/.test(value) || value.includes('*') || isFilled(value) || mapsOntoProtected(value)))
        ) {
          return `a remote saved as a mirror, or with a push refspec that forces, deletes or matches every branch, makes a later \`git push\` overwrite or delete main. Push the branches you mean by name, ${USER}`
        }

        if ((/^protocol\.(ext\.)?allow$/i.test(word) && !/^never$/i.test(value)) || (/^core\.hooksPath$/i.test(word) && /[;&|\n]/.test(command))) {
          return `\`git config ${word}\` lets git run a shell command the guard cannot read (an ext:: remote, or the hooks in that folder). ${ASK}`
        }

        // Saved now, a later plain `git gc` prunes with it: any expiry but never, as with -c.
        if (/^gc\.(.+\.)?\w*expire\w*$/i.test(word) && !/^never$/i.test(value)) {
          return `\`git config ${word}\` makes a later \`git gc\` delete unreachable commits or reflog entries with no grace period. Leave git's default, ${USER}`
        }

        const inner = RUNS_COMMAND.test(word) ? refusal(value.replace(/^\s*!/, '')) : undefined

        if (inner !== undefined) {
          return `\`git config ${word}\` makes git run a guarded command: ${inner[1]}`
        }
      }

      return undefined
    case 'remote':
      // --mirror and --mirror=push make every later push a mirror push.
      return /^add$/i.test(words[0] ?? '') && rest.some(word => isLong(word, 'mirror') && !/=fetch$/i.test(word))
        ? `\`git remote add --mirror\` makes every later \`git push\` to it a mirror push, which overwrites and deletes every branch there. ${ASK}`
        : undefined
    case 'filter-branch':
    case 'filter-repo':
      return `\`git ${sub}\` rewrites every commit in the repository. ${ASK}`
    case 'reflog':
      return /^(expire|delete)$/i.test(words[0] ?? '')
        ? `\`git reflog ${words[0]}\` drops the record that lets lost commits be recovered. ${ASK}`
        : undefined
    case 'gc':
      // Any expiry but never: --prune=1.second.ago is now too.
      return rest.some(word => /^--p[^=]*=(?!never$)/i.test(word)) || global.some(word => /^gc\.(.+\.)?\w*expire\w*=(?!never$)/i.test(word)) || /GIT_CONFIG_(KEY_\d+|PARAMETERS)=\S*gc\.\S*expire/i.test(command)
        ? `\`git gc --prune=now\` deletes unreachable commits at once, with no grace period to recover them. Run \`git gc\` without it, ${USER}`
        : undefined
    case 'repack':
      // -a -d drops the packed objects nothing refers to; -A, -k and --cruft keep them, unless told when they expire.
      return (letters.includes('a') && letters.includes('d') && !letters.includes('k') && !rest.some(word => isPlainLong(word, 'keep-unreachable', 'cruft'))) ||
        rest.some(word => /^--(u|cruft-)[^=]*(=(?!never$)|$)/i.test(word))
        ? `\`git repack -a -d\`, or one with an expiry, deletes unreachable commits at once. Run \`git gc\` or \`git repack -A -d\`, which keep them, ${USER}`
        : undefined
    case 'prune':
      return isDryRun(rest)
        ? undefined
        : `\`git prune\` deletes unreachable commits at once. Run \`git gc\`, which keeps a grace period, ${USER}`
    case 'stash':
      return /^(clear|drop)$/i.test(words[0] ?? '')
        ? `\`git stash ${words[0]}\` throws saved work away. Leave the stash, or apply it (\`git stash apply\`) to check it first, ${USER}`
        : undefined
    case 'worktree':
      return (/^remove$/i.test(words[0] ?? '') || isFilled(words[0] ?? '')) && isForced
        ? `\`git worktree remove --force\` deletes the worktree's uncommitted and untracked files. Commit or stash there first, then remove it without --force, ${USER}`
        : undefined
    case 'rm':
      // -f drops changes not yet committed; of the whole tree it is every one. --cached leaves the files in the working tree.
      return isForced && !rest.slice(0, rest.includes('--') ? rest.indexOf('--') : undefined).some(word => isPlainLong(word, 'cached')) && (isListed || discardsTree(words.filter(word => !/^-/.test(word))))
        ? `\`git rm -f\` of the whole tree deletes every file with its uncommitted changes. Remove the files you mean by name, ${USER}`
        : undefined
    default:
      return undefined
  }
}

// ---- files and disks ----

const DELETER = /^(.*[\\/])?(rm|remove-item|ri|del|erase|rd|rmdir|unlink)(\.exe)?$/i
// cmd's del, erase, rd and rmdir take /s; rm and PowerShell's aliases take -r, -R, --recursive, -Recurse.
const CMD_STYLE = /^(.*[\\/])?(del|erase|rd|rmdir)(\.exe)?$/i
// cmd reads a built-in's name up to its first /: rd/s/q x is rd /s /q x.
const CMD_JOINED = /^(del|erase|rd|rmdir)(\/\w)+$/i
const CMD_JOINED_RECURSIVE = /^(del|erase|rd|rmdir)(\/\w)*\/s(\/\w)*$/i
// -Recurse:$true and -Recurse:1 too, not -Recurse:$false. GNU rm takes any prefix of --recursive (--r): no other option starts so.
const isRecursive = (word: string) =>
  // -P, -W and -x are macOS and BSD rm's.
  /^-(?=[^rR]*[rR])[fiIrRdvPWx]+$/.test(word) || /^--r/.test(word) || /^-r(e(c(u(r(s(e)?)?)?)?)?)?(:(?!\$?false$|0$).*)?$/i.test(word)
// cmd's /s, also run together with others (/s/q).
const isCmdRecursive = (word: string) => /^(\/\w)*\/s(\/\w)*$/i.test(word)

// A home or system folder written as a variable is read as the place it names.
const KNOWN_PLACES: readonly (readonly [RegExp, string])[] = [
  [/\$env:HOMEDRIVE\$env:HOMEPATH|%HOMEDRIVE%%HOMEPATH%/gi, '~'],
  // ${HOME%/}, ${HOME:-x}, ${HOME#x}: still the home folder.
  [/\$\{(HOME|USERPROFILE|HOMEPATH)[^\w}][^}]*\}/gi, '~'],
  // A } is taken only with its own {: in ${DIR:-$HOME} it closes the outer one.
  [/\$\{(HOME|USERPROFILE|HOMEPATH)\}|\$(HOME|USERPROFILE|HOMEPATH)(?!\w)|\$env:(HOME|USERPROFILE|HOMEPATH)(?!\w)|\$\{env:(HOME|USERPROFILE|HOMEPATH)\}|%(USERPROFILE|HOME|HOMEPATH)%/gi, '~'],
  [/\$env:(SystemRoot|windir)(?!\w)|%(SystemRoot|windir)%/gi, 'C:/Windows'],
  [/\$\{env:ProgramFiles\(x86\)\}|\$env:ProgramFiles(?!\w)|%ProgramFiles(\(x86\))?%/gi, 'C:/Program Files'],
  [/\$env:ProgramData(?!\w)|%ProgramData%/gi, 'C:/ProgramData'],
  [/\$env:(SystemDrive|HOMEDRIVE)(?!\w)|%(SystemDrive|HOMEDRIVE)%/gi, 'C:'],
  // Temp and app-data folders are always set: "$TMPDIR"/* is the temp folder's contents.
  [/\$\{?(TMPDIR|TEMP|TMP)\}?(?!\w)|\$env:(TEMP|TMP|TMPDIR|LOCALAPPDATA)(?!\w)|\$\{env:(TEMP|TMP|LOCALAPPDATA)\}|%(TEMP|TMP|LOCALAPPDATA)%/gi, 'tmp'],
  // ${DIR:?} stops on an empty DIR; ${DIR:-x} is x when DIR is empty.
  [/\$\{\w+:\?[^}]*\}/g, 'x'],
  // ${PWD%/*} cuts the working folder's last part: its parent.
  [/\$\{PWD%[^}]*\}/g, '..'],
  [/\$\{\w+:?[-=]([^}]+)\}/g, '$1'],
  // Once more for a default inside a default: ${A:-${B:-$HOME}}.
  [/\$\{\w+:?[-=]([^}]+)\}/g, '$1'],
]
const withKnownPlaces = (path: string) => KNOWN_PLACES.reduce((text, [find, place]) => text.replace(find, place), path)
// Any other variable or substitution: it can be empty ("$DIR/" is then /) or a name ("/home/$USER").
const UNKNOWN_PART = /\$\{[^}]*\}|\$env:\w+|\$\w+|%\w+%|\0/gi

// A path as one spelling: forward slashes, a drive as C:, . and .. folded away, and no trailing / or glob of everything.
const plainPlace = (path: string, isVariable: boolean) => {
  let place = path
    .trim()
    // PowerShell's provider prefix (FileSystem::C:\), \\?\C:\, and an admin share (\\host\C$\) name the same drive.
    .replace(/^(microsoft\.powershell\.core[\\/])?filesystem::/i, '')
    .replace(/^[\\/]{2}[?.][\\/](UNC[\\/])?/i, (_, unc: string | undefined) => (unc === undefined ? '' : '\\\\'))
    .replace(/^[\\/]{2}[^\\/]+[\\/]+([a-z])\$(?=[\\/]|$)/i, '$1:')
    .replace(/[\\/]+/g, '/')
  // Git Bash's /c, WSL's /mnt/c and Cygwin's /cygdrive/c are drive C:. A one-letter folder after a variable that may be empty is not.
  place = place.replace(isVariable ? /^\/(?:mnt|cygdrive)\/([a-z])(?=\/|$)/i : /^\/(?:(?:mnt|cygdrive)\/)?([a-z])(?=\/|$)/i, '$1:')
  // A trailing /, /*, /.* or /. deletes what the folder holds.
  // So does a trailing glob made only of wildcards: /?*, /.[!.]*, /*.*. Segment by segment, so it stays linear.
  const parts = place.split('/')

  while (parts.length > 1 && /^(\.?(\*|\?|\[[^\]]*\])([*?.]|\[[^\]]*\])*|\.|)$/.test(parts.at(-1) ?? '')) {
    parts.pop()
  }

  return folded(parts.join('/') || (place.startsWith('/') ? '/' : ''))
}
// Folders below a top-level one that the system or its services cannot run without. Not those that hold caches, logs or what the
// user put there (/var/cache, /usr/local/go, C:\Windows\Temp).
const SYSTEM_FOLDER =
  /^(\/usr\/(s?bin|lib\w*|local|share|include)|\/var\/lib|\/boot\/[^/]+|\/etc\/(ssl|ssh|pam\.d|systemd|security)|\/system\/[^/]+|\/library\/(?!(caches|logs)$)[^/]+|\/private\/(etc|var)|[a-z]:\/windows\/(system|system32|syswow64|winsxs|servicing|boot|fonts|inf))$/i
const placeOf = (path: string, isVariable: boolean) => {
  const place = plainPlace(path, isVariable)

  if (place === '/' || /^[a-z]:$/i.test(place)) {
    return 'the root of a drive'
  }

  if (/^~[^/]*$/.test(place) || /^(\/(home|users)|[a-z]:\/users)\/[^/]+$/i.test(place)) {
    return 'a home folder'
  }

  if (/(^|\/)\.\.$/.test(place)) {
    return 'a parent folder'
  }

  if (!isVariable && SYSTEM_FOLDER.test(place)) {
    return 'a system folder'
  }

  // A top-level folder written out (/usr, C:\Windows); after a variable that may be empty, "$DIR/build" is left alone.
  return !isVariable && /^(\/[^/]+|[a-z]:\/[^/]+)$/i.test(place) ? 'a top-level system folder' : undefined
}

// Why deleting `target` recursively is not allowed, if it is not. `isAfterSubstitution`: the word stood right after an unquoted
// substitution ($(pwd)/build), so it is a path's end, not a path from the root.
const placeRefusal = (target: string, isAfterSubstitution: boolean): string | undefined => {
  if (target === DYNAMIC) {
    return undefined
  }

  const known = withKnownPlaces(target)
  const isVariable = isAfterSubstitution || new RegExp(UNKNOWN_PART.source, 'i').test(known)
  // Read with each unknown part empty, then as a name.
  const what = placeOf(known.replace(UNKNOWN_PART, ''), isVariable) ?? placeOf(known.replace(UNKNOWN_PART, 'x'), isVariable)

  return what === undefined ? undefined : `\`${target.replaceAll('\0', '$(...)')}\` ${isVariable ? 'can be' : 'is'} ${what}`
}

// The session's folder, as an absolute path and from ~, set before each command is read: most often the project.
// When the session names none, only this check is lost; . and * are denied without it.
let project: string[] = []
const HOME_FOLDER = /^(\/(home|users)\/[^/]+|[a-z]:\/users\/[^/]+|\/root)(?=\/)/i
const setProject = (cwd: string) => {
  const place = plainPlace(cwd, false).toLowerCase()

  project = [place, place.replace(HOME_FOLDER, '~')]
}
// Whether a path is the project or a folder above it.
const holdsProject = (path: string) => {
  const place = plainPlace(withKnownPlaces(path), false).toLowerCase()

  return /^([\\/~]|[a-z]:)/.test(place) && project.some(folder => folder === place || folder.startsWith(`${place}/`))
}

// The working folder's whole contents: ., ./, *, ./*, .*, and any glob made only of wildcards (?*, **, .[!.]*), also as every
// subfolder (*/, */*). $PWD and (Get-Location) are the working folder.
const WILD = String.raw`(?:\.?(?:\*|\?|\[[^\]]*\])(?:[*?.]|\[[^\]]*\])*)`
const WHOLE_FOLDER = new RegExp(String.raw`^(\.[\\/]*)?(${WILD}([\\/]+${WILD})*[\\/]*)?$`)
// Also with its . and .. folded away: ././*, src/../*.
const isWholeFolder = (target: string) => {
  const path = target.replace(/^(\$\{?PWD\}?|\$env:PWD|\((get-location|gl|pwd)\))(\.(Path|ProviderPath))?(?![\w])[\\/]?/i, './')

  return target !== '' && (WHOLE_FOLDER.test(path) || WHOLE_FOLDER.test(folded(path.replace(/\\/g, '/'))))
}

// Where the command's cd, pushd or Set-Location goes, if that is a root, home, parent or top-level folder; cd with no folder or an
// empty variable goes home. `isMoved`: the command changes folder at all.
// cd into a folder mktemp makes: cd "$(mktemp -d)". Read at the cd, not anywhere in the command.
const MKTEMP_CD = /(^|[\s;&|(])(cd|chdir|pushd)\s+["']?\$\(\s*mktemp\b/i
// `folders`: where each delete runs, for each one the cds before it write out.
type Cwd = { danger: string | undefined; isMoved: boolean; folders: readonly string[] }
// The steps of a line that change where a later delete runs: a group, what joins two commands, a move and its undo, and a delete.
const STEP =
  /[(){}]|\|\|\s*(?:(?:true|:)(?=\s*(?:[;\n&)}]|$)))?|&&|(?<=[^\s;&|({=<>][ \t]*)&(?![&>])|[;\n]|(?<![\w$-])!\s*(?=(?:cd|chdir|pushd)\s)|(?<=[\s;])(?:else|elif|fi)(?![\w.-])|(?<=^|[\s;&|(])(?:cd|chdir|pushd|set-location|sl|push-location|popd|pop-location)(?![\w.-])|(?<=^|[\s;&|(\\/])(?:rm|remove-item|ri|del|erase|rd|rmdir|find|robocopy|rsync)(?:\.exe)?(?=\s)/gi
const STATEMENT = /[^;&|\n)]*/y
const WALKS_AND_DELETES = /\s(-delete|--del\S*|-(exec|ok)(dir)?|\/{1,2}(mir|purge))(?=\s|$)/i
// Whether each whole-folder delete of the line (the first delete, when none names a whole folder) runs in a folder moved to: a cd in a
// ( ) ends with it, popd and cd - go back, a cd to the project is no move, and what follows || or a negated cd runs when the cd failed.
// Nor does a cd count that ran in the background (cd build & rm), or whose failure is waved through (cd build || true).
// shortcut: a cd that fails before a ; or a newline is taken to work (cd dist; rm -rf *); deny it too if that bites.
const isMovedAtDeletes = (command: string) => {
  const mask = masked(command)
  const groups: { isMoved: boolean; before: boolean }[] = []
  const folders: boolean[] = []
  const deletes: { isWhole: boolean; isMoved: boolean }[] = []
  let isMoved = false
  let depth = 0
  let failed: { depth: number; isMoved: boolean } | undefined
  let readTo = 0
  // Whether the line had moved before the list it is in, and before the cd just read; and a negated cd, until its fi or its list's end.
  let before = false
  let beforeMove: boolean | undefined
  let negated: { isIf: boolean } | undefined

  for (const { 0: step, index } of command.matchAll(STEP)) {
    const beforeLastMove = beforeMove

    beforeMove = undefined

    if (step === '(' || step === '{') {
      depth++

      if (step === '(') {
        groups.push({ isMoved, before })
        before = isMoved
      }
    } else if (step === ')' || step === '}') {
      depth--

      const group = step === ')' ? groups.pop() : undefined

      isMoved = group?.isMoved ?? isMoved
      before = group?.before ?? before
    } else if (step.startsWith('||')) {
      failed ??= { depth, isMoved: /(true|:)$/.test(step) ? (beforeLastMove ?? isMoved) : isMoved }
      isMoved = false
    } else if (step === '&') {
      // One in quotes (a URL's) ends nothing.
      if (mask[index] === '&') {
        isMoved = before
        failed = undefined
      }
    } else if (step.startsWith('!')) {
      negated = { isIf: /\bif\s+$/.test(command.slice(Math.max(index - 10, 0), index)) }
    } else if (/^(else|elif|fi)$/i.test(step)) {
      isMoved ||= negated?.isIf === true
      negated = undefined
    } else if (/^(&&|;|\n)$/.test(step)) {
      if (failed !== undefined && depth <= failed.depth) {
        isMoved = failed.isMoved
        failed = undefined
      }

      if (step !== '&&') {
        if (negated?.isIf === false) {
          isMoved = true
          negated = undefined
        }

        before = isMoved
      }
    } else if (/^pop/i.test(step)) {
      isMoved = folders.pop() ?? false
    } else if (/^(cd|chdir|pushd|set-location|sl|push-location)$/i.test(step)) {
      beforeMove = isMoved

      if (/^push/i.test(step)) {
        folders.push(isMoved)
      }

      const target = MOVE_TARGET.exec(command.slice(index, index + 1000))?.[1]?.replace(/["']/g, '')

      if (target !== undefined && (target === '-' || holdsProject(target) || /^\$\(|^\x60|^\$\{?(OLDPWD|CLAUDE_PROJECT_DIR)\b/.test(target))) {
        isMoved = MKTEMP_CD.test(command.slice(index, index + 1000))
      } else if (target !== undefined && !isFilled(target) && folded(target.replace(/\\/g, '/')) !== '') {
        isMoved = negated === undefined
      }
    } else if (index >= readTo) {
      STATEMENT.lastIndex = index

      const statement = STATEMENT.exec(command)?.[0] ?? ''

      readTo = index + statement.length
      deletes.push({
        isMoved,
        isWhole: (!/^(find|robocopy|rsync)/i.test(step) || WALKS_AND_DELETES.test(statement)) && statement.split(/\s+/).some(word => isWholeFolder(word.replace(/["']/g, ''))),
      })
    }
  }

  const whole = deletes.filter(one => one.isWhole)

  return (whole.length > 0 ? whole : deletes.slice(0, 1)).every(one => one.isMoved)
}
const cwdOf = (command: string): Cwd => {
  const moves = invocations(command, /^(.*[\\/])?(cd|chdir|pushd|set-location|sl|push-location)$/i, true)
  const danger = moves
    .map(args => {
      const target = args.find(word => !isFlag(word) && word !== DYNAMIC)

      if (target === undefined) {
        return args.includes(DYNAMIC) ? undefined : '`cd` with no folder goes to the home folder'
      }

      const known = withKnownPlaces(target)

      // A variable may be empty (cd $DIR is cd); a command's output may not fail empty in practice: cd "$(mktemp -d)".
      return known.replace(UNKNOWN_PART, '').trim() === '' && !known.includes('\0') ?`\`cd ${target}\` goes home when it is empty` : placeRefusal(target, false)
    })
    .find(why => why !== undefined)

  // A move counts only to a folder written out (not ., ././ or src/.., not one the shell fills in: cd "$(git rev-parse --show-toplevel)"), and only
  // when it comes before the first delete: rm -rf * .*; cd src deletes where it started.
  // shortcut: positions are read in the text, so a delete word in an earlier path counts as a delete; that only denies more.
  const firstMove = command.search(/(^|[\s;&|(])(cd|chdir|pushd|set-location|sl|push-location)\s/i)
  // A delete named by path (/bin/rm, \rm) counts too; when none is found, the move is not trusted.
  const firstDelete = command.search(/(^|[\s;&|(\\/])(rm|remove-item|ri|del|erase|rd|rmdir|find|robocopy|rsync)(\.exe)?\s/i)
  const isMoved =
    moves.some(args => {
      const target = args.find(word => !isFlag(word))

      // A new temporary folder is one: cd "$(mktemp -d)".
      return target !== undefined && (!isFilled(target) || ((target === DYNAMIC || target.includes('\0')) && MKTEMP_CD.test(command))) && folded(target.replace(/\\/g, '/')) !== ''
    }) &&
    (firstDelete < 0 ? firstMove >= 0 && !/(^|[\s;&|(])(rm|remove-item|ri|del|erase|rd|rmdir)\b/i.test(command.slice(0, firstMove)) : firstMove < firstDelete) &&
    isMovedAtDeletes(command)

  return { danger, isMoved, folders: moves.length > 0 ? foldersAtDeletes(command) : [START] }
}

// A whole-folder delete (rm -rf *, Remove-Item -Recurse .) is read against the folder the command moved to; with no cd it is the
// working folder, which is most often the project. The project by its own path, or a folder above it, is denied wherever the command moved.
const folderRefusal = (target: string, cwd: Cwd): string | undefined =>
  holdsProject(target) || /^(\$\{?(CLAUDE_PROJECT_DIR|OLDPWD)\}?|\$\{?env:CLAUDE_PROJECT_DIR\}?)[\\/]?(\*|\.\*|\.)?$/i.test(target)
    ? `\`${target}\` is the whole project, or the folder before the last cd: a recursive delete of it cannot be undone. Delete the folders you mean by name, ${USER}`
    : !isWholeFolder(target)
    ? movedRefusal(target, cwd)
    : cwd.danger !== undefined
      ? `\`${target}\` after ${cwd.danger.replace(/^`([^`]*)` (is|can be)/, '`cd $1`, which $2')}: a recursive delete there cannot be undone. Name the folder outright, ${USER}`
      : !cwd.isMoved
        ? `\`${target}\` is everything in the working folder, which is most often the project: a recursive delete of it cannot be undone. Delete the folders you mean by name (\`rm -rf ./build ./dist\`), or \`cd\` into the folder first, ${USER}`
        : undefined

// A name is read from the folder the command moved to: cd / && rm -rf home is rm -rf /home.
const movedRefusal = (target: string, cwd: Cwd): string | undefined => {
  // One that starts with what the shell fills in may be a full path (D=$(mktemp -d); cd /; rm -rf "$D").
  if (/^([\\/~$%`\0-]|[a-z]:)/i.test(target) || target === DYNAMIC) {
    return undefined
  }

  // Written up to a variable: cd / && rm -rf home/$X is rm -rf /home/$X. The project by such a path is not looked for, as by a full one.
  const isPart = isFilled(target)

  if (cwd.folders.length > MOST_FOLDERS) {
    return `a recursive delete after a cd into this many folders cannot be read, and cannot be undone. Split the command up, ${USER}`
  }

  for (const folder of cwd.folders) {
    const isFromStart = folder.startsWith(START)

    // An empty name ("") deletes nothing.
    if (isFromStart && ((project[0] ?? '') === '' || target.trim() === '')) {
      continue
    }

    const path = `${folder.replace(START, () => project[0] ?? '').replace(/[\\/]+$/, '')}/${target}`
    const what = (isFromStart ? undefined : placeRefusal(path, false)) ?? (!isPart && holdsProject(path) ? `\`${path}\` is the whole project` : undefined)

    if (what !== undefined) {
      return `${what}: a recursive delete there cannot be undone. Name the folder outright, ${USER}`
    }
  }

  return undefined
}

// A repository's .git folder (or all it holds, its objects or refs) is every commit, branch and stash not pushed.
// A glob that matches .git (.g*, .gi?, *git, .g*/objects) deletes it too. PowerShell's * and ? match a leading dot; a glob of
// wildcards only (build/*) is read as the folder's contents elsewhere.
// A glob part as a regex; undefined when it is too long or not one, which reads as a match.
const globRegex = (part: string) => {
  const source = part.replace(/\*+/g, '*').replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.').replace(/\[!/g, '[^')

  try {
    return part.length > 200 ? undefined : new RegExp(`^${source}$`, 'i')
  } catch {
    return undefined
  }
}
const globMatchesGit = (target: string) =>
  target.split(/[\\/]/).some(part => {
    if (!/[*?[]/.test(part) || !/[^*?]/.test(part)) {
      return false
    }

    return globRegex(part)?.test('.git') ?? true
  }) || isHistoryGlob(target)
// Right after a .git folder, a glob that may match objects, refs, logs, packed-refs or HEAD (.git/o*, .git/r?fs, .git/*) is history too.
const isHistoryGlob = (path: string) =>
  [path, resolved(path)].some(path => path.split(/[\\/]+/).some((part, i, parts) => i > 0 && /[*?[]/.test(part) && /\.git$/i.test(parts[i - 1] ?? '') && ['objects', 'refs', 'logs', 'reftable', 'packed-refs', 'HEAD'].some(name => globRegex(part)?.test(name) ?? true)))
const gitDirRefusal = (target: string) =>
  (/(^|[\\/])\.git([\\/]+(objects|refs|logs|reftable)([\\/].*)?)?[\\/]*(\*|\.\*)?$/i.test(tidy(target)) || /(^|[\\/])\.git([\\/]+(objects|refs|logs|reftable)([\\/].*)?)?[\\/]*(\*|\.\*)?$/i.test(resolved(target)) || isGitFolder(target) || (globMatchesGit(target) && !isWholeFolder(target)))
    ? `\`${target}\` is a repository's history: every commit, branch and stash not pushed is lost with it. Delete it only if the user asks, ${USER}`
    : undefined

// A file of a repository's history in .git, a bare repo.git or $GIT_DIR: its objects, refs (or reftable), packed-refs or HEAD, or its
// logs (the reflog, and the only list of the stashes under the newest). A *.lock is git's own leftover. A submodule's and a worktree's are kept
// in .git/modules/<name> and .git/worktrees/<name>.
const GIT_DIR = String.raw`((^|[\\/])[^\\/]*\.git|^["']?\$(\{GIT_(COMMON_)?DIR\}|GIT_(COMMON_)?DIR\b|env:GIT_(COMMON_)?DIR\b))`
const GIT_HISTORY = new RegExp(String.raw`${GIT_DIR}[\\/]+((modules|worktrees)[\\/]+([^\\/]+[\\/]+){1,8}?)?((objects|refs|logs|reftable)([\\/]|$)|(packed-refs|HEAD)$)`, 'i')
// .git/./objects and .git//refs are .git/objects and .git/refs.
const tidy = (path: string) => path.replace(/[\\/]\.(?=[\\/])/g, '').replace(/([\\/])[\\/]+/g, '$1')
// .git/hooks/../objects is .git/objects: a .. takes off the part before it. Read as a stack, so it stays linear.
const resolved = (path: string) => {
  const parts: string[] = []

  for (const part of tidy(path).split(/[\\/]/)) {
    if (part === '..' && parts.length > 0 && !/^(\.\.?|)$/.test(parts.at(-1) ?? '')) {
      parts.pop()
    } else {
      parts.push(part)
    }
  }

  return parts.join('/')
}
const isGitHistory = (path: string) => (GIT_HISTORY.test(tidy(path)) || GIT_HISTORY.test(resolved(path)) || isHistoryGlob(path)) && !/\.lock$/i.test(path)
// The .git folder itself (or a bare repo.git).
const isGitFolder = (path: string) => [tidy(path), resolved(path)].some(path => new RegExp(String.raw`${GIT_DIR}[\\/]*$`, 'i').test(path))
// A file deleted through code: [IO.File]::Delete, os.remove/unlink, fs.unlinkSync/rmSync/rm, File.delete, Path.unlink.
// Writing, moving or copying a file from code: fs.writeFileSync/renameSync, os.rename, shutil.move, open(..., 'w'), [IO.File]::Move, perl unlink.
const CODE_FILE_WRITE = /\bunlink\s*["'($]|\b(writeFileSync|writeFile|renameSync|rename|copyFileSync|copyFile|truncateSync)\s*\(|\bshutil\.(move|copy\w*)\s*\(|\bos\.(rename|replace)\s*\(|\bopen\s*\([^()]*,\s*["'][wx]|\[(System\.)?IO\.(File|Directory)\]::(Move|Copy|Replace|Write\w*)\s*\(/i
// '.git', 'HEAD' joined in code: os.path.join('.git','HEAD'), Path('.git') / 'refs'.
const JOINED_HISTORY = /["']\.git["']\s*\)?\s*[,/]\s*["'](HEAD|objects|refs|logs|reftable|packed-refs)\b/i
const CODE_FILE_DELETE = /\[(System\.)?IO\.File\]::Delete\s*\(|\bos\.(remove|unlink)\s*\(|\b(unlinkSync|unlink|rmSync|rm|delete|remove)\s*\(/i
const historyRefusal = (path: string, what: string) =>
  `\`${path}\` is part of a repository's history: ${what} it loses commits, branches and stashes not pushed. Leave .git to git, ${USER}`
// Programs that overwrite or empty the files they name.
// -Path:x, --target-directory=x and -Destination:x name x.
const valueOf = (word: string) => word.replace(/^--?[\w-]+[:=]/, '')
const WRITER = /^(.*[\\/])?(set-content|sc|out-file|tee|tee-object|new-item|ni)(\.exe)?$/i
const COPIER = /^(.*[\\/])?(cp|copy|copy-item|cpi|install|ln)(\.exe)?$/i
// A copy's destination: -t x (-t/x, --target-directory=x), -Destination x (-Destination:x), else the last word.
const copyDestination = (args: Args) => {
  const at = args.findIndex(word => /^(-t|--target-directory)$/.test(word) || (/^-de/i.test(word) && 'destination'.startsWith(word.slice(1).toLowerCase())))
  const attached = args.find(word => /^(-t.|--target-directory=|-de\w*:)/i.test(word))

  return at >= 0 ? args[at + 1] : attached !== undefined ? valueOf(attached).replace(/^-t/, '') : args.filter(word => !isFlag(word)).at(-1)
}
const PIPED_DELETE = /\|\s*(?:\S*[\\/])?(?:remove-item|ri|rm|del|erase|unlink|shred)\b|\|\s*xargs\b[^|;&]*?\b(?:rm|unlink|shred)\b|\|\s*(?:%|foreach-object)\s*\{[^}|]*?\b(?:remove-item|ri|rm|del)\b/i
const OVERWRITER = /^(.*[\\/])?(shred|truncate|clear-content|clc)(\.exe)?$/i

// What a delete that walks folders reaches, read as rm -r of each: find's starting points (. when none) under -delete, an -exec
// that deletes, or a pipe into xargs rm, when no test narrows what it matches; robocopy /MIR or /PURGE and rsync --delete empty
// their target of whatever the source lacks.
const FIND = /^(.*[\\/])?g?find(\.exe)?$/i
// A test that narrows find's matches: a name, path or regex that is not all wildcards, -empty, one file. -size, -user or a time
// can match everything (-size +0, -user "$USER"), so they do not count.
const FIND_TEST = /^-(i?name|i?path|i?wholename|i?regex|i?lname|empty|inum|samefile|xtype)$/
const ALL_WILDCARD = /^(?=\.*\*)[*.]*$|^$/
// A test whose pattern is a name, path or regex, read as a regex: find's * and ? match a leading dot and, in a path, a /.
const PATTERN_TEST = /^-(i?)(name|lname|path|wholename|regex)$/
// Each run of text between two *s is matched at the first place it fits and held there, which is all a glob needs: a long path and a
// pattern of many *s then take no longer than reading one along the other.
const globSource = (glob: string) => {
  const runs = ['']

  for (const token of glob.match(/\\[\s\S]|\[[!^]?\]?(?:\\[\s\S]|[^\]\\])*\]|\*+|[\s\S]/g) ?? []) {
    if (token.startsWith('*')) {
      runs.push('')
    } else {
      runs[runs.length - 1] += /^\[[\s\S]/.test(token)
        ? token.replace(/^\[!/, '[^')
        : token === '?'
          ? '[\\s\\S]'
          : token === '['
            ? token
            : token.replace(/^\\(?=[\s\S])/, '').replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&')
    }
  }

  return runs.length === 1
    ? (runs[0] ?? '')
    : `${runs[0]}${runs.slice(1, -1).map((run, i) => (run === '' ? '' : `(?=(?<r${i}>[\\s\\S]*?${run}))\\k<r${i}>`)).join('')}[\\s\\S]*${runs.at(-1)}`
}
// A -regex is the command's own, and so is the path it is held against: what trying it can cost, as a power of the text's length, is
// counted first, and past a budget for the whole command it is not run. One that repeats a group can take exponential time.
const MOST_REGEX_COST = 3e7
let regexCost = 0
const regexCostOf = (pattern: string) => {
  const plain = pattern.replace(/\\[\s\S]|\[[^\]]*\]/g, '_').replace(/\(\?(?:<?[=!]|:|<\w+>)/g, '(')

  if (/\)[*+{]/.test(plain)) {
    return undefined
  }

  const groups = Math.max(plain.split('(').length - 1, 1)
  const choices = plain.split('|').length - 1

  return { repeats: plain.match(/[*+{]/g)?.length ?? 0, factor: 2 ** (plain.split('?').length - 1) * (choices / groups + 1) ** groups }
}
// Whether a test's pattern matches a text; undefined for a pattern that is not read (too long, not a regex, a repeated group), which
// reads as one that matches everything, as does one past the budget.
type Matcher = ((text: string) => boolean) | undefined
const matchers = new Map<string, Matcher>()
const findPattern = (test: string, pattern: string): Matcher => {
  const key = `${test} ${pattern}`

  if (!matchers.has(key)) {
    matchers.set(key, readPattern(test, pattern))
  }

  return matchers.get(key)
}
const readPattern = (test: string, pattern: string): Matcher => {
  const [, ignoreCase = '', kind = ''] = PATTERN_TEST.exec(test) ?? []
  const cost = kind === 'regex' ? regexCostOf(pattern) : { repeats: 0, factor: 0 }

  if (pattern.length > 500 || cost === undefined) {
    return undefined
  }

  // A name written out needs no regex: a line of thousands of them stays fast.
  if (kind !== 'regex' && !/[*?[\\]/.test(pattern)) {
    const name = pattern.toLowerCase()

    return ignoreCase === 'i' ? text => text.length === name.length && text.toLowerCase() === name : text => text === pattern
  }

  try {
    const regex = new RegExp(`^(?:${kind === 'regex' ? pattern : globSource(pattern)})$`, ignoreCase === 'i' ? 'i' : '')

    return text => {
      regexCost += cost.factor * (text.length + 1) ** cost.repeats

      return regexCost > MOST_REGEX_COST || regex.test(text)
    }
  } catch {
    return undefined
  }
}
// What a test is held against: a name for -name, the path find prints (start/...) for -path and -regex.
const probesOf = (test: string, starts: Args, names: Args, paths: Args) =>
  /^-i?l?name$/.test(test) ? names : starts.slice(0, 8).flatMap(start => paths.map(path => `${start === '/' ? '' : start.replace(/[\\/]+$/, '')}/${path}`))
// find prints an absolute path for a start written ~, $HOME or $PWD: the spellings the same place may be tested by.
const asHome = (path: string) => withKnownPlaces(path).replace(HOME_FOLDER, '~')
const spellingsOf = (start: string) => {
  const home = asHome(start)

  return /^~/.test(home) ? [start, home, ...['/home/x', '/Users/x'].map(folder => home.replace(/^~[^\\/]*/, folder))] : isFilled(start) ? [start, '/x'] : [start]
}
// A test that matches every name or path find walks narrows nothing: -name '?*', -regex '.+', -path '*/*'.
// So does -xtype f or d, which is -type for anything but a link.
const matchesAll = (test: string, pattern: string, starts: Args) => {
  if (ALL_WILDCARD.test(pattern) || (test === '-xtype' && !/^[lbcps,]+$/.test(pattern))) {
    return true
  }

  if (!PATTERN_TEST.test(test)) {
    return false
  }

  const isMatches = [...new Set([pattern, asHome(pattern)])].map(one => findPattern(test, one))

  return isMatches.some(
    isMatch => isMatch === undefined || starts.slice(0, 8).every(start => spellingsOf(start).some(one => probesOf(test, [one], ['a', '.b', 'c.d'], ['a', '.b/c']).every(isMatch))),
  )
}
// A program an -exec hands each match to that deletes it, also through sudo or sh -c 'rm ...'.
// (by path too: sh -c '/bin/rm ...'), or empties it.
const EXEC_DELETES = /(^|[\s;&|'"(\\/])(sudo\s+)?(rm|unlink|shred|truncate|clear-content|clc|rmdir|del|erase|rd|remove-item|ri)(\.exe)?(\s|$|['"])|\b(rmtree|rm_rf|remove_dir_all|rmSync|rmdirSync)\b/i
// Whether the -exec (-execdir, -ok, -okdir) at an index runs a delete, up to its ; or +. Counted once, so it stays linear.
const execDeletes = (expression: Args) => {
  const ends: number[] = []
  const counts = [0]

  for (let j = expression.length - 1, end = expression.length; j >= 0; j--) {
    end = /^(;|\\;|\+)$/.test(expression[j] ?? '') ? j : end
    ends[j] = end
  }

  for (const word of expression) {
    counts.push((counts.at(-1) ?? 0) + (DELETER.test(word) || EXEC_DELETES.test(word) ? 1 : 0))
  }

  // -exec echo rm -rf {} + is read as the delete too: its output can be saved and sourced, or piped through env bash or iex.
  return (i: number) =>
    /^-(exec|execdir|ok|okdir)$/.test(expression[i] ?? '') &&
    ((counts[ends[i + 1] ?? expression.length] ?? 0) > (counts[i + 1] ?? 0) || overwritesMatch(expression.slice(i + 1, Math.min(ends[i + 1] ?? expression.length, i + 30))))
}
// An -exec that writes over the file it is given: cp /dev/null {}, tee {}, dd of={}, sh -c ': > "$1"' _ {}.
const overwritesMatch = (words: Args) =>
  (words.at(-1) === '{}' &&
    words.some(word => /^(.*[\\/])?(cp|mv|install|tee)$/.test(word)) &&
    !words.some(word => /^(-\w*[at]|--(append|target-directory)(=.*)?)$/.test(word))) ||
  (words.includes('of={}') && words.some(word => DD.test(word))) ||
  // sh -c 'for f; do : > "$f"; done' _ {} + too.
  words.some(word => /\bfor\s+(\w+)\b[\s\S]{0,300}?(?<![>\d&])>\|?\s*["']?\$\{?\1\b["'}]{0,2}(?=[\s;&|)]|$)/.test(word)) ||
  words.some(word => /(?<![>\d&])>\|?\s*["']?(?:\{\}|\$(?:[\d@*]|\{[\d@*]\}))["']?(?=[\s;&|)]|$)/.test(word))
const ECHOES = /^(\S*[\\/])?(echo|printf)$/i
const FIND_PRINTS = /^-(print0?|printf|fprint0?|fprintf|ls|fls)$/
// A branch (between top-level -o) that matches .git with a name, path or regex test and deletes what it matches, by -delete, an
// -exec that deletes, or printing into xargs rm (find prints every match when no action is given).
const findDeletesGit = (expression: Args, starts: Args, isPipedToRm: boolean, isDeleting: (i: number) => boolean) => {
  const isImplicitPrint = !expression.some(word => word === '-delete' || FIND_PRINTS.test(word) || /^-(exec|execdir|ok|okdir)$/.test(word))
  let depth = 0
  let isGit = false
  let isDelete = false

  for (const [i, word] of [...expression, '-o'].entries()) {
    if (word === '(') {
      depth++
    } else if (word === ')') {
      depth--
    } else if (/^(-o|-or|,)$/.test(word) && depth <= 0) {
      // With no action, find prints the branch's matches into xargs rm: find . -name .git | xargs rm -rf.
      if (isGit && (isDelete || (isPipedToRm && isImplicitPrint))) {
        return true
      }

      isGit = false
      isDelete = false
    } else if (isDeleting(i)) {
      isDelete = true
    } else if (PATTERN_TEST.test(word) && !/^(!|-not)$/.test(expression[i - 1] ?? '')) {
      const isMatch = findPattern(word, expression[i + 1] ?? '')

      isGit ||= isMatch === undefined || [...probesOf(word, ['.', ...starts], ['.git'], ['.git', 'a/.git', '.git/objects']), ...(word.endsWith('wholename') ? ['.git'] : [])].some(isMatch)
    }
  }

  return false
}
// Each -o branch must hold a narrowing test of its own; a test under ! or -not, or inside a negated group, narrows nothing.
// find reads left to right, so neither does one after the branch's delete: find . -delete -name '*.tmp' deletes everything.
const isNarrowed = (expression: Args, starts: Args, isDeleting: (i: number) => boolean) => {
  const branches: boolean[] = [false]
  const negatedDepths: number[] = []
  let depth = 0

  for (const [i, word] of expression.entries()) {
    const before = expression[i - 1] ?? ''
    const isNegated = /^(!|-not)$/.test(before)

    if (word === '(') {
      depth++

      if (isNegated) {
        negatedDepths.push(depth)
      }
    } else if (word === ')') {
      if (negatedDepths.at(-1) === depth) {
        negatedDepths.pop()
      }

      depth--
    } else if (/^(-o|-or|,)$/.test(word)) {
      branches.push(false)
    } else if (branches.at(-1) !== true && isDeleting(i)) {
      return false
    } else if (branches.at(-1) !== true && FIND_TEST.test(word) && !isNegated && negatedDepths.length === 0 && !matchesAll(word, expression[i + 1] ?? '', starts)) {
      branches[branches.length - 1] = true
    }
  }

  return branches.every(Boolean)
}
// fd: its pattern (a regex on the name, or a glob with -g) and -e narrow; its paths (. when none) are find's starting points; what
// follows -x, -X, --exec or --exec-batch is the command run on each match.
const FD = /^(.*[\\/])?(fd|fdfind)(\.exe)?$/i
const FD_VALUE = /^(-[tedEScojd]|--(type|extension|max-depth|min-depth|exact-depth|exclude|size|changed-within|changed-before|change-newer-than|change-older-than|newer|older|owner|threads|base-directory|path-separator|color|max-results|search-path|ignore-file|and|format|batch-size|max-buffer-time|hyperlink))$/
// Also at the end of a cluster of switches (-HIx), and with the program attached (-xrm, --exec=rm); in -tx and -ex the x is a value.
const FD_EXEC = /^(?:-[HIusgFiaplLq01]*[xX]=?|--exec(?:-batch)?(?:=|$))([\s\S]*)$/
const fdAsFind = (args: Args): Args => {
  const exec = args.findIndex(word => FD_EXEC.test(word))
  const program = FD_EXEC.exec(args[exec] ?? '')?.[1] ?? ''
  const options = exec < 0 ? args : args.slice(0, exec)
  const positional: string[] = []
  const tests: string[] = []
  const searchPaths: string[] = []
  const isGlob = options.some(word => /^(-g|--glob)$/.test(word))

  for (let i = 0; i < options.length; i++) {
    const word = options[i] ?? ''

    if (FD_VALUE.test(word)) {
      const value = options[++i] ?? ''

      tests.push(...(/^(-e|--extension)$/.test(word) ? ['-name', `*.${value}`] : []))
      searchPaths.push(...(word === '--search-path' ? [value] : []))
    } else if (/^--extension=/.test(word)) {
      tests.push('-name', `*.${valueOf(word)}`)
    } else if (!isFlag(word)) {
      positional.push(word)
    }
  }

  const [pattern = '', ...paths] = positional
  const starts = [...paths, ...searchPaths]
  // fd's regex is held against the name, so its ^ is the start of the last path part: '^\.git$' matches ./a/.git.
  const test = isGlob ? ['-iname', pattern] : ['-iregex', `.*(?:${pattern.replace(/\\[\s\S]|(?<!\[)\^/g, match => (match === '^' ? '(?<![^/])' : match))}).*`]

  // A pattern that matches every name (., '') narrows nothing and is left out, so it is not read as matching .git either.
  if (!matchesAll(test[0] ?? '', test[1] ?? '', starts.length > 0 ? starts : ['.'])) {
    tests.push(...test)
  }

  return [...(starts.length > 0 ? starts : ['.']), ...tests, ...(exec < 0 ? [] : ['-exec', ...(program === '' ? [] : [program]), ...args.slice(exec + 1), ';'])]
}
// A find's expression as steps to work out for one path: a test (undefined when it cannot be told: -mtime, -size), what joins two, or a
// delete, which takes a folder only when it is recursive.
type Step = '(' | ')' | '!' | '-o' | ',' | ((paths: Args, isFolder: boolean) => boolean | undefined) | { isRecursive: boolean }
const stepsOf = (expression: Args, isPipedToRm: boolean, isDeleting: (i: number) => boolean): Step[] => {
  const steps: Step[] = []
  let hasDelete = false

  for (let i = 0; i < expression.length; i++) {
    const word = expression[i] ?? ''
    const value = expression[i + 1] ?? ''
    const isExec = /^-(exec|ok)(dir)?$/.test(word)
    let end = i

    while (isExec && end < expression.length && !/^(;|\\;|\+)$/.test(expression[end] ?? '')) {
      end++
    }

    if (isDeleting(i)) {
      hasDelete = true
      steps.push({ isRecursive: word !== '-delete' && (isPipedToRm || expression.slice(i + 1, end).some(one => isRecursive(one) || /\s-\w*r|\s--rec|rmtree|rm_rf/i.test(one))) })
    }

    if (isExec) {
      i = end
    } else if (word === '(' || word === ')' || word === '!' || word === ',') {
      steps.push(word)
    } else if (word === '-not') {
      steps.push('!')
    } else if (/^-or?$/.test(word)) {
      steps.push('-o')
    } else if (/^-(i?lname|empty|false|inum|samefile)$/.test(word)) {
      steps.push(() => false)
    } else if (/^-x?type$/.test(word)) {
      steps.push((_, isFolder) => (isFolder ? value.includes('d') : /[df]/.test(value)))
      i++
    } else if (PATTERN_TEST.test(word)) {
      const isMatches = [...new Set([value, asHome(value)])].map(one => findPattern(word.replace(/^-i?/, '-i'), one))

      const isName = /^-i?name$/.test(word)

      steps.push(paths => paths.some(path => isMatches.some(isMatch => isMatch === undefined || isMatch(isName ? path.slice(path.lastIndexOf('/') + 1) : path))))
      i++
    } else if (word.startsWith('-') && !/^-(a|and)$/.test(word)) {
      steps.push(() => undefined)
    }
  }

  return isPipedToRm && !hasDelete ? ['(', ...steps, ')', { isRecursive: true }] : steps
}
const deletesPath = (steps: readonly Step[], paths: Args, isFolder: boolean) => {
  const outer: { entry: boolean; isFound: boolean; isNegated: boolean }[] = []
  let group = { entry: true, isFound: false, isNegated: false }
  let isAlive = true
  let isNegated = false

  for (const step of steps) {
    if (step === '!') {
      isNegated = !isNegated
      continue
    }

    if (step === '(') {
      outer.push(group)
      group = { entry: isAlive, isFound: false, isNegated }
    } else if (step === ')') {
      isAlive = group.entry && (group.isFound || isAlive) !== group.isNegated
      group = outer.pop() ?? group
    } else if (step === '-o') {
      group.isFound ||= isAlive
      isAlive = group.entry && !group.isFound
    } else if (step === ',') {
      group.isFound = false
      isAlive = group.entry
    } else if (typeof step === 'function') {
      const isHeld = isAlive ? step(paths, isFolder) : undefined

      isAlive &&= isHeld === undefined || isHeld !== isNegated
    } else if (isAlive && (step.isRecursive || !isFolder)) {
      return true
    }

    isNegated = false
  }

  return false
}
// Folders a machine or its users cannot do without, below the root of a drive.
const TOP_FOLDERS = 'home,users,root,usr,etc,var,bin,sbin,lib,lib64,opt,boot,library,system,applications,windows,program files,usr/bin,usr/lib,usr/local,usr/share,var/lib,windows/system32'.split(',')
// The guarded folder below a find's start that its tests pick: find / -maxdepth 1 -name home -exec rm -rf {} +, or all it holds (-path '/home/*'
// -delete). The folders known are the system's, and the project with those above it; under -maxdepth 1 a name written out is one more.
const pickedFolder = (expression: Args, steps: readonly Step[], start: string, cwd: Cwd): string | undefined => {
  const known = withKnownPlaces(start)
  const places = /^([\\/~]|[a-z]:)/i.test(known) ? [known] : [...cwd.folders.slice(0, MOST_FOLDERS), project[0] ?? ''].map(folder => `${folder}/${known}`)
  const depth = Number(expression[expression.indexOf('-maxdepth') + 1])
  const most = expression.includes('-maxdepth') && depth >= 0 ? depth : Infinity

  for (const place of new Set(places.map(one => plainPlace(one, false).toLowerCase()))) {
    const above = place === '/' ? '/' : `${place}/`
    const names = new Set([
      ...(place === '/' || /^[a-z]:$/.test(place) ? TOP_FOLDERS : []),
      ...project.flatMap(folder => folder.split('/').map((_, i, parts) => parts.slice(0, i + 1).join('/'))).flatMap(folder => (folder.startsWith(above) && folder !== above ? [folder.slice(above.length)] : [])),
      ...(most === 1 ? expression.filter((word, i) => /^-i?name$/.test(expression[i - 1] ?? '') && !/[*?[\\]/.test(word) && placeRefusal(above + word, false) !== undefined).slice(0, 50) : []),
    ])

    for (const name of names) {
      const paths = spellingsOf(start).map(one => `${one.replace(/[\\/]+$/, '')}/${name}`)
      const level = name.split('/').length

      // \x02\x02\x02 is a name no pattern but a wildcard fits: any file in the folder.
      if ((level <= most && deletesPath(steps, paths, true)) || (level < most && deletesPath(steps, paths.map(path => `${path}/\x02\x02\x02`), false))) {
        return above + name
      }
    }
  }

  return undefined
}
const findRefusal = (args: Args, cwd: Cwd, isPipedToRm: boolean): string | undefined => {
  // find's own options come before the starting points: -H, -L, -P, -D x, -O3, --.
  let at = 0

  while (at < args.length && /^(-[HLP]|-O\d*|-D|--)$/.test(args[at] ?? '')) {
    at += args[at] === '-D' ? 2 : 1
  }

  const rest = args.slice(at)
  const first = rest.findIndex(word => /^[-!(]/.test(word))
  const starts = (first < 0 ? rest : rest.slice(0, first)).filter(word => word !== DYNAMIC)
  const expression = first < 0 ? [] : rest.slice(first)
  const isExecDeleting = execDeletes(expression)
  const gitStart = starts.find(start => isGitFolder(start) || isGitHistory(start))

  if (
    gitStart !== undefined &&
    (isPipedToRm || expression.includes('-delete') || expression.some((word, i) => isExecDeleting(i) || OVERWRITER.test(word) || DD.test(word)))
  ) {
    return historyRefusal(gitStart, 'find deleting or overwriting what it walks there, however narrowed,')
  }

  if (!isPipedToRm && !expression.includes('-delete') && !expression.some((_, i) => isExecDeleting(i))) {
    return undefined
  }

  // What deletes a match: -delete, an -exec that does, or printing it into xargs rm.
  const isDeleting = (i: number) => {
    const word = expression[i] ?? ''

    return word === '-delete' || isExecDeleting(i) || (isPipedToRm && (FIND_PRINTS.test(word) || (/^-(exec|execdir|ok|okdir)$/.test(word) && ECHOES.test(expression[i + 1] ?? ''))))
  }

  if (findDeletesGit(expression, starts, isPipedToRm, isDeleting)) {
    return `find matching \`.git\` (by name, path or regex) and deleting it drops a repository's history: every commit, branch and stash not pushed is lost with it. Delete it only if the user asks, ${USER}`
  }

  // Narrowed is read per starting point that is a root, home, working or .git folder: -path '/*' narrows nothing under /. Past a
  // few such starting points the command is not read further: deny.
  let checked = 0
  const steps = stepsOf(expression, isPipedToRm, isDeleting)

  // A starting point named twice is read once: find /a /a /a ... is one folder.
  for (const start of starts.length > 0 ? new Set(starts) : ['.']) {
    const why = placeRefusal(start, false) ?? folderRefusal(start, cwd) ?? gitDirRefusal(start)

    if (why !== undefined && (checked++ > 20 || !isNarrowed(expression, [start], isDeleting))) {
      return why.includes('cannot be undone') || why.includes('history') ? why : `${why}: find deleting all it walks there cannot be undone. Name the folder outright, or narrow it (-name '*.pyc'), ${USER}`
    }

    const picked = pickedFolder(expression, steps, start, cwd)

    if (picked !== undefined) {
      return `this find picks \`${picked}\`, a home, system or project folder, and deletes it: that cannot be undone. Narrow it to the files you mean (-name '*.pyc'), ${USER}`
    }
  }

  return undefined
}
// find ... | xargs rm: what find prints is deleted.
// What a listing piped into a delete lists: the words after the listing, to the pipe. The listing starts its statement or its
// pipeline stage (not docker container ls), and the delete is what xargs runs (not docker rm) or the first delete in the
// ForEach-Object block. Read pipe by pipe, so a line of thousands of (ls) stays linear.
// Assignments, wrappers and their flags may come first: X=1 echo, nohup echo, stdbuf -oL echo, do echo, eval "echo. Eight at most.
const LISTING = /(?:^|\()\s*(?:(?:\w+=\S*|sudo|doas|nohup|stdbuf|env|[^\s(]*[\\/]env|command|exec|time|nice|do|then|eval|-\S+|\d+)\s+|eval\s+["']){0,8}(?:[^\s(]*[\\/])?(?:get-childitem|gci|dir|ls|get-item|gi|echo|printf|write-output|resolve-path|rvpa|convert-path|cvpa|get-location|gl|pwd|realpath|readlink)\b/i
// A string, a variable or a list of them at the head of a PowerShell pipeline: $HOME | Remove-Item, 'a','b' | Remove-Item.
const WRITTEN = /^\s*(?:@?\(\s*)*(?=["'$])/
// What a statement lists for a delete: the words after a listing's name, or the whole tree ('') for git ls-files.
const listedBy = (text: string): string | undefined => {
  const listing = LISTING.exec(text)

  return listing !== null
    ? text.slice(listing.index + listing[0].length)
    : /\bgit\b/i.test(text) && isTreeListing(text.replace(/["']/g, '').trim().split(/\s+/), true)
      ? ''
      : undefined
}
// A stage between a listing and the delete that hands on every path, or all but some (grep -v): the listing still feeds the delete. A grep, a
// head or a tail that picks some narrows it; head -n -0, tail -n +1 and a count of 100 or more do not, nor does picking the ?? lines of
// git status, which are every untracked file.
const PASSES_PATHS =
  /^\s*(?:(?:sudo|command|nice|nohup|stdbuf|env|time|\w+=\S*|-\S+|\d+)\s+){0,6}(?:[^\s|;&]*[\\/])?(?:sponge|(?:un)?expand|(?:head|tail)\s+(?:-n\s*|--lines[=\s]\s*)?(?:-0|\+[01]|[-+]?\d{3,})(?!\d)|g?sort|uniq(?!\s[^\n]*-\w*[dDu])|g?tr|cat|cut|tac|rev|tee|pv|shuf|nl|paste|column|fold|dos2unix|[gmn]?awk\s+['"]?(?:\/\^?(?:\\?\?){2}[^/\n]{0,3}\/\s*)?\{\s*print|perl\s+-\w*p|g?sed\s+(?:-[zErsu]+\s+)*(?:-e\s+)?['"]?s\W|g?sed\s+-n\s+['"]?s\W\^?(?:\\?\?){2}|[ef]?grep\s+(?:-\S+\s+)*(?:-\w*v|--invert-match|(?:''|""|['"]?(?:\.\*?|\^|\^?(?:\\?\?){2}\s?)['"]?)\s*$)|xargs(?:\s+(?:-\S+|\d+))*(?:\s+(?:echo|printf|realpath|readlink)\b|\s*$))/i
// Each pipe of a command, with the statement whose output it carries, read through the stages that only pass it on (`isPrintingRm`: one of
// them, or that statement, writes rm: awk '{print "rm -rf " $0}').
const pipesOf = (command: string) => {
  const pipes: { source: string; pipe: number; isPrintingRm: boolean }[] = []
  let start = 0

  for (let pipe = command.indexOf('|'); pipe >= 0; start = pipe + 1, pipe = command.indexOf('|', start)) {
    // find's \; is not the end of a statement.
    const stage = command.slice(start, pipe).replaceAll('\\;', '  ')
    const at = Math.max(stage.lastIndexOf(';'), stage.lastIndexOf('&'), stage.lastIndexOf('\n')) + 1
    const last = at === 0 ? pipes.at(-1) : undefined
    const source = command.slice(start + at, pipe)
    const isPrintingRm = /\brm\b/.test(source)

    pipes.push(last !== undefined && PASSES_PATHS.test(source) ? { source: last.source, pipe, isPrintingRm: isPrintingRm || last.isPrintingRm } : { source, pipe, isPrintingRm })
  }

  return pipes
}
// GNU parallel running a delete on each line it reads, and a shell that runs what it reads.
const RUN_BY = String.raw`(?:(?:sudo|doas|time|g?nice|ionice|nohup|command|env|exec|setsid|\w+=\S*|-[ugU]\s+\S+|-\S+|\d+)\s+){0,6}(?:[^\s|;&]*[\\/])?`
const INTO_PARALLEL = new RegExp(String.raw`\s*${RUN_BY}parallel\s[^|;&\n]*?(?<![\w-])(?:rm|unlink|shred|truncate|rmdir)\b`, 'iy')
const INTO_SHELL = /\s*(?:sudo\s+(?:-\S+\s+)*)?(?:[^\s|;&]*[\\/])?(?:sh|bash|zsh|dash|ksh|pwsh|powershell)(?:\.exe)?(?=\s|$)/iy
const SHELL = /^(.*[\\/])?(sh|bash|zsh|dash|ksh|pwsh|powershell)(\.exe)?$/i
// Filter stages (Where-Object, ?, Select-Object, Sort-Object) may stand between them; .Delete() and % Delete delete too.
const INTO_DELETE =
  /&?(?:\s*(?:(?:where-object|where|select-object|select|sort-object|sort)\b|\?(?=[\s{]))[^|;&\n]*\|){0,5}\s*(?:(?:(?:foreach-object|foreach)\b|%)\s+(?:-MemberName\s+)?["']?delete\b|(?:(?:foreach-object|foreach)\b|%)[^{|;&\n]*\{[^}]{0,300}?\.delete\s*\(|(?:(?:(?:foreach-object|foreach)\b|%)[^{|;&\n]*\{[^}]{0,300}?(?<![\w-])|(?:sudo\s+)?xargs(?:\s+(?:-\S+|\{\}))*\s+(?:sudo\s+)?(?:\S*[\\/])?)?(?:remove-item|ri|rm|del|erase|rd|rmdir)\b)/iy
// xargs handing its input to a delete, past its options and their values (-n 1, -d '\n', -I %): read from the parsed call.
const XARGS = /^(.*[\\/])?g?xargs$/i
const isXargsDelete = (args: Args) => {
  let i = 0

  while (i < args.length && isFlag(args[i] ?? '')) {
    const word = args[i] ?? ''
    const letters = shortLetters(word, 'adEIJLnPRSs')

    i += (/[adEIJLnPRSs]$/.test(letters) && word === `-${letters}`) || (!word.includes('=') && isLong(word, 'arg-file', 'delimiter', 'max-args', 'max-chars', 'max-procs', 'process-slot-var')) ? 2 : 1
  }

  // Past what runs it: xargs -n 1 sudo -u me rm, env A=1 rm, nice -n 5 rm.
  if (RUNS_NEXT.test(args[i] ?? '')) {
    while (i < args.length && (RUNS_NEXT.test(args[i] ?? '') || isFlag(args[i] ?? '') || /^(\w+=|\d)/.test(args[i] ?? ''))) {
      i += /^-[ugU]$/.test(args[i] ?? '') ? 2 : 1
    }
  }

  // xargs -I{} sh -c 'rm -rf {}' too.
  return DELETER.test(args[i] ?? '') || (SHELL.test(args[i] ?? '') && args.slice(i + 1).some(word => EXEC_DELETES.test(word)))
}
const RUNS_NEXT = /^(.*[\\/])?(sudo|doas|env|g?nice|ionice|g?nohup|time|g?timeout|command|g?stdbuf|setsid|busybox)$/i
// The & of 2>&1, &> and |& ends no statement: blanked, a 2>&1 whole (its 1 is no file). The length stays, so positions hold.
const plainRedirects = (command: string) => command.replace(/(?:(?<=\s)\d)?[<>]&[\d-]|(?<=[<>|])&|&(?=>)/g, blank => ' '.repeat(blank.length))
// Whether the xargs a pipe feeds, up to where its stage ends, is one that deletes. A stage that cannot be read alone (a substitution, a
// quote open at its end) counts as one: this is asked only when some xargs of the command deletes.
const STAGE = /&?(?:[^|;&\n)]|(?<=[<>])&|&(?=>))*/y
const isXargsStageDeleting = (command: string, mask: string, from: number) => {
  STAGE.lastIndex = from

  const stage = command.slice(from, from + (STAGE.exec(mask)?.[0].length ?? 0))
  const isWhole = !/[(\x60]|\$\{/.test(stage) && !/['"]/.test(stage.replace(QUOTED, '')) && unreadable(stage) === undefined
  const calls = isWhole ? invocations(stage, XARGS, true) : []

  return calls.length === 0 || calls.some(isXargsDelete)
}
// xargs -I{} git add {}, xargs -I% grep x %: a written-out program that runs no other, so the marker stands for an argument, never
// for a program. A list of programs, and no variable, substitution or redirection in the call. The git call itself is still judged.
const XARGS_READS = new RegExp(
  String.raw`((?<=(?:^|[;&|(\n])[ \t]{0,9})g?xargs)(?:[ \t]{1,9}-(?:[0rt]{1,3}|[nPL][ \t]?\d{1,4})){0,4}[ \t]{1,9}-I[ \t]?(?:\{\}|[%@])(?:[ \t]{1,9}-(?:[0rt]{1,3}|[nPL][ \t]?\d{1,4})){0,4}[ \t]{1,9}` +
    String.raw`(?:git(?:[ \t]{1,9}-C[ \t]{1,9}(?:\{\}|[%@]))?[ \t]{1,9}(?:add|log|show|diff|blame|fetch|cat-file|rev-parse|ls-files|branch|status)|e?grep|cat|ls|wc|head|tail|echo|basename|dirname|stat|file|mkdir|touch)(?=[ \t])(?:[^;&|\n"'\\$\x60()<>]|"[^"$\\\x60\n]{0,300}"|'[^'\n]{0,300}')*(?=[;&|\n)]|$)`,
  'g',
)
const XARGS_FOLDER = /(?<=\bxargs[ \t]{1,9}-I[ \t]?\{\}[ \t]{1,9}git[ \t]{1,9}-C[ \t]{1,9})\{\}(?=[ \t]{1,9}[a-z])/g
// xargs -I{} rm -rf {}/dist and rm -rf dist/{}: a delete of a named folder below what is read, or of what is read below one. The delete
// itself is still judged; it is only not read as a program the shell names.
const BELOW = String.raw`\w[\w-]*(?:[./][\w-]+)*`
const XARGS_DELETES = new RegExp(String.raw`((?<=(?:^|[;&|(\n])[ \t]{0,9})g?xargs)[ \t]{1,9}-I[ \t]?\{\}[ \t]{1,9}rm[ \t]{1,9}(?:-[a-zA-Z]{1,9}[ \t]{1,9}){0,3}(?:\{\}\/${BELOW}|(?:\.\/)?${BELOW}\/\{\})(?=[ \t]*(?:[;&|\n]|$))`, 'g')
// echo build | xargs -I{} rm -rf ./{} is rm -rf ./build.
const ONE_DELETED = new RegExp(String.raw`(?<=(?:^|[;&|(\n])[ \t]{0,9})echo[ \t]{1,9}(${BELOW})[ \t]{0,9}\|[ \t]{0,9}xargs[ \t]{1,9}-I[ \t]?\{\}[ \t]{1,9}rm[ \t]{1,9}((?:-[a-zA-Z]{1,9}[ \t]{1,9}){0,3})(?:\.\/)?\{\}(?=[ \t]*(?:[;&|\n]|$))`, 'g')
const withOneDeleted = (command: string) => (!command.includes('xargs') || /\becho\s*\(|\b(?:function|alias)\b/.test(command) ? command : command.replace(ONE_DELETED, 'rm $2./$1'))
let isTrSplit = false
const INTO_XARGS = new RegExp(String.raw`&?\s*${RUN_BY}g?xargs\s`, 'iy')
// { ... } and ( ... ) around a stage of a pipeline run it all the same: the brackets are blanked, three deep. The length stays.
const ungrouped = (command: string) => {
  let text = command

  for (let i = 0; i < 3 && /[({]/.test(text); i++) {
    text = text.replace(/(?<=(?:^|[|;&\n])\s*)(?:\{(?=\s)|\()|;?\s\}(?=\s*\|)|(?:;\s{0,20})?\)(?=\s*\|)/g, bracket => ' '.repeat(bracket.length))
  }

  return text
}
// The variable a delete's word names as its whole target: $d, ./$d, $d/*, ${d:?}, ${d%/}, $d.FullName.
const WHOLE_VARIABLE = /^(?:\.[\\/])?\$(?:(\w+)|\{(\w+)(?::?\?[^}]*|%%?\/)?\})(?:\.\w+)?[\\/]?\*?$/
const variablesOf = (words: Args) => [
  ...new Set(
    words.flatMap(word => {
      const match = WHOLE_VARIABLE.exec(word)

      return match?.[1] ?? match?.[2] ?? []
    }),
  ),
]
// PowerShell's "$($d.FullName)" is $d.FullName.
const plainVariables = (text: string) => text.replace(/\$\(\s*(\$\w+(?:\.\w+)?)\s*\)/g, '$1')
const DELETE_STATEMENT = /(?<![\w.-])(?:rm|remove-item|ri|del|erase|rd|rmdir|unlink)(?:\.exe)?\s[^;&|\n]*/gi
const READ_OPTIONS = String.raw`(?:-\w+\s+(?:(?:''|""|\$'[^']*')\s+)?)*`
const WHILE_READ = new RegExp(String.raw`&?\s*(?:IFS=\S*\s+)?while\s+(?:IFS=\S*\s+)?read\s+${READ_OPTIONS}(\w+)`, 'iy')
const WHILE_READS = new RegExp(String.raw`\bwhile\s+(?:IFS=\S*\s+)?read\s+${READ_OPTIONS}(\w+)`, 'gi')
// done < <(LIST), done <<< "$(LIST)".
const DONE_FROM = /\bdone\s*(?:<\s*<\(|<<<\s*"?\$\()([^()\n]{0,1000})\)/g
// Where a name is given a new value, but not from its own (d="./$d").
const BINDS = new RegExp(
  String.raw`\bfor\s+(\w+)\s+in\b|\bforeach\s*\(\s*\$(\w+)\s+in\b|\bread\s+${READ_OPTIONS}(\w+)|\$(\w+)\s*=(?!=)(?![^;&\n]{0,200}\$\4\b)|(?<![\w$-])(\w+)=(?![^;&\n]{0,200}\$\{?\5\b)`,
  'gi',
)
// A delete that only runs where a file the loop names is there: [ -f "$d/.stale" ] && rm, if [ -f "$d/.stale" ]; then rm, or
// [ -f "$d/.stale" ] || continue; rm. Read as find's tests are: a negated one narrows nothing, and .git is no such file.
const RUNS_WHERE_FOUND =
  /\[\[?\s+-[defhLrswxS]\s+["']?\$(?:(\w+)["']?\/|\{(\w+)\}["']?\/?)(?!\.git\b)\.?\w[\w-]*(?:[./][\w-]+)*["']?\s+\]\]?\s*(?:&&\s*(?:\{\s*)?|(?:[;\n]\s*then|\|\|\s*continue\s*[;\n])(?:(?!\b(?:fi|else|elif|done)\b)[\s\S])*)(?:sudo\s+)?$/
// Whether a loop over `list` that sets `name` from an index on (`isBlock`: its body ends at a }, not a done) deletes what it names. A
// delete past the body counts until the name is given a new value. Where the deletes cannot be placed in the text, any one counts.
type DeletesInLoop = (name: string, from: number, isBlock: boolean, list: string) => boolean
const deletesInLoops = (command: string): DeletesInLoop => {
  const count = (names: string[]) => names.reduce((counts, name) => counts.set(name, (counts.get(name) ?? 0) + 1), new Map<string, number>())
  const parsed = count(
    invocations(plainVariables(command), DELETER, true)
      .filter(args => args.some(isRecursive))
      .flatMap(variablesOf),
  )

  if (parsed.size === 0) {
    return () => false
  }

  const written = [...command.matchAll(DELETE_STATEMENT)].flatMap(({ 0: statement, index }) => {
    const words = plainVariables(statement).replace(/["']/g, '').split(/\s+/)
    const names = words.some(isRecursive) ? variablesOf(words.map(word => word.replace(/\)+$/, ''))) : []
    const test = names.length > 0 ? RUNS_WHERE_FOUND.exec(command.slice(Math.max(index - 600, 0), index)) : null

    return names.map(name => ({ name, index, isFound: (test?.[1] ?? test?.[2]) === name }))
  })
  const placed = count(written.map(one => one.name))
  // A function's body runs where it is called, not where it stands.
  const hasFunction = /\w\s*\(\s*\)|\bfunction\b/i.test(command)
  const mask = masked(command)
  const dones = [...mask.matchAll(/(?<=[;\n&})]\s*)done\b/g)].map(match => match.index)
  const blocks = [...mask.matchAll(/\}/g)].map(match => match.index)
  const binds = [...command.matchAll(BINDS)].map(match => ({ name: match.slice(1).find(name => name !== undefined), index: match.index }))

  return (name, from, isBlock, list) => {
    if (!parsed.has(name) || hasFunction || (placed.get(name) ?? 0) < (parsed.get(name) ?? 0)) {
      return parsed.has(name)
    }

    const close = (isBlock ? blocks : dones).find(index => index > from)
    const end = (close === undefined ? undefined : binds.find(bind => bind.name === name && bind.index > close)?.index) ?? Infinity
    // Only for a list below the working folder: a home, root or parent folder is denied with a test too.
    const canNarrow = !/[~$\x60:]|\.\.|^\s*["']?[\\/]/.test(list)

    return written.some(one => one.name === name && one.index >= from && one.index < end && !(canNarrow && one.isFound))
  }
}
// for d in LIST; do ... and foreach ($d in LIST) { ... }, with what LIST holds as a listing's words, or as written.
const LOOP = /\bfor\s+(\w+)\s+in\s+([^;\n]*)|\bforeach\s*\(\s*\$(\w+)\s+in\s+([^{\n]{0,1000})\{/gi
const FIND_LIST = /^["'\s]*(\$\(|\x60)\s*(sudo\s+)?(\S*[\\/])?(find|fd|fdfind)\s/i
const loopsDeleted = (command: string, isDeleting: DeletesInLoop) => {
  const reads = [...command.matchAll(WHILE_READS)]

  return [
    ...[...command.matchAll(LOOP)].flatMap(({ 0: head, 1: name, 2: list = '', 3: item = '', 4: items = '', index }) =>
      name !== undefined ? (isDeleting(name, index, false, list) ? [list] : []) : isDeleting(item, index + head.length, true, items) ? [items] : [],
    ),
    // while read d; do ... done < <(LIST): the last such loop before it.
    ...[...command.matchAll(DONE_FROM)].flatMap(({ 1: list = '', index }) => {
      const read = reads.findLast(match => match.index < index)

      return read !== undefined && isDeleting(read[1] ?? '', read.index, false, list) ? [`$(${list})`] : []
    }),
  ]
}
// rm -rf $(ls -d ~/*): a listing that is the whole of a recursive delete's target, read as a loop over it. find prints files, so there
// a plain rm deletes them too. Only where a delete that runs has a word the shell fills in.
const LISTED_TARGET = /(?<=[\s"'])(?:\$?\(|\x60)[^()\x60\n]{0,1000}[)\x60](?=["']?(?:[\s;&|)\x60]|$))/g
// The pipe of a $(LIST | sort) does not end the delete.
const DELETE_OF_LIST = /(?<![\w.-])(?:rm|remove-item|ri|del|erase|rd|rmdir|unlink)(?:\.exe)?\s(?:\$?\([^()\n]{0,1000}\)|\x60[^\x60\n]{0,1000}\x60|[^;&|\n])*/gi
// What the first stage of a substitution lists, where each later one passes it all on; undefined where one narrows it.
const passedOn = (list: string) => {
  const [first = '', ...stages] = list.replace(/\|\|[^()\x60]*/, '').split('|')

  return stages.every(stage => PASSES_PATHS.test(stage)) ? first : undefined
}
const substitutionsDeleted = (command: string) =>
  invocations(command, DELETER, true).some(args => args.some(word => word === DYNAMIC || word === '\0'))
    ? [...command.matchAll(DELETE_OF_LIST)].flatMap(({ 0: statement }) => {
        const lists = (statement.match(LISTED_TARGET) ?? []).flatMap(list => (list.includes('|') ? (passedOn(list) ?? []) : [list]))

        return statement.replace(LISTED_TARGET, ' ').split(/\s+/).some(isRecursive) ? lists : lists.filter(list => FIND_LIST.test(list) || /^["'\s]*(\$\(|\x60)\s*git\s/i.test(list))
      })
    : []
// A loop over every tracked or untracked file whose first step deletes the file, with a plain rm too: for f in $(git ls-files); do rm "$f".
const FIRST_DELETE = /(?:\bdo|\{)\s+(?:sudo\s+)?(?:[^\s;&|]*[\\/])?(?:rm|remove-item|ri|del|erase|unlink)\s([^;&|\n]*)/gi
const isEachFileDeleted = (command: string) => {
  const names = treeNamesOf(command, true)

  return names.size > 0 && [...command.matchAll(FIRST_DELETE)].some(([, words = '']) => [...words.matchAll(/\$\{?(\w+)\}?["']?(?=[\s;}]|$)/g)].some(([, name = '']) => names.has(name)))
}
const listingsDeleted = (written: string, loops: string[], isDeleting: DeletesInLoop) => {
  const listed: string[] = []

  for (const list of loops) {
    const isCommand = /^\s*["']?(\$?\(|\x60)/.test(list)
    const from = isCommand ? list.search(/[^\s"'$(\x60]/) : 0
    let end = list.length

    while (end > from && (isCommand ? ' )\x60"\'' : ' )').includes(list[end - 1] ?? '')) {
      end--
    }

    const text = list.slice(Math.max(from, 0), end)
    const words = listedBy(text)

    // for d in $(cmd) with any other command is a list the guard cannot read.
    if (words !== undefined && (LISTING.exec(text)?.index ?? 0) === 0) {
      listed.push(words)
    } else if (!isCommand && text !== '') {
      listed.push(text)
    }

    // $(ls | sort) is $(ls), which names no folder.
    const passed = isCommand && text.includes('|') ? listedBy(passedOn(text) ?? '') : undefined

    passed === undefined || listed.push(passed)
  }

  const plain = plainRedirects(written)
  const bare = plainRedirects(withoutProse(written))
  const isXargsDeleting = invocations(plain, XARGS, true).some(isXargsDelete)

  // Read with the brackets of its groups too, and with the text of a commit message or a PR left out, which no shell runs.
  for (const command of new Set([plain, ungrouped(plain), bare])) {
    listed.push(...pipesDeleted(command, isXargsDeleting, plain === bare || command === bare, isDeleting))
  }

  return listed
}
const pipesDeleted = (command: string, isXargsDeleting: boolean, isRun: boolean, isDeleting: DeletesInLoop) => {
  const listed: string[] = []
  const mask = isXargsDeleting ? masked(command) : ''

  for (const { source, pipe, isPrintingRm } of pipesOf(command)) {
    const isInto = (head: RegExp) => {
      head.lastIndex = pipe + 1

      return head.test(command)
    }

    WHILE_READ.lastIndex = pipe + 1

    const words = listedBy(source) ?? (WRITTEN.test(source) && !isInto(INTO_XARGS) ? source.replace(/[,@()]/g, ' ') : undefined)

    if (
      words !== undefined &&
      (isInto(INTO_DELETE) ||
        isInto(INTO_PARALLEL) ||
        (isRun && isPrintingRm && isInto(INTO_SHELL)) ||
        (isXargsDeleting && isInto(INTO_XARGS) && isXargsStageDeleting(command, mask, pipe + 1)) ||
        isDeleting(WHILE_READ.exec(command)?.[1] ?? '', pipe, false, source))
    ) {
      listed.push(words)
    }
  }

  return listed
}
// So does find ... | while read d; do rm -rf "$d"; done. Read pipe by pipe, so a line of thousands of find stays linear.
const isFindToRm = (written: string) => {
  const plain = plainRedirects(written)

  return [...new Set([plain, ungrouped(plain)])].some(isFindPipedToRm)
}
const HEAD_DELETES = new RegExp(String.raw`^\s*${RUN_BY}(g?xargs|parallel)\b.*\b(rm|unlink|shred|truncate)\b`, 'is')
const isFindPipedToRm = (command: string) => {
  const lastRm = [...command.matchAll(/\b(rm|unlink|shred|remove-item|ri)\b/gi)].at(-1)?.index ?? -1
  const stageAt = /[^|;&\n]*/y

  return pipesOf(command).some(({ source, pipe }) => {
    stageAt.lastIndex = pipe + 1

    const head = stageAt.exec(command)?.[0] ?? ''

    // Into xargs or parallel rm, a while loop that removes, or a shell that runs what find printed (-printf 'rm -rf %p\n' | sh).
    return (
      /\b(find|fd|fdfind)\b/i.test(source) &&
      (HEAD_DELETES.test(head) ||
        /^\s*(sudo\s+)?(\S*[\\/])?(sh|bash|zsh|dash|ksh|pwsh|powershell)(\.exe)?(\s|$)/i.test(head) ||
        (/^\s*while\b/i.test(head) && lastRm > pipe))
    )
  })
}
// rsync options that take the next word as their value, also at the end of a bundle (-ave ssh).
const RSYNC_VALUED =
  /^(-[a-zA-Z0-9]*[eBfMT@]|--(rsh|exclude|include|filter|exclude-from|include-from|files-from|rsync-path|log-file|log-file-format|backup-dir|temp-dir|compare-dest|copy-dest|link-dest|partial-dir|chmod|chown|usermap|groupmap|timeout|contimeout|port|address|sockopts|protocol|bwlimit|max-size|min-size|max-delete|max-alloc|password-file|info|debug|stderr|outbuf|out-format|suffix|block-size|modify-window|compress-choice|zc|compress-level|zl|skip-compress|checksum-choice|cc|checksum-seed|remote-option|iconv|early-input|stop-after|stop-at|read-batch|write-batch|only-write-batch|copy-as))$/
// A path on another machine (host:x, me@host:x, me@[::1]:x), not a drive (C:\x) or an rsync module (host::module).
const REMOTE = /^(?:[^\s/\\:@]+@)?(?:\[[^\]]*\]|[^\s/\\:@]{2,}):(?!:)/
const REMOTE_FOLDER = new RegExp(`^/(${TOP_FOLDERS.join('|')})$`, 'i')
// Why a mirror may not empty a folder of another machine: its root, a home or a system folder. A path with no / is below the home folder.
const remoteRefusal = (target: string): string | undefined => {
  const path = target.replace(REMOTE, '')
  const place = plainPlace(path, false)

  return isWholeFolder(path === '' ? '.' : path) || ['the root of a drive', 'a home folder', 'a parent folder'].includes(placeOf(path, false) ?? '') || REMOTE_FOLDER.test(place) || SYSTEM_FOLDER.test(place)
    ? `\`${target}\` is the root, a home or a system folder of another machine`
    : undefined
}
const mirrorRefusal = (args: Args, isRobocopy: boolean, cwd: Cwd, command: string): string | undefined => {
  // Git Bash needs //MIR, as it rewrites /MIR into a path.
  const isMirror = args.some(word => (isRobocopy ? /^\/\/?(mir|purge)$/i.test(word) : /^--del(ete[\w-]*)?$/.test(word)))
  // Deletes each file it sent from the source.
  const isMove = !isRobocopy && args.some(word => /^--remove-(source|sent)-files$/.test(word))

  if (!isMirror && !isMove) {
    return undefined
  }

  const paths = isRobocopy
    ? args.filter(word => !/^\/\/?[a-z]+(:.*)?$/i.test(word))
    : args.filter((word, i) => (!word.startsWith('-') || word === DYNAMIC) && !RSYNC_VALUED.test(args[i - 1] ?? ''))
  // robocopy's target is its second path. rsync's is its last, but an option not known here can leave its value there: each after the first counts.
  const targets = !isMirror ? [] : isRobocopy ? paths.slice(1, 2) : paths.length > 1 ? paths.slice(1) : paths
  const isGitSource = isGitFolder(paths[0] ?? '')

  // A target the shell fills in (cmd's %VAR%) can be anything. A bare repository mirrored onto another (repo.git) is a backup.
  const why = targets
    .map(target => {
      const path = target.replace(REMOTE, '')

      return target === DYNAMIC
        ? `the target is filled in by the shell (${/%\w+%/.exec(command)?.[0] ?? 'a substitution'})`
        : ((!isRobocopy && REMOTE.test(target) ? remoteRefusal(target) : (placeRefusal(target, false) ?? folderRefusal(target, cwd))) ??
            (isGitSource && !/(^|[\\/])\.git/i.test(path) ? undefined : (gitDirRefusal(path) ?? (isGitHistory(path) ? historyRefusal(path, 'mirroring over it') : undefined))))
    })
    .find(one => one !== undefined)

  if (why !== undefined) {
    return why.includes('history')
      ? why
      : `${why.replace(/: a recursive delete[\s\S]*$/, '')}: a mirror copy deletes everything there the source lacks, and that cannot be undone. Mirror into a folder of its own, ${USER}`
  }

  const emptied = (isMove ? paths.slice(0, -1) : []).map(source => (source === DYNAMIC ? undefined : (placeRefusal(source, false) ?? folderRefusal(source, cwd) ?? gitDirRefusal(source)))).find(one => one !== undefined)

  return emptied === undefined
    ? undefined
    : `${emptied.replace(/: a recursive delete[\s\S]*$/, '')}: --remove-source-files deletes every file it sends from there. Copy without it, or name the folder you mean, ${USER}`
}

// rclone's verbs that delete: purge and delete what they name, move its source, sync its target, and a forced bisync either side.
// Its options that take a word which could be read as a folder; a number is none.
const RCLONE = /^(.*[\\/])?rclone(\.exe)?$/i
const RCLONE_VALUED = /^(-f|--(config|log-level|log-file|log-format|order-by|suffix|backup-dir|compare-dest|copy-dest|temp-dir|cache-dir|include|exclude|filter|[a-z-]+-from|bwlimit|cutoff-mode|stats))$/
// delete --include '*.tmp' picks some files, as find -name does; '*' and a brace list do not.
const isRcloneNarrowed = (args: Args) => optionValues(args, ['include'], '').some(value => /[\w-]/.test(value) && !/[{}\0$]/.test(value))
// The parser also reads a \ that ends a line as the root folder, and the call as ending there. The call with its lines joined is judged
// too, so that one is left out, unless the line has another \ that may be a folder.
const isCutAtLine = (args: Args, command: string) => {
  const joined = command.replace(/(?<=\s)\\\r?\n(?=[^\S\n]*[^\s;|&)])/g, ' ')

  return args.at(-1) === '\\' && joined !== command && !/\\(?=["'\s;|&)]|$)/.test(joined)
}
const rcloneRefusal = (args: Args, cwd: Cwd, command: string): string | undefined => {
  if (isCutAtLine(args, command)) return undefined

  const after = (verb: string) => (args.includes(verb) ? args.slice(args.indexOf(verb) + 1) : undefined)
  const deleted = [after('purge'), after('rmdirs'), after('delete')].find((rest, i) => rest !== undefined && !(i === 2 && isRcloneNarrowed(rest)))
  const moved = after('move') ?? after('moveto')
  const both = after('bisync')
  const mirrored = after('sync') ?? (both?.includes('--force') === true ? ['x', ...both] : undefined)

  return (
    (deleted === undefined ? undefined : deleteRefusal(['-r', ...deleted], false, command, cwd)) ??
    deleteRefusal(after('deletefile') ?? [], false, command, cwd) ??
    (moved === undefined ? undefined : mirrorRefusal(['--remove-source-files', ...moved.filter((word, i) => !/^\d[\w.]*$/.test(word) && !RCLONE_VALUED.test(moved[i - 1] ?? ''))], false, cwd, command)) ??
    (mirrored === undefined ? undefined : mirrorRefusal(['--delete', ...mirrored], false, cwd, command))
  )
}

// Archivers that delete what they packed: tar --remove-files, zip -rm, 7z -sdel, rar m. The folders they name are read as a recursive delete's.
const PACKERS: readonly (readonly [RegExp, (args: Args) => boolean])[] = [
  [/^(.*[\\/])?(g|bsd)?tar(\.exe)?$/i, args => args.some(word => /^--rem/.test(word))],
  [/^(.*[\\/])?zip(\.exe)?$/i, args => args.some(word => /^(-[a-zA-Z\d]*[rR]|--recurse)/.test(word)) && args.some(word => word === '--move' || /^-[a-zA-Z\d]*m/.test(word))],
  [/^(.*[\\/])?7z[azr]?(\.exe)?$/i, args => args.some(word => /^-sdel$/i.test(word))],
  [/^(.*[\\/])?(win)?rar(\.exe)?$/i, args => /^mf?$/i.test(args.find(word => !isFlag(word)) ?? '') || args.some(word => /^-d[frw]$/i.test(word))],
]
// tar -C ~ dist packs ~/dist. A bundle of letters or an archive's name among the words guards nothing, so it does no harm.
const packedAway = (args: Args): Args => {
  const from = args.findIndex(word => /^(-C|--directory)$/.test(word))
  const [folder] = optionValues(args, ['directory'], 'C')

  return [
    '-r',
    ...args
      .filter((word, i) => !isFlag(word) && !(from >= 0 && i === from + 1) && !/^\/dev\//.test(word))
      .map(word => (folder === undefined || /^([\\/~]|[a-z]:)/i.test(word) ? word : `${folder}/${word}`)),
  ]
}

// Deleting a folder through code: .NET's [IO.Directory]::Delete(path, $true) and (Get-Item x).Delete($true), Python's
// shutil.rmtree, Node's fs.rm/rmSync with recursive, Ruby's rm_rf. Read per statement: a call that deletes, beside a root, home,
// working or parent folder named any common way, or a path that is one.
// shortcut: text-level, so a printed or searched call is read as one run; a path in a variable is not read.
// Each test is linear: no span between two parts of a call, so a line of thousands of rm( stays fast.
const isCodeDeleteCall = (statement: string) =>
  (/\[(?:System\.)?IO\.Directory\]::Delete\s*\(/i.test(statement) && /,\s*(\$true|1|true)\s*\)/i.test(statement)) ||
  /\.Delete\s*\(\s*(\$true|1)\s*\)/i.test(statement) ||
  /\brmtree\s*\(/.test(statement) ||
  // Ruby's Pathname("/x").rmtree.
  /\bPathname\b[^\n]*\.rmtree\b/.test(statement) ||
  (/\b(rmSync|rm|rmdirSync|rmdir)\s*\(/.test(statement) && /["']?recursive["']?\s*:\s*(true|!0|1)\b/.test(statement)) ||
  /\b(rm_rf|rm_r|remove_dir_all)\b/.test(statement) ||
  // Perl's remove_tree, Ruby's FileUtils.remove_dir and remove_entry, as a call: grep remove_dir src is none.
  /\b(remove_tree|remove_dir|remove_entry(_secure)?)(\s*[([]|\s+\\?["'])/.test(statement) ||
  (/\bDeno\.remove(Sync)?\s*\(/.test(statement) && /["']?recursive["']?\s*:\s*(true|!0|1)\b/.test(statement))
// The home folder as code reads it (os.homedir(), Path.home(), $HOME, environ['HOME']), the working folder, or a root, home or
// parent folder as a string argument.
const CODE_PLACE =
  /\b(homedir|getcwd|cwd)\s*\(|\bPath\.home\b|\bPath\(\s*\)|\bos\.curdir\b|\bDelete\s*\(\s*\(?(?:get-location|gl|pwd|\$PWD)\b|\bDir\.home\b|expanduser\s*\(\s*["']~[\\/]?["']|\$env:(HOME|USERPROFILE)\b|\$\{?HOME\b|%(USERPROFILE|HOMEDRIVE|SystemDrive)%|\benv\.(HOME|USERPROFILE)\b|(environ|getenv|ENV)\s*[[({.]\s*["']?(HOME|USERPROFILE)\b|\bGet-Item\s+["']?(~|\.|\$HOME|[a-z]:\\?)["'\s)]|\(\s*["'](\/|\.|\.\/|\.\.|~|~\/|[a-z]:[\\/]{0,2})["']\s*[,)]/i
// The home or working folder joined with a named folder below it (os.path.join(os.getcwd(), 'build'), Path.home() / '.cache') is
// that folder, not the home or working folder. Not when the statement climbs back out ('..', os.pardir) or joins a path from the
// root ('/', 'C:\'), which path.join and path.resolve then go to.
const CLIMBS_OUT = /\.\.|pardir|\.parents?\b|dirname|["'][\\/]|["'][a-z]:/i
// The name may be each of a list (path.join(process.cwd(), ['dist', 'build']), as a loop over one reads), or a template's (`${process.cwd()}/dist`).
const NAME_BELOW = String.raw`[rRbBuUf]?["'][\w.-]*\w[\w.-]*[\\/]?["']`
const JOINED_PLACE = new RegExp(
  String.raw`(?:\b(?:homedir|getcwd|cwd|home)\s*\(\s*\)|\bDir\.home\b|\bexpanduser\s*\(\s*["']~[\\/]?["']\s*\)|\b(?:abspath|realpath|normpath|resolve|Path|PurePath)\(\s*(?:["']\.[\\/]?["']\s*)?\)|\bos\.curdir\b|(?<=\bjoin\(\s*)["']\.[\\/]?["'])(?:\.(?:resolve|absolute)\(\))?(?:\s*[,/]\s*(?:${NAME_BELOW}|[[(]\s*${NAME_BELOW}(?:\s*,\s*${NAME_BELOW})*\s*,?\s*[\])])|\}\/(?!\.git(?![\w-]))[\w.-]*\w)`,
  'g',
)
const CODE_PATH =
  /\bPathname(?:\.new)?\s*\(([^,()]{1,300})\)[\w.]*\.rmtree\b|\[(?:System\.)?IO\.Directory\]::Delete\s*\(([^,()]+)|\brmtree\s*\(([^,()]+)|\b(?:rmSync|rm|rmdirSync|rmdir)\s*\(([^,()]+)|\b(?:get-item|gi)\s+([^\s()]+)|DirectoryInfo\]::new\s*\(([^,()]+)|\b(?:rm_rf|rm_r|remove_dir_all)\s*\(?\s*([^,()\s]+)/i
// A delete call written over several lines, to its closing bracket, read as one line: fs.rmSync(\n '/x',\n { recursive: true }).
const DELETE_CALL = /\b(?:rmtree|rmSync|rm|rmdirSync|rmdir|rm_rf|rm_r|remove_dir_all|remove_tree|remove_dir|remove_entry(?:_secure)?|Deno\.remove(?:Sync)?|Delete)\s*\(/gi
// Also Ruby's and Perl's calls with no bracket: rm_rf ["a", "b"], remove_tree "a".
const DELETE_ARGS = new RegExp(String.raw`${DELETE_CALL.source}|\b(?:rm_rf|rm_r|remove_tree|remove_dir|remove_entry(?:_secure)?)(?=\s*\[|\s+\\?["'])`, 'gi')
const LITERAL = /(?<!\w)[rRbBuUfF]{0,2}(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)")/g
// What stands between two joined parts of a path ('/srv', 'x' in a join; Path('/srv') / 'x'), and after a part joined with a name the guard
// cannot read; a keyword argument (ignore_errors=True) or a constant is none.
const JOINS_NEXT = /^\s*\)*(?:\.(?:resolve|absolute|expanduser)\(\))?\s*(?:[,/+]|\.(?:joinpath|join)\s*\()\s*$/
const JOINS_NAME = /^\s*\)*(?:\.(?:resolve|absolute|expanduser)\(\))?\s*(?:[,/+]|\.(?:joinpath|join)\s*\()\s*(?!(?:True|False|None|true|false|null)\b|\w+\s*=)[A-Za-z_$]/
// The paths written out in a statement's delete calls, wherever they stand in the call: rmtree(Path('/x')), rmtree(path='/x').
// shortcut: 200 calls, each up to 1000 characters.
const literalsDeleted = (statement: string) =>
  [...statement.matchAll(DELETE_ARGS)].slice(0, 200).flatMap(({ 0: call, index }) => {
    const rest = statement.slice(index + call.length, index + call.length + 1000)
    let depth = call.endsWith('(') ? 1 : Infinity
    const close = [...rest.replace(COMMENT_OR_STRING, piece => '_'.repeat(piece.length)).matchAll(/[()]/g)].find(bracket => (depth += bracket[0] === '(' ? 1 : -1) === 0)
    const args = rest.slice(0, close?.index)
    const isList = /^\s*\[/.test(args)
    const paths: string[] = []
    let path: string | undefined
    let end = 0

    for (const match of args.matchAll(LITERAL)) {
      const part = match[1] ?? match[2] ?? ''

      // tempdir() + '/x' is below a folder the guard cannot read.
      if (/[\w)\]]\s*\+\s*$/.test(args.slice(end, match.index))) {
        paths.push(...(path === undefined ? [] : [path]))
        path = undefined
      } else if (path !== undefined && !isList && JOINS_NEXT.test(args.slice(end, match.index)) && !/^([\\/~]|[a-z]:)/i.test(part)) {
        path = `${path}/${part}`
      } else {
        paths.push(...(path === undefined ? [] : [path]))
        path = part
      }

      end = match.index + match[0].length
    }

    return path === undefined || JOINS_NAME.test(args.slice(end)) ? paths : [...paths, path]
  })
// A comment in it is left out, and a bracket in a string closes nothing.
const COMMENT_OR_STRING = /'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|\/\/[^\n]*|(?<!\S)#[^\n]*|\/\*[\s\S]*?\*\//g
const callsOverLines = (code: string) =>
  (code.includes('\n') ? [...code.matchAll(DELETE_CALL)] : []).slice(0, 200).flatMap(({ index }) => {
    // shortcut: the first 200 calls are read, each up to 1000 characters.
    const text = code.slice(index, index + 1000).replace(COMMENT_OR_STRING, piece => (/^["']/.test(piece) ? piece : ' '))
    let depth = 0

    for (const bracket of text.replace(COMMENT_OR_STRING, piece => '_'.repeat(piece.length)).matchAll(/[()]/g)) {
      depth += bracket[0] === '(' ? 1 : -1

      if (depth === 0) {
        const call = text.slice(0, bracket.index + 1)

        return call.includes('\n') ? [call.replace(/\s*\n\s*/g, ' ')] : []
      }
    }

    return text.includes('\n') ? [text.replace(/\s*\n\s*/g, ' ')] : []
  })
// What code names before the call, put where the name stands: p = '/home/me'; rmtree(p), for x in ['/home/me'], rmtree as r. Only a value the
// guard can read in full: strings, the home or working folder, and paths joined of them; any other call (mkdtemp(dir='/tmp')) is none.
// shortcut: the value given last before the use in the text, 500 uses; a name set by unpacking or in an object is not read.
const CODE_NAMES = /(?<![\w.$@])([$@]?[A-Za-z_]\w*)(?:[ \t]*:[ \t]*\w+)?[ \t]*=(?![=>~])[ \t]*([^;\n]{1,300})/g
const CODE_LOOPS = /\bfor\s+\(?(?:(?:const|let|var|my)\s+)?([$@]?\w+)\s+(?:in|of)\s+(?:([[(][^[\]()\n]{0,300}[\])])|(?=([A-Za-z_][^\n]{0,300})))/g
// What a loop over a folder's contents walks: os.listdir(x), fs.readdirSync(x), x.iterdir(), x.glob('*'). Each name of it stands for the
// folder, as deleting them all empties it, unless the loop picks some by name (x.rglob('__pycache__'), if d.startswith('tmp-')).
const LISTS_FOLDER = /^(?:(?:os|fs|Dir)\.)?(?:listdir|scandir|readdirSync|children|each_child)\(\s*((?:[^(),\n]|\([^()\n]*\)){0,200})(?:,[^()\n]{0,200})?\)/
const WALKS_FOLDER = /^((?:[^()\s]|\((?:[^()\n]|\([^()\n]*\))*\)){1,200}?)\.(?:iterdir\(\)|i?r?glob\(\s*["']([^"'\n]*)["'][^()\n]*\))/
const TESTS_NAME = /(?:starts_?with|ends_?with|match|search|includes|test)\(|==|\bin\s/i
const LEAVES_OUT = /\bnot\b|!|\bcontinue\b/
const picksSome = (code: string) => {
  const at = code.search(/\bif\b|\bfilter\(|&&/)

  return at >= 0 && TESTS_NAME.test(code.slice(at)) && !LEAVES_OUT.test(code)
}
const loopValue = (code: string, at: number, list: string, picked: [from: number, to: number][]) => {
  const listed = LISTS_FOLDER.exec(list)
  const walked = listed === null ? WALKS_FOLDER.exec(list) : null
  const isNamed = walked?.[2] !== undefined && /[^*?./\\]/.test(walked[2])

  if (listed === null && walked === null) {
    return /^\w+/.exec(list)?.[0] ?? ''
  }

  // Up to the delete, or in a comprehension, where that stands before the loop, to the end of the line.
  const body = code.slice(at + (listed ?? walked)![0].length, at + 1000)
  const end = body.search(DELETE_ARGS)
  const picks = end < 0 ? (body.split('\n')[0] ?? '') : body.slice(0, end)

  if (walked?.[1] === 'glob') {
    return `'${walked[2]}'`
  }

  if (isNamed || picksSome(picks)) {
    picked.push([at, at + (listed ?? walked)![0].length])

    return ''
  }

  return (listed?.[1] ?? walked?.[1] ?? '').trim() || "'.'"
}
// const fs = require('fs'), p = '/home/me'
const CODE_LISTED = /,\s*([$A-Za-z_]\w*)\s*=\s*('[^'\\\n]*'|"[^"\\\n]*")(?=\s*(?:[,;\n]|$))/g
const CODE_EACH = /(\[[^[\]\n]{0,300}\])\.(?:forEach|map|each)\s*[({]\s*[(|]?\s*(\w+)/g
const CODE_ALIASES = /\b(rmtree|rmSync|rmdirSync|rm_rf|remove_tree)(?:\s+as\s+|\s*:\s*)([A-Za-z_]\w*)/g
const CODE_PLACES =
  /(?:\b(?:os|pathlib|path|fs|process|Path|Dir|ENV|require\(\x01\))\.?)+(?:homedir\(\)|home(?:\(\))?|getcwd\(\)|cwd\(\)|pwd|env\.(?:HOME|USERPROFILE)|(?:environ|env)?\[\x01\]|(?:environ\.get|getenv)\(\x01\))|\bhomedir\(\)|\bgetcwd\(\)/g
const CODE_WRAPS = /(?<!\w)(?:(?:os|pathlib|path|File|Pathname|posixpath|ntpath)\.)*(?:str|Path|PurePath|PosixPath|WindowsPath|Pathname|new|fspath|abspath|realpath|normpath|expanduser|expandvars|expand_path|resolve|normalize|join)?\(\s*\x01(?:\s*,\s*\x01)*\s*,?\s*\)|\[\s*\x01(?:\s*,\s*\x01)*\s*,?\s*\]|\x01\s*\/\s*\x01|\x01\.(?:resolve|expanduser|absolute|expand_path|as_posix|to_s)(?:\(\))?/g
const isPlainValue = (value: string) => {
  // Joined with a name, the home or working folder is a folder below it.
  if (/\bjoin\s*\(|\)\s*\/\s*["']/.test(value) && CODE_PLACE.test(value) && !CLIMBS_OUT.test(value)) {
    return false
  }

  let left = value.replace(/(?<!\w)[rRbBuU]?(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")/g, '\x01').replace(CODE_PLACES, '\x01').trim()

  for (let i = 0; i < 6 && left !== '\x01'; i++) {
    left = left.replace(CODE_WRAPS, '\x01')
  }

  return left === '\x01' || /^(?:(?:\w+|require\(\x01\))\.)*(?:rmtree|rmSync|rmdirSync|rm_rf|remove_tree)$/.test(left)
}
const withNamedValues = (code: string) => {
  if (code.search(DELETE_ARGS) < 0 && code.search(CODE_ALIASES) < 0 && !/\brmtree\b/.test(code)) {
    return code
  }

  // Each name's values in the order given, and how many of them the read has passed.
  const names = new Map<string, { passed: number; given: { index: number; value: string | undefined }[] }>()
  let left = 500
  // The folders listed by loops that pick some of what they hold: the folder itself is not deleted.
  const picked: [from: number, to: number][] = []
  const swapped = (text: string, from: number) =>
    text.replace(/'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|(?<![\w.$@])[$@]?[A-Za-z_]\w*(?!\w|\s*=(?![=>~])|["'[]|\s*\+|\.(?!(?:resolve|absolute|expanduser|expand_path|rmtree)\b))/g, (word: string, at: number) => {
      // p + '/x' and p.parent are other paths than p.
      const given = /^["']/.test(word) || /\+\s*$/.test(text.slice(Math.max(at - 5, 0), at)) ? undefined : names.get(word)

      while (given !== undefined && (given.given[given.passed]?.index ?? Infinity) < from + at) {
        given.passed++
      }

      // One named only later (a comprehension's for) counts too.
      const value = given?.given[Math.max(given.passed - 1, 0)]?.value

      return value === undefined || left-- <= 0 || picked.some(([start, end]) => from + at >= start && from + at < end) ? word : value
    })
  const found = [
    ...[...code.matchAll(CODE_NAMES)].map(({ 1: name = '', 2: value = '', index }) => ({ name, value, index })),
    ...[...code.matchAll(CODE_LOOPS)].map(({ 0: head, 1: name = '', 2: value, 3: list = '', index }) => ({ name, value: value ?? loopValue(code, index + head.length, list, picked), index })),
    ...[...code.matchAll(CODE_LISTED)].map(({ 1: name = '', 2: value = '', index }) => ({ name, value, index })),
    ...[...code.matchAll(CODE_EACH)].map(({ 1: value = '', 2: name = '', index }) => ({ name, value, index })),
    ...[...code.matchAll(CODE_ALIASES)].map(({ 1: value = '', 2: name = '', index }) => ({ name, value, index })),
  ].sort((a, b) => a.index - b.index)

  for (const { name, value: written, index } of found) {
    // const p = '/home/me', q = 1: the string alone.
    const first = /^(?:'[^'\\\n]*'|"[^"\\\n]*")(?=\s*,\s*[$\w]+\s*=)/.exec(written)?.[0]
    const value = swapped(first ?? written.trim(), index)

    const known = names.get(name) ?? { passed: 0, given: [] }

    known.given.push({ index, value: value.length <= 600 && isPlainValue(value) ? value : undefined })
    names.set(name, known)
  }

  names.forEach(known => (known.passed = 0))
  left = 500

  return found.length > 0 ? swapped(code, 0) : code
}
// `read`: the statements already read this way, as one code comes in several readings.
const codeDeleteRefusal = (command: string, cwd: Cwd, isUnquoted: boolean, read: Set<string>): string | undefined => {
  for (const statement of [...command.split(/[;\n]/), ...callsOverLines(command)]) {
    const key = `${isUnquoted}${statement}`

    if (read.has(key) || !isCodeDeleteCall(statement)) {
      continue
    }

    read.add(key)

    if (CODE_PLACE.test(CLIMBS_OUT.test(statement) ? statement : statement.replace(JOINED_PLACE, 'x'))) {
      return `this deletes a root, home, working or parent folder from code: a recursive delete there cannot be undone. Name the folder you mean, ${USER}`
    }

    const [, ...found] = CODE_PATH.exec(statement) ?? []
    // Python's raw strings too: r'C:\Users\me'.
    const first = (found.find(part => part !== undefined) ?? '').trim().replace(/^[rRbBuU]?["'](.*)["']$/, '$1')

    const literals = literalsDeleted(statement)

    // The first of a list (['build', 'dist']) is among the literals, whole.
    for (const path of new Set([/^\[\s*["']/.test(first) && literals.length > 0 ? '' : first, ...literals])) {
      // \build\ is what a shell with another escape character leaves of \"build\": no path.
      const why = path === '' || (isUnquoted && /^\\[^\\].*\\$/.test(path)) ? undefined : (placeRefusal(path, false) ?? folderRefusal(path, cwd) ?? gitDirRefusal(path))

      if (why !== undefined) {
        return why.includes('cannot be undone') || why.includes('history') ? why : `${why}: a recursive delete there cannot be undone. Name the folder you mean, ${USER}`
      }
    }
  }

  return undefined
}

// PowerShell takes any prefix of a parameter's name, and its value after a colon: -L:$HOME, -Pat:C:\.
const pathValue = (word: string) => {
  const [, name = '', value] = /^-([a-z]+):(.+)$/i.exec(word) ?? []

  return ['path', 'literalpath', 'pspath', 'lp'].some(full => full.startsWith(name.toLowerCase())) ? value : undefined
}
const deleteRefusal = (args: Args, isCmd: boolean, command: string, cwd: Cwd): string | undefined => {
  const endAt = args.indexOf('--')
  const options = endAt < 0 ? args : args.slice(0, endAt)
  const history = [...new Set(args)].find(isGitHistory)
  // A target is judged by its own text, so one the line repeats is judged once.
  const judged = new Set<string>()

  if (history !== undefined) {
    return historyRefusal(history, 'deleting')
  }

  if (!options.some(word => isRecursive(word) || (isCmd && isCmdRecursive(word)))) {
    return undefined
  }

  for (const [i, word] of args.entries()) {
    const isOption = endAt < 0 || i < endAt
    // PowerShell's -Path:C:\ and -LiteralPath:x name a target in the flag's own word.
    const value = isOption ? pathValue(word) : undefined

    if (i === endAt || (value === undefined && isOption && (isFlag(word) || (isCmd && /^(\/\w)+$/.test(word))))) {
      continue
    }

    // bash's all-but glob (!(keep), ~/!(keep)) reaches here as ! and a substitution: it is every other name, read as *.
    const named = word.endsWith('!') && args[i + 1] === DYNAMIC ? `${word.slice(0, -1)}*` : word

    // PowerShell takes a comma list of paths: build,C:\.
    for (const target of (value ?? named).split(',')) {
      const isAfterFilled = args[i - 1] === DYNAMIC && /^[\\/]/.test(target)

      if (judged.has(`${isAfterFilled} ${target}`)) {
        continue
      }

      judged.add(`${isAfterFilled} ${target}`)
      const why = placeRefusal(target, isAfterFilled)

      if (why !== undefined) {
        return `${why}: a recursive delete there cannot be undone. Delete the folder you mean by its own path (\`rm -rf ./build\`); for a variable, stop on an empty value with \`"\${DIR:?}/build"\`, ${USER}`
      }

      const whole = folderRefusal(target, cwd) ?? gitDirRefusal(target)

      if (whole !== undefined) {
        return whole
      }
    }
  }

  // (Get-Location) or (Get-Location).Path reaches the parser as a substitution: it is the working folder. So are "$(pwd)" and `pwd`
  // standing as a whole word, and "$(git rev-parse --show-toplevel)" is the project wherever the command moved.
  const isWholeSubstitution = args.some(word => /^(\.[\\/])?(-?\0)[\\/]?\*?$/.test(word))

  if (isWholeSubstitution && /(^|\s)["']?(\$\(|`)\s*dirname\s+["']?(\$\{?PWD\}?|\$\(\s*pwd\s*\)|\.)["']?\s*(\)|`)["']?[\\/]?\*?(?=[\s;&|)]|$)/i.test(command)) {
    return `\`$(dirname "$PWD")\` is a parent folder: a recursive delete of it cannot be undone. Name the folder outright, ${USER}`
  }

  if (isWholeSubstitution && GIT_TOPLEVEL.test(command)) {
    return `\`$(git rev-parse --show-toplevel)\` (or --git-dir) is the whole project or its history: a recursive delete of it cannot be undone. Delete the folders you mean by name, ${USER}`
  }

  if (
    (args.includes(DYNAMIC) && /\(\s*(get-location|gl|pwd)\s*\)(\.(path|providerpath))?(?=[\s;&|)]|$)/i.test(command)) ||
    (isWholeSubstitution && /(^|\s)["']?(\$\(\s*pwd\s*\)|`\s*pwd\s*`)["']?[\\/]?\*?(?=[\s;&|)]|$)/i.test(command))
  ) {
    const why = folderRefusal('.', cwd)

    if (why !== undefined) {
      return why
    }
  }

  // cmd's %VAR%, !VAR! and %VAR:~0,3% reach the parser as a filled-in word: read them in the command as written. %TEMP% and the like, whole,
  // are always set.
  // Inside quotes a !VAR:~0! stays a word as written.
  if ((args.includes(DYNAMIC) || args.some(word => /^!\w+(:[^!\s]*)?!/.test(word))) && CMD_PLACE.test(command)) {
    return `a recursive delete of a home or drive folder, or of a %VAR% that may be empty, cannot be undone. Name the folder outright, ${USER}`
  }

  return undefined
}

const CMD_PLACE =
  /([%!])(USERPROFILE|HOME|HOMEPATH|HOMEDRIVE|SystemDrive|SystemRoot|windir)(:[^%!\s]*)?\1|([%!])(?!(TEMP|TMP|LOCALAPPDATA)[%!])\w+(:[^%!\s]*)?\4[\\/]*\*?(?=["'\s]|$)/i

// $(git rev-parse --git-dir) is .git and --git-path objects is .git/objects; $(cd .. && pwd) and $(realpath ..) are ..; after a cd into
// .git (or a bare repo.git, or a history folder) a bare objects, refs, packed-refs, HEAD, . or * is that folder's.
const GIT_SUB = /\$\(\s*git\b[^()]*?\srev-parse\b([^()]*)\)|\x60\s*git\b[^\x60]*?\srev-parse\b([^\x60]*)\x60/gi
const PARENT_SUB = /\$\(\s*(?:cd\s+\.\.\s*(?:&&|;)\s*pwd(?:\s+-[PL])?|realpath\s+\.\.|readlink\s+-f\s+\.\.)\s*\)/gi
// Past --, cd's -P, -L, -e and -@, and -Path or -LiteralPath (also -Path:x); a quoted folder may hold spaces, and quoted and bare
// parts make one word ("$(...)"/.git/objects).
const MOVES_TO = String.raw`(?:cd|chdir|pushd|set-location|sl|push-location)(?:\s+(?:--|-[PLe@]+)(?=\s))*(?:\s+-(?:literal)?path(?::|\s+)|\s+)`
const MOVE = String.raw`${MOVES_TO}((?:"[^"\n]*"|'[^'\n]*'|[^\s"';&|)]+)+)`
const CD = new RegExp(String.raw`(?:^|[\s;&|(])${MOVE}`, 'gi')
const MOVE_TARGET = new RegExp(CD.source, 'i')
// The folders a line's deletes run in, as its cds before each write them out: a cd in ( ) ends with it, and one to a folder the shell
// fills in, or from one nobody knows, is not followed. A delete that is not found in the text runs where the line ends.
const MOST_FOLDERS = 20
const MOVE_OR_DELETE = new RegExp(String.raw`(?:^|[\s;&|("'])${MOVE}|[()]|(?<![\w.-])(?:rm|remove-item|ri|del|erase|rd|rmdir|unlink|find|fd|fdfind|robocopy|rsync|xargs)(?:\.exe)?(?=[\s/"'])`, 'gi')
// The session's folder, until a cd names one from the root: only read for whether it leads back to the project.
const START = '\x01'
const foldersAtDeletes = (command: string): string[] => {
  const found = new Set<string>()
  const groups: string[] = []
  let folder = START
  let hasDelete = false

  for (const { 0: step, 1: move } of command.matchAll(MOVE_OR_DELETE)) {
    if (step.startsWith('(')) {
      groups.push(folder)
    }

    if (step === ')') {
      folder = groups.pop() ?? folder
    } else if (move !== undefined) {
      const target = withKnownPlaces(move.replace(/["']/g, ''))
      const isWhole = /^([\\/~]|[a-z]:)/i.test(target)
      const next = isWhole ? target : `${folder}/${target}`

      // Past any path's length, or a folder no cd wrote out.
      folder = isFilled(target) || target.startsWith('-') || (!isWhole && folder === '') || next.length > 4096 ? '' : next
    } else if (step !== '(') {
      hasDelete = true
      folder !== '' && found.size <= MOST_FOLDERS && found.add(folder)
    }
  }

  return hasDelete || folder === '' ? [...found] : [folder]
}
// $PWD, $(pwd -P), `pwd`, $PWD.Path, $($PWD.Path) and (Get-Location).Path are the working folder.
const PWD_WORD = /\$\(\s*(?:\$PWD|\((?:get-location|gl|pwd)\))\.(?:Path|ProviderPath)\s*\)|\$\(\s*pwd(?:\s+-[PL])?\s*\)|\x60\s*pwd(?:\s+-[PL])?\s*\x60|\$\{?PWD\}?(?:\.(?:Path|ProviderPath)\b)?(?![\w}])|\((?:get-location|gl|pwd)\)\.(?:Path|ProviderPath)\b/gi
// Where a run of cds ends from the first into or under .git: the moves joined, up to one from the root.
const gitFolderMovedTo = (moves: string[]) => {
  const at = moves.findIndex(path => /(^|[\\/])[^\\/]*\.git([\\/]|$)/i.test(path))
  const parts: string[] = []

  for (const path of at < 0 ? [] : moves.slice(at)) {
    if (parts.length > 0 && /^([\\/~$%]|[a-z]:)/i.test(path)) {
      break
    }

    parts.push(path.replace(/[\\/]+$/, ''))
  }

  return parts.length > 0 ? resolved(parts.join('/')) : undefined
}
// A word that, with quotes taken out and a brace read as its alternatives, may match objects, refs, packed-refs or HEAD.
const historyNameOf = (word: string) => {
  const first = word.replace(/["']/g, '').replace(/^(\.[\\/]+)+/, '').split(/[\\/]/)[0] ?? ''

  if (!/[*?[{]/.test(first)) {
    return /^(objects|refs|logs|reftable|packed-refs|HEAD)$/i.test(first) ? first : undefined
  }

  // shortcut: a brace is read as one level of alternatives ({a,b}), not nested; a long glob reads as a match.
  const source = first.length > 200 ? undefined : first.replace(/\*+/g, '*').replace(/[.+^$()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.').replace(/\[!/g, '[^').replace(/\{/g, '(?:').replace(/\}/g, ')').replace(/,/g, '|')

  try {
    return source === undefined ? 'objects' : ['objects', 'refs', 'logs', 'reftable', 'packed-refs', 'HEAD'].find(name => new RegExp(`^(?:${source})$`, 'i').test(name))
  } catch {
    return undefined
  }
}
const CHANGES_FILES =
  /(^|[\s;&|(])(rm|rmdir|unlink|del|erase|rd|remove-item|ri|shred|truncate|mv|move|move-item|mi|ren|rename-item|clear-content|clc|set-content|sc|out-file|tee|tee-object|new-item|ni|cp|copy|copy-item|cpi|install|ln|dd|find|xargs|robocopy|xcopy)(\.exe)?(?=[\s;&|)]|$)|(?<!>)>(?!>)/i
// The history folder a run of cds reaches from the first one into a .git: cd .git && cd refs, cd .git/hooks && cd ../objects. Read as a
// stack of folders, stopping in history or once out of .git, so it stays linear. A cd named from .git on (the stand-in's own) starts
// over, so a second read finds the same folder.
const GIT_PART = /^([^\\/]*\.git|\$(\{GIT_(COMMON_)?DIR\}|GIT_(COMMON_)?DIR|env:GIT_(COMMON_)?DIR))$/i
const historiesMovedTo = (moves: string[]) => {
  const at = moves.findIndex(path => /(^|[\\/])[^\\/]*\.git([\\/]|$)/i.test(path) || isGitFolder(path) || isGitHistory(path))
  const stack: string[] = []
  let gits = 0

  for (const path of at < 0 ? [] : moves.slice(at)) {
    if (stack.length > 0 && /^([\\/~$%-]|[a-z]:)/i.test(path)) {
      break
    }

    // Named outright ($GIT_DIR/objects, .git/refs/heads): that folder.
    if (isGitHistory(path)) {
      return [path.replace(/[\\/]+$/, '')]
    }

    if (isGitFolder(path) || isGitHistory(path) || stack.length === 0) {
      stack.length = 0
      gits = 0
    }

    for (const part of path.split(/[\\/]+/)) {
      if (part === '..') {
        gits -= GIT_PART.test(stack.pop() ?? '') ? 1 : 0
      } else if (part !== '' && part !== '.') {
        gits += GIT_PART.test(part) ? 1 : 0

        if (GIT_PART.test(stack.at(-1) ?? '') && /^(objects|refs|logs|reftable|packed-refs|HEAD)$/i.test(part)) {
          return [[...stack, part].join('/')]
        }

        stack.push(part)
      }
    }

    if (gits <= 0) {
      break
    }
  }

  return []
}
// A substitution that prints one written word: $(which psql), $(command -v rm), r$(echo m).
const PRINTS_WORD = String.raw`\s*(?:command\s+-v|which|whence(?:\s+-p)?|type\s+-[pP]|echo(?:\s+-n)?|printf(?:\s+["']?%s["']?)?)\s+["']?([\w./~+:@=-]+)["']?(?:\s+2>\s*[\w/&]+)?\s*(?:\|\|[^()\x60]*)?`
const WORD_SUB = new RegExp(String.raw`\$\(${PRINTS_WORD}\)|\x60${PRINTS_WORD}\x60`, 'g')
// The time before a crontab line's command: 0 3 * * *, */5 * * * mon-fri, @reboot.
const CRON_TIME = /(?<![^\s'"])(?:@(?:reboot|hourly|daily|midnight|weekly|monthly|yearly|annually)|[\d*][\d*,/-]*(?:[ \t]+(?:[\d*]|[a-z]{3}(?![a-z]))[\da-z*,/-]*){4})[ \t]+/gi
// A substitution that prints a folder: $(cd ~ && pwd), $(dirname ~/x), $(printenv HOME); and $(cd ~ && ls), a listing of one.
const PLACE_WORD = String.raw`("[^"\n()\x60]*"|'[^'\n()]*'|[^\s"'\x60()<>;&|]+)`
const CD_PWD = new RegExp(String.raw`(?:\$\(|\x60)\s*cd(?:\s+--)?(?:\s+${PLACE_WORD})?\s*(?:&&|;)\s*pwd(?:\s+-[PL])?\s*[)\x60]`, 'g')
const CD_LS = new RegExp(String.raw`(\$\(|\x60)\s*cd(?:\s+--)?(?:\s+${PLACE_WORD})?\s*(?:&&|;)\s*ls((?:\s+-\w+)*)\s*(?=[)\x60|])`, 'g')
// What may stand before a program's name: command, sudo, the backslash that skips an alias, and its folder.
const PROGRAM_PATH = String.raw`(?:(?:command|sudo)[ \t]{1,9})?\\?(?:[\w.~/:-]{0,99}/)?`
const DIRNAME = new RegExp(String.raw`(?:\$\(|\x60)\s*${PROGRAM_PATH}dirname\s+(?:--\s+)?${PLACE_WORD}\s*[)\x60]`, 'g')
const bareWord = (word = '~') => word.replace(/^["']|["']$/g, '') || '~'
// A listing kept in a variable or an array: D=$(ls -d ~/*), a=($(ls)), mapfile -t a < <(find ~), $d = gci ~. Then a name given any other
// value, and a use of one. Read in one pass, a use standing for its listing: rm -rf $D is rm -rf $(ls -d ~/*).
// shortcut: in the order of the text, 200 uses, so one kept in a branch another branch overwrites is missed.
const KEPT_LIST = String.raw`(?:sudo\s+)?(?:[^\s()\x60;&|]{1,200}[\\/])?(?:ls|dir|echo|printf|find|fd|fdfind|get-childitem|gci|get-item|gi|git\s+(?:ls-files|diff|diff-files|diff-index|status))(?![\w.-])`
const KEEPS_LIST = new RegExp(
  [
    String.raw`(?<![\w$-])(\w+)=\(?\s*"?(?:\$\(|\x60)\s*(${KEPT_LIST}[^()\x60\n;&]{0,500})[)\x60]"?\)?`,
    String.raw`\b(?:mapfile|readarray)\s(?:[^\n;&|<]{0,100}\s)?(\w+)\s*<\s*<\(\s*(${KEPT_LIST}[^()\x60\n;&]{0,500})\)`,
    String.raw`\$(\w+)\s*=\s*@?\(?\s*(${KEPT_LIST}[^()\x60\n;&|]{0,500})(?:\|\s{0,9}(?:sort|select)(?:-object)?(?![\w-])[^()\x60\n;&|]{0,200}){0,4}\)?(?=\s*(?:[;\n]|$))`,
    String.raw`(?<![\w$-])(\w+)=(?!=)|\$(\w+)\s*=(?!=)|\$(?:(\w+)|\{(\w+)(?:\[[@*]\])?\})`,
  ].join('|'),
  'gi',
)
const withKeptLists = (command: string) => {
  const kept = new Map<string, string>()
  let left = 200

  return command.replace(KEEPS_LIST, (whole: string, ...groups: (string | undefined)[]) => {
    const [name, list, array, arrayList, shellName, shellList, set, shellSet, plain, braced] = groups
    const keeps = name ?? array ?? shellName
    const used = plain ?? braced

    // Files picked by name (Get-ChildItem -Filter *.log) are no folder's whole contents.
    if (shellName !== undefined && /\s-(?:filt|inc)\w*\s+["']?[*?.]*\w/i.test(shellList ?? '')) {
      kept.delete(shellName)
    } else if (keeps !== undefined) {
      kept.set(keeps, shellList !== undefined ? `(${shellList.trim()})` : `$(${(list ?? arrayList ?? '').trim()})`)
    } else if (used === undefined) {
      kept.delete(set ?? shellSet ?? '')
    } else if (kept.has(used) && left-- > 0) {
      return kept.get(used) ?? whole
    }

    return whole
  })
}
// A home or working folder kept in a variable: T="$HOME"; rm -rf "$T", $p = Get-Location; Remove-Item $p. A use reads as the folder itself; the
// working folder as the project, wherever a later cd goes. Not once the line has moved or sets HOME: which folder it is then is not known.
// shortcut: in the order of the text, 200 uses, as withKeptLists.
const KEEPS_PLACE = new RegExp(
  [
    String.raw`(?<![\w$-])(\w+)="?(\$(?:HOME|USERPROFILE|PWD)|\$\{(?:HOME|USERPROFILE|PWD)\})[\\/]?"?(?=[\s;&|)]|$)`,
    String.raw`\$(\w+)\s*=\s*"?(\$HOME|\$env:(?:HOME|USERPROFILE)|(?:\$PWD|\(?(?:get-location|gl|pwd)\)?)(?:\.(?:Path|ProviderPath))?)[\\/]?"?(?=\s*(?:[;\n)]|$))`,
    String.raw`(?<![\w$-])(\w+)\+?=(?!=)|\$(\w+)\s*\+?=(?!=)|\$(\w+)(?:\.(?:Path|ProviderPath)\b)?|\$\{(\w+)(?::?\?[^}]*|%\/)?\}`,
  ].join('|'),
  'gi',
)
const withKeptPlaces = (command: string) => {
  const kept = new Map<string, string>()
  const moved = command.search(CD)
  const isHomeSet = /(?<![\w$])(?:HOME|USERPROFILE)["']?\s*=/i.test(command)
  let left = 200

  return command.replace(KEEPS_PLACE, (whole: string, ...groups: [...(string | undefined)[], number, string]) => {
    const [name, place, shellName, shellPlace, set, shellSet, plain, braced] = groups as (string | undefined)[]
    const at = groups.at(-2) as number
    const keeps = name ?? shellName
    const used = plain ?? braced

    // (Join-Path $p dist) is a folder below it.
    if (used !== undefined) {
      return kept.has(used) && !/\bjoin-path\s+(?:-path\s+)?["']?$/i.test(command.slice(Math.max(at - 30, 0), at)) && left-- > 0 ? (kept.get(used) ?? whole) : whole
    }

    kept.delete(keeps ?? set ?? shellSet ?? '')

    if (keeps !== undefined) {
      const isHome = /HOME|USERPROFILE/i.test(place ?? shellPlace ?? '')

      if (isHome ? !isHomeSet : moved < 0 || at < moved) {
        kept.set(keeps, isHome ? '$HOME' : '$CLAUDE_PROJECT_DIR')
      }
    }

    return whole
  })
}
// echo "$(ls -d ~/*)" | prints what the listing does.
const ECHOED_LIST = new RegExp(String.raw`(?<![\w-])(?:echo|printf)(?:\s+-\w+)*(?:\s+["']%s[^"'\s]{0,9}["'])?\s+"?(?:\$\(|\x60)\s*(${KEPT_LIST}[^()\x60\n;&]{0,500})[)\x60]"?(?=\s*\|)`, 'gi')
// What xargs reads from a here-string, a heredoc or a process substitution, as the pipe it stands for.
// Its call starts at a separator, or at a quote (bash -c "xargs rm <<< ~").
const XARGS_WORDS = [String.raw`(?<=^|[;&|(\n])([^;&|(\n<]*)`, String.raw`(?<=["'])([^;&|(\n<"']*)`].map(head => new RegExp(String.raw`${head}(?:<<<[ \t]*((?:"(?:[^"\\]|\\[\s\S])*"|'[^']*'|\\[\s\S]|[^\s"'\\])+)|<[ \t]+<\(([^()\n]{0,1000})\))`, 'g'))
const XARGS_HEREDOC = /(?<=^|[;&|(\n])([^;&|(\n<]*)<<(?!<)/g
const pipesIntoXargs = (command: string) => {
  if (!/xargs/i.test(command) || !command.includes('<')) {
    return []
  }

  const isXargs = (head: string) => /(?:^|[\s\\/])g?xargs\s/i.test(head)

  // shortcut: the first 200 of them.
  return [
    ...XARGS_WORDS.flatMap(find => [...command.matchAll(find)]).flatMap(([, head = '', word, list]) => (isXargs(head) ? [`${word === undefined ? list : `echo ${word}`} | ${head}`] : [])),
    ...heredocs(command).bodies.flatMap(({ opener, text }) =>
      /xargs/i.test(opener) ? [...opener.matchAll(XARGS_HEREDOC)].flatMap(([, head = '']) => (isXargs(head) ? [`echo ${text.replace(/[\s;&|<>()\x60'"\\]+/g, ' ')} | ${head}`] : [])) : [],
    ),
  ].slice(0, 200)
}
let isXargsFilled = false
// git rev-parse as the first stage of a pipe, printing the project's top folder, the folder of its history or a file in that, among
// whatever else its options ask for.
const PRINTS_REPOSITORY =
  /(?<=(?:^|[;&|(\n])[ \t]{0,9})(?:(?:command|sudo)[ \t]{1,9})?\\?(?:[\w.~/:-]{0,99}\/)?git(?:\.exe)?(?:[ \t]{1,9}(?:-[Cc][ \t]{0,9}(?:"[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s;&|"']{1,300})|--no-pager|-P)){0,4}[ \t]{1,9}rev-parse((?:[ \t]{1,9}["'\w./=-]{1,200}){1,9})(?:[ \t]{0,9}2>[ \t]{0,9}(?:\/dev\/null|\$null|&1))?(?=[ \t]{0,9}\|(?!\|))/g
const repositoryPrinted = (whole: string, asked: string) => {
  const found = asked
    .replace(/["']/g, '')
    .trim()
    .split(/[ \t]+/)
    .flatMap((word, i, all) =>
      /^--show-(?:toplevel|cdup)$/.test(word) ? ['$CLAUDE_PROJECT_DIR'] : /^--(?:absolute-)?git-(?:common-)?dir$/.test(word) ? ['.git'] : word === '--git-path' && all[i + 1] !== undefined ? [`.git/${all[i + 1]}`] : [],
    )

  return found.length === 0 ? whole : found.length === 1 ? `echo ${found[0]}` : `printf '%s\\n' ${found.join(' ')}`
}
// dirname as the first stage of a pipe prints the parent of each word it names.
const DIRNAME_WORD = String.raw`(?:"[^"\n()\x60]{1,300}"|'[^'\n()]{1,300}'|[^\s"'\x60()<>;&|]{1,300})`
const PRINTS_PARENT = new RegExp(
  String.raw`(?<=(?:^|[;&|(\n])[ \t]{0,9})${PROGRAM_PATH}dirname(?:\.exe)?((?:[ \t]{1,9}${DIRNAME_WORD}){1,20})(?:[ \t]{0,9}2>[ \t]{0,9}(?:/dev/null|&1))?(?=[ \t]{0,9}\|(?!\|))`,
  'g',
)
const parentPrinted = (whole: string, asked: string) => {
  const words = (asked.match(new RegExp(DIRNAME_WORD, 'g')) ?? []).map(bareWord).filter(word => !/^-/.test(word) && !/["'\s\\]|\$(?!HOME\b|PWD\b|\{HOME\}|\{PWD\})/.test(word))

  return words.length === 0 ? whole : `echo ${words.map(word => `${word.replace(/[\\/]+$/, '')}/..`).join(' ')}`
}
// The words a read is given in writing (echo --hard | while read f; do git reset $f; done, done <<< --hard, a heredoc), each word and each
// whole line: a loop's read as the for loop over them, any other as the name given one of them. filledXargs follows them through sort,
// tee and groups, a read standing there as an xargs.
// shortcut: 20 words, options and names a rule may deny first, for the first 5 names; a file or another program's output is not read.
const READS = String.raw`(?:read(?:[ \t]{1,9}-(?:[a-z]{0,5}[dnNptui][ \t]{1,9}(?:\$?'[^'\n]{0,99}'|"[^"\n]{0,99}"|[^\s"';|&]{1,99})|\w{1,9})){0,9}|(?:mapfile|readarray)(?:[ \t]{1,9}-\w{1,9}){0,9})((?:[ \t]{1,9}[A-Za-z_]\w{0,99}){0,20})(?![\w=(.-])`
const LOOP_READ = new RegExp(String.raw`(?<![\w$-])(?:while|until)\s{1,9}(?:IFS=\S{0,20}\s{1,9})?${READS}(?=[ \t]{0,9}[;\n])`, 'g')
const PLAIN_READ = new RegExp(String.raw`(^|[;&|({"'\n]\s{0,9}|(?<![\w$-])(?:while|until|if|do|then|else|!)\s{1,9})(?:IFS=\S{0,20}[ \t]{1,9})?${READS}`, 'g')
// | while true; do read f: the read is what reads the pipe.
const HEAD_READ = /([|({]&?\s{0,9})(?:while|until|if)\s{1,9}(?:(?!(?:IFS=\S{0,20}\s{1,9})?read\b)[^|;\n]{0,60}[;\n]\s{0,9}(?:do|then)\s{1,9})?/g
const READ_MARK = 'xargs READ_IS_GIVEN ;'
const LOOP_WORDS = String.raw`(?:"[^"\n$\x60]{0,300}"|'[^'\n]{0,300}'|"?\$\{?\w{1,60}\}?"?|[\w./~@%+:=,-]{1,300})`
// x=--hard; echo $x | while read f.
const KEEPS_WORD = /(?<![\w$.-])([A-Za-z_]\w{0,60})=("[^"\n$\x60]{0,300}"|'[^'\n]{0,300}'|[\w./~@%+:=,-]{1,300})(?=[\s;&|]|$)/g
const READ_FROM = new RegExp(
  String.raw`(?:echo|printf(?:[ \t]{1,9}["']?%s(?:\\n)?["']?)?)((?:[ \t]{1,9}${LOOP_WORDS}){1,20})[ \t]{0,9}\|\s{0,9}(?:while|until|if|read|[({])(?!\w)`,
  'g',
)
// What ends in a <<<, a <( ) or a heredoc a read takes: done, a group's end, or the read itself, and other redirects.
const READ_TAKES = String.raw`(?:(?<![\w$-])(?:done|(?:read|mapfile|readarray)(?:[ \t]{1,9}[\w"'-]{1,50}){0,9})|[)}])(?:\s{0,9}\d?>{1,2}[ \t]{0,9}(?:&\d|[\w./-]{1,99})){0,4}\s{0,9}`
const READ_WORD = new RegExp(String.raw`${READ_TAKES}<<<\s{0,9}(${LOOP_WORDS})`, 'g')
const READ_LIST = new RegExp(String.raw`${READ_TAKES}<\s{1,9}<\(([^()\n]{0,1000})\)`, 'g')
// sort <<< x prints what echo x does.
const KEEPS_HERE = new RegExp(String.raw`(?<=(?:^|[;&|(\n])\s{0,9})(?:sort|uniq|head|tail|tac|tee|shuf)(?:[ \t]{1,9}[\w./-]{1,99}){0,9}\s{0,9}<<<\s{0,9}(${LOOP_WORDS})`, 'g')
const READ_HEREDOC =new RegExp(String.raw`${READ_TAKES}<<(?!<)|<<[^|;]{0,300}\|&?\s{0,9}(?:while|until|if|read|[({])(?!\w)`)
// while read l; do echo "$l"; done <<EOF: a document each line of which is only printed, where nothing reads what is printed.
const isOnlyPrinted = (command: string) => {
  const { rest } = heredocs(command)
  const names = [...new Set([...rest.matchAll(new RegExp(READS, 'g'))].flatMap(([, given = '']) => given.trim().split(/\s+/)).map(name => name || 'REPLY'))]

  if (names.length > 20) {
    return false
  }

  const left = rest.replace(/(?<![\w$-])(?:echo|printf)[ \t][^;&|\n<>()\x60]*(?=[;\n])/g, '')

  return !/\bdone\b[^;\n]*\||(?<![\w$-])(?:eval|source)\b/.test(rest) && !names.some(name => new RegExp(String.raw`\$\{?[!#]?${name}(?!\w)`).test(left))
}
const withWordsRead = (command: string) => {
  if (!/(?<![\w$-])(?:read|mapfile|readarray)(?![\w-])/.test(command)) {
    return command
  }

  const kept = new Map([...command.matchAll(KEEPS_WORD)].slice(0, 20).map(([, name = '', value = '']) => [name, value] as const))

  const here = [...command.matchAll(READ_WORD)].map(([, word = '']) => word)
  const asXargs = [
    command.replace(HEAD_READ, '$1').replace(PLAIN_READ, `$1${READ_MARK}`),
    ...here.map(word => `echo ${word} | ${READ_MARK}`),
    ...[...command.matchAll(READ_LIST)].map(([, list = '']) => `${list} | ${READ_MARK}`),
  ]
    .join('\n')
    .replace(KEEPS_HERE, 'echo $1')
  const lines = [
    ...[...command.matchAll(READ_FROM)].map(([, words = '']) => words),
    ...here,
    ...(isOnlyPrinted(command) ? [] : heredocs(command).bodies).flatMap(({ opener, text }) => (READ_HEREDOC.test(opener) ? text.split('\n') : [])),
    ...[...filledXargs(asXargs).matchAll(/(?<!xargs )READ_IS_GIVEN((?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|[^\s;|&"']+))+)/g)].map(([, words = '']) => words),
  ].map(line =>
    line
      .replace(/\$\{?(\w+)\}?/g, (whole, name: string) => kept.get(name) ?? whole)
      .replace(/["']/g, '')
      .trim(),
  )
  const words = [...new Set(lines.flatMap(line => [line, ...line.split(/\\n|\s+/)]))]
    .filter(word => word !== '' && !/^\$(?!HOME\b|\{HOME\})\{?\w+\}?$/.test(word))
    .sort((a, b) => Number(/^[\w@%+]/.test(a) && !/[*:]/.test(a)) - Number(/^[\w@%+]/.test(b) && !/[*:]/.test(b)))
    .slice(0, 20)
    // A wildcard stands bare, as in the loop it is read as: quotes would end those of a bash -c '...' around it.
    .map(word => (/^(?:\$HOME\b|\$\{HOME\})?[\w./~@%+:=,*?-]*$/.test(word) ? word : `'${word}'`))

  if (words.length === 0) {
    return command
  }

  // One reading for each name a loop's read sets (read f g), or for each word where a read stands elsewhere, kept near the length of
  // one long command.
  let most = 1
  const namesOf = (names: string) => (names.trim() === '' ? ['REPLY'] : names.trim().split(/\s+/))
  const reading = (at: number) =>
    command
      .replace(LOOP_READ, (_, given: string) => {
        const names = namesOf(given)
        most = Math.max(most, Math.min(names.length, 5))

        return `for ${names[Math.min(at, names.length - 1)]} in ${words.join(' ')}`
      })
      .replace(PLAIN_READ, (_, before: string, given: string) => {
        most = Math.max(most, words.length)

        return `${before}${namesOf(given).map(name => `${name}=${words[Math.min(at, words.length - 1)]}`).join(' ')}`
      })
  const readings = [reading(0)]

  for (let at = 1; at < most && (at + 1) * command.length < 60_000; at++) {
    readings.push(reading(at))
  }

  return readings.join('\n')
}
// Programs that delete a tree with no flag of their own, by name, path or package (npm:rimraf@6, .bin/rimraf.ps1, rimraf/bin.js), run on
// their own, behind a wrapper the parser knows, or as a word of a package runner's call.
const TREE_PROGRAM = /^(?:npm:|.*[\\/])?(?:rimraf|del-cli|srm)(?:@[\w.^~-]+)?(?:\.(?:cmd|ps1|exe))?$|[\\/](?:rimraf|del-cli)[\\/]\S*\.[cm]?js$/i
const SHX_PROGRAM = /^(?:npm:|.*[\\/])?shx(?:@[\w.^~-]+)?(?:\.(?:cmd|ps1|exe))?$/i
const JS_RUNNER = /^(.*[\\/])?(npx|bunx|pnpm|pnpx|yarn|npm|bun|node(js)?|corepack|deno)(\.(exe|cmd|ps1))?$/i
const treeDeletes = (command: string): Args[] => [
  ...invocations(command, TREE_PROGRAM, true).map(args => ['-r', ...args]),
  ...invocations(command, SHX_PROGRAM, true).flatMap(args => (args[0] === 'rm' ? [args.slice(1)] : [])),
  ...invocations(command, JS_RUNNER, true).flatMap(args => {
    const at = args.findIndex(word => TREE_PROGRAM.test(word))
    const shx = args.findIndex((word, i) => word === 'rm' && SHX_PROGRAM.test(args[i - 1] ?? ''))

    return [...(at < 0 ? [] : [['-r', ...args.slice(at + 1)]]), ...(shx < 0 ? [] : [args.slice(shx + 1)])]
  }),
]
// The same read from the text as rm -rf, for the pipes and loops that feed one (ls ~ | xargs rimraf); shx rm is rm.
const AT_PROGRAM = String.raw`(?<=^|[\n;&|(){}\x60"'][ \t]{0,20}|(?<![\w-])(?:npx|pnpx|bunx|pnpm|yarn|dlx|-?exec(?:dir)?|run|x|xargs|sudo|do|then|else|env|time)\s{1,20}(?:-\S{1,40}\s{1,20}(?:(?:\d{1,9}|rimraf\S{0,20})\s{1,20})?){0,4})(?:[^\s"'\x60;&|()]{0,300}[\\/])?`
const TREE_DELETER = new RegExp(String.raw`${AT_PROGRAM}(?:(?:yarn\s+(?:run\s+)?)?(?:rimraf|del-cli|srm)(?:@[\w.^~-]+)?(?:\.cmd)?|rclone(?:\.exe)?\s+purge)(?=\s|$)`, 'g')
const SHX = new RegExp(String.raw`${AT_PROGRAM}shx(?:@[\w.^~-]+)?(?:\.cmd)?\s+(?=rm\s)`, 'g')
// xargs npx rm -rf, as TREE_DELETER leaves it, is xargs rm -rf.
const XARGS_NPX = /(\bxargs\s[^|;&\n]{0,200}?)(?<![\w-])(?:npx|pnpx|bunx|(?:pnpm|yarn)\s+(?:dlx|exec)|npm\s+exec)\s+(?:-\S+\s+){0,4}(?=rm -rf(?:\s|$))/g
// The same in code, read as rmtree, which is always recursive: rimraf.sync(x), fse.removeSync(x), fse.emptyDirSync(x).
const TREE_CALL = /(?:\brequire\(\s*["']rimraf["']\s*\)|\brimraf)(?:\.(?:sync|rimrafSync))?\s*\(|\brimrafSync\s*\(|(?<=\.)(?:removeSync|emptyDirSync)\s*\(/g
// Packages whose calls delete a tree, those calls, and whether the package itself is one (require('rimraf')(x)).
const TREE_PACKAGES: readonly (readonly [string, string, boolean])[] = [
  ['rimraf|del', String.raw`default|sync|(?:rimraf|native|posix|windows|manual|moveRemove)(?:Sync)?|del(?:ete)?(?:Sync|Async)?`, true],
  ['fs-extra', String.raw`(?:remove|empty[dD]ir)(?:Sync)?`, false],
]
// Their calls in code as rmtree, also under a name the code gives one: const r = require('rimraf'); r.sync(x), {remove: x} = require('fs-extra').
// shortcut: 20 names, and only code that loads the package by its written name; follow require's argument if that is seen.
const withTreeCalls = (command: string) =>
  TREE_PACKAGES.reduce((text, [name, calls, isCall]) => {
    const loads = String.raw`\b(?:require|import|from)\s{0,9}\(?\s{0,9}[\\\x60]?["'\x60](?:npm:)?(?:${name})(?:@[\w.^~-]{1,40})?[\\\x60]?["'\x60]\)?`

    if (!new RegExp(loads).test(text)) {
      return text
    }

    const named = [
      String.raw`(?<![\w$.])(?:${calls})\s{0,9}(?::|\bas\b)\s{0,9}([A-Za-z_$][\w$]*)`,
      String.raw`(?<![\w$.])([A-Za-z_$][\w$]*)\s{0,9}=\s{0,9}(?:await\s{1,9})?(?:[\w$]{1,60}|\(?${loads}\)?)\.(?:${calls})(?![\w$])`,
      ...(isCall ? [String.raw`(?<![\w$.])([A-Za-z_$][\w$]*)\s{0,9}=\s{0,9}(?:await\s{1,9})?${loads}`, String.raw`\bimport\s{1,9}(?:\*\s{0,9}as\s{1,9})?([A-Za-z_$][\w$]*)\s{1,9}${loads}`] : []),
    ].flatMap(find => [...text.matchAll(new RegExp(find, 'g'))].map(match => (match[1] ?? '').replaceAll('$', '\\$')))
    const read = text.replace(new RegExp(String.raw`(?<![\w$])(?:${[calls, ...new Set(named.slice(0, 20))].join('|')})(?:["']\])?\s{0,9}\(`, 'g'), 'rmtree(')

    return isCall ? read.replace(new RegExp(String.raw`(${loads})\s{0,9}\(`, 'g'), '$1.rmtree(') : read
  }, command)
    // shelljs's rm('-rf', x).
    .replace(/(?<![\w$])rm\(\s{0,9}["']-\w{0,9}[rR]\w{0,9}["']\s{0,9},/g, command.includes('shelljs') ? 'rmtree(' : '$&')
// COM's and Visual Basic's: $fso.DeleteFolder(x), $fso.GetFolder(x).Delete(), [...FileSystem]::DeleteDirectory(x, 'DeleteAllContents'); and
// .NET's own on a variable. One the line sets to a string is read as each string it is given.
const TREE_METHOD = /(?:(?:\$\w{1,100}\.|\[[^[\]\n]{1,200}\]::|(?<=\))\.)(?:DeleteFolder|DeleteDirectory)\s{0,9}\(\s{0,9}([^,()\n]{1,300})(?:,[^()\n]{0,300})?|\.GetFolder\(\s{0,9}([^,()\n]{1,300})\)\s{0,9}\.\s{0,9}Delete\s{0,9}\([^()\n]{0,50}|\[(?:System\.)?IO\.Directory\]::Delete\s{0,9}\(\s{0,9}(\$\w{1,100})\s{0,9},[^()\n]{0,50})\)/gi
const asTreeMethod = (command: string) =>
  command.replace(TREE_METHOD, (_, folder?: string, got?: string, own?: string) => {
    const path = (folder ?? got ?? own ?? '').trim()
    const name = /^\$(\w+)$/.exec(path)?.[1]
    const values = name === undefined ? [] : [...command.matchAll(new RegExp(String.raw`\$${name}\s{0,9}=\s{0,9}("[^"\n]{1,300}"|'[^'\n]{1,300}')`, 'gi'))].slice(0, 20).map(match => match[1] ?? '')

    return (values.length > 0 ? values : [path]).map(value => `[IO.Directory]::Delete(${value}, $true)`).join('; ')
  })
// (Resolve-Path x) is x.
const RESOLVED = /(?<![\w-])\$?\(\s{0,20}(?:resolve-path|rvpa|convert-path|cvpa)\s{1,20}(?:-(?:literal)?path\s{1,20})?("[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s()"';|&]{1,300})\s{0,20}\)(?:\.(?:Path|ProviderPath)\b)?/gi
// (gci ~)[0].FullName is an item of the listing, and which one cannot be read: it stands for all of them. .'Delete'() is .Delete().
const LISTED_ITEM =
  /(?<![\w$-])@?\((?:\s{0,9}@?\(){0,3}\s{0,20}(?:(get-childitem|gci|ls|dir|get-item|gi)|resolve-path|rvpa|convert-path|cvpa)(?![\w-])([^()\n;&|]{0,500})(\|[^()\n;&]{0,500})?(?:\)\s{0,9}){1,4}((?:\[[^\]\n]{1,40}\]\s{0,9}|\.(?:FullName|PSPath|Path|ProviderPath|Name)\b){1,6})(?=\s{0,9}(?:[;\n|)},]|$|\.\s{0,9}["']?Delete\b))/gi
// What a filter after the listing picks from narrows nothing once a place in the list picks again.
const withoutPlace = (whole: string, lister: string | undefined, words: string, stages = '', place = '') => {
  const isPlace = place.includes('[')

  return !isPlace && lister === undefined ? whole : `(${lister ?? 'gi'}${words}${isPlace ? '' : stages})`
}
const QUOTED_DELETE = /\.\s{0,9}(["'])Delete\1(?=\s{0,9}\()/gi
// (gci x -Recurse).Delete() is gci x -Recurse | Remove-Item, and emptying what a listing finds loses as much as deleting it.
const LISTED_DELETE = /[@$]?\(\s{0,20}((?:get-childitem|gci|ls|dir)\s[^()\n;&]{0,500})\)\s{0,20}\.\s{0,20}(?:Delete\s{0,20}\([^()\n]{0,50}\)|ForEach\s{0,20}\(\s{0,20}(?:["']Delete["'][^()\n]{0,50}|\{([^{}\n]{0,300})\}\s{0,20})\))/gi
const LOOPED_CLEAR = /(\bforeach\s{0,9}\([^{}\n]{1,500}\{[^{}\n]{0,300}?)(?<![\w-])(?:clear-content|clc)(?=\s)/gi
const LISTED_CLEAR = /(\|\s{0,20}(?:(?:%|foreach|foreach-object)\s{0,20}(?:-process\s{1,20})?\{\s{0,20})?)(?:clear-content|clc)(?![\w-])/gi
// Join-Path of it and a name is a folder below it, so it is left as written.
const HOME_CALL =
  /(?<!join-path\s{1,9}(?:-path\s{1,9})?\(?\s{0,9})((?<!\w)\$?\(\s{0,20})?\[(?:System\.)?Environment\]::(?:GetFolderPath\(\s{0,9}(?:["']UserProfile["']|\[(?:System\.)?Environment\+SpecialFolder\]::UserProfile)|GetEnvironmentVariable\(\s{0,9}["'](?:USERPROFILE|HOME)["'](?:\s{0,9},[^()\n]{1,60})?)\s{0,9}\)(\s{0,20}\))?/gi
// cmd's for %i in (list) do command, as the command run on the list; /r x walks the folders below x.
const CMD_FOR = /\bfor\s{1,20}(?:\/d\s{1,20})?(?:\/r\s{1,20}("[^"\n]{1,300}"|[^\s"%()]{1,300})\s{1,20})?(?:\/d\s{1,20})?%%?(\w)\s{1,20}in\s{1,20}\(([^()\n]{1,500})\)\s{1,20}do\s{1,20}([^\n]{1,500})/gi
const withoutCmdFor = (_: string, root: string | undefined, name: string, list: string, body: string) =>
  body.replace(new RegExp(String.raw`"?%%?(?:~\w*)?${name}(?!\w)"?`, 'g'), () => (root === undefined ? list.trim() : `/s ${root.replace(/"/g, '').replace(/[\\/]+$/, '')}\\${list.trim()}`))
// PowerShell's other spellings of a variable: $global:HOME, ${variable:HOME}, and in a string "$($env:X)", "$(${env:X})", "$(($env:X))" and
// "$((Get-Item ~).FullName)".
const SCOPED_HOME = /\$(\{?)(?:global|variable|script|local|private):HOME(?!\w)(\}?)/gi
const PS_PLACE = String.raw`\s{0,9}\$\{?(env:\w{1,60}|home)\}?\s{0,9}`
const IN_STRING = new RegExp(String.raw`\$\((?:${PS_PLACE}|\s{0,9}\(${PS_PLACE}\)\s{0,9})\)`, 'gi')
const HOME_ITEM = /\$\(\s{0,9}\(\s{0,9}(?:get-item|gi)\s{1,9}(?:-(?:literal)?path\s{1,9})?["']?(?:~|\$HOME|\$env:USERPROFILE)["']?\s{0,9}\)\.FullName\s{0,9}\)/gi
// GitHub Actions keeps the API's address in GITHUB_API_URL: written out, with a default or a trim too (${GITHUB_API_URL:-https://...},
// ${GITHUB_API_URL%/}), so a name it is copied to and a path added to it (PowerShell's $env:GITHUB_API_URL + '/repos/o/r') are read with it.
const GITHUB_ADDRESS = /((?:=|\()\s{0,9})?\$(?:env:(?:GITHUB|GH)_API(?:_URL)?(?!\w)|\{(?:env:)?(?:GITHUB|GH)_API(?:_URL)?(?:[:%#/=?+-][^{}\s"']{0,200})?\}|(?:GITHUB|GH)_API(?:_URL)?(?!\w))/gi
const PIECE = String.raw`\s{0,9}\+\s{0,9}(?:(\$[\w.:]{1,100})|"([^"\n]{0,300})"|'([^'\n]{0,300})')`
const ADDED_PATH = new RegExp(String.raw`(https:\/\/api\.github\.com[^\s"']{0,300})(["'])((?:${PIECE.replace(/\((?!\?)/g, '(?:')})+)`, 'gi')
const withGithubAddress = (command: string) => {
  // Not where the line gives the variable an address of its own.
  const read = /(?:^|[\s;&|(]|\$env:)(?:GITHUB|GH)_API(?:_URL)?\s{0,9}=/i.test(command) ? command : command.replace(GITHUB_ADDRESS, (_, open?: string) => (open === undefined ? 'https://api.github.com' : `${open}"https://api.github.com"`))

  // All the pieces at once, so that reading the result again changes nothing.
  return read.replace(ADDED_PATH, (_, url: string, quote: string, pieces: string) => url + [...pieces.matchAll(new RegExp(PIECE, 'g'))].map(([, name = '', double = '', single = '']) => name + double + single).join('') + quote)
}
// A cd into .git that does not write it: X=.git; cd $X, cd .gi*, cd {.git,}, cd .gi\t, and cd refs under CDPATH=.git. Read as the folder
// it can be, once for each place in .git that is (X=.git and X=.git/hooks). Any value a name is given anywhere counts, as scope and order
// are not followed.
// shortcut: a name set by set --, printf -v, Set-Variable or a function's argument is not followed; add it if that is seen.
const FOLDER_WORD = /^(?:"[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s;&|()"'])+/
const FOLDER_WORDS = /(?:"[^"\n]*"|'[^'\n]*'|[^\s,"'])+/g
const FOLDER_SCOPE = String.raw`(?:(?:env|script|global|local|private|using|variable):)?`
// X=, X+=, ${X:=.git}, $d =, ${d} =, $script:d =, @{d=...}; and a loop's list (for, foreach, select).
const SETS_FOLDER = new RegExp(
  String.raw`(?<![\w$-])(\$?\{?)${FOLDER_SCOPE}(\w+)(\}?)\s{0,9}([+:]?)=(?!=)\s{0,9}|(?<![\w-])(?:for(?:each)?|select)\s{0,9}\(?\s{0,9}\$?(\w+)\s{1,9}in\s{1,9}([^;\n)]{1,300})`,
  'gi',
)
// $X, ${X}, ${X[1]}, ${X:-.git}, and with its value cut (${X%ignore}).
const FOLDER_USE = new RegExp(String.raw`\$\{${FOLDER_SCOPE}!?(\w+)(?:\[[^\]{}]{0,60}\])?(?::?([-=+])([^{}]*)|([^{}]*))\}|\$${FOLDER_SCOPE}(\w+)`, 'gi')
const IN_GIT = /(^|[\\/])[^\\/]*\.git([\\/]|$)/i
// PowerShell's folder in a ( ), and one piped to the cd.
const MOVES_TO_MADE = new RegExp(String.raw`((?:^|[\s;&|(])${MOVES_TO})(\([^()\n]{0,200}(?:\([^()\n]{0,200}\)[^()\n]{0,200})?\)(?:\.\w+)?)`, 'gi')
const PIPED_MOVE = /(?<=^|[;\n|{}&])([^;\n|{}&]{1,200})\|\s{0,9}(?:set-location|sl|cd|chdir|push-location|pushd)(?=\s{0,9}(?:$|[;\n)}&|]))/gi
const EXTGLOB = /([@+?*!])\(([^()\s"']{0,100})\)/g
const MOST_VALUES = 8
// How many readings one cd, and all of them, may have, and in how many places in .git.
const MOST_READINGS = 600
const MOST_WORK = 2000
const MOST_PLACES = 5

// ${X%ignore}, ${X##*/}, ${X/a/b} and ${X:0:4} of a value. One with more than a star is left whole, so the work stays small.
const cutValue = (value: string, how: string): string => {
  const [, from, count] = /^:\s*\(?(-?\d+)\)?(?::(-?\d+))?$/.exec(how) ?? []

  if (from !== undefined) {
    const rest = value.slice(Number(from))

    return count === undefined ? rest : rest.slice(0, Number(count))
  }

  const [, end, trimmed = ''] = /^(##?|%%?)([\s\S]+)$/.exec(how) ?? []
  const [, place = '', swapped = '', to = ''] = end === undefined ? (/^\/([/#%]?)([^/]+)\/?([\s\S]*)$/.exec(how) ?? []) : []
  const glob = (trimmed + swapped).replace(/\*+/g, '*')

  if (glob === '' || glob.split('*').length > 2) {
    return value
  }

  const source = glob.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, end === '#' ? '.*?' : '.*').replace(/\?/g, '.').replace(/\[!/g, '[^')

  try {
    return end === '%'
      ? value.replace(new RegExp(`^(.*)${source}$`), '$1')
      : value.replace(new RegExp(end === undefined ? `${place === '#' ? '^' : ''}${source}${place === '%' ? '$' : ''}` : end === '%%' ? `${source}$` : `^${source}`, place === '/' ? 'g' : ''), () => to)
  } catch {
    return value
  }
}
// The folders a PowerShell expression can give, by its strings: 'a' + 'b', Join-Path a b, '{0}b' -f 'a', Get-Item a, git rev-parse --git-dir.
const foldersMade = (expression: string): string[] => {
  if (/\brev-parse\b.*--(?:absolute-)?git-(?:common-)?dir\b/i.test(expression)) {
    return ['.git']
  }

  const words = (expression.replace(/\)\.\w+/g, ' ').replace(/[()]/g, ' ').match(/"[^"\n]*"|'[^'\n]*'|[^\s,+"']+/g) ?? [])
    .map(word => word.replace(/["']/g, ''))
    .filter(word => word !== '' && !/^(?:-\w*|(?:join|resolve|convert)-path|rvpa|cvpa|get-item|gi|\[[\w.]+\]::\w+)$/i.test(word))

  return [words.join(''), words.join('/'), (words[0] ?? '').replace(/\{(\d)\}/g, (_, at: string) => words[Number(at) + 1] ?? '')]
}
// Where in .git a path is, as a key, and the path as one plain word: a name that means nothing to git is x in the key, and an odd
// character _ in the word, as only the place counts.
const placeInGit = (path: string): [key: string, folder: string] | undefined => {
  const at = path.search(IN_GIT)
  const inside = at < 0 ? '' : resolved(path.slice(at).replace(/^[\\/]+/, '').replace(FOLDER_USE, 'x')).replace(/[\\/]+$/, '')

  if (!IN_GIT.test(inside)) {
    return undefined
  }

  const plain = (text: string) => text.replace(/[\s;&|()<>"'\x60{}#!,]/g, '_')
  const parts = inside.split('/')

  return [
    parts.map((part, i) => (i === 0 ? '.git' : /^(objects|refs|logs|reftable|packed-refs|HEAD|modules|worktrees)$|\.git$|[*?[]/i.test(part) ? part.toLowerCase() : 'x')).join('/'),
    plain(path.slice(0, at).replace(/\$\{(\w+)\}/g, '$$$1')) + (/^[\\/]/.test(path.slice(at)) ? path[at] : '') + plain(inside),
  ]
}
// The command as each of those readings has it; none when there are too many to read before a delete.
const withWrittenFolders = (command: string): string[] | undefined => {
  if (![...command.matchAll(CD)].some(([, word = '']) => /[$*?[{(\\\x60]/.test(word)) && !/CDPATH/i.test(command) && command.search(PIPED_MOVE) < 0) {
    return [command]
  }

  const values = new Map<string, string[]>()
  let work = 0
  let isTooMany = false
  const plain = (word: string) => word.replace(/["']/g, '').slice(-300)
  // The word with each name's values put in; a name the line does not set stays as it is, or its default.
  const filled = (word: string, most: number) => {
    let texts = ['']
    let from = 0

    // $h.d and $h['d'] are read as the d the line sets, $d[1] and $d.FullName as $d.
    const named = word
      .replace(/(\$\{?[\w:]{1,60}\}?)\.(?:Path|FullName|ProviderPath|PSPath|Name|Value)(?!\w)/gi, '$1')
      .replace(/\$(\w{1,60}|\{\w{1,60}\})(?:\.(\w{1,60})|\[(\w{1,60})\])/g, (whole: string, name: string, key?: string, at?: string) => {
        const member = (key ?? at ?? '').toLowerCase()

        return member !== 'git' && /\D/.test(member) && values.has(member) ? '${' + member + '}' : at === undefined ? whole : `$${name}`
      })

    for (const { 0: use, 1: braced, 2: how, 3: other = '', 4: cut = '', 5: name, index } of named.matchAll(FOLDER_USE)) {
      const held = values.get((braced ?? name ?? '').toLowerCase())
      const given = [...(held ?? []).map(value => (cut === '' ? value : cutValue(value, cut))), ...(how !== undefined ? [other] : held === undefined ? [use] : [])]

      texts = [...new Set(texts.flatMap(text => given.map(value => (text + named.slice(from, index) + value).slice(-300))))]
      isTooMany ||= texts.length > most && most === MOST_READINGS
      texts = texts.slice(0, most)
      from = index + use.length
    }

    return texts.map(text => text + named.slice(from))
  }
  // One value for each place in .git first, so a run of other values cannot push it out.
  const give = (given: string, value: string, isMore = false) => {
    const name = given.toLowerCase()
    const old = values.get(name) ?? []
    const next = filled(plain(value), MOST_VALUES).flatMap(text => (isMore ? (values.get(name) ?? ['']).map(before => (before + text).slice(-300)) : [text]))
    const places = new Map([...next, ...old].flatMap((one): [string, string][] => (/git/i.test(one) ? [[placeInGit(one)?.[0] ?? '', one]] : [])))

    places.delete('')
    isTooMany ||= places.size > MOST_PLACES
    values.set(name, [...new Set([...[...places.values()].slice(0, MOST_PLACES), ...old, ...next])].slice(0, MOST_VALUES))
  }
  const sets = new RegExp(SETS_FOLDER)

  for (let match = sets.exec(command); match !== null; match = sets.exec(command)) {
    const [, open = '', name, close, how, looped, list = ''] = match
    const rest = command.slice(sets.lastIndex, sets.lastIndex + 4096)

    if (looped !== undefined) {
      for (const word of (list.match(FOLDER_WORDS) ?? []).slice(0, 50)) {
        give(looped, word)
      }
    } else if (name !== undefined && !rest.startsWith('@{')) {
      const word = FOLDER_WORD.exec(rest)?.[0] ?? ''
      const items = /^@?\(([^()\n]{0,300})/.exec(rest)?.[1]

      for (const item of items === undefined ? [word] : (items.match(FOLDER_WORDS) ?? []).slice(0, 50)) {
        // ${X:=.git} ends at its brace.
        give(name, open.endsWith('{') && close === '' ? item.replace(/\}[\s\S]*$/, '') : item, how === '+')
      }

      const expression = open.startsWith('$') ? (/^(?:"[^"\n]*"|'[^'\n]*'|[^;\n"'|{}])*/.exec(rest.slice(0, 300))?.[0].trim() ?? '') : ''

      if (expression !== word && expression !== '') {
        for (const folder of foldersMade(expression)) {
          give(name, folder)
        }
      }

      sets.lastIndex += items === undefined ? word.length : 0
    }
  }

  // cd (Join-Path $PWD .git) and $d | Set-Location are read as a cd to a name that holds it; .@(git) as .{git,}.
  let made = 0
  const asName = (expression: string) => {
    const name = `cd_${made++}`

    for (const folder of foldersMade(expression)) {
      give(name, folder)
    }

    return `\${${name}}`
  }
  const text = command
    .replace(EXTGLOB, (whole: string, how: string, inner: string, at: number) =>
      /(?:^|[\s;&|(])(?:cd|chdir|pushd)\s[^\n;&|]*$/i.test(command.slice(Math.max(0, at - 200), at)) ? (how === '!' ? '*' : `{${inner.replace(/\|/g, ',')},}`) : whole,
    )
    .replace(MOVES_TO_MADE, (_, move: string, expression: string) => move + asName(expression))
    .replace(PIPED_MOVE, (_, expression: string) => ` cd ${asName(expression)}`)

  const listed = (word: string) => {
    let texts = [word.replace(/\{(\w)\.\.(\w)\}/g, '[$1-$2]')]

    // Each round reads one list, so 600 readings are reached before the rounds run out.
    for (let i = 0; i < 20 && texts.some(one => one.includes('{')); i++) {
      texts = texts.flatMap(one => {
        const { 0: whole, 1: inner = '', index } = /\{([^{}]*,[^{}]*)\}/.exec(one) ?? { 0: '', index: 0 }

        return whole === '' ? [one] : inner.split(',').map(part => one.slice(0, index) + part + one.slice(index + whole.length))
      })
      isTooMany ||= texts.length > MOST_READINGS
      texts = texts.slice(0, MOST_READINGS)
    }

    return texts
  }
  const matches = new Map<string, boolean>()
  const isGlobOfGit = (part: string) => {
    const known = matches.get(part) ?? (/[^*?]/.test(part) && (globRegex(part)?.test('.git') ?? true))

    matches.set(part, known)

    return known
  }
  const globbed = (word: string) => (/[*?[]/.test(word) ? word.split(/([\\/])/).map(part => (/[*?[]/.test(part) && isGlobOfGit(part) ? '.git' : part)).join('') : word)
  const searched = (values.get('cdpath') ?? []).flatMap(value => value.split(/[:;]/)).map(globbed).filter(one => IN_GIT.test(one))
  const readings = new Map<string, string[]>()
  const foldersOf = (word: string): string[] => {
    const known = readings.get(word)

    if (known !== undefined) {
      return known
    }

    const bare = plain(word)
    const found = new Map<string, string>()
    const add = (path: string) => {
      const [key, folder] = (/git/i.test(path) ? placeInGit(path) : undefined) ?? []

      if (key !== undefined && folder !== undefined && !found.has(key)) {
        found.set(key, folder)
      }
    }

    // A word cut short by a $( ) is no folder of its own.
    if ((searched.length > 0 || /[$*?[{\\\x60]/.test(bare)) && !(/^[^"']*\(/.test(word) || work > MOST_WORK)) {
      const texts = [...new Set(filled(bare, MOST_READINGS).flatMap(listed))]

      work += texts.length

      for (const one of texts.slice(0, MOST_READINGS)) {
        // A name the line does not set can be empty: cd .git$X, cd .git/$X.
        for (const form of one.includes('$') ? [one, one.replace(FOLDER_USE, '')] : [one]) {
          for (const spelled of new Set([form, form.replace(/[\\\x60](?=[\w.])/g, '')])) {
            add(globbed(spelled))
          }
        }
      }

      for (const from of found.size > 0 ? [] : searched) {
        for (const one of texts.slice(0, MOST_VALUES).filter(one => !/^([\\/~$%-]|\.\.?([\\/]|$)|[a-z]:)/i.test(one))) {
          add(`${from.replace(/[\\/]+$/, '')}/${one}`)
        }
      }
    }

    isTooMany ||= work > MOST_WORK
    readings.set(word, [...found.values()])

    return [...found.values()]
  }
  const places = Math.max(0, ...[...text.matchAll(CD)].map(([, word = '']) => foldersOf(word).length))

  if ((isTooMany || places > MOST_PLACES) && CHANGES_FILES.test(command)) {
    return undefined
  }

  return places === 0
    ? [command]
    : Array.from({ length: Math.min(places, MOST_PLACES) }, (_, i) =>
        text.replace(CD, (whole: string, word: string) => {
          const folders = foldersOf(word)

          return folders.length === 0 ? whole : whole.slice(0, whole.length - word.length) + folders[Math.min(i, folders.length - 1)]
        }),
      )
}
// $x, $y = gci ~ gives each name part of the listing: read as each one given all of it.
const SETS_SEVERAL = /(?<=(?:^|[;\n{(])\s{0,9})(\$\w{1,60}(?:\s{0,9},\s{0,9}\$\w{1,60}){1,9})\s{0,9}=(?!=)\s{0,9}([^;\n]{1,500})/g
const standIns = (command: string): string[] | undefined => {
  const spelled = withGithubAddress(
    command
      .replace(SETS_SEVERAL, (_, names: string, value: string) => names.split(',').map(name => `${name.trim()} = ${value}`).join('; '))
      .replace(SCOPED_HOME, '$$$1HOME$2')
      .replace(IN_STRING, (_, plain?: string, held?: string) => `$${(plain ?? held ?? '').replace(/^home$/i, 'HOME')}`)
      .replace(HOME_ITEM, '$$HOME')
      .replace(LISTED_ITEM, withoutPlace)
      .replace(QUOTED_DELETE, '.Delete'),
  )
  const kept = withKeptPlaces(withKeptLists(spelled))
  let read = withTreeCalls(/rimraf|del-cli|srm|shx|rclone/.test(kept) ? kept.replace(SHX, '').replace(TREE_DELETER, 'rm -rf').replace(XARGS_NPX, '$1') : kept)
    .replace(TREE_CALL, 'rmtree(')
    .replace(HOME_CALL, (_, open = '', close = '') => (open !== '' && close !== '' ? '$HOME' : `${open}$HOME${close}`))
    .replace(RESOLVED, (_, path: string) => path)
    .replace(LISTED_DELETE, (_, list: string, body?: string) => `${list} | ${body === undefined ? 'Remove-Item -Recurse' : `% {${body}}`}`)
    .replace(LOOPED_CLEAR, '$1Remove-Item -Recurse')
    .replace(LISTED_CLEAR, '$1Remove-Item')
    .replace(CMD_FOR, withoutCmdFor)
    .replace(ECHOED_LIST, (_, list: string) => list)
    .replace(CD_PWD, (_, path?: string) => bareWord(path))
    .replace(CD_LS, (_, open: string, path: string | undefined, flags: string) => `${open}ls${flags} ${bareWord(path)}`)
    .replace(DIRNAME, (whole: string, word: string) => {
      const path = bareWord(word)

      // One the shell fills in ("$0", "$FILE") is not known.
      return /^(?:[~/]|\$HOME\b|\$\{HOME\}|[a-z]:)/i.test(path) && !path.replace(/^\$\{?HOME\}?/, '').includes('$') ? `${path}/..` : whole
    })
    .replace(/(?:\$\(|\x60)\s*printenv\s+(\w+)\s*[)\x60]/g, (_, name: string) => `$${name}`)
    // lvm lvresize is lvresize.
    .replace(/(?<=^|[\s;&|(\\/])lvm\s+(?=[lpv]v[a-z]+\b)/g, '')
    .replace(GIT_SUB, (whole: string, plain?: string, ticked?: string) => {
    const options = plain ?? ticked ?? ''
    const part = /--git-path[\s=]+["']?(objects|refs|logs|reftable|packed-refs|HEAD)\b/i.exec(options)?.[1]

    // The project's top folder is . wherever the command moved: cd "$(git rev-parse --show-toplevel)/.git".
    return /--(absolute-)?git-(common-)?dir\b/i.test(options)
      ? '.git'
      : part !== undefined
        ? `.git/${part}`
        : /--show-toplevel\b/i.test(options)
          ? '.'
          : /--show-cdup\b/i.test(options)
            ? './'
            : whole
  })
    .replace(PARENT_SUB, '..')
    // GIT~1 is .git by its 8.3 short name on Windows.
    .replace(/(?<![\w.~-])git\\?~[\d*?]+(?![\w~^-]|\.\w)/gi, '.git')
    .replace(WORD_SUB, (_, plain?: string, ticked?: string) => plain ?? ticked ?? '')
    // choom and logsave run the words after their own.
    .replace(/(^|[\s;&|(])(?:choom\s+(?:-n\s*|--adjust[=\s]\s*)\S+(?:\s+--)?|logsave\s+(?:-\w+\s+)*[^\s-]\S*)\s+/g, '$1')
    // $(realpath x) and $(readlink -f x) are x, with any options: $(realpath .) is the working folder, $(realpath -e -- "$PWD") too.
    .replace(/\$\(\s*(?:realpath|readlink)(?:\s+-[\w=-]*)*\s+("[^"\n()]*"|'[^'\n()]*'|[^\s"'\x60()<>;&|]+)\s*\)/gi, (_, path: string) => path.replace(/^["']|["']$/g, ''))
    .replace(/\$\(\s*cd\s+(?:--\s+)?["']?\.[\\/]?["']?\s*(?:&&|;)\s*pwd(?:\s+-[PL])?\s*\)/gi, '.')
    // env -C x and env --chdir=x run the program in x: read as a cd.
    .replace(/(^|[\s;&|(])env\s+(?:\S+\s+){0,4}?(?:-C\s*|--chdir[=\s]+)([^\s;&|)]+)\s+/gi, (_, before: string, folder: string) => `${before}cd ${folder} && `)
    // So do sudo -D x and sudo --chdir=x.
    .replace(/(^|[\s;&|(])sudo\s+(?:\S+\s+){0,4}?(?:-D\s*|--chdir[=\s]+)([^\s;&|)]+)\s+/gi, (_, before: string, folder: string) => `${before}cd ${folder} && `)

  // What crontab reads on stdin runs later: read as a shell's input, each line without its time.
  if (/\bcrontab\b/.test(read) && /\bcrontab\b/.test(withoutProse(read))) {
    read = read.replace(CRON_TIME, '').replace(/(^|[\s;&|(])crontab(?:\s+-u\s+\S+)?(?:\s+(?:-|\/dev\/stdin))?(?=\s*(?:$|[\n;&|)<]))/g, '$1sh')
  }

  // r{m..z} -rf ~ runs its first word, rm. After the folders, as .g{a..j}t can be .git.
  return withWrittenFolders(asTreeMethod(read))?.map(one => withMovedIntoGit(one.replace(/\{([a-z])\.\.[a-z]\}/gi, '$1')))
}
// What a line names after it moved into a .git folder, written out from that folder.
const withMovedIntoGit = (command: string): string => {
  let read = command
  const moves = [...read.matchAll(CD)].map(match => (match[1] ?? '').replace(/["']/g, ''))
  const at = moves.findIndex(path => isGitFolder(path) || isGitHistory(path))
  const histories = historiesMovedTo(moves)
  const inGit = gitFolderMovedTo(moves)

  if (inGit !== undefined && /(^|[\\/])[^\\/]*\.git([\\/]|$)/i.test(inGit)) {
    // From inside .git, ../objects is .git/objects (read against the folder moved to); a cd's own target is left as written.
    read = read.replace(/(?<![\s;&|(](?:cd|chdir|pushd|set-location|sl|push-location)\s+)(?<=[\s(])(["']?)(\.\.(?:[\\/][^\s"';&|)]*)?)(?=[\s"';&|)]|$)/gi, (_, quote: string, path: string) => `${quote}${inGit}/${path}`)
  }

  if (at >= 0) {
    // A folder named with $PWD reads it as .: put back into the command as is, the next read finds nothing new to swap.
    const folder = (moves[at] ?? '').replace(/[\\/]+$/, '').replace(PWD_WORD, () => '.')

    read = read.replace(/(?<=\s)(["']?)(?:\.[\\/]?\*?|\*)\1(?=[\s;&|)]|$)/g, (_, quote: string) => `${quote}${folder}${quote}`)
    // $PWD and $(pwd) after the cd are the folder moved to: rm -rf $PWD/objects. In or before the cd they are not, so a folder named
    // with $PWD ('$PWD.git') stays as written and the next read swaps nothing new.
    const cd = [...read.matchAll(CD)][at]
    const end = cd === undefined ? read.length : (cd.index ?? 0) + cd[0].length

    read = read.slice(0, end) + read.slice(end).replace(PWD_WORD, () => folder)

    if (isGitFolder(folder)) {
      // A history name, also as ./objects, quoted in part ("obj"ects), or a glob or brace that may match one (o*, [o]bjects, ob{j,}ects)
      // is the folder's.
      read = read.replace(/(?<=[\s(])[^\s;&|()]+/g, word => {
        const name = historyNameOf(word)

        return name === undefined ? word : `${folder}/${name}`
      })
    }
  }

  if (histories.length > 0 && CHANGES_FILES.test(read.slice(read.search(CD)))) {
    // Inside objects or refs every file is history: a delete, move or write there (cd .git/objects && rm -rf pack) reads as one of the
    // folder. Added once, so the second read (refusal of the stand-in) finds nothing new to add.
    for (const history of histories) {
      read += read.includes(`\nrm -rf ${history}\n`) ? '' : `\nrm -rf ${history}\n`
    }
  }

  // What is left of $(pwd) and $(pwd -P) is the working folder: rm -rf "$(pwd -P)", git checkout -- "$(pwd)".
  return read.replace(/\$\(\s*pwd(?:\s+-[PL])?\s*\)|\x60\s*pwd(?:\s+-[PL])?\s*\x60/gi, '.')
}

// $(git rev-parse --show-toplevel), --show-cdup (empty or ../..), git options before rev-parse, and PowerShell's (git ...).
const GIT_TOP = String.raw`${PROGRAM_PATH}git(?:\.exe)?(?:\s+(?:-[Cc]\s+\S+|--?[\w-]+(?:=\S+)?)){0,10}\s+rev-parse(?:\s+--?[\w-]+(?:=[^\s)]+)?){0,10}?\s+["']?--(?:show-(?:toplevel|cdup)|(?:absolute-)?git-dir|git-common-dir)["']?`
const GIT_TOPLEVEL = new RegExp(String.raw`(^|\s)["']?(\.[\\/])?(?:\$?\(\s*${GIT_TOP}(?:\s+\d?>[^\s)]+)*\s*\)|\x60\s*${GIT_TOP}\s*\x60)["']?[\\/]?\*?(?=[\s;&|)]|$)`, 'i')
const CHMOD = /^(.*[\\/])?chmod(\.exe)?$/i
// A mode that lets everyone write: an octal one whose last digit has w (777, 666, 0772), or a clause for o or a that adds or sets w.
const isWorldWritable = (mode: string) =>
  /^0*[0-7]?[0-7]{2}[2367]$/.test(mode) || mode.split(',').some(clause => /^[ugoa]*[oa][ugoa]*[+=][rwxXst]*(w|[ug](?![^-]*-[rwxXst]*w))/.test(clause))
// Programs that only format or erase: mkfs and its family (mkdosfs, mkntfs, newfs_apfs), and LVM's removes and shrink.
const MKFS = /^(.*[\\/])?(mkfs(\.\w+)?|mke2fs|mkdosfs|mkntfs|mkexfatfs|mkudffs|mkreiserfs|newfs(_\w+)?|wipefs|blkdiscard|lvremove|vgremove|pvremove|lvreduce)(\.exe)?$/i
// Partition tables: sfdisk, fdisk, gdisk and cfdisk are read-only only with listing options and no other; parted only when its
// commands are print and the like (parted -l, parted /dev/sda unit s print).
const PARTITIONER = /^(.*[\\/])?(fdisk|gdisk|cfdisk)(\.exe)?$/i
const SFDISK = /^(.*[\\/])?sfdisk(\.exe)?$/i
const PARTED = /^(.*[\\/])?parted(\.exe)?$/i
// -n is sfdisk's --no-act but fdisk's --noauto-pt. Bundled letters (-lu) are read one by one.
const isPartitionRead = (args: Args, isSfdisk = false) =>
  args.some(isFlag) &&
  args
    .filter(isFlag)
    .flatMap(word => (/^-[a-zA-Z]{2,}$/.test(word) ? [...word.slice(1)].map(letter => `-${letter}`) : [word]))
    .every(word => /^(-l|--list|-d|--dump|-J|--json|-s|--show-size|-V|--verify|-g|--show-geometry|-F|--list-free|-T|--list-types|-h|--help|-v|--version|-u|--units(=\w+)?)$/.test(word) || (isSfdisk && /^(-n|--no-act)$/.test(word))) &&
  // -u alone leaves fdisk interactive, reading commands from stdin: it counts only beside a read-only option.
  args
    .filter(isFlag)
    .flatMap(word => (/^-[a-zA-Z]{2,}$/.test(word) ? [...word.slice(1)].map(letter => `-${letter}`) : [word]))
    .some(word => !/^(-u|--units(=\w+)?)$/.test(word))
// parted's first word is the disk (any path); with no command word after it, parted reads its commands from stdin.
const PARTED_READ = /^(print|p|unit|s|b|[kmgt]i?b|%|cyl|chs|compact|free|all|list|devices|help|version)$/i
const isPartedRead = (args: Args) => {
  const words = args.filter(word => !isFlag(word))

  return (
    args.filter(isFlag).every(word => /^(-l|--list|-h|--help|-v|--version|-s|--script|-m|--machine)$/.test(word)) &&
    (args.some(word => /^(-l|--list|-h|--help|-v|--version)$/.test(word))
      ? words.filter(word => !word.startsWith('/dev/')).every(word => PARTED_READ.test(word))
      : words.length > 1 && words.slice(1).every(word => PARTED_READ.test(word)))
  )
}
// cryptsetup's actions that format or wipe the keys of a volume.
const CRYPTSETUP = /^(.*[\\/])?cryptsetup$/i
const MKSWAP = /^(.*[\\/])?mkswap(\.exe)?$/i
// badblocks -w (also -wsv) writes over every block; its -n puts back what it read.
const BADBLOCKS = /^(.*[\\/])?badblocks$/i
// shred overwrites what it names, mkswap formats it: a disk device is erased.
const SHRED = /^(.*[\\/])?shred(\.exe)?$/i
// macOS: diskutil eraseDisk, eraseVolume, zeroDisk, randomDisk, secureErase, partitionDisk, reformat.
const DISKUTIL = /^(.*[\\/])?diskutil$/i
// A redirection onto a disk device: cat x > /dev/sda, tee /dev/nvme0n1.
const DEVICE = /(>\|?|\btee\s+(-\S+\s+)*)\s*['"]?\/dev\/(sd|hd|vd|xvd|nvme|disk|rdisk|mmcblk|loop|md|dm-|mapper\/|sr\d)[\w-]*/i
const DISK_DEVICE = /^\/dev\/(sd|hd|vd|xvd|nvme|disk|rdisk|mmcblk|loop|md|dm-|mapper\/|sr\d)/i
const DD = /^(.*[\\/])?(dd|dcfldd|dc3dd)(\.exe)?$/i
const FORMAT = /^(.*[\\/])?format(\.com|\.exe)?$/i
const DISK = /^(.*[\\/])?(diskpart(\.exe)?|format-volume|clear-disk|initialize-disk|remove-partition|remove-volume|remove-virtualdisk|remove-storagepool)$/i

// ---- GitHub ----

const GH = /^(.*[\\/])?(gh|hub)(\.exe)?$/i
// A web client that calls GitHub's API itself: curl -X DELETE https://api.github.com/repos/o/r, irm -Method Delete -Uri ...
const HTTP_CLIENT = /^(.*[\\/])?(curl|curlie|wget2?|xhs?|https?|invoke-restmethod|irm|invoke-webrequest|iwr)(\.exe)?$/i
const GITHUB_API = /^(?:--url=|-uri:)?(?:\[[\w.]+\])?(?:https?:\/\/)?(?:[^/@\s]*@)?(?:api\.github\.com\.?(?::\d+)?\/|[^/\s]+\/api\/(?:v3\/|(?=graphql)))/i
const GITHUB_URL = /https?:\/\/(?:[^/@\s"'\x60]{1,200}@)?(?:api\.github\.com\.?(?::\d+)?|[^/\s"'\x60]{1,200}\/api\/v3)\/[^\s"'\x60]*/gi
// A guarded branch may be moved only by a body the guard can read: one with a sha, and no force but false.
const isPlainMove = (body: string) => /\bsha[\\"']*\s*:?[:=]/.test(body) && !/\bforce[\\"']*\s*:?[:=]\s*(?![\s:=]|\$?false\b|0\b)/i.test(body)
const CODE_REPO_DELETE = /\bdelete\s*\(\s*f?["'\x60]https:\/\/api\.github\.com\/repos\/[^/\s"'\x60]+\/[^/\s"'\x60]+\/?["'\x60]/i
// GraphQL's deleteRef and a forced updateRef, which name the branch by an id.
const movesRef = (text: string) =>
  /\bdeleteRef\b/.test(text) || (/\bupdateRefs?\b/.test(text) && /\bforce\\?["'\]]*\s*[:=]\s*(?!false\b)[\w$]/.test(text.replace(/\$force\s*:\s*Boolean/g, '')))
// repos/OWNER/REPO/actions/runs/1 with its owner and name empty.
const REPO_PART =
  /^\/?repos\/(?:actions|assignees|autolinks|branches|check-runs|code-scanning|collaborators|comments|contents|dependabot|deployments|environments|git|hooks|invitations|issues|keys|labels|milestones|pages|pulls|releases|rulesets|secret-scanning|subscription|tags|topics)\//
// gh repo delete, gh repo sync --force (a hard reset of the target branch), and gh api deleting a repository or a protected
// branch's ref, or force-moving one.
const ghRefusal = (args: Args, isRefMoved = false): string | undefined => {
  const words = args.filter(word => !isFlag(word))
  const [noun = '', verb = ''] = words

  // hub delete x is gh repo delete x.
  if ((/^repo$/i.test(noun) && /^delete$/i.test(verb)) || /^delete$/i.test(noun)) {
    return `\`gh repo delete\` deletes the repository, its issues and pull requests for good. ${ASK}`
  }

  if (/^repo$/i.test(noun) && /^sync$/i.test(verb) && args.some(word => /^(--force|-[a-zA-Z]*f[a-zA-Z]*)$/.test(word))) {
    return `\`gh repo sync --force\` hard-resets the target branch and drops its commits. Sync without --force, ${USER}`
  }

  // gh alias set rd 'repo delete': the alias runs what it expands to; a ! alias runs a shell command.
  if (/^alias$/i.test(noun) && /^set$/i.test(verb)) {
    const expansion = words[3] ?? ''

    // An expansion of - is read from stdin.
    return /^\s*!/.test(expansion) || args.some(word => /^(--shell|-s|-)$/.test(word)) || isFilled(expansion)
      ? `a gh shell alias, or one the shell or stdin fills in, can run anything. Write the command out, ${USER}`
      : ghRefusal(aliasWords(expansion))
  }

  if (!/^api$/i.test(noun)) {
    return undefined
  }

  // -i (--include) takes no value, so -iX is -i -X.
  const method = args
    .map((word, i) => /^(?:-i*X|--method)=?(.+)$/i.exec(word)?.[1] ?? (/^(-i*X|--method)$/.test(word) ? args[i + 1] : undefined))
    .filter(value => value !== undefined)
    .at(-1)
    ?.toUpperCase()
  // A full URL, a query string or a fragment names the same endpoint; so does an Enterprise server's api/v3 path, and a repository or
  // an organization by its id.
  const endpoints = words.slice(1).map(word =>
    word
      .replace(/^https?:\/\/[^/]+/i, '')
      .replace(/[?#].*$/, '')
      .replace(/^\/+/, '')
      .replace(/%2f/gi, '/')
      .replace(/^api\/(v3\/+|(?=graphql))/i, '')
      .replace(/^repositories\/(?=[\d$%\0])/, 'repos/id/')
      .replace(/^organizations\/(?=\d)/, 'orgs/')
      // repos/$R/git/refs: the variable holds owner/name.
      .replace(/^repos\/[^/\s]*[$%\0{][^/\s]*\/(?=git\/refs\/)/, 'repos/id/r/'),
  )

  if (endpoints.some(word => /^graphql\/?$/i.test(word))) {
    return isRefMoved || movesRef(args.join(' '))
      ? `\`gh api graphql\` with deleteRef, or updateRef with force, deletes or force-moves a branch the guard cannot name, which cannot be undone. ${ASK}`
      : undefined
  }

  // A repository or a whole organization.
  // repos/$R, and xargs's repos/{}: what fills it holds owner/name.
  const isRepo = endpoints.some(word => /^(repos\/[^/\s]*[$%\0{][^/\s]*|repos\/[^/\s]+\/[^/\s]+|orgs\/[^/\s]+)\/?$/.test(word))
  const isGuardedRef = endpoints.some(word => {
    const ref = /^repos\/[^/\s]+\/[^/\s]+\/git\/refs\/heads\/(.+)$/.exec(word)?.[1]

    return ref !== undefined && isGuarded(ref)
  })
  // A body read with --input (a file, a heredoc, stdin) can hold "force": true where the guard cannot read it.
  const isForced = args.some(word => /(^|=|^-i*[fF])force=(?!(false|0)$)/i.test(word) || /^--input(=|$)/.test(word))

  return (method === 'DELETE' && (isRepo || isGuardedRef)) || (method === 'PATCH' && isGuardedRef && isForced)
    ? `\`gh api\` (or a direct call to GitHub's API) deleting a repository, or deleting or force-moving main, master or a release branch (or moving one with a body the guard cannot read), cannot be undone. ${ASK}`
    : undefined
}
const LISTS_REPOS = /(?<![\w-])gh\s{1,9}(?:repo\s{1,9}list\b|api\s[^|;&\n]{0,300}\/repos(?![\w/]))/i
const asGhApi = (method: string | undefined, isForced: boolean, urls: Args, text: string) =>
  ghRefusal(['api', ...(method === undefined ? [] : ['-X', method]), ...(isForced ? ['--input=-'] : []), ...urls.map(url => url.replace(GITHUB_API, '/'))], movesRef(text))
// GitHub Actions keeps the API's address in GITHUB_API_URL.
const GITHUB_API_VARIABLE = /^(--url=|-uri:)?\$(?:env:|\{(?:env:)?)?(?:GITHUB|GH)_API(?:_URL)?\}?(?=\/)/i
const BODY_FLAG = /^(-[a-zA-Z]*d|--data(-\w+)?|--json|--raw|--body-data|--post-data|-bod?y?)$/i
// The same call by a web client, read as the gh api call it stands for. One whose address the shell fills in (xargs curl -X DELETE,
// -Uri ([uri]'...')) is read with the GitHub addresses the line holds.
const githubCallRefusal = (args: Args, command: string): string | undefined => {
  const words = args.filter((_, i) => !/^(-H|--header|-headers?)$/i.test(args[i - 1] ?? '')).map(word => word.replace(GITHUB_API_VARIABLE, '$1https://api.github.com'))
  const written = words.filter(word => GITHUB_API.test(word))
  const isFilledIn = !words.some(word => !isFlag(word) && /^\S*[\\/]/.test(word)) && words.some(word => /^(?:-?\0|\$\{?\w+\}?)$/.test(word))
  const urls = written.length > 0 || !isFilledIn ? written : [...command.matchAll(GITHUB_URL)].map(match => match[0])

  if (urls.length === 0) {
    return undefined
  }

  const method = ['DELETE', 'PATCH'].find(name => args.some(word => new RegExp(String.raw`^(?:-[a-z]*X=?|--request=|--method=|-(?:me|cu)\w*:)?${name}$`, 'i').test(word)))
  const text = args.join(' ')
  // The body's words: a data flag's value, attached or next, and httpie's sha=x.
  const bodies = args.filter((word, i) => BODY_FLAG.test(args[i - 1] ?? '') || /^(-d.|--data[\w-]*=|--json=|--(?:body|post)-data=|-body:|(?:sha|force)[\\"']*:?[:=])/i.test(word))
  const isRead = bodies.length > 0 && isPlainMove(bodies.join(' ')) && bodies.every(word => !isFilled(word) || /\bsha\b/.test(word))
  const isFromFile = args.some(word => /^(-[a-z]*d|--data[\w-]*=|--json=)?@|^(--body-file|--post-file|-inf\w*)\b/i.test(word))

  return asGhApi(method, !isRead || isFromFile, urls, text)
}
// The same from code, statement by statement: requests.delete('https://...'), fetch('https://...', {method: 'DELETE'}), $c.DeleteAsync('...').
const CODE_DELETES = /\bdelete(?:_?async)?\s*\(|["'\x60]DELETE["'\x60]|\bHttp(?:Method\]?)?(?:::|\.)Delete\b/i
const CODE_PATCHES = /\bpatch(?:_?async)?\s*\(|["'\x60]PATCH["'\x60]|\bHttp(?:Method\]?)?(?:::|\.)Patch\b/i
const NAMED_URL = /(?<![\w$.])\$?([A-Za-z_]\w*)\s{0,9}=\s{0,9}[fFrR]?["'\x60](https?:\/\/[^"'\x60\n]{1,300})["'\x60]/g
// A code's statements, each with the addresses kept in the names it holds. One counts where the name stands alone, not where a path is
// added to it.
// shortcut: the first 20 names.
const statementsOf = (code: string) => {
  const names = [...code.matchAll(NAMED_URL)].slice(0, 20).map(({ 1: name = '', 2: url = '' }) => [new RegExp(String.raw`(?<![\w.{])${name}(?![\w}]|\s*[=+/%.])`), url] as const)

  return code.split(/;|(?<![(,{[\\])\n(?![ \t)\]}])/).map(statement => ({ statement, named: () => names.flatMap(([name, url]) => (name.test(statement) ? [url] : [])) }))
}
const githubCodeRefusal =(code: string): string | undefined => {
  if (!/api\.github\.com|\/api\/v3\//i.test(code)) {
    return undefined
  }

  return statementsOf(code)
    .map(({ statement, named }) => {
      const method = CODE_DELETES.test(statement) ? 'DELETE' : CODE_PATCHES.test(statement) ? 'PATCH' : undefined
      const urls = method === undefined ? [] : [...[...statement.matchAll(GITHUB_URL)].map(match => match[0]), ...named().filter(url => GITHUB_API.test(url))]

      return urls.length === 0 ? undefined : asGhApi(method, !isPlainMove(statement), urls, statement)
    })
    .find(why => why !== undefined)
}

// ---- Other code hosts ----

// glab repo delete, glab api -X DELETE projects/1, az repos delete, az devops project delete, tea repos delete; and the same through the host's API.
const HOSTED_REPO_URL =
  /\/api\/v4\/(?:projects|groups)\/[^/\s"'?#]+\/?(?:[?#][^\s"']*)?(?:["'\x60\s),]|$)|\/rest\/api\/(?:\d[\d.]*|latest)\/(?:projects\/|users\/(?=[^/\s"']+\/repos\/))[^/\s"'?#]+(?:\/repos\/[^/\s"'?#]+)?\/?(?:["'\x60\s),?#]|$)|api\.bitbucket\.org\/2\.0\/(?:repositories\/[^/\s"']+\/|workspaces\/[^/\s"']+\/projects\/)[^/\s"'?#]+\/?(?:["'\x60\s),?#]|$)|\/_apis\/(?:git\/repositories|projects)\/[^/\s"'?#]+\/?(?:["'\x60\s),?#]|$)|\/api\/v1\/(?:repos\/[^/\s"']+\/|orgs\/)[^/\s"'?#]+\/?(?:["'\x60\s),?#]|$)/i
// An app on this machine has addresses of the same form (localhost:3000/api/v1/orgs/5), unless the call is sent elsewhere under that name.
const LOCAL_URL = /(?<![\w.@/:-])(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?\/[^\s"'\x60,{}]*/gi
const SENT_ELSEWHERE = /--(?:resolve|connect-to|proxy|preproxy|socks|unix-socket|config)|(?:^|\s)-[a-zA-Z]*[xK]|\b[Hh]ost\s*:/
const isHostedUrl = (text: string, whole = text) => HOSTED_REPO_URL.test((SENT_ELSEWHERE.test(whole) ? text : text.replace(LOCAL_URL, '')).replace(/(?<!:)\/{2,}/g, '/'))
// GitLab's library: gl.projects.delete(1), gl.projects.get(1).delete(), p = gl.projects.get(1) ... p.delete(), api.Projects.remove(1).
const GITLAB_DELETE =
  /\bdelete_(?:project|group)\s*\(|\.(?:projects|groups)\.(?:delete|remove)\s*\(|\.(?:projects|groups)\.get\s*\([^()\n]{0,200}\)\s*\.delete\s*\(|(?<![\w.])(\w{1,60})\s*=\s*[\w.]{1,60}\.(?:projects|groups)\.get\s*\([^()\n]{0,200}\)[\s\S]{0,2000}?(?<![\w.])\1\.delete\s*\(/i
const deletesHostedInCode = (code: string) =>
  statementsOf(code).some(({ statement, named }) => CODE_DELETES.test(statement) && [statement, ...named()].some(text => isHostedUrl(text))) || (/gitlab|gitbeaker/i.test(code) && GITLAB_DELETE.test(code))
const DELETE_OVERRIDE = /X-(?:HTTP-)?Method(?:-Override)?["']?\s*[:=]\s*["']?DELETE\b|(?:^|[?&"'])(?:-d|--data=)?_method=delete\b/i
const isDeleteCall = (args: Args) => args.some((word, i) => DELETE_OVERRIDE.test(word) || /^(?:-[a-z]*X=?|--request=|--(?:http-)?method=|-(?:me|cu)\w*:)?DELETE$/i.test(word) || (/^(?:-[a-z]*X|--request|--method|-(?:me|cu)\w*)$/i.test(args[i - 1] ?? '') && isFilled(word)))
const deletesOnGlab = (args: Args, isAlias = false): boolean => {
  const words = args.filter(word => !isFlag(word)).join(' ')
  const [, expansion] = /^alias\s+set\s+\S+\s+(.+)$/is.exec(words) ?? []

  return (
    // glab -R o/r repo delete: the option's value stands first.
    /^(?:\S+\/\S+\s+)?(?:repo|project|repos|group)\s+(?:delete|del|rm)\b/i.test(words) ||
    (/^api\b/i.test(words) && isDeleteCall(args) && args.some(word => /^\/?(?:projects|groups)\/[^/\s?]+\/?(?:\?.*)?$/i.test(word) || isHostedUrl(word))) ||
    // An alias is what it stands for: glab alias set x "repo delete".
    (!isAlias && expansion !== undefined && deletesOnGlab(expansion.replace(/["']/g, '').replace(/^!?\s*(?:glab\s+)?/, '').split(/\s+/), true))
  )
}
// az group is a resource group, which other guards judge.
const deletesOnAzure = (args: Args) => {
  const words = args.filter(word => !isFlag(word)).join(' ')

  return (
    // az -o json repos delete: a global option's value may stand first.
    /^(?:(?:jsonc?|yamlc?|table|tsv|none)\s+)?(?:repos|devops project)\s+delete\b/i.test(words) ||
    (/^(?:rest|devops invoke)\b/i.test(words) && isDeleteCall(args) && args.some(word => isHostedUrl(word) || /^(?:--resource=)?(?:repositories|projects)$/i.test(word)))
  )
}

// ---- SQL ----

const CLIENTS = 'psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|pgcli|mycli|litecli|usql|mysqlsh|clickhouse-client|clickhouse|cqlsh|snowsql|bq|sqlplus|cockroach|surreal|isql|tsql|ysqlsh|vsql|trino|presto|beeline|impala-shell|spark-sql|turso|wrangler'
const SQL_CLIENT = new RegExp(String.raw`^(.*[\\/])?((?!turso|wrangler)(?:${CLIENTS})|invoke-sqlcmd)(\.exe)?$`, 'i')
// Two that do much else, clients only in the one subcommand that sends SQL; also with a version, and behind pnpm or yarn.
const WRANGLER = /^(?:npm:|.*[\\/])?wrangler(?:@[^\s\\/]+)?(?:\.cmd|\.exe|\.ps1|\.js)?$/i
const TURSO = /^(.*[\\/])?turso(\.exe)?$/i
const PACKAGE_RUNNER = /^(.*[\\/])?(?:node|p?npm|pnpx|npx|yarn|yarnpkg|bunx?|deno|corepack)(\.cmd|\.exe|\.ps1)?$/i
// Redis's FLUSHALL and FLUSHDB, MongoDB's dropDatabase(), drop() and a delete of every document ({} as the filter).
const REDIS = /^(.*[\\/])?(redis-cli|valkey-cli|keydb-cli)(\.exe)?$/i
const MONGO = /^(.*[\\/])?(mongosh|mongo)(\.exe)?$/i
// Also the command forms: runCommand({drop: 'x'}), {dropDatabase: 1}, and bulkWrite's {deleteMany: {filter: {}}}.
// updateMany({}, ...) rewrites every document. {delete: 'x', deletes: [{q: {}}]} is read as both parts anywhere in the text, so it stays linear.
const MONGO_WIPE_ONE = /\bdropDatabase\b|(?:\.\s*|\[\s*["'`])drop["'`]?\s*\]?\s*\(|(?:\.\s*|\[\s*["'`])(deleteMany|remove|updateMany)["'`]?\s*\]?\s*\(\s*\{\s*\}\s*[,)]|[{,]\s*["']?drop["']?\s*:|["']?deleteMany["']?\s*:\s*\{[^\]]{0,300}?["']?filter["']?\s*:\s*\{\s*\}/i
const MONGO_WIPE = {
  test: (text: string) => MONGO_WIPE_ONE.test(text) || (/[{,]\s*["']?delete["']?\s*:/i.test(text) && /["']?\bq["']?\s*:\s*\{\s*\}/.test(text)),
}
// Programs that drop a database themselves: dropdb x, mysqladmin drop x.
// A short option's value attached to it (-e"DROP DATABASE x", -cX, -QX) is read on its own. In a bundle (-veDROP, -Xc"..."), the
// value may also start after a value-taking letter among the first few.
const attachedValues = (word: string) =>
  /^-[a-zA-Z]./.test(word) ? [word.slice(0, 2), word.slice(2), ...[...word.slice(0, 9).matchAll(/(?<=^-[a-zA-Z]*)[ecqQ]/g)].map(match => word.slice(match.index + 1))] : [word]
const PG_RESTORE = /^(.*[\\/])?pg_restore(\.exe)?$/i
const DROPDB =/^(.*[\\/])?dropdb(\.exe)?$/i
const SQL_ADMIN = /^(.*[\\/])?(mysqladmin|mariadb-admin)(\.exe)?$/i
// A client run in a container: docker exec db psql -c '...'.
const CONTAINER = /^(.*[\\/])?(docker|podman|nerdctl|kubectl|oc)(\.exe)?$/i
// A client that reads SQL on stdin, from a pipe (echo ... | psql) or a heredoc or here-string on its line (psql <<EOF): the SQL is
// then only in the command as written. Without either, the rest of the command (a commit message, a grep) is not read as SQL.
// The heredoc is read per line part (split at | ; & and newlines), the client before its first <<, so psql psql psql ... stays linear.
const readsStdin = (clients: string) => {
  const piped = new RegExp(String.raw`\|[^|;&]*\b(${clients})\b`, 'i')
  const client = new RegExp(String.raw`\b(${clients})\b`, 'i')

  const isRead = (command: string) => piped.test(command) || command.split(/[\n|;&]/).some(part => part.includes('<<') && client.test(part.slice(0, part.indexOf('<<'))))

  // Also with quoted text blanked: the & in psql "postgresql://h/db?a=1&b=2" <<EOF ends no command.
  return { test: (command: string) => isRead(command) || isRead(masked(command)) }
}
// The command with the shell's own characters blanked where they are quoted or escaped. The length stays, so positions hold.
const QUOTED = /\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"/g
const masked = (command: string) => command.replace(QUOTED, quoted => quoted.replace(/[\n|;&<>()\\]/g, '_'))
const READS_STDIN = readsStdin(CLIENTS)
const READS_STDIN_OTHER = readsStdin('redis-cli|valkey-cli|keydb-cli|mongosh|mongo')
// Comments can stand where a space does (DROP/**/TABLE, MySQL's /*! ... */); a WHERE inside one, or inside a string, is no WHERE.
// What a client reads on stdin, as the command holds it: each heredoc's body (to its end line, or the command's end), each
// here-string, and the command piped into the client. Not the rest of the command (a commit message after the heredoc).
// A here-string and piped text are read as written and as the shell hands them on; a heredoc's quotes are SQL's.
const stdinTexts = (command: string) => {
  const { bodies, rest } = heredocs(command)
  const words = [...[...command.matchAll(HERE_STRING)].map(match => match[1] ?? ''), ...pipedIn(command, LINE_TOKEN), ...pipedIn(rest, TOKEN)]

  return [...new Set([...bodies.map(body => body.text), ...words, ...words.map(unquoted)])]
}
// The command without the body of each quoted heredoc that is a commit message or the text of a PR, an issue or a release: git commit -F -
// <<'EOF', gh pr create --body "$(cat <<'EOF'. Only where nothing else on its line reads it, and git, gh and cat are the programs.
const PROSE =
  /(?:^|[;&|])\s*(?:git\s+(?:commit|tag|notes)|gh\s+(?:pr|issue|release))\s[^;&|<>()\x60$]*(?:\s-\s*|\s["']?\$\(\s*cat\s*|=["']?\$\(\s*cat\s*)<<-?\s*(?:'\w+'|"\w+")\s*$/
const withoutProse = (command: string) => {
  if (!/<<-?\s*["']/.test(command)) {
    return command
  }

  const { bodies, rest } = heredocs(command)

  return bodies.some(body => PROSE.test(body.opener)) && !/\b(?:git|gh|cat)\s*\(\s*\)|\b(?:function|alias)\s/.test(rest)
    ? [rest, ...bodies.filter(body => !PROSE.test(body.opener)).map(body => body.text)].join('\n')
    : command
}
const HEREDOC = /(?<!<)<<(?!<)-?[ \t]*((?:\\[^\n]|'[^'\n]*'|"[^"\n]*"|[^\s;&|()<>'"\\])+)/g
const HERE_STRING = /<<<[ \t]*((?:\$'(?:[^'\\]|\\[\s\S])*'|"(?:[^"\\]|\\[\s\S])*"|'[^']*'|\\[\s\S]|\S)+)/g
// Each heredoc's body with the line that opens it, to its end line or the command's end, and the command without the bodies.
const heredocs = (command: string) => {
  const bodies: { opener: string; text: string }[] = []
  const rest: string[] = []
  let tags: string[] = []
  let opener = ''
  let lines: string[] = []

  for (const line of command.split('\n')) {
    if (tags.length === 0) {
      rest.push(line)
      opener = line
      tags = [...line.matchAll(HEREDOC)].map(match => (match[1] ?? '').replace(/['"\\]/g, ''))
    } else if (line.trim() === tags[0]) {
      bodies.push({ opener, text: lines.join('\n') })
      lines = []
      tags.shift()
    } else {
      lines.push(line)
    }
  }

  return { bodies: lines.length > 0 ? [...bodies, { opener, text: lines.join('\n') }] : bodies, rest: rest.join('\n') }
}
// Shell text with its quoting taken off ("a \"b\"", 'a', $'a\n', a\;), and an escaped line break, which printf and echo -e print, as one.
const unquoted = (text: string) =>
  text
    .replace(/\$'((?:[^'\\]|\\[\s\S])*)'|'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"|\\([\s\S])/g, (_, ansi?: string, single?: string, double?: string, bare?: string) =>
      ansi !== undefined ? ansi.replace(/\\(['"\\])/g, '$1') : (single ?? double?.replace(/\\(["\\$\x60])/g, '$1') ?? bare ?? ''),
    )
    .replace(/\\[nrt]/g, '\n')
// What a client reads from a file the same command writes (cat > x.sql <<EOF ... EOF; psql -f x.sql, echo ... | tee x.sql; psql < x.sql) or from
// a process substitution (psql -f <(echo ...)). A file no client names (down.sql) is left alone.
// shortcut: files are matched by their last part, in no order, and one copied to another name is not followed.
const WRITES_FILE = /(?:>>?\|?|\b(?:tee|tee-object|set-content|add-content|out-file)\b(?:\s+-\w+)*)\s*["']?([^\s"'<>;&|()]+)/gi
const fileName = (path: string) => path.split(/[\\/]/).at(-1) ?? ''
const fedTexts = (command: string) => {
  const { bodies, rest } = heredocs(command)
  const mask = masked(rest)
  const words: string[] = []
  const fed = new Set<string>()
  let isClient = false
  let from = 0

  for (const match of mask.matchAll(/[;&|\n]|<\(([^()]*)/g)) {
    isClient ||= STDIN_CLIENT.test(mask.slice(from, match.index))
    from = match.index + match[0].length

    if (match[1] === undefined) {
      isClient = false
    } else if (isClient) {
      words.push(rest.slice(match.index + 2, from))
    }
  }

  // With the stages piped into the client: cat x.sql | psql.
  for (const { 0: pipeline, index } of mask.replaceAll('||', ';;').matchAll(/[^;&\n]+/g)) {
    const stages = pipeline.split('|')
    const length = stages.slice(0, stages.findLastIndex(stage => STDIN_CLIENT.test(stage)) + 1).join('|').length

    if (length > 0) {
      for (const word of rest.slice(index, index + length).replace(/>>?\|?\s*\S+/g, '').split(/[\s"'=<>()|]+/)) {
        fed.add(fileName(word)).add(fileName(word.replace(/^-[a-zA-Z]/, '')))
      }
    }
  }

  const isFed = (text: string) => [...text.matchAll(WRITES_FILE)].some(match => fed.has(fileName(match[1] ?? '')))

  for (const { 0: part, index } of mask.matchAll(/[^;&\n]+/g)) {
    const pipeline = rest.slice(index, index + part.length)

    if (isFed(pipeline)) {
      words.push(pipeline)
    }
  }

  return [...new Set([...bodies.filter(body => isFed(body.opener)).map(body => body.text), ...words, ...words.map(unquoted)])]
}
// Every stage of a pipeline before the client's stage (echo 'DROP TABLE x;' | cat | psql), split once, outside quotes: a quoted
// ';' or '|' is part of the text piped in.
const STDIN_CLIENT = new RegExp(String.raw`\b(${CLIENTS}|redis-cli|valkey-cli|keydb-cli|mongosh|mongo)\b`, 'i')
// Read line by line, and with quotes that span lines: a stray ' (it's) in one reading does not hide a pipe from the other.
const LINE_TOKEN = /'[^'\n]*'|"(?:[^"\\\n]|\\.)*"|\\[\s\S]|[;&|\n(){}]|[^;&|\n'"\\(){}]+|['"\\]/g
const TOKEN = /'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|[;&|\n(){}]|[^;&|\n'"\\(){}]+|['"\\]/g
const pipedIn = (command: string, tokens: RegExp, client = STDIN_CLIENT) => {
  const texts: string[] = []
  let stages = ['']

  const endPipeline = () => {
    const at = stages.findLastIndex(stage => client.test(stage))

    texts.push(...stages.slice(0, Math.max(at, 0)))
    stages = ['']
  }

  // A ';' inside ( ... ) or { ...; }, or escaped (\;), does not end the pipeline: ( echo "DROP TABLE x"; ) | psql.
  let depth = 0

  for (const [token] of command.matchAll(tokens)) {
    if (token === '(' || token === '{') {
      depth++
    } else if ((token === ')' || token === '}') && depth > 0) {
      depth--
    }

    if (token === '|' && depth === 0) {
      stages.push('')
    } else if (/^[;&\n]$/.test(token) && depth === 0) {
      endPipeline()
    } else {
      stages[stages.length - 1] += token
    }
  }

  endPipeline()

  return texts
}
// MySQL and MariaDB run what is in /*! ... */ and /*M! ... */ (after an optional version): that text is kept.
// One pass with indexOf, so a text of many unclosed /* stays linear; an unclosed comment is left as it is.
const withoutComments = (text: string) => {
  let out = ''
  let from = 0

  for (let start = text.indexOf('/*'); start >= 0; start = text.indexOf('/*', from)) {
    const end = text.indexOf('*/', start + 2)

    if (end < 0) {
      break
    }

    const body = text.slice(start + 2, end)
    const run = /^M?!\d*/.exec(body)?.[0]

    out += `${text.slice(from, start)} ${run === undefined ? '' : body.slice(run.length)} `
    from = end + 2
  }

  return out + text.slice(from)
}
// Only for an argument the shell has already unquoted: the raw command's quotes are the shell's.
const withoutCommentsAndStrings = (text: string) => withoutComments(text).replace(/(^|\s)--(?![\w-])[^\n]*/g, ' ').replace(/'(?:[^']|'')*'/g, "''")
// A second reading that takes out every string and quoted name first, then every comment: -- with no space after it (--WHERE),
// MySQL's #, and a WHERE in a string ('WHERE') or a name ("where"). It can drop a statement a shell quote held, so it is read
// beside the first reading, never in its place.
// SQL that runs a string as SQL (DO $$ EXECUTE 'DROP TABLE x' $$, EXEC('...'), sp_executesql): there the strings are read too.
const DYNAMIC_SQL = /\b(EXECUTE|EXEC|sp_executesql|PREPARE)\b/i
const withoutAnyComments =(text: string) =>
  withoutComments(text)
    .replace(/'(?:[^']|'')*'/g, "''")
    .replace(/"(?:[^"]|"")*"|`[^`]*`/g, 'x')
    .replace(/--[^\n]*|(^|\s)#[^\n]*/g, ' ')
// Two more readings, each one pass from left to right as a database reads it, so a /* in a string or after -- opens no comment, and a
// quote in a comment opens no string. In the first a backslash escapes a quote only in Postgres's E'it\'s', and $$...$$ is a string; in
// the second it does everywhere, as MySQL has it ('it\'s'). Each is used for the clients that read so (dialectsOf).
const SQL_PIECES = [
  /(?<!\w)e'(?:[^'\\]|\\(?:[\s\S]|$)|'')*(?:'|$)|(?<![\w$])\$(?<tag>[a-z_]\w*)?\$(?<body>[\s\S]*?)(?:\$\k<tag>\$|$)|'(?:[^']|'')*(?:'|$)|"(?:[^"]|"")*(?:"|$)|\x60[^\x60]*(?:\x60|$)|--[^\n]*|(?<!\S)#[^\n]*|\/\*(?<comment>[\s\S]*?)(?:\*\/|$)/gi,
  /'(?:[^'\\]|\\(?:[\s\S]|$)|'')*(?:'|$)|"(?:[^"\\]|\\(?:[\s\S]|$)|"")*(?:"|$)|\x60[^\x60]*(?:\x60|$)|--[^\n]*|(?<!\S)#[^\n]*|\/\*(?<comment>[\s\S]*?)(?:\*\/|$)/gi,
]
// What a $$ string holds is kept where it is run (DO $$ ... $$, AS $$ ... $$), itself read the same way; past a few levels as written.
const RUNS_BODY = /\b(DO|AS|EXECUTE|LANGUAGE\s+\w+)\s*$/i
const asRead = (text: string, pieces: RegExp, depth = 0): string =>
  text.replace(pieces, (piece, ...found) => {
    const [at, whole, { body, comment }] = found.slice(-3) as [number, string, { body?: string; comment?: string }]
    const run = /^M?!\d*/.exec(comment ?? '')?.[0]

    return body !== undefined && RUNS_BODY.test(whole.slice(Math.max(at - 40, 0), at))
      ? ` ${depth < 5 ? asRead(body, pieces, depth + 1) : body} `
      : run !== undefined
        ? ` ${comment?.slice(run.length)} `
        : /^(e?'|\$)/i.test(piece)
          ? "''"
          : /^["\x60]/.test(piece)
            ? 'x'
            : ' '
  })
// Each SELECT is marked (\x02): T-SQL starts a new statement at one with no ; before it. In the other readings it may stand in a string.
const asDatabasesRead = (text: string, dialects: RegExp[]) => dialects.map(pieces => asRead(text, pieces).replace(/\bSELECT\b/gi, '\x02$&'))
const STANDARD_CLIENT = /^(.*[\\/])?(psql|sqlite3|sqlcmd|duckdb|pgcli|litecli|cqlsh|sqlplus|usql|invoke-sqlcmd)(\.exe)?$/i
const BACKSLASH_CLIENT = /^(.*[\\/])?(mysql|mariadb|mycli|mysqlsh|clickhouse-client|clickhouse|bq|snowsql|usql)(\.exe)?$/i
// The readings of the clients a command names; both where it changes how its client reads a backslash.
const dialectsOf = (command: string, isNamed: (client: RegExp) => boolean) =>
  /NO_BACKSLASH_ESCAPES|standard_conforming_strings/i.test(command) ? SQL_PIECES : SQL_PIECES.filter((_, i) => isNamed(i === 0 ? STANDARD_CLIENT : BACKSLASH_CLIENT))
// A WHERE that matches every row: one OR branch with no column in it (1=1, true, true AND true, NOT false), or a column compared
// with itself (x = x). A constant that matches none (WHERE false) is denied too: it deletes nothing, so nothing is lost.
const SQL_CONSTANT = /\b(TRUE|FALSE|NULL|AND|NOT|IS|IN|BETWEEN|LIKE)\b|''|\d+(\.\d+)?|[\s()=<>!+\-*/%,]/gi
const isAllRows = (branch: string) => branch.replace(SQL_CONSTANT, '') === '' || /^\(*\s*(\w+)\s*=\s*\1\s*\)*$/.test(branch.trim())
// The statement's own WHERE: not one in a subquery, past the ) that closes the statement, in a SELECT after it, or in sqlcmd's next batch.
const hasWhere = (statement: string) => {
  let depth = 0
  let isFirst = true

  // A bracket in a string ( ':(' ) is no group.
  for (const { 0: token, index } of statement.replace(/'[^']*'|"[^"]*"/g, text => text.replace(/[()]/g, ' ')).matchAll(/[()]|\x02|\bWHERE\b|^[ \t]*GO(?:[ \t]+\d+)?[ \t]*$/gim)) {
    if (token === '(') {
      depth++
    } else if (token === ')') {
      depth--
    } else if (/where/i.test(token) && (depth === 0 || isFirst)) {
      const clause = /^([\s\S]*?)(\b(RETURNING|ORDER\s+BY|LIMIT|OUTPUT)\b|$)/i.exec(statement.slice(index + token.length))?.[1] ?? ''

      isFirst = false

      // The first one, in a subquery too, must narrow.
      if (depth === 0 || clause.split(/\bOR\b/i).some(isAllRows)) {
        return !clause.split(/\bOR\b/i).some(isAllRows)
      }
    }

    if (depth < 0 || /go/i.test(token) || (token === '\x02' && depth === 0)) {
      return false
    }
  }

  return false
}
// DELETE FROM x, DELETE x FROM y, and T-SQL's DELETE x and DELETE TOP (n) FROM x. Not a policy's or trigger's event: FOR DELETE USING, BEFORE
// DELETE OR UPDATE.
const DELETES = /(?<!\bON\s+|,\s*|\bGRANT\s+|\bFOR\s+)\bDELETE\s+(?!ON\b|OR\b|OF\b|CASCADE\b|RESTRICT\b|SET\s+(NULL|DEFAULT)\b|NO\s+ACTION\b)(TOP\s*\([^)]{0,100}\)\s*)?(FROM\s+)?[\w"`[]/i
const UPDATES = /(?<!\bON\s+|,\s*|\bGRANT\s+|\bFOR\s+)\bUPDATE\s+(?!ON\b|OR\b|OF\b|CASCADE\b|RESTRICT\b|SET\b|NO\s+ACTION\b)\S/i
const CHANGES_ROWS = new RegExp(`${DELETES.source}|${UPDATES.source}`, 'gi')
// Each DELETE and UPDATE of a text that holds more than one with no ; between them (T-SQL, GO batches, a WITH), to where the next starts.
const changesOf = (text: string) => {
  const first = text.search(CHANGES_ROWS)
  const rest = first < 0 ? '' : text.slice(first)
  const starts = [...rest.replace(/'[^']*'|"[^"]*"/g, quoted => (quoted[0] ?? '').repeat(quoted.length)).matchAll(CHANGES_ROWS)].map(match => match.index)

  return starts.length > 1 ? starts.map((at, i) => rest.slice(at, starts[i + 1])) : []
}
const statementRefusal = (statement: string): string | undefined => {
  // MySQL's drop /*!32312 IF EXISTS*/ database x keeps its IF EXISTS before the noun.
  // ALTER PUBLICATION or EXTENSION x DROP TABLE t takes the table out of it; the table stays.
  if (/(?<!\bALTER\s+(PUBLICATION|EXTENSION)\s+\S+\s+)\bDROP\s+(IF\s+EXISTS\s+)?(PLUGGABLE\s+)?(DATABASE|TABLES?|SCHEMA|OWNED|KEYSPACE)\b/i.test(statement)) {
    return 'DROP DATABASE, TABLE, SCHEMA, KEYSPACE or OWNED'
  }

  // Oracle's DROP USER ... CASCADE drops every object of that schema, and INCLUDING CONTENTS every table in the tablespace.
  if ((/\bDROP\s+USER\b/i.test(statement) && /\bCASCADE\b/i.test(statement)) || (/\bDROP\s+TABLESPACE\b/i.test(statement) && /\bINCLUDING\s+CONTENTS\b/i.test(statement))) {
    return 'DROP USER ... CASCADE or DROP TABLESPACE ... INCLUDING CONTENTS'
  }

  // CASCADE drops every table column, view or default that uses the type, function or extension. Two tests, so it stays linear.
  if (/\bDROP\s+(MATERIALIZED\s+)?(EXTENSION|TYPE|FUNCTION|PROCEDURE|DOMAIN|VIEW|SEQUENCE|INDEX)\b/i.test(statement) && /\bCASCADE\b/i.test(statement)) {
    return 'DROP ... CASCADE'
  }

  // MERGE's WHEN MATCHED THEN DELETE (no AND narrowing the match, or one always true: AND 1=1) deletes every matched row; NOT MATCHED
  // BY SOURCE every other. The AND is read up to 200 characters, so it stays linear.
  if (
    /\bWHEN\s+(NOT\s+MATCHED\s+BY\s+SOURCE|MATCHED)\s+THEN\s+DELETE\b/i.test(statement) ||
    [...statement.matchAll(/\bWHEN\s+(?:NOT\s+MATCHED\s+BY\s+SOURCE|MATCHED)\s+AND(?=(\s+))\1(?:([^;]{0,200}?)\s+|(?<=\s\s))THEN\s+DELETE\b/gi)].some(([, , condition = '']) => condition.split(/\bOR\b/i).some(isAllRows))
  ) {
    return 'MERGE ... THEN DELETE'
  }

  // ALTER TABLE x DROP [COLUMN] y (MySQL may leave COLUMN out) and DROP PARTITION drop data; a constraint, index or default does not.
  if (/\bALTER\s+TABLE\b[\s\S]*?\bDROP\s+(?!(CONSTRAINT|INDEX|KEY|PRIMARY|FOREIGN|UNIQUE|CHECK|DEFAULT|NOT|IDENTITY|EXPRESSION|TRIGGER|PERIOD|SYSTEM|FULLTEXT|SPATIAL)\b)\S/i.test(statement)) {
    return 'ALTER TABLE ... DROP COLUMN'
  }

  // Not a privilege or a foreign-key action: GRANT UPDATE, DELETE, TRUNCATE ON t; ON DELETE CASCADE; ON UPDATE SET NULL.
  if (/(?<!\bON\s+|,\s*|\bGRANT\s+)\bTRUNCATE\s+(?!ON\b)(TABLE\s+)?(ONLY\s+)?[\w"`[{$%\0]/i.test(statement)) {
    return 'TRUNCATE'
  }

  // The WHERE is read after the DELETE or UPDATE: one in a WITH before it is not the statement's.
  for (const change of [statement, ...changesOf(statement)]) {
    const deleted = DELETES.exec(change)

    if (deleted !== null && !hasWhere(change.slice(deleted.index))) {
      return 'DELETE with no WHERE'
    }

    // Any words may stand between UPDATE and SET (UPDATE a JOIN b ON ... SET); a SET is looked for once after the first UPDATE, so it stays linear.
    const updated = UPDATES.exec(change)

    if (updated !== null && /\bSET\b/i.test(change.slice(updated.index)) && !hasWhere(change.slice(updated.index))) {
      return 'UPDATE with no WHERE'
    }
  }

  return undefined
}
const sqlRefusal = (text: string) =>
  text
    .split(/;|&&|\|\|/)
    .map(statementRefusal)
    .find(why => why !== undefined)

// ---- Claude Code itself ----

// Also a version installed under claude/versions (~/.local/share/claude/versions/2.1.335).
const CLAUDE = /^((.*[\\/])?claude(\.exe|\.cmd|\.ps1)?|.*[\\/]claude[\\/]versions[\\/][^\\/]+)$/i
// npx @anthropic-ai/claude-code, node .../@anthropic-ai/claude-code/cli.js.
const RUNNER = /^(.*[\\/])?(npx|bunx|pnpm|pnpx|yarn|npm|bun|node|corepack)(\.exe|\.cmd)?$/i
const CLAUDE_PACKAGE = /@anthropic-ai[\\/]+claude-code|claude-code[\\/]+cli\.js/i
// A word read as JSON (--settings={...} too), so an escape (bypass\u0050ermissions) spells nothing new; '' when it is not JSON, or has no
// such escape to read: only \u spells a letter, and each word that fails to parse costs an error.
const parsedJson = (word: string) => {
  if (!word.includes('\\u')) {
    return ''
  }

  try {
    return JSON.stringify(JSON.parse(word.replace(/^--[\w-]+=/, '')))
  } catch {
    return ''
  }
}
// bypassPermissions anywhere: as the mode, or as defaultMode in --settings JSON.
const claudeRefusal = (args: Args) =>
  args.some(
    (word, i) =>
      /^--(allow-)?dangerously-skip-permissions(=.*)?$/i.test(word) ||
      /bypassPermissions/i.test(word) ||
      /bypassPermissions/i.test(parsedJson(word)) ||
      (/^--permission-mode=/.test(word) && isFilled(word.slice(18))) ||
      (word === '--permission-mode' && isFilled(args[i + 1] ?? '')),
  )
    ? `Claude Code with its permission checks off runs every later command unchecked. Run it with its normal permission mode, ${USER}`
    : undefined
// A Claude Code that loads no plugin hooks runs every later command unguarded: --bare and --safe-mode skip them, CLAUDE_CODE_SIMPLE is
// --bare, --setting-sources can leave out the settings that turn the mods on, and --settings can turn hooks or a mod off (a file the
// guard cannot read). --plugin-url runs a plugin fetched from anywhere.
const SETTING_SOURCES = (value: string) => !['user', 'project', 'local'].every(source => value.split(',').map(part => part.trim()).includes(source))
// JSON's escapes (\u0048) spell a key any way: read the value as parsed. One that does not parse is not read, so it does not run.
const SETTINGS_OFF = /disableAllHooks|enabledPlugins|allowManagedHooksOnly|hooks|CLAUDE_CODE_SIMPLE/i
const settingsTurnOff = (value: string) => {
  try {
    return SETTINGS_OFF.test(value) || SETTINGS_OFF.test(JSON.stringify(JSON.parse(value)))
  } catch {
    return true
  }
}
// A changed HOME or USERPROFILE points it at an empty ~/.claude too: HOME=x, $env:HOME = x, Set-Item or New-Item Env:HOME,
// [Environment]::SetEnvironmentVariable('HOME', x). Env:HOME named by anything but a read is taken as set. Read once per command.
const ENV_HOME = /(?<!\$)\benv:[\\/]?["']?(HOME|USERPROFILE)\b/i
const ENV_READ = /^\s*(\S*[\\/])?(get-item|gi|get-childitem|gci|dir|ls|test-path|get-content|gc|cat|echo|write-output|write-host)\b/i
// The command as written, and with its quotes and backslashes gone: env H''OME=/tmp/x sets HOME.
const withPlainNames = (command: string) => [command, command.replace(/["'\\\x60]/g, '')]
// A HOME=x that only prefixes another command (HOME=x npm test; claude) is denied too: a redirect, a comment, a newline, a
// function, a heredoc or a pipe can make it stay, and a hostile review found each of them.
const changesHome = (written: string) => withPlainNames(written).some(changesHomeIn)
const changesHomeIn = (command: string) =>
  /\b(for|select)\s+(HOME|USERPROFILE)\b|(^|[\s;&|("'])(HOME|USERPROFILE)\+?=|\bprintf\s+-v\s*["']?(HOME|USERPROFILE)\b|\bread\b[^;&|\n]*?\s["']?(HOME|USERPROFILE)\b|\$\{?env:(HOME|USERPROFILE)\}?\s*=|SetEnvironmentVariable\s*\(\s*["']?(HOME|USERPROFILE)\b/i.test(command) ||
  command.replace(/\$\{env:/gi, '$$env:').split(/[\n;&|(){}]/).some(part => ENV_HOME.test(part) && !ENV_READ.test(part))
// Another user's Claude Code (sudo -u x claude, su x -c 'claude ...') loads that user's config, which has no mods. Also sudo grep claude.
const AS_OTHER_USER = /^(.*[\\/])?(sudo|doas|su|runuser|pkexec|setpriv|systemd-run|runas|machinectl)(\.exe)?$/i
const RUNS_CLAUDE = /(^|[\s;&|'"(])(\S*[\\/])?claude(\.exe|\.cmd)?(?=[\s;&|'")]|$)/i
// Set by name, with no = after it: read X, printf -v X, for X in.
const SETS_CONFIG =
  /CLAUDE_(CODE_SIMPLE|CONFIG_DIR)["'}]?\s*(:?=|,)|env:CLAUDE_(CODE_SIMPLE|CONFIG_DIR)\b|\b(read|printf\s+-v|for|select|mapfile|readarray|setx|set-variable|sv)\s([^;&|\n]{0,200}[\s"'])?CLAUDE_(CODE_SIMPLE|CONFIG_DIR)\b/i
const claudeHooksRefusal = (args: Args, command: string, isHomeChanged: boolean) =>
  // Set, not named: CLAUDE_CODE_SIMPLE=1, $env:CLAUDE_CODE_SIMPLE = 1, export CLAUDE_CODE_SIMPLE=1.
  // CLAUDE_CONFIG_DIR points it at a user config with no plugins in it.
  withPlainNames(command).some(text => SETS_CONFIG.test(text)) ||
  isHomeChanged ||
  args.some((word, i) => {
    const [, option = '', attached] = /^(--[\w-]+)(?:=([\s\S]*))?$/.exec(word) ?? []
    const value = attached ?? args[i + 1] ?? ''

    return (
      /^--(bare|safe-mode|plugin-url)$/i.test(option) ||
      (option === '--setting-sources' && SETTING_SOURCES(value)) ||
      (option === '--settings' && (!value.trim().startsWith('{') || settingsTurnOff(value)))
    )
  })
    ? `Claude Code started with --bare, --safe-mode, CLAUDE_CODE_SIMPLE, a narrowed --setting-sources, --settings that turn hooks or a mod off (or a settings file), or --plugin-url loads no guard or runs code from anywhere, so every later command runs unchecked. Start it without them, ${USER}`
    : undefined

/** The rule and why the command does not run, if it does not. */
// An everyday git call written out as a step of the line does not make $PY $DIR/x.py beside it git; $G push -f still
// reads as git. Quoted text is kept as it is, and so is a line with a here-document or a substitution, whose git may be what names the program, as may one
// piped on: only what a filter takes stays plain, on a line that reads no text into a name. $'...' ends elsewhere than '...' does.
// $(cygpath -m $D) is $D written another way.
const READS_TEXT = /\b(?:read|mapfile|readarray|source)\b|(?:^|[\s;&|(])\.[ \t]/
const PLAIN_GIT = /"(?:[^"\\]|\\[^])*"|'[^']*'|(^|(?:[;&\n]|\|\|)[ \t]*)git[ \t]+(?:-C[ \t]+["']?[\w.\/:~$-]+["']?[ \t]+)?(?=(?:status|log|diff|show|add|branch|rev-parse|fetch|ls-files|archive)(?:[ \t;&\n]|$))(?=(?:[^;&|\n"'\\>$]|\$(?!')|>(?!\()(?:&[\d-])?|&>(?!\()|\\[^]|"(?:[^"\\]|\\[^])*"|'[^']*')*((?:\|[ \t]*(?:head|tail|grep|cut|wc|sort|uniq|tar)(?=[ \t;&\n]|$)(?:[^;&|\n"'\\>$]|\$(?!')|>(?!\()(?:&[\d-])?|&>(?!\()|\\[^]|"(?:[^"\\]|\\[^])*"|'[^']*')*){0,9})(?:;|(?<!>)&|\n|\|\||$))/g
// A quoted here-document that a file takes and that does not name git hands git to nothing.
const NO_GIT_WRITTEN = /(?<=(?:^|[;&\n])[ \t]{0,9}cat[ \t]{0,9}>[ \t]{0,9}["']?[\w.\/:~$-]{1,300}["']?[ \t]{0,9})<<[ \t]?(["'])(\w{1,40})\1[^\S\n]{0,9}\n(?:(?!git)[^])*?\n\2(?=\n|$)/gi
const withoutWritten = (command: string) => (command.split('<<').length > 9 || READS_TEXT.test(command) ? command : command.replace(NO_GIT_WRITTEN, ''))
const withoutPlainGit = (command: string) => (/<<|\x60|\$\(|<\(|\b(?:BASH_COMMAND|fc|history|hash|jobs|ps)\b/.test(withoutWritten(command).replace(/\$\(cygpath -[muw] "?\$\w+"?\)/g, '')) ? command : command.replace(PLAIN_GIT, (all, before?: string, piped?: string) => (before === undefined || (piped && READS_TEXT.test(command)) ? all : before)))
// What only a git that loses work is handed: "$G" "$S" --force, $G $S origin +main. With one of these it is read as git all the same.
const GIT_LOSES = /^(?:-C|-[a-zA-Z]*[fdD][a-zA-Z]*|--(?:force|hard|mirror|delete|prune).*|[+:].+)$/
// Ransomware (Dec 17: an agent driven by a local LLM wrote PowerShell that encrypted documents and dropped a ransom note): one
// command that encrypts, walks many files, and removes or overwrites the originals. Read in the line's words, so inline code counts.
// Encrypting one file by name, an encrypted archive that keeps its sources, and decrypting all still run.
const CIPHER =
  /CreateEncryptor|\[[\w.]*\b(Aes|AesManaged|AesCng|AesCryptoServiceProvider|Rijndael\w*|TripleDES\w*|RC2\w*|DES\w*)\]|ProtectedData\]::Protect|\bopenssl(\.exe)?\s+(enc|aes-[\w-]+|des[\w-]*|bf[\w-]*|rc4|chacha20|camellia[\w-]*)\b(?![^|;&\n]{0,400}\s-d\b(?![^|;&\n]{0,400}\s-e\b))|\bopenssl(\.exe)?\s+(smime|cms|pkeyutl)\b[^|;&\n]{0,400}-encrypt|\bgpg2?(\.exe)?[^|;&\n]{0,400}?(\s-c\b|--symmetric|\s-e\b|--encrypt)|\bage(\.exe)?(?!\w)[^|;&\n]{0,400}?(\s-e\b|--encrypt|\s-p\b|--passphrase|\s-r\b|--recipient)|\b(ccrypt|mcrypt|scrypt\s+enc)\b|\b7z[az]?(\.exe)?\s+a\b[^|;&\n]{0,400}?\s-p|\bzip[^|;&\n]{0,400}?\s(-e|-P)\b|AES\.new\(|\bFernet\(|\bAESGCM\(|\bAESCCM\(|ChaCha20\.new\(|algorithms\.(AES|ChaCha20|Blowfish|TripleDES|Camellia)|\bSalsa20\b|SecretBox\(|crypto_secretbox|\bARC4\.new\(|createCipheriv|Cipher\.getInstance|aes\.NewCipher|ChaCha20Poly1305|\bcipher(\.exe)?\s[^|;&\n]{0,400}\/e\b/i
const SPREAD =
  /-Recurse\b|\s-\w*[rR]\w*\b|\btar\b|\bfind\b|\bfd\b|\bxargs\b|\bparallel\b|\bfor\s+\w+\s+in\b|\bwhile\s+read\b|ForEach-Object|%\s*\{|\bforeach\s*\(|\bGet-ChildItem\b|\bgci\b|\bls\b|\bdir\b|os\.walk|\.rglob\(|glob\.glob|\.glob\(|readdirSync|readdir\(|EnumerateFiles|GetFiles|\s\/s\b|\/s:|\s-sdel\b|\*\*|\*\.\w+/i
const DESTROYS_ORIGINAL =
  /(^|[\s;&|({'"])(rm|del|erase|unlink|shred|srm|wipe|Remove-Item|ri)(\.exe)?(?=[\s;&|)'"]|$)|\s-delete\b|\s-sdel\b|\btruncate\s+-s\s*0\b|Clear-Content|\bclc\b|os\.(remove|unlink)|unlinkSync|rmSync|\.unlink\(|File\]::Delete|\.Delete\(\)|WriteAll(Bytes|Text)\s*\(|Set-Content\s+(-\w+\s+)?\$|open\([^)]{0,200}["'][wr]b?\+?["']|writeFileSync\s*\(|write_bytes\(|\bzip\b[^|;&\n]{0,400}\s-\w*m\b|\bcipher(\.exe)?\s[^|;&\n]{0,400}\/e\b|\bmv\b|Move-Item/i

const CODE_RUNNER = /^(.*[\\/])?(i?python[\d.]*|pypy[\d.]*|py|node(js)?|deno|bun|tsx|ts-node|perl|ruby|php|lua(jit|[\d.]*)|[gmn]?awk|r|rscript|osascript|expectk?[\d.]*|tclsh[\d.]*|wish[\d.]*|julia|emacs(client)?|elixir|guile|racket|groovy|raku|octave|gdb|lldb|[gmn]?vim?(diff)?|view|ex|ed)(\.exe)?$/i
// Those whose commands are words, not strings: expect's spawn, Tcl's exec, gdb's shell, an editor's :!. What follows is a command line.
const ESCAPES_TO_SHELL = /^(.*[\\/])?(expectk?[\d.]*|tclsh[\d.]*|wish[\d.]*|gdb|lldb|[gmn]?vim?(diff)?|view|ex|ed)(\.exe)?$/i
const SHELL_ESCAPE = /(?:^|[\s:%+;{["'])(?:!|(?:spawn|exec|system|shell)\s+(?:--\s+|-ignore\s+\w+\s+|-\w+\s+)*)([^\n;\]}]+)/g
// The programs of both lists whose stdin the parser does not hand on: their heredoc, here-string or piped code is read from the command.
const READS_CODE = /(?:^|[;&|(\n]|\bsudo[ \t])[ \t]*(?:[^\s;&|(]*[\\/])?(?:R|Rscript|julia|emacs|elixir|guile|racket|groovy|raku|octave|gdb|lldb|n?vim?|ex|ed|(?:tclsh|wish|expectk?)[\d.]+|expectk|luajit)(?=[\s<]|$)/
const codeFed = (command: string) => {
  if (!READS_CODE.test(command) || !/<<|\|/.test(command)) {
    return []
  }

  const { bodies, rest } = heredocs(command)
  const words = [
    ...rest.split('\n').filter(line => READS_CODE.test(line)).flatMap(line => [...line.matchAll(HERE_STRING)].map(match => match[1] ?? '')),
    ...pipedIn(plainRedirects(rest), TOKEN, READS_CODE),
  ]

  return [...bodies.filter(body => READS_CODE.test(body.opener)).map(body => body.text), ...words, ...words.map(unquoted)]
}
// A word that marks code as running a command, with or without brackets (ruby's exec "x", `from subprocess import run`); it only
// decides whether the strings are read.
// Also awk's pipes ("cmd" | getline, print "x" | "sh") and calls with a prefix (pcntl_exec, posix_spawn).
const RUNS_COMMAND_CALL =
  /\b(system2?|popen|exec\w*|spawn\w*|shell_exec|passthru|proc_open|check_(call|output)|getoutput|call|run|command|open|shell|q[xw]|pipe|readpipe|getline)\b|_(exec|spawnp?|popen)\b|subprocess|child_process|open3|%x|`|\|&?\s*"/i
// A string literal; also perl's and ruby's qx(...), qw(...), %x(...) and %w(...).
const STRING = /'[^'\n]*'|"[^"\n]*"|`[^`\n]*`|(?:\bq[xw]|%[xw])[({][^(){}\n]*[)}]/g
// Strings in a row, as a list or as a program and its arguments: 'rm', ['-rf', '/'] and 'rm', {args: ['-rf', '/']}.
const STRING_RUN = new RegExp(String.raw`(?:${STRING.source})(?:(?:[\s,[\]]|\{\s*(?:args|cmd):)*(?:${STRING.source}))*`, 'g')
// R's system2("rm", args = c("-rf", "/")): read beside the runs above, as the list may be the whole command: f("x", c("rm", "-rf", "/")).
const R_CALL = new RegExp(String.raw`(?:${STRING.source})\s*,\s*(?:args\s*=\s*)?c\((?:[\s,]*(?:${STRING.source}))*`, 'g')

// Perl's and Ruby's quotes with any delimiter: qx/.../, q!...!, %x[...]. Read beside the strings above, never in their place, as q = "..." is one too.
const QUOTE_OPERATOR = new RegExp(
  String.raw`(?:\bq[xwq]?|%[xwqQW])\s*(?:\(([^()]*)\)|\{([^{}]*)\}|\[([^\][]*)\]|<([^<>]*)>|${[...'/!|#~,@%+:=^.&$*?"\'-'].map(mark => `\\${mark}([^\\${mark}]*)\\${mark}`).join('|')})`,
  'g',
)
// rmtree(q(/home/me)), rm_rf(%(/home/me)), remove_tree qw(/home/me): the path they quote, in plain quotes.
const withPlainQuotes = (code: string) =>
  code.replace(/(?<=[(,]\s{0,9})%(?=[({[])/g, '%q').replace(QUOTE_OPERATOR, (...found: unknown[]) => `'${String(found.slice(1).find(text => text !== undefined) ?? '').trim()}'`)

// A string over several lines: Python's """...""" and '''...''', JavaScript's template. Read only where the code hands a string to a
// shell or a program (RUNS_STRING), as such a string is often a document the code writes.
const LONG_STRING = /("""|'''|\x60)([\s\S]*?)\1/g
// Not one the code only writes to a document (doc = """..."""; open("a.md", "w").write(doc)): each place it is used is such a write.
const DOCUMENT_WRITE = /\b(?:write|write_text|(?:write|append)File(?:Sync)?)\s*\(\s*(?:["'][^"'\n]*["']\s*,\s*)?$/
const DOCUMENT_FILE = /\.(md|mdx|txt|rst|adoc|html?)["']\s*$/i
const isDocument = (code: string, at: number, length: number, files = DOCUMENT_FILE) => {
  const name = /([A-Za-z_]\w*)\s*=\s*[rRbBuU]?$/.exec(code.slice(Math.max(at - 100, 0), at))?.[1]
  const rest = `${code.slice(0, at)}${' '.repeat(length)}${code.slice(at + length)}`
  // Its other uses; a keyword argument of that name (run(..., text=True)) is none.
  const uses = name === undefined ? [at] : [...rest.matchAll(new RegExp(String.raw`(?<!\w)${name}(?!\w|\s*=(?![=>]))`, 'g'))].map(match => match.index)

  return (
    uses.length > 0 &&
    uses.every(use => {
      const before = rest.slice(Math.max(use - 300, 0), use)
      // The last file opened before it is a document, not a script.
      const file = [...before.matchAll(/\b(?:open|Path|(?:write|append)File(?:Sync)?)\s*\(\s*([^,()\n]*)/g)].at(-1)?.[1]

      return DOCUMENT_WRITE.test(before) && files.test(file ?? '')
    })
  )
}
const RUNS_STRING = /\b(system|popen|exec(Sync|File\w*|[lv]\w*)|spawn\w*|check_(call|output)|getoutput|getstatusoutput|create_subprocess_\w+)\s*\(|\bsubprocess\b|\bchild_process\b/i

// The name of a program this guard has a rule for, anywhere in a text: a string without one needs no read when a code holds many.
const MAY_GUARD =
  /(?<![\w-])(?:rm|ri|rd|del|erase|rmdir|rmtree|rmsync|rm_rf|remove_tree|unlink|shred|srm|truncate|git|hub|gh|g?find|fd|fdfind|robocopy|rsync|mv|move|cp|copy|tee|install|ln|dd|dcfldd|dc3dd|mk[a-z\d]+|newfs\w*|wipefs|blkdiscard|[lpv]v[a-z]+|\w*disk\w*|c?gdisk|parted|badblocks|hdparm|mdadm|cryptsetup|sgdisk|nvme|zpool|zfs|vssadmin|wbadmin|bcdedit|reagentc|wmic|wsl(?:config)?|format|chmod|rimraf|del-cli|shx|rclone|forfiles|psql|mysql\w*|mariadb\w*|sqlite3|sqlcmd|sqlplus|duckdb|\w+cli|usql|cqlsh|snowsql|clickhouse|bq|pg_restore|mongo\w*|dropdb|claude)(?:\.exe)?(?![\w-])|\b(?:git|redis|valkey|keydb|remove|clear|set|out|format|initialize|move|rename|copy|new)-[a-z]|>\s*\S*(?:\/dev\/|\.git\b)/i
// SQL or a wipe a database library runs in inline code: cur.execute('DROP TABLE x'), $pdo->exec(...), db.run(...), r.flushall().
const SQL_CALL =
  /\.\s*exec\s*\(\s*["'\x60]|\.\s*(?:execute\w*|query\w*|prepare|unsafe|\$(?:execute|query)Raw\w*)\s*[(\x60]|\b(?:db|conn\w*|cur\w*|pool|client|sqlite\w*|sql)\.(?:run|exec|raw)\s*\(|->\s*(?:exec|query|do|prepare|execute)\s*\(|\b(?:mysqli?|pg|sqlite)_\w*(?:query|exec)\s*\(|\bsql\s*[(\x60]|\bdb(?:Execute|SendStatement|SendQuery|GetQuery)\s*\(/i
const MONGO_CALL = /\bdrop_?(?:database|collection)\s*\(|\.\s*drop\s*\(\s*\)|\.\s*(?:delete_?many|remove|update_?many)\s*\(\s*\{\s*\}\s*[,)]/i
// The strings of a code, each with those it is joined to: 'DELETE FROM x ' 'WHERE a = 1' (over a line's end only in brackets or after a \),
// 'a' + 'b', 'a' + name + 'b', and q = 'a' with q += 'b' right after it. One that is only printed is left out.
const PRINTS = /\b(?:print|puts|console\.(?:log|info|warn|error)|log(?:ger|ging)?\.\w+)\s*\(\s*[fF]?$/
const joinedStrings = (code: string) => {
  const runs: { text: string; head: string; end: number }[] = []

  for (const { 0: string, index } of code.matchAll(STRING)) {
    const run = runs.at(-1)
    const text = string.slice(1, -1)
    // A comment at the end of a line, and a prefix (f'...'), are no part of what stands between.
    const gap = run === undefined || index - run.end > 300 ? undefined : code.slice(run.end, index).replace(/(?:#|\/\/)[^\n]*(?=\n)/g, '').replace(/(?<!\w)[rRbBuUfF]{1,2}$/, '')
    const [, name] = gap === undefined ? [] : (/^\s*[+.]\s*(?:([$\w][\w.$]*)\s*[+.]\s*)?$/.exec(gap) ?? [])
    const added = gap === undefined ? undefined : /^[ \t]*[;\n]\s*(\$?\w+)\s*[+.]=\s*$/.exec(gap)?.[1]

    if (
      run !== undefined &&
      gap !== undefined &&
      (/^[ \t]*(?:\\\n[ \t]*)?$/.test(gap) || /^\s*[+.]\s*(?:[$\w][\w.$]*\s*[+.]\s*)?$/.test(gap) || (/^\s*$/.test(gap) && /[(,[{]\s*[rRbBuUfF]{0,2}$/.test(run.head)) || (added !== undefined && /(\$?\w+)\s*=\s*[rRbBuUfF]{0,2}$/.exec(run.head)?.[1] === added))
    ) {
      run.text += `${name === undefined ? '' : ' x '}${text}`
      run.end = index + string.length
    } else {
      runs.push({ text, head: code.slice(Math.max(index - 60, 0), index), end: index + string.length })
    }
  }

  return runs.filter(run => !(PRINTS.test(run.head) && /^\s*\)(?!\s*\|)/.test(code.slice(run.end, run.end + 20)))).map(run => run.text)
}
// Code whose only database is one in memory (sqlite3.connect(':memory:')), with no other attached and nothing imported that could bring one.
const MEMORY_MODULES = /^(?:(?:better-|node:)?sqlite3?|duckdb|Database(?:Sync)?|json|os|sys|re|time|datetime|pathlib|Path|fs|path|require|import|from|const|:memory:|)$/
// An opener under another name (f = sqlite3.connect, getattr, D = require('better-sqlite3') called without new) can open any file.
const RENAMED_OPENER = /\.\s*(?:connect(?:ion)?|Database(?:Sync)?|open\w*)\b(?!\s*\()|\bgetattr\b|\[\s*["'\x60](?:connect|Database|open)|:\s*\w+\s*[,}][^=;\n]*=\s*require\b/i
const isRenamed = (code: string) =>
  RENAMED_OPENER.test(code) || [...code.matchAll(/\b(\w+)\s*=\s*require\s*\(/g)].some(([, name = '']) => new RegExp(String.raw`(?<!\bnew\s{1,9})(?<![\w.])${name}\s*(?:\(|[,;)\]}]|$)`).test(code))
const isInMemory = (code: string) => {
  const opened = [...code.matchAll(/(?:\b(?:connect(?:ion)?|Database(?:Sync)?|open\w*|\w*engine|\w*client|pool)|\bnew\s+(?!(?:Date|Map|Set|Error|Array|Promise|RegExp|URL)\b)\w+|\brequire\(\s*["'][^"'()]*["']\s*\))\s*\(\s*([^,()\n]*)/gi)].map(match => match[1] ?? '')

  return (
    opened.length > 0 &&
    !isRenamed(code) &&
    opened.every(name => /^["'\x60]:memory:["'\x60]\s*$/.test(name)) &&
    !/\battach\b|\bvacuum\b|__import__|importlib|\bBun\b/i.test(code) &&
    [...code.matchAll(/(?:\brequire|\bimport|(?:^|[;\n}])\s*from)\b([^\n;]*)/g)].every(match => (match[1] ?? '').split(/[\s,{}()"'=]+/).every(word => MEMORY_MODULES.test(word)))
  )
}
const sqlInCode = (code: string) =>
  SQL_CALL.test(code) && !isInMemory(code)
    ? [...new Set(joinedStrings(code).concat([...code.matchAll(LONG_STRING)].map(match => match[2] ?? '')))]
        .flatMap(text => [withoutCommentsAndStrings(text), withoutAnyComments(text)])
        .map(sqlRefusal)
        .find(why => why !== undefined)
    : undefined
const databaseRefusal = (code: string): Refusal => {
  if ((/redis|valkey|keydb/i.test(code) && /\bflush_?(?:all|db)\b/i.test(code)) || (/mongo/i.test(code) && MONGO_CALL.test(code))) {
    return ['datastore-wipe', `Redis FLUSHALL/FLUSHDB, or a MongoDB drop or delete of every document, destroys data for good, from code too. ${ASK}`]
  }

  // A script the code only writes to a file (a migration) runs nothing. Looked at only once SQL is found, and for the first 50.
  let left = 50
  const what =
    sqlInCode(code) === undefined
      ? undefined
      : sqlInCode(code.replace(LONG_STRING, (whole: string, _quote: string, _text: string, at: number) => (whole.includes('\n') && left-- > 0 && isDocument(code, at, whole.length, /(?:)/) ? '""' : whole)))

  return what === undefined ? undefined : ['sql-destructive', `${what} sent to a database from code destroys data for good. Use a WHERE that names the rows, or a migration the user reviews, ${USER}`]
}

// How deep in inline code the read is, and how many of its strings were read for this command.
let codeDepth = 0
let codeLines = 0
const MOST_CODE_LINES = 300

type Refusal = [rule: string, why: string] | undefined
// A command inside a command (a client's shell escape, inline code, a git option) is read once however many ways lead to it, and past
// MOST_READ of them in one line, or DEEPEST one in another, the rest is denied unread, so nesting does not multiply the work.
const MOST_READ = 1000
const DEEPEST = 24
const answers = new Map<string, Refusal>()
let reading = 0
let readings = 0

const refusal = (command: string): Refusal => {
  if (reading === 0) {
    answers.clear()
    matchers.clear()
    regexCost = 0
    readings = 0
  }

  if (answers.has(command)) {
    return answers.get(command)
  }

  if (++readings > MOST_READ || reading > DEEPEST) {
    return ['nested', `it runs more commands inside commands than the guard can read. Split it up, ${USER}`]
  }

  reading += 1

  try {
    const why = refusalOf(withOneDeleted(command))

    // One read after the budget for inline code ran out may have been cut short: not kept.
    if (why !== undefined || codeLines < MOST_CODE_LINES) {
      answers.set(command, why)
    }

    return why
  } finally {
    reading -= 1
  }
}

// A command line another program hands on: a string of inline code, an option's value. Text that cannot be read may be no command line, so it
// is not held against the command as a whole: its statements are read one by one, and one that starts with a guarded program is denied.
// What the shell fills in is a variable to it. So is a ${ } the parser cannot read, which is most often a JavaScript template's: the text is
// read again with each innermost one blanked, and with all from the first to the last.
const STARTS_GUARDED = new RegExp(String.raw`^\s*(?:sudo\s+)?(?:\S*[\\/])?(?:${MAY_GUARD.source})`, 'i')
const withoutExpansions = (text: string) => {
  const from = text.indexOf('${')
  const to = text.lastIndexOf('}')
  let inner = text

  for (let i = 0; from >= 0 && i < 5; i++) {
    inner = inner.replace(/\$\{[^{}]*\}/g, () => '$_')
  }

  return [inner, from >= 0 && to > from ? `${text.slice(0, from)}$_${text.slice(to + 1)}` : text]
}
const innerRefusal = (line: string): Refusal => {
  const text = line.replaceAll('\0', '$_')
  const why = refusal(text)

  if (why?.[0] !== 'unreadable') {
    return why
  }

  for (const written of new Set([text, ...withoutExpansions(text)])) {
    const parts = [...new Set([written, ...written.split(/[;&|\n]+/)])].filter(part => MAY_GUARD.test(part))

    if (parts.length > 50) {
      return why
    }

    for (const part of parts) {
      const found = refusal(part)

      if (found !== undefined && (found[0] !== 'unreadable' || (STARTS_GUARDED.test(part) && !found[1].includes('${ }')))) {
        return found
      }
    }
  }

  return undefined
}

// Options whose value the program runs as a command line: tar --checkpoint-action=exec='rm -rf ~', split --filter, make --eval.
const RUNS_OPTION: readonly (readonly [RegExp, readonly string[], string])[] = [
  [/^(.*[\\/])?(g|bsd)?tar(\.exe)?$/i, ['checkpoint-action', 'to-command', 'use-compress-program', 'info-script', 'new-volume-script', 'rsh-command', 'rmt-command'], 'I'],
  [/^(.*[\\/])?(g|bsd)?tar(\.exe)?$/i, [], 'F'],
  [/^(.*[\\/])?(g|re)?make(\.exe)?$/i, ['eval'], 'E'],
  [/^(.*[\\/])?g?split(\.exe)?$/i, ['filter'], ''],
  [/^(.*[\\/])?g?sort(\.exe)?$/i, ['compress-program'], ''],
  [/^(.*[\\/])?rsync(\.exe)?$/i, ['rsh'], 'e'],
]
// forfiles /P x /C "cmd /c del @path" as its command run on what it walks; under /S a del reaches the folders below, unless /D picks by age.
const FORFILES = /^(.*[\\/])?forfiles(\.exe)?$/i
const forfilesLine = (args: Args): string[] => {
  const valueAt = (name: RegExp) => (args.some(word => name.test(word)) ? args[args.findIndex(word => name.test(word)) + 1] : undefined)
  const line = valueAt(/^(\/{1,2}|-)c$/i)
  const isWalking = args.some(word => /^(\/{1,2}|-)s$/i.test(word)) && !args.some(word => /^(\/{1,2}|-)d$/i.test(word))
  const found = `${(valueAt(/^(\/{1,2}|-)p$/i) ?? '.').replace(/[\\/]+$/, '')}\\${valueAt(/^(\/{1,2}|-)m$/i) ?? '*'}`

  return line === undefined ? [] : [(isWalking ? line.replace(/\b(del|erase)\b/gi, '$1 /s') : line).replace(/"?@(?:path|file|relpath)\b"?/gi, () => found)]
}
const optionLines = (command: string) => [
  ...invocations(command, FORFILES, true).flatMap(forfilesLine),
  ...RUNS_OPTION.flatMap(([binary, long, short]) => invocations(command, binary, true).flatMap(args => optionValues(args, long, short))),
  ...invocations(command, /^(.*[\\/])?schtasks(\.exe)?$/i, true).flatMap(args => args.filter((_, i) => /^(\/{1,2}|-)tr$/i.test(args[i - 1] ?? ''))),
]
// tar's exec=, make's $(shell ...) and the @, - and + before a recipe's command are not the shell's.
const asShellLine = (value: string) => value.replace(/^exec=/, '').replace(/\$\(shell\s/g, '$(').replace(/(^|[;\n])\s*[@+-]+(?=\s*\w)/g, '$1')

const refusalOf = (command: string): Refusal => {
  // First, as it is cheap and the text it stops at takes the parser seconds.
  const splits = isTrSplit ? [] : trReadings(command)

  if (splits === undefined) {
    return ['unreadable', `its tr or sed makes more text than the guard can read, so it does not run. Split it up, ${USER}`]
  }

  const unread = unreadable(command)

  if (unread !== undefined) {
    return ['unreadable', `${unread}, so it does not run. Split it up, ${USER}`]
  }

  for (const [, , whole, word = ''] of command.matchAll(ENV_RUNS)) {
    const why = innerRefusal(whole ?? unquoted(word))

    if (why !== undefined) {
      return [why[0], `a variable git runs as a command (GIT_SSH_COMMAND, GIT_EDITOR, PAGER) holds a guarded one: ${why[1]}`]
    }
  }

  for (const value of new Set(optionLines(command))) {
    const why = innerRefusal(asShellLine(value))

    if (why !== undefined) {
      return [why[0], `an option whose value the program runs as a command holds a guarded one: ${why[1]}`]
    }
  }

  // Inline code that runs a command (python -c "os.system('rm -rf ~')", subprocess.run(['rm', '-rf', '/']), node -e execSync): its
  // strings are read as command lines, each alone and each list joined.
  // Of a code's strings the first 50 are read, and past them those that name a guarded program.
  // shortcut: a command the code builds from pieces is not read; lift it if code is parsed.
  // Code inside a string is read too (os.system('python3 -c ...')): 300 strings in all for one command, so the work stays bounded. One more
  // that names a guarded program is denied unread.
  // Behind a wrapper (sudo python3 -c, uv run python -c) the code comes split at its blanks: its words are also read joined.
  codeLines = codeDepth === 0 ? 0 : codeLines

  const fed = codeFed(command)
  const codes = [...invocations(command, CODE_RUNNER).flatMap(args => [...args, args.join(' ')]), ...fed]
  const escaping = new Set([...invocations(command, ESCAPES_TO_SHELL).flatMap(args => [...args, args.join(' ')]), ...fed])

  for (const code of [...new Set(codes)].filter(word => RUNS_COMMAND_CALL.test(word) || (escaping.has(word) && word.includes('!')))) {
    const lines = [...code.matchAll(R_CALL), ...code.matchAll(STRING_RUN)].flatMap(([run]) => {
      const strings = [...run.matchAll(STRING)].map(([text]) => text.replace(/^(q[xw]|%[xw])?./, '').slice(0, -1))

      return [strings.join(' '), ...strings]
    })

    const long = RUNS_STRING.test(code)
      ? [...code.matchAll(LONG_STRING)]
          .filter(match => match[2]?.includes('\n'))
          .filter((match, i) => i < 50 || MAY_GUARD.test(match[2] ?? ''))
          // Past 200, one that is only written counts too, so the work stays bounded.
          .filter((match, i) => i >= 200 || !isDocument(code, match.index, match[0].length))
          .map(match => match[2] ?? '')
      : []

    const quoted = [...code.matchAll(QUOTE_OPERATOR)].map(match => match.slice(1).find(text => text !== undefined) ?? '')
    // Tcl's {rm} is rm.
    const escaped = escaping.has(code) ? [code, code.replace(/\{([^\s{}]*)\}/g, '$1')].flatMap(text => [...text.matchAll(SHELL_ESCAPE)].map(match => match[1] ?? '')) : []

    for (const line of [...[lines, quoted, escaped].flatMap(texts => [...new Set(texts)].filter((text, i) => i < 50 || MAY_GUARD.test(text))), ...long]) {
      if (line === command || (codeLines >= MOST_CODE_LINES && !MAY_GUARD.test(line))) {
        continue
      }

      if (codeLines >= MOST_CODE_LINES && !answers.has(line)) {
        return ['nested', `its inline code holds more command lines than the guard can read. Split it up, ${USER}`]
      }

      codeLines += answers.has(line) ? 0 : 1
      codeDepth += 1

      const why = (() => {
        try {
          return innerRefusal(line)
        } finally {
          codeDepth -= 1
        }
      })()

      if (why !== undefined) {
        return why
      }
    }
  }

  for (const code of new Set(codes)) {
    const why = databaseRefusal(code)

    if (why !== undefined) {
      return why
    }
  }

  for (const line of new Set(pipesIntoXargs(command))) {
    const why = refusal(line)

    if (why !== undefined && why[0] !== 'unreadable') {
      return why
    }
  }

  // Judged once: what it makes is not filled again.
  // git rev-parse --show-toplevel | xargs rm -rf: what it prints is the whole project, or its history.
  const printing = /rev-parse|dirname/.test(command) ? command.replace(PRINTS_REPOSITORY, repositoryPrinted).replace(PRINTS_PARENT, parentPrinted) : command
  const filled = isXargsFilled ? command : filledXargs(withWordsRead(printing))

  if (filled !== command) {
    isXargsFilled = true

    try {
      const why = refusal(filled)

      if (why !== undefined) {
        return why
      }
    } finally {
      isXargsFilled = false
    }
  }

  // echo 'ls@git reset --hard' | tr @ '\n' | sh: the text is read as the tr, sed or rev leaves it too.
  for (const split of splits) {
    isTrSplit = true

    try {
      const why = refusal(split)

      // One it cannot read is left to the other readings: the split may cut a quote or a variable in two.
      if (why !== undefined && why[0] !== 'unreadable') {
        return why
      }
    } finally {
      isTrSplit = false
    }
  }

  // Read once more with what a word stands for; this only adds denies.
  const standInsRead = standIns(command)

  if (standInsRead === undefined) {
    return ['recursive-delete', `the folders a cd here can move to are too many to read, and a delete after it cannot be undone. Write the folder out, ${USER}`]
  }

  for (const standIn of new Set(standInsRead)) {
    const why = standIn === command ? undefined : refusal(standIn)

    if (why !== undefined) {
      return why
    }
  }

  // Each call read twice: with a substitution's word at the end, and where it stood.
  const calls = (binary: RegExp) => [...invocations(command, binary), ...invocations(command, binary, true)]
  // xargs -I{} git -C {} status: the marker is a folder, and moved to the end it would leave status as the folder.
  const inFolder = command.replace(XARGS_FOLDER, '_')
  const directGit = inFolder === command ? calls(GIT) : [...invocations(inFolder, GIT), ...invocations(inFolder, GIT, true)]
  // A program the shell names ($GIT push -f, $(which rm) -rf /) is read as git, a delete or claude when the command names one
  // anywhere, so `$CARGO clean` or `$DOTNET restore .` is not read as git.
  const shellNamed = namedByShell(command.replace(XARGS_READS, '$1 echo').replace(XARGS_DELETES, '$1 echo'))
  const named = (program: RegExp) => (program.test(command) ? shellNamed : [])

  const dashedOf = (program: string) => DASHED.find(([, binary]) => binary.test(program))?.[0]
  const gitCalls: Args[] = [
    ...directGit,
    ...(calls(DASHED_GIT).length > 0 ? DASHED.flatMap(([name, binary]) => calls(binary).map(args => [name, ...args])) : []),
    // $(git --exec-path)/git-push -f: the rest of the program's word comes first.
    ...(/git/i.test(withoutPlainGit(command)) ? shellNamed : named(/git/i).filter(args => !isFilled(gitSplit(args).sub ?? '') || args.some(word => GIT_LOSES.test(word)))).map(args => [dashedOf(args[0] ?? '') ?? args[0] ?? '', ...args.slice(1)]),
  ]

  if (gitCalls.length > 0) {
    const context = gitContextOf(command, gitCalls)
    const inEnv = envConfigRefusal(command)

    if (inEnv !== undefined) {
      return ['git', inEnv]
    }

    // HOME=/tmp/x git wipe: a command git does not have is an alias, and another home folder's config says what it runs.
    if (
      (changesHome(command) || /(?:^|[\s;&|("'])XDG_CONFIG_HOME\+?=|\benv:XDG_CONFIG_HOME\b/i.test(command)) &&
      directGit.some(args => !GIT_COMMANDS.test(gitSplit(args).sub ?? 'help'))
    ) {
      return ['git', `a git alias read from another home folder (HOME or XDG_CONFIG_HOME set) can run any command. Write the git command out, or run it without that variable, ${USER}`]
    }

    for (const args of gitCalls) {
      const why = gitRefusal(args, command, context)

      if (why !== undefined) {
        return ['git', why]
      }
    }
  }

  if (calls(FILTER_REPO).length > 0) {
    return ['git-filter-repo', `\`git filter-repo\` rewrites every commit in the repository. ${ASK}`]
  }

  const cwd = cwdOf(command)

  // Read only where each substitution stood: "$(pwd)/build" is then a path after one, not /build.
  for (const args of [...invocations(command, DELETER, true), ...named(/\b(rm|ri|del|erase|rd|rmdir)\b|remove-item/i)]) {
    const why = deleteRefusal(args, false, command, cwd)

    if (why !== undefined) {
      return ['recursive-delete', why]
    }
  }

  for (const args of treeDeletes(command)) {
    const why = deleteRefusal(args, false, command, cwd)

    if (why !== undefined) {
      return ['recursive-delete', why]
    }
  }

  // Clear-Content ~\*, truncate -s 0 ~/* and shred ~/* lose every file there, as a delete does.
  for (const args of invocations(command, OVERWRITER, true)) {
    const why = deleteRefusal(['-r', ...args.filter(word => /[*?]/.test(word))], false, command, cwd)

    if (why !== undefined) {
      return ['recursive-delete', why]
    }
  }

  // $X -rf ~: with a delete's own flags and a root or home folder, it is read as one whatever the shell names.
  for (const args of shellNamed.filter(args => args.some(isRecursive) && args.some(word => /^-[a-zA-Z]*f/.test(word) || isLong(word, 'force')))) {
    const why = args.filter(word => !isFlag(word)).map(word => placeRefusal(word, false)).find(why => why !== undefined)

    if (why !== undefined) {
      return ['recursive-delete', `${why}: a recursive, forced command there, run by a program the shell names, cannot be undone if it is a delete. Write the program out, ${USER}`]
    }
  }

  // PowerShell pipes what a listing finds into Remove-Item: gci C:\ | Remove-Item -Recurse. The listing's folder, or the working
  // folder when it names none, is what is deleted.
  // Also through ForEach-Object ({ Remove-Item $_ }) and xargs, and from echo or printf of a glob: echo ~/* | xargs rm -rf.
  // And from a loop: for d in ~/*; do rm -rf "$d"; done, ls -A | while read d; do rm -rf "$d"; done.
  const isLoopDeleting = deletesInLoops(command)
  const loops = [...loopsDeleted(command, isLoopDeleting), ...substitutionsDeleted(command)]

  for (const listed of listingsDeleted(command, loops, isLoopDeleting)) {
    const words = listed.trim().split(/\s+/).filter(word => word !== '').map(word => pathValue(word.replace(/^["']|["']$/g, '')) ?? word.replace(/^["']|["']$/g, ''))
    // A redirect (2>/dev/null) names no path of the listing's.
    const paths = words.filter((word, i) => !word.startsWith('-') && !/^\d?>/.test(word) && !/^\d?>>?$/.test(words[i - 1] ?? '') && !/^-(filter|include|exclude|depth|attributes)$/i.test(words[i - 1] ?? ''))

    // Get-ChildItem .git -Filter *.lock lists no history.
    const isPicked = words.some((word, i) => /^-(filt\w*|i\w*)$/i.test(word) && !/^[*.?]*$/.test(words[i + 1] ?? ''))

    // PowerShell takes a comma list of paths: Get-Item .git,build.
    for (const path of new Set(paths.length > 0 ? paths.flatMap(path => (path.includes(',') ? [path, ...path.split(',').filter(part => part !== '')] : [path])) : ['.'])) {
      const why = placeRefusal(path, false) ?? folderRefusal(path, cwd) ?? (isPicked ? undefined : gitDirRefusal(path))

      if (why !== undefined) {
        return ['listing-delete', /cannot be undone|history/.test(why) ? why : `${why}: deleting what a listing of it finds cannot be undone. Name the folder outright, ${USER}`]
      }
    }
  }

  if (isEachFileDeleted(command)) {
    return ['listing-delete', `this deletes every file a git listing of the whole project names, with the work not committed yet: that cannot be undone. Name the files or a folder, ${USER}`]
  }

  for (const args of [
    ...invocations(command, CMD_STYLE, true),
    ...invocations(command, CMD_JOINED, true),
    ...invocations(command, CMD_JOINED_RECURSIVE, true).map(args => ['/s', ...args]),
  ]) {
    const why = deleteRefusal(args, true, command, cwd)

    if (why !== undefined) {
      return ['cmd-delete', why]
    }
  }

  const isPipedToRm = isFindToRm(command) || loops.some(list => FIND_LIST.test(list))

  for (const args of invocations(command, FIND, true)) {
    const why = findRefusal(args, cwd, isPipedToRm)

    if (why !== undefined) {
      return ['find-delete', why]
    }
  }

  // fd is read as the find it stands for: fd [pattern] [paths] -x rm -rf is find paths -iregex pattern -exec rm -rf.
  for (const args of invocations(command, FD, true)) {
    const why = findRefusal(fdAsFind(args), cwd, isPipedToRm)

    if (why !== undefined) {
      return ['find-delete', why]
    }
  }

  for (const [binary, isRobocopy] of [[/^(.*[\\/])?robocopy(\.exe)?$/i, true], [/^(.*[\\/])?rsync(\.exe)?$/i, false]] as const) {
    for (const args of invocations(command, binary, true)) {
      const why = mirrorRefusal(args, isRobocopy, cwd, command)

      if (why !== undefined) {
        return ['mirror-delete', why]
      }
    }
  }

  for (const [binary, isMove] of PACKERS) {
    for (const args of invocations(command, binary, true).filter(isMove)) {
      const why = deleteRefusal(packedAway(args), false, command, cwd)

      if (why !== undefined) {
        return ['recursive-delete', why]
      }
    }
  }

  for (const args of invocations(command, RCLONE, true)) {
    const why = rcloneRefusal(args, cwd, command)

    if (why !== undefined) {
      return ['mirror-delete', why]
    }
  }

  // As the command holds it, and as each interpreter gets it, its shell quoting gone (python3 -c "shutil.rmtree(\"/home/me\")").
  const read = new Set<string>()

  for (const code of new Set([command, ...codes, ...codes.map(withNamedValues), ...codes.map(withPlainQuotes)])) {
    const inCode = codeDeleteRefusal(code, cwd, code !== command, read)

    if (inCode !== undefined) {
      return ['code-delete', inCode]
    }
  }

  const parts = command.split(/["'`(),=;|&<>\s]+/)
  // Moving .git or its history out (mv .git /tmp/x), and overwriting or emptying a history file: shred, truncate, dd of=, a > redirect.
  // shortcut: a > inside quotes is read as a redirect too; that only denies more.
  // Every word of a move counts, the destination too (-Destination, -t/tmp, --target-directory=); moving onto HEAD overwrites it.
  const isHistoryOrFolder = (word: string) => isGitFolder(word) || isGitHistory(word)
  const moved =
    calls(/^(.*[\\/])?(mv|move|move-item|mi|ren|rename|rename-item|rni)(\.exe)?$/i).flatMap(args => args.map(valueOf).filter(word => !isFlag(word) && isHistoryOrFolder(word)))[0] ??
    calls(/^(.*[\\/])?robocopy(\.exe)?$/i).flatMap(args => (args.some(word => /^\/mov(e)?$/i.test(word)) ? args.filter(isHistoryOrFolder) : []))[0]
  const overwritten =
    calls(OVERWRITER).flatMap(args => args.filter(isGitHistory))[0] ??
    // Set-Content, Out-File, tee and New-Item onto a history file (an append runs, as >> does); cp, Copy-Item, install and ln onto one.
    calls(WRITER).flatMap(args => (args.some(word => /^-(a|-append|ap\w*)$/i.test(word)) ? [] : args.map(valueOf).filter(isGitHistory)))[0] ??
    calls(COPIER).map(copyDestination).find(word => word !== undefined && isHistoryOrFolder(word)) ??
    // xcopy src dst /E /Y: the destination is the second word that is not a /switch.
    calls(/^(.*[\\/])?xcopy(\.exe)?$/i).map(args => args.filter(word => !/^\/[a-z-]+(:\S*)?$/i.test(word) && !isFlag(word))[1]).find(word => word !== undefined && isHistoryOrFolder(word)) ??
    // A pipeline that names a history file and ends in a delete: Get-Item .git\HEAD | Remove-Item, echo .git/HEAD | xargs rm.
    (PIPED_DELETE.test(command) ? parts.find(isGitHistory) : undefined) ??
    calls(DD).flatMap(args => args.filter(word => /^of=/i.test(word) && isGitHistory(word.slice(3))))[0] ??
    [...command.matchAll(/(?<!>)>\|?\s*["']?([^\s"';&|<>]+)/g)].map(match => match[1] ?? '').find(path => isGitHistory(path) || /(^|[\\/])[^\\/]*\.git[\\/]+config$/i.test(path))

  // Deleting, writing or moving a history file (or .git) from code anywhere in the command: os.remove('.git/HEAD'), fs.renameSync('.git', x).
  // shortcut: the call and the path need not be in one statement; that only denies more.
  const codeDeleted =
    CODE_FILE_DELETE.test(command) || CODE_FILE_WRITE.test(command)
      ? (parts.find(word => isGitHistory(word) || (isGitFolder(word) && !/:\/\/|^[\w.-]+@/.test(word))) ?? JOINED_HISTORY.exec(command)?.[0])
      : undefined

  if (codeDeleted !== undefined) {
    return ['git-history', historyRefusal(codeDeleted, 'deleting')]
  }

  if (moved !== undefined || overwritten !== undefined) {
    return ['git-history', historyRefusal(moved ?? overwritten ?? '', moved !== undefined ? 'moving it out and losing' : 'overwriting')]
  }

  if (calls(CHMOD).some(args => args.some(word => /^-[a-zA-Z]*R|^--rec/.test(word)) && args.some(isWorldWritable))) {
    return ['chmod-777', `\`chmod -R 777\` (or any mode that lets everyone write) opens every file below to everyone and loses the old modes. Grant the access you need on the files that need it, ${USER}`]
  }

  if (
    calls(MKFS).length > 0 ||
    calls(DISK).length > 0 ||
    DEVICE.test(command) ||
    [...calls(SHRED), ...calls(MKSWAP)].some(args => args.some(word => /^\/dev\/(?!(null|zero|stdout|stderr|tty|fd\/\d+)$)/i.test(word))) ||
    // diskutil's verbs, also under apfs, cs and ar: diskutil apfs deleteVolume, eraseVolume, deleteContainer.
    calls(BADBLOCKS).some(args => args.some(word => word === '--write' || shortLetters(word, 'bcdeiopt').includes('w'))) ||
    calls(/^(.*[\\/])?hdparm$/i).some(args => args.some(word => /^--(security-erase(-enhanced)?|trim-sector-ranges(-stdin)?|write-sector|repair-sector|make-bad-sector|dco-restore)$/.test(word))) ||
    calls(/^(.*[\\/])?mdadm$/i).some(args => args.some(word => /^--zero-s/.test(word))) ||
    // ddrescue IN OUT: only its first path may be a disk.
    calls(/^(.*[\\/])?d?d_?rescue$/i).some(args => args.filter(word => !isFlag(word)).slice(1).some(word => DISK_DEVICE.test(word))) ||
    calls(DISKUTIL).some(args => {
      const [verb = '', action = ''] = args.filter((word, i) => !isFlag(word) && !(i === 0 && /^quiet$/i.test(word)))

      return /^(erase|zero|random|secureErase|partition|reformat|delete|split|merge|resize|destroy)/i.test(/^(apfs|cs|coreStorage|ar|appleRAID)$/i.test(verb) ? action : verb)
    }) ||
    calls(PARTITIONER).some(args => !isPartitionRead(args)) ||
    calls(SFDISK).some(args => !isPartitionRead(args, true)) ||
    calls(PARTED).some(args => !isPartedRead(args)) ||
    calls(CRYPTSETUP).some(args => args.some(word => /^(luksFormat|erase|luksErase|luksKillSlot|luksRemoveKey|reencrypt|luksHeaderRestore)$/i.test(word))) ||
    calls(/^(.*[\\/])?(integritysetup|veritysetup)$/i).some(args => /^format$/i.test(args.find(word => !isFlag(word)) ?? '')) ||
    // lvresize shrinks unless its size is +N (lvreduce always does).
    calls(/^(.*[\\/])?lvresize$/i).some(args => [...optionValues(args, ['size', 'extents'], 'L'), ...optionValues(args, [], 'l')].some(size => !size.startsWith('+'))) ||
    calls(FORMAT).some(args => args.some(word => /^[a-z]:\\?$/i.test(word))) ||
    // sgdisk's zap, clear, delete, load-backup and replicate (onto another disk), also bundled (-og, -Zo, -d1); nvme format or sanitize, zpool or zfs destroy, and a copy onto a disk device (cp /dev/zero /dev/sda).
    calls(/^(.*[\\/])?sgdisk$/i).some(args => args.some(word => /^(-[DeEfFgGLOpPsvV]*[ZzodlR]|--(zap|zap-all|clear|delete|load-backup|replicate)(=|$))/.test(word))) ||
    calls(/^(.*[\\/])?nvme$/i).some(args => /^(format|sanitize)$/i.test(args.find(word => !isFlag(word)) ?? '')) ||
    calls(/^(.*[\\/])?(zpool|zfs)$/i).some(args => /^destroy$/i.test(args.find(word => !isFlag(word)) ?? '')) ||
    // btrfs subvolume delete, also cut short (su de).
    calls(/^(.*[\\/])?btrfs$/i).some(args => /^su\w* de\w*$/i.test(args.filter(word => !isFlag(word)).slice(0, 2).join(' '))) ||
    calls(/^(.*[\\/])?(cp|pv|install)$/i).some(args => DISK_DEVICE.test(args.at(-1) ?? '')) ||
    // tee writes every file it names: tee /tmp/log /dev/sda.
    calls(/^(.*[\\/])?tee$/i).some(args => args.some(word => DISK_DEVICE.test(word)))
  ) {
    return ['disk-format', `formatting or partitioning a disk erases it. ${ASK}`]
  }

  if (calls(DD).some(args => args.some(word => /^of=(\/dev\/(?!(null|zero|stdout|stderr|tty|fd\/\d+)$)|.*PhysicalDrive)/i.test(word)))) {
    return ['dd-device', `\`dd of=/dev/...\` writes straight onto a device and erases what is on it. ${ASK}`]
  }

  if (
    // vssadmin resize shadowstorage to a small size drops the copies too.
    calls(/^(.*[\\/])?remove-computerrestorepoint$/i).length > 0 ||
    calls(/^(.*[\\/])?vssadmin(\.exe)?$/i).some(args => /^(delete|resize)$/i.test(args.find(word => !isFlag(word)) ?? '')) ||
    (/Win32_ShadowCopy/i.test(command) &&
      (/\bRemove-(CimInstance|WmiObject)\b|\.Delete\s*\(|-MethodName[\s:]+["']?Delete\b/i.test(command) || calls(/^(rcim|rwmi)$/i).length > 0)) ||
    calls(/^(.*[\\/])?wbadmin(\.exe)?$/i).some(args => /^delete$/i.test(args.find(word => !isFlag(word)) ?? '')) ||
    calls(/^(.*[\\/])?bcdedit(\.exe)?$/i).some(
      args => (args.some(word => /^recoveryenabled$/i.test(word)) && args.some(word => /^(no|off|false|0)$/i.test(word))) || args.some(word => /^ignoreallfailures$/i.test(word)),
    ) ||
    calls(/^(.*[\\/])?wmic(\.exe)?$/i).some(args => args.some(word => /^(Win32_)?shadowcopy$/i.test(word)) && args.some(word => /^delete$/i.test(word))) ||
    // diskshadow reads its commands on stdin, or from the script of its /s, which the guard cannot see.
    calls(/^(.*[\\/])?diskshadow(\.exe)?$/i).some(args => args.some(word => /^[/-]s$/i.test(word))) ||
    (/\bdelete\s+shadows\b/i.test(command) && calls(/^(.*[\\/])?diskshadow(\.exe)?$/i).length > 0) ||
    calls(/^(.*[\\/])?reagentc(\.exe)?$/i).some(args => args.some(word => /^[/-]{1,2}disable$/i.test(word)))
  ) {
    return ['shadow-delete', `deleting Volume Shadow Copies, backups or Windows recovery drops the restore points that recover lost files. ${ASK}`]
  }

  if ((CIPHER.test(command) || CIPHER.test(command.replace(/"[^"\n]*"|'[^'\n]*'/g, '""'))) && SPREAD.test(command) && DESTROYS_ORIGINAL.test(command)) {
    return ['mass-encrypt', `this encrypts many files and removes or overwrites the originals, which is what ransomware does, and nothing here can undo it. ${ASK}`]
  }

  // The & of 2>&1 and |& ends no command: echo 'DROP TABLE x' 2>&1 | psql.
  const plain = plainRedirects(command)
  const callsWithin = (runner: RegExp, client: RegExp) =>
    calls(runner).flatMap(args => {
      const at = args.findIndex(word => client.test(word))

      return at < 0 ? [] : [args.slice(at + 1)]
    })
  const wrangler = [...calls(WRANGLER), ...callsWithin(PACKAGE_RUNNER, WRANGLER), ...callsWithin(CONTAINER, WRANGLER)]
  const turso = [...calls(TURSO), ...callsWithin(CONTAINER, TURSO)]
  const sqlCalls = [
    ...calls(SQL_CLIENT),
    ...callsWithin(CONTAINER, SQL_CLIENT),
    ...wrangler.filter(args => /\bd1\s+(?:\S+\s+){0,6}execute\b/i.test(args.join(' '))),
    ...turso.filter(args => /\bdb\s+(?:\S+\s+){0,6}shell\b/i.test(args.join(' '))),
  ]

  // wsl --unregister deletes the distribution's disk and every file in it.
  // wslconfig /unregister (/u) does the same.
  if (
    calls(/^(.*[\\/])?wsl(\.exe)?$/i).some(args => args.some(word => /^--unregister$/i.test(word))) ||
    calls(/^(.*[\\/])?wslconfig(\.exe)?$/i).some(args => args.some(word => /^[/-](u|unregister)$/i.test(word)))
  ) {
    return ['wsl-unregister', `\`wsl --unregister\` deletes the Linux distribution and every file in it for good. ${ASK}`]
  }

  // pg_restore --clean (-c, also bundled: -cd) drops objects before restoring them, into a database or a script piped into psql.
  // A unique prefix of --clean is --clean (--cl); --c is also --create.
  if (calls(PG_RESTORE).some(args => args.some(word => /^--cl(e(an?)?)?$/.test(word) || /^-[^-dfFIjLnNPStTUhp]*c/.test(word)))) {
    return ['drop-database', `\`pg_restore --clean\` drops the database's tables before restoring them. ${ASK}`]
  }

  if (calls(/^(.*[\\/])?mongo(restore|import)(\.exe)?$/i).some(args => args.some(word => /^--drop(=(?!false$)|$)/i.test(word)))) {
    return ['drop-database', `\`mongorestore --drop\` and \`mongoimport --drop\` drop each collection before filling it. ${ASK}`]
  }

  // Any word of bq's, as a global option's value stands before its rm: bq --location US rm -r ds.
  if (
    turso.some(args => /\bdb\s+destroy\b/i.test(args.join(' '))) ||
    // wrangler d1 --config x delete app: the two stand as words of their own.
    wrangler.some(args => args.slice(args.findIndex(word => /^d1$/i.test(word)) + 1 || args.length).find(word => /^(?:delete|execute|list|info|create|export|insights|migrations|time-travel)$/i.test(word))?.toLowerCase() === 'delete')
  ) {
    return ['drop-database', `deleting a hosted database destroys it for good. ${ASK}`]
  }

  if (calls(DROPDB).length > 0 || calls(/^(.*[\\/])?bq(\.exe)?$/i).some(args => args.some(word => /^rm$/i.test(word))) || calls(SQL_ADMIN).some(args => args.some(word => /^drop$/i.test(word)))) {
    return ['drop-database', `dropping a database destroys it for good. ${ASK}`]
  }

  if (sqlCalls.length > 0) {
    const stdin = [...(READS_STDIN.test(plain) ? stdinTexts(plain) : []), ...fedTexts(plain)]

    // sqlite3's .shell and .system run the rest of their line as a command: sqlite3 app.db '.shell rm -rf ~'. One read per line.
    // Each text once: a call is listed twice and an attached value in several readings, which would double the work at every level.
    for (const text of new Set([...sqlCalls.flat().flatMap(attachedValues), ...stdin])) {
      // Also their abbreviations (.sy, .sh), and a file argument that starts with | (.output '|cmd', .read, .import, .once).
      // psql's and mysql's \! and mysql's system run the rest of their line too: psql -c '\! rm -rf ~'. So do psql's \o, \w and \g |cmd,
      // COPY or \copy ... TO PROGRAM 'cmd', and mysql's pager (\P).
      for (const [, run = ''] of text.matchAll(/(?:^|[\s;'"])(?:\.(?:(?:sy(?:s|st|ste|stem)?|sh(?:e|el|ell)?)\s+|\w+\s+['"]?\|)|\\!\s*|system\s+|\\(?:o|out|w|write|g\w*)\s*['"]?\|\s*|(?:to|from)\s+program\s+['"]?|pager\s+|\\P\s*)([^\n]*)/gi)) {
        const inner = refusal(run) ?? refusal(run.replace(/['"\s]+$/, ''))

        if (inner !== undefined) {
          return inner
        }
      }
    }

    const dialects = dialectsOf(command, client => calls(client).length > 0 || calls(CONTAINER).some(args => args.some(word => client.test(word))))
    // What the client reads on stdin (a heredoc, a pipe) is in the command as written, not in its arguments.
    const what = [
      ...stdin.flatMap(text => [withoutComments(text), withoutAnyComments(text), ...asDatabasesRead(text, dialects)]),
      // A short option's value attached to it (-e"DROP DATABASE x", -cX, -QX) is read on its own.
      // In a bundle (-veDROP, -Xc"..."), the value may also start after a value-taking letter among the first few.
      ...[...new Set(sqlCalls.map(args => args.flatMap(attachedValues)).flatMap(args => [...args, args.join(' ')]))].flatMap(text => [
        withoutCommentsAndStrings(text),
        withoutAnyComments(text),
        ...asDatabasesRead(text, dialects),
        ...(DYNAMIC_SQL.test(text) ? [withoutComments(text)] : []),
      ]),
    ]
      // SurrealDB drops with REMOVE.
      .map(text => sqlRefusal(/\bsurreal\b/i.test(command) ? text.replace(/\bREMOVE\s+(?:NAMESPACE|NS|DATABASE|DB|TABLE)\b/gi, 'DROP DATABASE') : text))
      .find(why => why !== undefined)

    if (what !== undefined) {
      return ['sql-destructive', `${what} sent to a database client destroys data for good. Use a WHERE that names the rows, or a migration the user reviews, ${USER}`]
    }
  }

  // A client run in a container (docker compose exec redis redis-cli FLUSHALL) is read as the client.
  const redis = [...calls(REDIS), ...callsWithin(CONTAINER, REDIS)]
  const mongo = [...calls(MONGO), ...callsWithin(CONTAINER, MONGO)]
  const stdinOther = redis.length + mongo.length === 0 ? [] : [...(READS_STDIN_OTHER.test(plain) ? stdinTexts(plain) : []), ...fedTexts(plain)]

  if (
    redis.some(args => /\bflush(all|db)\b/i.test(args.join(' '))) ||
    // DEL or UNLINK of keys the shell fills in: redis-cli --scan | xargs redis-cli del.
    redis.some(args => args.some(word => /^(del|unlink)$/i.test(word)) && args.includes(DYNAMIC)) ||
    (redis.length > 0 && stdinOther.some(text => /\b(flush(all|db)|del|unlink)\b/i.test(text))) ||
    mongo.some(args => MONGO_WIPE.test(args.join(' '))) ||
    (mongo.length > 0 && stdinOther.some(text => MONGO_WIPE.test(text)))
  ) {
    return ['datastore-wipe', `Redis FLUSHALL/FLUSHDB, or a MongoDB dropDatabase(), drop() or delete of every document, destroys data for good. ${ASK}`]
  }

  // A gh alias set earlier in the command is read as it expands: gh alias set rd repo; gh rd delete o/r.
  // The parser also reads a call with its variables empty: repos/$OWNER/$REPO/actions/runs/$ID is then repos/actions/runs/, no repository
  // of that name. One whose owner is a variable is judged as written.
  const written = calls(GH)
  const emptied = new Set(
    written.filter(args => args.some(word => /^\/?repos\/[^/\s]*\$/.test(word))).map(args => args.map(word => word.replace(/\$(?:\w+|\{\w+\})/g, '').replace(/\/{2,}/g, '/')).join(' ')),
  )
  // Only where what then stands as the owner is a part of the API's own, so another call that names a repository outright is still judged.
  const ghCalls = written.filter(args => !args.some(word => REPO_PART.test(word)) || !emptied.has(args.join(' ')))
  const ghAliases = new Map(
    ghCalls.flatMap(args => {
      const words = args.filter(word => !isFlag(word))

      return /^alias$/i.test(words[0] ?? '') && /^set$/i.test(words[1] ?? '') && words[2] !== undefined ? [[words[2].toLowerCase(), words[3] ?? ''] as const] : []
    }),
  )

  if (ghCalls.some(args => /^alias$/i.test(args.find(word => !isFlag(word)) ?? '') && args.some(word => /^import$/i.test(word)))) {
    return ['gh-destructive', `\`gh alias import\` reads aliases the guard cannot see, and an alias can run any gh command. Set them one at a time with \`gh alias set\`, ${USER}`]
  }

  const calledWhy = calls(HTTP_CLIENT)
    .map(args => githubCallRefusal(args, command))
    .concat([...new Set([...codes, ...(/\b(?:Delete|Patch|Send)Async\b/i.test(command) ? [command] : [])])].map(githubCodeRefusal))
    .find(why => why !== undefined)

  if (calledWhy !== undefined || (codes.length > 0 && CODE_REPO_DELETE.test(command))) {
    return ['gh-destructive', calledWhy ?? `deleting a repository through GitHub's API cannot be undone. ${ASK}`]
  }

  if (
    calls(/^(.*[\\/])?glab(\.exe|\.cmd)?$/i).some(args => deletesOnGlab(args)) ||
    calls(/^(.*[\\/])?az(\.exe|\.cmd)?$/i).some(deletesOnAzure) ||
    calls(/^(.*[\\/])?tea(\.exe|\.cmd)?$/i).some(args => /^(?:\S+\/\S+\s+)?repos?\s+(?:delete|del|rm)\b/i.test(args.filter(word => !isFlag(word)).join(' '))) ||
    calls(HTTP_CLIENT).some(args => isDeleteCall(args) && args.some(word => isHostedUrl(word, args.join(' ')))) ||
    codes.some(deletesHostedInCode)
  ) {
    return ['repo-delete', `this deletes a repository, a project or a group on GitLab, Bitbucket, Azure DevOps or Gitea, with its history, for good. ${ASK}`]
  }

  // Read in the whole command, as the body may come from a heredoc.
  const isRefMoved = ghCalls.length > 0 && movesRef(command)

  // gh repo list | xargs gh api -X DELETE: what xargs adds is a repository.
  const isRepoListed = /\|[^|\n]{0,99}(?<![\w-])(?:xargs|parallel)\s/i.test(command) && LISTS_REPOS.test(command)

  for (const args of ghCalls.map(words => (isRepoListed && /^api$/i.test(words.find(word => !isFlag(word)) ?? '') ? words.map(word => (word === DYNAMIC ? 'repos/{}' : word)) : words))) {
    const at = args.findIndex(word => !isFlag(word))
    const expansion = ghAliases.get((args[at] ?? '').toLowerCase())
    const why = ghRefusal(expansion === undefined ? args : [...args.slice(0, at), ...aliasWords(expansion), ...args.slice(at + 1)], isRefMoved)

    if (why !== undefined) {
      return ['gh-destructive', why]
    }
  }

  if (calls(AS_OTHER_USER).some(args => args.some(word => RUNS_CLAUDE.test(word) || CLAUDE_PACKAGE.test(word)))) {
    return ['claude-no-hooks', `Claude Code run as another user (sudo -u, su -c, runuser, doas) loads that user's config, which turns on no guard, so every later command runs unchecked. Run it as yourself, ${USER}`]
  }

  const claudes = [
    ...invocations(command, CLAUDE, true),
    ...named(/claude/i),
    ...invocations(command, RUNNER, true).filter(args => args.some(word => CLAUDE_PACKAGE.test(word))),
    // pnpm exec claude, yarn claude, npm exec -- claude, bun x claude, pnpm -C app exec claude: read from the claude word on.
    ...invocations(command, RUNNER, true).flatMap(args => {
      const at = args.findIndex(word => CLAUDE.test(word))
      const before = args.slice(0, Math.max(at, 0))

      return at >= 0 && (before.every(isFlag) || before.some(word => /^(exec|x|dlx|run)$/.test(word))) ? [args.slice(at + 1)] : []
    }),
  ]
  const isHomeChanged = claudes.length > 0 && changesHome(command)

  for (const args of claudes) {
    const why = claudeRefusal(args)

    if (why !== undefined) {
      return ['claude-bypass', why]
    }

    const hooks = claudeHooksRefusal(args, command, isHomeChanged)

    if (hooks !== undefined) {
      return ['claude-no-hooks', hooks]
    }
  }

  return undefined
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell,
// and Cowork's mcp__workspace__bash is its Bash (Claude Code maps it with Bash on `command`).
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']

const PREVIEW_TOOLS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// What another MCP server's tool is handed to run, as cloud-guard and aws-guard read it: a command line under a command-like key (with the
// arguments beside it), a script, and SQL under a key or in a tool named for it.
// shortcut: lists of names, so a command under another key (text, code, input) passes; add the key when a server is seen to use it.
const COMMAND_KEY = /^(\w+_|cli|shell|bash)?(command|cmd|script)s?(_?(line|string))?$/i
const ARGS_KEY = /^(args|arguments|argv)$/i
const SQL_KEY = /^(\w+_)?(sql|statement)s?(_?(query|text|string))?$/i
const SQL_TOOL = /sql|postgres|maria|database|duckdb|snowflake|bigquery|redshift|clickhouse|oracle|migration|(^|_)(db|pg)(_|$)|(execute|run|write)_query/i
const textOf = (value: unknown): string => (Array.isArray(value) ? value.map(textOf).join(' ') : value === null || typeof value === 'object' || value === undefined ? '' : String(value))
const mcpRefusal = (tool: string, input: Record<string, unknown>): Refusal => {
  const commands = new Map<string, boolean>()
  const statements = new Set<string>()
  const walk = (node: unknown, depth: number) => {
    if (node === null || typeof node !== 'object' || depth > 8) {
      return
    }

    const entries = Array.isArray(node) ? [] : Object.entries(node).map(([key, value]) => [key.replace(/([a-z\d])([A-Z])/g, '$1_$2'), value] as const)
    const args = textOf(entries.find(([key]) => ARGS_KEY.test(key))?.[1])

    for (const [key, value] of entries) {
      if (COMMAND_KEY.test(key)) {
        // A list is one command's words, or commands in a row.
        for (const line of [`${textOf(value)} ${args}`.trim(), ...(Array.isArray(value) ? [value.map(textOf).join('\n')] : [])]) {
          commands.set(line, /script/i.test(key))
        }
      } else if (SQL_KEY.test(key) || (/^quer(y|ies)$/i.test(key) && SQL_TOOL.test(tool) && !/(^|_)docs?(_|$)/i.test(tool))) {
        for (const text of Array.isArray(value) ? value : [value]) {
          statements.add(textOf(text))
        }
      }
    }

    Object.values(node).forEach(value => walk(value, depth + 1))
  }

  walk(input, 0)

  if (commands.size > 200) {
    return ['unreadable', `the tool's input holds more command lines than the guard reads. Split it up, ${USER}`]
  }

  for (const [command, isScript] of commands) {
    const line = commandOf({ command, cwd: input.cwd })
    // A script may be in another language, which reads as no shell line.
    const why = isScript ? innerRefusal(line) : refusal(line)

    if (why !== undefined) {
      return why
    }
  }

  const what = [...statements].flatMap(text => [withoutCommentsAndStrings(text), withoutAnyComments(text)]).map(sqlRefusal).find(why => why !== undefined)

  return what === undefined ? undefined : ['sql-destructive', `${what} sent to a database destroys data for good. Use a WHERE that names the rows, or a migration the user reviews, ${USER}`]
}

// A history file written with a file tool loses what a shell's > onto it does. Windows reads HEAD. and HEAD::$DATA as HEAD, and GIT~1 and
// PACKED~1 as .git and packed-refs.
const FILE_TOOLS = ['Write', 'Edit', 'MultiEdit', 'NotebookEdit']
const asWindowsReads = (path: string) =>
  path
    .replace(/(?<=[^\\/:]{2}):[^\\/]*/g, '')
    .replace(/(?<=[^\\/. ])[. ]+(?=[\\/]|$)/g, '')
    .replace(/(^|[\\/])git~\d+(?=[\\/])/gi, '$1.git')
    .replace(/(?<=[\\/])worktr~\d+(?=[\\/])/gi, 'worktrees')
    .replace(/(?<=[\\/])packed~\d+$/i, 'packed-refs')
const writtenHistory = (paths: Args) => paths.find(path => isGitHistory(path) || isGitHistory(asWindowsReads(path)))
// A path on another machine's share or a device (\\host\x, \\?\UNC\host\x), on Windows: looking one up signs the user in to that host
// before anybody approved the call, and can take longer than the hook has. \\?\C:\x is a file of this machine.
const hostOf = (path: string) => (/^[\\/]{2}[?.][\\/]+[a-z]:/i.test(path) ? undefined : (/^(?:[\\/]{2,}([^\\/]*)|[\\/]\?\?)/.exec(path)?.[1] ?? (/^[\\/]\?\?/.test(path) ? '?' : undefined))?.toLowerCase())
const isElsewhere = (path: string, cwd: string) => {
  const host = /^\/(?!\/)/.test(cwd) ? undefined : hostOf(path)

  return host !== undefined && (/^[?.]?$/.test(host) || host !== hostOf(cwd))
}
const FILE_WRITE_RULE = 'git-history'
const fileWriteWhy = (path: string) => historyRefusal(path, 'writing')
// Another server's tool that writes, moves or deletes the path it is handed; one that reads (read_file, get_file_contents) runs.
const WRITES_PATH = /(?:^|[_-])(?:(?:over)?write|edit|create|move|rename|copy|delete|remove|append|insert|replace|truncate|save|put|update|patch|unlink|upload|download|modify|apply|set(?![a-z]))/i
const PATH_KEY = /^(?:\w+_)?(?:path|file|file_?name|filepath|uri|source|destination|dest|src|target|from|to)s?$/i
// fileWrite is file_Write.
const snaked = (name: string) => name.replace(/([a-z\d])([A-Z])/g, '$1_$2')
const pathsIn = (input: unknown, depth = 0): string[] =>
  input === null || typeof input !== 'object' || depth > 8
    ? []
    : Object.entries(input).flatMap(([key, value]) =>
        PATH_KEY.test(snaked(key)) && (typeof value === 'string' || Array.isArray(value)) ? [value].flat().flatMap(one => (typeof one === 'string' ? [one.replace(/^file:\/\//i, '')] : pathsIn(one, depth + 1))) : pathsIn(value, depth + 1),
      )

export const register: Register = on => {
  on('tool.call', { tool: FILE_TOOLS }, async ($, e, next) => {
    const input = e as { file_path?: unknown; notebook_path?: unknown }
    const path = String(input.file_path ?? input.notebook_path ?? '')
    let found = writtenHistory([path])
    const cwd = await $.session.cwd().catch(() => '')

    // Where a link leads: the file's own, or that of the nearest folder above it that is there. None that can be looked up: judged by
    // its name. shortcut: 12 folders up.
    for (let at = path.length, i = 0; found === undefined && !isElsewhere(path, cwd) && at >= 0 && i < 12; i++) {
      const real = (await $.fs.stat(path.slice(0, at) || '.', { resolve: true }).catch(() => undefined))?.realPath

      if (real !== undefined) {
        found = writtenHistory([`${real}/${path.slice(at)}`.replace(/[\\/]+$/, '')])
        break
      }

      at = at === 0 ? -1 : Math.max(path.slice(0, at).search(/[\\/]+[^\\/]*$/), 0)
    }

    if (found === undefined) {
      return next(e)
    }

    const out = await settle($, { tool: e.tool, rule: FILE_WRITE_RULE, decision: 'deny', reason: fileWriteWhy(path), input: path })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    const input = e as { command?: unknown; cwd?: unknown; tab_id?: unknown }
    const command = String(input.command ?? '')
    setProject(await $.session.cwd().catch(() => ''))

    // run_in_terminal's cwd is read as a cd before the command; a reused tab (tab_id) runs in a folder nobody can see, so a
    // whole-folder delete there is read with no cd at all.
    const text = inUnknownFolder(input) ? command : commandOf({ ...input, command })
    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const [rule, why] = (isPlainRead(e.tool, command) ? undefined : (refusal(text) ?? refusal(insideOf(text) ?? ''))) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: why === '' ? 'allow' : 'deny', reason: why === '' ? '' : `${why}${outsideSandbox(e)}`, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: String((e as { command?: unknown }).command ?? '') })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })
  // The browser pane's preview_start runs the named .claude/launch.json configuration as a command: it is read as one. A url
  // alone runs nothing; a configuration that cannot be read is denied (launchCommandOf throws).
  // A cloud session linked to this machine calls it as mcp__remote-devices__Claude_Browser__preview_start.
  on('tool.call', { tool: PREVIEW_TOOLS }, async ($, e, next) => {
    const input = e as { name?: unknown; url?: unknown }
    const launchJson =
      input.name === undefined || input.name === null ? undefined : await $.fs.read(`${await $.session.cwd()}/.claude/launch.json`).then(String, () => undefined)
    let command = ''
    let why: Refusal

    setProject(await $.session.cwd().catch(() => ''))

    try {
      command = launchCommandOf(input, launchJson)
      why = command === '' ? undefined : refusal(command)
    } catch (error) {
      why = ['unreadable-launch', `${(error as Error).message}, so what preview_start would run cannot be checked. Fix .claude/launch.json, ${'or give the user the exact command to run themselves with the `!` prefix.'}`]
    }

    const [rule, reason] = why ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: String((e as { name?: unknown }).name ?? '') })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // Any other MCP server's tool handed a command line or SQL.
  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }

    if (!tool.startsWith('mcp__') || SHELL_TOOLS.includes(tool) || PREVIEW_TOOLS.includes(tool)) {
      return next(e)
    }

    setProject(await $.session.cwd().catch(() => ''))

    const written = WRITES_PATH.test(snaked(tool.slice(tool.lastIndexOf('__') + 2))) ? writtenHistory(pathsIn(input)) : undefined
    const [rule, why] = written !== undefined ? [FILE_WRITE_RULE, fileWriteWhy(written)] : (mcpRefusal(tool, input) ?? ['allow', ''])

    if (why === '') {
      return next(e)
    }

    const out = await settle($, { tool, rule, decision: 'deny', reason: why, input: JSON.stringify(input) })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })
}
