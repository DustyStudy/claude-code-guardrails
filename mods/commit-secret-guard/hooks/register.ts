import type { EngineInterface as Engine, Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { outsideSandbox, settle } from './policy'
import { secretsIn } from './secrets'
import { isPii, piiIn } from './pii'
import { commandOf, DYNAMIC, inUnknownFolder, invocations, launchCommandOf, namedByShell, Unreadable } from './shell'
import { filledXargs } from './xargs'

// Every tool that hands a command line to a shell.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash', 'mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// The built-in browser's preview_start runs the command its .claude/launch.json configuration names; a url alone runs
// nothing. A configuration that cannot be read throws, and the guard denies.
const PREVIEWS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
// hub passes a command it does not know on to git (hub commit).
const GIT = /^(.*[\\/])?(git|hub)(\.exe)?$/i
// Git's own programs in its exec path, run by their dashed names (/usr/lib/git-core/git-commit).
const DASHED = ['commit', 'commit-tree', 'am', 'merge', 'rebase', 'cherry-pick', 'revert', 'add', 'stage', 'update-index', 'fast-import', 'tag', 'notes', 'mktag'].map(name => [name, new RegExp(String.raw`^(.*[\\/])?git-${name}(\.exe)?$`, 'i')] as const)
// env -C dir, sudo -D dir and wsl --cd dir run the command in another folder, as a cd does.
const CHDIR = /^(.*[\\/])?(env|sudo|wsl)(\.exe)?$/i
// Their options that take the next word as a value, alone or ending a cluster (-iC dir): the word after is not the program.
const CHDIR_VALUED = /^-[A-Za-z0]*[CDSaughpRTUrtd]$|^--(cd|distribution|chdir|unset|argv0|split-string|user|group|host|prompt|chroot|role|type|other-user|close-from|command-timeout)$/
// Programs that start the command in the folder their own option names: -WorkingDirectory dir, -wd dir, cmd's start /D dir.
const LAUNCHER = /^(.*[\\/])?(start-process|saps|start|start-job|sajb|pwsh|powershell)(\.exe)?$/i
// Other wrappers that start the command in a folder: their short option for it, beside the long ones.
const FOLDER_RUNNERS: readonly (readonly [RegExp, string])[] = [
  [/^(.*[\\/])?(poetry|mise|rtx)(\.exe)?$/i, '-C'],
  [/^(.*[\\/])?(run0|srun|sbatch)$/i, '-D'],
  [/^(.*[\\/])?(nsenter|unshare|pueue)(\.exe)?$/i, '-w'],
  [/^(.*[\\/])?(start-stop-daemon|wt|kitty)(\.exe)?$/i, '-d'],
  [/^(.*[\\/])?tmux$/i, '-c'],
  [/^(.*[\\/])?(uvx?|systemd-run|conda|mamba|micromamba|bwrap|parallel|sem|watchexec|konsole|gnome-terminal|alacritty|wezterm)(\.exe)?$/i, ''],
]
// A git, hub or dashed git program named in a wrapper's words, or in a command line that is one of them.
const RUNS_GIT = /(?<![\w.-])(?:git|hub)(?:\.exe)?(?![\w.-])|(?<![\w.-])git-(?:commit|am|merge|rebase|cherry-pick|revert)(?![\w-])/i
const FOLDER_OPTIONS = ['--directory', '--working-directory', '--workdir', '--chdir', '--cwd', '--wd', '--cd', '--startingdirectory']
// Package managers that run a program (pnpm exec git, bundle exec git, bun x git), and their options that name its folder.
const PACKAGE_RUNNER = /^(.*[\\/])?(npm|pnpm|yarn|bun|bundler?|corepack)(\.exe|\.cmd)?$/i
const PACKAGE_DIR = /^(?:-C|--(?:dir|cwd|prefix))(?:=([\s\S]*))?$/
// Programs that commit through git under names of their own: commitizen, Graphite and Jujutsu.
const COMMITIZEN = /^(.*[\\/])?(cz|git-cz|commitizen|czg)(\.exe|\.cmd|\.js)?$/i
const PYTHON = /^(.*[\\/])?(python[\d.]*|py|pypy[\d.]*)(\.exe)?$/i
const NODE = /^(.*[\\/])?(node|nodejs|bun)(\.exe)?$/i
const GRAPHITE = /^(.*[\\/])?gt(\.exe|\.cmd)?$/i
const JUJUTSU = /^(.*[\\/])?jj(\.exe)?$/i
// Programs whose command runs on another machine or in a container; wsl shares the drives of this one.
const REMOTE = /^(.*[\\/])?(ssh|sshpass|autossh|mosh|plink|vagrant|distrobox(-enter)?|toolbox|multipass|limactl|lima|docker|podman|nerdctl|kubectl|oc|docker-compose|podman-compose|apptainer|singularity)(\.exe)?$/i
const WSL = /^(.*[\\/])?wsl(\.exe)?$/i
// cd and PowerShell's Set-Location, by each name it has.
const CD = /^(.*[\\/])?(cd|pushd|chdir|set-location|sl|push-location)(\.exe)?$/i
// Git's own commands: git never lets an alias hide one, so these need no alias lookup.
const BUILTIN = new Set(
  `add am annotate apply archive bisect blame branch bundle cat-file check-ignore checkout cherry clean clone config count-objects
  describe diff difftool fast-export fast-import fetch for-each-ref format-patch fsck gc grep help init log ls-files ls-remote ls-tree maintenance
  mergetool mktag mv notes pull push range-diff reflog remote repack replace reset restore rev-list rev-parse rm shortlog show show-ref
  sparse-checkout stash status submodule switch tag version worktree commit-tree write-tree read-tree stage update-index`.split(/\s+/),
)
// Commands that make a commit from the index when they go on after a stop.
const CONTINUES = /^(merge|cherry-pick|revert|rebase|am)$/
// Global options that take the next word as their value.
const GLOBAL_VALUED = /^(-C|-c|--git-dir|--work-tree|--namespace|--config-env|--exec-path|--super-prefix|--attr-source)$/
// git commit's options that take the next word as their value, and its short ones that end a cluster with a value.
const COMMIT_VALUED = /^--(message|file|reuse-message|reedit-message|fixup|squash|author|date|template|cleanup|trailer)$/
const SHORT_VALUED = 'mFcCtSu'
// git init's options that take the next word as their value.
const INIT_VALUED = /^(-q?b|--(initial-branch|template|separate-git-dir|object-format|ref-format))$/
// git takes a long option by any unique prefix: --continue down to --con, --force down to --f.
const abbreviates = (word: string, option: string, least: number) => word.length >= least && option.startsWith(word)
// A file the shell hands a command as its stdin (< x, < "my x"); a here-string or process substitution is none.
const redirectedIn = (command: string) =>
  [...command.matchAll(/(?<!<)<\s*(?:"([^"]+)"|'([^']+)'|([^\s<>|;&()"']+))/g)].map(([, double, single, bare]) => double ?? single ?? bare ?? '')

// A command as pipelines, each its stages: as written, and with what is quoted blanked and comments left out.
type Stage = { raw: string; shown: string }
const pipelinesOf = (command: string): Stage[][] => {
  const shown = command.replace(/\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"|'[^']*'|(?<![^\s;|&(])#[^\n]*/g, part => (part.startsWith('#') ? ' ' : '_').repeat(part.length))
  const cut = (from: number, to: number, at: RegExp) => {
    const ends = [...shown.slice(from, to).matchAll(at)].map(({ index, 0: found }) => [from + index, from + index + found.length] as const)

    return [...ends, [to, to] as const].map(([end], i) => [ends[i - 1]?.[1] ?? from, end] as const)
  }

  return cut(0, shown.length, /[;\n]|&&|\|\||(?<![<>|])&(?!>)/g).map(([from, to]) => cut(from, to, /\|&?/g).map(([start, end]) => ({ raw: command.slice(start, end), shown: shown.slice(start, end) })))
}
// The files git fast-import or mktag reads its stdin from, each call judged by its own statement: a file redirected into it, nothing for
// a here-document (it is in the command) and for what git fast-export prints (it is in a repo already). undefined for any other stream.
const streamsOf = (command: string, name: string): string[] | undefined => {
  const isNamed = new RegExp(String.raw`(?<![\w-])(?:git-)?${name}(?![\w-])`)
  const judge = ({ raw, shown }: Stage, i: number, stages: Stage[]): string[] | undefined => {
    const files = [...shown.matchAll(/(?<!<)<(?![<(&])/g)].map(({ index }) => /^<\s*(?:"([^"]+)"|'([^']+)'|([^\s<>|;&()"']+))/.exec(raw.slice(index, index + 1000))?.slice(1).find(Boolean) ?? '')

    if (/(?<!\S)(?:-h|--help)(?!\S)/.test(shown)) {
      return []
    }
    // Descriptors that are copied, and process substitutions, may be fed by anything.
    if (/<&|[<>]\(/.test(shown)) {
      return undefined
    }
    if (files.length > 0) {
      return files.some(file => file === '' || /^(?:-$|\/dev\/|\/proc\/)/.test(file)) ? undefined : files
    }
    if (/<</.test(shown)) {
      return /<<-?\s*["']/.test(raw) && !/<<</.test(raw) ? [] : /\$\(|\x60/.test(command) ? undefined : []
    }

    return i === 1 && !/[(){}]/.test(stages[0]?.shown ?? '') && readGit(invocations(stages[0]?.raw ?? '', GIT, true)[0] ?? []).command === 'fast-export' ? [] : undefined
  }
  const read = (text: string) => pipelinesOf(text).flatMap(stages => stages.flatMap((stage, i) => (isNamed.test(stage.shown) ? [judge(stage, i, stages)] : [])))
  const own = read(command)
  const bare = command.replace(/["'\\]/g, '')
  // A call written in quotes (bash -c "...", git 'fast-import') is judged too, with the quotes taken out.
  const all = (bare.match(new RegExp(isNamed, 'g'))?.length ?? 0) > own.length ? [...own, ...read(bare)] : own

  return all.length === 0 || all.includes(undefined) ? undefined : all.flatMap(files => files ?? [])
}
// A tag's or note's text that git log prints, piped into it or handed as <(git log -3), is in the repo already.
const LOG_WORDS = String.raw`git\s+(?:log|shortlog)(?:\s+(?:[\w./@=:^~,%-]+|"[\w ./@=:^~,%-]*"))*`
const LOG_PIPE = new RegExp(String.raw`^\s*${LOG_WORDS}\s*$`)
const LOG_HANDED = new RegExp(String.raw`(?:-F|--file)[\s=]\s*<\(\s*${LOG_WORDS}\s*\)`)
const isFromLog = (command: string) => {
  const tags = pipelinesOf(command).filter(stages => stages.some(({ shown }) => /(?<![\w-])(?:tag|notes)(?![\w-])/.test(shown)))

  return (
    command.length < 2000 &&
    tags.length > 0 &&
    tags.every(stages => (stages.length === 1 && LOG_HANDED.test(stages[0]?.raw ?? '')) || (stages.length === 2 && LOG_PIPE.test(stages[0]?.raw ?? '') && !/[<>]/.test(stages[1]?.shown ?? '')))
  )
}

// Bounds: past them the commit is denied, as a hook that runs out of time would let it through.
const MOST_REPOS = 16
const MOST_INITS = 4
const MOST_FILES = 1_000
const MOST_BYTES = 4 * 1024 * 1024
const GIT_MS = 15_000
// No fetch of an object a partial clone lacks: it runs the upload-pack program the repo's config names.
const GIT_RUN = { timeoutMs: GIT_MS, env: { GIT_NO_LAZY_FETCH: '1' } }
// Git with the repo's own programs off: fsmonitor, hooks and diff drivers run code, and color or quoting would hide a name.
const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-c', 'core.quotepath=false', '-c', 'color.ui=false']
// --text: a -diff or binary attribute would show a text file as "Binary files differ" (PR review). --no-relative: with
// diff.relative and a subfolder the diff shows only that folder, while the commit takes the whole index. --ignore-submodules:
// a submodule's work tree is not committed, and reading it runs its own config's filters. --submodule: with diff.submodule=diff
// a git in the submodule runs the diff programs that its config names.
const DIFF = ['--text', '--no-relative', '--ignore-submodules=dirty', '--submodule=short', '--no-color', '--no-ext-diff', '--no-textconv', '--unified=0', '--src-prefix=a/', '--dst-prefix=b/']

const unread = (word: string) => word === DYNAMIC || word.includes('\0')
// A word the shell (or cmd) fills in or expands: a variable or a glob, which the parser leaves as written.
const filled = (word: string) => unread(word) || /[$`%*?[]/.test(word)
// A path only the shell or find knows ($f, ~/x, {}), which git would take as a file's literal name. A glob is one to git too.
const filledPath = (word: string) => unread(word) || /[$`%]|^~|\{\}/.test(word)
// Variables that move git to another repo or index: the check would read the wrong one.
// Set as VAR=x, $env:VAR = x, Env:VAR, by export, declare and the like, or by .NET's SetEnvironmentVariable; only named in a
// message is no setting.
const MOVED = String.raw`GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|NAMESPACE|CEILING_DIRECTORIES)\b`
const MOVES_GIT = new RegExp(String.raw`\b${MOVED}\s*\+?=|Env:\\?${MOVED}|\b(?:export|declare|typeset|readonly|printf\s+-v)\b[^;&|\n]*\b${MOVED}|\bSetEnvironmentVariable\b[^;&|\n]{0,80}?\b${MOVED}`, 'i')

// What a commit will hold, beyond the index: the tracked files' changes (-a, paths) over these pathspecs ('all' for every one),
// and the files read whole: a message file (-F) and the patches git am commits.
type Scope = { tracked?: string[] | 'all'; untracked?: string[] | 'all'; ignored?: boolean; isUnhidden?: boolean; read?: string[] }

// An add that may run without the user's own excludes file (-c core.excludesFile=, GIT_CONFIG_GLOBAL): what only that file hides
// is listed too.
const unhidden = (scope: Scope) => (scope.isUnhidden ? ['-c', 'core.excludesFile=/dev/null'] : [])

// A UTF-16 file (Windows PowerShell 5.1's > and Out-File) read as UTF-8 has a NUL beside each character: read without them, and
// as it is too: in a zero-padded binary the NULs part the fields, and without them a key is glued to its neighbours. In any other
// file, the lines PowerShell's >> appended that way are read beside it.
const WIDE = /(?:[\t\n\r\x20-\x7e]\0){8,}[\x20-\x7e]?/g
const asText = (text: string) => {
  const wide = (text.slice(0, 4096).match(/\0/g)?.length ?? 0) * 3 >= Math.min(text.length, 4096) ? text : (text.match(WIDE) ?? []).join('\n')

  return wide === '' ? text : `${wide.replace(/\0/g, '')}\0${text}`
}

// A folder as git and this guard's own reads take it: ~ is home, and on a Windows host Git Bash's /c/x (Cygwin's /cygdrive/c,
// WSL's /mnt/c) is C:/x and its /tmp the TEMP folder. PowerShell's own /c/x is a folder on the drive it is in.
// A folder on a share is never opened: it is noted in `shares`, which denies the commit, and read as one that is not there.
type Place = ((dir: string) => string) & { shares: string[] }
const NO_FOLDER = '/dev/null/share'
async function placesOf($: Engine, tool: string, command: string): Promise<Place> {
  const isShare = await sharesOf($)
  const shares: string[] = []
  const home = (await $.env.get('USERPROFILE').catch(() => undefined)) ?? (await $.env.get('HOME').catch(() => undefined)) ?? '~'
  const isGitBash = /^([A-Za-z]:|\\\\)/.test(await $.session.cwd()) && (tool !== 'PowerShell' || /\b(?:(?:ba)?sh|wsl)\b/i.test(command))
  const temp = (isGitBash && (await $.env.get('TEMP').catch(() => undefined))) || '/tmp'

  const placed = (dir: string) => {
    if (isShare(dir)) {
      shares.push(dir)

      return NO_FOLDER
    }

    const place = dir.replace(/^~(?=$|[\\/])/, () => home)

    return isGitBash ? place.replace(/^\/(?:(?:mnt|cygdrive)\/)?([a-z])(?:\/|$)/i, (_, drive: string) => `${drive.toUpperCase()}:/`).replace(/^\/tmp(?=\/|$)/, () => temp) : place
  }

  return Object.assign(placed, { shares })
}

// Whether a path is on another machine's share (\\host\x, //host/x) on a Windows host: opening one, before anybody approved the
// command, hands that host the user's network login. WSL's own shares and the server the session's folder is on are none.
async function sharesOf($: Engine) {
  const hostOf = (path: string) => /^[\\/]{2}(?:[?.][\\/]unc[\\/])?([^\\/]+)/i.exec(path)?.[1]?.toLowerCase()
  const cwd = await $.session.cwd()
  const known = ['wsl$', 'wsl.localhost', hostOf(cwd)]

  return (path: string) => {
    // \\?\C:\x is a folder of this machine.
    const host = /^([A-Za-z]:|[\\/]{2})/.test(cwd) && !/^[\\/]{2}[?.][\\/][a-z]:/i.test(path) ? hostOf(path) : undefined

    return host !== undefined && !known.includes(host)
  }
}

const widen = (now: string[] | 'all' | undefined, more: string[]): string[] | 'all' =>
  now === 'all' || more.length === 0 ? 'all' : [...(now ?? []), ...more]

type GitCall = { globals: string[]; aliases: Map<string, string>; isUnread: boolean; isDirUnread: boolean; isTreeUnread?: boolean; isAtTop?: boolean; isUnhidden?: boolean; isCorrected?: boolean; command?: string; rest: string[] }

// A git call read: its global options to replay (-C, --git-dir, --work-tree, inline aliases) and its command.
const readGit = (args: string[]): GitCall => {
  const call: GitCall = { globals: [], aliases: new Map(), isUnread: false, isDirUnread: false, rest: [] }

  for (let i = 0; i < args.length; i++) {
    const word = args[i] ?? ''

    if (unread(word)) {
      return { ...call, isUnread: true }
    }

    // --opt=value, and -C with its folder glued on (-C/other), which this guard takes as git might.
    const [, option = word, attached] = /^(--[\w-]+)=([\s\S]*)$/.exec(word) ?? /^(-C)([\s\S]+)$/.exec(word) ?? []
    const value = attached ?? (GLOBAL_VALUED.test(option) ? args[++i] : undefined)
    const isDir = option === '-C' || option === '--git-dir' || option === '--work-tree'

    if (isDir) {
      // A folder the shell fills in: the command is still read, and a commit there is denied.
      const isFilled = filled(value ?? '') || (value ?? '').includes('{}')
      isFilled ? (call.isDirUnread = true) : call.globals.push(option, value ?? '')
      call.isTreeUnread ||= isFilled && option === '--work-tree'
    } else if (value !== undefined && unread(value)) {
      return { ...call, isUnread: true }
    } else if (option === '-c' || option === '--config-env') {
      call.isUnhidden ||= /^(?:core\.excludesfile|include(?:if)?\.)/i.test(value ?? '')
      call.isCorrected ||= /^help\.autocorrect/i.test(value ?? '')
      const [, name, expansion] = /^alias\.([^=]+)=([\s\S]*)$/i.exec(value ?? '') ?? []
      name === undefined || option !== '-c' || call.aliases.set(name.toLowerCase(), expansion ?? '')
    } else if (!word.startsWith('-')) {
      // A command the shell fills in (git $C) may be commit.
      return filled(word) ? { ...call, isUnread: true } : { ...call, command: word, rest: args.slice(i + 1) }
    }
  }

  return call
}

// What git commit's arguments add to the index: -a every tracked change, paths (and -i, -o) theirs.
const commitScope = (rest: string[]): Scope => {
  const paths: string[] = []
  // -F x, --file=x and any prefix git takes (--fil x); in a cluster (-aF x, -sFx) the first letter that takes a value decides.
  const read = rest.flatMap((word, i) => {
    const long = /^--fil(?:e)?(?:=([\s\S]*))?$/.exec(word)
    const at = /^-[^-]/.test(word) ? [...word.slice(1)].findIndex(letter => SHORT_VALUED.includes(letter)) + 1 : 0

    return long ? [long[1] ?? rest[i + 1] ?? ''] : at > 0 && word[at] === 'F' ? [word.slice(at + 1) || (rest[i + 1] ?? '')] : []
  })
  let isAll = false
  // --interactive can stage new files too.
  let isInteractive = false

  for (let i = 0; i < rest.length; i++) {
    const word = rest[i] ?? ''

    if (unread(word)) {
      // The shell can add -a or a path here.
      return { tracked: 'all', read }
    }

    if (word === '--') {
      paths.push(...rest.slice(i + 1))
      break
    }

    // git takes a long option by any unique prefix (--pathspec-f).
    if (word === '--all' || /^--[^=]*[$`%]/.test(word) || word.startsWith('--pathspec') || abbreviates(word, '--patch', 6)) {
      isAll = true
    } else if (abbreviates(word, '--interactive', 5)) {
      isAll = isInteractive = true
    } else if (COMMIT_VALUED.test(word)) {
      i++
    } else if (/^-[^-]/.test(word)) {
      for (const letter of word.slice(1)) {
        // -p stages hunks of the tracked files, its answers piped in. A letter the shell fills in (-$F) may be either.
        if (/[ap$`%]/.test(letter)) {
          isAll = true
        }

        if (SHORT_VALUED.includes(letter)) {
          // -m, -F, -c, -C, -t take the rest of the word or the next one; -S and -u only an attached value.
          if (word.endsWith(letter) && 'mFcCt'.includes(letter)) {
            i++
          }
          break
        }
      }
    } else if (!word.startsWith('-')) {
      paths.push(word)
    }
  }

  isAll ||= paths.some(filledPath)

  return { ...(isAll ? { tracked: 'all' } : paths.length > 0 ? { tracked: paths } : {}), ...(isInteractive && { untracked: 'all' }), read }
}

// A pathspec that is not one to leave out (:!dist, :(exclude)dist).
const isKept = (spec: string) => !/^:(?:[!^]|\([^)]*exclude)/.test(spec)
// Named paths, read from a folder that may not be the one they were written for: that folder's own files count too.
const andFolder = (list: string[] | 'all' | undefined) => (Array.isArray(list) ? ['.', ...list.filter(isKept)] : list)

// What git add will stage: its pathspecs, tracked and untracked; -u only tracked; -f ignored files too.
const addScope = (rest: string[]): Scope => {
  const paths = rest.filter(word => !word.startsWith('-') || unread(word))
  // --pathspec-from-file names its paths in a file, which git reads later.
  const isUnread = paths.some(filledPath) || rest.some(word => word.startsWith('--paths'))
  const isWide = paths.includes('.') || rest.some(word => /^(-A|--all)$/.test(word))
  // With no path, or only ones to leave out (:!dist), git stages from the top of the repo, not only the folder it runs in.
  const kept = paths.filter(isKept)
  // git add -p and -e offer tracked files only.
  const isPatch =
    paths.length === 0 &&
    rest.some(word => /^-[^-]*[pe]/.test(word) || abbreviates(word, '--patch', 6) || abbreviates(word, '--edit', 3)) &&
    !rest.some(word => /^-[^-]*A|^--(?:al|no-ig)/.test(word))
  const added = isUnread || (isWide && kept.length === 0) ? [] : isWide ? ['.', ...kept] : isPatch ? ['.'] : kept.length === 0 ? [':/', ...paths] : paths

  return {
    tracked: widen(undefined, isUnread || isWide ? [] : paths),
    ...(rest.some(word => /^(-u|--update)$/.test(word)) ? {} : { untracked: widen(undefined, added) }),
    ignored: rest.some(word => word === '-f' || abbreviates(word, '--force', 3) || (/^-[^-]/.test(word) && word.includes('f'))),
  }
}

// What git update-index stages: the tracked files it names (--chmod too), or those that a list or --again does. After an option
// that only marks a path, it stages none. undefined when it stages nothing.
const indexScope = (rest: string[]): Scope | undefined => {
  const mark = rest.findIndex(word => /^--(?:(?:no-)?(?:assume-unchanged|skip-worktree|fsmonitor-valid)|force-remove)$/.test(word))
  const own = mark < 0 ? rest : rest.slice(0, mark)
  const paths = own.filter(word => !word.startsWith('-'))
  const isAll = own.some(word => unread(word) || word === '-g' || abbreviates(word, '--again', 4) || abbreviates(word, '--stdin', 4)) || paths.some(filledPath)

  return isAll ? { tracked: 'all' } : paths.length > 0 ? { tracked: paths } : undefined
}

// The paths of two calls: one that the first leaves out, the second may take.
const both = (a: Scope['tracked'], b: Scope['tracked']): Scope['tracked'] =>
  a === undefined || b === undefined ? (a ?? b) : a === 'all' || b === 'all' ? 'all' : [...a, ...b].filter(isKept)

const merge = (a: Scope, b: Scope): Scope => ({
  tracked: both(a.tracked, b.tracked),
  untracked: both(a.untracked, b.untracked),
  ignored: Boolean(a.ignored || b.ignored),
  read: [...(a.read ?? []), ...(b.read ?? [])],
})

type Found = { file: string; names: string[]; note?: string }

// Secrets and personal data (an SSN, a card number): a commit carries both to everyone who can read the repo, for good.
const sensitiveIn = (text: string) => [...secretsIn(text), ...piiIn(text)]
// What to do instead, by what was found: a secret is rotated, personal data is replaced. No allow switch: the session could
// set it too. A fixture uses a value no person has, and a person who means to commit one does it from their own terminal.
const SECRET_FIX = 'Remove it from the content and read it from a secret store or the environment instead. If the value was ever pushed, rotate it.'
const PII_FIX =
  'Remove it, or for a test fixture use a value no person has: a published test card number (4111 1111 1111 1111, 4242 4242 4242 4242) ' +
  'or an SSN that cannot be issued (area 000, 666 or 900-999). If it was ever pushed, tell whoever owns the data.'
// The command as the decision log may hold it: not at all when it holds personal data, or when reading it failed (bypass
// review: the guard-failed path logged it raw).
const loggable = (command: string) => {
  try {
    return piiIn(command).length > 0 ? '[a command that holds personal data]' : command
  } catch {
    return '[a command that could not be checked for personal data]'
  }
}
const whatIn = (names: string[]) => (names.every(isPii) ? ['personal data', PII_FIX] : ['a secret', SECRET_FIX])

// The added lines of a diff, per file: only what the commit adds is read, so a secret committed before is not told again.
const addedLines = (diff: string): Found[] => {
  const found: Found[] = []
  let file = ''
  let lines: string[] = []
  let isHeader = false
  const flush = () => {
    const names = lines.length > 0 ? sensitiveIn(asText(lines.join('\n'))) : []
    names.length > 0 && found.push({ file, names })
    lines = []
  }

  for (const line of diff.split('\n')) {
    if (line.startsWith('diff --git ') || line.startsWith('diff --cc ')) {
      flush()
      isHeader = true
    } else if (isHeader && line.startsWith('+++ ')) {
      file = line.slice(4).replace(/\t.*$/, '').replace(/^"|"$/g, '').replace(/^b\//, '')
    } else if (line.startsWith('@@')) {
      isHeader = false
    } else if (!isHeader && line.startsWith('+')) {
      lines.push(line.slice(1))
    }
  }

  flush()

  return found
}

class Refusal extends Error {}
const ON_SHARE = "it names a path on a network share, which this guard does not open, as that hands the user's login to its server. Use a path on this machine"

// git run in one folder, reached by `target` (git's -C chain and the call's own --git-dir and --work-tree).
const gitIn = ($: Engine, target: string[]) => async (...args: string[]) => {
  const ran = await $.process.run(['git', ...target, ...SAFE, ...args], GIT_RUN).catch(() => {
    throw new Refusal(`git ${args[0]} did not finish, or printed over 4 MB, in ${folderOf(target)}`)
  })

  if (ran.isStdoutTruncated) {
    throw new Refusal(`what the commit holds in ${target.at(-1)} is over 4 MB, more than this guard reads. Commit it in smaller pieces`)
  }

  return ran
}

// git's options that turn off the clean filters the repo's own config names, which a diff of the work tree would run before
// anybody approved the command. The user's own (git lfs) stay on, as do git-lfs and git-crypt in the repo's: without them a file
// that is committed encrypted or as a pointer would be read as it is on disk.
// shortcut: git before 2.26 has no --show-scope, and there the filters run; read .git/config if one that old must be covered.
const KNOWN_FILTER = /^"?git-(?:lfs|crypt)"? (?:clean|filter-process)[\w .%"=-]*$/
async function filtersOff(git: ReturnType<typeof gitIn>): Promise<string[]> {
  const listed = (await git('config', '--show-scope', '-z', '--get-regexp', '^(filter\\..*\\.(clean|process)|lfs\\.extension\\..*)$')).stdout.split('\0')
  const isUsers = (i: number) => /^(?:system|global)$/.test(listed[i - 1] ?? '')
  // git-lfs runs the extensions the repo's config names, whoever set git-lfs up: with one, its filter is off too.
  const isExtended = listed.some((entry, i) => i % 2 === 1 && !isUsers(i) && /^lfs\./i.test(entry))
  const names = listed.flatMap((entry, i) => {
    const [key = '', ...value] = entry.split('\n')
    const isOff = isExtended && /git-lfs/i.test(entry) ? true : !isUsers(i) && !KNOWN_FILTER.test(value.join('\n'))

    return i % 2 === 1 && /^filter\./i.test(key) && isOff ? [key.replace(/\.\w+$/, '')] : []
  })

  if (names.some(name => name.includes('='))) {
    throw new Refusal("the repo's config names a clean filter this guard cannot turn off, as its name holds a =")
  }

  return [...new Set(names)].flatMap(name => ['-c', `${name}.clean=`, '-c', `${name}.process=`, '-c', `${name}.required=false`])
}

const FILTER_FIX = "It was read as it is on disk, as this guard does not run a clean filter that the repo's own config names. Run git add in a command of its own, then git commit: only what the filter leaves is read"

// The new files git add would stage, as git lists them (`listed`, a NUL after each name) from `folder`.
async function readNew($: Engine, git: ReturnType<typeof gitIn>, target: string[], folder: string, listed: string): Promise<Found[]> {
  const files = listed.split('\0').filter(Boolean)

  if (files.length > MOST_FILES) {
    throw new Refusal(`git add would stage ${files.length} new files in ${target.at(-1)}, more than this guard reads (${MOST_FILES}). Add them in smaller sets, or ignore what should not be committed`)
  }

  const found: Found[] = []
  let bytes = 0
  const unreadable = () => {
    throw new Refusal(`could not read a new file git add would stage in ${target.at(-1)}`)
  }

  for (const file of files) {
    const path = `${folder}/${file}`
    const stat = await $.fs.stat(path).catch(unreadable)

    // git add stages a symlink as its target path, which may itself be a secret (Codex review): git reads the link, not
    // what it leads to, so a FIFO or device behind it is never opened.
    if (stat.isLink) {
      const link = await git('diff', '--no-index', ...DIFF, '--', '/dev/null', path)

      if (link.exitCode !== 0 && link.exitCode !== 1) {
        throw new Refusal(`could not read a symlink git add would stage in ${target.at(-1)}`)
      }

      const names = sensitiveIn(link.stdout)
      names.length > 0 && found.push({ file, names })
      continue
    }

    // A FIFO, device or folder is not read: git add does not stage what it holds.
    if (stat.kind !== 'file') {
      continue
    }

    // The size before the read, in bytes, so one huge file is never loaded.
    bytes += stat.size

    if (bytes > MOST_BYTES) {
      throw new Refusal(`the new files git add would stage in ${target.at(-1)} are over 4 MB, more than this guard reads. Add them in smaller sets`)
    }

    const text = asText(await $.fs.read(path).then(String, unreadable))
    // A binary file is read as git diff --text reads a staged one, its NULs as line breaks (Codex review: a NUL hid a CSV).
    const names = sensitiveIn(text.replace(/\0/g, '\n'))
    names.length > 0 && found.push({ file, names })
  }

  return found
}

// A path that leads out of the repo from this folder was written for another one, or its git add fails.
const isOutside = (ran: { exitCode: number; stderr: string }) => ran.exitCode !== 0 && /outside (?:repository|the directory tree)/i.test(ran.stderr)

// One repo, reached by `target` (git's -C chain and the call's own --git-dir and --work-tree): what its commit would add. A
// folder where the command only adds counts when its repo is one the command commits in, which `seen` then holds.
async function scanRepo($: Engine, target: string[], scope: Scope, seen: Set<string>, isAddOnly = false): Promise<Found[]> {
  const git = gitIn($, target)
  // A path is read from the folder git runs in: another folder of the same repo holds other files under it.
  const isByFolder = Array.isArray(scope.tracked) || Array.isArray(scope.untracked)
  const askTop = () => git('rev-parse', '--show-toplevel', ...(isByFolder ? ['--show-prefix'] : []))
  // Asked beside the first question, as its answer is needed in nearly every repo.
  const asked = isAddOnly ? undefined : askTop()
  asked?.catch(() => undefined)
  const where = await git('rev-parse', '--absolute-git-dir')

  // Not a repo, or a folder that does not exist (yet): nothing there is staged.
  if (where.exitCode !== 0) {
    if (/not a git repository|cannot change to|no such file or directory/i.test(where.stderr)) {
      return []
    }

    // git's own message is left out: it may quote a path or value from the repo.
    throw new Refusal(`git rev-parse failed in ${target.at(-1)} (exit ${where.exitCode})`)
  }

  if (isAddOnly && !seen.has(where.stdout.trim())) {
    return []
  }

  const top = await (asked ?? askTop())
  const place = `${where.stdout.trim()}\n${top.stdout}`

  if (seen.has(place)) {
    return []
  }

  seen.add(place).add(where.stdout.trim())
  let isUnmerged = false
  const diff = async (args: string[], limits: string[] = [], run = git): Promise<Found[]> => {
    const ran = await run('diff', ...DIFF, ...args, ...limits)

    if (limits.length > 0 && isOutside(ran)) {
      return diff(args, [], run)
    }

    if (ran.exitCode !== 0) {
      throw new Refusal(`git diff failed in ${target.at(-1)} (exit ${ran.exitCode})`)
    }

    isUnmerged ||= /^\* Unmerged path /m.test(ran.stdout)

    return addedLines(ran.stdout)
  }

  // The index against HEAD, a merge in progress too: the merge commit adds to this branch all the other side brings, so all of
  // it is read. A side already pushed is not trusted (Codex review: a pushed feature branch is not a reviewed one).
  const [found, off] = await Promise.all([diff(['--cached']), scope.tracked === undefined ? [] : filtersOff(git)])
  const paths = (list: string[] | 'all') => (list === 'all' ? [] : ['--', ...list])

  if (scope.tracked !== undefined) {
    const plain = gitIn($, [...off, ...target])
    const read = (args: string[]) => diff(args, paths(scope.tracked ?? 'all'), plain).catch(error => {
      throw off.length > 0 && error instanceof Refusal ? new Refusal(`${error.message}. ${FILTER_FIX}`) : error
    })
    const tracked = await read([])
    // For an unmerged path git prints the combined diff, which leaves out what is taken whole from one side.
    isUnmerged && tracked.push(...(await read(['HEAD'])))
    found.push(...tracked.map(one => (off.length > 0 ? { ...one, note: FILTER_FIX } : one)))
  }

  if (scope.untracked !== undefined) {
    const list = (specs: string[] | 'all') => git(...unhidden(scope), 'ls-files', '-z', '--full-name', '--others', ...(scope.ignored ? [] : ['--exclude-standard']), ...pathspecs(specs))
    const named = await list(scope.untracked)
    const listed = isOutside(named) ? await list('all') : named

    if (top.exitCode !== 0 || listed.exitCode !== 0) {
      throw new Refusal(`could not list the untracked files git add would stage in ${target.at(-1)}`)
    }

    found.push(...(await readNew($, git, target, top.stdout.split('\n')[0]?.trim() ?? '', listed.stdout)))
  }

  return found
}

// Words after which the next git call may run in another folder.
const MOVES = /\b(?:cd|pushd|popd|chdir|set-location|sl|push-location|pop-location|env|sudo|wsl|start-process|saps|pwsh|powershell)\b/i
// Whether each of the `count` cds in a text is a plain step of its line (cd a && cd b): the shell is then in the last one's folder.
// After a subshell, a popd, a nested shell's cd or a cd that may be skipped, it may be in any of them.
const isStraight = (text: string, count: number) => {
  const bare = text.replace(/"[^"]*"|'[^']*'/g, 'Q')

  return (
    !/[)|{`]|\bpopd\b|\bpop-location\b|(?<![&>])&(?![&>])/i.test(bare) &&
    [...bare.matchAll(/(?:^|&&|[;\n(])[ \t]*(?:cd|pushd|chdir|set-location|sl|push-location)[ \t]+[^\s&;(]+[ \t]*(?=&&|[;\n]|$)/gi)].length === count
  )
}
// Whether a step of the command removes or moves a repo's .git (rm -rf .git, find . -name .git -exec rm), not a file inside it.
const REMOVES = /\b(?:rm|rmdir|rd|ri|del|erase|unlink|rimraf|trash|remove-item|mv|mi|move|move-item|ren|rni|rename-item)\b/i
const dropsRepo = (command: string) => command.split(/&&|\|\||[;\n]/).some(step => /(?<![\w.-])\.git(?![\w.-]|[\\/]+\w)/.test(step) && REMOVES.test(step))
const NEW_FIX =
  'Nothing is staged yet, as this command makes the repo itself: to leave files out, write .gitignore in a command of its own first, then run git init, git add and git commit'

const pathspecs = (list: string[] | 'all') => ['--', ...(list === 'all' ? [':/'] : list)]
// The folder a target's -C chain ends in.
const folderOf = (target: string[]) => target.reduce((dir, word, i) => (target[i - 1] === '-C' ? (/^([A-Za-z]:)?[\\/]/.test(word) ? word : `${dir}/${word}`) : dir), '')

// A folder the same command makes a repo (git init && git add -A && git commit): it is none yet, so what the add would stage is
// listed by git grep, which reads .gitignore without a repo; with no git dir, so a repo around the folder does not lend it its own.
// One whose old .git the command drops first (rm -rf .git && git init) commits every file anew, the tracked ones too.
async function scanNewRepo($: Engine, target: string[], scope: Scope, isDropped: boolean): Promise<Found[]> {
  if (scope.untracked === undefined) {
    return []
  }

  const git = gitIn($, target)
  const prefix = await git('rev-parse', '--show-prefix')

  // Its own repo already: scanRepo reads it. A folder inside another repo becomes its own.
  if (!isDropped && prefix.exitCode === 0 && prefix.stdout.trim() === '') {
    return []
  }

  const ignored = scope.ignored ? '--no-exclude-standard' : '--exclude-standard'
  const list = (specs: string[] | 'all') => git(...unhidden(scope), '--git-dir', '/dev/null', 'grep', '--no-index', '--no-recurse-submodules', ignored, '-l', '-z', '--text', '-F', '-e', '', ...pathspecs(specs))
  const named = await list(scope.untracked)
  const listed = isOutside(named) ? await list('all') : named

  // 1 is no file; a folder this command has yet to make holds none.
  if (listed.exitCode !== 0 && listed.exitCode !== 1 && !/cannot change to/i.test(listed.stderr)) {
    throw new Refusal(`could not list the files git add would stage in ${target.at(-1)}`)
  }

  return listed.exitCode === 0 ? readNew($, git, target, folderOf(target), listed.stdout) : []
}

// The git calls of a command line, git's dashed programs and a program the shell names included.
// Of those, the ones that may be git: a call that commits, and one that stages for it ($GIT add -A && $GIT commit).
const gitCallsIn = (command: string) => [
  ...invocations(command, GIT, true),
  ...DASHED.flatMap(([name, binary]) => invocations(command, binary, true).map(args => [name, ...args])),
  ...namedByShell(command).filter(args => args.some(word => /commit|--con/.test(word)) || /^(add|stage|update-index|init|am|fast-import|tag|notes|mktag)$/.test(readGit(args).command ?? '')),
  ...committersIn(command),
]
// The folder an option names (--cwd dir, -R dir, --repository=dir), as git's own -C.
const folderIn = (args: string[], option: RegExp) =>
  args.flatMap((word, i) => {
    const [found, glued] = option.exec(word) ?? []

    return found === undefined ? [] : ['-C', glued ?? args[i + 1] ?? DYNAMIC]
  })
// A flag that is given, is not the value of the option before it, and is not taken back (--dry-run false, --no-dry-run).
const isGiven = (args: string[], flag: RegExp, back = /^(?!)/) =>
  !args.some(word => back.test(word)) &&
  args.some((word, i) => flag.test(word) && !args.slice(0, i).includes('--') && !COMMIT_VALUED.test(args[i - 1] ?? '') && !/^-[a-zA-Z]*[mFcCt]$/.test(args[i - 1] ?? '') && !/^(false|0|no)$/i.test(args[i + 1] ?? ''))
const onlyShows = (args: string[]) => isGiven(args, /^(-h|--help|--version)$/)
// Only for a program that has the option: another one passes it over and commits.
const isDry = (args: string[]) => isGiven(args, /^--(dry-run|get-next)$/, /^--(no-dry-run|dry-run=)/)
// Python's cz names a command after its own options; npm's takes git commit's options with no word before them, and its commit is
// what any other call is read as.
const CZ_COMMAND = /^(init|commit|c|ls|example|info|schema|bump|changelog|ch|check|version)$/
const commitizen = (args: string[]): string[][] => {
  const at = args.findIndex((word, i) => !word.startsWith('-') && !/^(-n|--name|-nr|--no-raise|--config)$/.test(args[i - 1] ?? ''))
  const isPython = args.slice(0, Math.max(at, 0)).every((word, i) => !word.startsWith('-') || /^(-n|--name|-nr|--no-raise|--config|--debug)(=|$)/.test(args[i] ?? word))
  const name = isPython && CZ_COMMAND.test(args[at] ?? '') ? args[at] : undefined

  return onlyShows(args) || isDry(args) ? [] : name === undefined ? [['commit', ...args]] : /^c(ommit)?$/.test(name) ? [['commit', ...args.slice(at + 1)]] : name === 'bump' ? [['commit', '-a']] : []
}
// Release and message tools that run git commit: on the index, or on every tracked change too.
const program = (names: string) => new RegExp(String.raw`^(.*[\\/])?(${names})(\.exe|\.cmd|\.js)?$`, 'i')
const STAGED = [['commit']]
const TRACKED = [['commit', '-a']]
// A package manager's own words, without its options and the values of those before its command.
const namedIn = (args: string[]) => args.filter((word, i) => !word.startsWith('-') && !/^(-C|-w|-F|--(prefix|dir|cwd|workspace|filter|registry|userconfig|loglevel))$/.test(args[i - 1] ?? ''))
const bumps = (args: string[]) => /^(version|verison)$/.test(namedIn(args)[0] ?? '') && !isGiven(args, /^--no-git-tag-version$/, /^--git-tag-version/)
// Git programs by other people, run as git-town ship or git town ship.
const gitTown = (args: string[]) => (!isDry(args) && (/^(commit|ship|compress)$/.test(args[0] ?? '') || args.some(word => /^(-c|--commit)$/.test(word))) ? STAGED : [])
const gitFlow = (args: string[]) => (args.includes('finish') ? STAGED : [])
const branchless = (args: string[]) => (/^(record|amend)$/.test(args.find(word => !word.startsWith('-')) ?? '') ? TRACKED : [])
const GIT_PROGRAMS = new Map([['town', gitTown], ['flow', gitFlow], ['branchless', branchless], ['release', () => TRACKED]])
const OTHERS: readonly (readonly [RegExp, (args: string[]) => string[][]])[] = [
  [program('git-absorb'), () => STAGED],
  [program('git-spr'), args => (/^(update|amend|land|diff)$/.test(args[0] ?? '') ? STAGED : [])],
  [program('gitmoji|gitmoji-cli'), args => (args.some(word => /^(-c|--commit)$/.test(word)) ? STAGED : [])],
  // npm version alone lists versions.
  [program('npm|pnpm'), args => (bumps(args) && namedIn(args).length > 1 ? STAGED : [])],
  [program('yarn'), args => (bumps(args) ? STAGED : [])],
  [program('standard-version|commit-and-tag-version|release-it'), args => (isDry(args) ? [] : TRACKED)],
  [program('lerna'), args => (args.some(word => /^(version|publish)$/.test(word)) ? TRACKED : [])],
  [program('oco|opencommit'), args => (/^(config|hook|models)$/.test(args[0] ?? '') ? [] : STAGED)],
  [program('aicommits|aic'), args => (/^(config|hook)$/.test(args[0] ?? '') ? [] : args.some(word => /^(-a|--all)$/.test(word)) ? TRACKED : STAGED)],
  [program('stg'), args => (/^(refresh|new|squash)$/.test(args[0] ?? '') ? TRACKED : [])],
  [program('cog'), args => (/^(commit|bump)$/.test(args.find(word => !word.startsWith('-')) ?? '') && !isDry(args) ? STAGED : [])],
  [program('bump2version|bumpversion|bump-my-version|tbump'), args => (isDry(args) || isGiven(args, /^(-n|--no-commit|--only-patch)$/) || /^(show|show-bump|replace|sample-config|init|current-version)$/.test(args[0] ?? '') ? [] : STAGED)],
  // cargo +nightly release patch -xv, cargo smart-release --execute, cargo workspaces version.
  [
    program('cargo'),
    args => {
      const [name = '', second = ''] = args.filter(word => !/^[-+]/.test(word))

      return (/^(release|smart-release)$/.test(name) && isGiven(args, /^(--execute|-[a-z]*x[a-z]*)$/, /^--no-commit$/)) || (/^(workspaces|ws)$/.test(name) && /^(version|publish)$/.test(second) && !isGiven(args, /^--no-git-commit$/)) ? STAGED : []
    },
  ],
  // changesets commits where its config says so.
  [program('changeset|@changesets/cli'), args => (args.includes('version') ? TRACKED : [])],
  // npm's semantic-release, and Python's (its version command).
  [program('semantic-release'), args => (isDry(args) || isGiven(args, /^(-d|--noop|--print\S*|--no-commit)$/) || /^(changelog|generate-config)$/.test(args.find(word => !word.startsWith('-')) ?? '') ? [] : TRACKED)],
  [program('np'), args => (isGiven(args, /^--preview$/) ? [] : STAGED)],
  [program('mvnw?'), args => (args.some(word => /(?:^|:)release(?:-plugin(?::[\w.-]+)?)?:(?:prepare|branch|update-versions)/.test(word)) && !args.includes('-DdryRun=true') ? STAGED : [])],
  [program('git-town'), args => gitTown(args)],
  [program('git-flow'), args => gitFlow(args)],
  [program('git-branchless'), args => branchless(args)],
  [program('git-release'), () => TRACKED],
  [program('etckeeper'), args => (args[0] === 'commit' ? [['-C', '/etc', 'add', '-A'], ['-C', '/etc', 'commit']] : [])],
  [program('bun'), args => (/^pm version \S/.test(namedIn(args).join(' ')) && !isGiven(args, /^--no-git-tag-version$/) ? STAGED : [])],
  [program('sl|sapling|hg'), args => (/^(commit|ci|amend|am)$/.test(args.find(word => !word.startsWith('-')) ?? '') ? TRACKED : [])],
  [program('but'), args => (/^(commit|amend|absorb)$/.test(args.find(word => !word.startsWith('-')) ?? '') ? [['add', '-A'], ['commit']] : [])],
  [program('aider'), args => (args.includes('--commit') ? TRACKED : [])],
]
// node node_modules/commitizen/bin/git-cz: a program run as a script, by its file's name or its package's.
const scriptsIn = (command: string, name: RegExp) =>
  invocations(command, NODE, true).flatMap(args => {
    const at = args.findIndex(word => !word.startsWith('-'))
    const script = args[at] ?? ''

    return name.test(script) || name.test(/node_modules[\\/](?:@[\w.-]+[\\/])?([\w-]+)[\\/]/.exec(script)?.[1] ?? '') ? [args.slice(at + 1)] : []
  })
// python -m bumpversion, python -m semantic_release: a program run as a module.
const modulesIn = (command: string, name: RegExp) =>
  /\s-[a-zA-Z]*m/.test(command)
    ? invocations(command, PYTHON, true).flatMap(args => {
        // -m bumpversion, and glued to it: -mbumpversion.
        const at = args.findIndex((word, i) => name.test((/^-[a-ln-zA-Z]*m(.+)$/.exec(word)?.[1] ?? (/^-[a-zA-Z]*m$/.test(args[i - 1] ?? '') ? word : '')).replace(/_/g, '-')))

        return at < 0 ? [] : [args.slice(at + 1)]
      })
    : []
// uv add commitizen, poetry add commitizen: the parser takes uv and poetry for programs that run the next word. Only where no other
// word of the line names it.
const isOnlyAdded = (command: string) =>
  (command.match(/\b(?:cz|czg|commitizen)\b/gi)?.length ?? 0) ===
  (command.match(/(?<![\w-])(?:uv|poetry|pdm|rye|hatch|pipx|uv[ \t]+tool)[ \t]+(?:add|remove|install|uninstall|upgrade)(?:[ \t]+(?:-G|--group)[ \t]+[\w-]+|[ \t]+--?[\w-]+){0,5}[ \t]+commitizen(?![\w./\\-])/gi)?.length ?? 0)
// The git calls commitizen, Graphite and Jujutsu make for a command that commits. Their messages are in the command, which is read whole.
// shortcut: a jj repo with no .git beside its .jj is no repo to this guard's git, so it is not read; read .jj/repo/store if one is seen.
const committersIn = (command: string): string[][] => [
  ...[
    ...(isOnlyAdded(command) ? [] : invocations(command, COMMITIZEN, true)),
    // python -m commitizen commit, node node_modules/commitizen/bin/git-cz.
    ...invocations(command, PYTHON, true).flatMap(args => {
      const at = args.findIndex((word, i) => /^-[a-zA-Z]*mcommitizen$/.test(word) || (/^-[a-zA-Z]*m$/.test(args[i - 1] ?? '') && word === 'commitizen'))

      return at < 0 ? [] : [args.slice(at + 1)]
    }),
    ...scriptsIn(command, COMMITIZEN),
  ].flatMap(commitizen),
  ...OTHERS.flatMap(([name, commits]) => [...invocations(command, name, true), ...scriptsIn(command, name), ...modulesIn(command, name)].flatMap(args => (onlyShows(args) ? [] : commits(args)))),
  ...invocations(command, GRAPHITE, true).flatMap(args => {
    const [name = '', second = ''] = onlyShows(args) ? [] : args.filter((word, i) => !word.startsWith('-') && args[i - 1] !== '--cwd')
    const has = (short: RegExp, long: string) => args.some(word => word === long || short.test(word))
    const dir = folderIn(args, /^--cwd(?:=([\s\S]*))?$/)

    return /^(create|c|modify|m|cc|ca|absorb|ab|squash|sq|split|sp)$/.test(name) || (name === 'commit' && /^(create|c|amend|a)$/.test(second))
      ? [...(has(/^-[a-z]*a/, '--all') ? [[...dir, 'add', '-A']] : []), [...dir, 'commit', ...(has(/^-[a-z]*[up]/, '--update') || args.includes('--patch') ? ['-a'] : [])]]
      : []
  }),
  // Every file of the work tree is in jj's commit: it has no index.
  ...invocations(command, JUJUTSU, true).flatMap(args => {
    const words = args.filter((word, i) => !word.startsWith('-') && !/^(-R|--repository|--at-op(eration)?|--color|--config(-file|-toml)?)$/.test(args[i - 1] ?? ''))
    const dir = folderIn(args, /^(?:-R|--repository)(?:=([\s\S]*))?$/)

    return !onlyShows(args) && !(words[0] === 'git' && isDry(args)) && (/^(commit|ci|describe|desc|new|squash|split)$/.test(words[0] ?? '') || /^(git push|gerrit upload|util exec)$/.test(words.slice(0, 2).join(' '))) ? [[...dir, 'add', '-A'], [...dir, 'commit']] : []
  }),
]

// Words back as a command line the parser reads again, behind a wrapper (nohup), so any word of it may be the program.
const lineOf = (words: string[]) => `nohup ${words.map(word => (unread(word) ? '"$X"' : `'${word.replace(/'/g, "'\\''")}'`)).join(' ')}`
// yarn cz and pnpm release-it name the program first; npm install cz only names a package.
const RUN_AS_PACKAGE = [COMMITIZEN, ...OTHERS.map(([name]) => name)]
// The command lines a package manager runs (pnpm exec git commit), which the parser takes for its arguments.
const packageLines = (command: string) =>
  invocations(command, PACKAGE_RUNNER, true)
    .filter(args => args.some(word => /^(?:exec|x|dlx|run)$/.test(word) || GIT.test(word)) || RUN_AS_PACKAGE.some(name => name.test(args.find(word => !word.startsWith('-')) ?? '')))
    .map(args => {
      const dirs = args.flatMap((word, i) => {
        const [found, glued] = PACKAGE_DIR.exec(word) ?? []

        return found === undefined ? [] : [glued ?? args[i + 1] ?? DYNAMIC]
      })

      return `${dirs.map(dir => `cd ${unread(dir) ? '"$X"' : `'${dir}'`} && `).join('')}${lineOf(args)}`
    })
// The command lines git itself runs, from the top of the repo: rebase -x and --exec (by its prefixes, glued or in a cluster), and
// bisect run. Another git command's -x hands on a word that is no command.
const gitLines = (command: string) =>
  gitCallsIn(command).flatMap(args => {
    const { command: name = '', rest } = readGit(args)

    if (name === 'bisect' || name === 'commit' || BUILTIN.has(name)) {
      return name === 'bisect' && rest[0] === 'run' ? [lineOf(rest.slice(1))] : []
    }

    return rest.flatMap((word, i) => {
      const [found, long, short] = /^(?:--exe?c?(?:=([\s\S]*))?|-[a-zA-Z]*?x([\s\S]*))$/.exec(word) ?? []

      return found === undefined ? [] : [long ?? (short || (rest[i + 1] ?? ''))]
    }).filter(text => text !== '' && !unread(text))
  })

// Git run by inline code or a script the line holds: subprocess.run(['git', 'commit']), execSync('git add -A && git commit -m x'),
// spawnSync('git', ['commit']). A list becomes the call it makes, a word of it that is no literal one the shell fills in; a string
// that starts a step with git is a line. One that is only printed or compared is none.
// shortcut: a command built by joins, formats or a loop is not read; the CI secret scan is the backstop.
const CODE = /(?<![\w-])(?:python[\d.]*w?|pyw?|pypy[\d.]*|ipython|node|nodejs|deno|bun|tsx|ts-node|ruby|irb|perl|php|lua|osascript|uv|groovy|[gmn]?awk|expect|tclsh[\d.]*|wish|rscript)(?:\.exe)?(?![\w-])/i
const RUNS = /\b(?:system|subprocess|check_\w+|exec\w*|spawn\w*|popen\w*|child_process|proc_open|passthru|shell_exec|open3|execa|zx|simple-git|deno\s?\.\s?(?:command|run))\b|\$\x60|%x|\bqx\b/i
const GIT_WORD = /(["'\x60])(?:[^"'\x60\\\n]{0,200}[\\/])?(?:git|hub)(?:\.exe)?\1/gi
// A step that runs git: at the start, after a separator, a bracket or a shell word (then, !), past settings and wrappers (A=1 sudo git).
const GIT_STEP = /(?:^|[;&|\n({!]|\b(?:then|do|else|if|elif|while|until)(?=\s))\s*(?:(?:\w{1,64}=(?:"[^"\n]{0,200}"|'[^'\n]{0,200}'|[^\s"']{0,200})|sudo|doas|env|time|nohup|command|exec|nice)\s+(?:-\S{1,40}\s+){0,3}){0,6}(?:[^\s"']{0,200}[\\/])?(?:git|hub)(?:\.exe)?\s/i
// Code in qx(...) and %x(...), and Tcl's own form: spawn git commit, exec git commit.
const CODE_BLOCK = /(?:\bqx|%x)\s?[^\w\s"']([^\n]{0,2000}?)[)\]}/|!~]/g
const TCL_STEP = /(?:^|[;\n{["'])\s{0,20}(?:spawn|exec)\s+(?:-\w{1,40}\s+){0,3}((?:git|hub)\s[^\n;\]}"']{0,2000})/g
// A commit a git library makes, and the add before it.
const LIBRARY = /\b(?:import|from)\s+(?:git|pygit2|dulwich)\b|["'](?:nodegit|isomorphic-git|simple-git|rugged)["']/
const LIBRARY_COMMIT = /(?:\.(?:index|git)|\bgit|\bporcelain|\bsimplegit\([^()\n]{0,200}\))\s?\.\s?commit\s?\(|\bcreate_?commit\s?\(/i
const LIST_ITEM = /\s*(?:,\s*(?:\{\s*args\s*:\s*)?[[(]?|\]?\s*\+\s*[[(]?)\s*(?:[frbuFRBU]{0,2}(?:"((?:[^"\\\n]|\\[\s\S]){0,2000})"|'((?:[^'\\\n]|\\[\s\S]){0,2000})'|\x60([^\x60]{0,2000})\x60)|(\*?[\w.$]{1,200}(?:\([^()\n]{0,200}\)|\[[^\][\n]{0,200}\])?))/y
const CODE_STRING = /(?:([\w$.]{1,80})\s?\(?\s*)?[frbuFRBU]{0,2}(?:"((?:[^"\\]|\\[\s\S])*)"|'((?:[^'\\]|\\[\s\S])*)'|\x60([^\x60]*)\x60)/g
const SAYS = /(?:^|\.)(?:print\w*|log|info|warn\w*|error|debug|puts|echo|write\w*|say|includes|\w*with|match\w*|test|search|find\w*|index\w*|replace\w*|join|describe|it|expect|assert\w*|raise|die)$/i
const MOST_CODE = 64
// The strings of a text that run git, and those inside one that holds code of its own (awk 'BEGIN{system("git commit")}').
const gitStrings = (text: string, depth = 0): string[] =>
  [...text.matchAll(CODE_STRING)].flatMap(([, caller = '', double, single, back]) => {
    const line = double ?? single ?? back ?? ''

    if (GIT_STEP.test(line) && !SAYS.test(caller) && (/^\s*(?:git|hub)\s/i.test(line) || !RUNS.test(line.replace(/\\?(["'\x60])(?:[^"'\x60\\]|\\[\s\S]){0,2000}?\\?\1/g, '_')))) {
      return [line.replace(/\\n/g, '\n').replace(/\\(?=["'])/g, '')]
    }

    return depth < 3 && RUNS.test(line) && /\b(?:git|hub)\b/i.test(line) ? gitStrings(line, depth + 1) : []
  })
const codeLines = (command: string): string[] => {
  if (!CODE.test(command) || !/\b(?:git|hub|dulwich)/i.test(command)) {
    return []
  }

  const byLibrary = LIBRARY.test(command) && LIBRARY_COMMIT.test(command) ? [...(/\badd(?:_all)?\s?\(/.test(command) ? ['git add -A'] : []), 'git commit -a'] : []

  if (!RUNS.test(command)) {
    return byLibrary
  }

  // Its own quotes are escaped inside a shell's: python -c "run([\"git\", \"commit\"])".
  const texts = [...new Set([command, command.replace(/[\\\x60](?=")/g, '')])]
  const tooMany = () => {
    throw new Refusal('its inline code runs more git commands than this guard reads. Run the commit in a command of its own')
  }
  const gits = texts.map(text => [...text.matchAll(GIT_WORD)])

  if (gits.some(all => all.length > MOST_CODE) && /commit/i.test(command)) {
    tooMany()
  }

  const lists = texts.flatMap((text, i) =>
    (gits[i] ?? []).slice(0, MOST_CODE).map(({ 0: { length }, index }) => {
      const words = ['git']
      LIST_ITEM.lastIndex = index + length

      for (let item = LIST_ITEM.exec(text); item !== null && words.length < 200; item = LIST_ITEM.exec(text)) {
        words.push(item[1] ?? item[2] ?? item[3] ?? DYNAMIC)
      }

      return lineOf(words)
    }),
  )
  // The code inside the shell's quotes, and a here-document's, whose strings stand in the text as they are.
  const bodies = texts.flatMap(text => [text, ...[...text.matchAll(/(?<!\S)-{1,2}(?:[a-zA-Z]*[cepr]|eval|print)[ =]*(["'])/g)].slice(0, MOST_CODE).map(({ 0: { length }, index }) => text.slice(index + length))])
  // Line by line too: an apostrophe in a comment opens a string that hides the rest.
  const strings = [...bodies, ...(command.includes('\n') ? command.split('\n') : [])].flatMap(text => gitStrings(text))
  const blocks = texts.flatMap(text => [...text.matchAll(CODE_BLOCK), ...(/expect|tclsh|wish/i.test(text) ? text.matchAll(TCL_STEP) : [])].map(([, line = '']) => line).filter(line => GIT_STEP.test(`${line} `)))
  const found = [...new Set([...byLibrary, ...lists.filter(line => line.includes(' ', 'nohup \'git\''.length)), ...strings, ...blocks])]

  if (found.slice(MOST_CODE).some(line => /commit|--con/.test(line))) {
    tooMany()
  }

  return found.slice(0, MOST_CODE)
}

// The git calls xargs makes from words the line prints: echo add new.ts | xargs git.
const xargsLines = (command: string): string[] => {
  const filled = filledXargs(command)
  const own = new Set(filled === command ? [] : gitCallsIn(command).map(args => JSON.stringify(args)))

  return filled === command ? [] : gitCallsIn(filled).filter(args => !own.has(JSON.stringify(args))).map(args => lineOf(['git', ...args]))
}
// echo status | xargs git, and no more on the line, is git status: only plain words, so nothing else can be meant.
const ONLY_XARGS = /^\s*echo[ \t]+([\w.][\w./@:=-]*(?:[ \t]+[\w./@:=-]+)*)[ \t]*\|[ \t]*xargs[ \t]+(git(?:[ \t]+[\w./@:=-]+)*)\s*$/
const plainXargs = (command: string) => command.replace(ONLY_XARGS, '$2 $1')

// NOTES=ok.md; git tag -F "$NOTES": a plain value set first and never again is put in its place. A name the shell itself changes, a
// quoted $NOTES, and a line that can set a variable or run another script are left as they are.
const SHELL_NAME = /^(?:_|IFS|PWD|OLDPWD|S?RANDOM|SECONDS|LINENO|DIRSTACK|FUNCNAME|GROUPS|UID|EUID|PPID|REPLY|PIPESTATUS|COLUMNS|LINES|SHLVL|(?:EPOCH|BASH|OPT|HIST|COMP|GIT)\w*)$/
// shortcut: a message with ; | < > ( or & in it leaves the name unread, so the commit is denied; read the quotes if that is seen.
const WRITES_NOTHING = /^(?:(?:git(?:\s+-C\s+[^\s;]+)?\s+(?:add|commit|tag|push|status|log|show|diff|rev-parse|fetch)|gh\s+(?:pr|release|issue)\s+(?:create|edit|comment|view|list)|cd|echo)(?![\w-])(?![^\n]*\s--?o)[^|<>()&]*)?$/
const withLiterals = (command: string, tool: string): string => {
  const [head = '', name = '', , value = ''] = /^\s*([A-Za-z_]\w{0,63})=(["']?)([\w./][\w./-]{0,300})\2[ \t]*(?:;|&&|\n)/.exec(command) ?? []
  const rest = command.slice(head.length)
  const named = new RegExp(String.raw`(?<![\\\w$])\$(?:${name}(?!\w)|\{${name}\})`, 'g')

  return tool === 'PowerShell' ||
    head === '' ||
    SHELL_NAME.test(name) ||
    /<<|'|\\|(?<![\w-])(?:IFS|eval|source|read|mapfile|readarray|getopts|unset|for|select|let|local|declare|typeset|export|readonly|printf|trap)(?![\w-])|(?:^|[;&|({\s])\.\s/.test(rest) ||
    rest.replace(named, '').includes(name) ||
    // Any other step could write the file, whose text is then not what this guard reads.
    !rest.split(/;|&&|\|\||\n/).every(step => WRITES_NOTHING.test(step.trim()))
    ? command
    : head + rest.replace(named, value)
}

// The scripts a package manager runs from the project's package.json (npm run release), with those before and after each, and those
// they run in turn. Only ones that may commit are read: a build script's text is no matter here.
// shortcut: a workspace's own package.json (npm -w pkg run x), a Makefile and a script file (sh release.sh) are not read.
const MAY_COMMIT = /commit|--con|\bam\b|\bg?cz\b|\brelease|version|\bbump|publish|changeset|\bnp\b|lerna|\bgt\b|\bjj\b/i
const PACKAGE_JSON_BYTES = 1024 * 1024
async function packageScripts($: Engine, command: string, placed: Place): Promise<string[]> {
  let left = SCRIPT_BYTES
  const known = new Map<string, string[]>()
  // Each script is parsed once, however many folders and scripts name it, and all of them only up to a total.
  const runs = (text: string) => {
    const names = known.get(text) ?? scriptsRunBy(text)

    known.set(text, names)

    return names
  }
  const xargs = filledXargs(command)
  const wanted = [...scriptsRunBy(command), ...(xargs === command ? [] : scriptsRunBy(xargs))]

  if (wanted.length === 0) {
    return []
  }

  const cwd = await $.session.cwd()
  const named = [
    ...invocations(command, CD, true).flatMap(args => args.filter(word => !word.startsWith('-'))),
    ...invocations(command, PACKAGE_RUNNER, true).flatMap(args => args.flatMap((word, i) => {
      const [found, glued] = PACKAGE_DIR.exec(word) ?? []

      return found === undefined ? [] : [glued ?? args[i + 1] ?? '']
    })),
  ].filter(dir => dir !== '' && !filled(dir)).map(placed)
  const lines = new Set<string>()
  const read = new Set<string>()
  const dirs = [...new Set([cwd, ...named.map(one => (/^([A-Za-z]:)?[\\/]|^~/.test(one) ? one : `${cwd}/${one}`))])]
  const tooMany = () => {
    throw new Refusal('it runs more package scripts than this guard reads. Run the commit in a command of its own')
  }

  if (dirs.length > MOST_SCRIPT_DIRS) {
    tooMany()
  }

  for (const path of dirs.flatMap(dir => [`${dir}/package.json`, ...(/\bdeno\b/.test(command) ? [`${dir}/deno.json`] : [])])) {
    const stat = await $.fs.stat(path).catch(() => undefined)
    const text = stat?.kind === 'file' && stat.size <= PACKAGE_JSON_BYTES ? await $.fs.read(path).then(String, () => '') : ''
    let scripts: Record<string, unknown> = {}

    try {
      const { scripts: own, tasks } = Object(JSON.parse(text.replace(/^\uFEFF/, '')))

      scripts = { ...Object(own), ...Object(tasks) }
    } catch {
      continue
    }

    const seen = new Set<string>()
    const queue = [...wanted]

    for (let name = queue.shift(); name !== undefined; name = queue.shift()) {
      if (seen.has(name)) {
        continue
      }

      seen.add(name)

      // run-s "build:*" runs every script of that shape.
      if (name.includes('*')) {
        const [before = '', after = ''] = name.split(/\*+/)

        queue.push(...Object.keys(scripts).filter(one => one.startsWith(before) && one.endsWith(after) && !one.includes('*')))
      }

      for (const one of [`pre${name}`, name, `post${name}`]) {
        const line = Object.hasOwn(scripts, one) ? scripts[one] : undefined

        if (typeof line === 'string') {
          left -= read.has(line) ? 0 : line.length
          read.add(line)

          if (left < 0) {
            tooMany()
          }

          MAY_COMMIT.test(line) || /\bgit\b/.test(line) ? lines.add(line) : undefined
          queue.push(...(PACKAGE_WORD.test(line) ? runs(line) : []))
        }
      }
    }
  }

  // One that only reads or adds and commits nothing changes nothing here.
  return [...lines].some(line => MAY_COMMIT.test(line)) || MAY_COMMIT.test(command) ? [...lines] : []
}
const PACKAGE_WORD = /\b(?:npm|pnpm|yarn|bun|npx|bunx|pnpx|run-[sp]|npm-run-all2?|turbo|nx|nr|deno|node)\b/
// Every script one command may run, together: past it the reading could take the time the hook has.
const SCRIPT_BYTES = 48 * 1024
const MOST_SCRIPT_DIRS = 32
// Runners of package.json's scripts beside the package managers. nx names a project first: nx run app:ship.
const SCRIPT_RUNNER = program('run-s|run-p|npm-run-all2?|turbo|nx|nr')
// Scripts npm runs on its own, beside those named pre and post.
const LIFECYCLE = new Map([
  ['publish', ['prepublishOnly', 'prepack', 'prepare', 'postpack', 'publish']],
  ['pack', ['prepack', 'prepare', 'postpack']],
  ['install', ['install', 'prepublish', 'prepare']],
])
const scriptsRunBy = (text: string) =>
  [
    ...invocations(text, PACKAGE_RUNNER, true).flatMap(args => {
      const [first = '', second = ''] = namedIn(args)
      // A bare yarn installs.
      const name = /^(?:i|in|ins|isntall|add|ci|clean-install|)$/.test(first) ? 'install' : first

      return /^(?:run|run-script|rum|urn)$/.test(first) ? [second] : /^t(?:e?st)?$/.test(first) ? ['test'] : [first, ...(LIFECYCLE.get(name) ?? [])]
    }),
    ...invocations(text, SCRIPT_RUNNER, true).flatMap(args => args.filter(word => !word.startsWith('-')).flatMap(word => word.split(/\s+/)[0] ?? []).flatMap(word => [word, ...(word.includes(':') ? [word.replace(/^.*:/, '')] : [])])),
    ...invocations(text, NODE, true).flatMap(args => args.flatMap((word, i) => (args[i - 1] === '--run' ? [word] : word.startsWith('--run=') ? [word.slice(6)] : []))),
    ...invocations(text, program('deno'), true).flatMap(args => (args[0] === 'task' ? [args.slice(1).find(word => !word.startsWith('-')) ?? ''] : [])),
  ].filter(name => name !== '' && !unread(name))

// Whether a word is a slip of commit (comit, commti): three letters at most added, dropped or changed.
const isNearCommit = (word: string) =>
  word.length < 10 &&
  ([...word]
    .reduce((row, letter, i) => [...'commit'].reduce((next, want, j) => [...next, Math.min((next[j] ?? 0) + 1, (row[j + 1] ?? 0) + 1, (row[j] ?? 0) + (letter === want ? 0 : 1))], [i + 1]), [0, 1, 2, 3, 4, 5, 6])
    .at(-1) ?? 9) <= 3
// Whether git runs the nearest command for a word it does not know (help.autocorrect), in a folder the command reaches.
async function isCorrecting($: Engine, bases: string[][], globals: string[]) {
  for (const base of bases) {
    const ran = await $.process.run(['git', ...base, ...globals, ...SAFE, 'config', '--get', 'help.autocorrect'], GIT_RUN).catch(() => {
      throw new Refusal('could not read whether git corrects a mistyped command')
    })

    if (ran.exitCode === 0 && !/^(?:0|false|no|off|never|show)?$/i.test(ran.stdout.trim())) {
      return true
    }
  }

  return false
}

// What git answered for an alias in one check: the same name comes back for each call and folder of a long line.
type Asked = Map<string, ReturnType<Engine['process']['run']>>
const askedIn = new WeakMap<Place, Asked>()

// Every way a git call can run once its aliases are expanded: from the call's own -c first, then the config of each folder the
// command reaches, where the same name may mean different things (PR review: an alias only `cd other` reaches). An alias may
// name another; past 5, or set where it cannot be read (GIT_CONFIG_*, -c in a variable), it is taken for a commit.
async function expand($: Engine, call: GitCall, bases: string[][], mayAlias: boolean, budget: { left: number; asked: Asked }, depth = 0): Promise<GitCall[]> {
  if (call.command === undefined || BUILTIN.has(call.command) || call.command === 'commit' || CONTINUES.test(call.command)) {
    return [call]
  }

  const asCommit = { ...call, command: 'commit', rest: [DYNAMIC] }

  if (depth >= 5) {
    return [asCommit]
  }

  if (depth > 0 && budget.left-- <= 0) {
    throw new Refusal("git's aliases here name too many others")
  }

  const name = call.command.toLowerCase()
  const inline = call.aliases.get(name)
  const meanings = new Set<string>(inline === undefined ? [] : [inline])

  // A folder that is not opened still has the user's own aliases.
  const globals = call.globals.includes(NO_FOLDER) ? [] : call.globals

  // Git has no alias by a name that is no config key (: or 0,7 in a line of code).
  const looked = inline === undefined && (name.includes('.') || /^[a-z][a-z\d-]*$/.test(name)) ? bases : []
  const ask = (base: string[]) => {
    const argv = ['git', ...base, ...globals, ...SAFE, 'config', '--get', `alias.${name}`]
    const key = JSON.stringify(argv)
    const ran = budget.asked.get(key) ?? $.process.run(argv, GIT_RUN)

    budget.asked.set(key, ran)

    return ran
  }
  const answers = await Promise.all(looked.map(ask)).catch(() => {
    throw new Refusal(`could not read git's alias ${name}`)
  })

  answers.forEach(ran => ran.exitCode === 0 && meanings.add(ran.stdout.trim()))

  // git cz is commitizen's git-cz, unless an alias says otherwise; git-absorb and git-spr commit what is staged.
  if (meanings.size === 0 && (/^(cz|absorb)$/.test(name) || (name === 'spr' && /^(update|amend|land|diff)$/.test(call.rest[0] ?? '')))) {
    return onlyShows(call.rest) ? [] : [{ ...call, command: 'commit', rest: name === 'cz' ? call.rest : [] }]
  }

  const commits = meanings.size === 0 ? GIT_PROGRAMS.get(name) : undefined

  if (commits !== undefined) {
    return onlyShows(call.rest) ? [] : commits(call.rest).map(([, ...rest]) => ({ ...call, command: 'commit', rest }))
  }

  if (meanings.size === 0) {
    return mayAlias ? [asCommit] : isNearCommit(name) && (call.isCorrected || (await isCorrecting($, bases, globals))) ? [{ ...call, command: 'commit' }] : []
  }

  const expanded: GitCall[] = []

  for (const meaning of meanings) {
    const words = meaning.replace(/^!/, '').split(/\s+/).filter(Boolean)
    const under = (own: GitCall): GitCall => ({
      ...own,
      globals: [...call.globals, ...own.globals],
      aliases: new Map([...call.aliases, ...own.aliases]),
      isDirUnread: call.isDirUnread || own.isDirUnread,
      isTreeUnread: call.isTreeUnread || own.isTreeUnread,
      isAtTop: call.isAtTop,
      isUnhidden: call.isUnhidden || own.isUnhidden,
      isCorrected: call.isCorrected || own.isCorrected,
    })

    if (!meaning.startsWith('!')) {
      // git reads its own options at an alias's start too (-c user.name=x commit); one left with no command is taken for a commit.
      const own = readGit([...words, ...call.rest])
      expanded.push(...(await expand($, own.command === undefined ? asCommit : under(own), bases, mayAlias, budget, depth + 1)))
      continue
    }

    // A shell alias (!git commit -am x) is read from its commit on; one with no commit word in it can still run one.
    const at = words.indexOf('commit')
    expanded.push(at < 0 ? asCommit : { ...call, command: 'commit', rest: [...words.slice(at + 1), ...call.rest] })

    // It is a command line of its own, which may add before it commits (!git add -A && git commit -m), from the top of the repo.
    for (const args of gitCallsIn(meaning.slice(1))) {
      expanded.push(...(await expand($, { ...under(readGit(args)), isAtTop: true }, bases, mayAlias, budget, depth + 1)))
    }
  }

  return expanded
}

// A tree named as a commit's (HEAD^{tree}), in each spelling the parser hands back (HEAD^, HEAD{tree): it adds nothing from the index.
// The name may be a tree's own instead (the id git write-tree printed, a tag or ref set to it), which ^{tree} leaves as it is:
// git is asked whether it names a commit, in each folder the call may run in.
const TREE_OF = /^([\s\S]+?)(?:\^(?:\{?tree\}?)?|\{tree\}?)$/
async function isCommitTree($: Engine, tree: string, command: string, bases: string[][], globals: string[]) {
  if (unread(tree)) {
    return /\^\{tree\}/.test(command) && !/write-tree/.test(command)
  }

  const of = TREE_OF.exec(tree)?.[1]

  if (of === undefined || bases.length === 0) {
    return false
  }

  for (const base of bases) {
    const ran = await $.process.run(['git', ...base, ...globals, ...SAFE, 'rev-parse', '--verify', '--quiet', `${of}^{commit}`], GIT_RUN).catch(() => {
      throw new Refusal('could not read the tree git commit-tree names')
    })

    if (ran.exitCode !== 0) {
      return false
    }
  }

  return true
}

// A tree git commit-tree commits, by the name before its ^{tree}, and the commit it goes on (-p).
type Tree = { globals: string[]; tree: string; parent: string; paths?: string[] }
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
const treesOf = (call: GitCall, tree: string, command: string): Tree[] => {
  const parent = call.rest.find((word, i) => call.rest[i - 1] === '-p' && !filled(word)) ?? call.rest.find(word => /^-p./.test(word) && !filled(word))?.slice(2) ?? 'HEAD'
  // One in a substitution is named by the text: $(git rev-parse stash^{tree}).
  const names = tree === '' || filled(tree) ? [...command.matchAll(/([\w./@{}~-]{1,200})\^\{tree\}/g)].map(([, name = '']) => name) : [TREE_OF.exec(tree)?.[1] ?? tree]

  // HEAD's tree is committed already.
  return names.filter(name => !filled(name) && !/^(?:HEAD|@|)$/.test(name)).map(name => ({ globals: call.globals, tree: name, parent }))
}

// The stored trees a call puts in the index for a later commit (or, for a reset to a stash, under it), and what each is read against:
// a stash or a picked commit its own parent, any other HEAD.
// shortcut: a tree the shell names, and merge --squash or revert -n, are not read, as merge and revert are not; add them if those are.
const loadsOf = (call: GitCall): Tree[] => {
  const { globals, command, rest } = call
  const has = (short: RegExp, long: string, least: number) => rest.some(word => short.test(word) || abbreviates(word.split('=')[0] ?? '', long, least))
  const end = rest.indexOf('--')
  const valued = command === 'cherry-pick' ? /^(?:-[mX]|--(?:mainline|strategy(?:-option)?))$/ : /^(?:-s|--source)$/
  const words = rest.filter((word, i) => (end < 0 || i < end) && !word.startsWith('-') && !valued.test(rest[i - 1] ?? ''))
  const after = end < 0 ? [] : rest.slice(end + 1)
  const treeOf = (tree: string, parent = 'HEAD', paths: string[] = []): Tree => ({ globals, tree, parent, paths })
  const stash = (name = '0') => {
    const ref = /^\d+$/.test(name) ? `stash@{${name}}` : name

    // Its third parent holds the untracked files it took along.
    return [treeOf(ref, `${ref}^1`), treeOf(`${ref}^3`, EMPTY_TREE)]
  }
  const loaded = () => {
    switch (command) {
      case 'read-tree':
        return words.map(word => treeOf(word))
      case 'restore': {
        const source = rest.flatMap((word, i) => /^(?:--so\w*=|-[SWqp]*s)(.+)$/.exec(word)?.[1] ?? (/^(?:--so\w*|-[SWqp]*s)$/.test(word) ? [rest[i + 1] ?? ''] : []))

        return source.map(word => treeOf(word, 'HEAD', [...words.filter(path => path !== word), ...after]))
      }
      case 'checkout':
        return !has(/^-[a-z]*[bBt]/, '--orphan', 4) && (words.length > 1 || (words.length === 1 && end > 0)) ? [treeOf(words[0] ?? '', 'HEAD', [...words.slice(1), ...after])] : []
      case 'stash':
        return /^(?:pop|apply)$/.test(words[0] ?? '') ? stash(words[1]) : []
      case 'reset':
        return words.filter(word => /^(?:refs\/)?stash\b/.test(word)).flatMap(stash)
      case 'cherry-pick': {
        const side = rest.map((word, i) => /^(?:-m|--mainline=)(\d)$/.exec(word)?.[1] ?? (/^(?:-m|--mainline)$/.test(rest[i - 1] ?? '') ? word : '')).find(Boolean) ?? '1'

        return has(/^-[a-z]*n/, '--no-commit', 6) ? words.map(word => word.split(/\.{2,3}/)).map(([from = '', to]) => (to === undefined ? treeOf(from, `${from}^${side}`) : treeOf(to || 'HEAD', from || 'HEAD'))) : []
      }
      default:
        return []
    }
  }

  return loaded().filter(({ tree }) => !filled(tree) && !/^(?:HEAD|@|)$/.test(tree))
}

// What that commit adds to its parent, or to HEAD with none named. A tree this folder's repo does not hold is not there yet.
async function scanTree($: Engine, target: string[], { tree, parent, paths = [] }: Tree): Promise<Found[]> {
  const git = gitIn($, target)
  const isThere = async (name: string) => (await git('rev-parse', '--verify', '--quiet', name)).exitCode === 0

  if (!(await isThere(`${tree}^{tree}`))) {
    return []
  }

  const from = parent === EMPTY_TREE || (await isThere(`${parent}^{commit}`)) ? parent : (await isThere('HEAD^{commit}')) ? 'HEAD' : EMPTY_TREE
  const limits = paths.some(filledPath) ? [] : paths
  const diff = (...named: string[]) => git('diff', ...DIFF, from, `${tree}^{tree}`, '--', ...named)
  const limited = await diff(...limits)
  const ran = limits.length > 0 && isOutside(limited) ? await diff() : limited

  if (ran.exitCode !== 0) {
    throw new Refusal(`git diff of a stored tree the command names failed in ${target.at(-1)} (exit ${ran.exitCode})`)
  }

  return addedLines(ran.stdout)
}

// git update-index --cacheinfo mode,id,path (or in three words) and --index-info stage an object by its id. Mode 160000 is a
// submodule's commit, which holds no content.
const stagesBlob = (word: string, i: number, rest: string[]) =>
  abbreviates(word, '--index-info', 9) || (abbreviates(word, '--cacheinfo', 4) && !/^160000(?:,|$)/.test(rest[i + 1] ?? ''))

// Whether a git config call changes which excludes file git reads.
const dropsExcludesFile = (rest: string[]) =>
  rest.some(word => /^(?:core\.excludesfile|include(?:if)?\..*path)$/i.test(word))
    ? !rest.some(word => /^(?:--)?get/.test(word))
    : rest.some(word => /^(?:--)?re(?:move|name)-section$/.test(word)) && rest.some(word => /^(?:core|include)/i.test(word))

// Variables that pick the user's own config, and files that hold it or the excludes file it names.
const USER_CONFIG = '(?:HOME|XDG_CONFIG_HOME|USERPROFILE|GIT_CONFIG\\w*)'
const SETS_USER_CONFIG = new RegExp(String.raw`(?:(?<!\w)(Env:\\?)|(?<![\w$]))${USER_CONFIG}\}?\s*\+?=[^\s"')}]*|SetEnvironmentVariable\b.{0,80}?\b${USER_CONFIG}`, 'i')
const IS_USER_CONFIG = new RegExp(`^${USER_CONFIG}$`, 'i')
const NAMES_USER_CONFIG = new RegExp(String.raw`\bEnv:\\?${USER_CONFIG}\b`, 'i')
const USER_CONFIG_FILE = /\.gitconfig\b|gitignore[_-]global|global[_-]?gitignore|~[\\/]\.gitignore|gitexclude|(?<!\.)\bgit[\\/](?:ignore|config)\b/i
// Words that stand before an assignment that takes effect; echo and a commit's message are none.
const BEFORE_SET = /^(?:.*[\\/])?(?:export|declare|typeset|readonly|local|set|setx|env|sudo|doas|command|builtin|exec|nohup|nice|time|timeout|xargs|eval|wsl|cmd|pwsh|powershell|(?:ba|z|da|k)?sh|if|then|do|else|while|until|!|\$)(?:\.exe)?$|^\w+\+?=/i
const ENV = /^(.*[\\/])?env(\.exe)?$/i

// Whether an add of this line may run without the user's own config, whose excludes file hides files: a variable that picks it is
// set or unset for the rest of the line or for a git, or a step writes or removes its file.
const dropsUserConfig = (command: string) =>
  // A quoted value may hold any separator, and a line may go on in the next one.
  command.replace(/[\\`]\r?\n/g, ' ').replace(/=\s*(?:"[^"]*"|'[^']*')/g, '=Q').split(/[;&|\n]/).some(step => {
    const set = SETS_USER_CONFIG.exec(step)
    const wordsOf = (text: string) => text.split(/[\s"'(){}`]+/).filter(Boolean)
    const head = step.slice(0, set?.index ?? 0).replace(/"[^"]*"|'[^']*'/g, '')
    const words = wordsOf(head)
    // The words since the last block opened (f() { HOME=x; }).
    const [first] = wordsOf(head.split(/[(){}`]/).at(-1) ?? '')
    // PowerShell's own setting lasts for the line.
    const isLasting = set !== null && (set[1] !== undefined || /^set/i.test(set[0]) || words.some(word => /^(?:export|declare|typeset|readonly|set|setx)$/i.test(word)))
    const isSet = set !== null && (set[1] !== undefined || /^set/i.test(set[0]) || (!words.includes('commit') && (first === undefined || BEFORE_SET.test(first) || BEFORE_SET.test(words[0] ?? '') || words.some(word => ENV.test(word)))))
    const rest = set === null ? '' : step.slice(set.index + set[0].length)

    return (
      // VAR=x program sets it for that program alone.
      (isSet && (isLasting || /^[\s"'(){}`]*$/.test(rest) || /^\s*["']?\$|\$\S{1,64}\s+(?:add|stage|commit)|git|\bhub\b|sh\b.{0,80}?\s-\w*c|\b(?:xargs|env|eval)\b/i.test(rest))) ||
      ((REMOVES.test(step) || /\b(?:set|new)-item\b/i.test(step)) && NAMES_USER_CONFIG.test(step)) ||
      (USER_CONFIG_FILE.test(step) && !/\bcommit\b/.test(step) && (/>/.test(step) || REMOVES.test(step) || WRITER.test(step) || COPIER.test(step) || EDITOR.test(step)))
    )
  }) ||
  invocations(command, /^unset$/, true).some(args => args.some(word => IS_USER_CONFIG.test(word))) ||
  invocations(command, ENV, true).some(args => {
    const program = args.findIndex(word => unread(word) || (/\bgit\b/.test(word) && !/^\w+=/.test(word)))

    return args.slice(0, Math.max(0, program)).some((word, i) => {
      const [, name = /^(?:-[0iv]*u|--unset)$/.test(args[i - 1] ?? '') ? word : ''] = /^(?:-[0iv]*u|--unset=)(\w+)$/.exec(word) ?? []

      return /^-(?:[0v]*i\w*)?$|^--ig/.test(word) || IS_USER_CONFIG.test(name)
    })
  })

// The commits a command makes, and where: undefined when it makes none. `atTop` holds the lines git runs from the repo's top.
// `says` is where a commit is made that adds a message only (a merge's -m, commit-tree of HEAD's tree).
async function plan($: Engine, command: string, bases: string[][], isAnyAlias: boolean, placed: Place, atTop: string[] = []) {
  // A home or config folder set for the call (HOME=/tmp/h git ci) holds a config this guard's own git does not read.
  const mayAlias = isAnyAlias || /alias\.|GIT_CONFIG|\binclude\.path|\bincludeif\.|\b(?:HOME|XDG_CONFIG_HOME|USERPROFILE)\s*=/i.test(command)

  let scope: Scope = {}
  let isCommit = false
  let isDirUnread = false
  let isAddUnread = false
  let isBlobStaged = false
  let isUnhidden = dropsUserConfig(command)
  const says: string[][] = []
  const trees: Tree[] = []
  const loads: Tree[] = []
  const globals: string[][] = []
  const adds: string[][] = []
  const inits: string[][] = []
  // Each path as this guard's own git takes it (/c/x is C:/x).
  const placedIn = (one: Scope): Scope => ({
    ...one,
    tracked: Array.isArray(one.tracked) ? one.tracked.map(placed) : one.tracked,
    untracked: Array.isArray(one.untracked) ? one.untracked.map(placed) : one.untracked,
  })

  // How many aliases that other aliases name are followed: past it the commit is denied, as each is looked up in every folder.
  const budget = { left: 16, asked: askedIn.get(placed) ?? (new Map() as Asked) }
  askedIn.set(placed, budget.asked)

  const calls = [...gitCallsIn(command).map(readGit), ...atTop.flatMap(gitCallsIn).map(args => ({ ...readGit(args), isAtTop: true }))]

  for (const own of calls) {
    for (const meant of await expand($, { ...own, globals: own.globals.map(placed), isCorrected: own.isCorrected || /autocorrect/i.test(command) }, bases, mayAlias, budget)) {
      const call = { ...meant, globals: meant.globals.map(placed) }
      const tree = call.command === 'commit-tree' ? (call.rest.find((word, i) => !word.startsWith('-') && !/^-[pmF]$/.test(call.rest[i - 1] ?? '')) ?? '') : undefined

      // git update-index --add stages a new file as git add -f does, ignored or not.
      const isIndex = call.command === 'update-index'
      const staged = call.command === 'add' || call.command === 'stage' || (isIndex && call.rest.some(word => abbreviates(word, '--add', 4))) ? { ...addScope(call.rest), ...(isIndex && { ignored: true }) } : isIndex ? indexScope(call.rest) : undefined

      isUnhidden ||= (call.isUnhidden === true && staged !== undefined) || (call.command === 'config' && dropsExcludesFile(call.rest))
      loads.push(...loadsOf(call))
      isBlobStaged ||= (isIndex && call.rest.some(stagesBlob)) || (call.command === 'read-tree' && call.rest.some(filled))

      if (tree !== undefined) {
        // Its message is committed whatever its tree is.
        trees.push(...treesOf(call, tree, command))
        says.push(call.globals)
        scope = merge(scope, { read: commitScope(call.rest).read })
      }

      if (call.isUnread || call.command === 'commit' || (call.command !== undefined && CONTINUES.test(call.command) && call.rest.some(word => abbreviates(word, '--continue', 5)))) {
        isCommit = true
        isDirUnread ||= call.isDirUnread
        globals.push(call.globals)
        scope = merge(scope, call.command === 'commit' ? placedIn(commitScope(call.rest)) : call.isUnread ? { tracked: 'all' } : {})
      } else if (
        tree !== undefined &&
        // Any tree but HEAD's (or another commit's, x^{tree}) may be one write-tree made from the index, in this call or an earlier one.
        !(await isCommitTree($, tree, command, bases, call.globals))
      ) {
        // commit-tree of the tree write-tree makes from the index commits the index: git commit-tree $(git write-tree) -p HEAD.
        isCommit = true
        globals.push(call.globals)
      } else if (call.command === 'am' && !call.rest.some(word => /^--(abort|skip|quit|show-current-patch)/.test(word))) {
        // git am commits each patch it is handed, its message too: the patches are read whole.
        isCommit = true
        globals.push(call.globals)
        // With no file named it reads stdin: a redirected file (git am < x.patch) is read; a pipe cannot be (Codex review).
        const named = call.rest.filter(word => !word.startsWith('-'))
        const redirected = named.length > 0 ? [] : redirectedIn(command)

        if (named.length === 0 && redirected.length === 0) {
          throw new Refusal('git am reads its patch from a pipe or stdin, which this guard cannot read. Pass the patch file by name')
        }

        scope = merge(scope, { read: [...named, ...redirected] })
      } else if (
        call.command === 'submodule' &&
        call.rest.includes('foreach') &&
        // Its command is read as one of its own too: an alias (git ci), a dashed program, a word the shell fills in.
        (call.rest.some(word => filled(word) || /commit|--con|\bam\b/.test(word)) ||
          (await plan($, call.rest.slice(call.rest.indexOf('foreach') + 1).filter(word => !word.startsWith('--')).join(' '), bases, isAnyAlias, placed))?.isCommit === true)
      ) {
        throw new Refusal('git submodule foreach commits in each submodule, folders this guard does not read. Commit in each one with git -C <submodule> commit')
      } else if (call.command === 'fast-import' || call.command === 'mktag') {
        // It stores what its stream holds.
        const streams = streamsOf(command, call.command)

        if (streams === undefined) {
          throw new Refusal(`git ${call.command} reads what it stores from a pipe or stdin, which this guard cannot read. Write it to a file and redirect it (git ${call.command} < file)`)
        }

        says.push(call.globals)
        scope = merge(scope, { read: streams })
      } else if (
        (call.command === 'merge' || call.command === 'tag' || (call.command === 'notes' && /^(add|append|edit)$/.test(call.rest.find((word, i) => !word.startsWith('-') && call.rest[i - 1] !== '--ref') ?? ''))) &&
        call.rest.some(word => /^(?:-[a-zA-Z]*[mF]|--(?:mes|fil|tra))/.test(word))
      ) {
        // A merge that commits on its own, a tag or a note: the message it is given is new, and is pushed.
        const read = commitScope(call.rest).read ?? []

        says.push(call.globals)
        scope = merge(scope, { read: call.command !== 'merge' && isFromLog(command) ? read.filter(file => file !== '-' && !unread(file) && !file.startsWith('<')) : read })
      } else if (call.command === 'init') {
        const dir = call.rest.find((word, i) => !word.startsWith('-') && !INIT_VALUED.test(call.rest[i - 1] ?? ''))
        inits.push([...call.globals, ...(dir === undefined ? [] : ['-C', placed(dir)])])
      } else if (staged !== undefined) {
        const added = placedIn(staged)

        isAddUnread ||= call.isTreeUnread === true

        if (call.isDirUnread || call.isAtTop) {
          // In a folder this guard does not know, every file counts.
          scope = merge(scope, { ...added, tracked: 'all', untracked: added.untracked && 'all' })
          adds.push(call.globals)
        } else {
          // An add in its own folder (git -C sub add key.txt) names paths from there, not from the commit's: that folder is read too.
          adds.push(call.globals)
          scope = merge(scope, call.globals.length > 0 ? { ...added, tracked: 'all', untracked: andFolder(added.untracked) } : added)
        }
      }
    }
  }

  return isCommit || says.length > 0 ? { scope: { ...scope, isUnhidden }, isBlobStaged, globals, adds, isDirUnread: isDirUnread || (isCommit && isAddUnread), inits, says, trees: isCommit ? [...trees, ...loads] : trees, isCommit: isCommit || trees.length > 0 } : undefined
}

export const register: Register = on => {
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    // run_in_terminal runs in its cwd, or in a reused tab (tab_id) whose folder an earlier command may have changed: read
    // as a cd there first, an unknown folder as one the shell fills in.
    const command = PREVIEWS.includes(e.tool)
      ? launchCommandOf(e as never, await $.fs.read(`${await $.session.cwd()}/.claude/launch.json`).then(String, () => undefined))
      : `${inUnknownFolder(e as never) ? 'cd "$TERMINAL_TAB_DIR" && ' : ''}${commandOf({ ...e, command: String((e as { command?: unknown }).command ?? '') } as never)}`

    if (command === '') {
      return next(e)
    }

    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const isRead = isPlainRead(e.tool, (e as { command?: unknown }).command)
    const [rule, why] =
      (await (isRead ? Promise.resolve(undefined) : apiCommit($, command))
        .then(async denial => {
          if (isRead) return undefined
          // echo body.md | xargs gh gist create
          const filled = filledXargs(command)

          return denial ?? (await hostText($, command)) ?? (filled === command ? undefined : await hostText($, filled)) ?? check($, e.tool, command)
        })
        .catch(refused)) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: why === '' ? 'allow' : 'deny', reason: why && `${why}${outsideSandbox(e)}`, input: loggable(command) })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const why = 'its guard failed, so the commit was not checked for secrets.'
    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: why, input: loggable(String((e as { command?: unknown }).command ?? '')) })

    return { deny: `${$.plugin.name}: ${why}` }
  })

  // An MCP tool that commits what it is handed (GitHub's push_files and create_or_update_file): every string of its input is
  // read, the files' content and the message alike.
  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }
    const name = snakeCase(tool)
    // A tool named only commit may be a database's: one that is handed no folder and no message is.
    const isLocal = MCP_GIT_COMMIT.test(name) && (/git/i.test(tool) || Object.keys(input).some(key => MCP_REPO.test(key) || /message|msg|title|subject/i.test(key)))

    const isText = MCP_TEXT.test(name) || MCP_HOST_TEXT.test(name)

    if (!isLocal && !isText && ((!MCP_COMMIT.test(name) && !MCP_HOST_COMMIT.test(name)) || isLocalEdit(name, input))) {
      return next(e)
    }

    // Content handed over in base64 is committed decoded.
    const handed = stringsOf(/__edit_file$/i.test(name) ? withoutOld(input) : input)
    const names = [...new Set([asText(handed.join('\n')), ...handed.map(decoded)].flatMap(sensitiveIn))]
    const [what, fix] = whatIn(names)
    const denial: Denial | undefined =
      names.length > 0
        ? [names.every(isPii) ? 'pii-in-mcp-commit' : 'secret-in-mcp-commit', `this call would ${isText ? 'publish' : 'commit'} ${what} (${names.join(', ')}). ${fix}`]
        : isLocal
          ? await mcpGitCommit($, tool, input).catch(refused)
          : undefined

    if (denial === undefined) {
      return next(e)
    }

    const [rule, why] = denial
    const out = await settle($, { tool, rule, decision: 'deny', reason: why })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const why = 'its guard failed, so the commit was not checked for secrets.'
    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: why })

    return { deny: `${$.plugin.name}: ${why}` }
  })
}

// git-commit and gitCommit are git_commit.
const snakeCase = (tool: string) => tool.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_')
// repo_create_commit, create_or_update_file_contents and a git blob or tree commit what they are handed; a gist publishes it.
const MCP_COMMIT = /^mcp__.+__(?:\w+_)?((?:push|commit)_(?:\w+_)?files?(?:_\w+)?|create_or_update_(?:\w+_)?files?(?:_\w+)?|(?:create|edit|update)_(?:repo(?:sitory)?_)?file(?:_contents?)?|create_(?:git_)?(?:commits?(?:_on_\w+)?|blobs?|trees?)|(?:create|update|edit)_(?:gist|snippet)|(?:gist|snippet)_(?:create|update|edit))$/i
// On a server named for a git host, any name that writes files does (upload_file, create_new_file, update_files).
const MCP_HOST_COMMIT = /^mcp__(?:(?!__).)*(?:git_?hub|git_?lab|gitea|forgejo|gogs|codeberg|bitbucket|azure_?devops)(?:(?!__).)*__(?:\w+_)?(?:push|commit|create|update|edit|add|upload|write|put|replace)_(?:\w+_)?(?:files?|commits?|contents?)(?:_\w+)?$/i
// The text of a tag, release or pull request, on any server, and of an issue, comment or review on a git host's: anybody who can read the
// repo reads it, and a deleted one stays in the mails sent for it.
const MCP_TEXT =
  /^mcp__.+__(?:\w+_)?(?:(?:create|update|edit|open|publish|draft|submit|merge|accept)_(?:\w+_)?(?:pull_request|merge_request|pr|mr|release|annotated_tag|git_tag)(?:_\w+)?|(?:pull_request|merge_request|pr|mr|release)_(?:create|update|edit|write|open|publish|merge))$/i
// On a git host's server, or the git one, any name with a word that writes (merge_pull_request, wiki_create_or_update_page), but for one
// that starts by reading.
const MCP_HOST_TEXT =
  /^mcp__(?:git|(?:(?!__).)*(?:git_?hub|git_?lab|gitea|forgejo|gogs|codeberg|bitbucket|azure_?devops)(?:(?!__).)*)__(?!(?:\w+_)?(?:get|list|search|read|download|fetch|view)(?:_|$))(?:\w+_)?(?:create|update|edit|add|submit|post|reply|write|merge|accept|open|draft|publish|comment|assign|upsert|set)(?:_\w+)?$/i
// A local server's edit_file changes a file on this disk and commits nothing; one told its repo or branch does.
const isLocalEdit = (name: string, input: Record<string, unknown>) =>
  /__edit_file$/i.test(name) && /^mcp__(?:(?!__).)*(?:file_?system|desktop_?commander|serena|jet_?brains)/i.test(name) && !Object.keys(input).some(key => /^(?:owner|repo|branch|message|commit_?message)$/i.test(key))
// What an edit takes out (old_str, oldText) is not committed by it.
const OLD_TEXT = /^old_?(?:str|string|text|content)$/i
const withoutOld = (value: unknown): unknown =>
  Array.isArray(value)
    ? value.map(withoutOld)
    : value !== null && typeof value === 'object'
      ? Object.fromEntries(Object.entries(value).filter(([key]) => !OLD_TEXT.test(key)).map(([key, one]) => [key, withoutOld(one)]))
      : value
const stringsOf = (value: unknown): string[] =>
  typeof value === 'string'
    ? [value]
    : Array.isArray(value)
      ? value.flatMap(stringsOf)
      : value !== null && typeof value === 'object'
        ? Object.values(value).flatMap(stringsOf)
        : []

// The rule a deny is logged under, and the text the model is shown.
type Denial = [rule: string, why: string]

const refused = (error: unknown): Denial => {
  if (error instanceof Refusal) {
    return ['check-failed', `could not check the commit for secrets: ${error.message}.`]
  }

  // Under the rule of a guard that failed, which observe mode does not let run.
  if (error instanceof Unreadable) {
    return ['guard-failed', `${error.message}, so it is not run unread. Write it more simply, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  throw error
}

// A Git MCP server's tool that commits a local repo (mcp-server-git's git_commit); one that reads a commit (get_commit) is none.
const MCP_GIT_COMMIT = /^mcp__.+__(?:git_)?(?:(?:add|stage)_(?:(?:and|or)_)?)?commit(?:_(?:changes|staged|index|all|repo|and_push))?$/i
const MCP_REPO = /^(?:(?:repo|repository|project)_?(?:path|dir)|path|directory|dir|cwd|working_?dir(?:ectory)?)$/i

// It commits the index, and the files it is handed, or all of them, where it stages too. The repo is the folder it names, or
// the session's when it names none.
async function mcpGitCommit($: Engine, tool: string, input: Record<string, unknown>): Promise<Denial | undefined> {
  const entries = Object.entries(input)
  const named = entries.find(([key, value]) => typeof value === 'string' && value !== '' && (MCP_REPO.test(key) || (key === 'repo' && /^([A-Za-z]:)?[\\/]/.test(value))))?.[1] as string | undefined
  const files = entries.flatMap(([, value]) => (Array.isArray(value) ? stringsOf(value).filter(Boolean) : []))
  const isAll = entries.some(([key, value]) => value === true && /^(?:all|add|(?:add|stage)_?all|auto_?stage)$/i.test(key)) || (files.length === 0 && /__(?:git_)?(?:add|stage)_|_all$/i.test(snakeCase(tool)))
  const scope: Scope = isAll ? { tracked: 'all', untracked: 'all' } : files.length > 0 ? { tracked: files, untracked: files } : {}
  const target = ['-C', await $.session.cwd(), ...(named === undefined ? [] : ['-C', named])]

  if ([named ?? '', ...files].some(await sharesOf($))) {
    throw new Refusal(ON_SHARE)
  }

  if (named !== undefined && (await gitIn($, target)('rev-parse', '--absolute-git-dir')).exitCode !== 0) {
    // A folder of another version control system's (svn).
    if (!/git/i.test(tool)) {
      return undefined
    }

    throw new Refusal('the folder this call names is no repo this guard can read. Commit with git in the shell')
  }

  return denialOf(await scanRepo($, target, scope, new Set()))
}

// A git host's API commits what it is handed, without git: GitHub's PUT .../contents/<path>, its git data API (blobs, trees,
// commits) and GraphQL (createCommitOnBranch, whose mutation may sit in a file), GitLab's repository files and commits. Read
// from the parsed words, so quoting does not hide the endpoint. The body is read: the words, each body file the call names
// (size-capped), JSON escapes undone and base64 decoded (wrapped, URL-safe). A body or endpoint the shell fills in, stdin,
// a pipe into Invoke-RestMethod, a splat or a curl config file cannot be read, so it denies.
const API_COMMIT = /\/contents\/|\/git\/(?:blobs|trees|commits)\b|\/repository\/(?:files|commits)\b|\/2\.0\/repositories\/\S*\/src\b|createCommitOnBranch/i
// GraphQL commits too, on gh, hub or glab api graphql, or GitHub's or GitLab's own GraphQL URL: another site's /graphql is not one.
// The URL may stand glued to its parameter (-Uri:https://..., --url=...), name a port, or leave its scheme out.
const GRAPHQL_URL = /^(?:-\w+:|--url=)?(?:https?:\/\/)?([^/]+)\/+(?:\.\/+)*(api\/+)?graphql\b/i
const isHostGraphql = (word: string) => {
  const [, host = '', api] = GRAPHQL_URL.exec(unpercent(word)) ?? []

  return api === undefined ? /(?:^|@)api\.github\.com\.?(?::\d*)?$/i.test(host) : /github|gitlab/i.test(host) && (host.includes('.') || word.includes('://'))
}
const HOST_API = /^(.*[\\/])?(gh|hub|glab)(\.exe)?$/i
const CLIENTS: readonly (readonly [string, RegExp])[] = [
  ['host', HOST_API],
  ['curl', /^(.*[\\/])?curl(\.exe)?$/i],
  ['wget', /^(.*[\\/])?wget2?(\.exe)?$/i],
  ['httpie', /^(.*[\\/])?(http|https|xh|xhs)(\.exe)?$/i],
  ['ps', /^(Invoke-RestMethod|irm|Invoke-WebRequest|iwr)$/i],
]
// Windows PowerShell 5.1's curl and wget are Invoke-WebRequest: a call with one of its parameters, or a splat, is read as that too.
const PS_ALIAS = /^(curl|wget)$/i
const isPsCall = (args: readonly string[]) => /^@\w+$/.test(args[0] ?? '') || args.some(word => /^-(?:uri?|me(?:t(?:h(?:od?)?)?)?|inf(?:i(?:le?)?)?|bo(?:dy?)?)(?::|$)/i.test(word))
const STDIN = /^(-|\/dev\/(stdin|fd\/\d+)|\/proc\/self\/fd\/\d+|con:?)$/i
const isUnread = (word: string) => unread(word) || /[$`]/.test(word)

// curl's and gh's common options that take the next word as their value.
const TAKES_WORD = /^(?:-[a-zA-Z]*[AHebuowxmcEdFT]|--(?:user-agent|header|referer|user|cookie|cookie-jar|output|write-out|proxy|max-time|connect-timeout|jq|template|hostname|preview|cache|data(?:-\w+)?|json|form|field|raw-field))$/
// What one call sends: whether it writes, the inline values and the files of its body, and whether any of it is unreadable.
const bodyOf = (kind: string, args: readonly string[]) => {
  const values: string[] = []
  const files: string[] = []
  let isWrite = false
  // Whether a method that reads is named, and none that writes: gh and curl take the last of two.
  let isRead = false
  let isWriteNamed = false
  let isUnreadable = false
  const value = (text: string) => {
    isWrite = true
    isUnreadable ||= isUnread(text)
    values.push(text)
  }
  // A curl or gh body value: @file (or <file in a form) names a file; k=@file, k=<file too.
  const valueOrFile = (text: string, inField: boolean) => {
    const at = inField ? /^[^=]*=[@<](.*)$/.exec(text) : /^@(.*)$/.exec(text)
    at === null ? value(text) : ((isWrite = true), files.push(at[1] ?? ''))
  }

  args.forEach((word, i) => {
    const next = args[i + 1] ?? ''
    // A short option may close a cluster (curl -sd @f) or hold its value glued (-XPUT, -d@f, gh -Fcontent=@f, -iF k=@f).
    const short = word.startsWith('--') ? null : kind === 'curl' ? /^-[a-zA-Z]*?([dTFKX])(.*)$/s.exec(word) : kind === 'host' ? /^-i*([fFX])=?(.*)$/s.exec(word) : null
    const [flag = '', glued] = word.startsWith('--')
      ? (word.split(/=(.*)/s) as [string, string | undefined])
      : short !== null
        ? [`-${short[1]}`, short[2] === '' ? undefined : short[2]]
        : [word, undefined]
    const after = glued ?? next

    // PowerShell takes a parameter by any unique prefix: -Me Put, -B $x, -InF f.
    const isParam = (name: string, least: number) => abbreviates((word.split(':')[0] ?? '').toLowerCase(), name, least)

    if (/^(-X|--method|--request)$/.test(flag) || isParam('-method', 3)) {
      const method = word.includes(':') && !word.startsWith('--') && flag !== '-X' ? word.split(':')[1] ?? '' : after
      isWriteNamed ||= !/^(GET|HEAD)$/i.test(method)
      isWrite ||= /^(PUT|POST|PATCH)$/i.test(method)
      // An explicit GET or HEAD reads: its fields go in the query string (gh api -X GET ... -f ref=x). The value of another option
      // (-A -XGET) names none.
      isRead ||= /^(GET|HEAD)$/i.test(method) && !TAKES_WORD.test(args[i - 1] ?? '')
    } else if (/^-X(PUT|POST|PATCH)$/i.test(word)) {
      isWrite = true
    }

    if (kind === 'host') {
      if (flag === '--input') {
        isWrite = true
        files.push(after)
      } else if (/^(-f|-F|--field|--raw-field)$/.test(flag)) {
        // A GraphQL query names its variables with $ ($owner): only a value the shell fills in is unread there.
        if (/^query=[^@<]/.test(after)) {
          isWrite = true
          isUnreadable ||= unread(after)
          values.push(after)
        } else {
          flag === '-f' || flag === '--raw-field' ? value(after) : valueOrFile(after, true)
        }
      }
    } else if (kind === 'curl') {
      if (/^(-d|--data|--data-binary|--data-ascii|--data-urlencode|--json)$/.test(flag)) {
        // --data-urlencode name@file sends the file, as @file does.
        valueOrFile(flag === '--data-urlencode' ? after.replace(/^[^@=]*@/, '@') : after.replace(/^[^@=]*=(?=@)/, ''), false)
      } else if (/^-d./.test(word)) {
        valueOrFile(word.slice(2), false)
      } else if (flag === '--data-raw') {
        value(after)
      } else if (/^(-T|--upload-file)$/.test(flag)) {
        isWrite = true
        files.push(after)
      } else if (/^(-F|--form)$/.test(flag)) {
        valueOrFile(after, true)
      } else if (/^(-K|--config)$/.test(flag)) {
        isWrite = true
        isUnreadable = true
      }
    } else if (kind === 'wget') {
      if (/^--(body|post)-file$/.test(flag)) {
        isWrite = true
        files.push(after)
      } else if (/^--(body|post)-data$/.test(flag)) {
        value(after)
      }
    } else if (kind === 'httpie') {
      // The method is a word of its own (http PUT url); the body a field, a file (k=@f, @f), --raw, or stdin, which is not read.
      const field = /^(?:[^=:@]+:?=)?@(.*)$/.exec(word)
      isWrite ||= /^(PUT|POST|PATCH)$/i.test(word)
      field !== null ? ((isWrite = true), files.push(field[1] ?? '')) : flag === '--raw' ? value(after) : /^[^=:]+:?=/.test(word) && !/^-/.test(word) && value(word)
    } else {
      const [, colon] = word.split(/:(.*)/s)
      const given = colon ?? next

      if (isParam('-infile', 4)) {
        isWrite = true
        files.push(given)
      } else if (isParam('-body', 2)) {
        // The parser leaves an expression's value out ((Get-Content f -Raw)): no value is no literal.
        isUnreadable ||= given === '' || given.startsWith('-')
        value(given)
      } else if (/^@\w/.test(word)) {
        isWrite = true
        isUnreadable = true
      }
    }
  })

  // httpie with a method that writes and no body named reads it from stdin.
  isUnreadable ||= kind === 'httpie' && isWrite && values.length === 0 && files.length === 0

  return { isWrite: isWrite && (!isRead || isWriteNamed), values, files, isUnreadable: isUnreadable || files.some(file => file === '' || isUnread(file) || STDIN.test(file)) }
}

const unescaped = (text: string) =>
  text.replace(/\\(?:u([0-9a-fA-F]{4})|([^u]))/g, (_, hex: string | undefined, one: string) =>
    hex === undefined ? (({ n: '\n', r: '\r', t: '\t' }) as Record<string, string>)[one] ?? one : String.fromCharCode(parseInt(hex, 16)),
  )

// A form body's percent escapes undone, byte by byte.
const unpercent = (text: string) => text.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))

// Base64 runs, whitespace and \n escapes inside them taken out, the URL-safe alphabet read as the standard one.
const decoded = (text: string): string =>
  [...text.replace(/\\[nr]|\s+/g, '').matchAll(/[A-Za-z0-9+/_-]{24,}={0,2}/g)]
    .map(([run]) => {
      const body = run.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
      try {
        // Run by run: whether a file is UTF-16 is told by the NULs in its own text.
        return asText(atob(body.slice(0, body.length - (body.length % 4 === 1 ? 1 : 0))))
      } catch {
        return ''
      }
    })
    .join('\n')

// Whether a step of the command before the last one that names the file writes it: what is on disk now is then not what is sent.
// shortcut: a program that writes it on its own (python gen.py) is not known; run the write in a call of its own.
const WRITER = /(?:^|[\s\\/({])(?:tee|tee-object|out-file|set-content|add-content|sc|ac|sponge|truncate|new-item|ni|patch|unzip)(?:\.exe)?\s|\btar\s+-?[a-z]{0,8}x|::\s*(?:write|append|copy|move|replace|create|openwrite)|writeall|\bgit\s(?:.{0,200}?\s)?(?:checkout|restore)\s(?!.{0,200}?--staged)/i
const COPIER = /(?:^|[\s\\/({])(?:cp|copy|copy-item|cpi|mv|move|move-item|mi|ln|install|rsync|ren|rename-item)(?:\.exe)?\s/i
// Programs that write the file they read with -i (sed -i.bak, perl -pi, yq -i), and that name their output file in a cluster (curl -sLo f).
const EDITOR = /(?:^|[\s\\/({])(?:g?sed|perl|ruby|yq|[gm]?awk)(?:\.exe)?\s/i
const IN_PLACE = /^(?:-[pnlawsrEuzbT0-9]*i|--in-?p)/
const FETCHER = /(?:^|[\s\\/({])(?:curl|wget2?)(?:\.exe)?\s/i
const OUTPUT = /^(?:-o|-out\w*|--out[\w-]*|of)(?:[=:]|$)/i
const FETCHED = /^-[sSfLkvigIGNnORJjqcxdrKpH#0-9]*[oO]/
const isWrittenBy = (command: string, file: string) => {
  const parts = file.split(/[\\/]/)
  const base = parts.at(-1) || file
  const folder = parts.slice(0, -1).filter(part => part !== '' && part !== '.').join('/').toLowerCase()
  // The file is one mark, so a blank in its name parts no word; response-body.json is another file. A variable the line sets is
  // put in its place (F=body.json; cp x $F).
  const mark = new RegExp(`(?:(?<![\\w.-])|(?<=\\s-\\w{0,9}[oO]))${base.replace(/[^\w\s]/g, '\\$&')}(?![\\w-]|\\.\\w)`, 'gi')
  const set = new Map([...command.matchAll(/(?<![\w-])(\w{1,64})\s?=\s?["']?([^\s;&|"'$`()<>]{1,200})/g)].map(([, name = '', value = '']) => [name, value]))
  const told = command.replace(/\$(?:\{(\w{1,64})\}|(\w{1,64}))/g, (all, braced?: string, plain?: string) => set.get(braced ?? plain ?? '') ?? all)
  // A separator in quotes is the program's own text (sed 's|a|b|') or a nested line's (bash -c "x > f"): both are read.
  const isWrite = (text: string) => {
    const bare = text.replace(/["']/g, '').replace(/>[|&]/g, '>').replace(mark, '\x01')

    return bare.slice(0, Math.max(0, bare.lastIndexOf('\x01'))).split(/[;&|\n]/).some(step => {
      const words = step.replace(/(?:\b\d)?[<>]+\s*\S*/g, ' ').split(/\s+/).map(word => word.replace(/[)}]+$/, '')).filter(Boolean)
      const isIt = (word = '') => word.includes('\x01')
      const into = words.find((_, i) => /^(?:-t|--target-directory)$/.test(words[i - 1] ?? '')) ?? words.find(word => /^--target-directory=/.test(word))?.replace(/^.*?=/, '')
      const last = words.filter(word => !word.startsWith('-')).at(-1) ?? ''
      // cp z/body.json msgs/ writes msgs/body.json.
      const dest = (into ?? last).toLowerCase().split(/[\\/]/).filter(part => part !== '' && part !== '.').join('/')
      const isInto = dest === folder || (folder !== '' && dest !== '' && (dest.endsWith(`/${folder}`) || folder.endsWith(`/${dest}`)))

      return isIt(step) && (
        WRITER.test(step) ||
        (EDITOR.test(step) && words.some(word => IN_PLACE.test(word))) ||
        (COPIER.test(step) && (isIt(last) || /\s-dest/i.test(step) || (isInto && words.some(isIt)))) ||
        words.some((word, i) => (OUTPUT.test(word) || (FETCHER.test(step) && FETCHED.test(word))) && (isIt(word) || isIt(words[i + 1]))) ||
        step.split('>').slice(1).some(after => isIt(after.trim().split(/[\s<)]/)[0]))
      )
    })
  }

  return isWrite(told) || isWrite(told.replace(/"[^"]*"|'[^']*'/g, text => text.replace(/[;&|\n<>]/g, ' ')))
}

async function apiCommit($: Engine, command: string): Promise<Denial | undefined> {
  const calls = CLIENTS.flatMap(([kind, binary]) =>
    invocations(command, binary).map(args => ({ kind, args: kind === 'host' ? args.slice(args.indexOf('api') + 1) : args, isApi: kind !== 'host' || args.includes('api') })),
  )
  calls.push(...invocations(command, PS_ALIAS).filter(isPsCall).map(args => ({ kind: 'ps', args, isApi: true })))
  const unreadable: Denial = ['check-failed', 'could not check the commit for secrets: this API call to a git host commits a body or endpoint the shell fills in, reads from stdin, a pipe, a splat or a config file, which this guard cannot read. Write the body to a file and pass it by name (--input body.json).']
  const isPiped = /\|\s*(Invoke-RestMethod|irm|Invoke-WebRequest|iwr|curl|wget)\b/i.test(command)
  // httpie sends its stdin as the body, by POST when no method is named: a redirect, a here-document or a pipe into it.
  const isHttpFed = /<|\|\s*(?:\S*[\\/])?(?:https?|xhs?)\b/.test(command)
  // The parser puts a substitution's output apart from the word it fills, so a body value holding one is found in the text:
  // a header's $(gh auth token) is no body.
  const isSubstituted = /(?:\s-i*[fFd]|--field|--raw-field|--data[\w-]*|--json|--(?:body|post)-data|-Body)(?:\s+|[=:])[^\s]{0,200}?(?:\$\(|`|<\()|-Body\s*\(/i.test(command)
  const texts = [command]
  const files: string[] = []
  let isInScope = false

  for (const { kind, args, isApi } of calls) {
    const body = bodyOf(kind, args)
    const isPsPiped = kind === 'ps' && isPiped
    // An endpoint word the shell fills in, for gh, hub or glab api, may be any of them.
    // A PowerShell call whose words the shell fills in (a splat, @p) may hold the endpoint and body: the command text names it.
    const isSplat = kind === 'ps' && API_COMMIT.test(command) && !args.some(word => API_COMMIT.test(word)) && args.some(word => unread(word) || /^@\w/.test(word))
    const isEndpoint =
      isSplat ||
      args.some(word => API_COMMIT.test(word) || isHostGraphql(word)) ||
      (kind === 'host' && args.includes('graphql')) || (kind === 'host' && args.some(word => !word.startsWith('-') && isUnread(word)))

    const isFed = kind === 'httpie' && isHttpFed && !args.some(word => /^(GET|HEAD|DELETE|OPTIONS)$/i.test(word))

    if (!isApi || !isEndpoint || !(body.isWrite || isPsPiped || isSplat || isFed)) {
      continue
    }

    isInScope = true

    if (body.isUnreadable || isPsPiped || isSplat || isSubstituted || isFed) {
      return unreadable
    }

    texts.push(...args, ...body.values)
    files.push(...body.files)
  }

  if (!isInScope) {
    return undefined
  }

  const home = (await $.env.get('USERPROFILE').catch(() => undefined)) ?? (await $.env.get('HOME').catch(() => undefined)) ?? '~'
  const cwd = await $.session.cwd()
  const isMoved = invocations(command, CD, true).length > 0
  const isShare = await sharesOf($)

  for (const file of new Set(files)) {
    const isAbsolute = /^([A-Za-z]:)?[\\/]|^~(?=$|[\\/])/.test(file)

    // A cd before the call moves a relative path from the folder read here.
    if (isMoved && !isAbsolute) {
      return unreadable
    }

    if (isWrittenBy(command, file)) {
      return ['check-failed', 'could not check the commit for secrets: the same command writes the body file it sends, so what is there now is not what would be committed. Write the file in a command of its own, then make the call.']
    }

    if (isShare(file)) {
      return ['check-failed', `could not check the commit for secrets: ${ON_SHARE}.`]
    }

    const path = isAbsolute ? file.replace(/^~/, home) : `${cwd}/${file}`
    const stat = await $.fs.stat(path).catch(() => undefined)
    const shown = sensitiveIn(file).length > 0 ? 'its body file' : file

    if (stat === undefined || stat.kind !== 'file' || stat.isLink || stat.size > MOST_BYTES) {
      return ['check-failed', `could not check the commit for secrets: could not read ${shown} (missing, not a plain file, or over 4 MB).`]
    }

    const text = await $.fs.read(path).then(String, () => undefined)

    if (text === undefined) {
      return ['check-failed', `could not check the commit for secrets: could not read ${shown}.`]
    }

    texts.push(asText(text))
  }

  const names = [...new Set(texts.flatMap(text => [text, unescaped(text), unpercent(text)]).flatMap(text => [...sensitiveIn(text), ...sensitiveIn(decoded(text))]))]

  const [what, fix] = whatIn(names)

  return names.length === 0
    ? undefined
    : [names.every(isPii) ? 'pii-in-api-commit' : 'secret-in-api-commit', `this API call to a git host would commit ${what} (${names.join(', ')}). ${fix}`]
}

// gh pr create --body, gh gist create f, gh release upload v1 f, glab mr note -m: text anybody who can read the repo reads, as the MCP
// tools' (MCP_TEXT). The command is read, and the files it names that are there.
// So is what gh api and glab api send (issues/1/comments -f body=...).
// shortcut: text another program makes (python gen.py | gh ...) or a variable set in an earlier call, a file that is not there, and files
// past MOST_HOST_BYTES and MOST_KEY_BYTES of one call (a release's archive) are not read, and the call runs.
const HOST_TEXT = /^(?:pr|mr|issue|incident|release|gist|snippet|discussion|label|milestone|repo) (?:create|new|edit|update|comment|note|review|merge|close|reopen|upload)$/
// What one call's files may add up to: a hook that runs out of time lets the call through, and the commit on its line with it.
const MOST_HOST_BYTES = 1024 * 1024
// Files past those are read for keys alone, which is quick, up to this much more.
const MOST_KEY_BYTES = 4 * 1024 * 1024
// The files a reader prints into the call: --body "$(tail -n 50 f)", cat f g | gh gist create -, -F <(head f), -b (gc -Raw f), and
// PowerShell's $b = gc -Raw f.
const PRINTED = /(?<![\w-]|\bgit[ \t]|\bgh[ \t])(?:cat|tac|nl|bat|batcat|head|tail|type|gc|get-content|sed|([efz]?grep|rg)|[gm]?awk|jq|yq|cut|sort|uniq|select-string|sls|paste|fold|fmt|diff|comm|strings|pr|less|more|rev|column|expand|base64|xxd|od)(?:\.exe)?((?:[ \t]+(?:"[^"\n]{0,400}"|'[^'\n]{0,400}'|\d?>{1,2}(?:&\d|[^\s()|;&<>]{1,400})|[^\s()"'|;&<>\x60]{1,400})){1,24})[ \t]*(?=[)|;&\n\x60]|$)/gi
// $b = gc -Raw f; gh pr comment 1 -b $b: the names a PowerShell reader's text is kept in ($env:B, [string]$b, $b.x).
const KEPT_IN = /(\$[^;|\n=()]{1,80}?)[ \t]*\+?=[ \t]*(?:\[[\w.[\]]{1,40}\][ \t]*)?$/
const isUsed = (kept: string, later: string) =>
  [...kept.matchAll(/\$(?:\w{1,12}:)?\{?(\w{1,64})/g)].some(([, name = '']) => new RegExp(String.raw`[$@](?:\w{1,12}:)?\{?(?:\w{1,12}:)?${name}(?!\w)`, 'i').test(later))
// A search that prints a count or file names, no text.
// Only options known to take no value may stand before it: -eql is the pattern "ql", rg's -tcl a file type, -- ends the options.
// rg's -L follows links, and its -r and -E take a value.
const PLAIN_OPTIONS = String.raw`--(?:ignore-case|word-regexp|line-regexp|invert-match|line-number|no-ignore|hidden|fixed-strings|extended-regexp|recursive|text|no-filename|with-filename|no-messages)`
const COUNTS = new RegExp(String.raw`^(?:\s+(?:-[hHinosvwxzFPUarRE]+|${PLAIN_OPTIONS}))*\s+(?:-[hHinosvwxzFPUarRE]*[clLq]|--(?:count|files-with-matches|files-without-match|quiet))(?=\s|$)`)
const RG_COUNTS = new RegExp(String.raw`^(?:\s+(?:-[Hinosvwxz.FPUa]+|${PLAIN_OPTIONS}))*\s+(?:-[Hinosvwxz.FPUa]*[clq]|--(?:count|files-with-matches|files-without-match|quiet))(?=\s|$)`)
// What wc makes of its input is a number.
const COUNTED = /^\|\s*wc(?:[ \t]+-[clmwL]+)*[ \t]*(?=[;|)&\n"'\x60]|$)/
// Text a pipeline can keep in a variable, or hand to a later step, without a > or a program this guard follows.
const KEEPS_TEXT = /\s-(?:ov|outv\w*|pv|pipelinev\w*|outb\w*|ob)(?![\w-])|(?<![\w-])(?:set-variable|sv|new-variable|nv|mapfile|readarray|exec|coproc|start-transcript|alias|set-alias|sal|new-alias|function)(?![\w-])|(?:^|[;&|\n]|\b(?:do|then|while)\s)\s*read\s|\w\s?\(\)\s*\{/i
// A pipeline that shows a file on the screen and hands it on nowhere: cat f | head -5; gh pr create. Every stage is one known to print
// only, so a program nobody listed (sponge, dd, pandoc) counts as handing it on.
const SHOWN_ONLY = /^(?:[ \t]*\|[ \t]*(?:(?:head|tail|wc|cut|nl|cat|[efz]?grep)(?:[ \t]+(?:[\w.,:=/+-]{1,80}|"[\w .,:=/+-]{0,80}"|'[\w .,:=/+-]{0,80}'))*|(?:sort|uniq)(?:[ \t]+-[a-np-zA-Z]{1,8})*|less|more|out-null|out-host|(?:select-object|select|measure-object|measure)(?:[ \t]+-(?:first|last|skip|line|word|character)(?:[ \t]+\d{1,9})?)*))+[ \t]*(?=;|&&|\n|$)/i
const isApart = (command: string, before: string, rest: string) =>
  SHOWN_ONLY.test(rest) && !/[({]|(?<![\w-])(?:do|then|else)(?![\w-])/.test(command) && (/(?:^|[;\n]|&&|\|\|)[ \t]*$/.test(before) || (KEPT_IN.test(before) && /(?:^|[;\n])[ \t]*\$[^;|\n]*$/.test(before) && !isUsed(KEPT_IN.exec(before)?.[1] ?? '', rest)))
// Which characters stand in a $( ), <( ) or backticks, or in a group or loop whose output goes on: { cat f; } | gh, for ...; done > f.
const handedOn = (command: string): ((at: number) => boolean) => {
  const steps = new Int32Array(command.length + 2)
  const mark = (from: number, to: number) => {
    steps[from] = (steps[from] ?? 0) + 1
    steps[to] = (steps[to] ?? 0) - 1
  }
  const open: { at: number; isSub: boolean }[] = []
  const goesOn = /[ \t]*(?:\|(?!\|)|>(?![ \t]*(?:\/dev\/null|\$null|&)))/y
  const isPiped = (end: number) => {
    goesOn.lastIndex = end

    return goesOn.test(command)
  }

  for (const { 0: char, index } of command.matchAll(/[()]/g)) {
    if (char === '(') {
      open.push({ at: index, isSub: /[$<>@]/.test(command[index - 1] ?? '') })
      continue
    }

    const from = open.pop()

    from !== undefined && (from.isSub || isPiped(index + 1)) && mark(from.at, index)
  }

  open.filter(({ isSub }) => isSub).forEach(({ at }) => mark(at, command.length))

  const ticks = [...command.matchAll(/(?<!\\)\x60/g)].map(({ index }) => index)

  ticks.forEach((at, i) => i % 2 === 0 && mark(at, ticks[i + 1] ?? command.length))

  const first = /(?:^|[\s;&|(])(?:\{|(?:do|then|else)(?![\w-]))/.exec(command)
  const last = first === null ? undefined : [...command.matchAll(/(?:\}|(?<![\w-])(?:done|fi|esac)(?![\w-]))/g)].filter(({ 0: { length }, index }) => isPiped(index + length)).at(-1)

  first !== null && last !== undefined && last.index > first.index && mark(first.index, last.index)

  for (let i = 1; i < steps.length; i++) {
    steps[i] = (steps[i] ?? 0) + (steps[i - 1] ?? 0)
  }

  return at => (steps[at] ?? 0) > 0
}
// A token read for the CLI itself is not published: GH_TOKEN=$(cat f) gh pr create, cat f | gh auth login --with-token.
const FOR_LOGIN = /(?:token|key|pat|pass\w*|secret)["']?[ \t]*=[ \t]*["']?\$?\([ \t]*$/i
// [IO.File]::ReadAllText('f')
const DOTNET_READ = /::\s*(?:readalltext|readalllines|readlines|readallbytes|opentext)\s*\(\s*(["']?)([^"'()\n,]{1,400})\1/gi
const printedIn = (command: string) => {
  const isHandedOn = handedOn(command)
  const isKeeping = KEEPS_TEXT.test(command)
  // for f in a b; do cat $f, and F=a; cat $F: the words a name may stand for.
  const named = [...command.matchAll(/(?<![\w-])(?:for\s+(\w{1,64})\s+in\s+([^;\n]{1,2000})|(\w{1,64})=("[^"\n$]{1,400}"|'[^'\n]{1,400}'|[^\s;&|"'$()]{1,400}))/g)]
    .slice(0, 64)
    .map(([, loop, list = '', name = loop ?? '', value = list]) => ({ isIn: new RegExp(String.raw`\$\{?${name}(?!\w)`), value }))
  const valuesOf = (words: string) => (words.includes('$') ? named.flatMap(({ isIn, value }) => (isIn.test(words) ? filesIn(value) : [])) : [])

  return [
    ...[...command.matchAll(DOTNET_READ)].map(([, , file = '']) => file.trim()),
    ...[...command.matchAll(PRINTED)].flatMap(({ 0: stage, 1: search, 2: words = '', index }) => {
      const end = index + stage.length
      const rest = command.slice(end, end + 2000)
      const before = `${index > 100 ? 'x' : ''}${command.slice(Math.max(0, index - 100), index)}`
      const isLogin = rest.startsWith(')') ? FOR_LOGIN.test(before) : /^\|\s*\S{0,200}(?:gh|glab)(?:\.exe)?["']?\s+auth\s/i.test(rest)
      const isCount = search !== undefined && (/^rg$/i.test(search) ? RG_COUNTS : COUNTS).test(words)
      const isPublished = () =>
        isKeeping || (!COUNTED.test(rest) && (isHandedOn(index) || (/^[)|\x60]/.test(rest) ? !isApart(command, before, rest) : isUsed(KEPT_IN.exec(before)?.[1] ?? '', command.slice(end)))))

      return isLogin || isCount || !isPublished() ? [] : [...filesIn(words), ...valuesOf(words)]
    }),
  ]
}
const filesIn = (words: string) =>
  (words.match(/"[^"\n]*"|'[^'\n]*'|[^\s"']+/g) ?? []).flatMap(word => {
    const bare = word.replace(/^-\w+:(?=.)|^if=(?=.)/, '').replace(/["'\x60]/g, '')

    return bare.startsWith('-') ? [] : [bare, ...(bare.includes(',') ? bare.split(',') : [])]
  })
// What a file is made from on the same line: tail log > c.md; gh pr comment 1 -F c.md, cp log c.md, and what that was made from.
const MOST_STEPS = 256
const nameIn = (path: string) => path.replace(/^.*[\\/]/, '')
// cp -r out c: c/log.txt is out/log.txt, or c/out/log.txt where c was there before.
const copiedInto = (step: string, file: string) => {
  const words = COPIER.test(step) ? filesIn(step.replace(/[|<>]/g, ' ')).map(word => word.replace(/[\\/]+$/, '')) : []
  const dest = words.at(-1) ?? ''

  if (dest === '' || !file.replaceAll('\\', '/').startsWith(`${dest.replaceAll('\\', '/')}/`)) {
    return []
  }

  const rest = file.slice(dest.length + 1)

  return words.slice(0, -1).flatMap(from => [`${from}/${rest}`, ...(rest.replaceAll('\\', '/').startsWith(`${nameIn(from)}/`) ? [`${from}${rest.slice(nameIn(from).length)}`] : [])])
}
const madeFrom = (command: string, files: string[]) => {
  const steps = files.length > 0 ? pipelinesOf(command).map(stages => stages.map(({ raw }) => raw).join('|')).filter(step => step.length < 4000) : []
  const found = new Set<string>()
  let named = files

  // c.md from b.md, b.md from body.md: a few links are followed.
  for (let i = 0; i < 4 && named.length > 0; i++) {
    const plain = [...new Set(named.filter(file => !unread(file) && file !== '' && file.length < 1000 && !/^[-$]/.test(file)))].slice(0, 16)
    const names = plain.map(file => nameIn(file).toLowerCase())
    const isInFolder = plain.some(file => /[\\/]/.test(file))
    const some = steps.filter(step => names.some(name => step.toLowerCase().includes(name)) || (isInFolder && COPIER.test(step))).slice(0, MOST_STEPS)

    named = some
      .flatMap(step => [
        // wc's count is all that is written where nothing before it writes.
        ...(!/\|\s*wc(?:\s+-\w+)*\s*>[^|]*$/.test(step) || /(?<![\w-])(?:tee|sponge|tee-object)(?![\w-])/i.test(step)) && plain.some(file => !filled(file) && isWrittenBy(`${step}\ngh ${file}`, file)) ? filesIn(step.replace(/[|<>]/g, ' ')) : [],
        ...plain.flatMap(file => copiedInto(step, file)),
      ])
      .filter(file => !found.has(file) && !files.includes(file))
    named.forEach(file => found.add(file))
  }

  return [...found]
}
// The files a path with wildcards names: dist/*, */dist/key.txt, **/*.log. A set in brackets counts as any character.
const MOST_GLOB = 1000
const MOST_GLOB_FOLDERS = 500
async function globbed($: Engine, path: string): Promise<string[]> {
  const parts = path.split(/[\\/]+/)
  const start = parts.findIndex(part => /[*?[]/.test(part))

  if (start < 0 || path.length > 1000 || parts.some(part => /[$\x60%]/.test(part))) {
    return []
  }

  const tooMany = () => {
    throw new Refusal('a wildcard names more files than this guard reads. Name the files to publish')
  }
  let listings = 0
  const list = async (dir: string) => {
    ++listings > MOST_GLOB_FOLDERS && tooMany()

    return (await $.fs.list(dir || '.').catch(() => [])).filter(one => !one.isLink)
  }
  let dirs = [start === 0 ? '' : `${parts.slice(0, start).join('/')}/`]

  for (const [i, part] of parts.slice(start).entries()) {
    const isLast = start + i === parts.length - 1

    if (part === '**' && !isLast) {
      // Any depth, and none.
      for (let at = 0; at < dirs.length; at++) {
        dirs.push(...(await list(dirs[at] ?? '')).filter(one => one.kind === 'dir' && one.name !== '.git').map(one => `${dirs[at]}${one.name}/`))
      }
    } else if (!/[*?[]/.test(part)) {
      dirs = dirs.map(dir => `${dir}${part}${isLast ? '' : '/'}`)
    } else {
      // Past three stars a match can take too long: every file that starts as the name does is read instead.
      const short = part.replace(/\[(?:\[:\w+:\]|[^\]])*\]?/g, '?').replace(/\*+/g, '*').split('*')
      const like = new RegExp(`^${(short.length > 4 ? `${short[0]}*` : short.join('*')).replace(/[.+^$(){}|\\\]]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '.')}$`, 'i')
      const next: string[] = []

      for (const dir of dirs) {
        next.push(...(await list(dir)).filter(one => one.kind === (isLast ? 'file' : 'dir') && like.test(one.name)).map(one => `${dir}${one.name}${isLast ? '' : '/'}`))
      }

      dirs = next
    }

    dirs.length > MOST_GLOB && tooMany()
  }

  return dirs
}
async function hostText($: Engine, command: string): Promise<Denial | undefined> {
  // What an API call sends, and the files it names. Its headers are not published.
  const sent = invocations(command, HOST_API).flatMap(args => (args.includes('api') ? [bodyOf('host', args.slice(args.indexOf('api') + 1))] : [])).filter(body => body.isWrite)
  const calls = invocations(command, HOST_API).flatMap(args => {
    const words = args.filter((word, i) => !word.startsWith('-') && !/^(-R|--repo|--hostname)$/.test(args[i - 1] ?? ''))

    return HOST_TEXT.test(words.slice(0, 2).join(' ')) && !onlyShows(args) ? [{ args, group: words[0] ?? '' }] : []
  })

  if (calls.length === 0 && sent.length === 0) {
    return undefined
  }

  const named = [
    ...sent.flatMap(body => body.files),
    ...calls.flatMap(({ args, group }) =>
      args.flatMap((word, i) => {
        const [, glued] = /^(?:-F|--(?:body|notes|description)-file=?)([\s\S]+)$/.exec(word) ?? []

        return /^(-F|--(?:body|notes|description)-file)$/.test(args[i - 1] ?? '') || (/^(?:gist|snippet|release)$/.test(group) && !word.startsWith('-')) ? [word.replace(/#[^#]*$/, '')] : glued === undefined ? [] : [glued]
      }),
    ),
    ...printedIn(command),
    // gh gist create - < f
    ...redirectedIn(command),
  ]
  const files = [...named, ...madeFrom(command, named)]
  const home = (await $.env.get('USERPROFILE').catch(() => undefined)) ?? (await $.env.get('HOME').catch(() => undefined)) ?? '~'
  const cwd = await $.session.cwd()
  const isAbsolute = (path: string) => /^([A-Za-z]:)?[\\/]|^~(?=$|[\\/])/.test(path)
  const placed = (dir: string, path: string) => (isAbsolute(path) ? path.replace(/^~/, home) : `${dir}/${path}`)
  const dirs = [cwd, ...invocations(command, CD, true).flatMap(args => args.filter(word => !word.startsWith('-') && !filled(word)).map(dir => placed(cwd, dir)))].slice(0, 8)
  const isShare = await sharesOf($)
  const names = new Set([
    ...sensitiveIn(calls.length > 0 ? command : command.replace(/(?<=\s)(?:-H|--header)[ \t=]*(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)/g, ' ')),
    ...sent.flatMap(body => body.values.flatMap(sensitiveIn)),
  ])
  let left = MOST_HOST_BYTES
  let leftForKeys = MOST_KEY_BYTES

  for (const file of [...new Set(files)].filter(one => one !== '' && !filledPath(one) && !STDIN.test(one) && !DEVICE.test(one)).slice(0, 256)) {
    if (isShare(file)) {
      return ['check-failed', `could not check what this call publishes for secrets: ${ON_SHARE}.`]
    }

    const isGlob = filled(file)

    for (const path of (await Promise.all([...new Set(dirs.map(dir => placed(dir, file)))].map(async one => (isGlob ? globbed($, one) : [one])))).flat()) {
      const stat = await $.fs.stat(path).catch(() => undefined)
      const isWhole = stat !== undefined && stat.size <= left

      if (stat?.kind === 'file' && (isWhole || stat.size <= leftForKeys)) {
        isWhole ? (left -= stat.size) : (leftForKeys -= stat.size)
        const text = asText(await $.fs.read(path).then(String, () => ''))

        ;(isWhole ? sensitiveIn(text) : secretsIn(text)).forEach(name => names.add(name))
      }
    }
  }

  const found = [...names]
  const [what, fix] = whatIn(found)

  return found.length === 0 ? undefined : [found.every(isPii) ? 'pii-in-host-text' : 'secret-in-host-text', `this call would publish ${what} (${found.join(', ')}). ${fix}`]
}

// A commit in a container, on another machine, or in WSL's own folders is made from files this guard's git does not see: the
// folder it would read here is another one.
async function refuseRemote($: Engine, command: string, bases: string[][], placed: Place) {
  const commits = async (line: string) => /git|hub|\$/i.test(line) && (await plan($, line, bases, false, placed))?.isCommit === true

  for (const line of [...invocations(command, REMOTE, true).map(lineOf), ...heredocsOf(command, REMOTE)]) {
    if (await commits(line)) {
      throw new Refusal('it commits on another machine or in a container, whose files this guard does not read. Commit in a folder of this machine')
    }
  }

  const wsl = invocations(command, WSL, true)
  // wsl ~, and its --cd.
  const starts = wsl.flatMap(words => words.filter((word, i) => word === '~' || words[i - 1] === '--cd' || word.startsWith('--cd=')).map(word => word.replace(/^--cd=/, '')))

  for (const line of [...wsl.map(lineOf), ...heredocsOf(command, WSL)]) {
    const moves = invocations(line, CD, true).map(args => args.find(word => !word.startsWith('-')) ?? '~')

    // Its /mnt/c is this machine's C:\, and a folder without a / at its start is one from there.
    if ([...starts, ...moves, ...gitCallsIn(line).flatMap(args => readGit(args).globals)].some(dir => /^~|^\/(?!mnt\/[a-z](?:\/|$))/i.test(dir)) && (await commits(line))) {
      throw new Refusal("it commits in a folder of WSL's own, which this guard does not read. Commit in a folder under /mnt, or from a WSL session")
    }
  }
}

// The here-documents handed to a program (ssh box <<'EOF'), which it reads as commands.
const heredocsOf = (command: string, binary: RegExp) => {
  const opened = [...command.matchAll(/^(.*)<<-?[ \t]*(['"]?)(\w+)\2.*\n/gm)].filter(([, before = '']) =>
    (before.split(/[;&|(]+/).at(-1) ?? '').split(/\s+/).some(word => binary.test(word)),
  )

  // Each may hold the rest of the command: a bound on them bounds the reading.
  if (opened.length > MOST_REPOS) {
    throw new Refusal('it hands too many here-documents to another machine. Run the commit in a command of its own')
  }

  return opened.map(({ 0: line, 3: tag = '', index }) => {
    const body = command.slice(index + line.length)
    const close = body.search(new RegExp(`^[ \\t]*${tag}[ \\t]*$`, 'm'))

    return close < 0 ? body : body.slice(0, close)
  })
}

const DEVICE = /^\/(dev|proc|sys)\//

// The steps of a Bash line up to its last git commit, and those after it: undefined unless every step up to there is a plain one, run once and
// in order (no block, function, substitution, variable, redirection, pipe or &). What stands after it moves no commit.
const PLAIN_STEPS = /(?:"(?:[^"\\$\x60]|\\[^])*"|'[^']*'|&&|\|\||[;\n]|[^"'\\\x60$(){}<>#;&|\n])*/y
const splitAtCommit = (line: string): [head: string, tail: string] | undefined => {
  PLAIN_STEPS.lastIndex = 0
  const plain = PLAIN_STEPS.exec(line)?.[0] ?? ''
  const bare = plain.replace(/"(?:[^"\\]|\\[^])*"|'[^']*'/g, quoted => 'Q'.repeat(quoted.length))
  const end = [...bare.matchAll(/(?:^|&&|\|\||[;\n])[ \t]*git[ \t](?=[^;&|\n]*?\bcommit\b)[^;&|\n]*(?=&&|\|\||[;\n])/g)].map(step => step.index + step[0].length).at(-1)

  return end === undefined || /(?:^|[\s;&|])(?:if|then|else|elif|for|while|until|do|select|case|function|trap|alias|eval|exec|coproc|time)(?=[\s;&|]|$)/.test(bare.slice(0, end)) ? undefined : [line.slice(0, end), line.slice(end)]
}

// Why the command must not run, or undefined. A Refusal says why it could not be checked.
async function check($: Engine, tool: string, written: string): Promise<Denial | undefined> {
  const placed = await placesOf($, tool, written)
  const given = withLiterals(plainXargs(written), tool)
  // The lines package managers, inline code, xargs and git run stand after the command, so their folders, calls and messages are read as
  // its own.
  const scripts = await packageScripts($, given, placed)
  const code = codeLines(given)
  const run = [given, ...packageLines(given), ...xargsLines(given), ...(MAY_COMMIT.test([given, ...code].join('\n')) ? code : []), ...scripts].join('\n\n')
  const own = gitLines(run)
  const atTop = own.length === 0 ? [] : [...own, ...packageLines(own.join('\n\n'))]
  const command = [run, ...atTop].join('\n\n')
  // The folders the commit may run in: the session's, each cd on its own and each after the ones before it (a cd that fails
  // leaves the shell where it was), and in each the call's -C chain, which git resolves itself.
  const session = ['-C', await $.session.cwd()]
  const bases: string[][] = [session]
  const chdirsIn = (text: string) => invocations(text, CHDIR, true).flatMap(all => {
    // Its own options only: after the program it runs (git, a dashed git-commit, bash -c), -C is that program's (git commit -C HEAD).
    // An option of theirs this guard does not know may hide the program word: up to a git word is read all the same.
    const program = Math.max(
      all.findIndex((word, i) => !word.startsWith('-') && !/^\w+=/.test(word) && !CHDIR_VALUED.test(all[i - 1] ?? '')),
      all.findIndex(word => GIT.test(word)),
    )
    const args = program < 0 ? all : all.slice(0, program)

    // -C dir, in a cluster (-iC dir), glued (-C/dir, -D/dir), --chdir dir, --chdir=dir and --cd dir.
    return args.flatMap((word, i) => {
      const [, glued] = /^(?:-[A-Za-z0]*[CD]|--(?:chdir|cd)=?)([\s\S]*)$/.exec(word) ?? []

      return glued === undefined ? [] : [[glued || (args[i + 1] ?? DYNAMIC)]]
    })
  })
  const launchedIn = (text: string) => [
    ...invocations(text, LAUNCHER, true).flatMap(args => args.flatMap((word, i) => {
      const [, name = '', glued] = /^(?:--?|\/)([a-z]+)(?::([\s\S]*))?$/i.exec(word) ?? []
      const isDir = name.toLowerCase() === 'wd' || abbreviates(name.toLowerCase(), 'workingdirectory', 2) || /^\/d$/i.test(word)

      return isDir ? [[glued || (args[i + 1] ?? DYNAMIC)]] : []
    })),
    // cmd's start /Ddir.
    ...invocations(text, /^(.*[\\/])?start(\.exe)?$/i, true).flatMap(args => args.flatMap(word => /^\/d:?(.+)$/i.exec(word)?.slice(1) ?? []).map(dir => [dir])),
    // Start-Job { git commit } -WorkingDirectory dir: the parser hands back no word after the block.
    ...(/\b(?:start-job|sajb)\b/i.test(text) ? [...text.matchAll(/\}\s*-wo[a-z]*[\s:]+(?:"([^"]*)"|'([^']*)'|([^\s;|&]+))/gi)].map(([, double, single, bare]) => [double ?? single ?? bare ?? DYNAMIC]) : []),
  ]
  const wrappedIn = (text: string) => FOLDER_RUNNERS.flatMap(([binary, own]) => invocations(text, binary, true).flatMap(args => {
    // Past the program, an option is that program's.
    const program = args.findIndex(word => GIT.test(word) || /^\S*(?:git|hub|sh)\S*\s|^git-/i.test(word))
    const options = new Set<number>()
    const dirs = args.slice(0, program < 0 ? args.length : program + 1).flatMap((word, i) => {
      const [flag = '', value] = word.split(/=(.*)/s)
      const unit = /^(?:-p|--property=)?WorkingDirectory=([\s\S]*)$/.exec(word)?.[1]
      const isShort = own !== '' && /^-[^-]/.test(word)
      // -Cdir, -C dir, or ending a cluster (tmux new -dc dir).
      const glued = unit ?? (isShort && word.startsWith(own) && word.length > 2 ? word.slice(2) : value)
      const isDir = unit !== undefined || (isShort && (word.startsWith(own) || (/^-[a-zA-Z]+$/.test(word) && word.endsWith(own.slice(1))))) || FOLDER_OPTIONS.some(name => abbreviates(flag.toLowerCase(), name, Math.min(8, name.length)))

      isDir && options.add(glued === undefined ? i + 1 : i)

      return isDir ? [[glued ?? args[i + 1] ?? DYNAMIC]] : []
    })
    const others = args.filter((_, i) => !options.has(i))

    // One that runs no git (uv run --directory "$PWD" pytest) moves no commit.
    return others.some(word => RUNS_GIT.test(word)) || (others.some(word => /[$\0]/.test(word)) && others.some(word => /(?:^|\s)commit|--con/.test(word))) ? dirs : []
  }))
  // The parser hands calls back last first: turned round, so each cd is read after the ones before it.
  const cdsIn = (text: string) => [...invocations(text, CD, true).reverse(), ...chdirsIn(text), ...launchedIn(text), ...wrappedIn(text)]
  const cds = cdsIn(command)
  const isKnown = (dir: string) => !filled(dir) && !/^~[^\\/]/.test(dir)
  const foldersOf = (all: string[]) => {
    // PowerShell's -Path:C:\x is one word.
    const args = all.map(word => /^-\w+:([\s\S]+)$/.exec(word)?.[1] ?? word)
    const named = args.filter((word, i) => !word.startsWith('-') || unread(word) || /^-(Path|LiteralPath)$/i.test(args[i - 1] ?? ''))

    // A bare cd goes home. cd - and ~user (~root, ~-) are folders only the shell knows.
    return named.length === 0 && !args.includes('-') ? ['~'] : named
  }
  const isUnreadIn = (all: string[][]) => all.some(args => args.includes('-') || !foldersOf(args).every(isKnown))
  const dirsOf = (all: string[][]) => all.flatMap(foldersOf).filter(isKnown)
  // bash's reading of a Windows path (C:work for C:\work) stands beside PowerShell's, which the parser hands back out of its
  // place: PowerShell's is put where bash's stands.
  const chainOf = (dirs: string[]) => {
    const asBash = (dir: string) => dir.replaceAll('\\', '')
    const known = new Set(dirs)
    const windows = new Map(dirs.filter(dir => asBash(dir) !== dir && known.has(asBash(dir))).map(dir => [asBash(dir), dir]))

    return [...session, ...dirs.filter(dir => windows.get(asBash(dir)) !== dir).flatMap(dir => ['-C', placed(windows.get(dir) ?? dir)])]
  }
  // The folder a chain is in after each of its steps, the session's first.
  const prefixesOf = (chain: string[]) => Array.from({ length: chain.length / 2 }, (_, i) => chain.slice(0, 2 * (i + 1)))
  dirsOf(cds).forEach(dir => bases.push([...session, '-C', placed(dir)]))
  bases.push(...prefixesOf(chainOf(dirsOf(cds))).slice(2))

  // Past the cap, aliases are not looked up folder by folder: any alias is taken for a commit, which the cap then denies.
  const isTooMany = bases.length > MOST_REPOS
  const planned = await plan($, command, isTooMany ? [] : bases, isTooMany, placed, atTop)

  if (planned === undefined) {
    return undefined
  }

  await refuseRemote($, command, bases, placed)

  if (planned.isCommit && placed.shares.length > 0) {
    throw new Refusal(ON_SHARE)
  }

  if (isTooMany && planned.isCommit) {
    return ['too-many-folders', `this command names too many folders to check for secrets before a commit (over ${MOST_REPOS}). Run the commit as a command of its own, from inside the repo.`]
  }

  if (planned.isCommit && MOVES_GIT.test(command)) {
    return ['git-moved', 'this command commits with a GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or like variable set, so the repo and index it commits from cannot be checked for secrets. Run the commit without them, or with git -C <folder>.']
  }

  if (planned.isCommit && planned.isBlobStaged) {
    throw new Refusal('git update-index or read-tree stages a stored object by its id here, whose content this guard does not read. Run it in a command of its own, then git commit, so the index is read')
  }

  if (planned.isDirUnread) {
    return ['dir-unread', 'this command commits in a folder the shell fills in (git -C with a variable, substitution or glob), so the repo cannot be checked for secrets. Write the folder out.']
  }

  // A cd behind the last commit of the line does not move it.
  const [head, tail] = (tool === 'Bash' ? splitAtCommit(command) : undefined) ?? [command, '']
  const isTailQuiet = tail !== '' && !MAY_COMMIT.test(tail) && (await plan($, tail, bases, isTooMany, placed)) === undefined

  if (planned.isCommit && isUnreadIn(isTailQuiet ? cdsIn(head) : cds)) {
    return ['cd-unread', 'this command commits after a cd whose folder the shell fills in, so the repo cannot be checked for secrets. Write the folder out.']
  }

  // A git add's paths are the folder's it ran in, which a cd may have changed: past one, they are read in each folder the
  // command reaches, with that folder's own files.
  let scope: Scope = cds.length === 0 ? planned.scope : { ...planned.scope, tracked: planned.scope.tracked && 'all', untracked: andFolder(planned.scope.untracked) }

  // A cd that failed, or whose subshell ended, leaves the ones after it to start from the session's folder: (cd api && npm test);
  // cd services && cd web. The chains that end last come first; an absolute step starts one anew.
  // shortcut: only as many as the cap leaves room for; read the shell's nesting if a longer line needs it.
  const steps = chainOf(dirsOf(cds)).slice(2)
  const partial = Array.from({ length: steps.length / 2 }, (_, i) => steps.length - 2 * i)
    .flatMap(end => Array.from({ length: Math.max(0, end / 2 - 2) }, (_, i) => [...session, ...steps.slice(2 * (i + 1), end)]))
    .filter(chain => !chain.slice(4).some(dir => /^([A-Za-z]:)?[\\/]/.test(dir)))
  const room = Math.floor(MOST_REPOS / Math.max(1, new Set(planned.globals.map(own => JSON.stringify(own))).size)) - bases.length
  bases.push(...partial.slice(0, Math.max(0, room)))

  const targetsOf = (owns: string[][]) => new Map(bases.flatMap(base => owns.map(own => [...base, ...own])).map(target => [JSON.stringify(target), target]))
  const targets = targetsOf(planned.globals)
  // The folders an add runs in and no commit does (git add key.ts && git -C sub commit): its paths are named from there.
  const addTargets = [...targetsOf(planned.adds)].filter(([key]) => !targets.has(key)).map(([, target]) => target)

  if (targets.size > MOST_REPOS) {
    return ['too-many-folders', `this command names too many folders to check for secrets before a commit (over ${MOST_REPOS}). Run the commit as a command of its own, from inside the repo.`]
  }

  // Too many to read one by one: every file of the repos committed in is read.
  if (addTargets.length > MOST_REPOS) {
    scope = { ...scope, tracked: scope.tracked && 'all', untracked: scope.untracked && 'all' }
    addTargets.length = 0
  }

  const seen = new Set<string>()
  const found: Found[] = []

  // Together, as each waits for git. The folders an add runs in come after, as they count by the repos committed in.
  found.push(...(await Promise.all([...targets.values()].map(target => scanRepo($, target, scope, seen)))).flat())
  found.push(...(await Promise.all(addTargets.map(target => scanRepo($, target, scope, seen, true)))).flat())

  const trees = new Map(planned.trees.map(tree => [JSON.stringify(tree), tree]))

  if (trees.size > MOST_REPOS) {
    throw new Refusal(`it commits or stages over ${MOST_REPOS} stored trees. Commit in a command of its own`)
  }

  for (const tree of trees.values()) {
    for (const base of bases) {
      found.push(...(await scanTree($, [...base, ...tree.globals], tree)))
    }
  }

  const inNew: Found[] = []

  if (planned.inits.length > 0) {
    // Where each git init runs: after the cds written before it. One not written as git init is taken to run after them all.
    const starts = [...command.matchAll(/\b(?:git|hub)(?:\.exe)?["']?\s[^;&|\n]{0,200}?\binit\b/gi)].map(init => init.index)

    if (starts.length > MOST_INITS) {
      return ['too-many-folders', `this command makes too many repos to check for secrets before a commit (over ${MOST_INITS}). Run git init in a command of its own first.`]
    }

    const made = new Map<string, readonly [string[], Scope]>()

    for (const start of starts.length > 0 ? starts : [command.length]) {
      const before = command.slice(0, start)
      const chain = chainOf(dirsOf(cdsIn(before)))
      const folders = prefixesOf(chain)

      for (const base of isStraight(before, folders.length - 1) ? [chain] : folders) {
        for (const own of planned.inits) {
          // The add's paths are named from the new repo's top when nothing moves between the two; else every file of it counts.
          const isInPlace = own.length === 0 && starts.length > 0 && !MOVES.test(command.slice(start))
          made.set(JSON.stringify([...base, ...own]), [[...base, ...own], isInPlace ? planned.scope : { ...scope, untracked: scope.untracked && 'all' }])
        }
      }
    }

    if (made.size > MOST_REPOS) {
      return ['too-many-folders', `this command names too many folders to check for secrets before a commit (over ${MOST_REPOS}). Run git init in a command of its own first.`]
    }

    for (const [target, own] of made.values()) {
      const read = scanNewRepo($, target, own, dropsRepo(command)).catch(error => {
        throw error instanceof Refusal ? new Refusal(`${error.message}. ${NEW_FIX}`) : error
      })
      inNew.push(...(await read))
    }

    found.push(...inNew)
  }

  // The message is committed and pushed too: -m's text (and a heredoc's) is in the command, a -F file is read. A file is looked
  // for in each folder the commit may run in; one that is not there fails the commit too. - is stdin, which the command holds.
  const inMessage = sensitiveIn(command)
  inMessage.length > 0 && found.push({ file: 'the commit message', names: inMessage })

  // -F - reads stdin: a redirected file is read, a pipe cannot be (reviewer). A message from $(cat msg.txt) is that file's text.
  const stdin = (scope.read ?? []).some(file => STDIN.test(file))
  const redirected = stdin ? redirectedIn(command) : []

  if (stdin && redirected.length === 0 && /(?<!\|)\|(?!\|)/.test(command)) {
    return ['check-failed', 'could not check the commit for secrets: git commit -F - reads its message from a pipe, which this guard cannot read. Pass the message file by name.']
  }

  // Each file a substitution reads: $(cat x), $(< x), $(cat < x), $(head -n 5 x | tr a b), `cat x`, and PowerShell's
  // -m (Get-Content x -Raw) and $m = Get-Content x. A here-document (cat <<EOF) is text the command holds.
  // Backticks in a quoted here-document's text (a message's `cat $HOME/x`) are not run: only $( ) is still read there.
  const quoted = [...command.matchAll(/<<-?\s*(['"])(\w+)\1[\s\S]*?\n[ \t]*\2\b/g)].map(found => [found.index, found.index + found[0].length] as const)
  // A program that filters a file (sed, jq) is handed its script too: a word of its that the shell fills in is passed over.
  // A reader that is not first in its substitution: after another step ($(cd msgs && cat x)), or behind words that only run it
  // ($(LC_ALL=C sed 1q x)). Each such step is read as a substitution of its own.
  const inQuoted = (at: number) => quoted.some(([from, to]) => at > from && at < to)
  const later = [...command.matchAll(/(\$\(|`)((?:"[^"`$]*"|'[^'`$]*'|[^()`"'])*)/g)]
    .filter(({ 1: open, index }) => !(open === '`' && inQuoted(index)))
    .flatMap(({ 2: inner = '' }) =>
      // Not a here-document's text.
      (inner.split(/<<(?!<)/)[0]?.match(/(?:"[^"]*"|'[^']*'|[^;&|\n"'])+/g) ?? []).flatMap((step, i) => {
        const own = step.replace(/^\s*(?:(?:\w+=(?:"[^"]*"|'[^']*'|[^\s"'])*|command|builtin|exec|env|sudo|time|nohup)\s+)+/, '')

        return i > 0 || own !== step ? [`$(${own.trim()} )`] : []
      }),
    )
    .join('\n')
  // The folders a message's recursive search prints from.
  const searched = new Set<string>()
  // A program that filters a file (sed, jq) is handed its script too: a word of its that the shell fills in is passed over.
  const cattedIn = (text: string, isLater: boolean) => [
    ...text.matchAll(
      /(?:(?:\$\(|`|(?:-m|--message)[\s=]+\(+)\s*(?:<(?!<)|(?:[\w.:\\/-]*[\\/])?(?:cat|tac|head|tail|nl|type|gc|get-content|(sed|[gm]?awk|jq|yq|[ef]?grep|rg|cut|tr|sort|uniq|rev|fold|fmt|paste|strings|base64|less|more|bat|perl))(?:\.exe)?\s+(?:<(?!<))?)|=\s*(?:(\()[\s(]*)?(?:gc|get-content)\s+)((?:(?<=[\s<])(?:"(?:[^"$`]|\$(?!\())*"|'(?:[^'$`]|\$(?!\())*')|(?<![\s<])["']|<(?![<(])|[^()`|;&<>"'])*)/gi,
    ),
  ].filter(found => isLater || !(found[0].startsWith('`') && inQuoted(found.index))).flatMap(found => {
    // Its words, up to the end of the step: a quoted one may hold any character but a substitution, which is a name the shell
    // fills in. A quote inside a word closes one opened before the program (-m "x = gc a").
    const [{ length }, filter, paren, rest = ''] = found
    const after = text.slice(found.index + length, found.index + length + 300)
    const isCut = /^[(<>"']/.test(after) && rest.includes('\n')
    const line = isCut ? rest.slice(0, rest.lastIndexOf('\n')) : /^["'][^"';|&\n]*?(?:\$\(|`)/.test(after) ? `${rest} $` : rest
    const words = line.match(/(?:"[^"]*"|'[^']*'|\\ |[^\s"'<])+/g) ?? []
    const ended = words.indexOf('--')
    const options = words.filter((word, i) => (ended < 0 || i < ended) && word.startsWith('-') && !/^(?:-\w*[efmABCdD]|--(?:regexp|file))$/.test(words[i - 1] ?? ''))
    const isSearch = /grep|^rg$/i.test(filter ?? '')

    // A count of lines is no text of the file.
    if (filter !== undefined && (/^[^|;&\n)]*\|\s*wc\s/.test(after) || (isSearch && options.some(word => /^(?:-[abhHiLlnorsvwxzEGPyR0-9]*c|--count$)/.test(word))))) {
      return []
    }

    const isRecursive = isSearch && (/^rg$/i.test(filter ?? '') || options.some(word => /^(?:-[a-zA-Z]*[rR]|--(?:dereference-)?recursive$)/.test(word))) && !options.some(word => /^(?:-[a-zA-Z]*[lLq]|--(?:files-with|quiet))/.test(word))
    // A glob is no script: bare, and past a program's first word where that is its script.
    const script = /^(?:sed|[gm]?awk|jq|yq|[ef]?grep|rg|tr|perl)$/i.test(filter ?? '') ? words.findIndex(word => !word.startsWith('-')) : -1
    const isGlob = (file: string) => words.some((word, i) => i > script && word === file && /^[\w./\\~-]*[*?][\w.*?/\\-]*$/.test(word))
    // A quote inside a name ("it's.txt", it\'s.txt) is part of it, or closes one opened elsewhere: both are looked for.
    const plain = [
      ...words.map(word => word.replace(/\\ /g, ' ').replace(/["']/g, '')),
      ...(line.match(/(?:"[^"]*"|'[^']*'|\\[ "']|[^\s"'<])+/g) ?? []).map(word => word.replace(/"([^"]*)"|'([^']*)'|\\([ "'])/g, (_, double?: string, single?: string, one?: string) => double ?? single ?? one ?? '')),
    ]
    const files = plain.filter(file => !file.startsWith('-') && !(filter !== undefined && !isLater && isGlob(file) ? false : (filter !== undefined || paren !== undefined || isLater) && (filled(file) || DEVICE.test(file))))
    isRecursive && files.forEach(file => searched.add(file))

    return files
  })
  const catted = [...cattedIn(command, false), ...cattedIn(later, true)]

  // A message file the line makes first is read as what it is made from: cat log > c.md; git commit -F c.md.
  const made = madeFrom(command, (scope.read ?? []).filter(file => !filled(file) && !STDIN.test(file))).filter(file => !filled(file) && !DEVICE.test(file))
  const read = [...(scope.read ?? []), ...redirected, ...catted, ...made].filter(file => file !== '' && !STDIN.test(file))

  // A message or patch file whose path the shell fills in ($TMPDIR/msg.txt) cannot be read before it runs; a device
  // (head -c 8 /dev/urandom) is never opened, as a read of one may not end.
  if (read.some(file => filled(file) || DEVICE.test(file))) {
    return ['file-unread', 'this command commits a message or patch file whose path the shell fills in or that is a device, so it cannot be checked for secrets. Write the path of a plain file out.']
  }

  if (read.some(await sharesOf($))) {
    throw new Refusal(ON_SHARE)
  }

  for (const file of new Set(read)) {
    const dirs = [...targets.values(), ...targetsOf(planned.says).values()].map(folderOf)
    const paths = /^([A-Za-z]:)?[\\/]|^~/.test(file) ? [placed(file)] : [...new Set(dirs)].map(dir => `${dir}/${file}`)

    for (const path of paths) {
      const stat = await $.fs.stat(path).catch(() => undefined)

      // One that is not there fails git too. git am takes a folder of patches; a word of a message's $(cat x) that is one is no file.
      if (stat === undefined || (stat.kind !== 'file' && !(scope.read ?? []).includes(file))) {
        if (stat?.kind === 'dir' && searched.has(file)) {
          throw new Refusal(`the message is text found in a whole folder (${sensitiveIn(file).length > 0 ? 'its name is not shown' : file}), which this guard does not read. Name the files to search`)
        }

        continue
      }

      const text = stat.kind === 'file' && stat.size <= MOST_BYTES ? await $.fs.read(path).then(String, () => undefined) : undefined

      if (text === undefined) {
        throw new Refusal(`could not read ${sensitiveIn(file).length > 0 ? 'its message or patch file' : file} (not a plain file, or over 4 MB)`)
      }

      const names = sensitiveIn(asText(text))
      names.length > 0 && found.push({ file, names })
    }
  }

  const denial = denialOf(found)

  return denial && inNew.length > 0 ? [denial[0], `${denial[1]} ${NEW_FIX}.`] : denial
}

const denialOf = (found: Found[]): Denial | undefined => {
  if (found.length === 0) {
    return undefined
  }

  // The file and the format, never the value; a file name that itself looks like a secret is not shown.
  const named = (file: string) => (sensitiveIn(file).length > 0 ? 'a file whose name looks like a secret or personal data' : file)
  const where = [...new Set(found.map(one => `${named(one.file)}: ${one.names.join(', ')}`))].slice(0, 10).join('; ')

  const names = found.flatMap(one => one.names)
  const note = found.find(one => one.note !== undefined)?.note
  const more = note === undefined ? '' : ` ${note}.`

  if (names.every(isPii)) {
    return ['pii-in-commit', `this commit would add personal data (${where}). Unstage the file (git restore --staged <file>) and ${PII_FIX.replace(/^R/, 'r')}${more}`]
  }

  return ['secret-in-commit', `this commit would add a secret (${where}). Remove it from the file and read it from a secret store or the environment instead, unstage the file (git restore --staged <file>), add a file that only holds secrets to .gitignore, then commit again. If the value was ever pushed, rotate it.${more}`]
}

