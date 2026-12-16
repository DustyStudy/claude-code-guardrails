import type { Register } from 'claude-code'

import { DYNAMIC, invocations, namedByShell, unreadable } from './shell'

type Args = readonly string[]

const USER = 'or give the user the exact command to run themselves with the `!` prefix.'
const ASK = 'Give the user the exact command to run themselves with the `!` prefix.'

// A word the shell fills in: a substitution (DYNAMIC, or a NUL in a quoted one), or a variable.
const isFilled = (word: string) => word === DYNAMIC || word.includes('\0') || /[$%`]/.test(word)
const isFlag = (word: string) => word.startsWith('-') && word !== DYNAMIC && !word.includes('\0')
// git takes any unique prefix of a long option (--forc is --force when nothing else starts so).
const isLong = (word: string, ...names: string[]) => {
  const name = /^--([^=]+)/.exec(word)?.[1]

  return name !== undefined && name.length >= 2 && names.some(full => full.startsWith(name))
}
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

const GIT = /^(.*[\\/])?git(\.exe)?$/i
const FILTER_REPO = /^(.*[\\/])?git-filter-repo(\.py|\.exe)?$/i
// git's own options that take the next word as their value.
const GIT_VALUED = /^(-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--attr-source|--list-cmds)$/
// main, master and release branches, written as a name or a full ref.
const PROTECTED = /^(refs\/heads\/)?(main|master|release([/_.-].*)?|releases\/.+)$/i
// A target the guard cannot name: filled in by the shell, the current branch, or a glob.
const isUnknown = (ref: string) => isFilled(ref) || /^(HEAD|@)$/i.test(ref) || ref.includes('*')
const isGuarded = (ref: string) => isUnknown(ref) || PROTECTED.test(ref)
// Pathspecs that name the whole tree: ., ./, *, :/, :(top), and a list of only excludes (:!x, :^x, :(exclude)x).
const WHOLE_TREE = /^(\.[\\/]?\*?|\*|:[\\/]?[.*]?|:\(top\)[.*]?|:\([^)]*exclude[^)]*\).*|:[!^].*)$/i

const STASH_FIRST = 'Save the work first with `git stash push -u -m <tag>` or a WIP commit, then reset with `git reset --keep <commit>`, which stops instead of discarding changes,'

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

    if (/^--(repo|push-option|receive-pack|exec)$/.test(word)) {
      i++
    }

    const letters = shortLetters(word, 'o')
    isForce ||= letters.includes('f') || isLong(word, 'force', 'force-with-lease')
    isDelete ||= letters.includes('d') || isLong(word, 'delete')
    isAll ||= isLong(word, 'all', 'branches')
  }

  // The first word is the remote; with no refspec git pushes the current branch, which can be main.
  const specs = positional.slice(1)
  const isOpen = isAll || specs.length === 0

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

  if ((isForce && (isOpen || targets.some(one => isGuarded(one.target)))) || targets.some(one => one.isPlus && isGuarded(one.target))) {
    return `a force push to main, master, a release branch, or a branch the guard cannot name (none given, HEAD, or one the shell fills in) rewrites shared history. Force-push only a feature branch, named outright (\`git push --force-with-lease origin my-branch\`), ${USER}`
  }

  return undefined
}

const gitRefusal = (args: Args): string | undefined => {
  const { global, sub, rest } = gitSplit(args)

  if (global.some(word => /^alias\.|^--config-env=alias\./i.test(word))) {
    return `a git alias set on the command line (-c alias.x=...) can run any git command. Write the git command out, ${USER}`
  }

  if (sub === undefined) {
    return undefined
  }

  if (isFilled(sub)) {
    return `the git subcommand is filled in by the shell, so the guard cannot read it. Write it out, ${USER}`
  }

  const words = rest.filter(word => !isFlag(word) && word !== '--')
  const letters = rest.map(word => shortLetters(word)).join('')

  switch (sub.toLowerCase()) {
    case 'push':
      return pushRefusal(rest)
    case 'reset':
      return rest.some(word => isLong(word, 'hard'))
        ? `\`git reset --hard\` discards uncommitted changes for good, and the hook cannot see whether there are any. ${STASH_FIRST} ${USER}`
        : undefined
    case 'checkout':
      return words.some(word => WHOLE_TREE.test(word))
        ? `\`git checkout\` of the whole tree (\`.\`) discards every uncommitted change for good. ${STASH_FIRST} or restore single files by name, ${USER}`
        : undefined
    case 'restore': {
      const isStagedOnly =
        rest.some(word => isLong(word, 'staged') || shortLetters(word, 's').includes('S')) &&
        !rest.some(word => isLong(word, 'worktree') || shortLetters(word, 's').includes('W'))

      return !isStagedOnly && words.some(word => WHOLE_TREE.test(word))
        ? `\`git restore\` of the whole tree (\`.\`) discards every uncommitted change for good. ${STASH_FIRST} or restore single files by name, ${USER}`
        : undefined
    }
    case 'clean':
      return rest.some(word => isLong(word, 'dry-run') || shortLetters(word, 'e').includes('n'))
        ? undefined
        : `\`git clean\` deletes untracked files (and with -x ignored ones such as .env) for good. Run \`git clean -n\` to list them, then delete the ones you mean by name, ${USER}`
    case 'branch':
      return (letters.includes('D') || ((letters.includes('d') || rest.some(word => isLong(word, 'delete'))) && (letters.includes('f') || rest.some(word => isLong(word, 'force'))))) &&
        words.some(isGuarded)
        ? `this force-deletes main, master, a release branch, or a branch the guard cannot name. ${ASK}`
        : undefined
    case 'filter-branch':
    case 'filter-repo':
      return `\`git ${sub}\` rewrites every commit in the repository. ${ASK}`
    case 'reflog':
      return /^(expire|delete)$/i.test(words[0] ?? '')
        ? `\`git reflog ${words[0]}\` drops the record that lets lost commits be recovered. ${ASK}`
        : undefined
    case 'gc':
      return rest.some(word => /^--pr/.test(word) && /=(now|all)$/i.test(word)) || global.some(word => /expire\w*=(now|all)$/i.test(word))
        ? `\`git gc --prune=now\` deletes unreachable commits at once, with no grace period to recover them. Run \`git gc\` without it, ${USER}`
        : undefined
    case 'prune':
      return rest.some(word => isLong(word, 'dry-run') || shortLetters(word).includes('n'))
        ? undefined
        : `\`git prune\` deletes unreachable commits at once. Run \`git gc\`, which keeps a grace period, ${USER}`
    default:
      return undefined
  }
}

// ---- files and disks ----

const DELETER = /^(.*[\\/])?(rm|remove-item|ri|del|erase|rd|rmdir)(\.exe)?$/i
// cmd's del, erase, rd and rmdir take /s; rm and PowerShell's aliases take -r, -R, --recursive, -Recurse.
const CMD_STYLE = /^(.*[\\/])?(del|erase|rd|rmdir)(\.exe)?$/i
const isRecursive = (word: string) =>
  /^-[fiIrRdv]*[rR][fiIrRdv]*$/.test(word) || /^--rec/.test(word) || /^-r(e(c(u(r(s(e)?)?)?)?)?)?(:\$?true)?$/i.test(word)

// A home or system folder written as a variable, so it is read as the place it names.
const PLACES: readonly (readonly [RegExp, string])[] = [
  [/\$\{?HOME\}?(?!\w)|\$env:(HOME|USERPROFILE)(?!\w)|\$\{env:(HOME|USERPROFILE)\}|%(USERPROFILE|HOME)%|%HOMEDRIVE%%HOMEPATH%/gi, '~'],
  [/\$env:(SystemRoot|windir)(?!\w)|%(SystemRoot|windir)%/gi, 'C:/Windows'],
  [/\$env:SystemDrive(?!\w)|%SystemDrive%/gi, 'C:'],
  // ${DIR:?} stops on an empty DIR, and ${DIR:-x} fills one in: neither can leave the path empty.
  [/\$\{\w+:\?[^}]*\}|\$\{\w+:?[-=][^}]+\}/g, 'x'],
  // Any other variable or substitution can be empty: "$DIR/" is then /.
  [/\$\{[^}]*\}|\$env:\w+|\$\w+|%\w+%|\0/gi, ''],
]

// Why deleting `target` recursively is not allowed, if it is not.
const placeRefusal = (target: string): string | undefined => {
  if (target === DYNAMIC) {
    return undefined
  }

  const isVariable = isFilled(target)
  // A variable that may be empty: "$DIR/" can be /.
  const shown = `\`${target.replaceAll('\0', '$(...)')}\` ${isVariable ? 'can be' : 'is'}`
  let path = PLACES.reduce((text, [find, place]) => text.replace(find, place), target.trim()).replace(/[\\/]+/g, '/')
  const isAbsolute = path.startsWith('/')
  path = path.replace(/(\/\*?|\/\.)+$/, '')
  path = path === '' && isAbsolute ? '/' : path

  if (path === '/' || /^[a-z]:$/i.test(path) || /^\/mnt\/[a-z]$/i.test(path)) {
    return `${shown} the root of a drive`
  }

  if (/^~[^/]*$/.test(path) || /^(\/(home|users)|[a-z]:\/users)\/[^/]+$/i.test(path)) {
    return `${shown} a home folder`
  }

  if (/(^|\/)\.\.$/.test(path)) {
    return `${shown} a parent folder`
  }

  // A top-level folder written out (/usr, C:\Windows); after a variable that may be empty, "$DIR/build" is left alone.
  if (!isVariable && /^(\/[^/]+|[a-z]:\/[^/]+)$/i.test(path)) {
    return `\`${target}\` is a top-level system folder`
  }

  return undefined
}

const deleteRefusal = (args: Args, isCmd: boolean, command: string): string | undefined => {
  const endAt = args.indexOf('--')
  const options = endAt < 0 ? args : args.slice(0, endAt)

  if (!options.some(word => isRecursive(word) || (isCmd && /^\/s$/i.test(word)))) {
    return undefined
  }

  const targets = [...options.filter(word => !isFlag(word) && !(isCmd && /^\/\w$/.test(word))), ...(endAt < 0 ? [] : args.slice(endAt + 1))]

  for (const target of targets) {
    const why = placeRefusal(target)

    if (why !== undefined) {
      return `${why}: a recursive delete there cannot be undone. Delete the folder you mean by its own path (\`rm -rf ./build\`); for a variable, stop on an empty value with \`"\${DIR:?}/build"\`, ${USER}`
    }
  }

  // cmd's %VAR% reaches the parser as a filled-in word: read it in the command as written.
  if (targets.includes(DYNAMIC) && /%(USERPROFILE|HOME|HOMEPATH|HOMEDRIVE|SystemDrive|SystemRoot|windir)%|%\w+%[\\/]*\*?(?=["'\s]|$)/i.test(command)) {
    return `a recursive delete of a home or drive folder, or of a %VAR% that may be empty, cannot be undone. Name the folder outright, ${USER}`
  }

  return undefined
}

const CHMOD = /^(.*[\\/])?chmod(\.exe)?$/i
const MKFS = /^(.*[\\/])?(mkfs(\.\w+)?|mke2fs)(\.exe)?$/i
const DD = /^(.*[\\/])?dd(\.exe)?$/i
const FORMAT = /^(.*[\\/])?format(\.com|\.exe)?$/i
const DISK = /^(.*[\\/])?(diskpart(\.exe)?|format-volume|clear-disk|initialize-disk)$/i

// ---- SQL ----

const SQL_CLIENT = /^(.*[\\/])?(psql|mysql|mariadb|sqlite3|sqlcmd)(\.exe)?$/i
// A client run in a container: docker exec db psql -c '...'.
const CONTAINER = /^(.*[\\/])?(docker|podman|nerdctl|kubectl|oc)(\.exe)?$/i
const statementRefusal = (statement: string): string | undefined => {
  if (/\bDROP\s+(DATABASE|TABLE|SCHEMA)\b/i.test(statement)) {
    return 'DROP DATABASE, TABLE or SCHEMA'
  }

  if (/\bTRUNCATE\s+(TABLE\s+)?(ONLY\s+)?[\w"`[]/i.test(statement)) {
    return 'TRUNCATE'
  }

  if (/\bDELETE\s+(\S+\s+)?FROM\b/i.test(statement) && !/\bWHERE\b/i.test(statement)) {
    return 'DELETE with no WHERE'
  }

  if (/\bUPDATE\s+\S+\s+(\S+\s+){0,2}SET\b/i.test(statement) && !/\bWHERE\b/i.test(statement)) {
    return 'UPDATE with no WHERE'
  }

  return undefined
}
const sqlRefusal = (text: string) =>
  text
    .split(/;|&&|\|\|/)
    .map(statementRefusal)
    .find(why => why !== undefined)

// ---- Claude Code itself ----

const CLAUDE = /^(.*[\\/])?claude(\.exe|\.cmd|\.ps1)?$/i
const RUNNER = /^(.*[\\/])?(npx|bunx|pnpm|pnpx|yarn|npm|bun)(\.exe|\.cmd)?$/i
const claudeRefusal = (args: Args) =>
  args.some(
    (word, i) =>
      /^--(allow-)?dangerously-skip-permissions$/i.test(word) ||
      /^--permission-mode=bypassPermissions$/i.test(word) ||
      (word === '--permission-mode' && (/^bypassPermissions$/i.test(args[i + 1] ?? '') || isFilled(args[i + 1] ?? ''))),
  )
    ? `Claude Code with its permission checks off runs every later command unchecked. Run it with its normal permission mode, ${USER}`
    : undefined

/** Why the command does not run, if it does not. */
const refusal = (command: string): string | undefined => {
  const unread = unreadable(command)

  if (unread !== undefined) {
    return `${unread}, so it does not run. Split it up, ${USER}`
  }

  // Each call read twice: with a substitution's word at the end, and where it stood.
  const calls = (binary: RegExp) => [...invocations(command, binary), ...invocations(command, binary, true)]
  // A program the shell names ($GIT push -f, $(which rm) -rf /) is read as git, a delete or claude when the command names one
  // anywhere, so `$CARGO clean` or `$DOTNET restore .` is not read as git.
  const shellNamed = namedByShell(command)
  const named = (program: RegExp) => (program.test(command) ? shellNamed : [])

  for (const args of [...calls(GIT), ...named(/git/i)]) {
    const why = gitRefusal(args)

    if (why !== undefined) {
      return why
    }
  }

  if (calls(FILTER_REPO).length > 0) {
    return `\`git filter-repo\` rewrites every commit in the repository. ${ASK}`
  }

  for (const args of [...invocations(command, DELETER, true), ...invocations(command, DELETER), ...named(/\b(rm|ri|del|erase|rd|rmdir)\b|remove-item/i)]) {
    const why = deleteRefusal(args, false, command)

    if (why !== undefined) {
      return why
    }
  }

  for (const args of [...invocations(command, CMD_STYLE, true), ...invocations(command, CMD_STYLE)]) {
    const why = deleteRefusal(args, true, command)

    if (why !== undefined) {
      return why
    }
  }

  if (calls(CHMOD).some(args => args.some(word => /^-[a-zA-Z]*R|^--rec/.test(word)) && args.some(word => /^0*[0-7]?777$|^(a|ugo)[+=]rwx$/i.test(word)))) {
    return `\`chmod -R 777\` opens every file below to everyone and loses the old modes. Grant the access you need on the files that need it, ${USER}`
  }

  if (calls(MKFS).length > 0 || calls(DISK).length > 0 || calls(FORMAT).some(args => args.some(word => /^[a-z]:\\?$/i.test(word)))) {
    return `formatting or partitioning a disk erases it. ${ASK}`
  }

  if (calls(DD).some(args => args.some(word => /^of=(\/dev\/(?!(null|zero|stdout|stderr|tty|fd\/\d+)$)|.*PhysicalDrive)/i.test(word)))) {
    return `\`dd of=/dev/...\` writes straight onto a device and erases what is on it. ${ASK}`
  }

  const sqlCalls = [
    ...calls(SQL_CLIENT),
    ...calls(CONTAINER).flatMap(args => {
      const at = args.findIndex(word => SQL_CLIENT.test(word))

      return at < 0 ? [] : [args.slice(at + 1)]
    }),
  ]

  if (sqlCalls.length > 0) {
    // What the client reads on stdin (a heredoc, a pipe) is in the command as written, not in its arguments.
    const what = [command, ...sqlCalls.flatMap(args => [...args, args.join(' ')])].map(sqlRefusal).find(why => why !== undefined)

    if (what !== undefined) {
      return `${what} sent to a database client destroys data for good. Use a WHERE that names the rows, or a migration the user reviews, ${USER}`
    }
  }

  for (const args of [
    ...invocations(command, CLAUDE, true),
    ...named(/claude/i),
    ...invocations(command, RUNNER, true).filter(args => args.some(word => /@anthropic-ai\/claude-code/i.test(word))),
  ]) {
    const why = claudeRefusal(args)

    if (why !== undefined) {
      return why
    }
  }

  return undefined
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell,
// and Cowork's mcp__workspace__bash is its Bash (Claude Code maps it with Bash on `command`).
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']

export const register: Register = on => {
  // A deny, not an ask: in auto mode an ask is settled by the classifier, not the person.
  on('tool.call', { tool: SHELL_TOOLS }, ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    const reason = refusal(String((e as { command?: unknown }).command ?? ''))

    return reason === undefined ? next(e) : { deny: `${$.plugin.name}: ${reason}` }
  }).catch(($, e, next) =>
    next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` },
  )
}
