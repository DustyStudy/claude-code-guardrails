import type { EngineInterface as Engine, Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { secretsIn } from './secrets'
import { isPii, piiIn } from './pii'
import { commandOf, DYNAMIC, inUnknownFolder, invocations, launchCommandOf, namedByShell } from './shell'

// Every tool that hands a command line to a shell.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash', 'mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// The built-in browser's preview_start runs the command its .claude/launch.json configuration names; a url alone runs
// nothing. A configuration that cannot be read throws, and the guard denies.
const PREVIEWS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
const GIT = /^(.*[\\/])?git(\.exe)?$/i
// cd and PowerShell's Set-Location, by each name it has.
const CD = /^(.*[\\/])?(cd|pushd|chdir|set-location|sl|push-location)(\.exe)?$/i
// Git's own commands: git never lets an alias hide one, so these need no alias lookup.
const BUILTIN = new Set(
  `add am annotate apply archive bisect blame branch bundle cat-file check-ignore checkout cherry clean clone config count-objects
  describe diff difftool fetch for-each-ref format-patch fsck gc grep help init log ls-files ls-remote ls-tree maintenance
  mergetool mv notes pull push range-diff reflog remote repack replace reset restore rev-list rev-parse rm shortlog show show-ref
  sparse-checkout stash status submodule switch tag version worktree commit-tree write-tree`.split(/\s+/),
)
// Commands that make a commit from the index when they go on after a stop.
const CONTINUES = /^(merge|cherry-pick|revert|rebase|am)$/
// Global options that take the next word as their value.
const GLOBAL_VALUED = /^(-C|-c|--git-dir|--work-tree|--namespace|--config-env|--exec-path|--super-prefix)$/
// git commit's options that take the next word as their value, and its short ones that end a cluster with a value.
const COMMIT_VALUED = /^--(message|file|reuse-message|reedit-message|fixup|squash|author|date|template|cleanup|trailer)$/
const SHORT_VALUED = 'mFcCtSu'

// Bounds: past them the commit is denied, as a hook that runs out of time would let it through.
const MOST_REPOS = 16
const MOST_FILES = 1_000
const MOST_BYTES = 4 * 1024 * 1024
const GIT_MS = 15_000
// Git with the repo's own programs off: fsmonitor and diff drivers run code, and color or quoting would hide a name.
const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.quotepath=false', '-c', 'color.ui=false']
// --text: a -diff or binary attribute would show a text file as "Binary files differ" (PR review). --no-relative: with
// diff.relative and a subfolder the diff shows only that folder, while the commit takes the whole index.
const DIFF = ['--text', '--no-relative', '--no-color', '--no-ext-diff', '--no-textconv', '--unified=0', '--src-prefix=a/', '--dst-prefix=b/']

const unread = (word: string) => word === DYNAMIC || word.includes('\0')
// A word the shell (or cmd) fills in or expands: a variable or a glob, which the parser leaves as written.
const filled = (word: string) => unread(word) || /[$`%*?[]/.test(word)
// Variables that move git to another repo or index: the check would read the wrong one.
// Set as VAR=x, $env:VAR = x, Env:VAR, or by export, declare and the like; only named in a message is no setting.
const MOVED = String.raw`GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|NAMESPACE|CEILING_DIRECTORIES)\b`
const MOVES_GIT = new RegExp(String.raw`\b${MOVED}\s*\+?=|Env:\\?${MOVED}|\b(?:export|declare|typeset|readonly|printf\s+-v)\b[^;&|\n]*\b${MOVED}`, 'i')

// What a commit will hold, beyond the index: the tracked files' changes (-a, paths) over these pathspecs ('all' for every one),
// and the files read whole: a message file (-F) and the patches git am commits.
type Scope = { tracked?: string[] | 'all'; untracked?: string[] | 'all'; ignored?: boolean; read?: string[] }

// A UTF-16 file (Windows PowerShell 5.1's > and Out-File) read as UTF-8 has a NUL beside each character: read without them. A
// binary file's few NULs are left, so it is not read as text.
const asText = (text: string) => ((text.slice(0, 4096).match(/\0/g)?.length ?? 0) * 3 >= Math.min(text.length, 4096) ? text.replace(/\0/g, '') : text)
const widen = (now: string[] | 'all' | undefined, more: string[]): string[] | 'all' =>
  now === 'all' || more.length === 0 ? 'all' : [...(now ?? []), ...more]

type GitCall = { globals: string[]; aliases: Map<string, string>; isUnread: boolean; isDirUnread: boolean; command?: string; rest: string[] }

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
      filled(value ?? '') ? (call.isDirUnread = true) : call.globals.push(option, value ?? '')
    } else if (value !== undefined && unread(value)) {
      return { ...call, isUnread: true }
    } else if (option === '-c') {
      const [, name, expansion] = /^alias\.([^=]+)=([\s\S]*)$/i.exec(value ?? '') ?? []
      name === undefined || call.aliases.set(name.toLowerCase(), expansion ?? '')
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
    if (word === '--all' || word.startsWith('--pathspec')) {
      isAll = true
    } else if (COMMIT_VALUED.test(word)) {
      i++
    } else if (/^-[^-]/.test(word)) {
      for (const letter of word.slice(1)) {
        if (letter === 'a') {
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

  return { ...(isAll ? { tracked: 'all' } : paths.length > 0 ? { tracked: paths } : {}), read }
}

// What git add will stage: its pathspecs, tracked and untracked; -u only tracked; -f ignored files too.
const addScope = (rest: string[]): Scope => {
  const paths = rest.filter(word => !word.startsWith('-') || unread(word))
  const isUnread = paths.some(unread)
  const named = isUnread || paths.includes('.') || rest.some(word => /^(-A|--all)$/.test(word)) ? [] : paths

  return {
    tracked: widen(undefined, named),
    ...(rest.some(word => /^(-u|--update)$/.test(word)) ? {} : { untracked: widen(undefined, named) }),
    ignored: rest.some(word => /^(-f|--force)$/.test(word) || (/^-[^-]/.test(word) && word.includes('f'))),
  }
}

const merge = (a: Scope, b: Scope): Scope => ({
  ...(a.tracked || b.tracked ? { tracked: a.tracked === 'all' || b.tracked === 'all' ? 'all' : [...(a.tracked ?? []), ...(b.tracked ?? [])] } : {}),
  ...(a.untracked || b.untracked
    ? { untracked: a.untracked === 'all' || b.untracked === 'all' ? 'all' : [...(a.untracked ?? []), ...(b.untracked ?? [])] }
    : {}),
  ignored: Boolean(a.ignored || b.ignored),
  read: [...(a.read ?? []), ...(b.read ?? [])],
})

type Found = { file: string; names: string[] }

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

// One repo, reached by `target` (git's -C chain and the call's own --git-dir and --work-tree): what its commit would add.
async function scanRepo($: Engine, target: string[], scope: Scope, seen: Set<string>): Promise<Found[]> {
  const git = async (...args: string[]) => {
    const ran = await $.process.run(['git', ...target, ...SAFE, ...args], { timeoutMs: GIT_MS }).catch(() => {
      throw new Refusal(`git ${args[0]} did not finish in ${target.join(' ')}`)
    })

    if (ran.isStdoutTruncated) {
      throw new Refusal(`what the commit holds in ${target.at(-1)} is over 4 MB, more than this guard reads. Commit it in smaller pieces`)
    }

    return ran
  }

  const where = await git('rev-parse', '--absolute-git-dir')

  // Not a repo, or a folder that does not exist (yet): nothing there is staged.
  if (where.exitCode !== 0) {
    if (/not a git repository|cannot change to|no such file or directory/i.test(where.stderr)) {
      return []
    }

    // git's own message is left out: it may quote a path or value from the repo.
    throw new Refusal(`git rev-parse failed in ${target.at(-1)} (exit ${where.exitCode})`)
  }

  const gitDir = where.stdout.trim()

  if (seen.has(gitDir)) {
    return []
  }

  seen.add(gitDir)
  const diff = async (...args: string[]) => {
    const ran = await git('diff', ...DIFF, ...args)

    if (ran.exitCode !== 0) {
      throw new Refusal(`git diff failed in ${target.at(-1)} (exit ${ran.exitCode})`)
    }

    return addedLines(ran.stdout)
  }

  // The index against HEAD, a merge in progress too: the merge commit adds to this branch all the other side brings, so all of
  // it is read. A side already pushed is not trusted (Codex review: a pushed feature branch is not a reviewed one).
  const found = await diff('--cached')
  const paths = (list: string[] | 'all') => (list === 'all' ? [] : ['--', ...list])

  if (scope.tracked !== undefined) {
    found.push(...(await diff(...paths(scope.tracked))))
  }

  if (scope.untracked !== undefined) {
    const top = await git('rev-parse', '--show-toplevel')
    const listed = await git('ls-files', '-z', '--full-name', '--others', ...(scope.ignored ? [] : ['--exclude-standard']), ...paths(scope.untracked))

    if (top.exitCode !== 0 || listed.exitCode !== 0) {
      throw new Refusal(`could not list the untracked files git add would stage in ${target.at(-1)}`)
    }

    const files = listed.stdout.split('\0').filter(Boolean)

    if (files.length > MOST_FILES) {
      throw new Refusal(`git add would stage ${files.length} new files in ${target.at(-1)}, more than this guard reads (${MOST_FILES}). Add them in smaller sets, or ignore what should not be committed`)
    }

    let bytes = 0
    const unreadable = () => {
      throw new Refusal(`could not read a new file git add would stage in ${target.at(-1)}`)
    }

    for (const file of files) {
      const path = `${top.stdout.trim()}/${file}`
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
  }

  return found
}

// Every way a git call can run once its aliases are expanded: from the call's own -c first, then the config of each folder the
// command reaches, where the same name may mean different things (PR review: an alias only `cd other` reaches). An alias may
// name another; past 5, or set where it cannot be read (GIT_CONFIG_*, -c in a variable), it is taken for a commit.
async function expand($: Engine, call: GitCall, bases: string[][], mayAlias: boolean, depth = 0): Promise<GitCall[]> {
  if (call.command === undefined || BUILTIN.has(call.command) || call.command === 'commit' || CONTINUES.test(call.command)) {
    return [call]
  }

  const asCommit = { ...call, command: 'commit', rest: [DYNAMIC] }

  if (depth >= 5) {
    return [asCommit]
  }

  const name = call.command.toLowerCase()
  const inline = call.aliases.get(name)
  const meanings = new Set<string>(inline === undefined ? [] : [inline])

  for (const base of inline === undefined ? bases : []) {
    const ran = await $.process.run(['git', ...base, ...call.globals, ...SAFE, 'config', '--get', `alias.${name}`], { timeoutMs: GIT_MS }).catch(() => {
      throw new Refusal(`could not read git's alias ${name}`)
    })
    ran.exitCode === 0 && meanings.add(ran.stdout.trim())
  }

  if (meanings.size === 0) {
    return mayAlias ? [asCommit] : []
  }

  const expanded: GitCall[] = []

  for (const looked of meanings) {
    // A shell alias (!git commit -am x) is read from its commit on; one with no commit word in it can still run one.
    const words = looked.replace(/^!/, '').split(/\s+/).filter(Boolean)
    const at = looked.startsWith('!') ? words.indexOf('commit') : 0
    const next = at < 0 ? asCommit : { ...call, command: words[at], rest: [...words.slice(at + 1), ...call.rest] }
    expanded.push(...(await expand($, next, bases, mayAlias, depth + 1)))
  }

  return expanded
}

// A tree named as a commit's (HEAD^{tree}), in each spelling the parser hands back (HEAD^, HEAD{tree): it adds nothing from the index.
const isCommitTree = (tree: string, command: string) =>
  /\^(\{?tree\}?)?$|\{tree\}?$/.test(tree) || (unread(tree) && /\^\{tree\}/.test(command) && !/write-tree/.test(command))

// The commits a command makes, and where: undefined when it makes none.
async function plan($: Engine, command: string, bases: string[][], isAnyAlias: boolean) {
  const calls = [...invocations(command, GIT, true), ...namedByShell(command).filter(args => args.some(word => /commit|--continue/.test(word)))]
  let scope: Scope = {}
  let isCommit = false
  let isDirUnread = false
  const globals: string[][] = []
  const mayAlias = isAnyAlias || /alias\.|GIT_CONFIG/i.test(command)

  for (const args of calls) {
    for (const call of await expand($, readGit(args), bases, mayAlias)) {
      if (call.isUnread || call.command === 'commit' || (call.command !== undefined && CONTINUES.test(call.command) && call.rest.includes('--continue'))) {
        isCommit = true
        isDirUnread ||= call.isDirUnread
        globals.push(call.globals)
        scope = merge(scope, call.command === 'commit' ? commitScope(call.rest) : call.isUnread ? { tracked: 'all' } : {})
      } else if (
        call.command === 'commit-tree' &&
        // Any tree but HEAD's (or another commit's, x^{tree}) may be one write-tree made from the index, in this call or an earlier one.
        !isCommitTree(call.rest.find((word, i) => !word.startsWith('-') && !/^-[pmF]$/.test(call.rest[i - 1] ?? '')) ?? '', command)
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
        const redirected = named.length > 0 ? [] : [...command.matchAll(/(?<!<)<\s*([^\s<>|;&()]+)/g)].map(([, file = '']) => file)

        if (named.length === 0 && redirected.length === 0) {
          throw new Refusal('git am reads its patch from a pipe or stdin, which this guard cannot read. Pass the patch file by name')
        }

        scope = merge(scope, { read: [...named, ...redirected] })
      } else if (call.command === 'add' || call.command === 'stage') {
        const added = addScope(call.rest)
        // An add in its own folder (git -C sub add key.txt) names paths from there, not from the commit's: every file counts.
        const moved = call.globals.length > 0 || call.isDirUnread
        scope = merge(scope, moved ? { ...added, tracked: 'all', ...(added.untracked && { untracked: 'all' }) } : added)
      }
    }
  }

  return isCommit ? { scope, globals, isDirUnread } : undefined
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

    const [rule, why] =
      (await apiCommit($, command).then(denial => denial ?? check($, command)).catch((error): Denial => {
        if (error instanceof Refusal) {
          return ['check-failed', `could not check the commit for secrets: ${error.message}.`]
        }

        throw error
      })) ?? ['allow', '']

    await logDecision($, { tool: e.tool, rule, decision: why === '' ? 'allow' : 'deny', reason: why, input: loggable(command) })

    return why === '' ? next(e) : { deny: `${$.plugin.name}: ${why}` }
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

    if (!MCP_COMMIT.test(tool)) {
      return next(e)
    }

    const names = sensitiveIn(asText(stringsOf(input).join('\n')))

    if (names.length === 0) {
      return next(e)
    }

    const [what, fix] = whatIn(names)
    const why = `this call would commit ${what} (${names.join(', ')}). ${fix}`
    await logDecision($, { tool, rule: names.every(isPii) ? 'pii-in-mcp-commit' : 'secret-in-mcp-commit', decision: 'deny', reason: why })

    return { deny: `${$.plugin.name}: ${why}` }
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const why = 'its guard failed, so the commit was not checked for secrets.'
    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: why })

    return { deny: `${$.plugin.name}: ${why}` }
  })
}

const MCP_COMMIT = /^mcp__.+__(push_files|create_or_update_files?|create_commit|create_file|update_file|commit_files?)$/i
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

// A git host's API commits what it is handed, without git: GitHub's PUT .../contents/<path>, its git data API (blobs, trees,
// commits) and GraphQL (createCommitOnBranch, whose mutation may sit in a file), GitLab's repository files and commits. Read
// from the parsed words, so quoting does not hide the endpoint. The body is read: the words, each body file the call names
// (size-capped), JSON escapes undone and base64 decoded (wrapped, URL-safe). A body or endpoint the shell fills in, stdin,
// a pipe into Invoke-RestMethod, a splat or a curl config file cannot be read, so it denies.
const API_COMMIT = /\/contents\/|\/git\/(?:blobs|trees|commits)\b|\/repository\/(?:files|commits)\b|\/2\.0\/repositories\/\S*\/src\b|createCommitOnBranch/i
// GraphQL commits too, on gh, hub or glab api graphql, or GitHub's or GitLab's own GraphQL URL: another site's /graphql is not one.
const HOST_GRAPHQL = /^https?:\/\/(?:api\.github\.com|[^/]*(?:github|gitlab)[^/]*\/api)\/graphql\b/i
const HOST_API = /^(.*[\\/])?(gh|hub|glab)(\.exe)?$/i
const CLIENTS: readonly (readonly [string, RegExp])[] = [
  ['host', HOST_API],
  ['curl', /^(.*[\\/])?curl(\.exe)?$/i],
  ['wget', /^(.*[\\/])?wget2?(\.exe)?$/i],
  ['httpie', /^(.*[\\/])?(http|https|xh|xhs)(\.exe)?$/i],
  ['ps', /^(Invoke-RestMethod|irm|Invoke-WebRequest|iwr)$/i],
]
const STDIN = /^(-|\/dev\/(stdin|fd\/\d+)|\/proc\/self\/fd\/\d+|con:?)$/i
const isUnread = (word: string) => unread(word) || /[$`]/.test(word)

// What one call sends: whether it writes, the inline values and the files of its body, and whether any of it is unreadable.
const bodyOf = (kind: string, args: readonly string[]) => {
  const values: string[] = []
  const files: string[] = []
  let isWrite = false
  let isRead = false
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
    // A short option may close a cluster (curl -sd @f) or hold its value glued (-XPUT, -d@f, gh -Fcontent=@f).
    const short = word.startsWith('--') ? null : kind === 'curl' ? /^-[a-zA-Z]*?([dTFKX])(.*)$/s.exec(word) : kind === 'host' ? /^-([fFX])(.+)$/s.exec(word) : null
    const [flag = '', glued] = word.startsWith('--')
      ? (word.split(/=(.*)/s) as [string, string | undefined])
      : short !== null
        ? [`-${short[1]}`, short[2] === '' ? undefined : short[2]]
        : [word, undefined]
    const after = glued ?? next

    if (/^(-X|--method|--request)$/.test(flag) || /^-Method$/i.test(word.split(':')[0] ?? '')) {
      const method = word.includes(':') && !word.startsWith('--') && flag !== '-X' ? word.split(':')[1] ?? '' : after
      isWrite ||= /^(PUT|POST|PATCH)$/i.test(method)
      // An explicit GET or HEAD reads: its fields go in the query string (gh api -X GET ... -f ref=x).
      isRead ||= /^(GET|HEAD)$/i.test(method)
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
        valueOrFile(after.replace(/^[^@=]*=(?=@)/, ''), false)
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
      const field = /^[^=:@]+:?=@(.*)$/.exec(word)
      field !== null ? ((isWrite = true), files.push(field[1] ?? '')) : /^[^=:]+:?=/.test(word) && !/^-/.test(word) && value(word)
    } else {
      const [name = '', colon] = word.split(/:(.*)/s)
      const given = colon ?? next

      if (/^-InFile$/i.test(name)) {
        isWrite = true
        files.push(given)
      } else if (/^-Body$/i.test(name)) {
        // The parser leaves an expression's value out ((Get-Content f -Raw)): no value is no literal.
        isUnreadable ||= given === '' || given.startsWith('-')
        value(given)
      } else if (/^@\w/.test(word)) {
        isWrite = true
        isUnreadable = true
      }
    }
  })

  return { isWrite: isWrite && !isRead, values, files, isUnreadable: isUnreadable || files.some(file => file === '' || isUnread(file) || STDIN.test(file)) }
}

const unescaped = (text: string) =>
  text.replace(/\\(?:u([0-9a-fA-F]{4})|([^u]))/g, (_, hex: string | undefined, one: string) =>
    hex === undefined ? (({ n: '\n', r: '\r', t: '\t' }) as Record<string, string>)[one] ?? one : String.fromCharCode(parseInt(hex, 16)),
  )

// Base64 runs, whitespace and \n escapes inside them taken out, the URL-safe alphabet read as the standard one.
const decoded = (text: string): string =>
  [...text.replace(/\\[nr]|\s+/g, '').matchAll(/[A-Za-z0-9+/_-]{24,}={0,2}/g)]
    .map(([run]) => {
      const body = run.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
      try {
        return atob(body.slice(0, body.length - (body.length % 4 === 1 ? 1 : 0)))
      } catch {
        return ''
      }
    })
    .join('\n')

async function apiCommit($: Engine, command: string): Promise<Denial | undefined> {
  const calls = CLIENTS.flatMap(([kind, binary]) =>
    invocations(command, binary).map(args => ({ kind, args: kind === 'host' ? args.slice(args.indexOf('api') + 1) : args, isApi: kind !== 'host' || args.includes('api') })),
  )
  const unreadable: Denial = ['check-failed', 'could not check the commit for secrets: this API call to a git host commits a body or endpoint the shell fills in, reads from stdin, a pipe, a splat or a config file, which this guard cannot read. Write the body to a file and pass it by name (--input body.json).']
  const isPiped = /\|\s*(Invoke-RestMethod|irm|Invoke-WebRequest|iwr)\b/i.test(command)
  // The parser puts a substitution's output apart from the word it fills, so a body value holding one is found in the text:
  // a header's $(gh auth token) is no body.
  const isSubstituted = /(?:\s-[fFd]|--field|--raw-field|--data[\w-]*|--json|--(?:body|post)-data|-Body)(?:\s+|[=:])[^\s]{0,200}?(?:\$\(|`|<\()|-Body\s*\(/i.test(command)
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
      args.some(word => API_COMMIT.test(word) || HOST_GRAPHQL.test(word)) ||
      (kind === 'host' && args.includes('graphql')) || (kind === 'host' && args.some(word => !word.startsWith('-') && isUnread(word)))

    if (!isApi || !isEndpoint || !(body.isWrite || isPsPiped || isSplat)) {
      continue
    }

    isInScope = true

    if (body.isUnreadable || isPsPiped || isSplat || isSubstituted) {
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

  for (const file of files) {
    const isAbsolute = /^([A-Za-z]:)?[\\/]|^~(?=$|[\\/])/.test(file)

    // A cd before the call moves a relative path from the folder read here.
    if (isMoved && !isAbsolute) {
      return unreadable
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

  const names = [...new Set(texts.flatMap(text => [text, unescaped(text)]).flatMap(text => [...sensitiveIn(text), ...sensitiveIn(decoded(text))]))]

  const [what, fix] = whatIn(names)

  return names.length === 0
    ? undefined
    : [names.every(isPii) ? 'pii-in-api-commit' : 'secret-in-api-commit', `this API call to a git host would commit ${what} (${names.join(', ')}). ${fix}`]
}

// Why the command must not run, or undefined. A Refusal says why it could not be checked.
async function check($: Engine, command: string): Promise<Denial | undefined> {
  const home = (await $.env.get('USERPROFILE').catch(() => undefined)) ?? (await $.env.get('HOME').catch(() => undefined)) ?? '~'
  const tilde = (dir: string) => dir.replace(/^~(?=$|[\\/])/, home)
  // The folders the commit may run in: the session's, each cd on its own and each after the ones before it (a cd that fails
  // leaves the shell where it was), and in each the call's -C chain, which git resolves itself.
  const session = ['-C', await $.session.cwd()]
  const bases: string[][] = [session]
  let chain = session
  let isCdUnread = false
  const cds = invocations(command, CD, true)

  for (const args of cds) {
    const dirs = args.filter((word, i) => !word.startsWith('-') || unread(word) || /^-(Path|LiteralPath)$/i.test(args[i - 1] ?? ''))
    isCdUnread ||= dirs.some(filled)

    for (const dir of dirs.filter(dir => !filled(dir))) {
      bases.push([...session, '-C', tilde(dir)])
      chain = [...chain, '-C', tilde(dir)]
      chain.length > 4 && bases.push(chain)
    }
  }

  // Past the cap, aliases are not looked up folder by folder: any alias is taken for a commit, which the cap then denies.
  const isTooMany = bases.length > MOST_REPOS
  const planned = await plan($, command, isTooMany ? [] : bases, isTooMany)

  if (planned === undefined) {
    return undefined
  }

  if (isTooMany) {
    return ['too-many-folders', `this command names too many folders to check for secrets before a commit (over ${MOST_REPOS}). Run the commit as a command of its own, from inside the repo.`]
  }

  if (MOVES_GIT.test(command)) {
    return ['git-moved', 'this command commits with a GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or like variable set, so the repo and index it commits from cannot be checked for secrets. Run the commit without them, or with git -C <folder>.']
  }

  if (planned.isDirUnread) {
    return ['dir-unread', 'this command commits in a folder the shell fills in (git -C with a variable, substitution or glob), so the repo cannot be checked for secrets. Write the folder out.']
  }

  if (isCdUnread) {
    return ['cd-unread', 'this command commits after a cd whose folder the shell fills in, so the repo cannot be checked for secrets. Write the folder out.']
  }

  // A git add's paths are the folder's it ran in, which a cd may have changed: past one, they stand for every file.
  const scope: Scope = cds.length === 0 ? planned.scope : { ...planned.scope, ...(planned.scope.tracked && { tracked: 'all' }), ...(planned.scope.untracked && { untracked: 'all' }) }

  const targets = new Map<string, string[]>()

  for (const base of bases) {
    for (const own of planned.globals) {
      const target = [...base, ...own.map(tilde)]
      targets.set(JSON.stringify(target), target)
    }
  }

  if (targets.size > MOST_REPOS) {
    return ['too-many-folders', `this command names too many folders to check for secrets before a commit (over ${MOST_REPOS}). Run the commit as a command of its own, from inside the repo.`]
  }

  const seen = new Set<string>()
  const found: Found[] = []

  for (const target of targets.values()) {
    found.push(...(await scanRepo($, target, scope, seen)))
  }

  // The message is committed and pushed too: -m's text (and a heredoc's) is in the command, a -F file is read. A file is looked
  // for in each folder the commit may run in; one that is not there fails the commit too. - is stdin, which the command holds.
  const inMessage = sensitiveIn(command)
  inMessage.length > 0 && found.push({ file: 'the commit message', names: inMessage })

  // -F - reads stdin: a redirected file is read, a pipe cannot be (reviewer). A message from $(cat msg.txt) is that file's text.
  const stdin = (scope.read ?? []).includes('-')
  const redirected = stdin ? [...command.matchAll(/(?<!<)<\s*([^\s<>|;&()]+)/g)].map(([, file = '']) => file) : []

  if (stdin && redirected.length === 0 && /(?<!\|)\|(?!\|)/.test(command)) {
    return ['check-failed', 'could not check the commit for secrets: git commit -F - reads its message from a pipe, which this guard cannot read. Pass the message file by name.']
  }

  const catted = [...command.matchAll(/\$\(\s*(?:cat|type|gc|get-content)\s+["']?([^\s)"']+)["']?\s*\)/gi)].map(([, file = '']) => file)

  const read = [...(scope.read ?? []), ...redirected, ...catted].filter(file => file !== '' && file !== '-')

  // A message or patch file whose path the shell fills in ($TMPDIR/msg.txt) cannot be read before it runs.
  if (read.some(filled)) {
    return ['file-unread', 'this command commits a message or patch file whose path the shell fills in, so it cannot be checked for secrets. Write the path out.']
  }

  for (const file of new Set(read)) {
    const dirs = [...targets.values()].map(target => target.reduce((dir, word, i) => (target[i - 1] === '-C' ? (/^([A-Za-z]:)?[\\/]/.test(word) ? word : `${dir}/${word}`) : dir), ''))
    const paths = /^([A-Za-z]:)?[\\/]|^~/.test(file) ? [tilde(file)] : [...new Set(dirs)].map(dir => `${dir}/${file}`)

    // shortcut: a file that cannot be read is taken as missing (git fails too); stat it if a guard-unreadable file is seen.
    for (const path of paths) {
      const text = await $.fs.read(path).then(String, () => undefined)
      const names = text === undefined ? [] : sensitiveIn(asText(text))
      names.length > 0 && found.push({ file, names })
    }
  }

  if (found.length === 0) {
    return undefined
  }

  // The file and the format, never the value; a file name that itself looks like a secret is not shown.
  const named = (file: string) => (sensitiveIn(file).length > 0 ? 'a file whose name looks like a secret or personal data' : file)
  const where = [...new Set(found.map(one => `${named(one.file)}: ${one.names.join(', ')}`))].slice(0, 10).join('; ')

  const names = found.flatMap(one => one.names)

  if (names.every(isPii)) {
    return ['pii-in-commit', `this commit would add personal data (${where}). Unstage the file (git restore --staged <file>) and ${PII_FIX.replace(/^R/, 'r')}`]
  }

  return ['secret-in-commit', `this commit would add a secret (${where}). Remove it from the file and read it from a secret store or the environment instead, unstage the file (git restore --staged <file>), add a file that only holds secrets to .gitignore, then commit again. If the value was ever pushed, rotate it.`]
}

