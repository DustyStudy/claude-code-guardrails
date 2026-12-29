import type { EngineInterface, Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { loadPolicy, outsideSandbox, settle } from './policy'
import { commandOf, DYNAMIC, insideOf, invocations, launchCommandOf, namedByShell, remembered, Unreadable, unreadable } from './shell'
import { trReadings } from './tr'
import { filledXargs } from './xargs'

type Args = readonly string[]
// Whether a tool's argument list installs or runs a package nothing pins. `depth` counts tools handing on to each other (uv run python -m pip).
type Check = (args: Args, depth?: number) => boolean

const options = (names: string) => new RegExp(`^(${names})$`)

// An argument list as its words, its flags, and the values of the options that take one (--opt value, --opt=value, -ovalue, -o=value).
// An option the table does not list leaves its value as a word, so the install reads as naming a package: a gap in a table denies.
// The option tables of npm, pnpm, yarn and bun, whose parsers read -pvalue as an option named pvalue: there the word after is
// still the package. pip, uv, gem, cargo, composer, poetry and conda read it as -p with a value.
const NOPT = new WeakSet<RegExp>()
const parse = (args: Args, valued: RegExp, isFirstWordLast = false) => {
  const words: string[] = []
  const at: number[] = []
  const flags: string[] = []
  const values: [string, string][] = []
  let hasEnded = false

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ''
    const [, option, attached] =
      /^(--[\w-]+)=([\s\S]*)$/.exec(arg) ?? (valued.test(arg) ? [] : /^(-\w)=([\s\S]*)$/.exec(arg) ?? (NOPT.has(valued) ? [] : /^(-\w)([\s\S]+)$/.exec(arg))) ?? []

    if (hasEnded || !arg.startsWith('-')) {
      words.push(arg)
      at.push(i)

      if (isFirstWordLast) {
        break
      }
    } else if (arg === '--') {
      hasEnded = true
    } else if (option !== undefined && valued.test(option)) {
      values.push([option, attached ?? ''])
    } else if (valued.test(arg)) {
      values.push([arg, args[++i] ?? ''])
    } else {
      flags.push(arg)
    }
  }

  return { words, at, flags, values }
}

// Stands where the shell puts words the guard cannot see: a $( ), a backtick, a PowerShell ( ), a brace list, what xargs appends.
// One character, so a reading that puts it in never grows past the parser's limit.
const MARK = '\uE000'
// A word the shell fills in can be any words: a verb, a tool's name, or both with a package after. Anywhere in the word, the
// special parameters and cmd's %X% too: npm i${X:-} evil, npm "$@", npm i%X% evil. No verb or tool name holds a $.
// Not after a / or a word and a colon, where the first word it can split into is a path or a script name: ./bin/$X, build:$ENV.
const FILL = /\$[\w{@*#?!$(-]|%[^%\s]+%/
const isFilled = (word: string) => {
  const at = word.search(FILL)

  return word.includes(MARK) || (at >= 0 && !/[\\/]|[^:]{2}:/.test(word.slice(0, at)))
}

/** Thrown where the verb or the tool is the shell's to fill in: read as an install. */
class Filled extends Error {}

// How many words the readings of one command have gone over. One tool that runs another, each read several ways, doubles at every
// step (yarn --a yarn --a yarn): past the limit the command is not read, so it does not run.
let wordsRead = 0
const spend = (words: number) => {
  wordsRead += words

  if (wordsRead > 4_000_000) {
    throw new Filled()
  }
}

// Each word that can be the first, with the arguments after it: a verb, a subcommand, the program to run. An unlisted option before
// a word may take that word as its value (npm --foo bar install x), so the word after it is read too, for as many such options as
// there are. `flag` names the options known to take no value; npm's parser gives even those a true or false.
const heads = (args: Args, valued: RegExp, flag = NEVER): [string, string[]][] => {
  spend(500 + args.length)
  const { words, at } = parse(args, valued)
  const found: [string, string[]][] = []

  for (const [n, word] of words.entries()) {
    const here = at[n] ?? 0
    const before = args[here - 1] ?? ''

    spend(args.length / 8)
    found.push([word, args.slice(here + 1)])

    if (!/^-[^=]*$/.test(before) || (flag.test(before) && !/^(true|false|null)$/.test(word))) {
      break
    }
  }

  return found
}

// Each way to read the verb, with the arguments after it.
const readings = (args: Args, valued: RegExp): [string, string[]][] => {
  const filled = args.findIndex(arg => arg.includes(MARK))

  return heads(args, valued).map(([word, rest]) => {
    // A substitution before the verb can hold the verb itself (--prefix $(echo x install evil)); a variable is read only as the verb.
    if (isFilled(word) || (filled >= 0 && filled < args.length - rest.length - 1)) {
      throw new Filled()
    }

    // bash drops a backslash in a word, cmd a caret: inst\all is install.
    return [word.replace(/[\\^]/g, ''), rest]
  })
}

// A tool's arguments read as they are, and again with its options spelled in full where it takes them another way.
const alsoAs =
  (check: Check, rewrite: (args: Args) => string[]): Check =>
  (args, depth) => {
    if (check(args, depth)) {
      return true
    }

    const again = rewrite(args)

    return again.some((arg, i) => arg !== args[i]) && check(again, depth)
  }
// Options a tool takes any start of, spelled in full.
const spelled = (starts: readonly (readonly [RegExp, string])[]) => (args: Args) =>
  args.map(arg => starts.reduce((text, [start, full]) => text.replace(start, full), arg))

// An exact version of a registry name: pkg@1.2.3, @scope/pkg@1.2.3 or pkg[extra]==1.2.3, not a range, a tag, a wildcard or a URL.
// After @x.y.z only a -prerelease or +build: npx evil@1.2.3.x is a range.
const PINNED = /^(@[\w.-]+\/)?[\w.-]+(\[[\w,.-]*\])?(@\d+\.\d+\.\d+([-+][\w.+-]*)?|==\d[\w.+-]*)$/
// A path on this machine, never a URL or a package name: ., ./x, ..\x, .[dev], ~/x, /x, C:\x.
const LOCAL = /^(\.{1,2}|~)([\\/]|\[|$)|^[\\/](?![\\/])|^[a-z]:[\\/]/i
// A source that is a URL or a share, where a name (conda-forge, nuget.org, a Pipfile index) is one set up beforehand.
// file://host/share is a share; only file:///x and file://localhost/x are on this machine.
const LOCAL_FILE = /^file:\/\/(localhost)?\//i
const REMOTE_URL = /^(?!file:\/\/(localhost)?\/)[a-z][\w+.-]*:\/\/|^[\\/]{2}/i
const NEVER = /$^/

// A registry or index serves whatever it likes under an exact version: only a path on this machine counts. npm takes --reg, any
// start of registry from regi, and a scope's own --@x:registry; pip's own options can come inside pipx's --pip-args.
// pip and pipx take any start of an option no other shares (--in, --ext); pnpm takes --config.registry.
const INDEX =
  /^(--reg(i(s(t(ry?)?)?)?)?|--@[^=\s]*:registry|--config\.(registry|@[^=\s]*:registry)|-i|--in(d(e(x(-(u(rl?)?)?)?)?)?)?|--ext(r(a(-(i(n(d(e(x(-(u(rl?)?)?)?)?)?)?)?)?)?)?)?|--default-index|-f|--find-links)$/
// An -i or -f may hold its value: -ihttps://x, -qi https://x. --in is --index-url's shortest start; --ins (--install-option) is not.
const PIP_INDEX = /(^|\s)(-[qvUI]*[if]|--(ext|in(?!s)|fi))/
// Each option with its value, read from the values and from the flags an unlisted --x=y leaves.
const pairs = ({ values, flags }: ReturnType<typeof parse>) => [
  ...values,
  ...flags.flatMap(flag => {
    const [, option = '', value = ''] = /^(--[^=]+)=([\s\S]*)$/.exec(flag) ?? []

    return option === '' ? [] : [[option, value] as [string, string]]
  }),
]
const remoteIndexes = (parsed: ReturnType<typeof parse>) =>
  pairs(parsed).filter(([option, index]) => (INDEX.test(option) && !LOCAL.test(index)) || (/^--pi(p(-(a(r(gs?)?)?)?)?)?$/.test(option) && PIP_INDEX.test(index)))
// A tool's own options before the verb, as the runner after it reads them: npm --registry=x exec y@1.2.3.
const indexesBefore = (args: Args, rest: Args, valued: RegExp) =>
  remoteIndexes(parse(args.slice(0, args.length - rest.length), valued)).map(([option, index]) => `${option}=${index}`)
// Set for one refusal() when the command sets a registry or index in the environment: npm_config_registry=x npx y@1.2.3.
let isIndexFromEnv = false
// The registry variables the JS package managers read, for a bare install: GOPRIVATE does not move npm.
let isJsIndexFromEnv = false

// npx, bunx, uvx and the like fetch the package they run. Their own options end at the first word; --no-install runs only what is there.
// The program they run is read as its own command: npx --no-install npm install x.
// npm takes --no, -n and --no-yes (or --no-y) as yes=false, and npx alone rewrites --no-install to it: under npm exec it is an
// unknown config and the package is installed. The other runners keep --no and --no-install.
const NPM_NO = /^(-n|--no(-y(es?)?)?|--y(es?)?=false)$/
const NPX_NO = /^(-n|--no(-y(es?)?)?|--y(es?)?=false|--no-install)$/
const RUNNER_NO = /^--no(-install)?$/
// --no=false and --no=null are yes too.
const YES = /^(-y|--y(es?)?(=(?!false$).*)?|(-n|--no(-y(es?)?)?)=(false|null))$/
// Runner options known to take no value. npm reads any other --x it does not know as taking the word after it: npx --editor vi evil runs evil.
const RUN_FLAG =
  /^--(no-[\w-]+|quiet|silent|verbose|json|force|offline|prefer-offline|prefer-online|ignore-scripts|ignore-existing|legacy-peer-deps|strict-peer-deps|global|isolated|refresh|bun|dry-run|foreground-scripts|workspaces|include-workspace-root|if-present|preview|native-tls|force-reinstall|system-site-packages|fetch-missing-python|shell-mode|help|version)$/
// The same for short ones, alone or in a group. Any other may take the word after it: uvx -P ruff==0.4.1 evil runs evil.
const RUN_FLAGS = /^-[adfghlnqrsvyBDEOSUV]+$/
const RUN_SHORT = /^-[adfghlnqrsvyBDEOSUV]*\w$/
const runsUnpinned = (args: Args, valued: RegExp, from: RegExp, also = NEVER, no = RUNNER_NO, chain = 0): boolean => {
  spend(args.length)
  const parsed = parse(args, valued, true)
  const { words, at, flags, values } = parsed
  const first = at[0] ?? -1
  const before = args[first - 1] ?? ''

  // npm's parser takes a true, false or null after any option as its value, and --no false (or null) is no refusal. npx makes
  // --no-install --yes=false first.
  if (first > 0 && /^(true|false|null)$/.test(words[0] ?? '') && /^-[^=]+$/.test(before) && before !== '--no-install') {
    const read = words[0] !== 'true' && no.test(before) ? '--yes' : before

    if (chain >= 8 || runsUnpinned([...args.slice(0, first - 1), read, ...args.slice(first + 1)], valued, from, also, no, chain + 1)) {
      return true
    }
  } else if (
    // Read again with an unknown --x before the first word taking that word as its value; the chain of them is read by recursion.
    // More than 8 in a row is not read, so it does not run: each reading copies the list. pnpm dlx -c is --shell-mode, a flag.
    first > 0 &&
    ((/^--[^=]+$/.test(before) && !RUN_FLAG.test(before)) || (RUN_SHORT.test(before) && !RUN_FLAGS.test(before) && !(before === '-c' && NOPT.has(valued)))) &&
    !no.test(before) &&
    !YES.test(before)
  ) {
    if (chain >= 8 || runsUnpinned([...args.slice(0, first - 1), ...args.slice(first + 1)], valued, from, also, no, chain + 1)) {
      return true
    }
  }

  const named = values.filter(([option]) => from.test(option) || also.test(option)).map(([, value]) => value)
  // With --package or --from the word is a command inside that package, not a package.
  const targets = values.some(([option]) => from.test(option)) ? named : [...named, ...words]
  // The last of --no and --yes wins: npx --no-install --yes x installs x. npm takes --y and --ye for --yes.
  const isNoInstall = no.test([...flags].reverse().find(flag => no.test(flag) || YES.test(flag)) ?? '')
  const isRemoteIndex = isIndexFromEnv || remoteIndexes(parsed).length > 0

  return (
    // npm exec -c "pip install x" (--cal too): the string is a command line of its own, as is pnpm dlx -c's (--shell-mode) first word.
    values.some(([option, line]) => /^(-c|--call?)$/.test(option) && refusal(line) !== undefined) ||
    (flags.some(flag => /^(-c|--shell-mode)$/.test(flag)) && refusal(words[0] ?? '') !== undefined) ||
    (!isNoInstall && (isRemoteIndex || targets.some(target => !PINNED.test(target)))) ||
    handsTo((words[0] ?? '').split('@')[0] ?? '', args.slice((at[0] ?? args.length) + 1), 0)
  )
}

const PIP = options(
  '-r|--requirement|-c|--constraint|-e|--editable|-d|--dest|-w|--wheel-dir|-t|--target|-i|--index-url|--extra-index-url|-f|--find-links|--retries|--timeout|--proxy|--cache-dir|--trusted-host|--log|--python|--platform|--python-version|--implementation|--abi|--root|--prefix|--src|--upgrade-strategy|-C|--config-settings|--no-binary|--only-binary|--progress-bar|--root-user-action|--report|--use-feature|--use-deprecated|--exists-action|--cert|--client-cert|--keyring-provider|--global-option|--index|--default-index',
)
// After the verb, uv pip's -p and --python-platform take a value too. pip has no such options.
const PIP_AFTER_VERB = new RegExp(`${PIP.source}|^(-p|--python-platform)$`)
// pip options known to take no value: only after one of these (or a value) is the next option read as an option.
const PIP_FLAG =
  /^(-q|-v|-U|-I|-h|--help|--require-hashes|--quiet|--verbose|--upgrade|--user|--pre|--no-deps|--no-cache-dir|--no-input|--no-index|--force-reinstall|--ignore-installed|--disable-pip-version-check|--dry-run|--prefer-binary|--no-build-isolation|--no-compile|--break-system-packages|--isolated|--no-color|--system|--strict)$/
// pip takes the word after an option that wants a value as that value, and accepts shortened option names: in
// `--log --require-hashes` and `--lo --require-hashes` no hash is required. A flag counts only where nothing before it can take it.
const hasFlag = (rest: Args, flag: RegExp) =>
  rest.some((arg, i) => {
    const before = rest[i - 1] ?? ''

    return flag.test(arg) && (!/^-[^=]*$/.test(before) || PIP_FLAG.test(before))
  })

const pip: Check = args =>
  readings(args, PIP).some(([verb, rest]) => {
    const parsed = parse(rest, PIP_AFTER_VERB)
    const { words, flags, values } = parsed
    // uv takes the last of --require-hashes and --no-require-hashes, and --no-verify-hashes skips the check.
    const isHashed =
      hasFlag(rest, /^--require-hashes$/) && rest.lastIndexOf('--no-require-hashes') < rest.lastIndexOf('--require-hashes') && !rest.includes('--no-verify-hashes')
    // Hashes in a requirements file fetched from elsewhere pin nothing: -r https://..., --req=https://..., -rhttps://...
    const isRemote = [
      ...values.filter(([option]) => /^(-r|--requirement)$/.test(option)).map(([, file]) => file),
      // -r in a group of short options holds its value too: -qrhttps://...
      ...flags.filter(flag => /^(-[a-zA-Z]*r|--r[\w-]*=)/.test(flag)),
      ...(verb === 'sync' ? words : []),
    ].some(file => file.includes('://'))

    // pip config set global.index-url x: every later pip install reads x.
    if (verb === 'config') {
      const [action, key = '', value = ''] = words

      // trusted-host lets pip take a host's packages over plain HTTP or a certificate it does not check; cert names whose it takes.
      return (
        action === 'set' &&
        (/(^|\.)(trusted[-_]host|cert)$/i.test(key) ||
          (/(^|\.)(index[-_]url|extra[-_]index[-_]url|find[-_]links|index)$/i.test(key) && !LOCAL.test(value) && !/^https:\/\/pypi\.org\/simple\/?$/i.test(value)))
      )
    }

    // uv pip compile against another index writes that index's hashes into the lockfile a later hashed install trusts.
    if (verb === 'compile') {
      return isIndexFromEnv || remoteIndexes(parse(rest, PIP)).length > 0
    }

    // uv pip sync installs what its requirements files name.
    if (verb === 'sync') {
      return !isHashed || isRemote
    }

    // pip download and pip wheel fetch what they name as install does.
    if (!/^(install|download|wheel)$/.test(verb)) {
      return false
    }

    // pip refuses a package named on the command line under --require-hashes, so with one the flag is not trusted; --help only prints.
    if (words.length === 0 && !isRemote && (isHashed || hasFlag(rest, /^(-h|--help)$/))) {
      return false
    }

    // pip wheel . builds a path as -e installs one.
    const local = [...values.filter(([option]) => /^(-e|--editable)$/.test(option)).map(([, path]) => path), ...(verb === 'install' ? [] : words)]

    // -e exempts a path on this machine and nothing beside it: not a git+ URL, a package name, a requirements file, or another index,
    // which would serve the project's build tools and dependencies.
    return !(
      local.length > 0 &&
      !isIndexFromEnv &&
      remoteIndexes(parsed).every(([, index]) => /^https:\/\/pypi\.org\/simple\/?$/i.test(index)) &&
      !values.some(([option]) => /^--(trusted-host|cert)$/.test(option)) &&
      (verb !== 'install' || words.length === 0) &&
      local.every(path => LOCAL.test(path)) &&
      !values.some(([option]) => /^(-r|--requirement)$/.test(option)) &&
      flags.every(flag => PIP_FLAG.test(flag))
    )
  })

// --package-lock=false, =0 and =null all turn it off: anything but =true counts. shrinkwrap is npm's alias for package-lock, and
// npm takes any start of it from shr: --shrinkw=false, --no-shr.
const LOCK_KEY = String.raw`(package-lock|lockfile|shr(i(n(k(w(r(ap?)?)?)?)?)?)?)`
// pnpm's --lockfile-dir points the install at another folder's lockfile, which can be empty.
const NO_LOCK = new RegExp(String.raw`^--no-${LOCK_KEY}$|^--${LOCK_KEY}=(?!true$)|^--lockfile-dir(=|$)`)
const LOCK_OPTION = new RegExp(`^--${LOCK_KEY}$`)
// npm's parser also reads `--package-lock false` as a value.
const isLockless = (args: Args) => args.some((arg, i) => NO_LOCK.test(arg) || (LOCK_OPTION.test(arg) && args[i + 1] === 'false'))
const PACKAGE = /^(-p|--package)$/
// npm config set package-lock false, npm set package-lock=false: anything but true turns it off for every later install.
// npm config set force true: anything but false turns force on, so npm audit fix is npm audit fix --force.
// npm config set registry x (yarn's npmRegistryServer, a scope's @x:registry) points every later runner, pinned or not, at x;
// pnpm's dangerously-allow-all-builds runs every dependency's install scripts.
const DEFAULT_REGISTRY = /^["']?https:\/\/(registry\.(npmjs\.org|yarnpkg\.com)|npm\.pkg\.github\.com)\/?["']?$/i
const setsNoLock = (rest: Args) =>
  rest.some(arg => new RegExp(String.raw`npmRegistryServer["']?\s*[:=]\s*["']?(?!https:\/\/${JS_HOST})\S`, 'i').test(arg)) ||
  // yarn config set packageExtensions '{...}' --json, or 'packageExtensions["a@*"].dependencies.b' <spec>: read as .yarnrc.yml is.
  rest.some((arg, i) => /^packageExtensions(?![\w-])/i.test(arg) && extendsFromElsewhere(normalized(`packageExtensions: ${rest.slice(i + 1).join(' ')}`))) ||
  rest.some((arg, i) => {
    // pnpm reads scriptShell as script-shell and npm script_shell: the key is compared lowercased, with - and _ gone.
    const [, written, value = rest[i + 1]] = /^(?!-)([^=]+)(?:=(.*))?$/.exec(arg) ?? []
    const [, key] =
      /^(packagelock|lockfile|shrinkwrap|force|dangerouslyallowallbuilds|(?:@[^=\s]*:)?registry|(?:[\w.@]*\.)?npmregistryserver|globalconfig|userconfig|checksumbehavior|strictssl|enablestrictssl|yarnpath|scriptshell|nodeoptions|git|shell|onloadscript|initmodule|(?:global)?pnpmfile|verifystoreintegrity|plugins|ca|cafile|cafilepath|httpscafilepath|package|call)$/.exec(
        (written ?? '').replace(/[-_]/g, '').toLowerCase(),
      ) ?? []

    // userconfig and globalconfig name a file the guard cannot read, yarnPath a script every yarn call runs; yarn's checksumBehavior
    // other than throw lets a changed package in; strict-ssl off takes any certificate.
    return (
      key !== undefined &&
      // script-shell, node-options, git, shell, onload-script, init-module, a pnpmfile and a yarn plugin name a program npm, pnpm or yarn runs.
      // A CA of the command's choosing takes any server for the registry; package and call are what a bare npm exec installs and runs.
      // Those three alone are words a value can be.
      (/config$|^yarnpath$|^(scriptshell|nodeoptions|git|shell|onloadscript|initmodule|(global)?pnpmfile|plugins|(https)?cafile(path)?)$/.test(key) ||
        (/^(ca|package|call)$/.test(key) && value !== undefined) ||
        (key === 'checksumbehavior'
          ? value !== 'throw'
          : /registry/.test(key)
            ? !DEFAULT_REGISTRY.test(value ?? '')
            : value !== (/^(force|dangerouslyallowallbuilds)$/.test(key) ? 'false' : 'true')))
    )
  })

// The lines npm explore handed on in one command, and whether each is refused: each is read once, as refusal() reads a command several
// ways and one explore inside another would multiply them. Past 8 of them, or 8,000 characters in all, the next is denied unread.
const explored = new Map<string, boolean>()
let exploredLength = 0
// A package named on the command line comes from the registry as it is today, not from a lockfile.
// Only npm's -c is --call (and --cal its start), with a command line as its value; pnpm's -c is --shell-mode, a flag.
const js = (valuedNames: string, installs: RegExp, runs: RegExp, isCamel = false, no = RUNNER_NO, call = '', selfUpdate = /^self-update$/) => {
  const valued = options(valuedNames)
  const runValued = options(`${valuedNames}|-p|--package|--call${call}`)
  NOPT.add(valued).add(runValued)
  const runAs =
    (exempt: RegExp): Check =>
    args =>
      runsUnpinned(args, runValued, PACKAGE, NEVER, exempt)
  const run = runAs(no)
  const check = (args: Args, nested = 0): boolean => {
    spend(4 * args.length)
    const isLockOff = isLockless(args)

    // yarn --no-lockfile: no verb is an install. pnpm 10 runs dependencies' install scripts under --dangerously-allow-all-builds.
    if ((isLockOff && parse(args, valued).words.length === 0) || args.some(arg => /^--(config\.)?dangerously-allow-all-builds(=(?!false$).*)?$/.test(arg))) {
      return true
    }

    return readings(args, valued).some(([written, rest]) => {
      spend(rest.length)
      const { words, at } = parse(rest, valued)
      // npm reads installTest as install-test, and any start of config and pkg no other verb shares.
      const verb = isCamel
        ? written.replace(/[A-Z]/g, char => `-${char.toLowerCase()}`).replace(/^con(fi?)?$/, 'config').replace(/^pk$/, 'pkg')
        : written
      // The arguments after a subcommand (config set, audit fix), whatever options stand before it.
      const after = (name: string) => heads(rest, valued, RUN_FLAG).find(([word]) => word === name)?.[1]

      // yarn global add, yarn workspace web add, yarn workspaces foreach add, pnpm recursive (multi, m) add: the verb comes after.
      if (nested < 2 && /^(global|workspaces?|recursive|multi|m)$/.test(verb)) {
        return check(/^workspace/.test(verb) ? rest.slice((at[0] ?? rest.length) + 1) : rest, nested + 1)
      }

      // npm reads its options wherever they stand: npm --package=evil exec x, npm --call="pip install x" exec.
      if (runs.test(verb)) {
        const before = parse(args.slice(0, args.length - rest.length), runValued).values.map(([option, value]) => `${option}=${value}`)

        return run([...indexesBefore(args, rest, valued), ...before, ...rest])
      }

      // npm explore x -- npm install y hands what follows the package to a shell.
      if (isCamel && EXPLORE.test(verb)) {
        const line = words.slice(1).join(' ')
        const key = `${isIndexFromEnv} ${isJsIndexFromEnv} ${isGoModFromEnv} ${line}`
        const known = explored.get(key)

        if (known !== undefined || explored.size >= 8 || exploredLength > 8_000) {
          return known ?? true
        }

        explored.set(key, true)
        exploredLength += line.length
        const isRefused = refusal(line) !== undefined
        explored.set(key, isRefused)

        return isRefused
      }

      // npm audit fix --force and update --latest move past the ranges package.json declares. An option before the verb counts too.
      if (
        (/^au(d(it?)?)?$/.test(verb) && after('fix') !== undefined && args.some(arg => /^(-[a-zA-Z]*f[a-zA-Z]*|--fo(r(ce?)?)?(=(?!false$).*)?)$/.test(arg))) ||
        (/^(up|update|upgrade)$/.test(verb) && args.some(arg => /^(-[a-zA-Z]*L[a-zA-Z]*|--lat(e(st?)?)?(=(?!false$).*)?)$/.test(arg)))
      ) {
        return true
      }

      // bun pm trust --all runs every untrusted dependency's install scripts.
      if (verb === 'pm' && words[0] === 'trust' && rest.includes('--all')) {
        return true
      }

      // pnpm self-update, bun upgrade, yarn set version and yarn policies set-version fetch the tool itself: only x.y.z is pinned.
      if (selfUpdate.test(verb) || (verb === 'set' && words[0] === 'version') || (verb === 'policies' && words[0] === 'set-version')) {
        return (
          verb === 'upgrade' ||
          !/^\d+\.\d+\.\d+$/.test(words[verb === 'self-update' ? 0 : 1] ?? '') ||
          isJsIndexFromEnv ||
          remoteIndexes(parse(args, valued)).some(([, index]) => !DEFAULT_REGISTRY.test(index))
        )
      }

      // npm pkg set dependencies.x=<url> or overrides.x=^1 writes what the next install fetches: only x.y.z or a file: path passes.
      // bun pm pkg set is the same; pnpm.overrides and pnpm.packageExtensions are pnpm's. packageManager names the tool corepack
      // fetches: only name@x.y.z, with or without its +sha hash.
      const pkgSet = verb === 'pkg' ? after('set') : verb === 'pm' && words[0] === 'pkg' && words[1] === 'set' ? rest : undefined
      if (pkgSet !== undefined) {
        return parse(pkgSet, valued).words.some(word => {
          const [, key, value] = /^([^=]*)=([\s\S]*)$/.exec(word) ?? []

          return (
            key !== undefined &&
            ((/^["']?(pnpm\.)?((dev|optional|peer|bundle|bundled)?dependencies|overrides|resolutions|packageExtensions)(?![\w-])/i.test(key) &&
              !/^["']?(\d+\.\d+\.\d+([-+][\w.+-]*)?|file:(?![\\/]{2})[^\s"']*|file:\/\/(localhost)?\/[^\s"']*)["']?$/.test(value ?? '')) ||
              (/^["']?packageManager(?![\w-])/i.test(key) && !/^["']?[a-z][\w.-]*@\d+\.\d+\.\d+(\+sha\d+\.[\w+/=.-]+)?["']?$/i.test(value ?? '')))
          )
        })
      }

      // bun c is create, not config.
      if (/^(c|config|set)$/.test(verb) && !installs.test(verb)) {
        return (verb === 'set' || after('set') !== undefined) && setsNoLock(rest)
      }

      // yarn plugin import loads code into every later yarn call: only a file on this machine is pinned.
      if (verb === 'plugin' && words[0] === 'import') {
        return words.slice(1).some(word => !LOCAL.test(word))
      }

      // pnpm exec pip install x, yarn run pip install x, and pnpm's own fallback, pnpm pip install x: the program is read as its own command.
      return /^(exec|run|run-script)$/.test(verb)
        ? runsProgram(rest, valued, 0)
        : // A bare install from a registry the command names (--registry=x, npm_config_registry=x) resolves what the lockfile does not pin there.
          (installs.test(verb) &&
            (words.length > 0 || isLockOff || isJsIndexFromEnv || remoteIndexes(parse(args, valued)).some(([, index]) => !DEFAULT_REGISTRY.test(index)))) ||
            handsTo(verb, rest, 0)
    })
  }

  return { check: (args: Args) => check(args), run, runAs }
}

// npm takes any start of a verb that no other verb shares: upd, creat, exe. `least` is the shortest start read as the verb.
const short = (verb: string, least: number) => verb.slice(0, least) + [...verb.slice(least)].reduceRight((rest, char) => `(${char}${rest})?`, '')
const EXPLORE = options(short('explore', 4))
const npm = js(
  `--loglevel|-w|--workspace|--${short('registry', 3)}|--prefix|--cache|--userconfig|--omit|--include|--tag`,
  // npm takes any of these spellings for install, and update, link and init fetch a named package too.
  options(
    `i|it|add|ln|${short('install-test', 2)}|${short('isntall', 2)}|${short('update', 2)}|${short('upgrade', 3)}|${short('udpate', 2)}|${short('link', 3)}|${short('init', 3)}|${short('innit', 3)}|${short('create', 2)}`,
  ),
  options(`x|${short('exec', 3)}`),
  true,
  NPM_NO,
  '|-c|--cal',
)
// npm and pnpm drop any number of dashes from an option they know (-registry=x is --registry=x, --c x is -c x) and read a word made
// of one-letter options as each of them (-yc x is -y -c x). What follows -- is the program's.
const dashed = (args: Args) => {
  const end = args.indexOf('--')

  return args.flatMap((arg, i) => {
    const [, name, value = ''] = (end < 0 || i < end ? /^-+([^-=][^=]*)(=[\s\S]*)?$/.exec(arg) : undefined) ?? []

    if (name === undefined) {
      return [arg]
    }

    if (!/^[aBCcDdEfgHhLlmnOPpqSsvwy]+$/.test(name) || /^(all|ca|call)$/.test(name)) {
      return [`--${name}${value}`]
    }

    return [...name].map((letter, n) => `-${letter}${n === name.length - 1 ? value : ''}`)
  })
}
// -userconfig x: the rule on the command's text reads --userconfig alone.
const anyDashes = (check: Check) => alsoAs((args, depth) => args.some(arg => /^--(user|global)c/.test(arg)) || check(args, depth), dashed)
const pnpm = js('--filter|-F|-C|--dir|--registry|--loglevel|--store-dir|--reporter', /^(i|install|add|up|update|upgrade|create)$/, /^dlx$/)
const yarn = js('--cwd|--network-timeout|--registry|--modules-folder|--cache-folder|--mutex', /^(install|add|up|upgrade|create)$/, /^dlx$/)
// bun c is create, bun up update.
const bun = js('--cwd|--registry', /^(i|install|a|add|up|update|c|create)$/, /^x$/, false, RUNNER_NO, '', /^(self-update|upgrade)$/)

const UV = options(
  '--directory|--project|--python|-p|--index-url|-i|--extra-index-url|--index|--default-index|-f|--find-links|--cache-dir|--config-file|--color|--with|-w|--with-requirements|--with-editable|--from|--group|--extra|--package',
)
const WITH = /^(-w|--with(-requirements|-editable)?)$/
// --config-file names a uv.toml the guard cannot read, which can set the index; --allow-insecure-host takes a host's packages
// over plain HTTP or a certificate it does not check.
const hasUvConfig = (args: Args) => args.some(arg => /^--(config-file|allow-insecure-host|trusted-host)(=|$)/.test(arg))
const uvx: Check = args => hasUvConfig(args) || runsUnpinned(args, UV, /^--from$/, WITH)
// uv's options known to take no value: the word after one is the script or the program. Any other unlisted one may take it.
const UV_FLAG =
  /^(-[mnqsvUh]+|--(module|script|gui-script|all-(extras|groups|packages)|(no|only)-dev|dev|no-(default-groups|editable|env-file|sync|project|index|sources|build|build-isolation|binary|cache|managed-python|python-downloads|progress|config|preview)|exact|isolated|active|locked|frozen|upgrade|reinstall|compile-bytecode|refresh|managed-python|quiet|verbose|system-certs|native-tls|offline|preview|help))$/
// uv sync and uv run install from uv.lock. uv lock --upgrade rewrites the lockfile and installs nothing: it runs.
const uv: Check = (args, depth = 0) =>
  hasUvConfig(args) ||
  readings(args, UV).some(([verb, rest]) => {
    const { words } = parse(rest, UV, true)

    switch (verb) {
      case 'pip':
        return pip(rest)
      case 'add':
        // -rURL and --requirements=URL hold the file they add from: written apart it is a word.
        return words.length > 0 || rest.some(arg => /^(-[a-zA-Z]*r|--requirements?=)/.test(arg))
      // uv sync from another index (--index x, UV_INDEX=x) resolves afresh what uv.lock pins elsewhere.
      case 'sync':
      case 'lock':
        return isIndexFromEnv || remoteIndexes(parse(args, UV)).length > 0
      // uv self update fetches uv itself: only an x.y.z is pinned.
      case 'self':
        // An x.y.z after --token is the option's value, not the version.
        return heads(rest, UV, UV_FLAG).some(
          ([sub, after]) => sub === 'update' && !after.some((word, i) => /^v?\d+\.\d+\.\d+$/.test(word) && !/^--[^=]+$/.test(after[i - 1] ?? '')),
        )
      case 'tool':
        return heads(rest, UV, UV_FLAG).some(([sub, after]) => (sub === 'run' ? uvx([...indexesBefore(args, after, UV), ...after]) : /^(install|upgrade)$/.test(sub)))
      case 'run': {
        const scripts = heads(rest, UV, UV_FLAG)
        // uv's own options: all before the last word that can be the script.
        const own = parse(rest.slice(0, rest.length - (scripts.at(-1)?.[1].length ?? -1) - 1), UV)

        // uv run pip install x: the command it runs is read as its own. uv run https://x/y.py fetches the script and its dependencies.
        return (
          isIndexFromEnv ||
          remoteIndexes(own).length > 0 ||
          own.values.some(([option]) => WITH.test(option)) ||
          scripts.some(([word]) => /^https?:/i.test(word)) ||
          runsProgram(rest, UV, depth, UV_FLAG)
        )
      }
      default:
        return false
    }
  })

// python -m pip, -mpip, -um pip: the module's arguments follow it. A module inside the package runs it too: pip.__main__.
const python: Check = (args, depth = 0) =>
  args.some((arg, i) => {
    const [isModule, attached] = /^-[a-ln-zA-Z]*m(.*)$/.exec(arg) ?? []

    if (isModule === undefined) {
      return false
    }

    const name = (attached || (args[i + 1] ?? '')).split('.')[0] ?? ''
    const after = args.slice(attached ? i + 1 : i + 2)

    // python -m runpy pip install x runs the next word as a module.
    return name === 'runpy' ? handsTo('python', ['-m', ...after], depth) : handsTo(name, after, depth)
  })

// corepack npm install x, corepack pnpm@9 add x.
// corepack use, prepare, install and up fetch a package manager: only pnpm@x.y.z is pinned (prepare alone reads packageManager).
// COREPACK_NPM_REGISTRY or COREPACK_INTEGRITY_KEYS in the command changes where it comes from or what checks it.
const corepack: Check = (args, depth = 0) => {
  const words = args.filter(arg => !arg.startsWith('-'))

  return /^(use|prepare|install|up)$/.test(words[0] ?? '')
    ? isIndexFromEnv || words[0] === 'up' || words.slice(1).some(word => !PINNED.test(word))
    : // corepack pnpm@latest fetches that version first.
      ((args[0] ?? '').includes('@') && !PINNED.test(args[0] ?? '')) || handsTo((args[0] ?? '').split('@')[0] ?? '', args.slice(1), depth)
}

// pip arguments handed on inside another tool's option (pipx --pip-args, pipenv --extra-pip-args) that add a package or an index.
const addsWithPip = (value: string) => {
  const { words, values } = parse(value.split(/\s+/).filter(Boolean), PIP)

  return words.length > 0 || values.some(([name]) => /^(-r|--requirement|-e|--editable|-c|--constraint)$/.test(name)) || value.includes('://')
}
const PIPX = options('--spec|--python|--pip-args|--index-url|-i|--suffix|--preinstall')
// pipx takes any start of an option no other shares.
const PIPX_STARTS = [
  [/^--spe?(?==|$)/, '--spec'],
  [new RegExp(`^--${short('pip-args', 2)}(?==|$)`), '--pip-args'],
  [new RegExp(`^--(${short('preinstall', 4)}(?==|$)|pre?(?==))`), '--preinstall'],
] as const
const pipx: Check = args =>
  readings(args, PIPX).some(([verb, rest]) => {
    // pipx runpip venv install x: pip's own arguments follow the venv.
    const { at } = parse(rest, PIPX, true)

    // pipx run --pip-args='evil' or '-r https://x' adds packages pip installs beside the pinned one; --preinstall evil adds one too.
    // --with=evil too: --with evil leaves evil as a word.
    const own = parse(rest, PIPX, true)
    const addsPackages =
      own.values.some(([option, value]) => (/^--pi/.test(option) ? addsWithPip(value) : /^--pr/.test(option) && !PINNED.test(value))) ||
      own.flags.some(flag => /^--w(i(th?)?)?=/.test(flag) && !PINNED.test(flag.slice(flag.indexOf('=') + 1)))

    return verb === 'run'
      ? addsPackages || runsUnpinned(rest, PIPX, /^--spec$/)
      : verb === 'runpip'
        ? pip(rest.slice((at[0] ?? rest.length) + 1))
        : /^(install|inject|upgrade|reinstall|upgrade-all|reinstall-all|upgrade-shared)$/.test(verb)
  })

// A tool with one install verb: denied when what it names is not pinned.
const named =
  (valued: RegExp, verbs: RegExp, isUnpinned: (parsed: ReturnType<typeof parse>) => boolean): Check =>
  args =>
    readings(args, valued).some(([verb, rest]) => verbs.test(verb) && isUnpinned(parse(rest, valued)))

// A crate from anywhere but --path needs --locked and one exact version: crate@1.2.3, --version 1.2.3 or =1.2.3, or a git
// commit (--rev and its full hash). --locked alone pins only the crate's own dependencies, not the crate. cargo binstall fetches a
// built crate the same way, without --locked. cargo add writes crate@1.2.3 as ^1.2.3, so only crate@=1.2.3 is exact there.
// An --index named here serves whatever it likes under an exact version.
const CARGO_EXACT = /^=?\d+\.\d+\.\d[\w.+-]*$/
const CARGO = options(
  '--path|--root|--target-dir|-j|--jobs|--profile|--features|-F|--version|--vers|--bin|--example|--target|--registry|--index|--config|-Z|--git|--rev|--tag|--branch|--rename|-p|--package|--manifest-path|--install-path|--targets|--strategies|--disable-strategies|--pkg-url|--pkg-fmt|--bin-dir',
)
const cargo: Check = args =>
  // cargo --config 'alias.ii="install x"' ii: a verb the command defines can be install. CARGO_ALIAS_II is read in refusal().
  // A --config that is not key=value names a file the guard cannot read, which can define a registry or an alias.
  parse(args, CARGO).values.some(([option, value]) => option === '--config' && (/^\s*["']?(alias|source|registries|registry)\b/i.test(value) || !value.includes('=') || /\.toml["']?\s*$/i.test(value))) ||
  readings(args, CARGO).some(([verb, rest]) => {
    const { words, flags, values } = parse(rest, CARGO)
    const value = (option: RegExp) => values.filter(([name]) => option.test(name)).map(([, given]) => given)
    const git = value(/^--git$/)
    const versions = value(/^--vers(ion)?$/)
    const isExact = (version: string) => (verb === 'add' ? /^=\d+\.\d+\.\d[\w.+-]*$/ : CARGO_EXACT).test(version)
    const isPinned =
      git.length > 0
        ? value(/^--rev$/).some(rev => /^[0-9a-f]{40}$/i.test(rev))
        : words.every(word => (versions.length > 0 ? versions.every(isExact) : isExact(word.split('@')[1] ?? '')))
    // --config 'registries.x.index="..."' or source.crates-io.replace-with defines a registry, as CARGO_REGISTRIES_X_INDEX does.
    const isRemote =
      isIndexFromEnv ||
      values.some(([option, url]) => (/^--(index|pkg-url)$/.test(option) && !LOCAL.test(url)) || (option === '--config' && /\b(registr(y|ies)|source)\./i.test(url)))
    const paths = value(/^--path$/)

    // A crate added from a path on this machine.
    if (!/^(install|binstall|quickinstall|add)$/.test(verb) || (verb === 'add' && paths.length > 0 && paths.every(path => LOCAL.test(path)))) {
      return false
    }

    return isRemote || ((words.length > 0 || git.length > 0) && !((verb !== 'install' || flags.includes('--locked')) && isPinned))
  })
// A package source, feed or index named on the command line serves whatever it likes under an exact version.
const isRemoteSource = (values: [string, string][], option: RegExp) => values.some(([name, source]) => option.test(name) && !LOCAL.test(source))
// -v takes a requirement: '>= 0' and '~> 1.0' take whatever is newest; 1.2.3 and '= 1.2.3' are exact.
const GEM_EXACT = /^(=\s*)?\d[\w.-]*$/
const GEM = options('-v|--version|-i|--install-dir|-n|--bindir|-s|--source|-P|--trust-policy|--platform')
// gem exec -v 2.5.0 bundler add x: the gem it runs is read as its own command.
const gemExec: Check = (args, depth = 0) =>
  // gem exec --gem bundler bundle add x: the option's value comes before the program.
  readings(args, GEM).some(([verb, rest]) => /^ex(ec?)?$/.test(verb) && runsProgram(rest, GEM, depth))
// RubyGems takes any start of an option no other shares.
const GEM_STARTS = [
  [/^--so(u(r(ce?)?)?)?(?==|$)/, '--source'],
  [/^--vers(i(on?)?)?(?==|$)/, '--version'],
] as const
const gemInstall = named(
  GEM,
  // gem exec fetches the gem it runs, as npx does.
  /^i(n|ns|nst|nsta|nstal|nstall)?$|^ex(ec?)?$/,
  ({ words, values }) => {
    const versions = values.filter(([option]) => /^(-v|--version)$/.test(option)).map(([, version]) => version)
    const isPinned = versions.length > 0 && versions.every(version => GEM_EXACT.test(version))

    // gem install x:1.2.3 names its own version, and -v does not change it. A --source named here serves what it likes.
    return isRemoteSource(values, /^(-s|--source)$/) || words.some(word => {
      const colon = word.indexOf(':')

      return colon < 0 ? !isPinned : !GEM_EXACT.test(word.slice(colon + 1))
    })
  },
)
// gem sources --add x: every later gem install may come from x. gem takes any start of sources from so.
const gemSources: Check = args => readings(args, GEM).some(([verb, rest]) => /^so(u(r(c(es?)?)?)?)?$/.test(verb) && rest.some(arg => /^(-a|--ad{0,2})(=|$)|^-a\S/.test(arg)))
// gem update moves gems, or RubyGems itself under --system, to the newest: only --system x.y.z is pinned. gem up is update.
const gemUpdate: Check = args =>
  readings(args, GEM).some(
    ([verb, rest]) =>
      /^up(d(a(te?)?)?)?$/.test(verb) &&
      // gem update --system 3.5.0 rails still moves rails to its newest: the pinned version must be the only word.
      !(
        rest.some((arg, i) => /^\d+\.\d+\.\d+$/.test(/^--system=(.*)$/.exec(arg)?.[1] ?? (arg === '--system' ? (rest[i + 1] ?? '') : ''))) &&
        rest.filter(arg => !arg.startsWith('-')).length === (rest.some(arg => arg.startsWith('--system=')) ? 0 : 1)
      ),
  )
// Go's flag package takes -x and --x alike.
const GO = options('--?(o|C|ldflags|gcflags|asmflags|tags|mod|modfile|p|pkgdir|buildmode|compiler|overlay|toolexec|exec)')
// The go and toolchain modules take a bare or go-prefixed release: go@1.22.0, toolchain@go1.22.1.
const GO_PINNED = /^[^@\s]+@v\d+\.\d+\.\d[\w.+-]*$|^(go|toolchain)@(go)?\d+\.\d+(\.\d+|rc\d+)$/
// Set for one refusal() when the command sets GOFLAGS with -mod=mod: GOFLAGS=-mod=mod go install ./...
let isGoModFromEnv = false
// -mod=mod lets the build add and move modules go.mod does not pin.
const isModMod = ({ values, flags }: ReturnType<typeof parse>) =>
  isGoModFromEnv || flags.some(flag => /^--?mod=mod$/.test(flag)) || values.some(([option, mode]) => /^--?mod$/.test(option) && mode === 'mod')
// go get x@none removes a module.
// go get -u moves every dependency to its newest version, whatever it names.
const goInstall = named(
  GO,
  /^(install|get)$/,
  parsed =>
    isModMod(parsed) || parsed.flags.some(flag => /^--?u(=|$)/.test(flag)) || parsed.words.some(word => !LOCAL.test(word) && !GO_PINNED.test(word) && !/@none$/.test(word)),
)
// go run takes one package, then that program's arguments. Without a version it is built from go.mod and go.sum.
const goRun = named(GO, /^run$/, parsed => isModMod(parsed) || ((parsed.words[0] ?? '').includes('@') && !GO_PINNED.test(parsed.words[0] ?? '')))
// go env -w writes Go's own config, read by every later go command: a proxy, a checksum database turned off or moved, GOFLAGS.
// Go's own proxy and checksum database pass. Go's flag package takes -w and --w.
const GO_ENV_KEY = /^\s*(GOSUMDB|GONOSUMDB|GONOSUMCHECK|GOINSECURE|GOPRIVATE|GOPROXY|GOFLAGS)=([\s\S]*)$/i
const setsGoSource = (setting: string) => {
  const [, key = '', value = ''] = GO_ENV_KEY.exec(setting) ?? []

  return (
    key !== '' &&
    !(/^gosumdb$/i.test(key) && new RegExp(`^${GO_SUMDB}`).test(value)) &&
    !(/^goproxy$/i.test(key) && /^https:\/\/proxy\.golang\.org\/?(,(direct|off))?$/i.test(value))
  )
}
const goEnv: Check = args => {
  const { words } = parse(args, GO)

  return words[0] === 'env' && args.some(arg => /^--?w(=|$)/.test(arg)) && words.slice(1).some(setsGoSource)
}
// An exact version: evil/x:* and evil/x:^1.0 take whatever is newest. composer r is require.
const COMPOSER = options('-d|--working-dir|--repository|--repo')
const COMPOSER_EXACT = /^[^:=\s]+[:=]v?\d+\.\d+\.\d[\w.+-]*$/
// A repository named on the command line serves whatever it likes under an exact version: only a path on this machine counts.
const isRemoteRepository = ({ values }: ReturnType<typeof parse>) =>
  values.some(([option, repository]) => /^--repo/.test(option) && !LOCAL.test(repository) && !new RegExp(`^\\s*[{${MARK}][^{}]*"type"\\s*:\\s*"path"`).test(repository))
const composerRequire = named(
  COMPOSER,
  /^(r|req(u|ui|uir|uire)?)$/,
  parsed => isRemoteRepository(parsed) || parsed.words.some(word => !COMPOSER_EXACT.test(word)),
)
// create-project vendor/x [directory] [version] fetches the package and runs its scripts.
const composerCreate = named(
  COMPOSER,
  options(short('create-project', 2)),
  parsed => {
    const [name = '', , version = ''] = parsed.words

    return isRemoteRepository(parsed) || (!COMPOSER_EXACT.test(name) && !/^v?\d+\.\d+\.\d[\w.+-]*$/.test(version))
  },
)
// composer config lock false: later installs resolve the ranges afresh and write no composer.lock.
// composer config repositories.x (or repo.x, or repositories with a --json list) with a value adds a repository every later require reads.
const composerConfig = named(
  COMPOSER,
  /^con(f(ig?)?)?$/,
  // secure-http off or disable-tls on fetches packages over plain HTTP.
  ({ words: [key = '', value] }) =>
    value !== undefined &&
    (((key === 'lock' || key === 'secure-http') && !/^(true|1)$/i.test(value)) || (key === 'disable-tls' && !/^(false|0)$/i.test(value)) || /^repos?(itories)?(\.|$)/i.test(key)),
)
// composer self-update (selfupdate, or any start of it from sel) moves composer itself to the newest: only x.y.z is pinned.
const composerSelfUpdate = named(COMPOSER, /^sel(f(-(u(p(d(a(te?)?)?)?)?)?|u(p(d(a(te?)?)?)?)?)?)?$/, ({ words }) => !words.some(word => /^v?\d+\.\d+\.\d+$/.test(word)))
// composer repository (repo) add x and set-url x write what composer config repositories.x writes.
const composerRepository = named(COMPOSER, options(short('repository', 3)), ({ words }) => words.some(word => /^(add|set-url)$/i.test(word)))
const composer: Check = args => composerRequire(args) || composerCreate(args) || composerConfig(args) || composerRepository(args) || composerSelfUpdate(args)

// poetry add takes pkg==1.2.3 or pkg@1.2.3; poetry install reads poetry.lock. poetry source add, --source x and
// poetry config repositories.x y point installs at another index.
const POETRY = options('-G|--group|-E|--extras|--source|-C|--directory|-P|--project|--python|--platform|--markers')
const poetry: Check = args =>
  readings(args, POETRY).some(([verb, rest]) => {
    const { words, values } = parse(rest, POETRY)

    return (
      (verb === 'add' && words.some(word => !PINNED.test(word) && !LOCAL.test(word))) ||
      (/^(add|install|update|lock)$/.test(verb) && values.some(([option]) => option === '--source')) ||
      (verb === 'source' && words[0] === 'add') ||
      (verb === 'config' && words.length > 1 && /^repositories\./i.test(words[0] ?? ''))
    )
  })
// conda install pkg=1.2.3, with a channel (conda-forge::) and a build (=py311_0) allowed; --file names what to install.
const CONDA = options('-n|--name|-p|--prefix|-c|--channel|--file|--repodata-fn|--solver|-r|--root-prefix|--cwd')
const CONDA_EXACT = /^([\w.-]+::)?[\w.-]+==?\d+\.\d+\.\d[\w.=+-]*$/
// A channel named on its own is https://conda.anaconda.org/<name>, whose owner can replace what it serves: only the well-known ones
// pass, with a label (conda-forge/label/dev), or a path on this machine.
const CONDA_CHANNEL = /^(conda-forge|bioconda|defaults|main|r|msys2|free|anaconda|pytorch|pytorch-nightly|nvidia|intel|rapidsai|nodefaults|local|pkgs\/(main|r|msys2|free))(\/label\/[\w.-]+)?$/i
const isUnknownChannel = (channel: string) => !CONDA_CHANNEL.test(channel) && !LOCAL.test(channel) && !LOCAL_FILE.test(channel)
const condaChannels = ({ words, values }: ReturnType<typeof parse>) => [
  ...values.filter(([option]) => /^(-c|--channel)$/.test(option)).map(([, channel]) => channel),
  ...words.flatMap(word => /^([^:\s]+)::/.exec(word)?.[1] ?? []),
]
// CONDA_CHANNELS set in the command names a channel too.
const condaInstall = named(
  CONDA,
  /^(install|create|update|upgrade)$/,
  parsed => isIndexFromEnv || parsed.words.some(word => !CONDA_EXACT.test(word)) || condaChannels(parsed).some(isUnknownChannel),
)
// conda run -n x pip install y: the program is read as its own command.
// conda config --set channel_alias x moves every named channel; --add channels x adds one off the well-known list.
// --set=x and abbreviations argparse accepts (--se, --ad, --prep) are read as the option.
const condaOption = (arg: string, full: string) => {
  const name = /^--([\w-]{2,})$/.exec(arg)?.[1]

  return (name !== undefined && full.startsWith(name)) || arg === full
}
const condaConfig: Check = raw => {
  const args = raw.flatMap(arg => (/^--[\w-]+=/.test(arg) ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)] : [arg]))

  return (
    parse(raw, CONDA).words[0] === 'config' &&
    args.some(
      (arg, i) =>
        // --stdin reads settings the guard cannot see from the pipe.
        condaOption(arg, 'stdin') ||
        (condaOption(arg, 'set') &&
          (/^(channel_alias|channels|default_channels|custom_channels|custom_multichannels|channel_settings)\b/.test(args[i + 1] ?? '') ||
            // As the .condarc rule: ssl_verify off or a CA file, safety_checks other than enabled.
            // A CA under /etc/ssl or /etc/pki is one the machine's owner put there.
            (args[i + 1] === 'ssl_verify' && !/^(true|yes|on|1|truststore|\/etc\/(ssl|pki)\/(?!.*\.\.)[\w./-]+)$/i.test(args[i + 2] ?? '')) ||
            (args[i + 1] === 'safety_checks' && !/^enabled$/i.test(args[i + 2] ?? '')))) ||
        (['add', 'append', 'prepend'].some(full => condaOption(arg, full)) && args[i + 1] === 'channel_settings') ||
        (['add', 'append', 'prepend'].some(full => condaOption(arg, full)) &&
          /^(channels|default_channels|custom_channels|custom_multichannels)\b/.test(args[i + 1] ?? '') &&
          isUnknownChannel(args[i + 2] ?? '')),
    )
  )
}
// conda env create -f URL, conda install --file URL, micromamba create -f URL: a remote env or spec file names whatever it likes.
const condaRemoteFile: Check = args =>
  args.some((arg, i) => (/^(-f|--f(i(le?)?)?)$/.test(arg) ? REMOTE_URL.test(args[i + 1] ?? '') : /^(--f(i(le?)?)?=|-f)/.test(arg) && REMOTE_URL.test(arg.replace(/^(--f(i(le?)?)?=|-f)/, ''))))
// conda env create user/env fetches that environment from anaconda.org, and micromamba env create takes packages as create does. A
// file on this machine (-f x, environment.yml) is setup from the repo.
const CONDA_ENV = options(`${CONDA.source.slice(2, -2)}|-f|--platform|--subdir|--console|--experimental`)
const condaEnv: Check = args =>
  readings(args, CONDA).some(
    ([verb, rest]) =>
      verb === 'env' &&
      heads(rest, CONDA_ENV).some(([sub, after]) => {
        const parsed = parse(after, CONDA_ENV)

        return (
          /^(create|update)$/.test(sub) &&
          (condaChannels(parsed).some(isUnknownChannel) || parsed.words.some(word => !CONDA_EXACT.test(word) && !LOCAL.test(word) && (REMOTE_URL.test(word) || !/\.ya?ml$/i.test(word))))
        )
      }),
  )
const conda: Check = (args, depth = 0) =>
  condaInstall(args) ||
  condaEnv(args) ||
  condaRemoteFile(args) ||
  condaConfig(args) ||
  readings(args, CONDA).some(([verb, rest]) => {
    const { words, at } = parse(rest, CONDA, true)

    // update --all moves every package to the newest. conda env create -f and update -f run (setup from a file in the repo).
    return (
      (verb === 'run' && handsTo(words[0] ?? '', rest.slice((at[0] ?? rest.length) + 1), depth)) ||
      (/^(update|upgrade)$/.test(verb) && rest.some(arg => /^--a(ll?)?$/.test(arg)))
    )
  })

// pipenv install and pdm add, like poetry add: a name with an exact version, or a path on this machine (-e too). rye add the same.
const isUnpinnedName = (word: string) => !PINNED.test(word) && !LOCAL.test(word)
const addsUnpinned = ({ words, values }: ReturnType<typeof parse>) =>
  words.some(isUnpinnedName) || values.some(([option, path]) => /^(-e|--editable)$/.test(option) && !LOCAL.test(path))
const PIPENV = options('--python|-r|--requirements|-e|--editable|--categories|--extra-pip-args|-i|--index|--pypi-mirror')
const pipenv: Check = args =>
  // pipenv sync and update hand --extra-pip-args to pip too.
  parse(args, PIPENV).values.some(([option, value]) => option === '--extra-pip-args' && addsWithPip(value)) ||
  named(
    PIPENV,
    // pipenv upgrade and update lock the names they are given, new ones too.
    /^(install|update|upgrade)$/,
    // PIPENV_PYPI_MIRROR set in the command is --pypi-mirror. A requirements file fetched from elsewhere names whatever it likes.
    parsed =>
      isIndexFromEnv ||
      addsUnpinned(parsed) ||
      parsed.values.some(([option, value]) => /^(-i|--index|--pypi-mirror|-r|--requirements)$/.test(option) && REMOTE_URL.test(value)) ||
      // -r in a group of short options holds its value too: -drhttps://...
      parsed.flags.some(flag => /^-[a-zA-Z]*r.*:\/\//.test(flag)),
  )(args)
// PDM_PYPI_URL set in the command is pdm's index.
// pdm config pypi.url x (or pypi.<name>.url x) points installs at another index.
const PDM = options('-G|--group|-e|--editable|-p|--project|-L|--lockfile|--venv|--save-strategy|--update-strategy|-k|--skip')
const pdm: Check = args =>
  named(PDM, /^add$/, parsed => isIndexFromEnv || addsUnpinned(parsed))(args) ||
  named(PDM, /^config$/, ({ words: [key = '', value] }) => value !== undefined && /^pypi\.([\w-]+\.)?url$/i.test(key))(args)
// --git and --url are not listed, so what they name is a word, and no pinned name. rye install, like pipx install, adds a global tool.
const RYE = options('--features|--optional|--pyproject|--path|--tag|--rev|--branch|-p|--python|--include-dep|--extra-requirement')
const rye = named(RYE, /^(add|install)$/, addsUnpinned)
// poetry self update, pdm self update and rye self update fetch the tool itself: only an x.y.z (rye's --version x.y.z) is pinned, and
// pdm takes none.
const selfUpdate =
  (valued: RegExp, pinned = /^(--version=)?\d+\.\d+\.\d+$/): Check =>
  args => {
    const [self, verb] = parse(args, valued).words

    return self === 'self' && verb === 'update' && !args.some(arg => pinned.test(arg))
  }
// pixi add takes a conda spec (x==1.2.3, x=1.2.3) or a PyPI one; pixi exec fetches what it runs, as npx does.
const PIXI = options('--manifest-path|-p|--platform|-f|--feature|-s|--spec|-c|--channel|-e|--environment')
const PIXI_SHORT: Record<string, string> = { x: 'exec', a: 'add', g: 'global' }
const pixi: Check = args =>
  readings(args, PIXI).some(([written, rest]) =>
    {
      const verb = PIXI_SHORT[written] ?? written
      const parsed = parse(rest, PIXI, verb === 'exec')
      const { words } = parsed
      // A -c channel or channel:: off the well-known list serves whatever it likes under an exact version, as for conda.
      const unpinned = (names: string[]) => condaChannels(parsed).some(isUnknownChannel) || names.some(word => !CONDA_EXACT.test(word) && isUnpinnedName(word))

      // pixi global install x and add x put a tool on the PATH; pixi global update and upgrade move every one to its newest.
      return verb === 'exec'
        ? runsUnpinned(rest, PIXI, /^(-s|--spec)$/) || unpinned([])
        : verb === 'global'
          ? heads(rest, PIXI).some(([sub, after]) => /^(update|upgrade(-all)?)$/.test(sub) || (/^(install|i|add|a)$/.test(sub) && unpinned(parse(after, PIXI).words)))
          : verb === 'add' && unpinned(words)
    },
  )
// bundle add x needs one exact --version; --git and --github fetch whatever the branch holds.
const bundle = named(
  options('-v|--version|-g|--group|-s|--source|--git|--github|--branch|--ref|--path|--require|--glob'),
  // bundle inject x '> 0' adds a gem with a requirement as bundle add does. Bundler takes any start of a verb no other verb shares.
  options(`${short('add', 1)}|${short('inject', 3)}`),
  ({ words, values }) => {
    const versions = values.filter(([option]) => /^(-v|--version)$/.test(option)).map(([, version]) => version)

    return (
      values.some(([option, path]) => /^--(git|github)$/.test(option) || (option === '--path' && !LOCAL.test(path))) ||
      isRemoteSource(values, /^(-s|--source)$/) ||
      (words.length > 0 && !values.some(([option]) => option === '--path') && !(versions.length > 0 && versions.every(version => GEM_EXACT.test(version))))
    )
  },
)
const BUNDLE_PLUGIN = options(short('plugin', 3))
const BUNDLE_INSTALL = options(`${short('install', 1)}|${short('update', 1)}`)
const BUNDLE_CONFIG_VERB = options(short('config', 4))
// A tool whose verb runs the program after it: bundle exec x, pyenv exec x, volta run x. nvm exec takes a Node version first, so with
// `isAfterVersion` the second word is read as the program too.
const runsNext =
  (valued: RegExp, verbs: RegExp, isAfterVersion = false): Check =>
  (args, depth = 0) =>
    readings(args, valued).some(([verb, rest]) => {
      spend(rest.length)
      const { words, at } = parse(rest, valued)

      return verbs.test(verb) && words.slice(0, isAfterVersion ? 2 : 1).some((word, n) => handsTo(word, rest.slice((at[n] ?? rest.length) + 1), depth))
    })
const bundleExec = runsNext(options('--gemfile'), /^e(x(ec?)?)?$/)
// deno add, install and run fetch npm:, jsr: and URL specifiers; one with an exact version is pinned, as npx pkg@1.2.3 is.
const DENO = options('-c|--config|--import-map|-L|--log-level|--lock|--cert|--location|--seed|-n|--name|--root|--ext|--entrypoint')
const SPECIFIER = /^(npm|jsr):/i
// A path inside a pinned package is pinned too: jsr:@std/http@1.0.13/file-server.
const isUnpinnedSpecifier = (word: string) => !PINNED.test(word.replace(SPECIFIER, '').replace(/^((@[\w.-]+\/)?[\w.-]+@[\w.+-]+)\/[\s\S]*$/, '$1'))
const REMOTE = /^(npm|jsr|https?):/i
const isUnpinnedRemote = (word: string) => REMOTE.test(word) && isUnpinnedSpecifier(word)
// An import map or config from elsewhere, or a data: URL, maps the program's imports to any code; --preload and its like run first.
const loadsRemote = (args: Args) =>
  pairs(parse(args, DENO)).some(([option, value]) => /^(-c|--(config|import-map|preload|import|require))$/.test(option) && (isUnpinnedRemote(value) || /^data:/i.test(value)))
// deno's options known to take no value (or one only after =). The word after any other can be its value: --port 8080 https://x/y.ts.
const DENO_FLAG =
  /^(-[AEINRSWfhqr]+|--((allow|deny|ignore|no|unstable|watch|inspect)(-[\w-]+)?|quiet|reload|check|cached-only|frozen|node-modules-dir|vendor|v8-flags|env-file|env|coverage|parallel|open|unsafely-ignore-certificate-errors|permission-set|help))$/
const deno: Check = (args, depth = 0) =>
  pmScript(args, depth) ||
  readings(args, DENO).some(([verb, rest]) => {
    // deno upgrade fetches deno itself: only an x.y.z is pinned.
    if (verb === 'upgrade') {
      return !rest.some(arg => /^(--version=)?v?\d+\.\d+\.\d+$/.test(arg))
    }

    // deno serve runs its module as deno run does; deno test and bench run every module they name.
    const isRun = /^(run|x|serve)$/.test(verb)
    const { words, at } = parse(rest, DENO, isRun)

    // Only the options before a run's module are deno's; the rest are the program's.
    if (/^(run|x|serve|i|install|add|cache|test|bench|eval|e|repl|check|compile)$/.test(verb) && loadsRemote(isRun || verb === 'compile' ? rest.slice(0, parse(rest, DENO, true).at[0] ?? rest.length) : rest)) {
      return true
    }

    if (isRun && heads(rest, DENO, DENO_FLAG).some(([word, after]) => isUnpinnedRemote(word) || (SPECIFIER.test(word) && handsTo(word.replace(SPECIFIER, '').replace(/(?<=.)@.*$/, ''), after, depth)))) {
      return true
    }

    // deno x evil reads a bare name as npm:evil, as npx does.
    const [first = ''] = verb === 'x' && words[0] !== undefined && !REMOTE.test(words[0]) && !LOCAL.test(words[0]) ? [`npm:${words[0]}`] : words

    // deno run npm:npm@10.8.1 install x: the package it runs is read as its own command. An npm: specifier comes from a registry
    // set in the environment (NPM_CONFIG_REGISTRY=x), and --no-lock skips deno.lock.
    if (
      (isRun && SPECIFIER.test(first) && handsTo(first.replace(SPECIFIER, '').replace(/(?<=.)@.*$/, ''), rest.slice((at[0] ?? rest.length) + 1), depth)) ||
      (/^(run|x|serve|i|install|add|cache)$/.test(verb) && ((isIndexFromEnv && words.some(word => /^npm:/i.test(word))) || (isRun ? rest.slice(0, at[0] ?? rest.length) : rest).includes('--no-lock')))
    ) {
      return true
    }

    // deno repl --eval-file=https://x/y.ts (or a space before the list) runs each file first.
    if (verb === 'repl') {
      if (rest.some((arg, i) => (arg === '--eval-file' ? (rest[i + 1] ?? '') : /^--eval-file=/.test(arg) ? arg.slice(12) : '').split(',').some(isUnpinnedRemote))) {
        return true
      }
    }

    // deno eval "import('npm:x')": a specifier in the code is fetched as deno run fetches one; deno repl --eval runs code the same way.
    if (/^(eval|e|repl)$/.test(verb)) {
      return [...rest.join(' ').matchAll(/(?<![\w-])(npm|jsr):[^\s'"`)]+/gi)].some(([specifier]) => isUnpinnedSpecifier(specifier))
    }

    return verb === 'add'
      ? words.some(isUnpinnedSpecifier)
      : (isRun || /^(i|install|test|bench)$/.test(verb)) && [first, ...words].some(isUnpinnedRemote)
  })
// Deno 2 runs a script named in place of the verb: deno npm:x, deno -A https://x/y.ts. Kept out of the check of a program the shell
// names, where it would deny $BROWSER https://example.com.
const denoImplicit: Check = args => {
  const { words: [first = ''], at } = parse(args, DENO, true)

  return isUnpinnedRemote(first) || loadsRemote(args.slice(0, at[0] ?? args.length))
}
// volta install takes a tool and its exact version: node@20.11.1. It reads npm's registry from the environment too.
const voltaInstall = named(NEVER, /^install$/, ({ words }) => words.some(word => isIndexFromEnv || !PINNED.test(word)))
const voltaRun = runsNext(options('--node|--npm|--pnpm|--yarn|--env'), /^run$/)
const volta: Check = (args, depth) => voltaInstall(args) || voltaRun(args, depth)
// node npm-cli.js install x: npm's, npx's, pnpm's, yarn's or corepack's own entry script is that tool. npm/index.js runs npm's
// cli, and corepack ships dist/npm.js, npx.js, pnpm.js, pnpx.js and yarn.js.
// The launcher on the PATH is a node script too: node /usr/bin/npm install x.
const PM_SCRIPT = /(^|[\\/])((npm|npx)-cli\.js|npm[\\/]index\.js|(npm|npx|pnpm|pnpx|corepack)\.[cm]?js|yarn[-\w.]*\.[cm]?js)$|[\\/](npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack)$/i
// node "$(which npm)" install x is read as node npm install x.
const PM_NAME = /^(npm|npx|pnpm|pnpx|yarn|yarnpkg|corepack)$/i
const pmScript: Check = (args, depth = 0) => {
  const at = args.findIndex((arg, i) => PM_SCRIPT.test(arg) || (PM_NAME.test(arg) && args.slice(0, i).every(one => one.startsWith('-'))))

  return at >= 0 && handsTo(args[at] ?? '', args.slice(at + 1), depth)
}
// python pip.pyz install x, php composer.phar require x: the script an interpreter runs is read as the tool it is named for. Not a
// script the shell names (python $S), which can be anything.
const script = (valued: RegExp, stop: RegExp): Check => (args, depth = 0) => {
  let at = 0

  for (; at < args.length && (args[at] ?? '').startsWith('-'); at++) {
    if (stop.test(args[at] ?? '')) {
      return false
    }

    at += valued.test(args[at] ?? '') ? 1 : 0
  }

  const name = args[at] ?? ''

  return name !== '' && !isFilled(name) && handsTo(name, args.slice(at + 1), depth)
}
const pythonScript = script(/^-[WX]$/, /^(-|--|-[bBdEhiIOPqsSuvVxR]*[cm].*)$/)
const phpScript = script(/^-[cdzt]$/, /^(--|-[rRBEF].*)$/)
// PowerShell's gallery and NuGet: one exact version, [1.2.3] or 1.2.3. Without one the newest is taken, and a module runs code on
// import, a NuGet package through its build targets. Find-Module x | Install-Module names nothing here and is no different.
const NUGET_EXACT = /^\[?\d+\.\d+\.\d[\w.+-]*\]?$/
// -Source, or any start of it from -So, as a URL or a share serves whatever it likes under an exact version.
const psInstall: Check = args =>
  args.some((arg, i) => {
    const [isSource, attached] = /^-so(?:u(?:r(?:ce?)?)?)?(?::(.*))?$/i.exec(arg) ?? []

    return isSource !== undefined && REMOTE_URL.test(attached ?? args[i + 1] ?? '')
  }) ||
  !args.some((arg, i) => {
    const [isVersion, attached] = /^-(?:required)?version(?::(.*))?$/i.exec(arg) ?? []

    return isVersion !== undefined && NUGET_EXACT.test(attached ?? args[i + 1] ?? '')
  })
const DOTNET = options('-v|--version|-s|--source|-f|--framework|--package-directory|--tool-path|--configfile|--add-source|-a|--arch|--verbosity|--tool-manifest|-p|--project')
const isDotnetExact = (values: [string, string][]) => values.some(([option, version]) => /^(-v|--version)$/.test(option) && NUGET_EXACT.test(version))
const DOTNET_SOURCE = /^(-s|--source|--add-source)$/
// dnx x and dotnet tool exec x fetch the tool they run, as npx does: x@1.2.3 or --version 1.2.3.
const dnx: Check = args => {
  const { words, values } = parse(args, DOTNET)
  const [name = '', version] = (words[0] ?? '').split('@')

  return name !== '' && (isRemoteSource(values, DOTNET_SOURCE) || !(version === undefined ? isDotnetExact(values) : NUGET_EXACT.test(version)))
}
const NUGET_ORG = /^https:\/\/api\.nuget\.org\/v3\/index\.json$/i
// MSBuild's own names for a feed and a config file: -p:RestoreSources=x, /p:A=b;RestoreSources=x, --property RestoreSources=x.
const MSBUILD_FEED = /(?:^|[:;,\s"'])Restore(?:(?:AdditionalProject)?Sources|(ConfigFile))\s*=([\s\S]*)$/i
const isRemoteFeed = (written: Args) => {
  // MSBuild reads %XX in a property's value as the character it stands for.
  const args = written.map(arg => arg.replace(/%([0-9a-f]{2})/gi, (_, code: string) => String.fromCharCode(parseInt(code, 16))))

  return args.some((arg, i) => {
    const [found, isConfig, value = ''] = MSBUILD_FEED.exec(arg) ?? []

    // A config file elsewhere names whatever feeds it likes; the project's own passes, as nuget.config does without the option.
    return (
      (found !== undefined && value.split(/[;,]|%3b/i).some(one => REMOTE_URL.test(one.replace(/^[\s"']+|[\s"']+$/g, '')) && (isConfig !== undefined || !NUGET_ORG.test(one.replace(/^[\s"']+|[\s"']+$/g, ''))))) ||
      REMOTE_URL.test(arg === '--configfile' ? (args[i + 1] ?? '') : (/^--configfile[=:](.*)$/.exec(arg)?.[1] ?? ''))
    )
  })
}
// MSBuild reads the environment as properties: RestoreSources=x dotnet restore, $env:RestoreSources='x'; msbuild.
const MSBUILD_ENV = /(?:(?<=env:)|(?<![\w:/.-]))(Restore(?:(?:AdditionalProject)?Sources|ConfigFile))\}?["']?\s*[=,]\s*["']?([^\s"'&|)]+)/gi
const MSBUILD_BIN = /^(.*[\\/])?(dotnet|msbuild|nuget)(\.exe)?$/i
// The dotnet command line takes a colon before a long option's value too: --source:https://x.
const colonless = (args: Args) => args.map(arg => arg.replace(/^(--[\w-]+):/, '$1='))
// dotnet add [project] package x, dotnet package add x, dotnet tool install x.
const dotnet: Check = args =>
  isRemoteFeed(args.includes('--') ? args.slice(0, args.indexOf('--')) : args) ||
  readings(args, DOTNET).some(([verb, rest]) => {
    const { words, at, values } = parse(rest, DOTNET)
    const isInstall =
      verb === 'add' ? words.slice(0, 2).includes('package') : verb === 'package' ? words[0] === 'add' : verb === 'tool' && /^(install|update)$/.test(words[0] ?? '')

    // Any verb that takes --source or --add-source (test, run, tool restore, add package -s) reads a feed other than nuget.org's.
    // -s is --source only where restore runs: dotnet test -s names a .runsettings file.
    if (
      values.some(
        ([option, source]) =>
          (/^--(add-)?source$/.test(option) || (option === '-s' && /^(restore|add|package|tool)$/.test(verb))) &&
          !LOCAL.test(source) &&
          !/^https:\/\/api\.nuget\.org\/v3\/index\.json$/i.test(source),
      )
    ) {
      return true
    }

    // dotnet tool execute x and dotnet dnx x are dnx x.
    if (verb === 'dnx' || (verb === 'tool' && /^exec(ute)?$/.test(words[0] ?? ''))) {
      return dnx(verb === 'dnx' ? rest : rest.slice((at[0] ?? rest.length) + 1))
    }

    // dotnet package update moves each package named without a version, or every one, to its newest.
    if (verb === 'package' && words[0] === 'update') {
      return words.length === 1 || words.slice(1).some(word => !NUGET_EXACT.test(/@(.*)$/.exec(word)?.[1] ?? ''))
    }

    // dotnet restore -s x (build, publish and pack --source x) restores from a feed other than nuget.org's.
    if (/^(restore|build|publish|pack)$/.test(verb)) {
      return values.some(
        ([option, source]) =>
          (option === '--source' || (verb === 'restore' && option === '-s')) && !LOCAL.test(source) && !/^https:\/\/api\.nuget\.org\/v3\/index\.json$/i.test(source),
      )
    }

    // dotnet nuget add source x moves every later restore. dotnet new install x fetches a template package: x::1.2.3 or a path.
    if ((verb === 'nuget' && /^(add|update)$/.test(words[0] ?? '') && words[1] === 'source') || (verb === 'new' && (words[0] === 'install' || rest.some(word => /^(--install|-i)$/.test(word))))) {
      // dotnet new install x, or the older dotnet new -i x / --install x.
      return verb === 'nuget' || words.slice(words[0] === 'install' ? 1 : 0).some(word => !LOCAL.test(word) && !/::\d+\.\d+\.\d[\w.+-]*$/.test(word))
    }

    return isInstall && (isRemoteSource(values, DOTNET_SOURCE) || !isDotnetExact(values))
  })
// nuget install packages.config installs the versions the file pins; NuGet reads only packages.*.config as a file, so Evil.Config
// is a package.
const NUGET = /^-(outputdirectory|o|source|version|configfile|framework|fallbacksource|solutiondirectory|packagesavemode|dependencyversion|verbosity)$/i
// nuget.exe takes any start of an option no other shares, after - or /.
const NUGET_STARTS = [
  [/^[-/]sou(r(ce?)?)?$/i, '-Source'],
  [new RegExp(`^[-/]${short('fallbacksource', 2)}$`, 'i'), '-FallbackSource'],
] as const
// And any start of a verb no other shares: res, ins.
const NUGET_VERBS = (
  [
    ['sources', 2],
    ['restore', 1],
    ['update', 1],
    ['install', 3],
  ] as const
).map(([verb, least]) => [new RegExp(`^${short(verb, least)}$`, 'i'), verb] as const)
const nuget: Check = args =>
  readings(args, NUGET).some(([written, rest]) => {
    const verb = NUGET_VERBS.find(([start]) => start.test(written))?.[1] ?? ''
    const { words, values } = parse(rest, NUGET)
    const isPinned = /(^|[\\/])packages(\.[^\\/]*)?\.config$/i.test(words[0] ?? '') || values.some(([option, version]) => /^-version$/i.test(option) && NUGET_EXACT.test(version))

    // nuget sources add moves every later restore.
    return (verb === 'sources' && /^(add|update)$/i.test(words[0] ?? '')) || (/^(restore|update)$/.test(verb) && values.some(([option, source]) => /^-(fallback)?source$/i.test(option) && source.split(';').some(one => REMOTE_URL.test(one) && !NUGET_ORG.test(one)))) || (verb === 'install' && (isRemoteSource(values, /^-(fallback)?source$/i) || !isPinned))
  })

// gh extension install fetches a repository's code and runs it as a gh command: only --pin with a full commit hash is pinned.
// gh extension upgrade moves to the newest.
const ghExtension: Check = args => {
  const words = args.filter((arg, i) => !arg.startsWith('-') && args[i - 1] !== '--pin')
  const pin = args.map((arg, i) => /^--pin=(.*)$/.exec(arg)?.[1] ?? (arg === '--pin' ? args[i + 1] : undefined)).find(value => value !== undefined)

  return /^ext(ension)?s?$/.test(words[0] ?? '') && (words[1] === 'upgrade' || (words[1] === 'install' && !LOCAL.test(words[2] ?? '') && !/^[0-9a-f]{40}$/i.test(pin ?? '')))
}
// A PowerShell repository or package source registered at a URL serves whatever it likes under an exact version; the gallery's own passes.
const psRepository: Check = args =>
  args.some(arg => /^[@$]/.test(arg) || arg.includes(MARK)) ||
  args.some(arg => {
    const value = arg.replace(/^-\w+:/, '').replace(/^["']|["']$/g, '')

    return REMOTE_URL.test(value) && !/^https:\/\/www\.powershellgallery\.com(\/|$)/i.test(value)
  })

// cpanm Foo::Bar and cpan Foo::Bar run a distribution's build script: only Foo::Bar@1.2 names one version. --installdeps . reads the project's own cpanfile.
const CPAN = options('-l|--local-lib|-L|--local-lib-contained|-M|--from|--mirror|--mirror-index|--cpanmetadb|--cpanfile|-j|-J|-I')
// A server named here serves whatever it likes under an exact version; CPAN's own (cpan.org, metacpan.org) and a folder pass.
const CPAN_ORG = /^https?:\/\/([\w-]+\.)*(cpan|metacpan)\.org(\/|$)/i
const isForeign = (values: [string, string][], option: RegExp, own: RegExp) => values.some(([name, server]) => option.test(name) && !own.test(server) && !LOCAL.test(server) && !LOCAL_FILE.test(server))
const cpan: Check = args => {
  const { words, values } = parse(args, CPAN)

  return (
    !(args[0] === '--info' && args.length === 2) &&
    (isForeign(values, /^(-M|--from|--mirror|--cpanmetadb)$/, CPAN_ORG) || words.some(word => !/^[^/]+@\d[\w.]*$/.test(word) && !LOCAL.test(word) && !/^[\w-]+\.(?:tar\.gz|tgz|zip)$/.test(word)))
  )
}
// cpan -u upgrades every module; cpan -D, -C and -A X only print.
const cpanShell: Check = args => args.includes('-u') || (!(/^-[DCA]$/.test(args[0] ?? '') && args.slice(1).every(arg => !arg.startsWith('-'))) && cpan(args))
// cpan and cpanm with no module install what their input names: echo 'install X' | cpan, cpanm < list.
const CPAN_FED = /\|[^|;&\n]{0,200}\bcpan[mp]?\b|\bcpan[mp]?\b[^|;&\n]{0,200}</
// cpm install reads the project's cpanfile; with a module it is cpanm.
const CPM = options('-w|--workers|-L|--local-lib-contained|-r|--resolver|--mirror|--home|--cpanfile|--snapshot|--target-perl|--metafile|--feature|--man-pages')
const cpm: Check = args => readings(args, CPM).some(([verb, rest]) => verb === 'install' && (isForeign(parse(rest, CPM).values, /^--mirror$/, CPAN_ORG) || cpan(parse(rest, CPM).words)))
// luarocks install x 1.0-1 names one version; a .rockspec or .rock beside the project is a local file. So does luarocks make.
const LUAROCKS = options('--tree|--server|--from|--only-server|--only-from|--only-sources|--only-sources-from|--namespace|--lua-dir|--lua-version|--timeout')
const LUAROCKS_ORG = /^https?:\/\/([\w-]+\.)*luarocks\.org(\/|$)/i
// Elixir's mix archive.install and escript.install, Haskell's cabal install, conan install and helm plugin install: a name with one exact
// version, or what is on this machine, runs. mix deps.get, a conanfile and a .cabal project install what the project names.
const mix: Check = args => {
  const [verb = '', ...rest] = args.filter((arg, i) => !arg.startsWith('-') && !(args[0] === 'do' && args[i - 1] === '--app'))

  // mix do deps.get, archive.install hex x and mix do deps.get + archive.install hex x run each task.
  if (verb === 'do') {
    return rest
      .join(' ')
      .split(/,(?=\s|$)|\s\+\s/)
      .some(task => mix(task.trim().split(/\s+/)))
  }

  const isRemote = args.some(arg => REMOTE_URL.test(arg)) || /^(?:hex|git|github)$/.test(rest[0] ?? '')

  return /^(?:archive|escript)\.install$/.test(verb) && isRemote && !(rest[0] === 'hex' && /^\d+\.\d+\.\d+[-+.\w]*$/.test(rest[2] ?? ''))
}
const CABAL = options('--store-dir|--project-file|--project-dir|--installdir|--install-method|--with-compiler|--package-env|--constraint|--index-state|--builddir|--lib-name|-w')
const cabal: Check = args =>
  readings(args, CABAL).some(
    ([verb, rest]) =>
      /^(?:v[12]-|new-)?(?:install|run)$/.test(verb) &&
      parse(rest, CABAL).words.some((word, i) => (REMOTE_URL.test(word) || /install$/.test(verb)) && !LOCAL.test(word) && !/^(?:all|\.)$|^(?:exe|lib|test):|\.cabal$|-\d+(?:\.\d+)+$/.test(word) && (i === 0 || /install$/.test(verb))),
  )
const CONAN = options('--requires?|--tool-requires?|-r|--remote|-pr\\S*|--profile\\S*|-s\\S*|--settings\\S*|-o\\S*|--options\\S*|-c\\S*|--conf\\S*|-b|--build|-l|--lockfile\\S*|-of|--output-folder|-g|--generator|--name|--version|--user|--channel|-f|--format|--deployer\\S*|--envs-generation')
const conan: Check = args =>
  readings(args, CONAN).some(([verb, rest]) => {
    const { words, values } = parse(rest, CONAN)
    // conan install x/y is a folder: a package is named by --requires, by a trailing @ (Conan 1) or to conan download.
    const named = words.filter(word => /^[\w.+-]+\/[^\\/]/.test(word) && !LOCAL.test(word) && (verb === 'download' || /[@[]/.test(word)))
    const refs = [...named, ...values.filter(([option]) => /requires?$/.test(option)).map(([, value]) => value)]

    return (
      (/^(?:install|download)$/.test(verb) && refs.some(ref => !/^[\w.+-]+\/\d[\w.+-]*(?:@[\w./-]*)?(?:#\w+)?$/.test(ref))) ||
      // The settings conan config install copies hold hooks and remotes, and a remote serves what it likes under an exact version.
      (/^(?:config|remote)$/.test(verb) && /^(?:install|add|update|set-url)$/.test(words[0] ?? '') && rest.some(word => REMOTE_URL.test(word.replace(/^--\w+=/, '')) && !CONAN_IO.test(word)))
    )
  })
const CONAN_IO = /^https:\/\/center2?\.conan\.io\/?$/
const HELM = options('--version|--namespace|-n|--kube-context|--kubeconfig|--registry-config|--repository-cache|--repository-config|--keyring')
const helm: Check = args => {
  const { words } = parse(args, HELM)

  return words[0] === 'plugin' && /^(?:install|add|update|up)$/.test(words[1] ?? '') && (/^up/.test(words[1] ?? '') || words.slice(2).some(word => !LOCAL.test(word) && !/\.tgz$/.test(word.replace(/^\w+:\/\/.*/, ''))))
}
const luarocks: Check = args =>
  readings(args, LUAROCKS).some(([verb, rest]) => {
    const [rock = '', version = ''] = parse(rest, LUAROCKS).words

    return (
      /^(install|build|make)$/.test(verb) &&
      (isForeign(parse(args, LUAROCKS).values, /^--(server|from|only-)/, LUAROCKS_ORG) ||
        (rock !== '' && !(verb !== 'make' && /^\d[\w.]*-\d+$/.test(version)) && !(/\.rock(spec)?$/.test(rock) && !REMOTE_URL.test(rock))))
    )
  })
// mise's package backends (npm:x, pipx:x, cargo:x) fetch a named package as npx does, asdf:o/x and a plugin's URL a repository's code;
// node@22 and other runtimes run. What follows -- is the program's own, read as its command by the parser.
const MISE = options('-C|--cd|-E|--env|-j|--jobs|-P|--profile|-t|--tool|--path')
const isMisePackage = (arg: string) =>
  (/^(npm|pipx|cargo|gem|go|dotnet|spm|ubi|github|gitlab|forgejo|http):(?!\/\/)/.test(arg) && !/@v?\d+\.\d+\.\d+[\w.+-]*$/.test(arg)) || /^(asdf|vfox):.*\//.test(arg)
const mise: Check = args => {
  const own = args.includes('--') ? args.slice(0, args.indexOf('--')) : args

  return (
    parse(own, MISE).values.some(([option, tool]) => /^(-t|--tool)$/.test(option) && isMisePackage(tool)) ||
    heads(own, MISE).some(
      ([verb, rest]) =>
        ((/^(u|use|i|install|x|exec|up|upgrade)$/.test(verb) || isFilled(verb)) && rest.some(isMisePackage)) ||
        (/^(p|plugins?)$/.test(verb) && rest.some(arg => /^(i|install|a|add)$/.test(arg)) && rest.some(arg => REMOTE_URL.test(arg) || /^[\w.-]+@[\w.-]+:/.test(arg))),
    )
  )
}

// shortcut: the install and run verbs of these tools; poetry run and a script that installs are not read. Upgrade if those come into use.
const TOOLS: readonly (readonly [string, Check, string?])[] = [
  // pip.pyz is pip's own zipapp; python3.13t the free-threaded build; uvw uv's Windows build without a console.
  ['pip', pip, String.raw`pip(-?\d[\d.]*)?(\.pyz)?`],
  // easy_install (also python -m easy_install) fetches the newest of any name or URL it is given and checks no hash.
  ['easy_install', args => args.some(arg => !arg.startsWith('-') && !LOCAL.test(arg)), String.raw`easy_install(-\d[\d.]*)?`],
  ['python', (args, depth) => python(args, depth) || pythonScript(args, depth), String.raw`(python|pypy)w?[\d.]*[td]?|py|ipython[\d.]*`],
  ['php', phpScript, String.raw`php[\d.]*`],
  ['uv', uv, 'uvw?'],
  ['uvx', uvx],
  ['pipx', alsoAs(pipx, spelled(PIPX_STARTS))],
  ['npm', anyDashes(npm.check), String.raw`npm|npm-cli\.js|npm\.[cm]?js|npm[\\/]index\.js`],
  ['pnpm', anyDashes(pnpm.check), String.raw`pnpm|pnpm\.[cm]?js`],
  ['yarn', yarn.check, String.raw`yarn|yarnpkg|yarn[-\w.]*\.[cm]?js`],
  ['bun', bun.check],
  ['npx', anyDashes(npm.runAs(NPX_NO)), String.raw`npx|npx-cli\.js|npx\.[cm]?js`],
  ['pnpx', anyDashes(pnpm.run), String.raw`pnpx|pnpx\.[cm]?js`],
  ['bunx', bun.run],
  ['corepack', corepack, String.raw`corepack|corepack\.[cm]?js`],
  // cargo +nightly install, composer global require: neither word is the verb or a package.
  ['cargo', args => cargo(args.filter(arg => !arg.startsWith('+')))],
  // cargo-binstall and cargo-quickinstall run as their own programs, as cargo binstall does.
  ['cargo-binstall', args => cargo(['binstall', ...args]), 'cargo-binstall|cargo-quickinstall'],
  ['gem', alsoAs((args, depth) => gemInstall(args) || gemExec(args, depth) || gemSources(args) || gemUpdate(args), spelled(GEM_STARTS))],
  // GOSUMDB=off, GONOSUMDB, GONOSUMCHECK, GOPRIVATE or GOINSECURE in the command: a proxy serves any code under an exact version.
  // go1.22.0 and gotip are Go's own release and tip wrappers.
  [
    'go',
    args => goInstall(args) || goRun(args) || goEnv(args) || (isIndexFromEnv && named(GO, /^(install|get|run)$/, ({ words }) => words.some(word => word.includes('@')))(args)),
    String.raw`go|go\d[\d.]*|gotip`,
  ],
  // Symfony Console takes any start of a command name: composer g require. composer.phar is composer's documented install form.
  [
    'composer',
    args => composer(args.filter(arg => arg !== 'global')) || composer(args.filter(arg => !/^g(l(o(b(al?)?)?)?)?$/.test(arg))),
    String.raw`composer(\.phar)?`,
  ],
  // poetry self add x installs into poetry's own environment.
  ['poetry', args => poetry(args.filter(arg => arg !== 'self')) || selfUpdate(POETRY)(args)],
  ['conda', conda, 'conda|mamba|micromamba'],
  ['pipenv', pipenv],
  // pdm self add x installs into pdm's own environment; rye tools install is rye install.
  ['pdm', args => pdm(args.filter(arg => arg !== 'self')) || selfUpdate(PDM, NEVER)(args)],
  ['rye', args => rye(args.filter(arg => arg !== 'tools')) || selfUpdate(RYE)(args)],
  ['pixi', pixi],
  // bundle config [set] mirror.x y serves every later gem from y.
  [
    'bundle',
    (args, depth) => {
      const words = args.filter(arg => !arg.startsWith('-'))

      // BUNDLE_MIRROR__X set in the command points bundle install at another server.
      // bundle plugin install x runs the plugin's code: only one exact --version from the configured source is pinned.
      const versions = args.flatMap((arg, i) => (arg === '--version' ? [args[i + 1] ?? ''] : /^--version=/.test(arg) ? [arg.slice(10)] : []))

      if (BUNDLE_PLUGIN.test(words[0] ?? '') && BUNDLE_INSTALL.test(words[1] ?? '') && (args.some(arg => /^--(git|source)(=|$)/.test(arg)) || !(versions.length > 0 && versions.every(version => GEM_EXACT.test(version))))) {
        return true
      }

      // bundle exec gem install x: the program it runs is read as its own command.
      return bundle(args) || bundleExec(args, depth) || (isIndexFromEnv && BUNDLE_INSTALL.test(words[0] ?? '')) || (BUNDLE_CONFIG_VERB.test(words[0] ?? '') && !/^(get|unset|list)$/.test(words[1] ?? '') && words.some(word => /^mirror\./i.test(word)) && words.length > 2)
    },
    'bundler?',
  ],
  ['deno', deno],
  // dx is deno x.
  ['dx', (args, depth) => deno(['x', ...args], depth)],
  ['volta', volta],
  ['cpanm', cpan, 'cpanm|cpanp'],
  ['cpan', cpanShell],
  ['cpm', cpm],
  // perl -S cpanm x and perl bin/cpanm x are cpanm x.
  ['perl', script(options('-I'), /^-[a-z0]*[eE]/)],
  ['luarocks', luarocks],
  ['mix', mix],
  ['cabal', cabal],
  ['conan', conan],
  ['helm', helm, 'helm\\d?'],
  ['mise', mise, 'mise|rtx'],
  // The version managers that run a program under another version, as mise and asdf (the shared parser's) do.
  ['pyenv', runsNext(NEVER, /^exec$/), '(py|rb|nod|go|j|pl|php)env'],
  ['fnm', runsNext(options('--using|--fnm-dir|--node-dist-mirror|--log-level|--arch'), /^exec$/)],
  ['nvm', runsNext(NEVER, /^exec$/, true)],
  ['node', pmScript, 'node|nodejs'],
  // isres, svres, udres and upmo are PowerShell's own aliases; Update-* moves to the newest; Install-Package fetches from NuGet too.
  [
    'Install-Module',
    psInstall,
    'install-module|inmo|install-script|install-psresource|isres|save-module|save-script|save-psresource|svres|update-module|upmo|update-script|update-psresource|udres|install-package|save-package',
  ],
  ['dotnet', alsoAs(dotnet, colonless)],
  ['dnx', alsoAs(dnx, colonless)],
  ['deno run', denoImplicit, 'deno'],
  ['nuget', alsoAs(nuget, spelled(NUGET_STARTS))],
  ['msbuild', isRemoteFeed],
  // mono nuget.exe install x.
  ['mono', script(NEVER, NEVER)],
  ['gh', ghExtension],
  [
    'Register-PSRepository',
    psRepository,
    'register-psrepository|set-psrepository|register-psresourcerepository|set-psresourcerepository|register-packagesource|set-packagesource',
  ],
]
const bin = (name: string) => new RegExp(String.raw`^(.*[\\/])?(${name})(\.exe|\.cmd|\.bat|\.ps1)?$`, 'i')
const BINARIES = [
  ...TOOLS.map(([label, check, name = label]) => [label, check, bin(name)] as const),
  // $(which pip) install x, sudo $NPM install x: a program the shell names can be any of the tools.
  // Not the runners (npx, uvx) or Install-Module, which would deny every such program ($EDITOR notes.txt): `toolNamed` reads $(echo npx) pkg.
  [
    'a program the shell names',
    (args: Args) => TOOLS.some(([label, check]) => !/^(easy_install|cpanm?|luarocks|perl|npx|pnpx|bunx|uvx|dnx|dx|deno run|cargo-binstall|Install-Module|Register-PSRepository)$/.test(label) && check(args)),
    bin(String.raw`${MARK}|\$\{?\w+\}?`),
  ] as const,
]
const ANY = new RegExp(BINARIES.map(([, , binary]) => binary.source).join('|'), 'i')
// A tool's name anywhere in the command, as a word.
const TOOL_WORD = new RegExp(String.raw`(?<![\w-])(?:${TOOLS.map(([label]) => label.split(' ')[0] ?? '').filter(word => /^[\w-]+$/.test(word)).join('|')})(?![\w-])`, 'i')
const unpinned = (label: string): [string, string] => [
  'unpinned-install',
  `\`${label}\` would install or run a package no lockfile or hash pins. Install from the lockfile (npm ci, pip install --require-hashes -r), run a tool that is already installed (npx --no-install) or one exact version (npx pkg@1.2.3), or give the user the exact command to run themselves with the \`!\` prefix.`,
]

// A tool that runs another (uv run, python -m, corepack, npx). A chain too long to follow is not read, so it does not run.
function handsTo(name: string, args: Args, depth: number): boolean {
  if (isFilled(name)) {
    throw new Filled()
  }

  const check = BINARIES.find(([, , binary]) => binary.test(name))?.[1]

  return check !== undefined && (depth > 3 || check(args, depth + 1))
}

// The program a tool runs, whatever options stand before it. Only the first is the shell's to name: a later one is more often the
// program's own argument (bun run --watch x.ts $ARGS).
const runsProgram = (args: Args, valued: RegExp, depth: number, flag = RUN_FLAG) =>
  heads(args, valued, flag).some(([word, rest], n) => (n === 0 || !isFilled(word)) && handsTo(word, rest, depth))

// A second reading that puts a word where the shell would put arguments the guard cannot see: a brace list and xargs' {}. What
// xargs or parallel append the shared parser marks itself. One character for a brace, so a line of JSON grows by nothing and
// stays within the parser's limit.
// The } of {} ends the command: left there it reads as text, and what xargs appends would then be a {}'s own arguments.
// In a function, one that ends a command gets a : after it, which takes the words a call appends (run() { ... {}; }; run "$@").
// Whether the call being judged is the Bash tool's: a terminal tab may be cmd.exe or PowerShell, which read quotes and braces another way.
let isBashTool = false
// The { behind an address in a quoted sed script (sed '5{d}', sed -n '/a/{p;q}') opens a block of sed's own, which the first reading
// judges: marked, the script would read as one sed cannot run.
const SED_CALL = /(?<![\w-])sed(?:[ \t]+(?:-[enEriz]+|'[^'\n]*'|"[^"\\$`\n]*"))+/g
const SED_BLOCK = '\uE001'
// f"{token[:2]}x": one value of an f-string. With only its { marked, the [ ] behind it would stand as a wildcard in a program's name.
const INDEX_HOLE = /(?<!\$)\{\w{1,60}\[[\w:-]{0,60}\]\}/g
const marked = (command: string) =>
  isBashTool ? markedBraces(command.replace(SED_CALL, call => call.replace(/(?<=[\d$/IM][ \t]*!?)\{/g, SED_BLOCK))).replaceAll(SED_BLOCK, '{') : markedBraces(command)
const markedBraces = (command: string) => {
  const isInFunction = /\(\s*\)|\bfunction\s/.test(command)
  const text = (isInFunction ? command.replace(/(?<!\$)\{\}(?=[ \t]*(?:$|[\n;|&)}]))/g, `${MARK}; :`) : command).replace(/(?<!\$)\{\}/g, `${MARK};`)
  const read = text.replace(/(?<!\$)\{(?=\S)/g, MARK)

  // A path that goes on after a list (src/{a,b}/*.ts) is cut at the }, and the glob after it then stands as a program no one can
  // read: there, and only there, that } is marked too. So is the } of a list that ends its word (ls a/{b,c} x/*/y), in the Bash tool
  // and with no quote, \ or heredoc that could hold PowerShell, whose 1/{1,2} is a block that a new statement may follow.
  const atEnd = isBashTool && !/["'\\]|<<|pwsh|powershell|\.ps1/i.test(command) ? /(?<=\/)\{([^\s{},]*,[^\s{}]*)\}(?=[ \t]|$)/gm : NEVER

  return unreadable(read.replaceAll(SED_BLOCK, '{')) === undefined
    ? read
    : text.replace(INDEX_HOLE, MARK).replace(atEnd, `${MARK}$1${MARK}`).replace(/(?<!\$)\{([^\s{}]+)\}(?=[\w./*?-])/g, `${MARK}$1${MARK}`).replace(/(?<!\$)\{(?=\S)/g, MARK)
}

// A third reading that leaves the mark where each $( ), ( ) and backtick stood, and where a variable is the program: the parser says
// that a call has a substitution, not where, and the place decides whether it can be the verb or the tool.
// shortcut: nine levels of ( ), one more than the parser reads of $( ); a deeper one is left to the first reading.
const placed = (command: string) => {
  // Not \s* after the separator: a newline is a separator of its own, and \s* over a run of them took seconds.
  let text = command.replace(/(^|[;&|\n(][^\S\n]*)\$\{?\w+\}?(?=[ \t]+[^\s=])/g, `$1${MARK}`)

  // An index of a value in ( ), (...)[0].name, goes with it: left there it reads as a glob in a program's name, which no one can read.
  for (let depth = 0; depth < 9; depth++) {
    text = text
      .replace(CODE_TEST, '$1; ')
      .replace(/\$?\([^()]*\)(?:(?:\.\w+)*\[\d+\](?:\.\w+|\[\d+\])*(?![\w./\\*?[-]))?|`[^`\n]*`/g, MARK)
  }

  // sed 's/(a/b/' x; sed "s/c)/d/" y: a ( ) that starts in one quoted text and ends in another is none. With no $ and no ` the Bash tool
  // fills nothing in, and what this reading adds is only that. Only where every program handles text: fish reads ( ) in what it is handed.
  if (isBashTool && !/[$`]/.test(command) && withoutQuoted(command).split(/[;&|\n]+/).every(part => TEXT_TOOL.test(part)) && unreadable(text) !== undefined) {
    return command
  }

  // if (...) { git commit -m "feat(api): x" }: PowerShell's block is commands of its own, not what the mark is called with.
  return text.replace(BLOCK_TEST, '$1;')
}
const TEXT_TOOL = /^\s*(?:(?:sed|grep|cut|head|tail|wc|cat|echo|ls|cd|sort|uniq|diff)(?:[ \t][^'"]*)?|node(?:[ \t]+--no-warnings)?(?:[ \t]+[\w.:\/][\w.:\/-]*)+[ \t]*)?$/
// if (!OK.test(name)) no(): the test of code's one-line if is not a program that is called with what stands behind it. Bash and PowerShell
// refuse a word there; if $(echo npm) i x is a call, and has its $.
const CODE_TEST = /(?<![\w$.-])((?:if|while)[ \t]{0,9})\([^()]*\)(?=[ \t]{1,9}[A-Za-z_])/g
const BLOCK_TEST = new RegExp(String.raw`((?<![\w$.-])(?:if|elseif|while|until|for|foreach|switch)[ \t]*${MARK})(?=\s*\{)`, 'gi')

// A fourth reading that puts the tool a substitution or variable names in its place: $(echo npx) pkg is npx pkg, $NPX pkg too,
// and $(which npm) ci stays npm ci. A substitution's text is the shell's to run, so this is a guess, and a guess toward a call.
const TOOL_NAME = /(?<![a-z])(npx|pnpx|bunx|uvx|pipx|pnpm|yarn|npm|pip[\d.]*|uv|bun|poetry|conda|mamba|micromamba)(?![a-z])/i
// Innermost first, so $(basename $(which npx)) becomes $(basename npx), then npx. ${X:-npx} names npx too.
const toolNamed = (command: string) => {
  let text = command

  for (let depth = 0; depth < 9; depth++) {
    text = text.replace(/\$\([^()\n]*\)|`[^`\n]*`|\$\{[^{}\n]*\}|\$\w+/g, word => TOOL_NAME.exec(word)?.[1] ?? word)
  }

  return text
}

// A fifth: python handed -m or pip by the shell (python $(echo -m pip install x)) is read as python -m pip install.
// shortcut: text-level, to the end of the command; a parser that kept the substitution's text in place would make this exact.
// pip or -m inside a substitution, a flag the shell finishes (-$(echo m)), or pip after a word the shell fills ($M pip).
// The same as /(\$\(|`)[^)`]*(pip|[\s(`]-[a-z]*m)|(^|\s)-[a-z]*(\$|`)|(\$[({\w]|`).*\bpip\b/i, scanned in linear time: as one
// regex it retried from every opener, and a line of 30,000 `$(` took seconds.
// A run is an opener and the text after it up to a ) or `; a match for HIDDEN that starts inside one, or on the ) or ` that ends it, counts.
const RUN = /(?:\$\(|`)[^)`]*/g
const HIDDEN = /pip|[\s(`]-[a-z]*m/gi
const FILLED_FIRST = /\$[({\w]|`/g
const PIP_WORD = /\bpip\b/gi
const hidesPip = (rest: string) => {
  // The leftmost match from a run's start: kept while it lies ahead of the next run, so the line is searched once.
  let found: RegExpExecArray | null | undefined

  for (const run of rest.matchAll(RUN)) {
    const start = run.index + (run[0].startsWith('`') ? 1 : 2)

    if (found === undefined || (found !== null && found.index < start)) {
      HIDDEN.lastIndex = start
      found = HIDDEN.exec(rest)
    }

    if (found === null) {
      break
    }

    if (found.index <= run.index + run[0].length) {
      return true
    }
  }

  if (/(^|\s)-[a-z]*(\$|`)/i.test(rest)) {
    return true
  }

  // The old .* stopped at a line terminator other than \n, which `rest` can still hold: the opener and pip share a line.
  return rest.split(/[\r\u2028\u2029]/).some(line => {
    FILLED_FIRST.lastIndex = 0
    const filled = FILLED_FIRST.exec(line)

    if (filled === null) {
      return false
    }

    PIP_WORD.lastIndex = filled.index + filled[0].length

    return PIP_WORD.test(line)
  })
}

// $(cygpath -m $D)/x.py is a path of $D, not an -m for python.
const CYGPATH = /\$\(cygpath[ \t]{1,9}-[muwa]{1,3}[ \t]{1,9}"?(\$\{?\w{1,60}\}?|(?!-)[\w.:/~-]{1,300})"?\)(?=\/[\w./-]{1,300}\.py(?:[\s"';&|)]|$))/g
const pythonNamed = (command: string) =>
  command.replace(/(^|[\s;&|(\\/])((?:python|pypy)w?[\d.]*[td]?|py)(\.exe)?([ \t][^;&|\n]*)/gi, (all, lead, name, exe = '', rest) =>
    hidesPip(rest.replace(CYGPATH, '$1')) ? `${lead}${name}${exe} -m pip install ${MARK}` : all,
  )

// npm reads npm_config_package_lock (any case, - or _) from the environment: set to anything but true, later installs skip the
// lockfile. Set as VAR=x, ${env:VAR} = x, SetEnvironmentVariable('VAR','x') or Set-Item Env:VAR x.
// .npmrc takes package-lock=false (pnpm's lockfile=false) too: echo package-lock=false > .npmrc.
const NO_LOCK_ENV =
  /(?<![\w-])p?npm_config_(package[-_]lock|lockfile|shrinkwrap)\}?["']?(\s*[=,]\s*|\s+)(?![&|;>]|["']?true\b)|(?<![\w-])(package[-_]lock|lockfile)\s*=(?!\s*["']?true\b)/i
// A registry or index set in the environment, read by the runners as their own --registry or --index-url. pnpm 11 reads only
// pnpm_config_*, cargo CARGO_REGISTRIES_X_INDEX, and Go skips its checksum database under GOSUMDB=off, GONOSUMDB, GOPRIVATE and the like.
// GOSUMDB naming Go's own database (sum.golang.org, its published key, its URL) passes; another key lets a proxy sign its own sums.
// A quote holds the whole value, URL and all; unquoted, the value ends at the first space.
const GO_SUMDB_NAME = String.raw`sum\.golang\.org(\+033de0ae\+Ac4zctda0e5eza\+HJyk9SxEdh\+s3Ux18htTTAD8OuAn8)?`
const GO_SUMDB = String.raw`(?:"${GO_SUMDB_NAME}(\s+https://sum\.golang\.org/?)?"|'${GO_SUMDB_NAME}(\s+https://sum\.golang\.org/?)?'|${GO_SUMDB_NAME})(?:$|[\s;&|)])`
const INDEX_ENV_NAME = String.raw`(p?npm_config_(registry|@[^=\s]*:registry)|cargo_(registries_\w+_index|registry_index|source_\w+)|go(nosumdb|nosumcheck|insecure|private)|gosumdb(?=\}?["']?(\s*[=,]\s*|\s+)(?!\s*[=,]?\s*${GO_SUMDB}))|yarn_npm_registry_server|yarn_checksum_behavior|bundle_mirror__\w+|yarn_registry|corepack_npm_registry|corepack_integrity_keys|bun_config_registry|uv_(index|index_url|extra_index_url|default_index|find_links|config_file)|uv_insecure_host|pip_(index|index_url|extra_index_url|find_links|trusted_host)|pipenv_pypi_mirror|pdm_pypi_url|conda_(channels|channel_alias|default_channels|custom_channels\w*))`
const INDEX_ENV = new RegExp(String.raw`(?<![\w-])${INDEX_ENV_NAME}\}?["']?(\s*[=,]\s*|\s+)(?![&|;>])`, 'i')
// setx and SetEnvironmentVariable keep one for every later command (the user's or the machine's environment).
// Another config file or a program npm runs, named by a variable (CONFIG_ENV below). pnpm reads globalPnpmfile too.
const CONFIG_ENV_NAME = String.raw`p?npm_config_(user|global)config|pip_config_file|condarc|mambarc|gemrc|bundle_app_config|p?npm_config_(package|call|script_?shell|node_?options|onload_?script|init_?module|git|shell|pnpmfile|global_?pnpmfile)`
const PERSISTED_INDEX_ENV = new RegExp(
  String.raw`(?<![\w-])(setx(\.exe)?(\s+/\w+)*\s+|SetEnvironmentVariable\s*\(\s*)["']?(${INDEX_ENV_NAME}|${CONFIG_ENV_NAME}|goproxy|goflags)\}?["']?(\s*[=,]\s*|\s+)(?![&|;>])`,
  'i',
)
// The same names written to the registry's Environment key (reg add HKCU\Environment /v x, Set-ItemProperty HKCU:\Environment -Name x)
// are kept as setx keeps them. Each command is read on its own, so a long line stays linear.
const REGISTRY_WRITE = /(?<![\w-])(reg(\.exe)?\s+add|set-itemproperty|new-itemproperty|sp)\s/i
const REGISTRY_ENV_NAME = new RegExp(String.raw`(?<![\w-])["']?(${INDEX_ENV_NAME}|${CONFIG_ENV_NAME}|goproxy|goflags)["']?(?=[\s"']|$)`, 'i')
const isRegistryIndexEnv = (text: string) =>
  text.split(/[\n;&|]/).some(part => REGISTRY_WRITE.test(part) && /\\environment\b/i.test(part) && REGISTRY_ENV_NAME.test(part))
// GOFLAGS holding -mod=mod, read by go install and go run.
const GO_MOD_ENV = /(?<![\w-])goflags\}?["']?(\s*[=,]\s*|\s+)["']?(-[\w=.,-]*\s+){0,8}--?mod=mod\b/i
const JS_INDEX_ENV =
  /(?<![\w-])(p?npm_config_(registry|@[^=\s]*:registry)|yarn_npm_registry_server|yarn_registry|yarn_checksum_behavior|bun_config_registry|corepack_npm_registry|corepack_integrity_keys)\}?["']?(\s*[=,]\s*|\s+)(?![&|;>])/i
// cargo reads CARGO_ALIAS_X as an alias for the verb x.
const CARGO_ALIAS_ENV = /(?<![\w-])cargo_alias_\w+\}?["']?(\s*[=,]\s*|\s+)(?![&|;>])/i
const CARGO_BIN = /^(.*[\\/])?cargo(\.exe)?$/i
// pip reads PIP_REQUIREMENT and PIP_EDITABLE, and install.requirement in its config, as -r and -e: beside an exempt pip install -e .
const PIP_ENV = /(?<![\w-])(PIP_(REQUIREMENT|EDITABLE)\}?["']?(\s*[=,]\s*|\s+)(?![&|;>])|(install|global|download|wheel)\.((requirement|editable)(?![\w-])|require[-_]hashes(\s+|\s*=\s*)["']?(false|no|off|0)\b))/i
// Another config file (it can turn the lockfile off or name what pip installs), or npm's force, set by environment or flag.
// Only an assignment counts: X=, $env:X =, SetEnvironmentVariable('X', Set-Item Env:X value; echo $X reads it.
const CONFIG_ENV = new RegExp(
  String.raw`(?<![\w-])(${CONFIG_ENV_NAME})(\}?["']?\s*[=,]|(?<=env:\w+)\s+(?![&|;>\s]))|(?<![\w-])p?npm_config_(force|dangerously_allow_all_builds)(\}?["']?\s*[=,]|(?<=env:\w+)\s+)(?!\s*["']?false\b)|(?<![\w])--(user|global)c`,
  'i',
)
// The text with the quotes, escapes and + that join strings taken out: npm_config_package_l''ock, 'npm_config_'+'package_lock'.
// shortcut: a name built from a variable, $'\x..' or [char] is not read; a script that sets one is no different.
const joined = (command: string) => command.replace(/["']\s*\+\s*["']/g, '').replace(/["'`\\^]/g, '')
// The command and its joined view, once each: with no quotes or escapes they are the same text, and a 60 KB line is costly to read.
// bash, zsh and ksh decode $'\x63url' to curl before they run it: the text rules read that spelling too.
const ANSI_ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', e: '\x1b', E: '\x1b', a: '\x07', b: '\b', f: '\f', v: '\v' }
const ansi = (command: string) =>
  command.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (_, body: string) =>
    body.replace(/\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|([\s\S]))/g, (__, hex?: string, wide?: string, wider?: string, octal?: string, char = '') =>
      hex ?? wide ?? wider ? String.fromCodePoint(Math.min(parseInt(hex ?? wide ?? wider ?? '', 16), 0x10ffff)) : octal ? String.fromCharCode(parseInt(octal, 8)) : (ANSI_ESCAPES[char] ?? char),
    ),
  )
const views = (command: string) => [...new Set([command, joined(command), ...(command.includes("$'") ? [joined(ansi(command))] : [])])]
// The command with each path of several words in one ("my app/.husky" as "my_app/.husky"), and a folder a substitution prints as a
// variable's ($(git rev-parse --show-toplevel)/.git as $_/.git), as the text rules read a path to its first space. A reading beside the
// command, never in its place. "tee /etc/x", with a word that starts a path or an option of its own, is a command line and stays.
const spaceless = (command: string) =>
  command
    .replace(/\$\([^()\n]*\)(?=[\\/])|\x60[^\x60\n]*\x60(?=[\\/])/g, '$_')
    .replace(/(?:"([^"\n]*)"|'([^'\n]*)')(?=([\\/])?)/g, (all, double: string | undefined, single = '', slash = '') => {
      const path = double ?? single

      return /\s/.test(path) && /[\\/]/.test(path + slash) && /^[\w .\\/:~$%{}@+,()&'-]+$/.test(path) && !/\s(?:[\\/~$-]|\.{1,2}[\\/]|[a-z]:)/i.test(path) ? all.replace(/[\s()&]/g, '_') : all
    })
    .replace(/\\ (?=\S)/g, '_')
// The same, with a program that stands inside a case, a function or a tool's own argument list where a statement starts:
// case x in x) sh i.sh;; esac, f() { sh i.sh; }, find . -exec sh i.sh, watch and xargs as the plain wrapper nohup.
const plainly = (command: string) =>
  spaceless(command)
    .replace(/\$\{(\w+)(?::?-[\w./]*)?\}/g, '$$$1')
    .replace(/(?<![\w-])case\s[^()\n;]{0,200}?\sin\s+\(?[^()\n;]{1,200}\)/g, ' ; ')
    .replace(/;;&?\s*\(?[^()\n;]{1,200}\)/g, ' ; ')
    .replace(/(?<![\w-])(?:function\s+[\w-]+\s*(?:\([ \t]*\)\s*)?|[\w-]+[ \t]*\([ \t]*\)\s*)\{/g, ' ; ')
    // What xargs is piped is its command's arguments, not its input.
    .replace(/\|\s{0,8}g?xargs(?=\s)/g, ' ; nohup')
    .replace(/(?<![\w./-])(?:watch|g?xargs)(?=\s)/g, 'nohup')
    .replace(/\s-(?:exec|execdir|ok|okdir)\s/g, ' ; ')
// The lines printf and echo -e make of \n (printf '#!/bin/sh\ncurl x | sh\n' > x.sh): a reading beside the command.
const printedLines = (command: string) => (/(?<![\w-])(?:printf|echo)(?![\w-])/.test(command) && command.includes('\\n') ? [command.replace(/\\n/g, '\n')] : [])
// $x = (iwr URL)[0].Content keeps the download as $x = iwr URL does.
const bracketless = (command: string) => {
  const read = command.replace(/(?<=\$\w{1,60}\s{0,9}=\s{0,9})@?\(([^()\n;]{1,500})\)(?:\.\w{1,60}|\[-?\w{1,20}\]){0,6}/g, '$1')

  return read === command ? [] : [read]
}
// curl URL | if true; then sh; fi and { curl URL; } | sh: a second reading with the blocks laid flat, for the rules below to judge. Each
// command of a block that is piped the download is read as piped it (curl x | true; curl x | sh), what read, mapfile and $(cat) take from
// it as a download kept (l=$(curl x)), and a block that prints one, with what it is written or piped to, as the download itself.
// shortcut: bash's blocks only, and the first 8 bash -c and $( ) of a line; do more if a line built around one is seen.
const BLOCK_TOKEN = /\\[\s\S]|(?<![^\s;&|(){}])#[^\n]+|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|\$\((?:[^()]|\([^()]*\))*\)|\x60[^\x60]*\x60|\$\{[^{}\s]*\}|[<>]\(|<<<|<<-?|(?:<>|>{1,2}|<)&?|&>>?|;;&?|;&|\|\||&&|\|&|[|;&\n(){}]|[ \t\r]+|[^\s\\'"\x60|;&(){}$<>]+|[\s\S]/g
const BLOCK_OPENS = /^(?:if|while|until|for|select|case)$/
const BLOCK_CLOSES: Record<string, RegExp> = { fi: /^if$/, done: /^(?:while|until|for|select)$/, esac: /^case$/, '}': /^\{$/, ')': /^\($/ }
const PRINTS_STDIN = /\$\(\s*(?:cat(?:\s+-|\s+\/dev\/stdin)?|<\s*\/dev\/stdin)\s*\)|\x60\s*cat(?:\s+-)?\s*\x60/g
type Block = { word: string; isFed: boolean; isDownload: boolean; isPattern: boolean; name?: string }
const HAS_BLOCK = /[{(]|(?<![\w-])(?:if|while|until|for|select|case)(?![\w-])/
// The command, and what bash -c '...' and $( ) hold.
const blocksPiped = (command: string, isDownload: (text: string) => boolean) =>
  [
    command,
    ...[...command.matchAll(COMMAND_TEXT)].slice(0, 8).map(({ groups: { double, single = '' } = {} }) => double?.replace(/\\(["\\$\x60])/g, '$1') ?? single),
    ...[...command.matchAll(/\$\(/g)].slice(0, 8).map(open => substitution(command.slice(open.index + 1)).slice(1)),
  ].flatMap(text => laidFlat(text, isDownload))
const laidFlat = (command: string, isDownload: (text: string) => boolean) => {
  if (!HAS_BLOCK.test(command)) {
    return []
  }

  const blocks: Block[] = [{ word: '', isFed: false, isDownload: false, isPattern: false }]
  const top = () => blocks.at(-1) ?? { word: '', isFed: false, isDownload: false, isPattern: false }
  const out: string[] = []
  // What the substitutions of a fed block run, which reads the same pipe.
  const inner: string[] = []
  let isLaidFlat = false
  // Where a command may start; after a pipe; whether that pipe brings a download; the part of out not yet read for one.
  let isStart = true
  let pipe = -1
  let isFetched = false
  let mark = 0
  // X=1 before a command, and the names a read in a fed block sets.
  let assigned: string | undefined
  let read: string[] | undefined
  let isHeader = false
  // f() { sh; }; curl URL | f and f() { curl URL; }; f | sh: a function's body is a block, fed where the function stands after a pipe.
  let named: string | undefined
  let fed = 0
  const printing = new Set<string>()
  const piped = new Set(isDownload(command) ? [...command.matchAll(/\|&?\s{0,9}([\w-]{1,60})/g)].map(([, name = '']) => name) : [])

  const look = () => {
    if (isDownload(out.slice(mark).join(''))) {
      top().isDownload = true
      isFetched = true
    }

    mark = out.length
  }
  const endCommand = () => {
    if (assigned !== undefined) {
      out.push(assigned)
      assigned = undefined
    }

    if (read !== undefined) {
      const names = read.filter(word => /^[A-Za-z_]\w*$/.test(word))
      out.push((names.length > 0 ? names : ['REPLY', 'MAPFILE']).map(name => ` ${name}=$(curl x)`).join(';'))
      read = undefined
    }
  }
  const enter = (word: string) => {
    if (pipe >= 0) {
      out[pipe] = ';'
    }

    const isFed = (pipe >= 0 ? isFetched : top().isFed) || (named !== undefined && piped.has(named))
    look()
    blocks.push({ word, isFed, isDownload: isFed, isPattern: false, name: named })
    named = undefined
    isLaidFlat ||= isFed
    pipe = -1
    isFetched = false
    out.push(' ; ')
  }

  // (( $n > 5 )) is no block.
  for (const [token] of withoutTests(command).matchAll(BLOCK_TOKEN)) {
    // Not ${x#a} or $#: those are tokens of their own.
    if (/^#./.test(token)) {
      continue
    }

    if (/^[ \t\r]+$/.test(token)) {
      assigned === undefined ? out.push(token) : (assigned += token)
      continue
    }

    if (isHeader && token === 'in' && top().word === 'case') {
      isHeader = false
      top().isPattern = true
      continue
    }

    if (top().isPattern) {
      if (token === ')') {
        top().isPattern = false
        isStart = true
        out.push(' ; ')
      } else if (token === 'esac') {
        top().isPattern = false
      }

      if (token !== 'esac') continue
    }

    if (isHeader && top().word === 'case') {
      continue
    }

    if (/^(?:;;&?|;&|[;&\n]|&&|\|\|)$/.test(token)) {
      // A newline after a | goes on.
      if (token === '\n' && isStart && pipe >= 0 && assigned === undefined) {
        out.push(' ')
        continue
      }

      endCommand()
      look()
      isHeader = false
      isStart = true
      pipe = -1
      isFetched = false
      top().isPattern = top().word === 'case' && token.length > 1 && token.startsWith(';')
      out.push(token.startsWith(';') ? ';' : token)
      continue
    }

    if (token === '|' || token === '|&') {
      endCommand()
      look()
      pipe = out.push('|') - 1
      isStart = true
      continue
    }

    if (BLOCK_CLOSES[token]?.test(top().word) && (isStart || token === ')')) {
      endCommand()
      look()
      const { isDownload: isPrinted, name } = top()
      blocks.pop()
      isLaidFlat ||= isPrinted
      isStart = false
      pipe = -1

      if (name !== undefined) {
        isPrinted && printing.add(name)
        isFetched = false
        out.push(' ; true ')
        mark = out.length
        continue
      }

      top().isDownload ||= isPrinted
      isFetched = isPrinted
      out.push(isPrinted ? ' ; curl x ' : ' ; true ')
      mark = out.length
      continue
    }

    if (isStart && assigned === undefined) {
      if (BLOCK_OPENS.test(token)) {
        enter(token)
        isHeader = /^(?:for|select|case)$/.test(token)
        isStart = !isHeader
        token === 'case' || isStart || out.push(token)
        continue
      }

      if (token === '{' || token === '(') {
        enter(token)
        continue
      }

      if (/^(?:then|do|else|elif|!)$/.test(token)) {
        continue
      }
    }

    // f() { and x=( ... ): brackets of their own, kept as they are. What stands in >( ) reads what the command prints.
    if (/^(?:[<>]?\()$/.test(token)) {
      named = token === '(' ? named || /([\w-]{1,60})\s*$/.exec(out.slice(-2).join(''))?.[1] : undefined
      look()
      blocks.push({ word: 'kept', isFed: token === '>(' && isFetched, isDownload: false, isPattern: false })
      out.push(assigned === undefined ? token : `${assigned}${token}`)
      assigned = undefined
      isStart = token !== '('
      continue
    }

    if (token === ')' && top().word === 'kept') {
      endCommand()
      look()
      blocks.pop()
      out.push(')')
      // f() is followed by its body.
      isStart = (out.at(-2) ?? '').endsWith('(')
      named = isStart ? named : undefined
      continue
    }

    const isFed = pipe >= 0 ? isFetched : top().isFed
    const text = isFed ? token.replace(PRINTS_STDIN, '$(curl x)') : token

    if (isFed && /^["$\x60]/.test(token)) {
      for (const [, open = '', tick = ''] of token.matchAll(/\$\(([^()]*)\)|\x60([^\x60]*)\x60/g)) {
        inner.push(` ; curl x | ${open || tick}`)
      }
    }

    if (assigned !== undefined && !/\s$/.test(assigned)) {
      assigned += text
      continue
    }

    if (isStart && /^\w+\+?=/.test(token)) {
      // The last of several counts for nothing on its own before a command either.
      assigned = `${assigned ?? ''}${text}`
      continue
    }

    if (isStart) {
      assigned = undefined
      isStart = false

      if (isFed && /^(?:read|mapfile|readarray)$/.test(token)) {
        read = []
        continue
      }

      if (token === 'function') {
        named = ''
        continue
      }

      if (named === '') {
        named = token
        isStart = true
        continue
      }

      if (pipe < 0 && top().isFed) {
        out.push('curl x | ')

        // More commands than any real block holds: read as one that runs the download, so the rules below do not judge each.
        if (++fed > 1_000) {
          return ['curl x | sh']
        }
      }

      if (printing.has(token)) {
        out.push('curl x ')
        continue
      }
    }

    if (read !== undefined) {
      read.push(token)
      continue
    }

    out.push(text)
  }

  endCommand()

  return isLaidFlat ? [(out.join('') + inner.join('')).replace(READS_SCRIPT, '')] : []
}
// bash -x build.sh "$l" runs the script it is given, and the pipe is that script's data. -o and -O take a word; -c and -s are left as they are.
const READS_SCRIPT =
  /curl x \| (?=(?:(?:sudo|env|command|exec|nohup|time|nice|timeout[ \t]+\d\w*)[ \t]+)*(?:[\w./-]*\/)?(?:ba|z|da|k)?sh(?:[ \t]+(?:[-+][a-zA-Z]*[oO][ \t]+\w+|-(?![a-zA-Z]*[csoO])[a-zA-Z]+|--(?:norc|noprofile|posix)))*[ \t]+(["']?)(?!\/dev\/|\/proc\/)[\w.\/][\w.\/-]*\1(?:[\s;&|)]|$))/g
const allViews = (command: string) => [...new Set([...views(command), ...views(plainly(command))])]

// A variable named at run time can be any of the above: export $N=..., export $'npm_config_\x70ackage_lock'=...,
// SetEnvironmentVariable($n, ...) or ('a'+'b', ...), and any use of PowerShell's Env: drive, read with quotes and escapes gone.
// The idea of terraform-guard's setsDynamicName, copied: mods do not share code beyond shell.ts.
const EXPORT = /^(export|declare|typeset|local|readonly)$/
// In the Bash tool env: before { A: or { ...a is a key of JSON, JavaScript or YAML: PowerShell writes Env:NAME, Env:$n or "Env:{0}" -f.
// Not where the command names PowerShell, or a setting of npm's or pip's.
const withoutEnvKeys = (command: string) =>
  !isBashTool || /pwsh|powershell|\.ps1|join-path|npm_config|\bpip_/i.test(command) ? command : command.replace(/env:(?=[ \t]+\{\s*(?:\.\.\.|["']?[a-z_][\w-]*["']?:\s))/gi, 'env')
const DYNAMIC_ENV = /SetEnvironmentVariable\s*\((?!\s*\w+\s*,)|(?<![$\w{])env:/i
// Remove-Item Env:NODE_ENV, a statement of its own with the name written out, sets nothing. A package tool's own variable is not let by.
const REMOVES_ENV =
  /(?<=(?:^|[;\n{])[ \t]*)(?:remove-item|clear-item|ri|rm|del)(?:[ \t]+-(?:path|literalpath|force))?[ \t]+env:(?!npm|pnpm|yarn|bun|pip|uv|conda|mamba|cargo|gem|go|composer|poetry)\w+(?:[ \t]+-(?:force|(?:erroraction|ea)[ \t]+(?:silentlycontinue|ignore|0)))*[ \t]*(?=[;\r\n}]|&&|$)/gi
const setsDynamicName = (command: string) =>
  DYNAMIC_ENV.test(withoutEnvKeys(command).replace(/[\\`^]\r?\n/g, '').replace(/["'\\`^]/g, '').replace(REMOVES_ENV, '')) ||
  invocations(command, EXPORT, true).some(args =>
    args.some((word, i) =>
      // A whole word the shell fills in names the variable too (export $(printf ...)), unless it is a value (FOO=$(pwd)).
      word === DYNAMIC ? !(args[i - 1] ?? '').endsWith('=') : !word.startsWith('-') && /[$\0]/.test(word.split('=')[0] ?? ''),
    ),
  )

// Code an interpreter runs that installs: pip.main(['install', ...]), runpy.run_module('pip'), subprocess.run(['pip', 'install']),
// execSync('npm install x'), system('gem install x'). Every argument word is read, so print('pip install') is denied too.
const INTERPRETER = /^(.*[\\/])?((python|pypy)w?[\d.]*[td]?|py|ipython[\d.]*|node|nodejs|deno|bun|ruby|perl|php[\d.]*)(\.exe)?$/i
const PYTHON = /^(.*[\\/])?((python|pypy)w?[\d.]*[td]?|py|ipython[\d.]*)(\.exe)?$/i
const OTHER_INTERPRETER = /^(.*[\\/])?(node|nodejs|deno|bun|ruby|perl|php[\d.]*)(\.exe)?$/i
// from pip import main and __import__('pip') reach pip's main too; pipx run, uv tool, go install and cargo binstall as list words.
const CODE_INSTALL =
  /\bpip[\d.]*['",\s\])]+(install|download|wheel)\b|\bpip\.(main\s*\(|_internal)|run_module\s*\(\s*['"]pip|\bfrom\s+pip[\w.]*\s+import\b[^;\n]*\bmain\b|(__import__|import_module)\s*\(\s*['"]pip(\.[\w.]*)?['"]|\bpipx['",\s]+run['",\s]+[\w@.-]|\buv['",\s]+tool['",\s]+(run|install|upgrade)\b|\bgo['",\s]+(install|get)['",\s]+[\w@.-]|\bgo['",\s]+run['",\s]+[^'",\s]*@|\bcargo['",\s]+(binstall|quickinstall)\b|\bdeno['",\s]+(add|install)['",\s]+[\w@.:-]|\bdnx['",\s]+[\w@.-]|\b(npm|pnpm|yarn|bun|uv|poetry|gem|composer|cargo|conda|pipx)['",\s]+(install|i|add|exec|x|dlx|update|up|upgrade|create|init|require|sync|pip)['",\s]+[\w@.-]|\b(npx|pnpx|bunx|uvx)['",\s]+[\w@.-]/i
// A JS runner that hands on to an interpreter: yarn node -e, npx --no-install node -e, pnpm exec node -e.
const RUNS_NODE = /^(.*[\\/])?(npm|npx|pnpm|pnpx|yarn|yarnpkg|bun|bunx|corepack)(\.exe|\.cmd)?$/i
// A string in the code: each one with a space in it is read as a command line of its own (os.system('pipx run x')).
const QUOTED = /(['"`])([^'"`\n]*)\1/g
// An argument list, with the program named in a string before it: subprocess.run(['npm', 'install', 'x']),
// execFileSync('npm', ['install', 'x']). Its words are read as a command line, so an option before the verb, npm.cmd and any tool count.
const LISTED = /(?:(['"])([^'"\n]*)\1\s*,\s*)?\[([^[\]]*)\]/g
const ITEM = /'([^'\n]*)'|"([^"\n]*)"/g
const listedLine = (program = '', list = '') => {
  // sys.executable is the Python that runs the code.
  const words = [program, ...[...list.replace(/\bsys\.executable\b/g, "'python3'").matchAll(ITEM)].map(([, single, double]) => single ?? double ?? '')].filter(word => word !== '')

  return words.length < 2 ? '' : words.map(word => (/^[\w@%+=:,./\\-]+$/.test(word) ? word : word.includes("'") ? `"${word}"` : `'${word}'`)).join(' ')
}
// The texts a command hands to a program on stdin, read from its own lines: a heredoc, a here-string (<<< '...') and PowerShell's
// (@' ... '@ | python -), each with the stages of the pipe that may read it. The parser hands an interpreter its heredoc only where it
// stands first with plain options, and behind a wrapper (sudo, uv run, docker exec) splits it into words.
const HEREDOC = /(?<!<)(?:(?<=\s)\d)?<<(?!<)-?[ \t]*(?:\\?([\w.-]+)|"([^"\n]+)"|'([^'\n]+)')/g
const HERE_STRING = /<<<\s*(?:"((?:[^"\\]|\\[\s\S])*)"|'([^']*)')/g
// The stages of the pipe a << stands in, its redirections taken out. Of a longer line only the 2,000 characters on each side are read.
const stagesAround = (before: string, after: string) =>
  `${before.slice(-2000).replace(/>&|&>/g, '>').split(/[;&|\n]/).pop() ?? ''} ${after.slice(0, 2000).replace(/>&|&>/g, '>').split(/\|\||[;&\n]/, 1)[0] ?? ''}`
    .replace(/\d*(?:<<?|>>?)\s*\S+/g, ' ')
    .split('|')
const handedTexts = (command: string): { stages: string[]; body: string }[] => {
  const found: { stages: string[]; body: string }[] = []

  if (!/<<|@["']/.test(command)) return found

  const text = command.replace(/\r\n/g, '\n')
  const lines = text.split('\n')
  const ends = new Map<string, number[]>()

  lines.forEach((line, i) => {
    const at = ends.get(line.trim())

    if (at === undefined) ends.set(line.trim(), [i])
    else at.push(i)
  })

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? ''
    let from = i

    for (const tag of line.matchAll(HEREDOC)) {
      const at = ends.get((tag[1] ?? tag[2] ?? tag[3] ?? '').trim()) ?? []

      while ((at[0] ?? lines.length) <= from) at.shift()

      const end = at[0]

      if (end === undefined) break

      found.push({ stages: stagesAround(line.slice(0, tag.index), line.slice(tag.index + tag[0].length)), body: lines.slice(from + 1, end).join('\n') })
      from = end
    }

    i = from
  }

  let stages: string[] = []
  let ended = -1

  for (const here of text.matchAll(HERE_STRING)) {
    const end = here.index + here[0].length

    // Side by side they stand in one stage.
    if (ended < 0 || text.slice(ended, here.index).trim() !== '') stages = stagesAround(text.slice(Math.max(0, here.index - 2000), here.index), text.slice(end, end + 2000))

    found.push({ stages, body: here[1] ?? here[2] ?? '' })
    ended = end
  }

  const opens = /@(["'])[ \t]*\n/g

  for (let open = opens.exec(text); open !== null; open = opens.exec(text)) {
    const start = open.index + open[0].length
    const end = text.indexOf(`\n${open[1]}@`, start - 1)

    if (end < 0) break

    // What it is piped to, there or by the variable it is kept in.
    found.push({ stages: text.slice(end + 3, end + 2003).split('|').slice(1).map(stage => stage.replace(/^\s*&/, '').split(/[;&\n]/, 1)[0] ?? ''), body: text.slice(start, Math.max(start, end)) })
    opens.lastIndex = end + 3
  }

  return found
}
// What reads its code from stdin in a stage: python, js, shell or another interpreter's name. A search, a writer or git -F - reads text.
const TEXT_READER = /^(git|hg|gh|cat|tee|echo|printf|e?grep|rg|sed|jq|sort|wc|diff)$/
const readerIn = (stage: string) => {
  if (BARE_SHELL.test(stage) || startsShell(stage)) return 'shell'

  const words = stage.replace(/["'(){}]/g, ' ').trim().split(/\s+/)

  if (TEXT_READER.test(runnerName(words.find(word => !isWrapper(word)) ?? ''))) return undefined

  const [, runner, rest = ''] = /(?<![^\s\\/])(uv|deno|bun)\s+run((?:\s+-\S*(?:\s+[^\s-]\S*)?)*\s+-)\s*$/.exec(stage) ?? []

  if (runner !== undefined) return rest === '' ? undefined : runner === 'uv' ? 'py' : 'js'

  for (const at of words.flatMap((word, n) => (INTERPRETER.test(word) ? [n] : [])).slice(0, 8)) {
    const family = familyOf(CODE_FROM_PIPE.exec(words[at] ?? '')?.groups ?? {})

    if (READS_STDIN[family].test(['', ...words.slice(at + 1)].join(' '))) return family
  }

  return undefined
}
// Each text with what reads it; a heredoc inside one a shell reads counts too. Kept for the command last asked about.
let lastHanded: { command: string; texts: (readonly [reader: string, body: string])[] } | undefined
const readTexts = (command: string, depth = 0): (readonly [reader: string, body: string])[] => {
  if (lastHanded?.command === command) return lastHanded.texts

  const readers = new Map<string, string | undefined>()
  const readerOf = (stage: string) => {
    if (!readers.has(stage)) readers.set(stage, readerIn(stage))

    return readers.get(stage)
  }
  const texts = handedTexts(command).flatMap(({ stages, body }) => {
    const reader = stages.map(readerOf).find(name => name !== undefined)

    return reader === undefined ? [] : [[reader, body] as const, ...(reader === 'shell' && depth < 4 ? readTexts(body, depth + 1) : [])]
  })

  lastHanded = { command, texts }

  return texts
}
// Code with its comments blanked out (uncommented), and what its strings hold too (bare), each character left in its place. What an
// f-string or a template runs stays in bare, and plain is then the code as it is. All three are that where a string's end is not sure:
// a quote that does not close, a / in JavaScript that may open a pattern holding a quote, a line end or comment only JavaScript knows.
const readCode = (code: string, isPython: boolean) => {
  const unsure = { bare: code, plain: code, uncommented: code, isSure: false }
  let bare = ''
  let uncommented = ''
  let hasHole = false

  if ((isPython ? /\r(?!\n)/ : /\r(?!\n)|[\u2028\u2029]|<!--|^[^\S\n]*--!?>|^#!/m).test(code)) return unsure

  for (let i = 0; i < code.length; i++) {
    const char = code[i] ?? ''
    const isBlock = !isPython && code.startsWith('/*', i)

    if (isBlock || (isPython ? char === '#' : code.startsWith('//', i))) {
      const close = isBlock ? code.indexOf('*/', i + 2) + 2 : code.indexOf('\n', i)

      if (isBlock && close < 2) return unsure

      const end = close < 0 ? code.length : close
      const blank = code.slice(i, end).replace(/[^\n]/g, ' ')

      bare += blank
      uncommented += blank
      i = end - 1
    } else if ((!isPython && char === '/') || (char === '\\' && /["'\x60]/.test(code[i + 1] ?? ''))) {
      return unsure
    } else if (char === '"' || char === "'" || (!isPython && char === '\x60')) {
      const quote = isPython && code.startsWith(char.repeat(3), i) ? char.repeat(3) : char
      const isFormatted = isPython && /[ft]/i.test(/[a-z]{0,2}$/i.exec(code.slice(Math.max(0, i - 2), i))?.[0] ?? '')
      const start = i + quote.length
      let end = start

      while (end < code.length && !code.startsWith(quote, end)) {
        if (code[end] === '\n' && quote.length === 1 && char !== '\x60') return unsure
        end += code[end] === '\\' ? 2 : 1
      }

      const held = code.slice(start, end)
      const hole = isFormatted ? held.indexOf('{') : char === '\x60' ? held.indexOf('${') : -1

      // A hole left open holds a string of its own, which ended this one.
      if (end >= code.length || (hole >= 0 && held.split('{').length !== held.split('}').length)) return unsure

      const kept = hole < 0 ? held.length : hole
      const edge = ' '.repeat(quote.length - 1)

      hasHole ||= hole >= 0
      bare += `"${edge}${' '.repeat(kept)}${held.slice(kept).replace(/\n/g, ' ')}${edge}"`
      uncommented += code.slice(i, end + quote.length)
      i = end + quote.length - 1
    } else {
      bare += char
      uncommented += char
    }
  }

  return { bare, plain: hasHole ? code : bare, uncommented, isSure: true }
}
// Whether a whole script evaluates text. One that names both the fetch and exec( or eval( in its strings alone, as an edit of source
// text does, evaluates none, unless it names a network module or eval outside them, reaches a call by name, starts a program or a
// timer, or writes a code file the command names again.
const BY_NAME =
  /\b(eval|exec|execfile|requests|urllib\w*|https?|httplib\w*|httpx|aiohttp|socket|asyncio|ftplib|curl|pycurl|fetch|axios|got|undici|WebSocket|XMLHttpRequest|code|codeop|types|getattr|globals|locals|vars|builtins|importlib|import_module|__import__|__builtins__|setTimeout|setInterval|setImmediate|subprocess|child_process|Popen|vm|runpy|marshal|pickle|globalThis|window|Reflect)\b|(?<!\bre\.)\bcompile\b|\[" *"\]\s*\(/
const LOADS_MODULE = /\brequire\s*\(\s*["'`](?:node:)?(?!(?:fs|fs\/promises|path|os|url|util|assert|process)["'`])|\bfrom\s*["'`](?:node:)?(?!(?:fs|fs\/promises|path|os|url|util|assert|process)["'`])|\bimport\s*["'`(]/
const evaluates = (code: string, reader: string, command: string) => {
  if (!EVAL_CALL.test(code)) return false
  if ((reader !== 'py' && reader !== 'js') || code.length > 100_000 || (reader === 'js' && LOADS_MODULE.test(code))) return true

  const { plain, uncommented } = readCode(code, reader === 'py')

  if (!EVAL_CALL.test(uncommented)) return false
  if ([EVAL_CALL, BY_NAME, PROCESS_CALL, MODULE_CALL].some(call => plain.search(call) >= 0)) return true

  const files = [...new Set(code.match(/[\w.-]+/g) ?? [])].filter(word => CODE_FILE.test(word))

  return files.length > 50 || files.some(file => command.split(file).length > code.split(file).length)
}
// python -m x runs a module, read by its own check: only where -m stands among python's options, before -c, a script or -.
// A cluster ends at -c or -m: -cimport x...m is code.
const runsModule = (args: Args) => {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ''

    if (/^-[bBdEhiIOPqsSuvVxR]*m/.test(arg)) {
      return true
    }

    if (!arg.startsWith('-') || /^(-|--|-[bBdEhiIOPqsSuvVxR]*c.*)$/.test(arg)) {
      return false
    }

    i += /^-[WX]$/.test(arg) ? 1 : 0
  }

  return false
}
// --require-hashes pins only the pip install it stands in: up to the next ) ] # ; or line end, which the install must not cross.
const CODE_INSTALLS = new RegExp(CODE_INSTALL.source, 'gi')
const isHashedPip = (code: string) => {
  const ends = [...[...code.matchAll(/[)\]#;\n]/g)].map(end => end.index), code.length]
  let at = 0

  return [...code.matchAll(CODE_INSTALLS)].every(found => {
    while ((ends[at] ?? code.length) < found.index) {
      at++
    }

    const end = ends[at] ?? code.length
    const start = at === 0 ? 0 : (ends[at - 1] ?? 0) + 1

    return found.index + found[0].length <= end && /pip/i.test(found[0]) && !/^pipx/i.test(found[0]) && code.slice(start, end).includes('--require-hashes')
  })
}
// pip.main(['install', ...]) and pip._internal's main take pip's own arguments, in a list or a string that is split: each is read as a
// pip command line, as --require-hashes may be the value of the option before it (--log).
const PIP_MAIN = /\bpip\.(main\b|_internal)|\bfrom\s+pip[\w.]*\s+import\b|(__import__|import_module)\s*\(\s*['"]pip/i
const pipMainLines = (code: string) =>
  PIP_MAIN.test(code)
    ? [...[...code.matchAll(LISTED)].map(([, , , list]) => listedLine('pip', list)), ...[...code.matchAll(QUOTED)].map(([, , line = '']) => (/^\s*(install|download|wheel)\s/.test(line) ? `pip ${line}` : ''))]
    : []
// ['pip'] + ['install', 'x'] is one list. The code is read as it is written too.
const JOINED_LISTS = /\]\s*\+\s*\[/g
const AWK = /^(.*[\\/])?[gmn]?awk(\.exe)?$/i
// awk that runs what its strings make: system(), a string or a variable read with | getline, and print piped to a shell or a variable.
const AWK_RUNS = /\bsystem\s{0,9}\(|["\w)\]]\s{0,9}\|&?\s{0,9}getline\b|\bprintf?\b[^;{}\n]{0,500}?(?<!\|)\|&?\s{0,9}(?:[A-Za-z_]|"[^"\n]{0,200}?(?<![\w.-])(?:ba|z|da|k)?sh(?![\w.-]))/
// Its output piped to a shell: awk '{print "npm i " $1}' l | sh.
const INTO_SHELL = /\|\s{0,9}(?:sudo\s{1,9})?(?:[^\s|;&"']{1,100}\/)?(?:ba|z|da|k)?sh(?=[\s;&|)]|$)/g
// print x | "cmd" runs cmd alone.
const AWK_PIPE = /(?<!\|)\|&?\s{0,9}"([^"\n]{1,500})"/g
// A string that ends in a blank takes a field or a variable after it: "npm i " $1 is read as npm i x.
const awkStrings = (code: string) => [...code.matchAll(/"([^"\n]{0,500}[ \t])"/g)].map(([, line = '']) => `"${line}x"`)
const installsInCode = (command: string): boolean => {
  // The lines read and found harmless: a script that repeats one is not judged once per repeat.
  const cleared = new Set<string>()
  // A line the parser cannot read is left to the rest of the check: a string of code need not be a command line. One that is
  // only too long is not left.
  const refuses = (line: string) => {
    if (line === '' || cleared.has(line)) {
      return false
    }

    const isRefused = /^$|too complex/.test(unreadable(line) ?? '') && refusal(line) !== undefined

    if (!isRefused) {
      cleared.add(line)
    }

    return isRefused
  }
  const awkAt = command.search(/awk\b/i)
  const isIntoShell = awkAt >= 0 && [...command.matchAll(INTO_SHELL)].some(pipe => pipe.index > awkAt)

  return [
    ...readTexts(command).flatMap(([reader, body]) => (reader === 'shell' ? [] : [[[body], false] as const])),
    ...invocations(command, PYTHON).map(args => [args, true] as const),
    ...invocations(command, OTHER_INTERPRETER).map(args => [args, false] as const),
    // awk 'BEGIN { system("npm i x") }': only awk that runs a command, not one that prints lines naming an install.
    ...invocations(command, AWK).flatMap(args => {
      const code = args.join(' ')

      return isIntoShell || AWK_RUNS.test(code) ?[[[...args, ...awkStrings(code)], false] as const] : [[[...code.matchAll(AWK_PIPE)].map(([, line = '']) => `"${line}"`), false] as const]
    }),
    ...invocations(command, RUNS_NODE).map(args => {
      const at = args.findIndex(arg => INTERPRETER.test(arg))

      return [at < 0 ? [] : args.slice(at + 1), PYTHON.test(args[at] ?? '')] as const
    }),
  ].some(([args, isPython]) => {
    const written = args.join(' ')

    return (
      !(isPython && runsModule(args)) &&
      [...new Set([written, written.replace(JOINED_LISTS, ', ')])].some(
        code =>
          (CODE_INSTALL.test(code) && !isHashedPip(code)) ||
          pipMainLines(code).some(refuses) ||
          [...code.matchAll(QUOTED)].some(([, , line = '']) => /\s/.test(line) && refuses(line.replace(/\{sys\.executable\}/g, 'python3'))) ||
          [...code.matchAll(LISTED)].some(([, , program, list]) => refuses(listedLine(program, list))),
      )
    )
  })
}

// Code that fetches and runs what it fetched, with no pipe: exec(urlopen(x).read()), fetch(x).then(r=>r.text()).then(eval),
// eval URI.open(x).read, import('https://x'). Fetching and printing, or evaluating a literal, runs.
const FETCH_CODE =
  /\b(urlopen|urlretrieve|requests["')]*\.(get|post|request|[Ss]ession)|from\s+requests\s+import|import\s+requests\s+as|http\.client|HTTPS?Connection|undici|node-fetch|httpx|urllib3|aiohttp|fetch\s*\(|URI\.open|open-uri|Net::HTTP|https?\.(get|request)\s*\(|require\s*\(\s*["'](node:)?https?2?["']|__import__\s*\(\s*["'](requests|httpx|urllib3|aiohttp)\b|axios|got\s*\(|Invoke-(WebRequest|RestMethod)|LWP|HTTP::Tiny|curl_exec|\bfile\s*\(\s*["']\w+:\/\/|file_get_contents\s*\(\s*["']\w+:\/\/|WebClient|HttpClient)/i
// LWP::Simple's get is a bare word: a fetch only in Perl that loads the module.
const LWP_FETCH = new RegExp(String.raw`${FETCH_CODE.source}|(?<![\w:>$@%])get\s*[("'$]`, 'i')
const fetchIn = (code: string) => (/\bLWP::Simple\b/.test(code) ? LWP_FETCH : FETCH_CODE)
// exec and eval by way of the object that holds them: builtins.exec, getattr(builtins, 'exec'), vars(builtins)['exec'], globalThis.eval.
const HELD_EVAL = String.raw`\b(?:__builtins__|builtins)["'\])\s]{0,6}(?:\.\s{0,3}__dict__\s{0,3})?(?:\.\s{0,3}(?:exec|eval)\b|[,[]\s{0,3}["'](?:exec|eval)["'])|\b(?:globalThis|global|window)\s{0,3}(?:\.\s{0,3}eval\b|\[\s{0,3}["']eval["'])`
const EVAL_CODE = new RegExp(String.raw`${HELD_EVAL}|${
  /(?<![.\w])(exec|eval|execfile)\b|\b(runInThisContext|runInNewContext|runInContext|compileFunction|_compile|instance_eval|class_eval)\b|(?<![\w.])Function\b|\bconstructor\s*\(|\b(?:async|function)\b[^;\n]{0,80}\}[\s)]{0,5}\.constructor\b|\bimport\s*\(|\b([Ii]nvoke-[Ee]xpression|iex)\b/.source
}`)
// import() of a URL, or of a name the code computes (import(u)), loads code from anywhere.
const REMOTE_IMPORT = /\bimport\s*\(\s*(["'`]\w+:\/\/|[^\s"'`)])/
// In a whole script, a path made on this machine loads a file of it, and another computed name counts only where the script or its
// command holds an address, a fetch, or text that hides one.
const LOCAL_IMPORT =
  /\bimport\s*\(\s*(?:(?:[\w$]+\.)?pathToFileURL\s*\(|path\.resolve\s*\(|require\.resolve\s*\(|path\.join\s*\(\s*(?:process\.cwd\s*\(|__dirname\b|import\.meta\.dirname\b)|process\.cwd\s*\(\s*\)\s*\+|new\s+URL\s*\(\s*["'\x60]\.{1,2}\/)(?![^\n]{0,300}(?:&&|\|\||\?))/g
const ADDRESS = /\b(?:https?|ftp|blob|npm|jsr):|\bdata:(?:text|application|[,;])|\\[xu]|fromCharCode|\batob\b|\bbase64\b/i
const importsRemote = (code: string, command: string) => {
  const left = code.replace(LOCAL_IMPORT, '').replace(/["'\x60]\s*\+\s*["'\x60]/g, '')

  return REMOTE_IMPORT.test(left) && (/\bimport\s*\(\s*["'\x60]\w+:\/\//.test(left) || ADDRESS.test(left) || ADDRESS.test(command) || FETCH_CODE.test(left))
}
// import x from 'https://...' in deno eval, and PHP's include of a URL, load it as they start.
const LOADS_URL = /\bimport\s{0,9}(?:[^"'\n;()]{1,200}\sfrom\s{0,9})?["']https?:\/\/|\b(?:include|require)(?:_once)?\s{0,9}\(?\s{0,9}["']\w+:\/\//
const REMOTE_RUNNER = /^(.*[\\/])?(msiexec|mshta|regsvr32)(\.exe)?$/i
// The language is JavaScript only where no other of these stands in the command: Ruby and Perl run code inside a string.
const interpreterCalls = (command: string): (readonly [args: string[], reader: string])[] => {
  const other = /(?<![\w-])(ruby|perl|php)/i.test(command) ? 'other' : 'js'

  return [
    ...invocations(command, PYTHON).map(args => [args, 'py'] as const),
    ...invocations(command, OTHER_INTERPRETER).map(args => [args, other] as const),
    ...invocations(command, RUNS_NODE).map(args => {
      const at = args.findIndex(arg => INTERPRETER.test(arg))

      return [at < 0 ? [] : args.slice(at + 1), PYTHON.test(args[at] ?? '') ? 'py' : other] as const
    }),
  ]
}
// The code an interpreter is given on the command line (-c, -e, -r, --eval, deno eval), with its value apart, after = or glued to the
// flags before it (-Ic"x", -we'x'). A script's path and its arguments are no code, and deno eval's verb is no eval in it.
const givenCode = (args: Args) => {
  const at = args.findIndex(arg => /^(-[a-zA-Z]*[ceEpr]|--eval|--print)$/.test(arg))

  return /^(eval|e)$/.test(args[0] ?? '')
    ? args.slice(1).join(' ')
    : [...args.flatMap(arg => /^(?:-[a-zA-Z0-9]*?[ceEpr]|--(?:eval|print)=)([\s\S]+)$/.exec(arg)?.[1] ?? []), ...(at >= 0 ? args.slice(at + 1) : [])].join(' ')
}
// The code it reads on stdin: a heredoc body or here-string, which the parser puts after its options or its -. With a script or -m
// that text is the script's data.
const stdinCode = (written: Args) => {
  const args = /^(deno|run)$/.test(written[0] ?? '') ? written.slice(1) : written
  const dash = args.findIndex(arg => /^(-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/.test(arg))
  const first = args.findIndex(arg => !arg.startsWith('-'))
  const isScript = args.slice(0, Math.max(dash, 0)).some((arg, i) => !arg.startsWith('-') && (CODE_FILE.test(arg) || !/^-./.test(args[i - 1] ?? '')))

  return runsModule(args) || isScript
    ? ''
    : dash >= 0
      ? args.slice(dash + 1).join(' ')
      : first >= 0 && /[\s(]/.test(args[first] ?? '') && !CODE_FILE.test(args[first] ?? '')
        ? args.slice(first).join(' ')
        : ''
}
// A call that evaluates, in a whole script: the word alone (a comment, split='eval') is none there.
const EVAL_CALL = new RegExp(String.raw`${HELD_EVAL}|${
  /(?<![.\w$])(?:exec|eval|execfile)(?:\s*[()]|\s+(?:get\b|URI\b|\$))|\b(?:runInThisContext|runInNewContext|runInContext|compileFunction|_compile|instance_eval|class_eval)\b|(?<![\w.])Function\s*\(|\.constructor\s*\(|\b(?:async|function)\b[^;\n]{0,80}\}[\s)]{0,5}\.constructor\b/.source
}`)
// A process call: os.system(x), subprocess.run(x), execSync(x), Ruby's system x. exec, run and call are one only beside their module.
const PROCESS_CALL =
  /(?<!\w)(?:system|popen|posix_spawnp?|shell_exec|passthru|proc_open|exec(?:File)?Sync|execFile|exec[lv]p?e?|spawn(?:Sync|[lv]?p?e?)|getoutput|getstatusoutput|check_output|check_call|run_path)(?:\s*\(|\s+(?=[\w$]))/gi
const MODULE_CALL = /(?<!\w)(?:run|call|exec|fork)\s*\(/g
// What a process call runs that runs other code: a shell or an interpreter, with a wrapper before it or not.
const RUNS_CODE = /^\s*(?:[^\s"']*[\\/])?(?:(?:r?ba|z|da|k|mk|a|c|tc|fi|ya)?sh|pwsh|powershell|cmd|(?:python|pypy)[\d.]*|node|perl|ruby|php|sudo|doas|env)(?:\.exe)?(?![\w.-])/i
// A list of fixed words that names a script of the project, or asks only for a version, before any word the code computes:
// ['python3', 'gen.py', v], ['node', '--version']. The script runs, whatever text it is given.
const LITERAL = String.raw`\s*[rRbBuU]{0,2}(?:"[^"\n$\\]*"|'[^'\n\\]*')\s*`
const FIXED_LIST = new RegExp(String.raw`^\s*\[${LITERAL}((?:,${LITERAL}(?=[,\]]))+)([^[\]]*)\]([^\n]*)$`)
const runsFixed = (args: string, code: string) => {
  const [, fixed = '', computed = '', options = ''] = FIXED_LIST.exec(args) ?? []
  const [first = '', ...more] = [...fixed.matchAll(ITEM)].map(([, single, double]) => single ?? double ?? '')

  return (
    !/\b(env|shell|stdin|input|executable|preexec_fn)["']?\s*[=:]/.test(options) &&
    (/^(--version|-V)$/.test(first) ? more.length === 0 && computed.trim() === '' : CODE_FILE.test(first) && !first.startsWith('-') && code.indexOf(first) === code.lastIndexOf(first))
  )
}
const FIRST_LITERAL = /^\s*\[?\s*[rRbBuU]{0,2}(?:"([^"\n$]*)"|'([^'\n]*)'|`([^`\n$]*)`)\s*(?:[,\])]|$)/
// Code as its statements, each with the same text without its comments and strings. An argument list over several lines is one.
type Part = { text: string; bare: string }
const statementsOf = (code: string, reader: string): Part[] => {
  const { bare, isSure } = (reader === 'py' || reader === 'js') && code.length <= 100_000 ? readCode(code, reader === 'py') : { bare: code, isSure: false }
  // The brackets open at a line's end: in ( and [, and Python's {, the next line goes on with it.
  const open: string[] = []
  const inBrackets = (char: string) => {
    if (char === '\n') return open.length > 0 && (reader === 'py' || open.at(-1) !== '{') ? ' ' : char

    if ('([{'.includes(char)) open.push(char)
    else open.pop()

    return char
  }
  const joinedLines = (isSure ? bare.replace(/[([{)\]}\n]/g, inBrackets) : bare).replace(/([([{,])(\s*\n\s*)/g, (_, open: string, gap: string) => open + ' '.repeat(gap.length)).replace(/\n[^\S\n]*(?=[)\].])/g, gap => ' '.repeat(gap.length))
  let at = 0

  return joinedLines.split(/[;\n]/).map(part => {
    const text = code.slice(at, at + part.length).replace(/\n/g, ' ')

    at += part.length + 1

    return { text, bare: part }
  })
}
// The file a statement writes: f.write(x), open(p, 'wb').write(x), Path('i').write_bytes(x), urlretrieve(u, p), writeFileSync(p, x).
const FILE_ARG = String.raw`\s*(?:filename\s*=\s*)?(\w+|["'][^"'\n]+["'])`
const WRITTEN = [
  /\b(\w+)\s*\.\s*write(?:_bytes|_text|lines)?\s*\(/g,
  new RegExp(String.raw`\b(?:(?:open|Path|write(?:Text)?File(?:Sync)?|createWriteStream|pipe)\s*\(|copyfileobj\s*\([^,\n]{1,200},|urlretrieve\s*\([^,\n]{1,400},)${FILE_ARG}`, 'g'),
]
const WRITES = /\bwrite(?:_bytes|_text|lines|(?:Text)?File(?:Sync)?)?\s*\(|\b(?:copyfileobj|urlretrieve|createWriteStream|pipe)\s*\(/
// Two names of one file: with open(p) as f, with p.open() as f, f = open(p), p = f.name, q = str(p).
const SAME_FILE = [
  new RegExp(String.raw`\bopen\s*\(${FILE_ARG}[^\n]{0,200}?\bas\s+(\w+)`, 'g'),
  /\b(\w+)\s*\.\s*open\s*\([^)\n]{0,200}\)\s*as\s+(\w+)/g,
  new RegExp(String.raw`^\s*(?:(?:const|let|var)\s+)?(\w+)\s*=\s*(?:[\w.]*\b(?:open|Path|createWriteStream|str|abspath|resolve)\s*\()?${FILE_ARG}(?:\s*\.\s*name)?\s*(?:$|[,)])`, 'g'),
]
// Text a source (a download, a decoder) gives, followed through assignments, callbacks, loops and the files it is written to, to a
// process call. A call whose program is written out (['git', 'tag', x]) runs that program; a shell or interpreter runs what it is
// handed. A variable's name in a string ('data.json') is not the variable. With evals, the calls are those that evaluate instead.
const runsTextFrom = (code: string, source: RegExp, reader: string, evals?: RegExp) => {
  const statements = statementsOf(code, reader)
  const names = new Set<string>()
  // Files the text was written to: the variables that hold their paths, and the names written out, each after a quote.
  const files = new Set<string>()
  const fileName = (name: string) => (/^["']/.test(name) ? `'${baseName(name.slice(1, -1))}` : name)
  const holds = ({ text, bare }: Part) => source.test(text) || (bare.match(/[\w$]+/g) ?? []).some(word => names.has(word.replace(/^\$/, '')))

  for (let pass = 0; pass < 3; pass++) {
    for (const { bare } of statements.filter(holds)) {
      for (const found of bare.matchAll(/^\s*(?:(?:const|let|var|my)\s+)?\$?(\w+)\s*=(?![=>])|\b(\w+)\s*\+=|\bas\s+(\w+)|\b(\w+)\s*\)?\s*=>|\bfor\s+(\w+)\s+in\b|\bfunction\s*\w*\s*\(\s*(\w+)|\bfrom\s+[\w.]+\s+import\s+(\w+)/g)) {
        names.add(found.slice(1).find(name => name !== undefined) ?? '')
      }
    }
  }

  for (const { text } of statements.filter(statement => WRITES.test(statement.bare) && holds(statement))) {
    for (const [, name = ''] of WRITTEN.flatMap(write => [...text.matchAll(write)])) files.add(fileName(name))
  }

  const pairs = files.size === 0 ? [] : statements.flatMap(({ text }) => SAME_FILE.flatMap(same => [...text.matchAll(same)].map(([, one = '', other = '']) => [fileName(one), fileName(other)] as const)))

  for (const [one, other] of [...pairs, ...pairs]) {
    if (files.has(one) || files.has(other)) files.add(one).add(other)
  }

  // Whether a call runs one of those files: as its program, or as the first word a shell or an interpreter is given.
  const runsFile = ({ text, bare }: Part) => {
    let next: 'program' | 'script' | '' = 'program'

    for (const { 0: word, index } of files.size === 0 ? [] : text.slice(0, 10_000).matchAll(/&&|\|\|?|;|\b[fFrRbBuU]{1,2}(?=["'])|[^\s[\](){}"'\x60,$&|;+][^\s[\](){}"'\x60,$&|;]*/g)) {
      const end = index + word.length

      if (/^(&&|\|\|?|;)$/.test(word)) next = 'program'
      else if (next === 'script' && word === '-m') next = ''
      // Not an option, a wrapper, a call around the name, or what puts it in a string: 'sh %s' % p, 'sh {}'.format(p), 'sh ' + p.
      else if (next !== '' && (text[end] !== '(' || files.has(/^\w*(?=\.)/.exec(word)?.[0] ?? '')) && !(/^[frbu]{1,2}$/i.test(word) && /["']/.test(text[end] ?? '') && !/["'\w]/.test(text[index - 1] ?? '')) && !/^(-.*|%\w?|<|\.\w*)$/.test(word) && !isWrapper(word)) {
        if (files.has(`'${baseName(word)}`) || (files.has(/^\w*/.exec(word)?.[0] ?? '') && bare.slice(index, end) === word)) return true

        next = RUNS_CODE.test(word) || /^(source|sys\.executable|process\.execPath)$/.test(word) ? 'script' : ''
      }
    }

    return false
  }
  // cmd = ['bash', path]; run(cmd)
  for (const { text, bare } of files.size === 0 ? [] : statements) {
    const [whole, name] = /^\s*(?:(?:const|let|var)\s+)?(\w+)\s*=\s*(?=\[|[a-z]{0,2}["'\x60][^"'\x60]*\s)/i.exec(text) ?? []

    if (whole !== undefined && name !== undefined && runsFile({ text: text.slice(whole.length), bare: bare.slice(whole.length) })) names.add(name)
  }

  const calls = evals ? [evals] : [PROCESS_CALL, ...(/\b(subprocess|child_process)\b/.test(code) ? [MODULE_CALL] : []), ...(reader === 'js' ? [/\bimport\s*\(/g] : [])]

  return statements.some(statement => {
    // Past 50 calls in one statement they count as handed the text if the statement holds it, so a long line stays linear.
    const found = calls.flatMap(call => [...statement.text.matchAll(call)]).sort((a, b) => a.index - b.index)

    return (found.length > 50 && holds(statement)) || found.slice(0, 50).some(call => {
      const at = call.index + call[0].length
      const args = { text: statement.text.slice(at), bare: statement.bare.slice(at) }

      if (evals) return holds(args)

      const given = args.text.replace(/\bsys\.executable\b/, "'python3'")
      const [whole, ...literals] = FIRST_LITERAL.exec(given) ?? []
      const program = literals.find(literal => literal !== undefined)

      return runsFile(args) || (program !== undefined && whole !== undefined && !/^run_path/i.test(call[0]) && (!RUNS_CODE.test(program) || runsFixed(given, code))
        ? false
        : holds(args) || // A file the code names elsewhere too: urlretrieve(u, 'x.sh'); os.system('sh x.sh').
            (args.text.match(/[\w.-]+/g) ?? []).slice(0, 50).some(word => CODE_FILE.test(word) && code.indexOf(word) !== code.lastIndexOf(word)))
    })
  })
}
// curl or wget started from the code, its output evaluated: exec(os.popen('curl x').read()). In JavaScript exec( starts a program.
const CURLED = /\b(?:popen|getoutput|check_output|run|Popen|exec(?:File)?Sync|spawnSync|execFile)\s*\(\s*\[?\s*[fFrRbB]{0,2}["'\x60](?:curl|wget)\b/
// The bracket may stand after another that closes: (0, eval)(x).
const JS_EVALS = new RegExp(String.raw`(?<![.\w$])(?:eval|Function)(?:\s*\)){0,3}\s*\(|${HELD_EVAL}`, 'g')
const UNPICKLES = /\b(?:_?c?[Pp]ickle|cloudpickle|dill|marshal)\.loads?\s*\(/g
const PY_EVALS = new RegExp(String.raw`(?<![.\w])(?:exec|eval)(?:\s*\)){0,3}\s*\(|${HELD_EVAL}|${UNPICKLES.source}`, 'g')
const evalsCurled = (code: string, reader: string) =>
  CURLED.test(code) && runsTextFrom(code, CURLED, reader, reader === 'js' ? JS_EVALS : PY_EVALS)
// A pickle runs code of its own as it is loaded. One named only in a string, as in an edit of source text, loads nothing.
const unpicklesFetched = (code: string, reader: string) =>
  reader === 'py' && code.search(UNPICKLES) >= 0 && FETCH_CODE.test(code) && readCode(code, true).plain.search(UNPICKLES) >= 0 && runsTextFrom(code, FETCH_CODE, reader, UNPICKLES)
const runsWhatItFetches = (read: string, reader: string, command: string) =>
  importsRemote(read, command) || evalsCurled(read, reader) || unpicklesFetched(read, reader) || (FETCH_CODE.test(read) && (evaluates(read, reader, command) || runsTextFrom(read, fetchIn(read), reader)))
const runsFetchedCode = (command: string) =>
  readTexts(command).some(([reader, read]) => reader !== 'shell' && runsWhatItFetches(read, reader, command)) ||
  interpreterCalls(command).some(([args, reader]) => {
    const code = givenCode(args)
    const read = stdinCode(args)

    // perl -MLWP::Simple -e 'eval get(x)': the module the code fetches with is named before it.
    const modules = args.filter(arg => /^-M/.test(arg)).map(arg => arg.slice(2)).join(' ')
    const fetches = fetchIn(modules + ' ' + code)

    // Any module named for a user agent, HTTP, LWP, Mojo or a socket fetches (-MMojo::UserAgent, -MIO::Socket::SSL).
    return (
      REMOTE_IMPORT.test(code) ||
      LOADS_URL.test(code) ||
      ((FETCH_CODE.test(modules + ' ' + code) || /UserAgent|HTTP|LWP|Mojo|Socket/i.test(modules)) && EVAL_CODE.test(code)) ||
      (fetches.test(code) && runsTextFrom(code, fetches, reader)) ||
      evalsCurled(code, reader) ||
      unpicklesFetched(code, reader) ||
      runsWhatItFetches(read, reader, command)
    )
  })

// A download handed straight to a shell or an interpreter runs code nothing pins: curl x | sh, irm x | iex, bash <(curl x),
// sh -c "$(curl x)", iex (irm x). An interpreter given a script or -m (curl x | python -m json.tool) reads no code from the pipe.
// shortcut: text-level, once the parser sees a download run.
// The parser must see one of these run first, so text that only quotes `curl x | sh` runs: a fetcher, or iex for a WebClient call.
// wget2 is Fedora's wget, gh api and gh release download print what they fetch, and python's urlopen fetches as curl does.
const FETCHER = /^(.*[\\/])?(curl|curlie|wget2?|aria2c|lynx|w3m|e?links2?|ncat|netcat|nc|socat|telnet|t?ftp|axel|openssl|bitsadmin|start-bitstransfer|certutil|iwr|irm|invoke-webrequest|invoke-restmethod|new-object|xhs?|https?|iex|invoke-expression|gh|lwp-(request|download)|(python|pypy)w?[\d.]*[td]?|py)(\.exe)?$/i
// Clients that copy a file from another host or an object store, or print a DNS answer. Kept out of FETCHER, whose calls are also read
// for a download onto a config: scp host:app/package.json . is ordinary work.
const COPIER = /^(.*[\\/])?(scp|sftp|rsync|dig|nslookup)(\.exe)?$/i
const STORE = /^(.*[\\/])?(aws|gsutil|gcloud|az|rclone)(\.exe|\.cmd)?$/i
const STORE_VERB = /^(s3|s3api|storage|cp|mv|cat|copy|copyto|copyurl)$/
// ssh prints what the far side sends. Read whole, quotes and all, as what it runs over there (ssh h "cat x | sort; ./y") runs nothing
// here: each call stands for a download when the command is read again.
const SSH = /^(.*[\\/])?ssh(\.exe)?$/i
const SSH_CALL = /(?<![\w.-])ssh(\.exe)?(?=\s)(?:[^|;&()<>\n"'\\]|\\[\s\S]|"(?:[^"\\]|\\[\s\S])*"|'[^']*')*/gi
// httpie and xh are fetchers too; http and https only as a word on their own, never the start of a URL.
// .NET's WebClient, HttpClient and WebRequest fetch as irm does.
// A git clone fetches a folder whose scripts can be run next: git clone x && sh x/install.sh.
// lynx -source, w3m -dump_source, nc, socat and openssl s_client print what a server sends, as curl does.
// Options before a verb, each with or without a value.
const OPTIONS = String.raw`(-\S+\s+([^-\s]\S*\s+)?){0,8}`
const WEB_FETCH = String.raw`(curl|curlie|wget2?|aria2c|lynx|w3m|e?links2?|ncat|netcat|nc|socat|telnet|axel|bitsadmin|start-bitstransfer|certutil|iwr|irm|invoke-webrequest|invoke-restmethod|xhs?)(\.exe)?|(https?|t?ftp)(?=\s)|openssl(\.exe)?\s+s_client|gh(\.exe)?\s+(api|(release|run)\s+download|gist\s+view|repo\s+clone)|git(\.exe)?\s+(-[cC]\s+\S+\s+)*clone|(hg|fossil)(\.exe)?\s+clone|svn(\.exe)?\s+(checkout|co|export)|lwp-(request|download)|urlopen|urlretrieve|new-object\s+(-typename\s+)?[\w.]*(webclient|httpclient)|\[[\w.]*(webclient|httpclient)\]::new|\[[\w.]*webrequest\]::create`
// Clients of an object store or another host.
const COPY_FETCH = String.raw`aws(\.exe)?\s+${OPTIONS}(s3\s+${OPTIONS}(cp|mv)|s3api\s+${OPTIONS}get-object)|gsutil(\.cmd)?\s+${OPTIONS}(cp|mv|cat)|gcloud(\.cmd)?\s+${OPTIONS}((alpha|beta)\s+)?storage\s+${OPTIONS}(cp|mv|cat)|az(\.cmd)?\s+${OPTIONS}storage\s+${OPTIONS}(\w+\s+${OPTIONS}){1,2}download|rclone(\.exe)?\s+${OPTIONS}(cat|copy|copyto|copyurl)|(scp|sftp|rsync|dig|nslookup)(\.exe)?(?=\s)`
const FETCH = String.raw`(${WEB_FETCH}|${COPY_FETCH})(?![\w-])`
const FETCHES = new RegExp(String.raw`(?<![\w-])${FETCH}`, 'i')
const WEB_FETCHES = new RegExp(String.raw`(?<![\w-])(${WEB_FETCH})(?![\w-])`, 'i')
// wsl runs its arguments, or what it reads, in Linux's shell; tclsh reads a script from the pipe.
const SHELL = String.raw`(r?ba|z|da|k|mk|pdk|ok|lok|a|c|tc|fi|ya|po|o|xon)?sh|ksh93|cmd|pwsh|powershell|iex|invoke-expression|wsl|tclsh`
// What runs the program after it, with that program's options (sudo -u root, env X=1): a pipe into env sh is a pipe into sh.
// GNU parallel with a command runs it, as xargs does. An option's value is never a wrapper's name or an X=1: those are read as what
// they are, so each word is read one way and the match is linear.
// The shared parser's wrappers that take only options before the program. xargs, parallel and sem hand it words of their own.
const PLAIN_WRAPPERS = String.raw`sudo|doas|env|command|exec|busybox|nohup|nice|time|stdbuf|setsid|ionice|unbuffer|chronic|eatmydata|fakeroot|firejail|pkexec|arch|strace|ltrace|unshare|nsenter|systemd-run|systemd-inhibit|winpty|linux32|linux64|runuser|setpriv|caffeinate|torsocks|proxychains4?|xvfb-run|dbus-run-session|catchsegv|rlwrap|gsudo|run0|builtin|valgrind`
const WRAPPER_NAMES = String.raw`${PLAIN_WRAPPERS}|g?xargs|parallel|sem`
const WRAPPER_AT_NAMES = String.raw`g?timeout|flock|taskset|chrt|numactl|prlimit`
// Those that take one word of any kind first: chroot /mnt sh, setarch x86_64 sh, gosu app sh, perf stat sh.
const WRAPPER_ONE_NAMES = 'chroot|setarch|gosu|su-exec|perf'
const NOT_WRAPPER = String.raw`(?!(${WRAPPER_NAMES}|${WRAPPER_AT_NAMES}|${WRAPPER_ONE_NAMES})(\s|$)|\w+=)`
const WRAPPER = String.raw`(${WRAPPER_NAMES})(\s+(-\S+(\s+${NOT_WRAPPER}[^-\s]\S*)?|\w+=\S*))*\s+`
// Wrappers that take a number or a path before the program: timeout 60 sh, flock /tmp/l sh, taskset 0x3 sh. Each word is one
// kind (an option and its value, an X=1, a number, a path), so the match is linear. A shell is the program, not one of them.
const NOT_SHELL = String.raw`(?!(\S*[\\/])?(${SHELL})(\.exe)?(\s|$))`
const WRAPPER_AT = String.raw`(${WRAPPER_AT_NAMES})(\s+(-\S+(\s+${NOT_WRAPPER}${NOT_SHELL}(?!\d|[^\s\\/]*[\\/])[^-\s]\S*)?|\w+=\S*|(?!\w+=)${NOT_SHELL}(\d\S*|[^-\d\s][^\s\\/]*[\\/]\S*)))*\s+`
const WRAPPER_ONE = String.raw`(${WRAPPER_ONE_NAMES})(\s+-\S+)*(\s+${NOT_WRAPPER}${NOT_SHELL}[^-\s]\S*(\s+-\S+)*)?\s+`
// at and batch queue what they read for /bin/sh; lua, osascript, Rscript - and R read their code from the pipe.
// GNU parallel and sem with no command, or with eval, run each line; irb, pry, expect, nu, wish, jshell and groovysh read code as lua
// does, and awk with -f -. A group opens it too: | (sh), | { bash; }. A shell named by a variable ($SHELL) can be any shell. deno run -, bun run - and
// uv run - read code from the pipe as python - does. Each family's options that take a value are read with it (python -W ignore -).
const CONSOLE = 'expect|nu|wish|jshell|groovysh'
// bwrap's options take one or two words each: any word but a shell's or a wrapper's name is one of them.
const BWRAP = String.raw`bwrap(\s+((?!bwrap(\s|$))${NOT_WRAPPER}${NOT_SHELL}\S+|\w+=\S*))*\s+`
// Before it, no wrapper takes the word bwrap as its option's value, so each word is still read one way.
const BEFORE_BWRAP = [WRAPPER, WRAPPER_AT, WRAPPER_ONE].map(one => one.replaceAll(NOT_WRAPPER, String.raw`(?!bwrap(\s|$))${NOT_WRAPPER}`)).join('|')
const CODE_FROM_PIPE = new RegExp(
  String.raw`^\s*([({]\s*)*(${BEFORE_BWRAP}|${BWRAP})*(\S*[\\/])?((?<shell>${SHELL}|\$\{?\w+\}?|at|batch|g?make(\s+-(?!f|-file)\S*)*\s+(-f|--file=?)\s*-|eval)|(?<su>su|runuser|(?<!\.[\\/])script)|(?<awk>[gmn]?awk)|(?<lines>parallel|sem)|(?<py>(python|pypy)w?[\d.]*[td]?|ipython[\d.]*|py|uv\s+run)|(?<js>node(js)?|deno(\s+run)?|bun(\s+run)?|tsx)|(?<perl>perl)|(?<ruby>ruby|irb|pry)|(?<php>php[\d.]*)|source|\.|lua[\d.]*|luajit|osascript|Rscript|R|julia|groovy|elixir|scala|swift|ts-node|${CONSOLE})(\.exe)?(?![\w.-])(?<rest>.*)$`,
  'is',
)
// An interpreter reads code from the pipe with no script, with -, or with stdin named as a file; a redirection changes nothing.
// A word that stands on its own is never an option's value: read both ways, each more of them doubled the time.
const STDIN_FILE = String.raw`\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0`
const readsStdin = (valued: string, also = '(?!)') =>
  new RegExp(String.raw`^(\s+((${valued})\s+(?!(${also}|${STDIN_FILE})(\s|$))[^\s>-][^\s>]*|${also}|-\S*|${STDIN_FILE}|\d*>>?\s*[^\s>]+))*[\s)};]*$`)
const READS_STDIN = {
  py: readsStdin('-W|-X|--check-hash-based-pycs'),
  js: readsStdin('-r|--require|--import|-C|--conditions|--loader|--experimental-loader|--input-type|--env-file(-if-exists)?'),
  perl: readsStdin('-I'),
  ruby: readsStdin('-I|-r|-C|-E|-F'),
  php: readsStdin('-d|-c|-z'),
  // su starts a shell that reads the pipe, unless -c names a command that is no shell. runuser -u x runs the program after it.
  su: new RegExp(
    String.raw`^(\s+(?!(-\w*c|-u|--(session-)?command|--user)(?![\w-]))\S+)*[\s)};]*$|\s(-\w*c|--(session-)?command)[\s=]+["']?([^\s"']*[\\/])?(${SHELL})["']?[\s)};]*$`,
    'i',
  ),
  // awk takes its program from the pipe with -f - alone; -F- is a field separator.
  awk: /\s(-[fE]|--file|--exec)[\s=]*["']?(-|\/dev\/stdin|\/dev\/fd\/0)(?![\w.\/-])/,
  // parallel's options that take a value, a file of lines (:::: x) and a bare {}.
  lines: readsStdin(
    String.raw`-[jPnNSaIJCdELs]|--(jobs|max-procs|max-args|max-lines|max-chars|max-replace-args|delay|timeout|retries|joblog|sshlogin|sshloginfile|slf|sshdelay|ssh|halt|halt-on-error|tmpdir|tempdir|load|noswap-limit|limit|nice|memfree|memsuspend|results|res|colsep|delimiter|arg-file|arg-sep|arg-file-sep|basefile|bf|block|block-size|compress-program|decompress-program|env|header|profile|recstart|recend|return|rpl|tagstring|termseq|transferfile|tf|trc|trim|tmpl|workdir|wd|id|semaphorename|semaphoretimeout|st|group-by|shard|bin|filter)|::::\+?`,
    String.raw`::::\+?|["']?\{\}["']?|<[^\s<>]+|<\s+[^\s>-][^\s>]*`,
  ),
  other: readsStdin('(?!)'),
}
// A shell, behind wrappers or not, with options alone: no script, and no -c, which names what it runs.
const BARE_SHELL = new RegExp(String.raw`^\s*([({]\s*)*(${WRAPPER}|${WRAPPER_AT}|${WRAPPER_ONE})*(\S*[\\/])?(${SHELL})(\.exe)?["']?(\s+-(?![a-zA-Z]*c)\S*)*[\s)};]*$`, 'i')
// su -c "bash -s" bob and script -qc sh /dev/null: the command of su's -c is such a shell. With its quotes gone (su -c bash x.sh) the
// words after it may be the command's: only a name, a - or /dev/null is su's own.
// Where a stage's output goes says nothing of what it runs: sudo -s 2>&1, su root -c sh > log. The & may have ended the stage (2>).
const withoutOutput = (stage: string) => stage.replace(/(?<=\s)\d?&?>>?&?[ \t]*[^\s;|&()<>"']*/g, ' ')
const runsShellBySu = (written: string) => {
  const rest = withoutOutput(written)
  const [, quoted, plain = ''] = /\s(?:-[a-zA-Z]*c|--(?:session-)?command)[\s=]*(?:["']([^"']*)["']|([^"'].*)$)/s.exec(rest) ?? []

  return BARE_SHELL.test(quoted ?? plain.replace(/\s+(\/dev\/null|[\w-]+)[\s)};]*$/, ''))
}
// Whether what CODE_FROM_PIPE matched runs what the pipe brings: a shell always, the others by their arguments.
const runsPiped = (groups: Record<string, string | undefined> = {}) =>
  groups['shell'] !== undefined || READS_STDIN[familyOf(groups)].test(groups['rest'] ?? '') || (groups['su'] !== undefined && runsShellBySu(groups['rest'] ?? ''))
const familyOf = (groups: Record<string, string | undefined>) => (Object.keys(READS_STDIN) as (keyof typeof READS_STDIN)[]).find(name => groups[name]) ?? 'other'
// sudo -s and sudo -i with no program start a shell, which reads the pipe (sudo -su bob too), as unshare, nsenter and chroot /mnt do.
// Each word is read one way only: with two, sudo -C 0= -C 0= ... took twice as long for each more.
const SUDO_SHELL = /^[\s({]*(?:\S*[\\/])?(?:sudo|doas)((?:\s+(?:-\S*|\w+=\S*|(?!\w+=)[^-\s](?<=\s-[a-zA-Z]*[ugUCDRTrth]\s+\S)\S*))*)[\s)};]*$/
const NO_COMMAND = new RegExp(String.raw`^[\s({]*(${WRAPPER})*(\S*[\\/])?((unshare|nsenter)(\s+-\S+(\s+\d\S*)?)*|chroot(\s+-\S+)*\s+[^-\s]\S*)[\s)};]*$`)
const startsShell = (written: string) => {
  const stage = withoutOutput(written)

  return /\s(?:-[a-zA-Z]*[si][a-zA-Z]*|--shell|--login)(?=\s|$)/.test(SUDO_SHELL.exec(stage)?.[1] ?? '') || NO_COMMAND.test(stage)
}
// Code that runs what it reads from the pipe: python3 -c "exec(sys.stdin.read())", node -e "eval(require('fs').readFileSync(0, 'utf8'))".
const evalsStdin = (rest: string) => /\b(exec|eval)\s*\(/.test(rest) && /\bstdin\b|readFileSync\s*\(\s*(0|["']\/dev\/stdin)/i.test(rest)
// The same followed through the code's own names to a shell or an eval: c=sys.stdin.read(); os.system(c), execSync(readFileSync(0)),
// perl -ne 'exec $_', ruby -e 'system STDIN.read'; and a bare shell the code starts, which reads the pipe itself: os.system('sh').
const STDIN_SOURCE = {
  py: /\bstdin\b|\bopen\s*\(\s*0|(?<![\w.])input\s*\(|\bfileinput\b/,
  js: /\bstdin\b|readFileSync\s*\(\s*(?:0|["']\/dev\/stdin)/,
  other: /<(?:STDIN)?>|\$?\bSTDIN\b|\$_(?!\w)|\bARGF\b|(?<![\w.$])gets\b|php:\/\/stdin/i,
} as const
const OTHER_RUNS = /(?<![\w$>.-])(?:system|exec|eval|instance_eval|popen|shell_exec|passthru|proc_open)\b\s*\(?|\bqx\b|\x60/g
const STARTS_SHELL = new RegExp(
  String.raw`\b(?:system|popen|run|call|Popen|check_call|check_output|getoutput|spawn(?:Sync|[lv]p?e?)?|exec(?:File)?(?:Sync)?|exec[lv]p?e?)\s*\(?\s*\[?\s*["'](?:[^\s"']*\/)?(?:${SHELL})(?:\s+-(?![a-zA-Z]*c)[\w-]*)*["'](?!\s*,\s*\[?\s*["'](?!-s|\w*sh["']\s*\]))`,
)
const GIVEN_CODE = /\s-[a-zA-Z\d]*[ceErpn][a-zA-Z\d]*\s*("(?:[^"\\]|\\[\s\S])*"|'[^']*')/g
const runsStdin = (rest: string, reader: 'py' | 'js' | 'other') =>
  [...rest.matchAll(GIVEN_CODE)].slice(0, 8).some(([, held = '']) => {
    const code = held.startsWith('"') ? held.slice(1, -1).replace(/\\(["\\$\x60])/g, '$1') : held.slice(1, -1)

    return (
      STARTS_SHELL.test(code) ||
      (STDIN_SOURCE[reader].test(code) &&
        (reader === 'other' ? runsTextFrom(code, STDIN_SOURCE.other, reader, OTHER_RUNS) : runsTextFrom(code, STDIN_SOURCE[reader], reader) || runsTextFrom(code, STDIN_SOURCE[reader], reader, reader === 'js' ? JS_EVALS : PY_EVALS)))
    )
  })
// awk that hands a line to a shell: system($1), cmd=$0; system(cmd), print | "sh", $0 | getline. system("date") runs what is written.
const AWK_SHELL = new RegExp(String.raw`\|\s*\\?"?(?:[^\s"]*\/)?(?:${SHELL})(?:\s+-(?!c)\w*)*(?=\\?"|\s*[;}])|\$\w+\s*\|&?\s*getline|${STARTS_SHELL.source}`)
const awkRuns = (code: string) => {
  const set = new Set([...code.matchAll(/(?<![\w$])([A-Za-z_]\w*)(?:\[[^\]\n]{0,100}\])?\s{0,9}=(?!=)|\bgetline\s+(\w+)/g)].map(([, name, read]) => name ?? read))

  return AWK_SHELL.test(code) || [...code.matchAll(/\bsystem\s*\(([^)\n]{0,1000})/g)].some(([, given = '']) => given.includes('$') || (given.replace(/"[^"]*"/g, '').match(/[A-Za-z_]\w*/g) ?? []).some(name => set.has(name)))
}
// A shell or interpreter on another machine or in a container that reads the pipe (ssh host, ssh host "cd x && bash", docker run -i x sh,
// kubectl exec -i x -- sh -s -- y), and cron, whose lines run later.
const NAMES_ELSEWHERE = /(?<![\w-])(?:ssh|(?:docker|podman|nerdctl)(?:-compose)?|kubectl|oc|lxc|crontab)(?![\w-])/i
const CONTAINER = /^(?:(?:docker|podman|nerdctl)(?:-compose)?|kubectl|oc|lxc)(?:\.exe)?$/i
const RUNNER_NAME = new RegExp(String.raw`^["']?(?:[^\s"']*[\\/])?(?:${SHELL}|(?:python|pypy)w?[\d.]*|node(?:js)?|deno|bun|perl|ruby|php[\d.]*|sudo|env)(?:\.exe)?["']?$`, 'i')
const SSH_VALUE = /^-[a-zA-Z\d]*[bcDEeFIiJLlmOopQRSWw]$/
const textOf = (word: string) => word.replace(/^(["'])([\s\S]*)\1$/, '$2')
const readsCode = (text: string, depth: number): boolean =>
  text.split(/&&|\|\||[;&\n]/).some(part => {
    const program = (part.split('|')[0] ?? '').replace(/^\s*(?:\w+=\S*\s+)+/, '')
    const { shell, rest = '', ...others } = CODE_FROM_PIPE.exec(program)?.groups ?? {}

    return (
      startsShell(program) ||
      // Options alone, or -s and the words it hands on; a script or -c reads its own.
      (shell !== undefined && /^(?:\s+-(?![a-zA-Z]*c)\S*)*(?:\s+-(?:[a-zA-Z]*s[a-zA-Z]*|-)\s[^\n]*)?[\s)};"']*$/.test(rest) && !/\s--\s/.test(rest.replace(/\s-[a-zA-Z]*s[a-zA-Z]*\s[^\n]*/, ''))) ||
      (shell === undefined && Object.values(others).some(group => group !== undefined) && runsPiped({ ...others, rest: rest.replace(/["']\s*$/, '') })) ||
      elsewhere(program, depth + 1)
    )
  })
const elsewhere = (stage: string, depth = 0): boolean => {
  if (depth > 3 || !NAMES_ELSEWHERE.test(stage)) {
    return false
  }

  const words = stage.replace(/^[\s({]+|[\s)};]+$/g, '').replace(/(?<=\s|["'])\d*>>?\s*[^\s"'<>|;&]+/g, ' ').match(/(?:[^\s"']|"(?:[^"\\]|\\[\s\S])*"|'[^']*'|["'])+/g) ?? []

  return programsIn(words).some(([at]) => {
    const name = baseName(words[at] ?? '')
    const after = words.slice(at + 1)

    if (/^ssh(\.exe)?$/.test(name)) {
      const host = after.findIndex((word, n) => !word.startsWith('-') && !SSH_VALUE.test(after[n - 1] ?? ''))

      // With no command the far side starts the user's shell.
      return host >= 0 && (host === after.length - 1 || readsCode(after.slice(host + 1).map(textOf).join(' '), depth))
    }

    if (name === 'crontab') {
      return after.every((word, n) => word === '-' || word === '-u' || after[n - 1] === '-u')
    }

    // The words before the command are the tool's own (options, a container's name), so each runner's name may start it.
    // shortcut: the first and last eight of them.
    // docker run --entrypoint sh image is sh, unless its -c follows.
    const entry = after.findIndex((word, n) => RUNNER_NAME.test(word.replace(/^--entrypoint=/, '')) && (word.startsWith('--entrypoint=') || after[n - 1] === '--entrypoint'))

    if (CONTAINER.test(name) && entry >= 0 && !after.slice(entry + 1).some(word => /^-[a-zA-Z]*[cer]$/.test(word))) {
      return true
    }

    const starts = CONTAINER.test(name) ? after.flatMap((word, n) => (RUNNER_NAME.test(word) ? [n] : [])) : []

    return [...new Set([...starts.slice(0, 8), ...starts.slice(-8)])].some(n => readsCode(after.slice(n).join(' '), depth))
  })
}
// PowerShell's % { iex $_ } and ForEach-Object { Invoke-Expression $_ } run each line the pipe brings.
// So does % { Add-Type $_ }.
const FOREACH_EVAL = /^\s*(%|foreach(-object)?)\s+(-process\s+)?\{[^}]*(?<![\w-])((iex|invoke-expression)(?![\w-])|(add-type|import-module|ipmo)\s[^}]*\$(_|input|psitem)(?!\w))/i
// A shell given the download: bash <(curl x), bash < <(curl x), bash <<< "$(curl x)", python3 - <<< "$(curl x)", sh -c "true; $(curl x)"
// (a substitution where a command starts, not x=$(curl x)), iex (irm x), [scriptblock]::Create($(irm x)), .InvokeScript((irm x)).
// zsh's =(curl x) is a file holding the download; php -r takes code as python -c does; the ScriptBlock type may be written in full.
const SUBSTITUTED = new RegExp(
  String.raw`(?<![\w.-])(${SHELL}|source|eval|\.|(python|pypy)w?[\d.]*[td]?|ipython[\d.]*|node(js)?|deno|bun|tsx|perl|ruby|php[\d.]*|irb|pry|[gmn]?awk|parallel|sem|${CONSOLE})(\.exe)?(\s+(-\S*|::::\+?|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0))*\s*(<{1,3}\s*)?(["']([^"'\n]*?([;&|]|\{(?=\s))\s*)?)?(<\(|(?<=\s)=\(|\$\(|\x60|\()\s*(\(\s*)*(sudo\s+)?${FETCH}|(\[([\w.]*\.)?scriptblock\]::create(\.invoke)?|\.invokescript|\.newscriptblock)\s*\(\s*(\$?\(\s*)*${FETCH}`,
  'i',
)
// The stages again, split only outside ( ) and { }: { curl x; } | sh pipes the whole group, and | (cd /tmp && sh) pipes into the group.
// shortcut: quotes are not read, so a ( in a string can hide a separator here; the plain split above still reads it.
const groupedStages = (text: string) => {
  const parts: string[] = []
  let depth = 0
  let start = 0

  for (let i = 0; i < text.length; i++) {
    const char = text[i] ?? ''

    if (char === '(' || (char === '{' && /\s/.test(text[i + 1] ?? ''))) {
      depth++
    } else if (depth > 0 && (char === ')' || (char === '}' && /[\s;]/.test(text[i - 1] ?? '')))) {
      depth--
    } else if (depth === 0 && /[;&|\n]/.test(char)) {
      const separator = text.startsWith('||', i) ? '||' : char

      parts.push(text.slice(start, i), separator)
      i += separator.length - 1
      start = i + 1
    }
  }

  return [...parts, text.slice(start)]
}
// Invoke-Expression of anything holding a download on its line, however it is decoded first:
// iex ([Text.Encoding]::UTF8.GetString((iwr x).Content)).
// Read once per line from its first iex (, so a line of many stays linear.
const EVAL_OPEN = /(?<![\w-])(iex|invoke-expression)(\s+-\S+)*\s*\(/i
// PowerShell loading the download itself as code: Import-Module (irm x), Add-Type -TypeDefinition (irm x), [Reflection.Assembly]::Load((iwr x).Content).
const LOADS_FETCH = new RegExp(String.raw`(?:(?<![\w-])(?:import-module|ipmo|new-module|add-type)\s[^\n;|()"']{0,200}\(|assembly\]::(?:unsafe)?load\w*\s*\()\s*(?:\$?\(\s*|\[[\w.]{1,60}(?:\[\])?\]\s*)*${FETCH}`, 'i')
// A string it evaluates that the download is put in: iex "& { $(irm x) } -Force", [scriptblock]::Create("& { $(irm x) }").
// The same given a variable: Add-Type -TypeDefinition $c, Import-Module $m, [Reflection.Assembly]::Load([byte[]]$b). One after -ArgumentList is data.
const LOADS_VARIABLE = /(?<![\w-])(?:import-module|ipmo|new-module|add-type)(?:\s+-(?!arg)\w+(?:\s+[^\s$;|(){}"'-][^\s;|]*)?)*[\s:]+["'(]*(\$\{?\w+)|assembly\]::(?:unsafe)?load\w*\s*\(([^;\n]{0,1000})/gi
const EVAL_STRING = /(?:(?<![\w-])(?:iex|invoke-expression)(?:\s+-\S+)*|\[(?:[\w.]*\.)?scriptblock\]::create\s*\()\s*[\\\x60]?"([^"]*)/gi
const evalsFetch = (text: string) =>
  text.split(/[;\n]/).some(segment => {
    const open = EVAL_OPEN.exec(segment)

    return open !== null && FETCHES.test(segment.slice(open.index + open[0].length))
  }) || [...text.matchAll(EVAL_STRING)].some(([, held = '']) => held.includes('$(') && FETCHES.test(held.slice(held.indexOf('$('))))
// A download saved to a file and run in the same command, before anyone reads it: curl -o i.sh x && sh i.sh, iwr x -OutFile i.ps1;
// ./i.ps1, irm x | Out-File i.ps1; ./i.ps1. The file is matched by its name: the -o, -O, --output(-document), -OutFile, > target or
// the file a later stage of the download's pipe writes (tee, Out-File, Set-Content), or the URL's last part. aria2c's is --out.
const SAVED =
  // A program's name ends where it does: scripts/run.sh is no sc. A value may be attached (curl -opackage.json, -sopackage.json, -OutFile:x); dd of= and sponge write what the pipe brings.
  /(?:^|\s)(?:--out(?:put(?:-document)?)?|-outf\w*|-filepath|-dest\w*|-path|-[a-zA-Z]*?[oO]|>>?|(?:tee(?:-object)?|out-file|set-content|add-content|new-item|ni|sc|ac|sponge)(?![\w./-])|of=)(?:\s+(?!-(?:file)?path:)-(?:[a-z]\S*|-(?=\s)))*[\s=:]*["']?([^\s"';&|<>-][^\s"';&|<>]*)|\bhttps?:\/\/[^\s"';&|<>]*\/([^\s"';&|<>/?#]+)|downloadfile\w*\s*\(\s*["'][^"']*["']\s*,\s*["']([^"']+)["']|\]::writeall\w+\s*\(\s*["']([^"']+)["']/gi
// A WebClient kept in a variable downloads by its call: $w.DownloadFile(url, 'i.ps1').
const DOWNLOADS_FILE = /\.downloadfile\w*\s*\(/i
// What a stage runs: wrappers, assignments and their options go first (sudo -E, env X=1, timeout 60, then, {).
const WRAPPER_WORD = new RegExp(
  String.raw`^(${PLAIN_WRAPPERS}|${WRAPPER_AT_NAMES}|${WRAPPER_ONE_NAMES}|su|if|elif|while|until|!|then|do|else|\{|\(|\d+[smh]?|(sig)?(kill|term|int|hup|quit)|-\S*|\w+=\S*)$`,
  'i',
)
const isWrapper = remembered(word => WRAPPER_WORD.test(word) || (/^(\/usr(\/local)?)?\/s?bin\/[^/]+$/.test(word) && WRAPPER_WORD.test(baseName(word))))
// A stage's words, for a line of thousands of stages. Shared by its callers: none may change them.
const wordsIn = remembered((stage): Args => stage.split(/[\s<>"'(){}]+/).filter(word => word !== ''))
// Options of these wrappers whose value is the next word (sudo -u bob), and the wrappers that take a word of their own first.
const WRAPPER_VALUE = new RegExp(String.raw`^(-[ugpCDRTUrthkoe]|--(user|group|prompt|chdir|signal|kill-after)|flock|su|${WRAPPER_ONE_NAMES})$`)
// Each word of a stage that can be its program, with whether it surely is: after an option that is not known, the word may be that
// option's value (strace -o log sh x) or the program (sudo -E cat x), so the word after it counts only as a shell or interpreter.
const programsIn = (words: Args) => {
  const next = (from: number) => {
    let at = from

    while (at < words.length && isWrapper(words[at] ?? '')) {
      at++
    }

    return at
  }
  const found: [at: number, isProgram: boolean][] = [[next(0), true]]

  for (let [at, isSure] = found[0] ?? [0, true]; at < words.length; ) {
    const before = words[at - 1] ?? ''
    const isValue = WRAPPER_VALUE.test(before)

    if (!isValue && !before.startsWith('-')) {
      break
    }

    at = next(at + 1)
    isSure &&= isValue
    found.push([at, isSure])
  }

  return found
}
// A shell given the file runs it whatever its options (powershell -ExecutionPolicy Bypass -File i.ps1, bash < i.sh); an interpreter
// runs a code file (python3 x.py), not its data (python3 parse.py data.json). A package installer given the file runs its scripts:
// dpkg -i x.deb, apt install ./x.deb, rpm -i x.rpm, dnf install ./x.rpm, installer -pkg x.pkg.
const SHELL_RUNNER =
  /^((r?ba|z|da|k|mk|pdk|ok|lok|a|c|tc|fi|ya|po|o|xon)?sh|ksh93|at|batch|pwsh|powershell|cmd|source|\.|&|start-process|start|saps|iex|invoke-expression|eval|msiexec|regsvr32|mshta|cscript|wscript|import-module|ipmo|add-type|\[[\w.]*assembly\]::(unsafe)?load\w*|dpkg|apt(-get)?|aptitude|gdebi|rpm|dnf|yum|zypper|installer|add-appxpackage|\$(shell|bash|0))(\.exe)?$/i
const LANGUAGE_RUNNER = /^((python|pypy)[\d.]*|py|node(js)?|deno|bun|perl|ruby|php[\d.]*|tsx|java|lua[\d.]*|luajit|Rscript|R|tclsh|osascript|julia|irb|pry|[gmn]?awk|expect|nu|wish|jshell|groovysh|ts-node(-esm)?|ipython[\d.]*|groovy|scala|elixir|wasmtime|wasmer|mocha|nodemon|pytest|streamlit)(\.exe)?$/i
const CODE_FILE = /\.(jar|war|sh|bash|zsh|ps1|psm1|bat|cmd|py|pyz|js|mjs|cjs|ts|pl|rb|php|lua|r|tcl|scpt|applescript|jl|msi|exe|vbs|deb|rpm|pkg|msix|appx|awk|exp|nu|groovy|jsh|exs?|scala|sc|kts|wasm)$/i
// Files that hold data, compressed too. One copied from a bucket or a host is not followed as a download.
const DATA_FILE =
  /\.(txt|csv|tsv|json[l5]?|ndjson|geojson|ya?ml|toml|ini|conf|cfg|env|properties|xml|sql|dump|log|md|html?|parquet|avro|orc|arrow|db|sqlite3?|crt|cer|pem|png|jpe?g|gif|webp|svg|ico|pdf|xlsx?|docx?|ipynb|tfvars)(\.(gz|bz2|xz|zst))?$/i
// /bin/sh and .venv/bin/python are sh and python; ./start and ./batch are the project's own scripts.
const runnerName = (program: string) => (/[\\/](start|batch|at)$/i.test(program) ? program : program.replace(/^.*[\\/](?=.)/, ''))
// GNU parallel and sem with no command run the lines of the file they are given: parallel -a cmds, parallel :::: cmds, parallel < cmds.
const PARALLEL = /^(?:[^\s'"]*[\\/])?(?:parallel|sem)$/i
const runsLinesOf = (stage: string) => {
  if (!/parallel|sem/i.test(stage)) {
    return false
  }

  const words = stage.trim().split(/\s+/)
  const at = words.findIndex(word => !isWrapper(word))

  return PARALLEL.test(words[at] ?? '') && READS_STDIN.lines.test(` ${words.slice(at + 1).join(' ')}`)
}
// A stage that only reads the file, piped into a shell: cat i.sh | bash.
const READER = /^(cat|type|gc|get-content)(\.exe)?$/i
// Most words hold no slash, and the engine's replace costs many times a look for one.
const baseName = (path: string) => (path.includes('/') || path.includes('\\') ? path.replace(/^.*[\\/]/, '') : path).toLowerCase()
// gh release download and gh run download save assets under their own names: a -p pattern (or every name, where none is given).
const GH = /^(.*[\\/])?gh(\.exe)?$/i
const GIT = /^(.*[\\/])?(git|hg|svn|fossil)(\.exe)?$/i
// What makes a folder: git, hg and fossil clone, svn checkout (co) and export.
const CLONE = /^(clone|checkout|co|export)$/
const CD = /^(cd|pushd|chdir|set-location|sl)$/i
const UNPACK = /^(.*[\\/])?(tar|bsdtar|unzip|7z|7za|7zz|gunzip|bunzip2|unxz|expand-archive|jar)(\.exe)?$/i
// A glob as a test of a name. More than one * or ?, or a class, is read as any name, so the test stays linear.
const globTest = (glob: string) =>
  /[[\\]/.test(glob) || (glob.match(/[*?]/g) ?? []).length > 1
    ? /^/
    : new RegExp(`^${glob.toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/[*?]/g, '.*')}$`)
// certutil -urlcache -f URL name and bitsadmin /transfer j URL name save to the word after each URL.
const savedAfterUrl = (program: string, after: string[]) =>
  /^(.*[\\/])?(certutil|start-bitstransfer|bitsadmin|lwp-download)(\.exe)?$/i.test(program) ? after.flatMap((word, n) => (/:\/\//.test(word) ? [after[n + 1] ?? ''] : [])) : []
// wget, aria2c and curl -O save under the URL's last part, whatever its scheme or with none (wget evil.example/i.sh), and wget a URL with
// no last part as index.html. wget keeps a query in the name (i.sh?a=1), and reads %69 as i.
const savedByUrl = (words: Args) => {
  const at = words.findIndex(word => /^(.*[\\/])?(wget2?|aria2c|axel|curl)(\.exe)?$/i.test(word))
  const after = at < 0 ? [] : words.slice(at + 1)

  return /curl(\.exe)?$/i.test(words[at] ?? '') && !after.some(word => /^(-[a-zA-Z]*O|--remote-name)/.test(word))
    ? []
    : after.flatMap(word => {
        const [, scheme, host = '', path = '', query = ''] = /^(\w+:\/\/)?([^-/?#\s][^/?#\s]*)([^?#\s]*)(\?[^#\s]*)?/.exec(word) ?? []
        const name = path.replace(/^.*\//, '').replace(/%([2-7][0-9a-f])/gi, (_, code: string) => String.fromCharCode(parseInt(code, 16)))

        return scheme !== undefined || /^([^@]*@)?(localhost|[\w-]+(\.[\w-]+)+)(:\d+)?$/.test(host) ? [name || 'index.html', ...(query === '' ? [] : [name + query])] : []
      })
}
// host:path, s3://b/k, or a one-letter ssh alias (e:i.sh; C:\x and C:/x are drives).
const REMOTE_FILE = /^[^\s\\/:]{2,}:|^[a-z]:(?![\\/])/i
const COPY_VERB = /^(cp|mv|cat|copy|copyto|copyurl|move|moveto|rename|get-object)$/
// The options of these tools whose value is the next word. One that is not listed leaves its value as an operand, which only denies more.
const COPY_OPTION =
  /^--(region|profile|endpoint-url|output|query|ca-bundle|color|cli-\w+-timeout|acl|sse|sse-\S+|storage-class|content-\w+|cache-control|metadata|metadata-directive|expires|exclude|include|exclude-from|include-from|files-from|filter|source-region|bucket|key|version-id|range|project|account|configuration|verbosity|format|billing-project|config|transfers|checkers|bwlimit|log-level|log-file|rsh|port|timeout|chmod|chown|partial-dir|backup-dir|temp-dir|password-file)$/
const copyOption = (tool: string) => (tool === 'scp' || tool === 'sftp' ? /^-[346ABCOpqRrsTvaf]*[bcDFiJloPSX]$/ : tool === 'rsync' ? /^-[a-zA-Z0-9]*[eTBMf]$/ : tool === 'gsutil' ? /^-[ouhi]$/ : /(?!)/)
// What a copying tool reads and writes, in order: its words past the verb, without its options and their values.
const operands = (program: string, after: Args) => {
  const tool = baseName(program).replace(/\.\w+$/, '')
  // scp, sftp and rsync take no verb: there cp can be the file's name.
  const list = COPIER.test(program) ? after : after.slice(after.findIndex(word => COPY_VERB.test(word)) + 1)

  return list.filter((word, n) => !word.startsWith('-') && !COPY_OPTION.test(list[n - 1] ?? '') && !copyOption(tool).test(list[n - 1] ?? ''))
}
// scp host:x/i.sh ., aws s3 cp s3://b/i.sh x.sh and the like save under the source's name or a name after it. A copy to another host
// (nothing on this machine after the remote name) saves nothing here. aws s3api get-object names its file, az storage takes -f or --dest.
const savedByCopy = (program: string, after: Args): string[] => {
  if (/^(.*[\\/])?az(\.cmd)?$/i.test(program)) {
    return after.includes('download')
      ? after.flatMap((word, n) => (/^(-[fdp]|--(file|dest|path))$/.test(after[n - 1] ?? '') ? [word] : (/^(?:-[fdp]=?|--(?:file|dest|path)=)(.+)$/.exec(word)?.[1] ?? [])))
      : []
  }

  if (!COPIER.test(program) && !STORE.test(program)) {
    return []
  }

  const words = operands(program, after)

  if (after.includes('get-object')) {
    return words
  }

  const from = words.filter(word => REMOTE_FILE.test(word))
  const to = words.slice(words.findIndex(word => REMOTE_FILE.test(word)) + 1).filter(word => !REMOTE_FILE.test(word))

  // sftp host:x/i.sh saves i.sh here with no second name.
  return from.length > 0 && (to.length > 0 || /sftp(\.exe)?$/i.test(program)) ? [...from.map(word => word.replace(/^[^:]*:/, '')), ...to].filter(word => !/^\.{1,2}$/.test(word)) : []
}
// The project's own script handed plain words: bash scripts/load.sh $F, sh ./restore.sh --db x back.tar.gz.
const SCRIPT_CALL = /^\s*(?:do\s+|then\s+)?(?:ba|z|da|k)?sh\s+["']?([\w./-]+\.(?:sh|bash))["']?(?:\s+["']?[\w./:=@%+,$\{\}-]+["']?)+\s*$/
// Compilers, whose output is as downloaded as the source they were given, and the tools that run a file of a fixed name in the folder.
const COMPILER = /^(gcc|g\+\+|cc|c\+\+|clang(\+\+)?|tcc|rustc|javac|kotlinc|swiftc|ghc|zig|nim|go|g?make)(-[\d.]+)?(\.exe)?$/i
const SOURCE_FILE = /\.(c|cc|cpp|cxx|rs|java|kt|swift|hs|zig|nim|go)$/i
const BUILD_FILES: readonly (readonly [RegExp, Args])[] = [
  [/^g?make(\.exe)?$/i, ['makefile', 'gnumakefile']],
  [/^rake$/i, ['rakefile', 'rakefile.rb']],
  [/^gradlew?(\.bat)?$/i, ['build.gradle', 'settings.gradle', 'build.gradle.kts', 'settings.gradle.kts']],
  [/^just(\.exe)?$/i, ['justfile', '.justfile']],
  [/^mvnw?(\.cmd)?$/i, ['pom.xml']],
  [/^ant(\.bat)?$/i, ['build.xml']],
  [/^cmake(\.exe)?$/i, ['cmakelists.txt']],
  [/^(go-)?task(\.exe)?$/i, ['taskfile.yml', 'taskfile.yaml']],
  [/^scons$/i, ['sconstruct']],
  [/^nox$/i, ['noxfile.py']],
  [/^(inv|invoke|fab)$/i, ['tasks.py', 'fabfile.py']],
  [/^vagrant(\.exe)?$/i, ['vagrantfile']],
  [/^doit$/i, ['dodo.py']],
  [/^meson$/i, ['meson.build']],
]
// Tools that run, with no file named, any file of a kind in the folder: the tool, the words after it, and the files.
const JS_CONFIG = /^(webpack|vite|vitest|jest|rollup|next|nuxt|astro|svelte|babel|postcss|tailwind|eslint|playwright|cypress)\.(config|setup)\.[cm]?[jt]s$|^setuptests\.[jt]sx?$|^\.(eslint|prettier|babel|mocha|stylelint|lintstaged)rc\.[cm]?js$|^(gulp|grunt)file\.[cm]?[jt]s$|\.(test|spec)\.[cm]?[jt]sx?$/
const PY_TEST = /^(conftest|test_.*|.*_test)\.py$/
const FOLDER_FILES: readonly (readonly [tool: RegExp, words: RegExp, file: RegExp])[] = [
  [/^(pytest|py\.test|tox)$/, /^/, PY_TEST],
  [/^((python|pypy)[\d.]*|py)$/, /(^| )-m (pytest|unittest)( |$)/, PY_TEST],
  [/^(pip[\d.]*|uv|(python|pypy)[\d.]*|py)$/, /(^| )(install|wheel) (.* )?\.[\\/]?(\[\S*)?( |$)|(^| )-m build( |$)|^build( |$)/, /^setup\.py$/],
  // Options may stand before the verb: cargo --locked build, cargo --color always build.
  [/^cargo$/, /^([+-]\S+ ([^\s+-]\S* )??)*((run|build|test|check|bench|clippy|nextest|doc|rustc|fix|package|publish|r|b|t|c)( |$)|install (.* )?--path)/, /\.rs$/],
  [/^zig$/, /^(build|run|test)( |$)/, /\.zig$/],
  [/^(npm|pnpm|yarn|bun)$/, /(^| )(run|run-script|test|t|tst|build|dev|start)( |$)/, JS_CONFIG],
  [/^(webpack|vite|vitest|jest|rollup|next|nuxt|astro|eslint|playwright|cypress|gulp|grunt|mocha)$/, /^/, JS_CONFIG],
]
// Tools that run the file they are given only after these words, and which files where the tool takes its own data too.
const RUNS_GIVEN: readonly (readonly [tool: RegExp, before: RegExp, file?: RegExp])[] = [
  [/^(swift|kotlin|dart|crontab)$/, /^(-\S+( |$))*$/],
  [/^crontab$/, /^-u \S+$/],
  [/^dart$/, /^run( -\S+)*$/],
  [/^nim$/, /^(r|e|c|cpp|js|compile)( -\S+)*$/],
  [/^dotnet$/, /^((run|script|fsi|exec)( \S+)*)?$/, /\.(cs|csx|fsx|dll)$/i],
  [/^cmake$/, /(^| )-P$/],
  [/^(gdb|lldb)$/, /(^| )(-x|-ix|-s|-S|--(command|source))$/],
  [/^(n?vim|vi|ex)$/, /(^| )-[Su]$/],
  [/^kotlinc$/, /(^| )-script$/],
  [/^ansible-playbook$/, /^/, /\.ya?ml$/i],
  [/^(code|code-insiders|codium|cursor|windsurf)$/, /(^| )--install-extension$/],
]
// A variable that has any program load the file: LD_PRELOAD=./x.so ls, NODE_OPTIONS=--require=./x.js npm test.
// Its value may hold more than the file: NODE_OPTIONS="--no-warnings -r ./x.js".
const PRELOADS = /(?<!\w)(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|NODE_OPTIONS|BASH_ENV|ENV|PYTHONSTARTUP|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS)\s{0,9}=\s{0,9}("[^"\n]{0,1000}"|'[^'\n]{0,1000}'|[^\s"']{1,1000})/g
// uv run python x.py is python x.py. Only before a program that runs a file, so uv run ruff check x.py stays as it is.
const MANAGER = /(?<=^|[\s;&|(])(?:(?:uv|poetry|pipenv|pdm|rye|hatch|bundle|pnpm|yarn|npm)\s+(?:(?:run|exec|dlx)\s+)?|(?:npx|bunx)\s+)(?:--?\S+\s+){0,6}(?=(?:(?:python|pypy|ipython)[\d.]*|tsx|ts-node|ruby|node|deno|bun|pytest|mocha|nodemon|streamlit|ba?sh|sh|webpack|vite|vitest|jest|rollup|playwright|gulp|grunt)(?:\s|$|[;&|])|[\w.\\/-]{1,300}\.py(?:\s|$|[;&|]))/g
// f=x.sh; sh $f, and for f in x.sh y.sh; do sh $f; done, with each variable the line sets to plain words written out: the value it has
// where it is used or, read again, the last one.
const PLAIN_WORD = String.raw`["']?[\w.~:\\/-]{1,200}["']?`
const LOOP_WORD = PLAIN_WORD.replace('~', '~*')
const SETS_WORD = String.raw`(?<![\w-])for\s+([A-Za-z_]\w{0,60})\s+in\s+(${LOOP_WORD}(?:[ \t]+${LOOP_WORD}){0,20})[ \t]*(?=[;\n])|(?<=^|[\s;&|])\$?([A-Za-z_]\w{0,60})\s?=\s?["']?([\w.~:\\/-]{1,200})["']?(?=[\s;&|)]|$)`
const WORDS_SET = new RegExp(SETS_WORD, 'g')
const WORDS_USED = new RegExp(String.raw`${SETS_WORD}|\$(?:\{(\w+)\}|(\w+))`, 'g')
const withWords = (text: string, isInOrder: boolean) => {
  const last = new Map([...text.matchAll(WORDS_SET)].map(([, looped, list, name, value]) => [looped ?? name ?? '', list ?? value ?? '']))
  const now = new Map(last)
  // shortcut: this much text written in, then the variables stay as they are.
  let left = 30_000

  return last.size === 0
    ? text
    : text.replace(WORDS_USED, (whole, looped?: string, list?: string, name?: string, value?: string, braced?: string, plain?: string) => {
        if (looped !== undefined || name !== undefined) {
          isInOrder && now.set(looped ?? name ?? '', list ?? value ?? '')

          return whole
        }

        const word = now.get(braced ?? plain ?? '')

        return word === undefined || (left -= word.length) < 0 ? whole : word
      })
}
// A path in a temp folder, a download told to go into one, and wget -O -, which only prints.
const TEMP_PATH = /(?<![\w.~/\\-])(?:(?:\/private)?(?:\/var)?\/tmp|\$\{?(?:TMPDIR|TEMP|TMP)\}?|\$?env:TE?MP|%TE?MP%|[a-z]:[\\/](?:temp|tmp))(?=[\\/"'\s]|$)/i
const TEMP_FOLDER = new RegExp(String.raw`\s(?:-P|--directory-prefix|--output-dir|--dir|-d)[\s=]*["']?${TEMP_PATH.source}`, 'i')
const TO_STDOUT = /\s(?:-[a-zA-Z]*O\s*|--output-document[\s=])-(?=\s|$)/
// Read as written too: the download may be a tool of that name (curl -o uv URL; ./uv run x.py).
const runsSavedDownload = (text: string) => [...new Set([text, ...[true, false].map(isInOrder => withWords(text, isInOrder).replace(MANAGER, ''))])].some(runsSaved)
const runsSaved = (text: string) => {
  // One pass over the stages with their separators: each is checked against the names saved before it, then adds its own.
  const parts = text.split(/(\|\||&&|[;&|\n])/)
  const saved = new Set<string>()
  // Those of them a copying tool saved, and every name an earlier stage holds, but a script call's.
  const copied = new Set<string>()
  const named = new Set<string>()
  const globs = new Map<string, RegExp>()
  // Folders a git clone made, and whether a cd went into one.
  const cloned = new Set<string>()
  // The same folders as /x/, matched against a path once per word: a long chain of clones stays fast.
  const clonedPaths = new Set<string>()
  // The most folder names one of them holds (x/y is 2).
  let deepest = 0
  let isInClone = false
  let isFetchChain = false
  let isWebChain = false
  let isUnpacked = false
  let isGoBuilt = false
  // Files written, not only printed: in the project (as far as the line says) and in a temp folder, which a tool reads only where the
  // line goes there or names it. With each, the number of its FOLDER_FILES entry, and #go for a .go file, which go run . builds.
  const written = new Set<string>()
  const outside = new Set<string>()
  let isInTemp = false
  const isInCode = /\s-\w*[ce]\s/.test(text)
  const write = (name: string, isOutside: boolean) => {
    const names = isOutside ? outside : written

    names.add(name)
    name.endsWith('.go') && names.add('#go')
    FOLDER_FILES.forEach(([, , file], n) => file.test(name) && names.add(`#${n}`))
  }
  // index.html is the page of a URL that names no file: start opens it in a browser, as it opens any page.
  let isPage = false
  const folder = (word: string) => word.replace(/\\/g, '/').replace(/^\.\//, '').replace(/[\\/]+$/, '').replace(/\.git$/i, '').toLowerCase()

  for (let i = 0; i < parts.length; i += 2) {
    const stage = parts[i] ?? ''

    // Thousands of blank lines stay fast.
    if (!isFetchChain && stage.trim() === '') {
      continue
    }

    // $x = [Reflection.Assembly]::LoadFrom('i.dll') runs what follows the =.
    const words = wordsIn(stage.includes('$') ? stage.replace(/^\s*\$[\w:]{1,100}\s*=(?!=)/, ' ') : stage)
    const programs = programsIn(words)
    const at = programs[0]?.[0] ?? 0
    const program = words[at] ?? ''
    const after = words.slice(at + 1)
    // A name a glob matched counts only as a path or a code file: gh release download && make runs make from the PATH.
    const isSaved = (word: string) =>
      saved.has(baseName(word)) ||
      // A loop over a glob: for f in *.sh; do sh $f; done.
      (word.includes('*') && /^[^*]{0,100}\*[^*]{0,100}$/.test(baseName(word)) && [...written].some(name => name.startsWith(baseName(word).split('*')[0] ?? '') && name.endsWith(baseName(word).split('*')[1] ?? ''))) ||
      (globs.size > 0 && (/[\\/]/.test(word) || CODE_FILE.test(word)) && [...globs.values()].some(glob => glob.test(baseName(word))))
    // A path in a cloned folder (x/install.sh, /tmp/x/install.sh), or after a cd into one, a relative path or code file (./configure).
    // The folder may sit anywhere in the path: git -C /tmp clone x && sh /tmp/x/install.sh, or sh $PWD/x/install.sh.
    const isCloned = (word: string) =>
      (path => {
        // A /dir/ in the path starts and ends at its slashes and spans at most `deepest` of them: looked up, not scanned per folder.
        const cuts = [...path.matchAll(/\//g)].map(cut => cut.index)

        return cuts.some((from, n) => cuts.slice(n + 1, n + 1 + deepest).some(to => clonedPaths.has(path.slice(from, to + 1))))
      })(`/${folder(word)}`) ||
      (isInClone && !/^([\\/~-]|[a-z]:)/i.test(word) && (/[\\/]/.test(word) || CODE_FILE.test(word)))

    // A script of the project's own that no earlier stage names reads a copied file as its data, unless its name is
    // that of code or has no ending. ${F} is split into $ and F.
    const script = SCRIPT_CALL.exec(stage)?.[1]
    const isData = script !== undefined && globs.size === 0 && !named.has(baseName(script)) ? (word: string) => copied.has(baseName(word)) && !CODE_FILE.test(word) && (/[.$]/.test(baseName(word)) || stage.includes(`\${${word}}`)) : () => false

    if (script === undefined) {
      words.forEach(word => named.add(baseName(word)))
    }

    if (saved.size > 0 || globs.size > 0 || cloned.size > 0 || isUnpacked) {
      // --install-extension=x.vsix is --install-extension x.vsix.
      const given = () => after.slice(0, 50).flatMap(word => (/^--[\w-]+=./.test(word) ? [word.slice(0, word.indexOf('=')), word.slice(word.indexOf('=') + 1)] : [word]))
      const programName = baseName(program)
      const toolName = programName.replace(/\.(exe|cmd|bat|ps1)$/, '')
      const nextProgram = () => runnerName(wordsIn(parts[i + 2] ?? '').find(word => !isWrapper(word)) ?? '')
      const isNear = outside.size > 0 && (isInTemp || TEMP_PATH.test(stage))
      const has = (name: string) => written.has(name) || (isNear && outside.has(name))
      const runs = (is: (word: string) => boolean) => {
        // Found once and only for a stage that has a runner, so a long chain of stages stays fast.
        let knownLast: number | undefined
        let knownCode: number | undefined
        const last = () => (knownLast ??= words.findLastIndex(is))
        const lastCode = () => (knownCode ??= words.findLastIndex(word => CODE_FILE.test(word) && is(word)))

        return (
          // A download may carry a wrapper's own name (curl -o strace URL; strace).
          words.slice(0, at).some(word => !/^-|=/.test(word) && is(word)) ||
          programs.some(([n, isProgram]) => {
            const name = runnerName(words[n] ?? '')

            return (isProgram && is(words[n] ?? '')) || (SHELL_RUNNER.test(name) && last() > n) || (LANGUAGE_RUNNER.test(name) && lastCode() > n)
          }) ||
          (runsLinesOf(stage) && last() > at) ||
          (parts[i + 1] === '|' && READER.test(program) && last() > at && (SHELL_RUNNER.test(nextProgram()) || LANGUAGE_RUNNER.test(nextProgram()) || /^crontab$/i.test(nextProgram()) || runsLinesOf(parts[i + 2] ?? '')))
        )
      }

      // shortcut: after an unpack, any path or code file counts, as its folder is not known (tar x && ./x/install, unzip && python x/i.py).
      // java -jar runs any file the command saved, whatever its name; make after an unpack runs the archive's Makefile.
      if (
        (runs(word => isSaved(word) && !isData(word)) && !(isPage && /^\s*(start|start-process|saps)\s+["']?(\.[\\/])?index\.html["']?\s*$/i.test(stage))) ||
        ((clonedPaths.size > 0 || isInClone) && runs(isCloned)) ||
        (isUnpacked && (runs(word => /[\\/]/.test(word) || CODE_FILE.test(word)) || /^(.*[\\/])?g?make(\.exe)?$/i.test(program))) ||
        (/^(.*[\\/])?javaw?(\.exe)?$/i.test(program) && after.some(isSaved)) ||
        // make -f x.mk and go run x.go run the file they are given.
        (/^(.*[\\/])?(g|re)?make(\.exe)?$/i.test(program) && after.some((word, n) => isSaved(/^(?:-f|--(?:make)?file=)(.+)$/.exec(word)?.[1] ?? (/^(-[a-zA-Z]*f|--(make)?file)$/.test(after[n - 1] ?? '') ? word : '')))) ||
        // go run . and go test build every file of the folder.
        (/^(.*[\\/])?go(\.exe)?$/i.test(program) && /^(run|test|generate)$/.test(after[0] ?? '') && (after.some(word => /\.go$/i.test(word)) ? after.some(word => /\.go$/i.test(word) && isSaved(word)) : has('#go'))) ||
        BUILD_FILES.some(([tool, names]) => names.some(has) && tool.test(programName)) ||
        FOLDER_FILES.some(([tool, verbs], n) => has(`#${n}`) && tool.test(toolName) && verbs.test(after.slice(0, 50).join(' '))) ||
        // shortcut: the first 50 words.
        (RUNS_GIVEN.some(([tool]) => tool.test(toolName)) &&
          given().some((word, n, all) => isSaved(word) && RUNS_GIVEN.some(([tool, before, file]) => tool.test(toolName) && before.test(all.slice(0, n).join(' ')) && (file === undefined || (file.test(word) && !/^(-i|--inventory|-e|--extra-vars)$/.test(all[n - 1] ?? '')))))) ||
        // helm plugin install p.tgz, or ./r after a git clone, runs the plugin's own hooks.
        (/^helm\d?$/.test(toolName) && /(^| )plugin (.* )?(install|add)( |$)/.test(after.slice(0, 50).join(' ')) && after.some(word => isSaved(word) || isCloned(word))) ||
        (stage.includes('=') && [...stage.matchAll(PRELOADS)].some(([, value = '']) => value.split(/[\s"'=,;:]+/).some(isSaved))) ||
        (isGoBuilt && /^\.[\\/]/.test(program)) ||
        // node -e "require('./i')" loads i.js, and python -c "import i" i.py.
        ((/^(node(js)?|bun|deno|tsx)$/.test(toolName) || (isInCode && /^(require|import|const|let|var|await)$/.test(toolName))) && after.some(word => /^\.{1,2}[\\/]/.test(word) && ['.js', '.cjs', '.mjs', '.ts'].some(end => saved.has(baseName(word) + end)))) ||
        ((/^((python|pypy)[\d.]*|py)$/.test(toolName) || (isInCode && /^(import|from)$/.test(toolName))) && [...stage.matchAll(/(?<![\w.])(?:import|from)\s+([\w., \t]{1,300})/g)].some(([, names = '']) => names.split(',').some(name => saved.has(`${name.trim().split(/[\s.]/)[0]?.toLowerCase()}.py`)))) ||
        // node i is node i.js, and python -m i is i.py.
        (/^(.*[\\/])?node(js)?(\.exe)?$/i.test(program) && ['.js', '.cjs', '.mjs'].some(end => saved.has(baseName(after.find(word => !word.startsWith('-')) ?? '') + end))) ||
        (/^(.*[\\/])?((python|pypy)[\d.]*|py)(\.exe)?$/i.test(program) && after.includes('-m') && saved.has(`${(after[after.indexOf('-m') + 1] ?? '').replace(/^.*\./, '').toLowerCase()}.py`))
      ) {
        return true
      }
    }

    // gcc x.c -o x, rustc x.rs, go build x.go, make x (from x.c): what it writes is the download still.
    if (saved.size > 0 && COMPILER.test(baseName(program))) {
      const isMake = /make/i.test(program)
      const sources = after.filter(word => (isMake ? ['.c', '.cc', '.cpp'].some(end => saved.has(baseName(word) + end)) : SOURCE_FILE.test(word) && isSaved(word)))

      if (sources.length > 0 || (written.has('#go') && /^go(\.exe)?$/i.test(baseName(program)) && /^(build|install)$/.test(after[0] ?? ''))) {
        const outputs = after.flatMap((word, n) => (/^--?o(ut(put)?)?$/.test(after[n - 1] ?? '') ? [word] : (/^-o=?(.+)$/.exec(word)?.[1] ?? [])))

        // go build names the program after its module.
        isGoBuilt ||= outputs.length === 0 && /^go(\.exe)?$/i.test(baseName(program))

        for (const name of [...outputs, ...sources.map(word => word.replace(SOURCE_FILE, '')), 'a.out']) {
          saved.add(baseName(name))
          saved.add(`${baseName(name)}.exe`)
        }
      }
    }

    // One moved, copied or read into another name is saved under that name too.
    if (saved.size > 0 && (COPIES.test(program) || (READER.test(program) && stage.includes('>'))) && after.some(isSaved)) {
      const operands = after.filter(one => !one.startsWith('-'))
      const isOutside = operands.every(word => TEMP_PATH.test(word))

      for (const word of operands) {
        saved.add(baseName(word))
        write(baseName(word), isOutside)
      }

      saved.delete('')
    }

    // An archive the download fetched (or pipes in) unpacked: curl -o x.tgz URL && tar xf x.tgz, curl URL | tar xz, and python -m
    // zipfile -e or cmake -E tar.
    const unpacks = UNPACK.test(program) || (/^(.*[\\/])?((python|pypy)[\d.]*|py|cmake)(\.exe)?$/i.test(program) && after.some(word => /^(zipfile|tarfile|tar)$/i.test(word)))
    isUnpacked ||= unpacks && (isFetchChain || after.some(isSaved))

    if (CD.test(program)) {
      isInTemp ||= TEMP_PATH.test(after[0] ?? '')
      isInClone = cloned.has(folder(after[0] ?? ''))
    }

    // fossil open r.fossil checks the clone out into the current folder.
    isInClone ||= GIT.test(program) && after[0] === 'open' && cloned.size > 0

    // The download, and every stage it is piped through, names the files it writes.
    isWebChain = (isFetchChain && isWebChain) || WEB_FETCHES.test(stage) || DOWNLOADS_FILE.test(stage)
    isFetchChain ||= FETCHES.test(stage) || DOWNLOADS_FILE.test(stage)

    if (isFetchChain) {
      const save = (name: string) => {
        if (isWebChain) {
          copied.delete(name)
        } else if (!saved.has(name)) {
          copied.add(name)
        }

        saved.add(name)
      }
      const isAway = TEMP_FOLDER.test(stage)

      for (const [, file, fromUrl, downloaded, wrote] of stage.matchAll(SAVED)) {
        const name = baseName(file ?? fromUrl ?? downloaded ?? wrote ?? '')

        if (isWebChain || !DATA_FILE.test(name)) {
          save(name)

          // The last part of a URL alone is a name on screen: curl x/conftest.py | head.
          if (fromUrl === undefined) {
            write(name, isAway || TEMP_PATH.test(file ?? downloaded ?? wrote ?? ''))
          }
        }
      }

      isPage = !saved.has('index.html')

      // The copying tool may stand behind a word that is not read as a wrapper: bash -c "scp h:i.sh x.sh; sh x.sh".
      const copier = words.findIndex(word => COPIER.test(word) || STORE.test(word))

      const copies = new Set(copier < 0 ? [] : savedByCopy(words[copier] ?? '', words.slice(copier + 1)).filter(word => !DATA_FILE.test(word)))
      const isCopiedAway = [...copies].some(word => TEMP_PATH.test(word))

      for (const word of new Set([...savedAfterUrl(program, after), ...savedByUrl(words), ...copies])) {
        save(baseName(word))

        if (!TO_STDOUT.test(stage)) {
          write(baseName(word), isAway || TEMP_PATH.test(word) || (isCopiedAway && copies.has(word)))
        }
      }

      // gh too may stand behind such a word: bash -c 'gh release download ...', if ($true) { gh ... }.
      const gh = words.findIndex((word, n) => GH.test(word) && /^(release|run)$/.test(words[n + 1] ?? '') && words[n + 2] === 'download')

      if (gh >= 0) {
        const given = words.slice(gh + 1)
        const patterns = given.flatMap((word, n) => /^--pattern=/.test(word) ? [word.slice(10)] : /^(-p|--pattern)$/.test(word) ? [given[n + 1] ?? ''] : [])
        const isNamed = given.some(word => /^(-O|--output)(=|$)/.test(word))

        // A run's artifacts unpack to files no pattern names.
        for (const glob of given[0] === 'run' || (patterns.length === 0 && !isNamed) ? ['*'] : patterns) {
          globs.set(glob, globTest(glob))
        }
      }

      // git clone url [folder], gh repo clone owner/x [folder]: each word after clone may name the folder (a value a flag takes too,
      // which only denies more).
      const git = words.findIndex((word, n) => GIT.test(word) || (GH.test(word) && words[n + 1] === 'repo'))
      const cloner = git < 0 ? [] : words.slice(git + 1)
      const clone = cloner.findIndex(word => CLONE.test(word))

      if (clone >= 0) {
        for (const word of cloner.slice(clone + 1).filter(word => !word.startsWith('-'))) {
          for (const dir of [baseName(folder(word)), folder(word)].filter(dir => dir !== '')) {
            cloned.add(dir)
            clonedPaths.add(`/${dir}/`)
            deepest = Math.max(deepest, dir.split('/').length)
          }
        }
      }

      saved.delete('')
      cloned.delete('')
    }

    isFetchChain &&= parts[i + 1] === '|'
  }

  return false
}

// Inline code that downloads to a file a later command runs: python3 -c "...open('i.py','w').write(requests.get(u).text)" && python3 i.py,
// php -r "copy('https://...', 'setup.php');" && php setup.php. Read as a curl -o of each file name the code holds.
// shortcut: a name the code builds is not read; the first 20 names count. Upgrade if one is seen.
// The same code in a heredoc, with the rest of its first line, which runs after it: python3 <<EOF && python3 i.py.
// Its word may be quoted by a \ or stand right after the program, and cat <<EOF | python3 hands the same over.
const HEREDOC_CODE =
  /(?<![\w.-])(?:(?:(?:python|pypy)w?[\d.]{0,9}|py|node|deno|bun|perl|ruby|php[\d.]{0,9}|Rscript|R)(?:[ \t][^\n;&|<]{0,200})?|(cat)[ \t]{0,9})<<-?[ \t]*(["']?)\\?([A-Za-z_]\w{0,60})\2([^\n]{0,1000})\n([\s\S]{1,20000}?)\n[ \t]*\3(?=\s|$)/g
const isFedToCode = (line: string) => {
  const { shell, rest, ...groups } = CODE_FROM_PIPE.exec(/^[^|;&\n]*\|(?!\|)([^|;&\n]*)/.exec(line)?.[1] ?? '')?.groups ?? {}

  return Object.values(groups).some(group => group !== undefined)
}
const INLINE_CODE =
  /(?<![\w.-])(?:(?:python|pypy)w?[\d.]{0,9}|py|node|deno|bun|perl|ruby|php[\d.]{0,9}|Rscript|R|julia)(?:\.exe)?\s[^"'\n;&|]{0,200}?(?:-[a-zA-Z]{0,9}[cerpE]|--(?:eval|print)|(?<=\s)eval)[\s=]{0,9}("(?:[^"\\]|\\[\s\S])*"|\$?'(?:[^'\\]|\\[\s\S])*'|'[^']*')/g
const SAVES_FILE = /\bopen\s*\(|\burlretrieve\b|\bwrite_?(?:text|bytes|file|lines)|\bfile_put_contents\b|\bcopy\s*\(|\bcreateWriteStream\b|\bgetstore\b|\bmirror\s*\(|\bdownload\b|\bwrite_disk\b|\bIO\.(?:copy_stream|binwrite|write)\b|\bFile\.(?:binwrite|write)\b/i
// PHP's copy of a URL, and R's and Julia's downloads: a fetch only here, where the file is then run.
const SAVES_URL = /\b(?:copy|fopen|mirror)\s*\(\s*\\?["']\w+:\/\/|\bgetstore\s*\(|\bdownload(?:\.file|_file)?\s*\(|\breadLines\s*\(\s*\\?["']\w+:\/\/|\bGET\s*\(/
// Options of a shell or interpreter whose value is the next word.
const RUNNER_VALUE = /^(-[oOrWXI]|--(require|import|loader|rcfile|init-file))$/
// A shell or interpreter given one of these names as its script (bash -x x.txt, . ./x.log, python3 < x.txt, cat x.txt | sh), not as data
// (python3 parse.py x.txt).
const runsAsScript = (text: string, names: ReadonlySet<string>) => {
  const parts = text.split(/(\|\||&&|[;&|\n])/)

  return parts.some((stage, i) => {
    const words = i % 2 === 1 ? [] : wordsIn(stage)

    return programsIn(words).some(([at]) => {
      const program = runnerName(words[at] ?? '')

      if (READER.test(program) && parts[i + 1] === '|') {
        const next = runnerName((parts[i + 2] ?? '').split(/[\s"'(){}]+/).find(word => word !== '' && !isWrapper(word)) ?? '')

        return (SHELL_RUNNER.test(next) || LANGUAGE_RUNNER.test(next)) && words.slice(at + 1).some(word => names.has(baseName(word)))
      }

      const after = words.slice(at + 1)
      const script = after.find((word, n) => !word.startsWith('-') && !RUNNER_VALUE.test(after[n - 1] ?? ''))

      return (SHELL_RUNNER.test(program) || LANGUAGE_RUNNER.test(program)) && script !== undefined && names.has(baseName(script))
    })
  })
}
const runsCodeSaved = (command: string) =>
  [
    ...[...command.matchAll(INLINE_CODE)].slice(0, 20).map(({ 0: whole, 1: held = '', index }) => ({
      whole,
      // $'...' writes a newline as \n.
      code: held.startsWith('$') ? held.slice(2, -1).replace(/\\[nrt]/g, '\n') : held.slice(1, -1),
      rest: command.slice(index + whole.length),
    })),
    ...(command.includes('<<') ? [...command.matchAll(HEREDOC_CODE)].slice(0, 20) : []).filter(({ 1: cat, 4: line = '' }) => cat === undefined || isFedToCode(line)).map(({ 0: whole, 4: line = '', 5: code = '', index }) => ({ whole, code, rest: `${line}\n${command.slice(index + whole.length)}` })),
  ].some(({ whole, code, rest }) => {
    // perl names its module before the code: -MLWP::Simple -e.
    if (!SAVES_FILE.test(code) || !(FETCH_CODE.test(whole) || SAVES_URL.test(code))) {
      return false
    }

    const names = [...code.matchAll(/(["'\x60])((?:(?!\1)[^\n\\]){1,300})\\?\1/g)].map(([, , name = '']) => name).filter(name => /^[\w.~$:\\/-]+$/.test(name) && !name.includes('://'))
    const files = names.filter(name => !DATA_FILE.test(name) && (/[.\\/]/.test(name) || rest.includes(`/${name}`)))

    const left = rest.toLowerCase()
    const scripts = new Set(names.slice(0, 40).map(baseName).filter(name => name !== '' && left.includes(name)))

    // A data name, or one with no ending, counts only as the script itself.
    return (
      (files.length > 0 && runsSavedDownload(`${files.slice(0, 20).map(name => `curl -o ${name} https://x/`).join('; ')}; ${rest}`)) ||
      (scripts.size > 0 && runsAsScript(rest, scripts))
    )
  })
// R and Julia code from a URL, and R's installs from a repository with no full commit: source("https://..."), install_github("o/x").
const STATS = /^(.*[\\/])?(R|Rscript|julia)(\.exe)?$/
const REMOTE_STATS =
  /\b(?:source|source_url|parse)\s*\(\s*(?:\w+\s*=\s*)?(?:(?:url|readLines)\s*\(\s*)?["']\w+:\/\/|\binstall_(?:github|gitlab|bitbucket|git|svn|url)\s*\((?![^)]{0,300}@[0-9a-f]{40}["'])|\binstall\.packages\s*\(\s*(?:pkgs\s*=\s*)?(?:c\s*\(\s*)?["']\w+:\/\/|\binclude\s*\(\s*(?:\w+\.)?download\s*\(|\bPkg\.(?:add|develop)\s*\([^);\n]{0,300}(?:\burl\s*=|["']\w+:\/\/)|\bpkg(?:str\s*\(\s*)?"\s*(?:add|dev(?:elop)?)\s[^"\n]{0,300}\w+:\/\//
// What an R install names: its first argument, or every string of pak's and renv's, whose plain names are CRAN's own.
const R_INSTALL = /\binstall_(?:github|gitlab|bitbucket)\s*\(\s*(?:repo\s*=\s*)?((?:c\s*\([^()\n]{0,1000}\)|[^,()\n]{0,300}))/g
const R_PACKAGE = /\b(?:pak|pkg_install|renv::install)\s*\(((?:[^()\n]|\([^()\n]{0,1000}\)){0,1000})/g
const strings = (text: string) => [...text.matchAll(/"([^"\n]{0,300})"|'([^'\n]{0,300})'/g)].map(([, double, single]) => double ?? single ?? '')
const COMMIT = /@[0-9a-f]{40}$/
// shortcut: 20 names, each given one plain string; a source the code builds is not read. Upgrade if one is seen.
const runsRemoteStats = (args: Args) => {
  const given = args.join(' ')
  const code = [...given.matchAll(/(?<![\w.])([A-Za-z][\w.]{0,60})\s{0,9}(?:<-|=)\s{0,9}("[^"\n]{1,300}"|'[^'\n]{1,300}')\s{0,9}(?:;|\n|$)/g)]
    .slice(0, 20)
    .reduce((text, [, name = '', value = '']) => text.replace(new RegExp(String.raw`(?<=[(,]\s{0,9})${name.replaceAll('.', '\\.')}(?=\s{0,9}[,)])`, 'g'), () => value), given)

  return (
    REMOTE_STATS.test(code) ||
    REMOTE_STATS.test(given) ||
    (args.includes('INSTALL') && args.some(arg => REMOTE_URL.test(arg))) ||
    [...code.matchAll(R_INSTALL)].some(([, first = '']) => strings(first).length === 0 || strings(first).some(repo => !COMMIT.test(repo))) ||
    [...code.matchAll(R_PACKAGE)].some(([, call = '']) => strings(call).some(name => /^[\w.-]+\/|::.*\//.test(name) && !/^local::/.test(name) && !COMMIT.test(name)))
  )
}

const runsDownload = (text: string) => {
  // A line continuation (\ or ` before a newline), a newline after a |, and |& all keep the pipe going.
  // The & of a redirection (2>&1, >&2, &> f) is no separator, nor is PowerShell's call operator after a pipe (| & pwsh -c -).
  const joinedLines = text
    .replace(/[\\`]\r?\n/g, ' ')
    .replace(/\|&/g, '|')
    .replace(/\|[ \t]*(\r?\n[ \t]*)+/g, '| ')
    .replace(/>&|&>/g, '>')
    .replace(/\|\s*&(?=\s)/g, '|')
    // curl URL | X=1 sh is curl URL | sh.
    .replace(/\|[ \t]*(?:\w+=(?:"[^"\n]{0,300}"|'[^'\n]{0,300}'|[^\s"'();&|<>])*[ \t]+){1,20}(?=[^\s=])/g, '| ')

  // Characters the receiving stages' quoted code is read over, in all: past it the line is denied unread, so the work stays linear.
  let left = 4 * joinedLines.length + 1024

  // Each stage, with the separator after it: a | that is not ||.
  return (
    SUBSTITUTED.test(joinedLines) ||
    evalsFetch(joinedLines) ||
    LOADS_FETCH.test(joinedLines) ||
    runsSavedDownload(joinedLines) ||
    // With no group that holds a separator the grouped split is the plain one (same cuts, same length), so it is read once.
    ((plain, grouped) => (grouped.length === plain.length ? [plain] : [plain, grouped]))(joinedLines.split(/(\|\||[;&|\n])/), groupedStages(joinedLines)).some(stages => {
      // The download flows on through every stage it is piped to: curl x | tee f | sh, irm x | Out-String | iex. One pass: the last
      // download in the current pipe chain, which ends at any separator but |.
      let fetched: string | undefined

      for (let i = 0; i < stages.length; i += 2) {
        const stage = stages[i] ?? ''

        if (fetched !== undefined && receives(stages, i, fetched, stage)) {
          return true
        }

        if (FETCHES.test(stage)) {
          // With no pipe, only an output substitution in the stage itself: curl x > >(bash).
          if (receives(stages, i + 2, stage, '')) {
            return true
          }

          fetched = stage
        }

        fetched = stages[i + 1] === '|' ? fetched : undefined
      }

      return false
    })
  )

  function receives(stages: string[], i: number, stage: string, piped: string) {
        // The split reads no quotes, so code with a ; in it (-c "import sys;exec(...)") runs on past its piece: the receiving stage
        // is read to its first ; & | or newline outside quotes (stages alternate with their separators). Undefined past the budget.
        const line = () => {
          let code = ''
          let quote = ''

          for (let j = i; j < stages.length; j++) {
            const part = stages[j] ?? ''

            if ((j - i) % 2 === 1 && quote === '') {
              break
            }

            for (let at = 0; at < part.length; at++) {
              const char = part[at] ?? ''

              if (quote === "'") {
                quote = char === "'" ? '' : quote
              } else if (char === '\\') {
                at++
              } else if (quote === '"') {
                quote = char === '"' ? '' : quote
              } else if (char === "'" || char === '"') {
                quote = char
              }
            }

            left -= part.length

            if (left < 0) {
              return undefined
            }

            code += part
          }

          return code
        }
        const evalsLine = (reader: 'awk' | 'py' | 'js' | 'other') => {
          const code = line()

          return code === undefined || (reader === 'awk' ? awkRuns(code) : evalsStdin(code) || runsStdin(code, reader))
        }
        const goesElsewhere = () => {
          const code = NAMES_ELSEWHERE.test(piped) ? line() : ''

          return code === undefined || elsewhere(code)
        }

        // Or into an output substitution in the stage or the one it pipes to: curl x > >(bash), curl x | tee >(sh). A group piped to
        // is read command by command.
        return (
          FETCHES.test(stage) &&
          (FOREACH_EVAL.test(piped) ||
            goesElsewhere() ||
            [...piped.split(/\|\||[;&|\n]/), ...[...`${stage} ${piped}`.matchAll(/>\(([^()]*)\)/g)].map(([, inner = '']) => inner)].some(program => {
              const next = /\S/.test(program) ? CODE_FROM_PIPE.exec(program) : null
              const { py, js, perl, ruby, php, awk, rest = '' } = next?.groups ?? {}

              return startsShell(program) || (next !== null && (runsPiped(next.groups) || ((py ?? js ?? perl ?? ruby ?? php ?? awk) !== undefined && ((awk === undefined && evalsStdin(rest)) || evalsLine(awk !== undefined ? 'awk' : py !== undefined ? 'py' : js !== undefined ? 'js' : 'other')))))
            }))
        )
  }
}

// Code that is decoded and then run (Dec 17, local-LLM malware agents): echo <base64> | base64 -d | sh, xxd -r -p <<< <hex> | bash,
// rev <<< '...' | sh, bash -c "$(echo $c | base64 -d)". Each decoding stage is read as a download, so the download-to-shell reading
// above judges where it goes; a shell's -c, eval, iex or source given a substitution that decodes is denied outright.
const DECODER = /^(.*[\\/])?(g?base64|base32|basenc|xxd|openssl|certutil|rev|tac|uudecode|gunzip|zcat|gzcat|gzip|pigz|unpigz|bunzip2|bzip2|bzcat|xz|unxz|xzcat|lzma|unlzma|lzcat|lz4|unlz4|lz4cat|zstd|unzstd|zstdcat|brotli|lzop|compress|uncompress|funzip|printf|echo|tr|jq|(python|pypy)w?[\d.]*|py|node(js)?|perl|ruby|php[\d.]*)(\.exe)?$/i
// A decoder is read by its name after any path (/usr/bin/base64 -d), with its flag in a group (-di, -dc) or cut short (--dec).
// Inline code that decodes and then runs what it decoded: exec(base64.b64decode(...)), eval(Buffer.from(x, 'base64')...),
// eval decode_base64(...), iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...))).
const DECODES_IN_CODE = /b64decode|b32decode|a85decode|decode_base64|decodebytes|Buffer\.from\([^)]{0,200}["'](base64|hex)["']|FromBase64String|\batob\s*\(|unhexlify|bytes\.fromhex|\.fromhex\(|codecs\.decode|zlib\.decompress|gzip\.decompress|\bunpack1?\s*\(\s*["']m|\bpack\s*\(?\s*["']H\*?["']|base64_decode|decode64|hex2bin|str_rot13|gzinflate|gzuncompress|@base(?:64|32)d|\w\.decompress|(?:gunzip|inflate|inflateRaw|unzip|brotliDecompress)Sync|rot_?13|\[::-1\]|\.reverse\(\)\s*\.join|\bchr\s*\([^()\n]{0,40}\)\s*for\b|\bmap\s*\(\s*chr\b|(?:exec|eval)\s*\(\s*[bru]{0,2}["'](?:[^"'\n]{0,400}?\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{3})){2}|fromCharCode|\[char\]\s*\d|-join\s*\(?\s*\[char/i
const EVALS_IN_CODE = /(?<![\w.])(exec|eval|execfile|compile|Function|iex|Invoke-Expression|instance_eval|runInThisContext)\s*\(|\b(iex|Invoke-Expression)\b|\[scriptblock\]::create|NewScriptBlock|\beval\s+["'$]|(?<![\w.-])(eval|exec|system)\s+[\w.:]+\s*\(|new\s+Function|vm\.run|runIn(New|This)?Context|\.InvokeScript|\bsubprocess\.|\bchild_process\b|(?<!\w)(system|popen|shell_exec|passthru|proc_open|execSync|spawnSync|exec[lv]p?e?|spawn[lv]?p?e?|posix_spawnp?)\s*\(|Assembly\]::Load|(?<![\w.-])((r?ba|z|da|k|mk|a|c|tc|fi|ya)?sh|pwsh|powershell|cmd)(\.exe)?\s+(-\S+\s+){0,8}?(-\w*c\s*["']?\s*(\$\(|\x60)|<<<|<\()/i
// A group of short options that holds the flag is read in one pass: a lookahead for its letter, then the group.
const DECODER_STAGE =
  /(?<![\w.-])(?:(?:g?base64|base32|basenc)(?:\.exe)?(?=\s)[^|;&\n>]{0,400}?\s(?:-(?=[a-zA-Z0-9]*?[dD])[a-zA-Z0-9]+|--d(?:e(?:c(?:o(?:de?)?)?)?)?)(?![\w-])[^|;&\n<>]{0,400}|xxd\s+[^|;&\n<>]{0,400}?-r[^|;&\n<>]{0,400}|openssl\s+[\w-]+[^|;&\n<>]{0,400}?\s-d\b[^|;&\n<>]{0,400}|certutil(?:\.exe)?\s+[^|;&\n<>]{0,400}?-decode\w*[^|;&\n<>]{0,400}|(?:rev|tac|uudecode|gunzip|zcat|gzcat|bunzip2|bzcat|xzcat|unxz|lzcat|unlzma|lz4cat|unlz4|zstdcat|unzstd|unpigz|uncompress|funzip)(?:\.exe)?(?=[\s|;&)]|$)[^|;&\n<>]{0,400}|(?:gzip|pigz|bzip2|xz|lzma|lz4|zstd|brotli|lzop|compress)(?=\s)[^|;&\n>]{0,400}?\s(?:-(?=[a-zA-Z0-9]*?d)[a-zA-Z0-9]+|--d[a-z]*|--un?c[a-z]*)(?![\w-])[^|;&\n<>]{0,400}|tr\s+["']?\[?[a-z]-[a-z][^|;&\n<>]{0,400}|(?:printf|echo(?:\s+-[neE]+){0,4}?\s+-[neE]*e[neE]*|echo(?=\s[^|;&\n<>]{0,400}?\$'))\s+[^|;&\n<>]{0,400}?\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{3})[^|;&\n<>]{0,400}|(?:python|pypy|py)[\w.]{0,8}(?:\.exe)?\s+-m\s+base64\s+[^|;&\n<>]{0,400}?-d\b[^|;&\n<>]{0,400})/i
// A shell, eval or interpreter that takes code from a substitution, a here-string or a pipe on the same line. Each part is bounded and
// the two are tested per line, not as one pattern, so a 64 KB line stays linear.
const OPENS_CODE =
  /(?<![\w.-])(eval|source|iex|invoke-expression)(?![\w-])|(?<![\w.-])((r?ba|z|da|k|mk|a|c|tc|fi|ya)?sh|pwsh|powershell|cmd|(python|pypy)w?[\d.]{0,8}|node|perl|ruby|php)(\.exe)?\s[^\n]{0,400}?(<\(|<<<|\$\(|\x60)/i
// Inline code that prints what it decoded into a shell, or an interpreter that reads the pipe: python3 -c "print(base64.b64decode(x).decode())" | sh.
// Each stage after a | is read as the download rule reads one (sudo, env, a path, python3 -), so the two agree.
const pipesToCode = (line: string) =>
  line
    .split(/(?<!\|)\|(?!\|)/)
    .slice(1)
    .some(stage => {
      const program = stage.replace(/^&/, '').split(/\|\||[;&]/)[0] ?? ''
      const next = CODE_FROM_PIPE.exec(program)

      return startsShell(program) || (next !== null && runsPiped(next.groups))
    })
// A substitution that decodes, standing where a command starts: what it prints is the command. $(echo ... | base64 -d), or in backticks,
// after a keyword or a wrapper (if, then, do, !, time, sudo, env), after X=1, or in quotes. x=$(...), x=($(...)) and echo $(...) still run.
const AT_COMMAND = String.raw`(?:^|[;&|{]|(?<!=)\(|(?<![\w.-])(?:then|do|else|elif|if|while|until|time|sudo|doas|env|command|exec|nohup|nice)\s|(?<![^\s;&|({])!\s)\s*(?:\w+=\S{0,200}\s+){0,8}["']?`
const COMMAND_SUBSTITUTION = new RegExp(String.raw`${AT_COMMAND}\$\(`, 'g')
const BEFORE_COMMAND = new RegExp(`${AT_COMMAND}$`)
// A decoder and its flag, or a shell and the substitution it is given, with any text between them: DECODER_STAGE and OPENS_CODE read 400
// characters and mostly no here-string (base64 <<< '...' -d). The text between goes, from the first name in a statement to its flag.
const GAPS: readonly (readonly [RegExp, RegExp])[] = [
  [/(?<![\w.-])(?:g?base64|base32|basenc|gzip|pigz|bzip2|xz|lzma|lz4|zstd|brotli|lzop|compress)(?:\.exe)?(?=\s)/i, /\s(?:-(?=[a-zA-Z0-9]*?[dD])[a-zA-Z0-9]+|--d[a-z]*|--un?c[a-z]*)(?![\w-])/],
  [/(?<![\w.-])xxd(?=\s)/i, /\s-(?=[a-z]*?r)[a-z]+(?![\w-])/],
  [/(?<![\w.-])openssl\s+[\w-]+/i, /\s-d\b/],
  [/(?<![\w.-])certutil(?:\.exe)?(?=\s)/i, /\s-decode/i],
  [/(?<![\w.-])(?:python|pypy|py)[\w.]{0,8}(?:\.exe)?\s+-m\s+base64/i, /\s-d\b/],
  [/(?<![\w.-])(?:(?:r?ba|z|da|k|mk|a|c|tc|fi|ya)?sh|pwsh|powershell|cmd|(?:python|pypy)w?[\d.]{0,8}|node|perl|ruby|php)(?:\.exe)?(?=\s)/i, /\s(?:<\(|<<<|["']?(?:\$\(|\x60))/],
]
const withoutGaps = (text: string) =>
  text.replace(/[^|;&\n]+/g, part =>
    GAPS.reduce((read, [name, flag], n) => {
      const found = name.exec(read)
      const rest = found === null ? '' : read.slice(found.index + found[0].length)
      const at = found === null ? -1 : rest.search(flag)

      return found !== null && (at > 300 || (n < 5 && at > 0 && rest.slice(0, at).includes('<<<'))) ? read.slice(0, found.index) + found[0] + rest.slice(at) : read
    }, part),
  )
const decodes = (body: string) => DECODER_STAGE.test(body) || DECODES_IN_CODE.test(body)
// The text of a $( ) to its closing bracket; a bracket in quotes or after a \ is not one.
const toClose = (text: string) => {
  let depth = 0
  let quote = ''

  for (let i = 0; i < text.length; i++) {
    const char = text[i] ?? ''

    if (quote !== '') {
      quote = char === quote ? '' : quote
    } else if (char === '\\') {
      i++
    } else if (char === "'" || char === '"') {
      quote = char
    } else if (char === '(') {
      depth++
    } else if (char === ')' && --depth === 0) {
      return text.slice(0, i)
    }
  }

  return text
}
// A case pattern's ) closes nothing: with a case in it, the rest of the line is read.
const substitution = (open: string) => (body => (/(?<![\w-])case\s/.test(body) ? open : body))(toClose(open))
// Each $( ) is read to its closing bracket; past 8 on a line the rest of the line is read once, so a long line stays linear.
const substitutionDecodes = (line: string) => {
  const opens = [...line.matchAll(COMMAND_SUBSTITUTION)].map(open => line.slice(open.index + open[0].length - 2))
  const ticks = line.split('\x60')

  return (
    (opens.length > 8 ? decodes(opens[0] ?? '') : opens.some(open => decodes(substitution(open)))) ||
    ticks.some((inner, i) => i % 2 === 1 && BEFORE_COMMAND.test(ticks[i - 1] ?? '') && decodes(inner))
  )
}
// The decoded text kept in a variable and then run: x=$(echo ... | base64 -d); $x, or bash -c "$x", eval "$x", echo "$x" | sh.
// A variable that is only printed or passed on (TOKEN=$(... | base64 -d); curl -H "Authorization: $TOKEN") still runs.
const ASSIGNED = /(?<![\w$])([A-Za-z_]\w*)\+?=\(?["']?(\$\(|\x60)/g
const FIRST_VARIABLE = String.raw`${AT_COMMAND}\$\{?(?<first>\w+)`
const HANDED_VARIABLE = String.raw`(?<![\w.-])(?:eval\s+|(?:${SHELL})(?:\.exe)?\s+(?:[-/]\S+\s+){0,8}?(?:<<<\s*)?)["']?\$\{?(?<handed>\w+)|\$\{?(?<piped>\w+)\}?(?:\.\w+)?["']?\s*\|\s*(?:sudo\s+)?(?:[^\s|]{0,200}[\\/])?(?:${SHELL})(?![\w.-])`
const RUNS_VARIABLE = new RegExp(`${FIRST_VARIABLE}|${HANDED_VARIABLE}`, 'gim')
const assignedFrom = (text: string, isSource: (body: string) => boolean) => {
  // Characters read over in all: past it every later assignment counts as one if anything in the text is a source, so the work stays linear.
  let left = 4 * text.length + 1024
  let isAnySource: boolean | undefined

  return new Set(
    [...text.matchAll(ASSIGNED)]
      .filter(({ 0: whole, 2: open = '', index }) => {
        if (left < 0) {
          return (isAnySource ??= isSource(text))
        }

        const from = text.slice(index + whole.length - open.length)
        const body = open === '$(' ? substitution(from) : (from.split('\x60', 2)[1] ?? '')

        left -= body.length

        return isSource(body)
      })
      .map(([, name = '']) => name),
  )
}
// x=$(curl URL); echo "$x" > a.sh; sh a.sh: a statement that writes the variable to a file is read as the download saved there. A file is
// written by >, tee, sponge, dd of=, a copy of /dev/stdin, or a descriptor exec opened (exec 3> a.sh; echo "$x" >&3).
const WRITTEN_TO = /(?:(?<![<>])>{1,2}\|?(?!&)|(?<![\w./-])(?:tee|sponge)\s(?:\s{0,9}-\S{1,20}\s){0,3}|\sof=|\/dev\/(?:stdin|fd\/0)(?=\s))\s{0,9}["']?([^\s"'<>;&|()]{1,300})/g
const KEPT_HEREDOC = /^([^\n]*<<-?[ \t]*(\w+)[^\n]*)\n([\s\S]*?)\n[ \t]*\2[ \t]*$/gm
const EXEC_OPENS = /^\s*exec\s+(?=\d*[<>]|\{\w+\}[<>])/
const OPENS_FILE = /(?:(\d+)|\{(\w+)\})?(?:<>|>{1,2}\|?)\s*["']?([^\s"'<>;&|()]{1,300})/g
// printf -v x %s "$(curl URL)" and : ${x:=$(curl URL)}, and read, mapfile and readarray given one by < <( ) or <<<.
const KEPT_BY = /\bprintf\s+-v\s*["']?(\w+)|\$\{(\w+):?=/g
const READ_BY = /(?:^|[\s|({])(?:read|mapfile|readarray)(?=\s|$)([^<\n]*)<(.*)$/
const keptNames = (command: string) => {
  const names = assignedFrom(command, body => FETCHES.test(body))

  for (const statement of command.split(/;|&&|\|\||\n/)) {
    if (FETCHES.test(statement)) {
      const [, words, from = ''] = READ_BY.exec(statement) ?? []
      const read = words === undefined || !FETCHES.test(from) ? undefined : words.split(/\s+/).filter(word => /^[A-Za-z_]\w*$/.test(word))

      for (const name of [...[...statement.matchAll(KEPT_BY)].map(([, printed, set]) => printed ?? set ?? ''), ...(read?.length === 0 ? ['REPLY', 'MAPFILE'] : (read ?? []))]) {
        names.add(name)
      }
    }
  }

  return names
}
const holdsOne = (names: ReadonlySet<string>, text: string) => names.size > 0 && [...text.matchAll(/\$\{?(\w+)/g)].some(([, name = '']) => names.has(name))
const runsKeptDownload = (command: string) => {
  const names = keptNames(command)

  // A value that holds the variable keeps the download too: y=${x#a}, y="#!/bin/sh $x".
  for (const [, name = '', value = ''] of command.matchAll(/(?<![\w$-])(\w+)\+?=(\$\([^()\n]*\)|"[^"\n]*"|'[^'\n]*'|[^\s;&|"']+)/g)) {
    if (holdsOne(names, value)) {
      names.add(name)
    }
  }

  const holds = (text: string) => holdsOne(names, text)
  // Files exec opened, by number or name; 1 is what every later command prints to.
  const opened = new Map<string, string>()
  const savesTo = (statement: string) =>
    [...[...statement.matchAll(WRITTEN_TO)].map(([, file = '']) => file), ...[...statement.matchAll(/>&\s*\$?\{?(\w+)/g)].map(([, name = '']) => opened.get(name) ?? ''), opened.get('1') ?? '']
      .filter(file => file !== '' && !file.startsWith('/dev/'))
      .map(file => ` curl -o ${file} https://x/ `)
      .join(';')
  // A heredoc whose text runs the variable, or a download of its own: $x, set -e; $x, $(curl URL).
  const runsKept = (body: string) =>
    [...body.matchAll(RUNS_VARIABLE)].some(({ groups: { first, handed, piped } = {} }) => names.has(first ?? handed ?? piped ?? '')) || [...body.matchAll(RUNS_PRINTED)].some(([, printed = '']) => FETCHES.test(printed))

  if (names.size === 0 && !/<</.test(command)) {
    return false
  }

  const read = command
    .replace(/[\\]\r?\n/g, ' ')
    .replace(KEPT_HEREDOC, (whole: string, opener: string, _tag: string, body: string) => (runsKept(body) ? savesTo(opener) || whole : whole))
    .split(/(;|&&|\|\||\n)/)
    .map(statement => {
      for (const [, number, name, file = ''] of EXEC_OPENS.test(statement) ? statement.matchAll(OPENS_FILE) : []) {
        opened.set(number ?? name ?? '1', file)
      }

      return holds(statement) && !ASSIGNS.test(statement) ? savesTo(statement) || statement : statement
    })
    .join('')

  return read !== command && allViews(read).some(runsSavedDownload)
}
const RUNS_PRINTED = new RegExp(String.raw`${AT_COMMAND}(?:\$\(|\x60)([^\n]{0,300})`, 'gm')
const ASSIGNS = /^\s*(?:export\s+|local\s+)?\w+=\S*$/
const runsDecodedVariable = (text: string) => {
  const names = assignedFrom(text, decodes)

  return names.size > 0 && [...text.matchAll(RUNS_VARIABLE)].some(({ groups: { first, handed, piped } = {} }) => names.has(first ?? handed ?? piped ?? ''))
}
// A download kept the same way, or read line by line: x=$(curl URL); eval "$x", $x = irm URL; iex $x, for l in $(curl URL); do eval "$l"; done,
// curl URL | while read l; do eval "$l"; done, and while read l; do eval "$l"; done < <(curl URL).
// A variable by any scope it is written with ($global:x), the names a cmdlet keeps its output in, and one variable copied whole to another.
const KEEPS_OUTPUT = /(?:\s-(?:outvariable|ov|variable)|(?<![\w-])(?:set-variable|sv|new-variable|nv)(?:\s+-(?:name|scope\s+\w+))*)[\s:]+["']?\+?(\w+)/gi
const COPIED = /(?<![\w$-])(\w+)\+?=["']?(?:\$(?:(\w+)|\{(\w+)[^{}\s]{0,100}\})["']?(?=\s|$|\))|(?:\$\(|\x60)\s*(?:echo|printf)\s([^)\x60]*))/g
// A command line in quotes, given to eval, trap, watch, or the -c of a shell, su, flock or script; and code given to an interpreter's -c or -e.
const COMMAND_TEXT = new RegExp(String.raw`(?<![\w.-])(?:(?:eval|trap|watch)(?:\s+--)?|(?:${SHELL}|su|runuser|flock|script)(?:\.exe)?\s[^"'\n;&|]{0,200}?-[a-z]*c)\s*(?:"(?<double>[^"]*)"|'(?<single>[^']*)')`, 'gi')
const CODE_TEXT = /(?<![\w.-])(?:(?:python|pypy)w?[\d.]*|py|node|deno|bun|perl|ruby|php)(?:\.exe)?\s[^"'\n;&|]{0,200}?-[a-z]*[cer]\s*["']?\s*\$\{?(\w+)/gi
// bash <(printf %s "$x"), source <(echo "$x"), eval "$(echo "$x")".
const PRINTED_FILE = new RegExp(String.raw`(?<![\w.-])(?:(?:${SHELL}|source|\.)(?:\s+-\S+)*\s+<\(|eval\s+["']?\$\()\s*(?:echo|printf)\s(?<printed>[^)\n]*)`, 'gi')
const SCRIPT_BLOCK = /(?:\[(?:[\w.]*\.)?scriptblock\]::create|\.invokescript|\.newscriptblock)\s*\(/i
// What follows a variable that is compared, as in [[ a && "$x" != b ]] and (( $x == 1 || $x == 2 )): it is no command there.
const COMPARED = /^[^\s;&|()]*[ \t]+(?:[=!]=|=~?|[<>]=|[<>](?=[ \t]\d)|-(?:eq|ne|[lg][te]))[ \t]/
// Arithmetic and a [[ ]] test, closed on their own line, which run nothing: blanked where a variable is sought at a command's start. Only
// plain names, numbers and operators stand inside: no parenthesis, other bracket, backslash or separator, and no quote but a whole word's.
// A bare (( and [[ count only where a command may start: PowerShell's & (( $x )) runs $x, and echo \; [[ && $x ]] does.
const TEST_WORD = String.raw`[\w \t:?!=<>+*/%.,^~@-]|&&|\|\||\$\w|\$\{\w+\}|"\$\{?\w+\}?"|""`
const AT_STATEMENT = String.raw`(?:^|(?<!\\)(?:[;\n]|&&|\|\|))[ \t]*(?:(?:if|elif|while|until|then|do|else|!)[ \t]+)*`
const ARITHMETIC = new RegExp(String.raw`((?<!&[ \t]*)\$|${AT_STATEMENT})\(\((?:${TEST_WORD})*\)\)`, 'g')
const DOUBLE_TEST = new RegExp(String.raw`(${AT_STATEMENT})\[\[[ \t](?:${TEST_WORD})*(?<=[ \t])\]\](?![^\s;&|)])`, 'g')
const withoutTests = (text: string) => text.replace(ARITHMETIC, '$1((1))').replace(DOUBLE_TEST, '$1[[ 1 ]]')
const runsFetchedVariable = (command: string) => {
  // PowerShell reads a name in any case.
  const text = command
    .replace(/[\\\x60]\r?\n/g, ' ')
    .replace(/\$(\{?)(?:global|script|local|private|using|variable):(?=\w)/gi, '$$$1')
    .replace(/\[[\w.]+\][ \t]*(?=\$\w+\s*=)/g, '')
  const isFetch = (body: string) => FETCHES.test(body)
  const names = new Set([...keptNames(text)].map(name => name.toLowerCase()))
  const handed = new Set(names)
  const isKept = (name: string | undefined) => name !== undefined && (names.has(name.toLowerCase()) || handed.has(name.toLowerCase()))
  const holds = (part: string) => [...part.matchAll(/\$\{?(\w+)/g)].some(([, name]) => isKept(name))
  const statements = text.split(/;|&&|\|\||\n/)
  const isFedLoop = statements.some(statement => /^\s*done\s*</.test(statement) && (isFetch(statement) || holds(statement)))

  for (const statement of statements) {
    const [, looped, from = ''] = /(?<![\w-])for\s+(\w+)\s+in\s+["']?((?:\$\(|\x60).*)/.exec(statement) ?? []
    // PowerShell's own variable alone is printed, not run: it counts only handed to iex or a shell.
    const [, kept, value = ''] = /^\s*\$(\w+)\s*=(.*)$/.exec(statement) ?? []
    const read = /(?:^|[\s|({])read(?=\s|$)([^<]*)/.exec(statement)

    if (looped !== undefined && isFetch(from)) {
      names.add(looped.toLowerCase())
    }

    if (kept !== undefined && (isFetch(value) || holds(value))) {
      handed.add(kept.toLowerCase())
    }

    if (isFetch(statement)) {
      for (const [, name = ''] of statement.matchAll(KEEPS_OUTPUT)) {
        handed.add(name.toLowerCase())
      }
    }

    for (const [, name = '', copied, braced, printed = ''] of statement.matchAll(COPIED)) {
      if (isKept(copied ?? braced) || holds(printed)) {
        names.add(name.toLowerCase())
      }
    }

    if (read !== null && (isFedLoop || isFetch(statement.slice(0, read.index)) || isFetch(statement.slice(read.index + read[0].length)))) {
      const words = (read[1] ?? '').split(/\s+/).filter(word => /^\w+$/.test(word))

      for (const word of words.length === 0 ? ['REPLY'] : words) {
        names.add(word.toLowerCase())
      }
    }
  }

  // A line of a heredoc, or text in quotes (sed "s|x|$v|"), can hold the variable where a command would start and run nothing.
  const outsideQuotes = (part: string) => part.replace(/"[^"]*"|'[^']*'/g, quoted => (/^"\$\{?\w+\}?"$/.test(quoted) ? quoted : '""'))
  // y=$(echo $x | cut -d. -f1) is no X=1 before a program $x: there $x is echo's argument.
  const isArgument = (whole: string) => /=["']?(?:\$\(|\x60)\s*(?!\w+=|(?:sudo|doas|env|command|exec|nohup|nice|time)\s)[^\s)\x60][^)\x60]*$/.test(whole)
  const runsFirst = (part: string, is: (name: string) => boolean) =>
    [...part.matchAll(new RegExp(FIRST_VARIABLE, 'gim'))].some(
      ({ 0: whole, index, groups: { first = '' } = {} }) => is(first.toLowerCase()) && !isArgument(whole) && !COMPARED.test(part.slice(index + whole.length, index + whole.length + 300)),
    )

  if (handed.size === 0 && names.size === 0) {
    return false
  }

  return (
    [...text.matchAll(new RegExp(HANDED_VARIABLE, 'gim'))].some(
      ({ 0: whole, index, groups: { handed: given, piped } = {} }) =>
        isKept(given ?? piped) &&
        // echo "$x" | bash scripts/parse.sh: the script reads it as data.
        !(piped !== undefined && /(?:ba|z|da|k)?sh$/i.test(whole) && /^\s+[^\s;&|<>$-][^\s;&|<>$]*\.(?:sh|bash)(?=\s*(?:$|[;&|)]))/.test(text.slice(index + whole.length, index + whole.length + 300))),
    ) ||
    runsFirst(/<<(?!<)/.test(text) ? '' : withoutTests(outsideQuotes(text)), name => names.has(name)) ||
    [...text.matchAll(COMMAND_TEXT)].some(({ groups: { double, single = '' } = {} }) => runsFirst(double ?? single, isKept)) ||
    [...text.matchAll(CODE_TEXT)].some(([, name]) => isKept(name)) ||
    [...text.matchAll(PRINTED_FILE)].some(({ groups: { printed = '' } = {} }) => holds(printed)) ||
    // bash <<EOF with the variable where a command starts in its text.
    readTexts(text).some(([reader, body]) => reader === 'shell' && runsFirst(outsideQuotes(body), isKept)) ||
    statements.some(statement => {
      const block = SCRIPT_BLOCK.exec(statement)
      const open = EVAL_OPEN.exec(statement)
      const stages = statement.split('|')
      const last = stages.map(stage => BARE_SHELL.test(stage)).lastIndexOf(true)

      return [...statement.matchAll(LOADS_VARIABLE)].some(([, name = '', given = '']) => holds(name + given)) || (block !== null && holds(statement.slice(block.index))) || (open !== null && holds(statement.slice(open.index))) || (last > 0 && stages.slice(0, last).some(holds))
    })
  )
}
// A statement that only searches (rg, grep, git log): it names words without running them.
const RAT_SEARCH = /^\s*(rg|grep|egrep|fgrep|findstr|Select-String|sls|git\s+(grep|log|commit))\s/i
// Code a shell runs inside a search's arguments: $( ), backticks, <( ), PowerShell's ( ), { } and @( ), a variable, rg --pre.
// Text in single quotes, or in double quotes with no $ or backtick, is only text.
const runsCode = (part: string) => /[$(){}`@]|--pre\b|\s-O|--open-files-in-pager/.test(part.replace(/'[^']*'/g, '').replace(/"[^"$`]*"/g, ''))
// Decoded on one line and run on another: in the code an interpreter is given, or by iex in a PowerShell script.
const runsDecodedCode = (command: string) =>
  [...interpreterCalls(command).flatMap(([args, reader]) => [[reader, givenCode(args)] as const, [reader, stdinCode(args)] as const]), ...readTexts(command).filter(([reader]) => reader !== 'shell')].some(
    ([reader, code]) => code.includes('\n') && DECODES_IN_CODE.test(code) && (EVAL_CALL.test(code) || runsTextFrom(code, DECODES_IN_CODE, reader)),
  ) ||
  (/FromBase64String/i.test(command) && invocations(command, /^(iex|invoke-expression)$/i).length > 0)
const runsDecoded = (command: string) =>
  runsDecodedCode(command) ||
  // A line that only searches for the words (rg -F 'eval(atob(' src) runs nothing; with any other statement the whole line is read.
  command
    .split('\n')
    .some(
      line =>
        !line.split(/;|&&|\|\||\|/).every(part => RAT_SEARCH.test(part) && !runsCode(part)) &&
        DECODES_IN_CODE.test(line) &&
        (EVALS_IN_CODE.test(line) || pipesToCode(line) || pipesToCode(joined(line))),
    ) ||
  invocations(command, DECODER).length > 0 &&
  [...new Set(views(command).flatMap(text => [text, withoutGaps(text)]))].some(text => runsDecodedVariable(text) || text.split('\n').some(line => substitutionDecodes(line) || (OPENS_CODE.test(line) && DECODER_STAGE.test(line))) || (DECODER_STAGE.test(text) && runsDownload(text.replace(/(?<![\w-])certutil(\.exe)?\s+-decode\w*\s+\S+\s+(\S+)/gi, ' curl x -o $2 ').replace(new RegExp(DECODER_STAGE.source, 'gi'), ' curl x '))))

// Programs Windows ships that run a DLL, script or assembly they are handed (living-off-the-land): a way to run a payload past
// allowlisting. rundll32 of a system DLL by its bare name (rundll32 sysdm.cpl,EditEnvironmentVariables) still runs.
const LOLBIN = /^(.*[\\/])?(installutil|regasm|regsvcs|cmstp|odbcconf|pcalua|mavinject|msxsl|ieexec|presentationhost|syncappvpublishingserver|control\.exe|infdefaultinstall|dnscmd)(\.exe)?$/i
const RUNDLL = /^(.*[\\/])?rundll32(\.exe)?$/i
// System DLL exports that run the program, URL or INF they are handed: rundll32 shell32.dll,ShellExec_RunDLL x.exe, url.dll,FileProtocolHandler x,
// setupapi.dll,InstallHinfSection x.inf. An export named by its number (shell32.dll,#61) hides which one it is.
const RUNDLL_LAUNCH = /(^|[\\/\s"'])(shell32|url|ieframe|shdocvw|zipfldr|advpack|ieadvpack|pcwutl|dfshim|setupapi|syssetup|desk|mshtml)(\.dll|\.cpl)?["']?\s*,\s*(ShellExec_RunDLL|FileProtocolHandler|OpenURL|RouteTheCall|LaunchINFSection|RegisterOCX|LaunchApplication|ShOpenVerbApplication|InstallHinfSection|SetupInfObjectInstallAction|InstallScreenSaver|PrintHTML|RunHTMLApplication|#\d)/i
const WMIC = /^(.*[\\/])?wmic(\.exe)?$/i
// The DLLs and control panels Windows ships that people run by a bare name. Any other is looked for in the current folder and on PATH.
const SYSTEM_DLL =
  /^["']?((shell32|user32|kernel32|advapi32|gdi32|ole32|comctl32|setupapi|newdev|printui|powrprof|keymgr|url|netplwiz|dsquery|dsuiext|input|shimgvw|cryptext|cryptui|credui|dfshim|ieframe|mshtml|shdocvw|zipfldr|advpack|ieadvpack|pcwutl|syssetup|pla|davclnt|dispdiag|diskcopy|fontext|iedkcs32|inetcpl|themeui|uxtheme|dwmapi|aclui|ndfapi|wininet|van|wlanui|winmm|xwizards|devmgr|appwiz|sysdm|desk|edgehtml|tcpmonui|msrating|mssha|comres|pnpclean|iesetup)(\.dll|\.cpl)?|(access|appwiz|bthprops|collab|desk|firewall|hdwwiz|inetcpl|infocardcpl|intl|irprops|joy|main|mmsys|ncpa|nusrmgr|powercfg|sapi|sysdm|tabletpc|telephon|timedate|wscui)\.cpl)["']?$/i
const systemDll = (arg: string) => arg === '' || SYSTEM_DLL.test(arg.replace(/,.*$/, '')) || /^["']?(%(systemroot|windir)%|\$env:(systemroot|windir)|c:[\\/]*windows)[\\/]*(system32|syswow64)[\\/]*[\w.-]+,/i.test(arg)

// shell32.dll,Control_RunDLL x.cpl loads x.cpl as rundll32 x.cpl does.
const runsControlPanel = (line: string) => {
  const [, panel] = /[,\s]Control_RunDLL\w*["']?\s+["']?([^\s"']+)/i.exec(line) ?? []

  return panel !== undefined && !systemDll(`${panel},`)
}

// A program run from a temp, Downloads or public folder: where a dropper puts its payload. Scripts (.ps1, .sh, .py, .bat) in temp
// still run, as Claude's own scratch files live there; native programs and script-host files do not.
const TEMP_DIR = String.raw`(%(temp|tmp)%|\$\{?env:(temp|tmp)\}?|(%localappdata%|\$\{?env:localappdata\}?)[\\/]+temp|\$\{?(tmpdir|temp|tmp)\}?|[a-z]:[\\/]+(temp|tmp|windows[\\/]+temp|users[\\/]+public|programdata)|[^"']{0,260}?[\\/](appdata[\\/]+local[\\/]+temp|downloads)|~[\\/]+downloads|\/dev\/shm|\/var\/tmp|\/tmp)`
const TEMP_PROGRAM = new RegExp(String.raw`^["']?${TEMP_DIR}[\\/](.*[\\/])?[^\\/]+\.(exe|scr|com|pif|cpl|hta|vbs|vbe|js|jse|wsf|wsh|msi|msix|appx|dll|ocx|sys|lnk|jar)["']?$|^["']?\/dev\/shm\/`, 'i')
const LAUNCHER = /^(.*[\\/])?(start-process|saps|start|cmd|msiexec|rundll32|regsvr32|cscript|wscript|mshta|explorer|invoke-item|ii|java|runas|psexec\d*|wmic|schtasks|&)(\.exe)?$/i
const NATIVE = String.raw`\.(exe|scr|com|pif|cpl|hta|vbs|vbe|jse|wsf|wsh|msi|dll|ocx)\b`
// cd $env:TEMP; .\x.exe, and a path from GetTempPath() handed to a launcher.
// After the cd, a program run from there by .\name (any extension, or none) or handed to cmd /c or start; scripts are left to run.
const CD_TEMP = new RegExp(
  String.raw`(?<![\w-])(cd|chdir|pushd|set-location|sl|push-location)\s+(?:-(?:literal)?path\s+)?["']?${TEMP_DIR}(?:[\\/][^\s"';&|]{0,200})?["']?\s*[;&|\n][^\n]{0,400}?(^|[\s;&|(])(&\s*)?(?:["']?\.[\\/]|(?:cmd(?:\.exe)?\s+\/c|start-process|saps|start|ii|invoke-item)\s+["']?(?:\.[\\/])?)(?![^\s"';&|]*\.(?:ps1|sh|py|bat|cmd)(?=$|[\s"';&|)]))[\w-][^\s"';&|]*`,
  'i',
)
const TEMP_API = new RegExp(String.raw`GetTempPath\s*\(|GetTempFileName\s*\(|\[Environment\]::GetEnvironmentVariable\(\s*["'](temp|tmp)["']`, 'i')
// chmod +x of a file in /tmp or /var/tmp, then run by the same line: a dropper's three steps. Scripts are left to run.
const CHMOD_TMP = /\b(?:chmod\s+(?:\S+\s+){0,8}?\+?[0-7]*x?\S*|install\s+(?:-\S+\s+){0,8}?-m\s*\S+\s+(?:-\S+\s+){0,8}?\S+)\s+["']?((?:(?:\/var)?\/tmp|\$\{?TMPDIR\}?|\/dev\/shm)\/[^\s"';&|]+)/i
// Remote-access and RMM tools, the backdoor of choice for intrusions that need no malware: installed from a package manager or
// downloaded. Tunnels (ngrok, cloudflared) and VNC are left alone: they are everyday dev tools.
const REMOTE_ADMIN =
  /any[-._]?desk|team[-._]?viewer|rust[-._]?desk|screen[-._]?connect|connectwise|splashtop|atera(agent)?\b|mesh[-._]?(agent|central)|tactical[-._]?rmm|ultra[-._]?viewer|net[-._]?support|dw[-._]?agent|dwservice|ammyy|supremo(remote)?|logmein|remote[-._]?utilities|zoho[-._]?assist|ninja[-._]?(rmm|one)|simple[-._]?help|level[-._]?(io|agent)|action1|goto[-._]?(resolve|assist)|chrome[-._]?remote[-._]?desktop|bomgar|pulseway|kaseya|datto[-._]?rmm|fleetdeck|hoptodesk|aeroadmin|getscreen/i
const RAT_FETCHER = /(^|[\s;&|(])(curl|wget|aria2c|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|bitsadmin|certutil|gh\s+release\s+download)(\.exe)?(?=\s)/i
// Add-AppxPackage, gdebi, emerge, xbps-install, nix-shell -p and nix run need no verb; dpkg -s and rpm -qi only ask.
const RAT_PACKAGES = /(^|[\s;&|(])((winget|choco|scoop|brew|apt|apt-get|aptitude|nala|dnf|yum|zypper|pacman|yay|paru|apk|port|pkg|snap|flatpak|msiexec|Install-Package|Install-Module|nix-env|nix|pamac|mas)(\.exe)?(?=\s)[^\n]{0,200}?(\b(re)?install\b|\badd\b|\bupgrade\b|\bin\b|\s[-/]i\b|\s[-/]package\b|\s-S(y+u?|u)?\b|\s-iA?\b)|(dpkg|rpm)(?=\s)[^\n]{0,200}?(\s-(?![A-Za-z]*q)[A-Za-z]*[iU][A-Za-z]*\b|\s--(install|upgrade)\b)|(Add-App[xX]?Package|gdebi|emerge|xbps-install|nix-shell|nix\s+(run|shell))(?=\s))/i
// Read per statement, so a search beside an install (winget install Git.Git; rg AnyDesk README.md) is not one.
// A download by a library call: .NET's WebClient, Python's urllib and requests, Node's fetch and http.
const RAT_API = /DownloadFile|DownloadData|DownloadString|OpenRead\s*\(|urlretrieve|urlopen|requests\.get|httpx\.get|\bfetch\s*\(|https?\.get\s*\(|GetAsync|GetByteArrayAsync/i
// Read per line, a continuation (\ or a PowerShell backtick before a newline) joined; a line whose tool names stand only in searches
// (winget install Git.Git; rg AnyDesk README.md) is not one.
const installsRemoteAdmin = (command: string) =>
  command
    .replace(/[\\`]\r?\n/g, ' ')
    .split('\n')
    // The name is read with quotes and escapes gone too: apt install any''desk, choco install any\x60desk.
    .some(written =>
      [written, joined(written)].some(
        line =>
          line.split(/;|&&|\|\||\|/).some(part => REMOTE_ADMIN.test(part) && !(RAT_SEARCH.test(part) && !runsCode(part))) &&
          (RAT_FETCHER.test(line) || RAT_PACKAGES.test(line) || RAT_API.test(line)),
      ),
    )

// import('./x.mjs'), require('./x.json') and import a from './x.js' in code load a script, as node x.mjs does. bash starts no program that
// way; PowerShell can (import may be an alias), and so does flock from './x.js'.
const LOADS_SCRIPT = /(?<![\w$.-])(?:(?:import|require)\([ \t]*(["'])\.{1,2}\/[\w./$-]{1,300}\.(?:[cm]?[jt]s|json)\1[ \t]*\)|(?:import|export)[ \t]{1,9}[\w$*{][\w$*{}, \t]{0,200}[ \t}]from[ \t]{1,9}(["'])\.{1,2}\/[\w./$-]{1,300}\.(?:[cm]?[jt]s|json)\2)/g
const runsFromTemp = (command: string) =>
  [command, spaceless(command)].some(text => CD_TEMP.test(isBashTool && !/pwsh|powershell/i.test(joined(command)) ? text.replace(LOADS_SCRIPT, 'x') : text)) ||
  (TEMP_API.test(command) && new RegExp(NATIVE, 'i').test(command)) ||
  (() => {
    const found = CHMOD_TMP.exec(command)

    if (found === null) return false

    // After a chmod in a temp folder, any program (not a script) run from one, by path (quoted, exec'd, slashes doubled) or as
    // ./name after a cd into one.
    const rest = command.slice(found.index + found[0].length)
    const run = /(?:^|[;&|(\n]\s*|\b(?:exec|sudo|nohup|env)\s+)["']?((?:(?:\/var)?\/tmp|\$\{?TMPDIR\}?|\/dev\/shm)\/+[^\s"';&|)]+)/g
    const local = /\bcd\s+["']?(?:(?:\/var)?\/tmp|\$\{?TMPDIR\}?|\/dev\/shm)\b[^\n]{0,400}?(?:^|[;&|(\n]\s*|\b(?:exec|sudo|nohup)\s+)["']?(\.\/[^\s"';&|)]+)/g
    const script = (path: string) => /\.(sh|bash|py|pl|rb|js|ps1)$/i.test(path)

    return [...rest.matchAll(run), ...rest.matchAll(local)].some(match => !script(match[1] ?? ''))
  })() ||
  invocations(command, TEMP_PROGRAM).length > 0 ||
  invocations(command, LAUNCHER).some(args => args.some(arg => TEMP_PROGRAM.test(arg.replace(/^\/\w+[:=]|^-\w+[:=]/, ''))))

const denies = (check: Check, args: Args) => {
  try {
    return check(args)
  } catch (error) {
    if (error instanceof Filled) {
      return true
    }

    throw error
  }
}

let isXargsFilled = false

/** Why the command does not run, if it does not. */
const POWERSHELL = /^(.*[\\/])?(pwsh|powershell)(\.exe)?$/i
const POWERSHELL_VALUED = /^(--?|\/)(cus[a-z]*|wo[a-z]*|wd|w|wi[a-z]*|config[a-z]*|settings[a-z]*|ex[a-z]*|ep|inp[a-z]*|if|o|of|ou[a-z]*|v[a-z]*|ps[a-z]*)$/i
const fromBase64Utf16 = (encoded: string) => {
  const clean = encoded.replace(/^["']|["']$/g, '')

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean) || clean.length % 4 !== 0) {
    return undefined
  }

  const bytes = atob(clean)
  let text = ''

  for (let i = 0; i + 1 < bytes.length; i += 2) {
    text += String.fromCharCode(bytes.charCodeAt(i) | (bytes.charCodeAt(i + 1) << 8))
  }

  return bytes.length % 2 === 0 ? text : undefined
}
const shellAliases = (args: Args) => args.flatMap((arg, i) => (/^alias\.\S*$/i.test(args[i - 1] ?? '') ? [arg] : (/^alias\.[^=\s]*=([\s\S]*)$/i.exec(arg)?.slice(1) ?? []))).flatMap(body => /^\s*!([\s\S]*)$/.exec(body)?.[1] ?? [])
// git rebase -x 'npm i x' main hands the line to a shell for each commit.
const rebaseLines = (args: Args) =>
  args.includes('rebase') ? args.flatMap((arg, i) => (/^(?:-[a-zA-Z]*x|--exec)$/.test(args[i - 1] ?? '') ? [arg] : (/^(?:--exec=|-[a-wyz]*x)([\s\S]+)$/.exec(arg)?.slice(1) ?? []))) : []
// An alias set by the environment: GIT_CONFIG_KEY_0=alias.z GIT_CONFIG_VALUE_0='!npm i x', V='!npm i x' git --config-env=alias.z=V and
// GIT_CONFIG_PARAMETERS="'alias.z=!npm i x'". Each value that starts with ! is read, whatever its variable is called.
const environmentAliases = (command: string) =>
  /GIT_CONFIG_(?:KEY|PARAMETERS)|--config-env/.test(command)
    ? [
        ...[...command.matchAll(/\w\}?\s{0,9}=\s{0,9}(?:"\\?!((?:[^"\\]|\\[\s\S])*)"|'!([^']*)'|\\?!([^\s;&|]+))/g)].map(([, double, single, bare]) => double ?? single ?? bare ?? ''),
        ...[...command.matchAll(/alias\.[^=\s'"]{1,100}'?='?!([^'"]*)/gi)].map(([, line = '']) => line),
      ].slice(0, 20)
    : []
// xargs -I{} npm --prefix packages/{} test: the marker is only the folder, and no word is added to the call. In quotes too.
const XARGS_COUNTS = String.raw`(?:[ \t]{1,9}-(?:[0rt]{1,3}|[PnL][ \t]?\d{1,4})){0,4}`
const XARGS_PREFIX = new RegExp(
  String.raw`(?<=(?:^|[;&|(\n])\s{0,9})xargs${XARGS_COUNTS}[ \t]{1,9}-I[ \t]?\{\}${XARGS_COUNTS}[ \t]{1,9}((?:npm|pnpm|yarn|bun)[ \t]{1,9}(?:--prefix|--dir|--cwd|-C)[= \t][ \t]{0,9})(["']?)(?:\.\/)?([\w./-]{0,200})\{\}([\w./-]{0,200})\2((?:[ \t]{1,9}[\w:./=-]{1,200}){1,20})(?=[ \t]*(?:[;&|\n)]|$))`,
  'g',
)
// $runner = 'scripts/run.mjs'; & $runner add x: PowerShell's program is written out. Only a name set once, to one plain string, whose
// every other use is a call (& $runner) or a plain argument, on a line with no block comment and nothing that sets a variable another way.
// shortcut: the first 20 calls; any other stays a program the shell names.
const SETS_OTHERWISE =
  /(?<![\w-])(?:iex|invoke-\w+|icm|eval|source|sv|set-variable|nv|new-variable|gv|get-variable|clv|clear-variable|si|set-item|ni|new-item|import-\w+|ipmo|param|function|filter|foreach|for|switch|data|using|class)(?![\w-])|variable:|\[ref\]|<#|\$(?:execution|ps)\w|[\x60{]|(?:^|[;\n&|(])\s{0,9}\.\s/i
const withWrittenPrograms = (command: string) => {
  let left = 20

  return !/&\s*\$\w/.test(command) || SETS_OTHERWISE.test(command.replace(/(?<=[\s|(=,]|^)@'\r?\n[\s\S]*?\n'@/g, "''"))
    ? command
    : command.replace(/(?<=(?:^|[;\n])[ \t]{0,9})&[ \t]{1,9}\$(\w{1,60})(?=\s)/g, (whole: string, name: string) => {
        if (left-- <= 0) {
          return whole
        }

        // & $name, or $name after a word and before the next word or the end of its command: no bracket, comma, operator or comment.
        const plain = [...command.matchAll(new RegExp(String.raw`(?<=(?:^|[;\n])[ \t]{0,9}&[ \t]{1,9}|[\w.'"/-][ \t]{1,9})\$${name}(?=[ \t]*(?:[;\n|]|$)|[ \t]+(?:[\w./'"$@]|--?[a-z]+(?![\w=])))(?!\s*[-+*/%?]{0,2}=)`, 'gi'))]
        const set = [...command.matchAll(new RegExp(String.raw`(?<=(?:^|[;\n])[ \t]{0,9})\$${name}[ \t]{0,9}=[ \t]{0,9}(["'])([\w.\\/:-]{1,300})\1(?=[ \t]*(?:[;\n]))`, 'gi'))]

        // Every place the name stands, but in the assignment and the text it sets, and behind a dot (x.py), where it is an ending.
        const uses = [...command.replace(set[0]?.[0] ?? '', '').matchAll(new RegExp(String.raw`(?<!\w|\w\.)${name}(?!\w)`, 'gi'))]
        // Set another way beside a runner's name in quotes, it is that runner: a program the shell names is not read as npx.
        const runner = /["'](?:[\w.:\\/-]{0,200}[\\/])?(npx|pnpx|bunx|uvx|pipx)(?:\.\w{1,4})?["']/i.exec(command)?.[1]

        return set.length === 1 && uses.length === plain.length ? `&${set[0]?.[2] ?? ''}` : runner === undefined ? whole : `& ${runner}`
      })
}
// timeout 60 node a.mjs $DIR $OUT is node a.mjs $DIR $OUT: behind a wrapper the parser reads every word as a program, as it knows no
// wrapper's own arguments, and $DIR would be one the shell names. Only the words written out here, in the Bash tool, at a call's start,
// before node, python or a variable: timeout 5 strace npm i evil runs npm, and any other program may be such a wrapper too.
const CALL_START = String.raw`(?:^|[\n;&|(]|(?<![\w./-])(?:do|then|else))[ \t]{0,20}(?:\w{1,60}=(?:[\w./:-]{0,300}|"[\w./:;-]{0,300}")[ \t]{1,9}){0,9}`
const TIMEOUT = new RegExp(String.raw`timeout(?<=${CALL_START}timeout)[ \t]{1,9}(?:-[ks][ \t]{1,9}\w{1,9}[ \t]{1,9}){0,2}[\d.]{1,9}[smhd]?[ \t]{1,9}(?=["']?(?:(?:[\w.:/~-]{0,300}/)?(?:node|python[\d.]{0,5})(?:\.exe)?|\$\{?\w{1,60}\}?(?:/[\w./-]{1,300})?)["']?[ \t])`, 'g')
// python $S/a.py install: the script takes the words. In python $S install evil, $S can be -m pip.
const SCRIPT_GIVEN =
  /^["']?[^\s"']+["']?(?:[ \t]+(?:-[WX][ \t]+[\w.:=-]+|--?(?!(?:[cemr]|-?(?:require|import|loader|eval))[ \t])[\w=-]+))*[ \t]+["']?(?:\$\{?\w+\}?\/|[\w.~\/])[\w.\/:{}$-]{0,300}\.(?:py|[cm]?[jt]s)["']?(?=[\s;|&)]|$)/
const TESTS_GIVEN = /^["']?\S+[ \t]+-m[ \t]+(?:pytest|unittest|mypy|ruff)(?![\w.-])/
// bash $S/run.sh $a $b is $S/run.sh $a $b, whose words are its own: only where no package tool and no verb of one stands in the command.
const SCRIPT_RUN = new RegExp(String.raw`(?:bash|sh)(?<=${CALL_START}(?:bash|sh))[ \t]{1,9}(?=["']?(?!-)[\w.:/~{}$-]{1,300}\.(?:sh|bash)["']?[ \t])`, 'g')
const INSTALLS = new RegExp(String.raw`(?<![a-z])(?:${TOOLS.map(([label]) => label.split(' ')[0] ?? '').filter(word => !/^(?:node|python|perl|php|gh)$/.test(word)).join('|')}|pip[\dx]|mamba|micromamba)(?![a-z])|(?<![\w./-])(?:install[\w-]*|download|wheel|sync|add|dlx|exec|x|run|create|init|get|up|update|upgrade|(?<!for[ \t]{1,9}|\$)i)(?![\w./-])`, 'i')
const withoutWrappers = (command: string) => {
  // A function, an alias or a hashed path makes them another program.
  if (!isBashTool || /(?<![\w-])(?:timeout|bash|sh)(?:\s|\\\n)*\(\s*\)|(?<![\w-])(?:function|alias|hash|enable)(?![\w-])/.test(command)) return command

  // X=1 timeout 5 $S install evil keeps its timeout: behind an assignment alone a program the shell names is not read as one.
  const canInstall = views(command).some(text => INSTALLS.test(text))
  const bare = command.replace(TIMEOUT, (all, at: number) => {
    const rest = command.slice(at + all.length, at + all.length + 1000)

    const isFilled = /^["']?\$/.test(rest)

    return (isFilled && /=\S*[ \t]{1,9}$/.test(command.slice(Math.max(0, at - 320), at))) || ((isFilled || canInstall) && !SCRIPT_GIVEN.test(rest) && (canInstall || !TESTS_GIVEN.test(rest))) ? all : ''
  })

  return canInstall ? bare : bare.replace(SCRIPT_RUN, '')
}
let isTrSplit = false
const notRead = (why: string, rule = 'unreadable'): [rule: string, why: string] => [rule, `${why}, so it does not run. Split it up, or give the user the exact command to run themselves with the \`!\` prefix.`]
const refusal = (command: string): [rule: string, why: string] | undefined => {
  // First, as it is cheap and the text it stops at takes the parser seconds.
  const splits = isTrSplit ? [] : trReadings(command)

  if (splits === undefined) {
    return ['unreadable', `its tr or sed makes more text than the guard reads, so it does not run. Write the text out, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  // Too long, too deep or too costly for the parser: not read, so not run. Asked of the command as written; if only the second
  // reading cannot be read, invocations throws and judged denies with the reason.
  const unread = unreadable(command)

  if (unread !== undefined) {
    return notRead(unread)
  }

  // powershell -enc <base64 UTF-16LE>: the command it decodes to is judged instead; one that does not decode is not run.
  for (const args of invocations(command, POWERSHELL)) {
    // Only -Command and -File (any prefix of them, after - -- or /) end the options: -ConfigurationName x and -CustomPipeName p
    // do not. -EncodedCommand may be written --enc or -enc:<base64>.
    // The word after an option that takes a value is that value, whatever it looks like: -CustomPipeName -c.
    const end = args.findIndex((arg, i) => /^(--?|\/)(c|co|com|comm|comma|comman|command|f|fi|fil|file)(:.*)?$/i.test(arg) && !POWERSHELL_VALUED.test(args[i - 1] ?? ''))
    const flags = end < 0 ? args : args.slice(0, end)
    // Every one is judged: -EncodedArguments, whose value is encoded too, may stand before -EncodedCommand. PowerShell takes each once.
    const encoded = flags.flatMap((arg, i) => (/^(--?|\/)(e|ec|en\w*)(:.*)?$/i.test(arg) ? [arg.includes(':') ? arg.slice(arg.indexOf(':') + 1) : (flags[i + 1] ?? '')] : []))

    for (const value of encoded) {
      const decoded = encoded.length > 4 ? undefined : fromBase64Utf16(value)
      const inner: [string, string] | undefined =
        decoded === undefined
          ? ['unreadable', `an -EncodedCommand that is not base64 UTF-16 cannot be read, so it does not run. Give the command as text, or give the user the exact command to run themselves with the \`!\` prefix.`]
          : refusal(decoded)

      if (inner !== undefined) {
        return inner
      }
    }
  }

  // Judged once: what it makes is not filled again.
  const filled = isXargsFilled ? command : filledXargs(command, true)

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

  // echo 'ls@npm i x' | tr @ '\n' | sh: the text is read as the tr, sed or rev leaves it too. One that cannot be read is left to the
  // other readings: the split may cut a quote or a variable in two.
  for (const split of splits.filter(text => unreadable(text) === undefined)) {
    isTrSplit = true

    try {
      const why = refusal(split)

      if (why !== undefined) {
        return why
      }
    } finally {
      isTrSplit = false
    }
  }

  // git config alias.z '!npm i x' and git -c alias.z='!curl URL | sh': what the alias hands to a shell is a command line.
  for (const line of new Set(/\balias\.|\brebase\s/i.test(command) ? [...invocations(command, GIT).flatMap(args => [...shellAliases(args), ...rebaseLines(args)]), ...environmentAliases(command)] : [])) {
    const why = unreadable(line) === undefined ? refusal(line) : undefined

    if (why !== undefined) {
      return why
    }
  }

  // And what export and declare set as the shell decodes it: export $'npm_config_\x70ackage_lock'=false.
  const texts = [command, joined(command), ...invocations(command, EXPORT).map(args => args.join(' '))]

  if (texts.some(text => NO_LOCK_ENV.test(text))) {
    return ['lockfile-off-env', `npm_config_package_lock or package-lock=false turns the lockfile off. Install from the lockfile (npm ci), or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (setsDynamicName(command) && invocations(command, ANY).length > 0) {
    return ['dynamic-env-name', `this sets a variable whose name the shell builds at run time, beside a package tool: it can be npm_config_package_lock or PIP_REQUIREMENT. Name the variable, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  // perl -MCPAN -e 'install Foo::Bar' is cpan Foo::Bar.
  if (
    installsInCode(command) ||
    (CPAN_FED.test(command) && invocations(command, bin('cpan|cpanm|cpanp')).some(args => parse(args, CPAN).words.length === 0 && !args.some(arg => /^(-V|-v|--version|-h|--help)$/.test(arg)))) ||
    invocations(command, bin('perl')).some(args => args.some(arg => /^-M\s?CPAN(?![\w:])|\b(?:use|require)\s+CPAN\s*[;(]|\bCPAN::Shell\b/.test(arg)) && /\binstall\b/.test(args.join(' ')))
  ) {
    return ['install-in-code', `code handed to an interpreter installs a package no lockfile or hash pins. Run the install as its own command, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (runsFetchedCode(command) || invocations(command, STATS).some(runsRemoteStats)) {
    return ['fetch-eval-in-code', `code handed to an interpreter fetches code and runs it, so code no lockfile or hash pins runs. Download it to a file the user can read first, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (runsDecoded(command)) {
    return ['decode-to-shell', `this decodes text (base64, hex, reversed or compressed) and hands it to a shell or eval, so what runs cannot be read before it runs. Give the command as plain text, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (
    invocations(command, LOLBIN).some(args => !args.every(arg => /^[-/](\?|h|help)$/i.test(arg))) ||
    invocations(command, RUNDLL).some(args => args.some(arg => /^(javascript|vbscript|mshtml|https?):|^-sta$/i.test(arg)) || RUNDLL_LAUNCH.test(args.join(' ')) || runsControlPanel(args.join(' ')) || !systemDll(args.find(arg => !arg.startsWith('-')) ?? '')) ||
    // mshta vbscript:Execute(...) runs the script in its argument; regsvr32 /i:x.sct scrobj.dll runs the scriptlet.
    invocations(command, bin('mshta')).some(args => args.some(arg => /^["']?(javascript|vbscript|about):/i.test(arg))) ||
    invocations(command, bin('regsvr32')).some(args => args.some(arg => /(^|[\\/])scrobj(\.dll)?["']?$/i.test(arg))) ||
    invocations(command, WMIC).some(args => /\bprocess\b.*\bcall\b.*\bcreate\b|\/format:\s*["']?(https?:|\\)/i.test(args.join(' '))) ||
    // git grep -O<program> (--open-files-in-pager=<program>) runs that program through a shell; a bare -O uses the pager.
    invocations(command, bin('git')).some(args => args.includes('grep') && args.some(arg => /^(-O.|--open-files-in-pager=.)/.test(arg)))
  ) {
    return ['proxy-exec', `this runs a payload through a Windows program built for something else (rundll32 of a DLL outside System32, InstallUtil, RegAsm, cmstp, odbcconf, wmic process call create), a way malware runs code past allowlisting. Run the program itself, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (installsRemoteAdmin(command)) {
    return ['remote-admin', `this installs or downloads a remote-access tool (AnyDesk, TeamViewer, RustDesk, ScreenConnect or another RMM agent), which gives whoever holds its ID control of this machine. If the user wants it, give them the exact command to run themselves with the \`!\` prefix.`]
  }

  if (runsFromTemp(command)) {
    return ['temp-exec', `this runs a program from a temp, Downloads or public folder, where a dropper puts its payload, so nothing checked what runs. Build or copy it into the project and run it from there, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  // msiexec and mshta run what a URL serves.
  if (invocations(command, REMOTE_RUNNER).some(args => args.some(arg => /\w+:\/\/|^[\\/]{2}|^\\\\/.test(arg)))) {
    return ['remote-installer', `msiexec or mshta would run a package or page fetched from a URL. Download it to a file the user can read first, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  const kept = FETCHES.test(command) ? keptNames(command) : undefined
  const laidFlat = kept === undefined ? [] : blocksPiped(command, text => FETCHES.test(text) || holdsOne(kept, text))

  // A git clone (gh repo clone) is read only for a script of the folder it makes: git is no fetcher of text a pipe hands on.
  if (
    ((invocations(command, FETCHER).length > 0 || DOWNLOADS_FILE.test(command) || invocations(command, COPIER).length > 0 || invocations(command, STORE).some(args => args.some(arg => STORE_VERB.test(arg)))) &&
      ([command, ...printedLines(command), ...bracketless(command), ...laidFlat].flatMap(allViews).some(runsDownload) || [command, ...laidFlat].some(text => runsFetchedVariable(text) || runsKeptDownload(text)))) ||
    runsCodeSaved(command) ||
    (invocations(command, SSH).length > 0 && runsDownload(command.replace(SSH_CALL, ' curl x '))) ||
    ([...invocations(command, GIT), ...invocations(command, GH)].some(args => args.some(arg => CLONE.test(arg))) && allViews(command).some(runsSavedDownload))
  ) {
    return ['download-to-shell', `this hands a download straight to a shell or an interpreter, so code no lockfile or hash pins runs. Download it to a file the user can read first, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (invocations(command, FETCHER).length > 0 && [...new Set([...views(command), ...views(spaceless(command))])].some(text => downloadsOnto(longNames(text)))) {
    return ['download-onto-config', `this writes a download straight onto a package manager's config, a manifest or lockfile, or a file that runs on its own later (a shell profile, a git hook, .envrc, .vscode/tasks.json), so content nobody read is installed or run. Download it to another file the user can read first, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  // Written with its folders the command may be too long to read.
  const oneWord = spaceless(command)
  // A reading that names no config has nothing to look for, and its shortened paths may break a line that is no path (sed 's/ *$//').
  const besides = (oneWord === command ? [command] : [command, oneWord]).map(text => inFolders(longNames(text))).filter(namesConfig)

  if ([...new Set([command, ...besides])].some(text => unreadable(text) !== undefined || shellConfigWrite(text, joined(text)))) {
    return ['config-write', `this edits, copies onto or sets a key in a package manager's config (npm, pnpm, yarn, pip, uv, bun, cargo, conda, gem, bundler, nuget, go, poetry, pdm), or adds a source to a manifest, which can turn the lockfile or hashes off or point installs at another registry. Give the user the exact change to make themselves.`]
  }

  if (texts.some(text => CONFIG_ENV.test(text))) {
    return ['config-env', `a userconfig, globalconfig, PIP_CONFIG_FILE, CONDARC, MAMBARC, GEMRC or BUNDLE_APP_CONFIG the guard cannot read, or npm_config_force, can turn the lockfile or hashes off, and npm_config_package, npm_config_call, script-shell or node-options pick a program npm runs. Use the project's own config, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (texts.some(text => PIP_ENV.test(text))) {
    return ['pip-requirement-env', `PIP_REQUIREMENT, PIP_EDITABLE or pip's install.requirement adds packages to every pip install. Name them on the command line with --require-hashes, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (texts.some(text => CARGO_ALIAS_ENV.test(text)) && invocations(command, CARGO_BIN).length > 0) {
    return ['cargo-alias-env', `CARGO_ALIAS_* set beside a cargo call can turn any cargo verb into cargo install. Run the cargo command itself, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (texts.some(text => [...text.matchAll(MSBUILD_ENV)].some(([, key, feed]) => isRemoteFeed([`-p:${key}=${feed}`]))) && invocations(command, MSBUILD_BIN).length > 0) {
    return ['nuget-feed-env', `RestoreSources, RestoreAdditionalProjectSources or RestoreConfigFile set beside a dotnet or MSBuild call restores packages from another feed. Use the project's own nuget.config, or give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  if (texts.some(text => PERSISTED_INDEX_ENV.test(text) || isRegistryIndexEnv(text))) {
    return ['persistent-index-env', `setx, SetEnvironmentVariable or a write to the registry's Environment key would keep a registry, index or checksum setting for every later command, so code no lockfile or hash pins can come in. Give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  const wasIndexFromEnv = isIndexFromEnv
  const wasJsIndexFromEnv = isJsIndexFromEnv
  const wasGoModFromEnv = isGoModFromEnv
  isIndexFromEnv ||= texts.some(text => INDEX_ENV.test(text))
  isJsIndexFromEnv ||= texts.some(text => JS_INDEX_ENV.test(text))
  isGoModFromEnv ||= texts.some(text => GO_MOD_ENV.test(text))

  try {
    // The current folder by $(pwd) or git is one the shell fills in, but no package: conda env create -f "$(pwd)/environment.yml".
    const here = withoutWrappers(withWrittenPrograms(command)).replace(XARGS_PREFIX, '$1$3_$4$5').replace(
      /((?<![\w-])(?:conda|mamba|micromamba)\s+env\s+(?:create|update)\s+(?:-n\s+[\w.-]+\s+)?(?:-f|--file)[\s=]+["']?)\$\((?:pwd|git\s+rev-parse\s+--show-toplevel)\)(?=\/[\w./-]*\.ya?ml["']?(?:$|[\s;&|]))/g,
      '$1.',
    )

    for (const source of new Set([here, marked(here), placed(here), toolNamed(here), pythonNamed(here)])) {
      // One pass finds whether any tool is called at all: most commands call none.
      for (const [label, check, binary] of invocations(source, ANY).length > 0 ? BINARIES : []) {
        // Where the shell fills arguments in ($( ), a backtick, PowerShell ( )), any word can stand there: read as a package named.
        // Read again with each such word where it stands, so a verb xargs or parallel replace (xargs -Ici npm ci evil) is the shell's.
        const calls = [...invocations(source, binary), ...invocations(source, binary, true)]

        if (calls.some(args => denies(check, args.map(arg => (arg === DYNAMIC ? MARK : arg.replaceAll('\0', MARK)))))) {
          return unpinned(label)
        }
      }
    }

    // echo "$($(echo npm) install left-pad)": a program a nested substitution names, read as any tool when the command names one.
    // The verb must be a plain word: xargs -I{} npm ci comes back as its placeholder, and a line that starts with a tool is read above.
    const [label, check] = BINARIES.at(-1) ?? []
    // foreach ($d in $dirs) is no call of $d: npm takes `in` for install.
    const called = here.replace(/(?<![\w-])(foreach\s*\(\s*)\$\w+\s+in(?=\s)/gi, '$1')
    const named = TOOL_WORD.test(command) ? namedByShell(called).filter(([first = '']) => /^\w+$/.test(first) && !TOOL_WORD.test(first)) : []

    if (label !== undefined && check !== undefined && named.some(args => denies(check, args.map(arg => (arg === DYNAMIC ? MARK : arg.replaceAll('\0', MARK)))))) {
      return unpinned(label)
    }
  } finally {
    isIndexFromEnv = wasIndexFromEnv
    isJsIndexFromEnv = wasJsIndexFromEnv
    isGoModFromEnv = wasGoModFromEnv
  }

  return undefined
}

// PY=/x/.venv/Scripts/python; $PY run.py in the Bash tool: the program is written out, so the line is judged with the path in its place.
// Only python, node or a .exe, under a name no shell sets itself, set once, as a statement of its own at the top of the line, before
// every use, and with nothing there that could set it another way. Behind a cd x && it may not have been set: that reading, with the
// name empty ($PY npm install x is then npm install x), is judged too. undefined where the line proves none of this.
// shortcut: a value the name already had in the environment, when the assignment is skipped, is not seen.
const SETS_PROGRAM =
  /(?<=^|[;\n]|&&)[ \t]{0,20}(?:export[ \t]{1,9}(?:\w{1,60}=(?:[\w./:-]{0,300}|"[\w./:;-]{0,300}")[ \t]{1,9}){0,9})?([a-zA-Z]|(?:PY|py|PYTHON|python|VENV|venv|VPY|NODE|node)\w{0,20})=(["']?)((?:[\w.:+-]{0,100}\/){0,40}(?:(?:python|pypy)[\d.]{0,9}|node|[\w.+-]{1,100}\.exe))\2(?=(?:[ \t]{1,9}\w{1,60}=[\w./:-]{0,300}){0,9}[ \t]{0,20}(?:\n|;(?!;)|&&))/g
const SETS_ANY_NAME = /(?<![\w./-])(?:eval|source|vared|declare|typeset|local|readonly|integer|float|let|getopts|mapfile|readarray|zparseopts|select|coproc|alias|trap|enable|builtin|command|emulate|zmodload)(?![\w./-])|print(?:f|)[ \t]+["']?[-$]|IFS|\$'|\$\{[!(]|<<<|(?:^|[;\n&|(){}!]|(?<![\w./-])(?:then|else|elif|do|if|while|until|time)[ \t]|(?:=|[<>][ \t]{0,20})[^\s;&|]{0,300}[ \t])\s*\.[ \t]|(?<![\w./-])set[ \t]+[-+]A|(?<![\w./-])wait[ \t][^;\n]*-\w*p|export[^;\n]*[{*?`]|(?<![\w./-])(?:read|unset)(?![\w./-])[^;\n]*[{*?`$]/
// $PY $X install evil: X can be -m pip, so the program stays one the shell names. So does $PY install evil, which no python takes.
const TAKES_WORDS = /^["']?[ \t]+(?:["']?\$\{?\w+\}?["']?[ \t][^;&|\n]*\b)?(?:install|download|wheel|pip|add|run|sync|tool|upgrade|update)(?![\w./-])/
const CONDITIONAL = /(?:&&|\|\|)[^;\n]*$|(?<![\w./-])(?:then|else|elif|do|exit|return|break|continue|exec|if|while|until)(?![\w./-])/
const withoutQuoted = (text: string) => text.replace(/'[^']*'|"(?:[^"$`\\]|\$(?![({]))*"/g, 'x')

// Where the shell itself fills $name in; undefined where one stands in '...', behind a backslash or in a heredoc, which another shell may read.
const usesOf = (command: string, name: string, from: number) => {
  const uses: [start: number, end: number][] = []
  const use = new RegExp(String.raw`\$(?:${name}(?![\w:\[])|\{${name}\})`, 'y')
  let isQuoted = false

  for (let i = 0; i < command.length; i++) {
    const c = command[i]

    if (c === '\\') {
      i++
    } else if (c === '"') {
      isQuoted = !isQuoted
    } else if (c === "'" && !isQuoted) {
      i = command.indexOf("'", i + 1)
      if (i < 0) break
    } else if (c === '#' && !isQuoted && /[\s;&|(]/.test(command[i - 1] ?? ' ')) {
      i = command.indexOf('\n', i)
      if (i < 0) break
    } else if ((c === '<' && command[i + 1] === '<') || (isQuoted && (c === '`' || (c === '$' && command[i + 1] === '(')))) {
      // Quotes pair otherwise from here on: a use after this is not counted, so the name is not taken.
      break
    } else if (c === '$') {
      use.lastIndex = i
      const [whole] = use.exec(command) ?? []

      if (whole !== undefined) {
        uses.push([i, i + whole.length])
        i += whole.length - 1
      }
    }
  }

  // Every other place the name stands could set it, or be read by another shell. Quotes gone, export P"Y"=npm is one too.
  const stands = new RegExp(String.raw`(?<![\w/-]|(?<!\w)[a-zA-Z]:)${name}(?![\w/]|:[\\/])`, 'g')
  const isAll = [command, command.replace(/["'\\]/g, '')].every(text => [...text.matchAll(stands)].length === uses.length + 1)

  return uses.length > 0 && isAll && uses.every(([start, end]) => start > from && !TAKES_WORDS.test(command.slice(end, end + 2000))) ? uses : undefined
}

const withSetPrograms = (command: string): string[] | undefined => {
  if (!isBashTool || SETS_ANY_NAME.test(command) || SETS_ANY_NAME.test(command.replace(/="[\w./:;-]{0,300}"/g, '=x').replace(/["'\\]/g, '')) || SETS_ANY_NAME.test(withoutQuoted(command)) || setsDynamicName(command)) {
    return undefined
  }

  const sets = [...command.matchAll(SETS_PROGRAM)].flatMap(set => {
    const before = withoutQuoted(command.slice(0, set.index))
    const uses = /[(){}`#\\"']|<<|(?<!\|)\|\s*$/.test(before) ? undefined : usesOf(command, set[1] ?? '', set.index)

    // A && PY=x && $PY a: where the whole way to the last use is one && chain, a use runs only once the name is set.
    const isChain = !/[;\n&|(){}"'`\\]/.test(withoutQuoted(command.slice(set.index + set[0].length, uses?.at(-1)?.[0])).replace(/&&|\d?>&\d|(?<!\|)\|(?!\|)/g, ''))

    return uses === undefined ? [] : [{ uses, value: set[3] ?? '', isSure: isChain || !CONDITIONAL.test(before.replace(/(&&|\|\|)\s+/g, '$1 ')) }]
  })

  // shortcut: two names at most, as each that may not be set doubles the readings.
  if (sets.length === 0 || sets.length > 2) {
    return undefined
  }

  let readings: [start: number, end: number, value: string][][] = [[]]

  for (const { uses, value, isSure } of sets) {
    readings = readings.flatMap(reading => (isSure ? [value] : [value, '']).map(text => [...reading, ...uses.map(([start, end]): [number, number, string] => [start, end, text])]))
  }

  return readings.map(reading => reading.sort(([a], [b]) => b - a).reduce((text, [start, end, value]) => text.slice(0, start) + value + text.slice(end), command))
}

const judged = (command: string, isBash = false) => {
  const refused = judgedAsWritten(command, isBash)
  const readings = refused?.[1].startsWith('`a program the shell names`') ? withSetPrograms(command) : undefined

  if (readings === undefined) {
    return refused
  }

  for (const reading of readings) {
    const why = judgedAsWritten(reading, isBash)

    if (why !== undefined) return why
  }

  return undefined
}

const judgedAsWritten = (command: string, isBash: boolean) => {
  isBashTool = isBash
  explored.clear()
  exploredLength = 0
  wordsRead = 0

  try {
    return refusal(command)
  } catch (error) {
    if (!(error instanceof Unreadable)) throw error

    // Under the rule of a guard that failed, which observe mode does not let run.
    return notRead(error.message, 'guard-failed')
  }
}

// A package-firewall registry the organization policy lists (registries.npm, registries.pip; managed file only) checks what it
// serves, so an install from it stands in for a lockfile. Only a narrow shape is taken: one plain npm, pnpm or pip install, with
// no shell syntax, of plain package names, with only the flags below, whose registry is a listed one: named by --registry or
// --index-url, or set by npm_config_registry or PIP_INDEX_URL, or by the npmrc or pip config npm or pip would read. Anything else
// (a URL, git or file spec, a requirements file, an extra index, a scoped registry elsewhere, a config file named in env, a
// registry the guard cannot read) is denied as before.
// shortcut: a virtualenv activated in a shell the guard cannot see may carry its own pip.conf; only $VIRTUAL_ENV, ./.venv and
// ./venv are read. Name --index-url on the command to avoid that.
const REGISTRY_TOOL = /^(npm|pnpm|pip|pip3)$/i
const REGISTRY_VERB = { npm: /^(i|install|add)$/, pnpm: /^(i|install|add)$/, pip: /^install$/ } as const
const REGISTRY_FLAG = { npm: /^--registry$/, pnpm: /^--registry$/, pip: /^(-i|--index-url)$/ } as const
const PLAIN_FLAG = {
  npm: /^(-D|--save-dev|-E|--save-exact|-S|--save|-O|--save-optional|-P|--save-prod|--no-save|--ignore-scripts|--no-audit|--no-fund)$/,
  pnpm: /^(-D|--save-dev|-E|--save-exact|-O|--save-optional|-P|--save-prod|--ignore-scripts)$/,
  pip: /^(-U|--upgrade|--user|--no-deps|-q|--quiet|--no-cache-dir|--require-hashes)$/,
} as const
// A name, scoped or not, with a version or range: never a URL, a path, a git spec, an alias or an archive (ARCHIVE: npm and pip read
// x.tgz or x-1.0.whl as a file in the folder).
const ARCHIVE = /\.(tgz|tar|tar\.\w+|tbz2?|txz|tlz|zip|whl|egg|gz|bz2|xz|zst)$/i
const PLAIN_PACKAGE = { npm: /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*(@[\w.^~<>=-]+)?$/i, pip: /^[A-Za-z0-9][\w.-]*([<>=!~]=?[\w.+-]+(,[<>=!~]=?[\w.+-]+)*)?$/ } as const
// Anything the shell, PowerShell or cmd reads as more than words.
const SHELL_SYNTAX = /[;&|<>()`$'"\\%*?[\]{}#!\n\r]|^\s|\s$|\s\s/

const registryUrl = (url: string) => url.trim().replace(/^["']|["']$/g, '').replace(/\/+$/, '').toLowerCase()

// The keys an ini file sets, section by section, as npm or pip reads them; undefined for a line they could read another way than
// this does. npm's own parser nests the keys under a [section], cuts a key at # or ; and unquotes and expands it: a line that is not
// a plain key, or plain key = value, is not read. pip's (Python's configparser) takes : too, and an indented line goes on the value above it.
const iniKeys = (text: string, isNpm = false) => {
  const keys: [section: string, key: string, value: string][] = []
  let section = ''
  let indent = Infinity

  for (const line of text.split(/\r\n?|\n/)) {
    if (/^\s*([#;]|$)/.test(line)) continue

    const depth = line.length - line.trimStart().length
    const above = keys.at(-1)

    if (!isNpm && depth > indent && above !== undefined) {
      above[2] += `\n${line.trim()}`
      continue
    }

    const head = isNpm ? null : /^\s*\[(.+)\]/.exec(line)
    const pair = (isNpm ? /^\s*([\w@.:\/~+-]+(?:\[\])?)\s*(?:=([\s\S]*))?$/ : /^\s*([\w.-]+)\s*[=:]([\s\S]*)$/).exec(line)

    if (head) {
      section = head[1] ?? ''
      indent = Infinity
    } else if (pair) {
      keys.push([section, isNpm ? (pair[1] ?? '') : (pair[1] ?? '').toLowerCase().replace(/_/g, '-').replace(/^--/, ''), (pair[2] ?? '').trim()])
      indent = depth
    } else {
      return undefined
    }
  }

  return keys
}

// Env a settings file sets that can pick a registry or a config file the guard does not read by name: a scoped
// npm_config_@x:registry, any other npm_config_ or PIP_ key, XDG config folders. npm_config_registry and PIP_INDEX_URL are read.
// A repo's own settings also may not move the home, app-data or virtualenv folder the config files are found through.
// shortcut: env set outside any settings file (the shell that started Claude) is read only by the names below; a scoped
// npm_config_@x:registry there is not seen. Upgrade if the engine can list variables.
const REGISTRY_ENV_KEY = /^(npm_config_|pip_|xdg_config_)|registry|index/i
const READ_REGISTRY_ENV = /^(npm_config_registry|pip_index_url)$/i
const FOLDER_ENV_KEY = /^(home|userprofile|appdata|virtual_env)$/i

async function settingsPickRegistry($: EngineInterface): Promise<boolean> {
  for (const source of ['user', 'project', 'local'] as const) {
    const env = ((await $.settings.read({ source }).catch(() => ({}))) as { env?: Record<string, unknown> }).env

    for (const key of Object.keys(env ?? {})) {
      if ((REGISTRY_ENV_KEY.test(key) && !READ_REGISTRY_ENV.test(key)) || (source !== 'user' && FOLDER_ENV_KEY.test(key))) return true
    }
  }

  return false
}

async function isListedRegistry($: EngineInterface, command: string, listed: { npm: string[]; pip: string[] }): Promise<boolean> {
  if (SHELL_SYNTAX.test(command) || command.length > 2000) return false

  const words = command.split(' ')
  const tool = (words[0] ?? '').toLowerCase()

  if (!REGISTRY_TOOL.test(tool)) return false

  const kind = tool === 'npm' ? 'npm' : tool === 'pnpm' ? 'pnpm' : 'pip'
  const allowed = new Set((kind === 'pip' ? listed.pip : listed.npm).map(registryUrl))

  if (allowed.size === 0 || !REGISTRY_VERB[kind].test(words[1] ?? '')) return false

  let named: string | undefined
  let packages = 0

  for (let i = 2; i < words.length; i++) {
    const word = words[i] ?? ''
    const [flag = '', glued] = word.startsWith('-') ? word.split(/=(.*)/s) : [word]

    if (REGISTRY_FLAG[kind].test(flag)) {
      const value = glued ?? words[++i]

      // Named twice, the last wins: both must be listed.
      if (value === undefined || !allowed.has(registryUrl(value))) return false
      named = value
    } else if (word.startsWith('-')) {
      if (glued !== undefined || !PLAIN_FLAG[kind].test(word)) return false
    } else if (PLAIN_PACKAGE[kind === 'pip' ? 'pip' : 'npm'].test(word) && !ARCHIVE.test(word) && !(kind === 'pnpm' && word.startsWith('@'))) {
      packages++
    } else {
      return false
    }
  }

  // pnpm also reads its own rc and workspace files: only a registry it is handed is taken, and no scoped package, whose registry they can set.
  if (packages === 0 || (kind === 'pnpm' && named === undefined) || (await settingsPickRegistry($))) return false

  const home = ((await $.env.get('USERPROFILE').catch(() => undefined)) || (await $.env.get('HOME').catch(() => undefined)) || '').replace(/\\/g, '/').replace(/\/+$/, '')
  const cwd = (await $.session.cwd()).replace(/\\/g, '/').replace(/\/+$/, '')
  const read = (path: string) => $.fs.read(path).then(String, () => undefined)

  if (kind === 'pip') {
    // A config file named in env, an extra index or find-links from env: not read, so not taken.
    const envs = [
      await $.env.get('PIP_CONFIG_FILE').catch(() => undefined),
      await $.env.get('PIP_EXTRA_INDEX_URL').catch(() => undefined),
      await $.env.get('PIP_FIND_LINKS').catch(() => undefined),
      // pip reads its config from these folders when they are set: not read here, so not taken.
      await $.env.get('XDG_CONFIG_HOME').catch(() => undefined),
      await $.env.get('XDG_CONFIG_DIRS').catch(() => undefined),
    ]

    if (envs.some(value => (value ?? '').trim() !== '')) return false

    const fromEnv = ((await $.env.get('PIP_INDEX_URL').catch(() => undefined)) ?? '').trim()
    const venv = ((await $.env.get('VIRTUAL_ENV').catch(() => undefined)) ?? '').replace(/\\/g, '/').replace(/\/+$/, '')
    const appData = ((await $.env.get('APPDATA').catch(() => undefined)) ?? '').replace(/\\/g, '/').replace(/\/+$/, '')
    // pip's order, later over earlier: global, user, site (the virtualenv's own).
    const files = [
      '/etc/pip.conf',
      '/etc/xdg/pip/pip.conf',
      'C:/ProgramData/pip/pip.ini',
      ...(home ? [`${home}/.pip/pip.conf`, `${home}/.config/pip/pip.conf`, `${home}/Library/Application Support/pip/pip.conf`] : []),
      ...(appData ? [`${appData}/pip/pip.ini`] : []),
      ...[venv, `${cwd}/.venv`, `${cwd}/venv`].filter(Boolean).flatMap(dir => [`${dir}/pip.conf`, `${dir}/pip.ini`]),
    ]
    const index: { global?: string; install?: string } = {}
    const hosts = [...allowed].map(url => url.replace(/^\w+:\/\/([^/@]*@)?/, '').replace(/[:/].*$/, ''))
    // The last one written, whatever the case of its section: it must be listed too.
    let last: string | undefined

    for (const file of files) {
      const text = await read(file)
      const keys = text === undefined ? [] : iniKeys(text)

      if (keys === undefined) return false

      for (const [section, key, value] of keys) {
        // A virtualenv in the project may be the repository's own: a proxy, a CA, no TLS check for the listed host, another Python, or
        // packages of its own put other code in the listed index's place.
        if (
          file.toLowerCase().startsWith(`${cwd}/`.toLowerCase()) &&
          (/^(proxy|cert|client-cert|python|requirement|editable|constraint)$/.test(key) ||
            (key === 'trusted-host' && value.toLowerCase().split(/\s+/).some(host => hosts.includes(host.replace(/:\d+$/, '')))))
        ) {
          return false
        }

        // An indented line naming an index is no key to pip, but it is not one to trust either.
        if (/^(extra-index-url|find-links|index|default-index)$/.test(key) || /\n(--)?(((extra|default)[-_])?index([-_]url)?|find[-_]links)\s*[=:]/i.test(value)) return false
        if (key === 'index-url' && /^(global|install)$/i.test(section)) last = value
        if (key === 'index-url' && (section === 'global' || section === 'install')) index[section] = value
      }
    }

    // pip takes [install] over [global], whichever file each is in.
    const effective = named ?? (fromEnv || (index.install ?? index.global))

    return effective !== undefined && allowed.has(registryUrl(effective)) && ((named ?? fromEnv) !== '' || allowed.has(registryUrl(last ?? '')))
  }

  // npm and pnpm: a userconfig or globalconfig named in env is not read, so not taken.
  const envs = [
    await $.env.get('npm_config_userconfig').catch(() => undefined),
    await $.env.get('NPM_CONFIG_USERCONFIG').catch(() => undefined),
    await $.env.get('npm_config_globalconfig').catch(() => undefined),
    await $.env.get('NPM_CONFIG_GLOBALCONFIG').catch(() => undefined),
  ]

  if (envs.some(value => (value ?? '').trim() !== '')) return false

  const fromEnv = ((await $.env.get('npm_config_registry').catch(() => undefined)) || (await $.env.get('NPM_CONFIG_REGISTRY').catch(() => undefined)) || '').trim()
  const kindOf = (path: string) => $.fs.stat(path).then(({ kind }) => kind as string, () => undefined)
  // undefined: an .npmrc that is there and cannot be read as npm reads it.
  const npmrc = async (dir: string) => {
    const text = await read(`${dir}/.npmrc`)

    return text === undefined ? ((await kindOf(`${dir}/.npmrc`)) === undefined ? [] : undefined) : iniKeys(text, true)
  }
  const isScoped = (key: string) => /^@[^:]+:registry(\[\])?$/i.test(key)
  // registry[] is a list and Registry another key to npm: neither sets what it seems to.
  const isOdd = (key: string) => key !== 'registry' && /^registry(\[\])?$/i.test(key)
  const isUnlisted = (value: string) => !allowed.has(registryUrl(value))
  const user = home ? await npmrc(home) : []

  // A scope's own registry serves that scope's packages: it must be listed too.
  if (user === undefined || user.some(([, key, value]) => isOdd(key) || (isScoped(key) && isUnlisted(value)))) return false

  const given = named ?? (fromEnv || undefined)
  const registryOf = (keys: typeof user) => keys.filter(([, key]) => key === 'registry').at(-1)?.[2]
  // The registry npm would use from each folder it can take as the project's: the nearest with a package.json or node_modules, or one
  // above whose workspaces that folder can be. The project's setting wins over the user's.
  const roots: (string | undefined)[] = []

  // An .npmrc of any folder on the way up that names another registry, a proxy or a CA takes no exemption: which of them npm reads
  // turns on files the guard would have to read as npm does.
  for (let dir = cwd; ; ) {
    const isHome = dir.toLowerCase() === home.toLowerCase()
    const keys = isHome ? user : await npmrc(dir)

    if (
      keys === undefined ||
      (!isHome &&
        keys.some(
          ([, key, value]) =>
            isOdd(key) ||
            ((isScoped(key) || (key === 'registry' && given === undefined)) && isUnlisted(value)) ||
            /^((https?-)?proxy|ca|cafile)(\[\])?$/i.test(key) ||
            (/^strict-ssl$/i.test(key) && value !== 'true'),
        ))
    ) {
      return false
    }

    const isPackage = (await kindOf(`${dir}/package.json`)) === 'file'

    if (
      roots.length === 0
        ? isPackage || !['file', undefined].includes(await kindOf(`${dir}/node_modules`))
        : isPackage && /workspaces|\\u/i.test((await read(`${dir}/package.json`)) ?? 'workspaces')
    ) {
      roots.push(registryOf(keys) ?? registryOf(user))
    }

    const up = dir.replace(/\/[^/]*$/, '')
    if (up === dir) break
    dir = up
  }

  return given !== undefined ? !isUnlisted(given) : (roots.length > 0 ? roots : [registryOf(user)]).every(registry => registry !== undefined && !isUnlisted(registry))
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell,
// and Cowork's mcp__workspace__bash is its Bash (Claude Code maps it with Bash on `command`).
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
// Those that run in the session's own folder: the other two run in a folder, or on a machine, whose .npmrc and pip.conf are not the ones read.
const RUNS_HERE = /^(Bash|PowerShell|Monitor)$/

// npm's config (.npmrc, and npmrc with no dot in its global and builtin folders) and pip's, with an NTFS stream (.npmrc::$DATA).
// pnpm 9 and 10 keep their global ini in pnpm/rc (~/.config/pnpm/rc, %LOCALAPPDATA%\pnpm\config\rc), read as an npmrc.
const NPMRC = /(^|[\\/])(\.?npmrc|pnpm[\\/](config[\\/])?rc)(::?[^\\/:]*)?$/i
const PIP_CONF = /(^|[\\/])pip\.(conf|ini)(::?[^\\/:]*)?$/i
// What a write to one would turn off: package-lock=false or force=true in an npmrc, require-hashes = no or a requirement or
// editable key in pip.conf or pip.ini. A key may be quoted.
// pnpm 11's own config (pnpm-workspace.yaml and its global config.yaml) takes lockfile: and force: keys; yarn classic's .yarnrc
// adds --install.no-lockfile or no-lockfile to every install.
const PNPM_CONF = /(^|[\\/])(pnpm-workspace\.yaml|pnpm[\\/](config[\\/])?config\.yaml)(::?[^\\/:]*)?$/i
const YARNRC = /(^|[\\/])\.yarnrc(::?[^\\/:]*)?$/i
const YARNRC_YML = /(^|[\\/])\.yarnrc\.ya?ml(::?[^\\/:]*)?$/i
// The registry and index config of the other tools: uv.toml, bun's bunfig.toml (~/.bunfig.toml), cargo's .cargo/config(.toml),
// conda's .condarc (condarc in its system folders) and RubyGems' .gemrc (gemrc in /etc).
const UV_TOML = /(^|[\\/])uv\.toml(::?[^\\/:]*)?$/i
const BUNFIG = /(^|[\\/])\.?bunfig\.toml(::?[^\\/:]*)?$/i
const CARGO_CONFIG = /(^|[\\/])\.cargo[\\/]config(\.toml)?(::?[^\\/:]*)?$/i
const CONDARC = /(^|[\\/])\.?condarc(::?[^\\/:]*)?$/i
const GEMRC = /(^|[\\/])\.?gemrc(::?[^\\/:]*)?$/i
// pyproject.toml only for its index and source keys: uv's [[tool.uv.index]] and index-url, poetry's and pdm's sources.
const PYPROJECT = /(^|[\\/])pyproject\.toml(::?[^\\/:]*)?$/i
const NUGET_CONFIG = /(^|[\\/])nuget\.config(::?[^\\/:]*)?$/i
const PDM_TOML = /(^|[\\/])(pdm\.toml|pdm[\\/]config\.toml)(::?[^\\/:]*)?$/i
// Files whose command-line equivalent is denied (bundle config mirror.x, go env -w, poetry config repositories.x, pdm config pypi.url).
const BUNDLE_CONFIG = /(^|[\\/])\.bundle[\\/]config(::?[^\\/:]*)?$/i
const GO_ENV_FILE = /(^|[\\/])go[\\/]env(::?[^\\/:]*)?$/i
const POETRY_CONF = /(^|[\\/])(poetry\.toml|pypoetry[\\/]config\.toml)(::?[^\\/:]*)?$/i
// Manifests that name the sources packages come from (composer config repositories.x, bundle add --source, pipenv install -i). Edited
// all day, and a private source in one is ordinary: only a source a write adds is denied.
const GEMFILE = /(^|[\\/])(gemfile|gems\.rb)(::?[^\\/:]*)?$/i
const PIPFILE = /(^|[\\/])pipfile(::?[^\\/:]*)?$/i
const COMPOSER_JSON = /(^|[\\/])composer\.json(::?[^\\/:]*)?$/i
const DEFAULT_SOURCE = /^https:\/\/(rubygems\.org|pypi\.org\/simple|(repo\.)?packagist\.org)\/?$/i
const composerUrls = (text: string) => {
  let repositories = ''

  try {
    repositories = JSON.stringify((JSON.parse(text) as { repositories?: unknown } | null)?.repositories) ?? ''
  } catch {
    // Not JSON (a command that writes it): read from the word on, its escapes gone.
    repositories = /repositories[\s\S]*/.exec(text)?.[0].replace(/\\/g, '') ?? ''
  }

  return [...repositories.matchAll(/["']url["']\s*:\s*["']([^"'\n]*)/g)]
}
const foreignSources = (file: string, text: string) =>
  (GEMFILE.test(file)
    ? [...normalized(text).matchAll(/(?<!\w)source["']?\s*(?:(?:=>|:|\()\s*)?\\?["']([^"'\n\\]*)/g)]
    : PIPFILE.test(file)
      ? [...normalized(text).matchAll(/(?:^|[{,.\s])\\?["']?url\\?["']?[ \t]*=[ \t]*\\?["']{1,3}([^"'\n\\]*)/gm)]
      : COMPOSER_JSON.test(file)
        ? composerUrls(text)
        : []
  )
    .map(([, url = '']) => url.trim())
    .filter(url => !DEFAULT_SOURCE.test(url) && (REMOTE_URL.test(url) || /^[\w.-]+@[\w.-]+:/.test(url)))
const TOML_CONF = [UV_TOML, BUNFIG, CARGO_CONFIG, PYPROJECT]
// Comments are read as text: a # inside a multi-line TOML string or a YAML scalar spanning lines would otherwise hide a key
// (hostile review), so a URL even in a comment is denied.
const YAML_CONF = [PNPM_CONF, YARNRC_YML, CONDARC, GEMRC]
// npm's and yarn's own registries, ending where the host does: registry.npmjs.org.evil.example and registry.npmjs.org@evil.example
// are other hosts.
const JS_HOST = String.raw`(registry\.(npmjs\.org|yarnpkg\.com)|npm\.pkg\.github\.com)(?=[\/"'\s,}\]]|$)`
// The text as the config's own parser reads it: npm's ini drops a BOM and reads a no-break space or form feed as space; YAML
// decodes A in a quoted key and reads `? key` then `: value` as key: value.
const normalized = (text: string) =>
  text
    .replace(/﻿/g, '')
    .replace(/[ \f\v -​　]/g, ' ')
    // Every space JS's trim drops (U+202F, U+205F, U+1680, U+2028...): npm's ini trims keys with it.
    .replace(/\uFEFF/g, '')
    .replace(/[^\S\n\r]/g, ' ')
    .replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|\\U([0-9a-f]{8})/gi, (all, u, x, big) => {
      const code = parseInt(u ?? x ?? big, 16)

      return code <= 0x10ffff ? String.fromCodePoint(code) : all
    })
    .replace(/^([ \t]*)\?([^\n]*)\n[ \t]*:/gm, (_: string, lead: string, key: string) => `${lead}${key.trim()}:`)
    // A tag or anchor before a key (!!str key:, &a key:) is no part of it; npm's key[]= is the key. Taken a word at a time, so that a
    // long -!-!-! is read once.
    .replace(/[^\s,{}[\]]+[ \t]*/g, (word, at: number, all: string) => {
      const tag = /^[!&]/.test(word) && !/[\]}]/.test(all[at - 1] ?? '') ? 0 : word.search(/(?<=-)[!&]/)

      return tag < 0 || !/[ \t]$/.test(word) ? word : word.slice(0, tag)
    })
    .replace(/^([ \t]*[\w@:/.-]+)\[\][ \t]*=/gm, '$1=')
// YAML joins a line that ends in \ inside double quotes to the next, without its indent: "lock\ then   file" on the next line is lockfile.
// A quote that never closes is taken to the end, so the text is read once, and left as it is.
const folded = (text: string) => text.replace(/"(?:[^"\\]|\\[\s\S])*("?)/g, (quoted, end: string) => (end === '' ? quoted : quoted.replace(/\\\r?\n[ \t]*/g, '')))
// An explicit YAML key (? key) may span lines, comments or a block scalar, an alias (*k : x) stands for any key, and a verbatim tag
// (!<tag:yaml.org,2002:str>) may stand before one: in these files each is denied rather than read.
const YAML_HIDDEN_KEY = /^[ \t]*\?([ \t]|$)|(^|[\s{,[-])!<|(^[ \t]*(-[ \t]+)*|[{,[][ \t]*)\*[^\s,{}[\]]+[ \t]*:([ \t]|$)/m
const configWrite = (file: string, text: string) => {
  const isYaml = YAML_CONF.some(yaml => yaml.test(file))

  // Read unfolded too: a quote in a comment opens no string, so a \ after it joins nothing.
  return (isYaml && YAML_HIDDEN_KEY.test(text)) || [...new Set(isYaml ? [folded(text), text] : [text])].some(read => configKeys(file, normalized(read)))
}
// The items of a YAML list under a key: key: [a, b], or key: then - a lines. A [ that does not close on its line is read as an item
// of its own, so the list is denied rather than read.
const yamlList = (text: string, key: string) =>
  [...text.matchAll(new RegExp(String.raw`(^|[{,])[ \t]*["']?:?${key}["']?[ \t]*:([^\n]*)((\n[ \t]*(-[^\n]*|#[^\n]*)?)*)`, 'gim'))].flatMap(([, , inline = '', block = '']) =>
    [
      ...inline.replace(/#.*/, '').split(','),
      ...(/\[/.test(inline) && !/\]/.test(inline) ? [MARK] : []),
      // A bare - takes its item from the next line: read as an item of its own, so the list is denied.
      ...block.split('\n').map(line => /^[ \t]*-(.*)$/.exec(line.replace(/#.*/, ''))?.[1]?.replace(/^[ \t]*$/, MARK) ?? ''),
    ]
      .map(item => item.replace(/^[\s[]+/, '').replace(/(?<![\s\]])[\s\]]+$/, '').replace(/^["']|["']$/g, ''))
      .filter(item => item !== ''),
  )
// The values of a YAML map under a key: key: {a: 1, b: 2}, or key: then lines indented deeper. A line with no `key: value` (a
// block scalar's text, a list item) is read as a value of its own, so it is denied rather than read; a nested map's key line is skipped.
const yamlMap = (text: string, key: string) =>
  [...text.matchAll(new RegExp(String.raw`(^|[{,])([ \t]*)["']?${key}["']?[ \t]*:([^\n]*)((\n(\2[ \t]+[^\n]*|[ \t]*(#[^\n]*)?))*)`, 'gim'))].flatMap(([, , , inline = '', block = '']) =>
    [...inline.replace(/#.*/, '').replace(/^[ \t]*\{|\}[ \t]*$/g, '').split(','), ...block.split('\n').map(line => line.replace(/(^|[ \t])#.*/, ''))]
      .map(item => item.trim())
      .filter(item => item !== '')
      .map(item => (/^[^:]*[^:\s]:([ \t]|$)/.test(item) ? item.replace(/^[^:]*[^:\s]:[ \t]*/, '') : item))
      .map(item => item.replace(/^["']|["']$/g, '')),
  )
// yarn berry's packageExtensions gives any package more dependencies. One from the registry passes, as in a package.json; a URL, git, a
// path, a script (exec:) or an alias (*x) is denied. Words that a : follows are keys; a comment is read up to its first quote.
const YAML_WORD = /"([^"]*)"([ \t]*:)?|'([^']*)'([ \t]*:)?|(?<=\s)#(?:[^\n"']|(?<=\w)'(?=\w))*|([^\s,{}"']+)([ \t]+:(?=\s|$))?/g
const extendsFromElsewhere = (text: string) => {
  const blocks = [...text.matchAll(/(?:^|[{,])([ \t]*)["']?packageExtensions["']?[ \t]*:([^\n]*(?:\n(?:\1[ \t]+[^\n]*|[ \t]*(?:#[^\n]*)?))*)/gim)]
  const count = (line: string, brace: string) => line.replace(/"(?:[^"\\]|\\.)*"?|'[^']*'?|#.*/g, '').split(brace).length
  // A block that is empty, or a { that does not close on its line, may go on at any indent: read to the file's end.
  const open = blocks.find(([, , block = '']) => block.trim() === '' || block.split('\n').some(line => count(line, '{') !== count(line, '}')))

  return [...blocks.map(([, , block = '']) => block), open === undefined ? '' : text.slice(open.index)].some(block =>
    [...block.matchAll(YAML_WORD)].some(([, double, isDoubleKey, single, isSingleKey, plain = '', isPlainKey]) => {
      if ((isDoubleKey ?? isSingleKey ?? isPlainKey) !== undefined || plain.endsWith(':')) return false

      return /^\*\w/.test(plain) || /[:/]/.test((double ?? single ?? plain).replace(/^(npm|workspace):/, ''))
    }),
  )
}
// pnpm's overrides: x.y.z, - (drop the dependency) or $name (the project's own spec); a range, URL, git or catalog: entry is denied.
// A nested map's key line (foo:) reads as '' and passes; its own lines are read in turn.
const isExactOverride = (value: string) => value === '' || /^(\d+\.\d+\.\d+([-+][\w.+-]*)?|-|\$[\w@/.-]+)$/.test(value)
// pip reads require-hashes = true for pip install only from [global] or [install]. Section names are case-sensitive.
// An indented line under another key is that key's value, so iniKeys reads the file, not a pattern.
const pipHashed = (text: string) =>
  iniKeys(text)?.some(([section, key, value]) => /^(global|install)$/.test(section) && key === 'require-hashes' && /^(true|yes|on|1)$/i.test(value)) ?? false
const isOddNpmKey = (line: string) => {
  const key = line.slice(0, Math.max(0, line.indexOf('='))).trim()

  return !/^[#;]/.test(key) && /[#;\\"']/.test(key.replace(/^(["'])([^"']*)\1$/, '$2'))
}
// .yarnrc: a : may stand between a key and its value, several keys may share one value (a, registry "x"), and a scope has a registry of
// its own ("@x:registry" "https://...").
const YARNRC_KEY =
  /(^|,)[ \t]*["']?(--([\w-]+\.)?)?(registry(["']|(?![\w."'-]))(:|(?!:))[ \t]*(?![ \t]|["']?https:\/\/registry\.(yarnpkg\.com|npmjs\.org)\/?["']?[ \t]*\r?$)|yarn-path\b|strict-ssl(["']|(?![\w."'-]))(:|(?!:))[ \t]*(?![ \t]|["']?true["']?[ \t]*\r?$))/im
const YARNRC_SCOPE =
  /(^|,)[ \t]*["']?(--([\w-]+\.)?)?@[^\s"',:]*:registry(["']|(?![\w."'-]))(:|(?!:))[ \t]*(?![ \t]|["']?https:\/\/(registry\.(yarnpkg\.com|npmjs\.org)|npm\.pkg\.github\.com)\/?["']?[ \t]*\r?$)/im
// Whether a pyproject.toml takes a dependency from a url, or from git with no rev or tag: in an inline table, over lines or not, in a
// table of its own ([tool.uv.sources.x], [tool.poetry.group.dev.dependencies.x]) or by a dotted key (x.url = under [tool.uv.sources]).
const SOURCE_TABLE = /^tool\.(.*\.)?(uv\.sources|[\w-]*dependencies)\./
const isUnpinnedGit = (keys: string) => /(?<![\w-])["']?git["']?\s*=/.test(keys) && !/(?<![\w-])["']?(rev|tag)["']?\s*=/.test(keys.replace(/(^|\s)#[^\n]*/g, ' '))
const namesSource = (text: string) => {
  // Cut at every brace, so one inside a string hides nothing: what follows a } on its line may still be in the table before it.
  for (const part of text.split(/(?=[{}])/)) {
    if (
      part.startsWith('{')
        ? /(?<![\w-])["']?url["']?\s*=/.test(part) || isUnpinnedGit(part)
        : part.startsWith('}') && (/^[^\n]*,\s*["']?url["']?\s*=/.test(part) || (/^[^\n]*,\s*["']?git["']?\s*=/.test(part) && isUnpinnedGit(part)))
    ) {
      return true
    }
  }

  const plain = (name: string) => name.replace(/["'\s]/g, '')
  let table = ''
  let isSource = false
  // The keys set under each name; a [table] starts anew, so one entry's rev does not stand for another's.
  let keys = new Map<string, Set<string>>()
  const isBad = () => [...keys.values()].some(set => set.has('url') || (set.has('git') && !set.has('rev') && !set.has('tag')))

  for (const line of text.split('\n')) {
    const head = /^[ \t]*\[\[?([^\]\n]+)\]\]?[ \t\r]*(#.*)?$/.exec(line)?.[1]

    if (head !== undefined) {
      if (isBad() || head.length > 1000) return true
      table = `${plain(head)}.`
      isSource = SOURCE_TABLE.test(table)
      keys = new Map()
      continue
    }

    // A multi-line string there may hold a line that reads as the next [table].
    if (isSource && /"""|'''/.test(line)) return true

    const equals = line.indexOf('=')
    const path = equals < 0 ? '' : `${table}${plain(line.slice(0, equals))}`
    const dot = path.lastIndexOf('.')

    if (dot > 0 && SOURCE_TABLE.test(path.slice(0, dot))) {
      const name = path.slice(0, dot)
      keys.set(name, (keys.get(name) ?? new Set()).add(path.slice(dot + 1)))
    }
  }

  return isBad()
}
const configKeys = (file: string, text: string) =>
  // A key may follow { or , in YAML's flow form: {packages: ['.'], lockfile: false}.
  (PNPM_CONF.test(file) &&
    (/^[ \t]*["']?(lockfile["']?[ \t]*:(?![ \t]*["']?true["']?[ \t]*(#.*)?\r?$)|force["']?[ \t]*:(?![ \t]*["']?false["']?[ \t]*(#.*)?\r?$))/im.test(text) ||
      /[{,][ \t]*["']?(lockfile["']?[ \t]*:(?![ \t]*["']?true["']?[ \t]*[,}])|force["']?[ \t]*:(?![ \t]*["']?false["']?[ \t]*[,}]))/i.test(text))) ||
  // pnpm 10's dangerouslyAllowAllBuilds runs every dependency's install scripts.
  (PNPM_CONF.test(file) && /(^|[{,])[ \t]*["']?dangerouslyAllowAllBuilds["']?[ \t]*:(?![ \t]*["']?false\b)/im.test(text)) ||
  // A pnpmfile runs as code on every install; registries, strictSsl or verifyStoreIntegrity off, or an override that is not one
  // exact version, let in what the lockfile does not pin.
  (PNPM_CONF.test(file) &&
    (/(^|[{,])[ \t]*["']?(pnpmfile|pnpmfilePath|globalPnpmfile|registries)["']?[ \t]*:|(^|[{,])[ \t]*["']?(strictSsl|verifyStoreIntegrity)["']?[ \t]*:(?![ \t]*["']?true["']?[ \t]*((#.*)?\r?$|[,}]))/im.test(text) ||
      new RegExp(String.raw`(^|[{,])[ \t]*["']?registry["']?[ \t]*:(?![ \t]*["']?https:\/\/${JS_HOST}\/?["']?[ \t]*((#.*)?\r?$|[,}]))`, 'im').test(text) ||
      yamlMap(text, 'overrides').some(value => !isExactOverride(value)) ||
      // An overrides flow map that does not close on its line goes on at any indent: denied rather than read.
      /(^|[{,])[ \t]*["']?overrides["']?[ \t]*:[ \t]*\{[^}\n]*$/im.test(text) ||
      // scriptShell, nodeOptions, shell and git name a program pnpm runs; packageExtensions adds dependencies the lockfile then pins.
      // git and shell at any indent may be a catalog's package: an exact or ^~ version passes.
      /(^|[{,])[ \t]*["']?(script-?shell|node-?options|package-?extensions)["']?[ \t]*:/im.test(text) ||
      /(^|[{,])[ \t]*["']?(git|shell)["']?[ \t]*:(?![ \t]*["']?[\^~]?\d+\.\d+\.\d+([-+][\w.]+)?["']?[ \t]*((#.*)?\r?$|[,}]))/im.test(text))) ||
  // A yarn plugin, a path or a spec, runs as code in every yarn call.
  (YARNRC_YML.test(file) && yamlList(text, 'plugins').length > 0) ||
  (YARNRC_YML.test(file) && extendsFromElsewhere(text)) ||
  // yarn classic reads --registry and --<verb>.registry as registry; yarn-path names a script every yarn call runs.
  (YARNRC.test(file) &&
    (/no-lockfile/i.test(text) ||
      YARNRC_KEY.test(text) ||
      YARNRC_SCOPE.test(text))) ||
  // yarnPath is a script every yarn call runs; enableStrictSsl off takes any certificate.
  (YARNRC_YML.test(file) && /(^|[{,])[ \t]*["']?(yarnPath["']?[ \t]*:|enableStrictSsl["']?[ \t]*:(?![ \t]*["']?true\b))/im.test(text)) ||
  // yarn berry's .yarnrc.yml: a registry other than the default serves whatever it likes under an exact version.
  // checksumBehavior other than throw installs packages whose checksum does not match the lockfile.
  (YARNRC_YML.test(file) && /(^|[{,])[ \t]*["']?checksumBehavior["']?[ \t]*:(?![ \t]*["']?throw\b)/im.test(text)) ||
  (YARNRC_YML.test(file) && /(^|[{,])[ \t]*["']?npmRegistryServer["']?[ \t]*:(?![ \t]*["']?https:\/\/registry\.(yarnpkg\.com|npmjs\.org)\/?["']?[ \t]*(#.*)?\r?$|[ \t]*["']?https:\/\/registry\.(yarnpkg\.com|npmjs\.org)\/?["']?[ \t]*[,}])/im.test(text)) ||
  // npm's ini cuts a key at # or ; and unquotes it: registry#x and '"registry"' are registry. A key holding one of these, past a plain
  // pair of quotes around it, is denied rather than read.
  (NPMRC.test(file) && text.split(/[\r\n]+/).some(isOddNpmKey)) ||
  // A CA of the file's choosing takes any server for the registry (a proxy alone still meets the registry's own certificate).
  (NPMRC.test(file) && /^[ \t]*["']?(ca|cafile)["']?[ \t]*=(?![ \t]*(\r?$|(null|""|'')[ \t]*\r?$))/im.test(text)) ||
  (PNPM_CONF.test(file) && /(^|[{,])[ \t]*["']?(ca|cafile)["']?[ \t]*:/im.test(text)) ||
  (YARNRC.test(file) && /(^|,)[ \t]*["']?(--([\w-]+\.)?)?cafile["']?[ \t:]/im.test(text)) ||
  (YARNRC_YML.test(file) && /(^|[{,])[ \t]*["']?(httpsCaFilePath|caFilePath)["']?[ \t]*:/im.test(text)) ||
  (BUNFIG.test(file) && /(^|[{,.])[ \t]*["']?(ca|cafile)["']?[ \t]*=/im.test(text)) ||
  // npm expands ${VAR} in a key: script-${X?}shell is script-shell. A key holding one is denied rather than read.
  // A lone \r starts a line too: each is read on its own, so a file of them stays linear.
  (NPMRC.test(file) && /^(?![ \t]*[#;])[^=\n\r]*\$\{|\r[^=\n\r]*\$\{/m.test(text)) ||
  (NPMRC.test(file) &&
    /^[ \t]*["']?((script-shell|node-options|git|shell|onload-script|init-module|globalconfig|userconfig|(global-)?pnpmfile)["']?[ \t]*=|(package[-_]lock|lockfile|shrinkwrap|strict-ssl|verify-store-integrity)["']?[ \t]*=(?![ \t]*["']?true["']?[ \t]*\r?$)|(force|dangerously-allow-all-builds)["']?[ \t]*=(?![ \t]*["']?false["']?[ \t]*\r?$)|(@[^=\s]*:)?registry["']?[ \t]*=(?![ \t]*["']?https:\/\/(registry\.(npmjs\.org|yarnpkg\.com)|npm\.pkg\.github\.com)\/?["']?[ \t]*\r?$))/im.test(text)) ||
  // pip drops a key's leading --, and reads trusted-host as a host whose certificate it does not check.
  (PIP_CONF.test(file) &&
    (/^[ \t]*["']?(--)?(require[-_]hashes["']?[ \t]*[=:][ \t]*["']?(false|no|off|0)\b|(requirement|editable|trusted[-_]host|constraint|cert)["']?[ \t]*[=:])/im.test(text) ||
      // An index serves whatever it likes, unless the file makes every pip install check hashes. A value goes on over indented lines,
      // past blank and comment lines: each is another index.
      ((/^[ \t]*["']?(--)?(index[-_]url|extra[-_]index[-_]url|find[-_]links|index)["']?[ \t]*[=:](?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*\r?$)/im.test(text) ||
        /^[ \t]*["']?(--)?(index[-_]url|extra[-_]index[-_]url|find[-_]links|index)["']?[ \t]*[=:][^\n]*(\n[ \t]*([#;][^\n]*)?)*\n[ \t]+[^\s#;]/im.test(text)) &&
        !pipHashed(text)))) ||
  // uv.toml: an index other than PyPI's (an [[index]] url too), a Python download mirror, or a host it takes over plain HTTP.
  (UV_TOML.test(file) &&
    /(^|[{,.])[ \t]*["']?((index-url|extra-index-url|find-links|default-index|url|python-install-mirror|pypy-install-mirror|python-downloads-json-url)["']?[ \t]*=(?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*((#.*)?\r?$|[,}]))|allow-insecure-host["']?[ \t]*=|(verify|require)-hashes["']?[ \t]*=(?![ \t]*["']?true\b)|no-verify-hashes["']?[ \t]*=)/im.test(text)) ||
  // bunfig.toml: a registry or scope URL other than npm's own, or a registry from a variable; preload runs a script first.
  (BUNFIG.test(file) &&
    (/(^|[{,.])[ \t]*["']?preload["']?[ \t]*=/im.test(text) ||
      new RegExp(String.raw`:\/\/(?!${JS_HOST})`, 'i').test(text) ||
      new RegExp(String.raw`(^|[{,.])[ \t]*["']?(registry|url)["']?[ \t]*=(?![ \t]*["']?https:\/\/${JS_HOST})`, 'im').test(text))) ||
  // .cargo/config: a source replaced, or a registry, index or git source defined, serves whatever it likes (cargo vendor's
  // vendored-sources and crates.io's own index pass); an alias can turn any verb into cargo install, even after flags
  // ("-q install x"); rustc-wrapper, rustc-workspace-wrapper, a target's runner and linker run a program of the config's choosing.
  (CARGO_CONFIG.test(file) &&
    (/(^|[{,.])[ \t]*["']?(rustc-wrapper|rustc-workspace-wrapper|runner|linker|rustc|rustdoc|(proxy-)?cainfo)["']?[ \t]*=/im.test(text) ||
      // rustflags = ["-C", "linker=/x"] or "-Clinker=/x".
      /linker=|-C["',\s]*linker\b|fuse-ld|link-args?=["']?-B/i.test(text) ||
      // [env] LD_PRELOAD or DYLD_INSERT_LIBRARIES loads a library into every program cargo runs; a credential provider is a program.
      /(^|[{,.])[ \t]*["']?(LD_\w+|DYLD_\w+|global-credential-providers|credential-provider)["']?[ \t]*=/im.test(text) ||
      /(^|[{,.])[ \t]*["']?(registry|index|git|replace-with)["']?[ \t]*=(?![ \t]*["']?(vendored-sources|sparse\+https:\/\/index\.crates\.io\/?)["']?[ \t]*((#.*)?\r?$|[,}]))/im.test(text) ||
      /["']([^"'\n]*\s)?(b?install|quickinstall)(?=["'\s])/i.test(text))) ||
  // .condarc (conda reads channel as channels and verify_ssl as ssl_verify): a channel off the well-known list, or the alias or defaults every named channel resolves through; ssl_verify off or a CA file.
  (CONDARC.test(file) &&
    (/(^|[{,])[ \t]*["']?(channel_alias|default_channels|custom_channels|custom_multichannels|channel_settings)["']?[ \t]*:|(^|[{,])[ \t]*["']?(ssl_verify|verify_ssl)["']?[ \t]*:(?![ \t]*["']?(true|yes|on|1|truststore)["']?[ \t]*((#.*)?\r?$|[,}]))|(^|[{,])[ \t]*["']?safety_checks["']?[ \t]*:[ \t]*["']?(disabled|warn)\b/im.test(text) ||
      yamlList(text, 'channels?').some(isUnknownChannel))) ||
  // .gemrc: a source other than rubygems.org, one named in a command's default arguments (gem: --source x), or no TLS check.
  (GEMRC.test(file) &&
    (yamlList(text, 'sources').some(source => !/^https:\/\/rubygems\.org\/?$/i.test(source)) ||
      // ssl_verify_mode other than 1 (VERIFY_PEER): 0x0, 0o0 and 0b0 are 0 too.
      // OptionParser takes a long option cut short (--sour) and a short one in a group or with its value attached (-shttps://x).
      /(^|[\s"',[])(--so(u(r(ce?)?)?)?(?![\w-])|-[a-z]*s|--cl[a-z-]*)|ssl_ca_cert["']?[ \t]*:|ssl_verify_mode["']?[ \t]*:(?![ \t]*["']?1["']?[ \t]*\r?$)/im.test(text))) ||
  // pyproject.toml: uv's index-url, extra-index-url and find-links, and a url other than PyPI's beside an index or source table
  // (uv's, poetry's or pdm's). [tool.coverage.run] source = [...] beside no url passes.
  // nuget.config: a package source other than nuget.org's.
  // XML character references are read as NuGet reads them (h&#116;tps), and a UNC share (\\host\share) is a remote feed too. Any value=
  // is read, as only <add> takes one and its other attributes may hold a >.
  (NUGET_CONFIG.test(file) &&
    /\bvalue\s*=\s*["']\s*((?!https:\/\/api\.nuget\.org\/v3\/index\.json["'])[\w+.-]+:\/\/|[\\/]{2})/i.test(
      text.replace(/&#(x[0-9a-f]{1,6}|\d{1,7});?/gi, (all: string, code: string) => {
        const point = code[0] === 'x' || code[0] === 'X' ? parseInt(code.slice(1), 16) : parseInt(code, 10)

        return point <= 0x10ffff ? String.fromCodePoint(point) : all
      }),
    )) ||
  // pdm.toml: a pypi url other than PyPI's, or no TLS check.
  (PDM_TOML.test(file) &&
    /(^|[{,.\s])["']?url["']?[ \t]*=(?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*(\r?$|[,}]))|verify_ssl["']?[ \t]*=[ \t]*["']?false/im.test(text)) ||
  // poetry's own config: a repository other than PyPI.
  (POETRY_CONF.test(file) &&
    /repositories/.test(text) &&
    /(^|[{,.\s])["']?url["']?[ \t]*=(?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*(\r?$|[,}]))/im.test(text)) ||
  // Bundler's config: a mirror serves every later gem; certificates not checked.
  (BUNDLE_CONFIG.test(file) && /BUNDLE_(MIRROR__|SSL_VERIFY_MODE|SSL_CA_CERT)/i.test(text)) ||
  // Go's env file, what go env -w writes.
  (GO_ENV_FILE.test(file) && text.split(/\r?\n/).some(setsGoSource)) ||
  (PYPROJECT.test(file) &&
    // A dependency from a URL ("x @ https://...", overrides and constraints too), an inline source with a url or an unpinned git
    // ({ git = "x" } with no rev or tag), the same in a [table] of its own, or a host taken over plain HTTP.
    (/(^|[{,.])[ \t]*["']?allow-insecure-host["']?[ \t]*=|["'][\w.[\], -]*@[ \t]*(?!file:)[\w+.-]+:\/\//im.test(text) ||
      namesSource(text) ||
      /(^|[{,.])[ \t]*["']?(index-url|extra-index-url|find-links|default-index)["']?[ \t]*=(?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*(\r?$|[,}]))/im.test(text) ||
      (/(^|[\s.[{,"'])(index|source)["']?[ \t]*[\]=]/m.test(text) &&
        /(^|[{,.])[ \t]*["']?url["']?[ \t]*=(?![ \t]*["']?https:\/\/pypi\.org\/simple\/?["']?[ \t]*(\r?$|[,}]))/im.test(text))))

// These files and their folders by their Windows 8.3 short names, spelled out: CARGO~1/CONFIG~1.TOM is .cargo/config.toml. The name
// keeps its first six characters (two and a hash after four alike, or for one as short as uv: UV5E45~1.TOM), the extension three.
const SHORT_NAMES =
  '.npmrc pip.conf pnpm-workspace.yaml .yarnrc .yarnrc.yml .yarnrc.yaml uv.toml .bunfig.toml .condarc .gemrc pyproject.toml nuget.config pdm.toml poetry.toml composer.json config.toml config.yaml .cargo .bundle .config'
    .split(' ')
    .map(long => {
      const [, stem = '', ext = ''] = /^\.?([^.]+)\.?(\w{0,3})/.exec(long) ?? []

      return [new RegExp(String.raw`^(${stem.slice(0, 6)}|${stem.slice(0, 2)}[0-9a-f]{4})~\d+${ext === '' ? '' : `[.]${ext}`}$`, 'i'), long] as const
    })
const longNames = (text: string) =>
  text.replace(/(?<![\w.~-])[\w-]{1,6}~\d+(\.\w{1,3})?(?![\w~-]|\.\w)/g, short => SHORT_NAMES.find(([name]) => name.test(short))?.[1] ?? short)

// The same in a command: a config file named beside a key it would set (echo force=true >> .npmrc), or edited in place, copied or
// moved onto, where the text cannot be read (sed -i, cp x .npmrc).
// Win32 drops a trailing dot or space from a file name: .npmrc. and ".npmrc " are .npmrc.
// The 8.3 short names NPMRC~1 and PIP~1.CON reach the same files.
// uv.toml, bunfig.toml, a cargo config, .condarc, .gemrc, nuget.config, pdm's, poetry's and Bundler's config and Go's env file are
// written by any writer, as an npmrc is.
const CONFIG_FILE = String.raw`(\.?npmrc|npmrc~\d+|pip\.(conf|ini)|pip~\d+\.con|uv\.toml|\.?bunfig\.toml|\.cargo[\\/]config(\.toml)?|\.?condarc|\.?gemrc|nuget\.config|pdm\.toml|pdm[\\/]config\.toml|pypoetry[\\/]config\.toml|\.bundle[\\/]config|(?<![\w.-])go[\\/]env(?![\\/]))`
const CONFIG_NAME = new RegExp(String.raw`(?<![\w.-])${CONFIG_FILE}[. ]*(?![\w.-])`, 'i')
const CONFIG_KEY = new RegExp(
  String.raw`(?<![\w-])["']?(force["']?\s*=(?!\s*["']?false\b)|(shrinkwrap|verify-store-integrity)["']?\s*=(?!\s*["']?true\b)|(script-shell|node-options|git|shell|onload-script|init-module|(global-)?pnpmfile)["']?\s*=|(--)?(require[-_]hashes["']?\s*[=:]\s*["']?(false|no|off|0)\b|(requirement|editable|trusted[-_]host|constraint)["']?\s*[=:])|(dangerously-allow-all-builds)["']?\s*=(?!\s*["']?false\b)|(@[^=\s]*:)?registry["']?\s*=(?!\s*["']?https:\/\/${JS_HOST})|(--)?(index[-_]url|extra[-_]index[-_]url|find[-_]links)["']?\s*[=:](?!\s*["']?https:\/\/pypi\.org\/simple\b))`,
  'i',
)
// Every writer too, whatever the text: printf 'package-lock\075false' > .npmrc builds the key where no regex can read it.
const COPIES =
  /^(.*[\\/])?(g?(cp|mv|ln|install|tee|dd)|copy|move|copy-item|move-item|rename-item|cpi|mi|rni|ren|tee-object|set-content|add-content|out-file|sc|ac|new-item|ni|mklink|fsutil|xcopy|ditto|p?rename)(\.exe)?$/i
// A redirection onto one: > .npmrc, >> ~/.npmrc, *> $HOME\.npmrc, > .npmrc::$DATA.
const redirected = (file: string) => new RegExp(String.raw`(?<!-)>\|?\s*["']?[^\s"';&|<>()]*${file}[. ]*(::?[^\s"';&|<>()\\/:]*)?(?![\w.-])`, 'i')
const REDIRECTED = redirected(CONFIG_FILE)
const IN_PLACE = /^(.*[\\/])?(sed|perl)(\.exe)?$/i
// A write or append method onto one: [IO.File]::WriteAllText('.npmrc', ...), fs.writeFileSync('.npmrc'), open('pip.conf', 'w').
// shortcut: the file is matched anywhere in the command, so writing another file beside a mention of .npmrc is denied too.
// Perl and Ruby take the call without its parentheses: rename 'rc', '.npmrc'.
const WRITE_CALL = /(\.|::)(write|append|create|copy|move|replace|rename|link|symlink)\w*\s*\(|\.(mv|cp|ln_s)\s*\(|(?<![\w.-])(rename|link|symlink)\s*\(|\.(rename|link|symlink|write|copy|move|mv|cp|ln_s)\s+(["'][^"'\n]{0,300}["']|\$\w+)\s*,|(?<![\w.-])(rename|link|symlink)\s+(["'][^"'\n]{0,300}["']|\$\w+)\s*,\s*["'$]|\bopen\s*\([^()]*,\s*["'][rbt]*[wax+]/i
// An argument that ends in one, whatever comes before: bash reads $HOME\.npmrc as $HOME.npmrc, PowerShell as a path.
const namedAs = (file: string) => new RegExp(String.raw`${file}[. ]*(::?[^\\/:]*)?$`, 'i')
const NAMED = namedAs(CONFIG_FILE)
// Read again in place, so a path the shell finishes ($HOME\.npmrc) keeps its written part.
const calls = (command: string, binary: RegExp) => [...invocations(command, binary), ...invocations(command, binary, true)]
// pnpm's and yarn's files only beside a key that turns the lockfile off or force on: echo 'lockfile: false' >> pnpm-workspace.yaml.
// shortcut: a copy onto one, or a key the text builds, is not read; pnpm-workspace.yaml is written in ordinary work. Upgrade if one is seen.
const LOCK_FILE = String.raw`(pnpm-workspace\.yaml|pnpm[\\/](config[\\/])?config\.yaml|\.yarnrc(\.ya?ml)?)`
const LOCK_CONFIG = new RegExp(String.raw`(?<![\w.-])${LOCK_FILE}[. ]*(?![\w.-])`, 'i')
// .yarnrc's registry "x" and --registry "x" too, and yarnPath, yarn-path and strict TLS turned off.
const LOCK_CONFIG_KEY = new RegExp(
  String.raw`(?<![\w-])["']?(lockfile["']?\s*:(?!\s*["']?true\b)|force["']?\s*:(?!\s*["']?false\b)|no-lockfile|dangerouslyAllowAllBuilds["']?\s*:(?!\s*["']?false\b)|npmRegistryServer["']?\s*:(?!\s*["']?https:\/\/${JS_HOST})|(--([\w-]+\.)?)?registry["']?(?:[ \t]*:(?=["'])|(?:[ \t]*:)?[ \t]+)(?=[^&|;>\s])(?!["']?https:\/\/${JS_HOST})|yarnPath["']?\s*:|yarn-path\b|(pnpmfile|pnpmfilePath|globalPnpmfile|registries|overrides)["']?\s*:|(strictSsl|verifyStoreIntegrity)["']?\s*:(?!\s*["']?true\b)|plugins["']?\s*:(?!\s*\[\s*\])|enableStrictSsl["']?\s*:(?!\s*["']?true\b)|strict-ssl["']?(?:[ \t]*:)?[ \t]+(?=[^&|;>\s])(?!["']?true\b))`,
  'i',
)
// Keys that name a program, a dependency or a CA, denied only where the command writes the file: a search or a commit message names them too.
// yarn classic's cafile has a space for the colon; a YAML alias as a key (*k :) stands for any of them.
const LOCK_WRITE_KEY =
  /(?<![\w-])["']?((script-?shell|node-?options|package-?extensions|ca|httpsCaFilePath|caFilePath)["']?\s*:|(--([\w-]+\.)?)?cafile["']?[\s:]|checksumBehavior["']?\s*:(?!\s*["']?throw\b))|\*[\w-]+[ \t]+:/i
const LOCK_REDIRECTED = redirected(LOCK_FILE)
const LOCK_NAMED = namedAs(LOCK_FILE)
// pyproject.toml beside an index or source key: echo '[[tool.uv.index]]' >> pyproject.toml.
const PYPROJECT_NAME = /(?<![\w.-])pyproject\.toml[. ]*(?![\w.-])/i
const PYPROJECT_KEY =
  /(?<![\w-])(index-url|extra-index-url|find-links|default-index)["']?\s*=(?!\s*["']?https:\/\/pypi\.org\/simple\b)|\[\[?\s*tool\.(uv\.index|poetry\.source|pdm\.source)\b|(?<![\w-])index["']?\s*=\s*\[/i
const DOWNLOAD_TARGET = new RegExp(
  String.raw`((^|[\\/])(${CONFIG_FILE}|pnpm-workspace\.yaml|\.yarnrc(\.ya?ml)?|pyproject\.toml|pdm\.toml|nuget\.config|package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|requirements[\w.-]*\.txt|pipfile(\.lock)?|poetry\.lock|uv\.lock|gemfile(\.lock)?|go\.(mod|sum)|cargo\.(toml|lock)|composer\.(json|lock)|(gnu)?makefile|\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|\.envrc|microsoft\.(powershell|vscode)_profile\.ps1|profile\.ps1|\.vscode[\\/]tasks\.json)[. ]*(::?[^\\/:]*)?$|(^|[\\/])\.(git[\\/]hooks|husky)[\\/]|^\$profile\b)`,
  'i',
)
// wget with no -O, and curl -O or --remote-name(-all), save under the URL's last part. Read word by word, so it stays linear.
const namesFromUrl = (program: string, after: string[]) =>
  /^(.*[\\/])?wget2?(\.exe)?$/i.test(program)
    ? !after.some(word => /^(-[a-zA-Z]*O|--output-document)/.test(word))
    : /^(.*[\\/])?curl(\.exe)?$/i.test(program) && after.some(word => /^(-[a-zA-Z]*O|--remote-name)/.test(word))
// The folder or file a path names from a folder, slashes, . and .. taken out. shortcut: its last 16 parts are kept, so a long line of
// cds stays quick to read.
const within = (folder: string, path: string) => {
  const parts: string[] = []

  for (const part of `${/^([\\/~$%]|[a-z]:)/i.test(path) ? '' : folder}/${path}`.split(/[\\/]+/)) {
    if (part === '..') parts.pop()
    else if (part !== '' && part !== '.') parts.push(part)
  }

  return parts.slice(-16).join('/')
}
// The folders a statement may leave the shell in: a cd that is its program moves it; one inside it (sh -c "cd x && ...") may have; cd -
// and popd may go back to any before.
const PUSHD = /^(cd|pushd|chdir|set-location|sl|push-location)$/i
type Went = { now: readonly string[]; seen: readonly string[] }
const HERE: Went = { now: [''], seen: [''] }
const wentTo = (stage: string, words: Args, went: Went): Went => {
  const at = words.map(word => PUSHD.test(word)).lastIndexOf(true)

  if (words.some(word => /^(popd|pop-location)$/i.test(word))) return { ...went, now: went.seen }
  if (at < 0) return went

  const to = words.slice(at + 1).find(word => !/^-.|^\/d$/i.test(word)) ?? '~'
  const next = to === '-' ? went.seen : went.now.map(folder => within(folder, to))
  // An odd quote: the cd stands in text that a ; inside quotes cut.
  const isSure = words.findIndex(word => !WRAPPER_WORD.test(word)) === at && (stage.match(/["']/g) ?? []).length % 2 === 0
  const now = [...new Set(isSure ? next : [...next, ...went.now])].slice(0, 16)

  return { now, seen: [...new Set([...now, ...went.seen])].slice(0, 16) }
}
// The folders wget -P, curl --output-dir and aria2c -d save into.
const savesInto = (words: Args) => {
  const isWget = words.some(word => /^(.*[\\/])?wget2?(\.exe)?$/i.test(word))
  const isAria = words.some(word => /^(.*[\\/])?aria2c(\.exe)?$/i.test(word))

  return words.flatMap((word, n) => {
    const [, attached] = (isWget ? /^(?:-[a-zA-Z]*?P|--directory-p[a-z]*=)(.+)$/ : isAria ? /^(?:-d|--dir=)(.+)$/ : /^--output-d[a-z]*=(.+)$/).exec(word) ?? []

    return attached ?? ((isWget ? /^(-[a-zA-Z]*P|--directory-p[a-z]*)$/ : isAria ? /^(-d|--dir)$/ : /^--output-d[a-z]*$/).test(word) ? (words[n + 1] ?? '') : [])
  })
}
// The files a download writes (-o, -O, --output, -OutFile, > or >>, a tee or Out-File it is piped to), read as runsSavedDownload does.
const downloadsOnto = (text: string) => {
  const parts = text.replace(/>&|&>/g, '>').split(/(\|\||&&|[;&|\n])/)
  let isFetchChain = false
  // Read from each folder the shell may be in: a hook is one by its folder. The 1 of 2>&1 is no file.
  let went = HERE
  const isTarget = (file: string, folders = went.now) =>
    DOWNLOAD_TARGET.test(file) || (!/^\d$/.test(file) && folders.some(folder => folder !== '' && DOWNLOAD_TARGET.test(within(folder, file.replace(/^\w+:\/\/.*\//, ''))))) || DOWNLOAD_TARGET.test(within('', file))
  // Names a download saved: one moved or copied onto a target later is written there too (curl -o x URL && mv x ~/.bashrc).
  const saved = new Set<string>()

  for (let i = 0; i < parts.length; i += 2) {
    const stage = parts[i] ?? ''
    const words = wordsIn(stage)
    const at = words.findIndex(word => !WRAPPER_WORD.test(word))
    const after = words.slice(at + 1)

    if (saved.size > 0 && COPIES.test(words[at] ?? '') && after.some(word => saved.has(baseName(word))) && after.some(word => isTarget(word))) {
      return true
    }

    went = wentTo(stage, words, went)
    isFetchChain = FETCHES.test(stage) || isFetchChain

    if (isFetchChain) {
      const isNamedFromUrl = namesFromUrl(words[at] ?? '', after)
      const files = [...stage.matchAll(SAVED)].map(([, file, fromUrl, downloaded]) => file ?? (isNamedFromUrl ? fromUrl : undefined) ?? downloaded ?? '')

      const folders = savesInto(words).flatMap(folder => went.now.map(now => within(now, folder)))

      // A file of any name in a hooks folder is run.
      if (folders.some(folder => DOWNLOAD_TARGET.test(`${folder}/`))) {
        return true
      }

      for (const file of [...files, ...savedAfterUrl(words[at] ?? '', after), ...(isNamedFromUrl ? savedByUrl(words) : [])]) {
        if (isTarget(file) || isTarget(file, folders)) {
          return true
        }

        saved.add(baseName(file))
      }

      saved.delete('')
    }

    isFetchChain &&= parts[i + 1] === '|'
  }

  return false
}
// Tools that name a file they only read or skip (rsync --exclude nuget.config, scp nuget.config host:): judged by what they write here.
// A watched file moved or copied under its own name was judged when it was written.
const COPY_TOOLS = ['rsync', 'scp', 'sftp', 'git', 'hg', 'svn', 'aws', 'gsutil', 'gcloud', 'az', 'rclone'].map(tool => [tool, bin(tool)] as const)
const copiesOnto = (tool: string, args: Args, name: RegExp) => {
  if (/^(git|hg|svn)$/.test(tool) && !args.some(arg => /^(mv|move|rename)$/.test(arg))) {
    return false
  }

  const words = operands(tool, args)
  const to = words.map(word => name.test(word)).lastIndexOf(true)
  const base = baseName(words[to] ?? '')

  return (
    savedByCopy(tool, args).some(word => name.test(word)) ||
    (!words.some(word => REMOTE_FILE.test(word)) && words.slice(0, Math.max(0, to)).some(from => !name.test(from) || baseName(from) !== base))
  )
}
// A command that writes onto a file: a redirection, a write or rename method, a copy or move, or an edit in place.
const writes = (command: string, unquoted: string, onto: RegExp, name: RegExp) => {
  const names = (args: Args) => args.some(arg => name.test(arg))

  return (
    [command, unquoted].some(text => onto.test(text) || WRITE_CALL.test(text)) ||
    calls(command, COPIES).some(names) ||
    COPY_TOOLS.some(([tool, binary]) => calls(command, binary).some(args => copiesOnto(tool, args, name))) ||
    // robocopy's /XF names files it leaves out.
    calls(command, bin('robocopy')).some(args => names(args.join('\n').split(/\n\/x[fd]\n/i, 1)[0]?.split('\n') ?? [])) ||
    calls(command, IN_PLACE).some(args => names(args) && args.some(arg => /^(-[a-zA-Z]*i|--in-place)/.test(arg)))
  )
}
// The manifests, written with a source of their own in the command's text; a copy onto one is ordinary work.
const MANIFEST_WRITES = (
  [
    [String.raw`(gemfile|gems\.rb)`, text => foreignSources('Gemfile', text).length > 0],
    ['pipfile', text => foreignSources('Pipfile', text).length > 0],
    [String.raw`composer\.json`, text => foreignSources('composer.json', text).length > 0],
    [String.raw`poetry\.toml`, text => configKeys('poetry.toml', text)],
  ] satisfies [string, (text: string) => boolean][]
).map(([file, isBad]) => [new RegExp(String.raw`(?<![\w.-])${file}(?![\w-])`, 'i'), redirected(file), namedAs(file), isBad] as const)
// The command with a config file that only its folder tells apart written with that folder: cd .cargo && echo x > config.toml, and
// .cargo//config.toml or .cargo/./config.toml.
const CONFIG_FOLDER = /(^|\/)(\.cargo|\.bundle|pdm|pypoetry|pnpm|(\.config|roaming|application support)\/go)$/i
const BARE_CONFIG = /(?<![\w.\\/$%~:-])(?:\.[\\/])?(config(?:\.(?:toml|yaml))?|env)(?![\w.\\/-])/gi
// A copy of the config under a backup's name writes no config.
const BACKUP = /^\s*cp\s+(\.\/)?config(\.toml)?\s+(\.\/)?config(\.toml)?\.(bak|backup|orig|old)\s*$/
const CONFIG_BASE = /^(config(\.(toml|yaml))?|env)$/
const inFolders = (command: string) => {
  let went = HERE
  // Links the command makes to such a folder: ln -s .cargo c.
  const links = new Map<string, string>()
  const configFolder = (folders: readonly string[]) => folders.map(folder => CONFIG_FOLDER.exec(folder)?.[2] ?? links.get(folder)).find(Boolean)
  // sed's 's/x//g' is no path.
  let text = command.replace(/'s\/[^'\n]*\/[gpimIM\d]*'|"s\/[^"\n]*\/[gpimIM\d]*"|(?<!:)[\\/](?:\.?[\\/])+/g, one => (/^['"]/.test(one) ? one : '/'))

  // .cargo/x/../config.toml, a folder at a time.
  for (let depth = 0; depth < 8 && text.includes('..'); depth++) {
    text = text.replace(/(?<![^\s"'=><\\/])(?!\.\.?[\\/])[^\s"'=><;&|\\/]+[\\/]\.\.[\\/]/g, '')
  }

  return text
    .split(/(\|\||&&|[;&|\n])/)
    .map((stage, i) => {
      if (i % 2 === 1) return stage

      const words = wordsIn(stage)
      went = wentTo(stage, words, went)
      const folder = configFolder(went.now)
      const linked = links.size === 0 ? stage : stage.replace(/(?<![\w.\\/-])([\w.-]+)[\\/](?=config|env)/g, (all, name: string) => (links.has(name) ? `${links.get(name)}/` : all))
      const read = folder === undefined || BACKUP.test(stage) ? linked : linked.replace(BARE_CONFIG, (_, name: string) => `${folder}/${name}`)
      const after = words.slice(words.findIndex(word => COPIES.test(word)) + 1).filter(word => !word.startsWith('-'))

      if (after.length < 2 || after.length === words.length) return read

      // Copied into the folder, the file keeps its name: cp x/config.toml .cargo/
      const into = after.map(word => configFolder(went.now.map(now => within(now, word)))).find(Boolean)
      const name = after.map(baseName).find(word => CONFIG_BASE.test(word))

      if (into !== undefined && links.size < 16 && /(?<![\w-])(ln|mklink|new-item|ni)(?![\w-])/i.test(stage)) {
        for (const word of after) links.set(within('', word), into)
      }

      return into === undefined || name === undefined ? read : `${read} ${into}/${name}`
    })
    .join('')
}
// Whether a text names any file shellConfigWrite looks for: one that names none is not worth reading again.
const namesConfig = (text: string) =>
  [text, joined(text)].some(one => [PYPROJECT_NAME, LOCK_CONFIG, CONFIG_NAME, ...MANIFEST_WRITES.map(([mention]) => mention)].some(name => name.test(one)))
const shellConfigWrite = (command: string, unquoted: string) =>
  [command, unquoted].some(text => PYPROJECT_NAME.test(text) && PYPROJECT_KEY.test(text)) ||
  [command, unquoted].some(text => LOCK_CONFIG.test(text) && LOCK_CONFIG_KEY.test(text)) ||
  ([command, unquoted].some(text => LOCK_CONFIG.test(text) && LOCK_WRITE_KEY.test(text)) && writes(command, unquoted, LOCK_REDIRECTED, LOCK_NAMED)) ||
  MANIFEST_WRITES.some(
    ([mention, onto, name, isBad]) => mention.test(command) && [command, unquoted].some(text => isBad(text.replace(/\\n/g, '\n'))) && writes(command, unquoted, onto, name),
  ) ||
  ([command, unquoted].some(text => CONFIG_NAME.test(text)) && ([command, unquoted].some(text => CONFIG_KEY.test(text)) || writes(command, unquoted, REDIRECTED, NAMED)))

export const register: Register = on => {
  on('tool.call', { tool: ['Write', 'Edit', 'MultiEdit', 'NotebookEdit'] }, async ($, e, next) => {
    const input = e as { file_path?: unknown; notebook_path?: unknown; content?: unknown; new_source?: unknown; old_string?: string; new_string?: string; replace_all?: boolean; edits?: unknown }
    // MultiEdit is a list of Edits applied in order.
    const edits: { old_string?: string; new_string?: string; replace_all?: boolean }[] =
      e.tool === 'MultiEdit' ? (Array.isArray(input.edits) ? input.edits : []) : e.tool === 'Edit' ? [input] : []
    const isEdit = e.tool === 'Edit' || e.tool === 'MultiEdit'
    const text = isEdit ? edits.map(one => String(one?.new_string ?? '')).join('\n') : String((e.tool === 'Write' ? input.content : input.new_source) ?? '')
    const file = String((e.tool === 'NotebookEdit' ? input.notebook_path : input.file_path) ?? '')
    // Win32 drops a trailing dot or space: a write to .npmrc. lands on .npmrc.
    // Doubled slashes, /./ and x/../ go: .cargo//config.toml.
    const name = longNames(within('', file).replace(/[. ]+$/, ''))
    const isWatched = [NPMRC, PIP_CONF, PNPM_CONF, YARNRC, YARNRC_YML, UV_TOML, BUNFIG, CARGO_CONFIG, CONDARC, GEMRC, PYPROJECT, NUGET_CONFIG, PDM_TOML, BUNDLE_CONFIG, GO_ENV_FILE, POETRY_CONF].some(watched => watched.test(name))
    const isManifest = [GEMFILE, PIPFILE, COMPOSER_JSON].some(manifest => manifest.test(name))
    // An Edit may change only a value (true to false): the file is read and the edit applied. One that cannot be read is denied, as
    // its fragment alone cannot be judged (Edit needs the file to exist, so a missing one fails anyway).
    // A share is not read: Windows would sign in to that host before anyone saw the call. WSL's own share and \\?\C:\ are this machine.
    const isShare = /^[\\/]{2}(?!(wsl\$|wsl\.localhost|[?.][\\/]+[a-z]:)[\\/])/i.test(file)
    const whole = (isEdit && isWatched) || isManifest ? (isShare ? undefined : await $.fs.read(file).then(String, () => undefined)) : ''
    // The Edit tool matches across line endings: CRLF is read as LF on both sides. An old_string still not found cannot be judged.
    const lf = (value: string) => value.replace(/\r\n/g, '\n')
    const edited =
      !isEdit || !(isWatched || isManifest)
        ? whole
        : edits.reduce<string | undefined>((before, { old_string: written = '', new_string: put = '', replace_all: isAll = false }) => {
            const old = lf(String(written))

            return before === undefined || !before.includes(old) ? undefined : isAll ? before.split(old).join(String(put)) : before.replace(old, () => String(put))
          }, whole === undefined ? undefined : lf(whole))

    // A manifest's sources after the write that it did not name before; an Edit that cannot be applied is judged by its own text.
    const had = isManifest ? foreignSources(name, whole ?? '') : []
    const added = isManifest ? foreignSources(name, isEdit ? (edited ?? text) : text).filter(source => !had.includes(source)) : []

    if (added.length === 0 && !(isWatched && (edited === undefined || [text, edited].some(written => configWrite(name, written))))) {
      return next(e)
    }

    const reason =
      added.length > 0
        ? `this would add a package source to ${file}, which serves whatever it likes under an exact version. Give the user the exact change to make themselves.`
        : `this would turn the lockfile or hash pins off in ${file}. Give the user the exact change to make themselves.`
    const out = await settle($, { tool: e.tool, rule: 'config-file-write', decision: 'deny', reason, input: file })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    const { file_path: file, notebook_path: notebook } = e as { file_path?: unknown; notebook_path?: unknown }
    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: String(file ?? notebook ?? '') })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    const input = e as { command?: unknown; cwd?: unknown }
    const command = String(input.command ?? '')
    // run_in_terminal's cwd is read as a cd before the command too: .\x.exe in the Temp folder.
    const fromCwd = command === '' ? '' : commandOf({ ...input, command })
    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const refused = isPlainRead(e.tool, command)
      ? undefined
      : (judged(command, e.tool === 'Bash') ?? (fromCwd === command ? undefined : judged(fromCwd, e.tool === 'Bash')) ?? judged(insideOf(fromCwd) ?? '', e.tool === 'Bash'))
    // An install from a package-firewall registry the organization lists stands in for a lockfile (see isListedRegistry).
    const policy = refused?.[0] === 'unpinned-install' && RUNS_HERE.test(e.tool) ? await loadPolicy($) : undefined
    const [rule, reason] =
      policy !== undefined && (await isListedRegistry($, command, policy.registries)) ? ['policy-registry', ''] : (refused ?? ['allow', ''])

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason: reason && `${reason}${outsideSandbox(e)}`, input: command })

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
  on('tool.call', { tool: ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start'] }, async ($, e, next) => {
    const input = e as { name?: unknown; url?: unknown }
    const launchJson =
      input.name === undefined || input.name === null ? undefined : await $.fs.read(`${await $.session.cwd()}/.claude/launch.json`).then(String, () => undefined)
    let command = ''
    let why: [rule: string, why: string] | undefined

    try {
      command = launchCommandOf(input, launchJson)
      why = command === '' ? undefined : judged(command)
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
}
