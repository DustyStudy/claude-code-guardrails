import type { Hook, Register } from 'claude-code'
import { logDecision } from './decisionlog'
import { DYNAMIC, invocations, launchCommandOf } from './shell'

// A quality nudge, not a security guard: whatever it cannot read (no transcript, a line that is not JSON, a command the parser
// gives up on) it lets pass, and a hook that throws lets the stop go on.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
const EDIT_TOOLS = ['Edit', 'Write', 'MultiEdit', 'NotebookEdit']
// The browser pane's preview_start runs the command a .claude/launch.json configuration names: read as a shell line.
const PREVIEW_TOOLS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
// Prose an edit may change without a check: Markdown and other text formats (in docs/ or anywhere), a license. A .txt that
// configures a build (requirements*.txt, CMakeLists.txt) is not prose; other files in docs/ (conf.py, a site's code) count,
// and so does code named like a license (authors.py, license.ts).
const DOC = /(?:^|\/)(?!requirements[^/]*\.txt$|cmakelists\.txt$)[^/]*\.(?:md|mdx|markdown|rst|adoc|txt)$|(?:^|\/)(?:LICENSE|NOTICE|AUTHORS)(?:\.(?:mit|apache|bsd|gpl|html?))?$/i

const bin = (names: string) => new RegExp(String.raw`^(?:.*[\\/])?(?:${names})(?:\.(?:exe|cmd|bat|ps1))?$`, 'i')
// Tools that are a check whenever they run.
// Split by the one short flag that only prints: -v (or -V) is the version of the first group and verbose in the rest, -V is
// the version of the second (ctest -V is verbose), tox -l, tox -a and nox -l list the environments, ctest -N lists the tests.
const TOOLS_V = 'tsc|vue-tsc|eslint|vitest|jest|cypress|rubocop|rspec|tflint|stylelint'
const TOOLS_UPPER_V = 'biome|ruff|mypy|pytest|py\\.test|mocha|playwright|shellcheck|phpstan|oxlint'
const TOOLS_L = 'tox|nox'
const TOOLS_REST = 'pyright|ava|flake8|pylint|phpunit|golangci-lint|xcodebuild|invoke-pester'
const TOOL = bin(`${TOOLS_V}|${TOOLS_UPPER_V}|${TOOLS_L}|${TOOLS_REST}|ctest`)
// A package script or make target that checks: test, build, lint, typecheck, check, verify (and test:unit, build-prod, ...).
// A rake or rails task that checks: test, spec, test:models; not test:prepare or db:migrate.
const RAKE = /^(?:test|spec|build|lint|check)(?::(?!prepare|setup)\w+)?$/
const SCRIPT = /^(?:test|tests|build|lint|typecheck|type-check|types|tsc|check|verify)(?:[:_-]\S*)?$/i
const words = (args: string[]) => args.filter(word => word !== DYNAMIC && !word.startsWith('-'))
// A package manager's words without its options, an option that takes a value (--prefix web, -C dir, --filter x) dropping that
// value too: pnpm -r test, npm --prefix web test and npm run -s test read as test.
const VALUED = /^(?:--prefix|-C|--dir|--cwd|--filter|-F|--workspace|-w)$/
const verbs = (args: string[]) => args.filter((word, i) => word !== DYNAMIC && !word.startsWith('-') && !VALUED.test(args[i - 1] ?? ''))
// A tool's subcommand that checks nothing: playwright install, vitest list, cypress open, ruff version, playwright codegen,
// ruff rule, biome rage, golangci-lint linters, tox devenv.
const NO_CHECK_VERB = /^(?:install(?:-deps)?|init|list|open|version|help|show-report|show-trace|codegen|merge-reports|clear-cache|rule|linter|linters|rage|explain|devenv)$/i
const tool = (args: string[]) => !NO_CHECK_VERB.test(verbs(args)[0] ?? '')
// A check unless one of its words is a flag that only prints or plans: make -n, tsc -v, gradle -m.
const unless = (flag: RegExp, ok: (args: string[]) => boolean) => (args: string[]) => !args.some(word => flag.test(word)) && ok(args)
// make's flags that run no recipe, alone or clustered after flags that take no value (-kn, -nj4): -n dry run, -q question,
// -p print the database, -t touch, -v version; a long one may be cut short (--just-p).
const MAKE_DRY = /^(?:-[BbdeikLrRsSw]*[npqtv]|--(?:dr|just-p|rec|que|tou|print-da))/
// Each tool and when a call to it is a check. Also reached through npx, yarn, npm exec, bundle exec and python -m, which run
// what follows them.
const TOOL_CHECKS: [RegExp, (args: string[]) => boolean][] = [
  [bin(TOOLS_V), unless(/^-v$/i, tool)],
  [bin(TOOLS_UPPER_V), unless(/^-V+$/, tool)],
  [bin(TOOLS_L), unless(/^-[la]$/, tool)],
  [bin('ctest'), unless(/^(?:-N|--show-only(?:=.*)?|--print-labels)$/, tool)],
  [bin(TOOLS_REST), tool],
]
// A tool named as a word of another program's call (npx tsc -v, yarn eslint ., python -m pytest -V): the words after it decide.
const runsTool = (args: string[], name: string) => TOOL_CHECKS.some(([binary, ok]) => binary.test(name) && ok(args.slice(args.indexOf(name) + 1)))
// rake's flags that run no task: -n dry run, -P prerequisites, -D describe, -W where. Not rails: rails test -n NAME runs one test.
const RAKE_DRY = /^(?:-[nPDW]|--prereqs|--describe)$/
// Each program and when a call to it is a check, read from its words that are not options.
const CHECKS: [RegExp, (args: string[]) => boolean][] = [
  ...TOOL_CHECKS,
  [
    bin('npm|pnpm|yarn|bun'),
    args => {
      // yarn workspace web test: the verb follows the workspace's name; yarn workspaces foreach -A run test runs it in each.
      const found = verbs(args)

      if (/^workspaces$/i.test(found[0] ?? '')) {
        return /^(?:foreach|run)$/i.test(found[1] ?? '') && found.slice(2).some(word => SCRIPT.test(word))
      }

      const [verb = '', next = ''] = /^workspace$/i.test(found[0] ?? '') ? found.slice(2) : found

      return (
        /^(?:t|tst|test)$/i.test(verb) ||
        (/^(?:run|run-script|rum|urn)$/i.test(verb) && SCRIPT.test(next)) ||
        (/^(?:exec|dlx|x)$/i.test(verb) && runsTool(args, next)) ||
        // yarn build, pnpm lint, bun test: a script by name, or a tool from node_modules/.bin.
        (!/^(?:ci|install|i|add)$/i.test(verb) && (TOOL.test(verb) ? runsTool(args, verb) : SCRIPT.test(verb)))
      )
    },
  ],
  // npx vitest, but not npx playwright install, npx jest --init or npx vitest list; npx turbo run test, npx nx test app.
  [bin('npx|bunx|pnpx'), args => runsTool(args, verbs(args)[0] ?? '') || (/^(?:turbo|nx)$/i.test(verbs(args)[0] ?? '') && verbs(args).slice(1).some(word => SCRIPT.test(word)))],
  [bin('turbo|nx'), args => verbs(args).some(word => SCRIPT.test(word))],
  [bin('php'), args => (args[args.indexOf('artisan') + 1] ?? '') === 'test' && args.includes('artisan')],
  [
    bin('bundle'),
    args => {
      const [verb, program = '', task = ''] = verbs(args)

      return verb === 'exec' && ((/^(?:rspec|rubocop)$/.test(program) && runsTool(args, program)) || (/^(?:rake|rails)$/.test(program) && RAKE.test(task) && !(program === 'rake' && args.some(word => RAKE_DRY.test(word)))))
    },
  ],
  [bin('rake'), unless(RAKE_DRY, args => words(args).some(word => RAKE.test(word)))],
  [bin('rails'), args => words(args).some(word => RAKE.test(word))],
  [bin('sbt'), args => words(args).some(word => /^(?:test|testOnly|testQuick|compile|Test\/compile)$/.test(word))],
  [bin('dart|flutter'), args => /^(?:test|analyze|compile|build)$/i.test(verbs(args)[0] ?? '') || (verbs(args)[0] === 'format' && args.includes('--set-exit-if-changed'))],
  [bin('mix'), args => /^(?:test|compile)$/i.test(verbs(args)[0] ?? '') || (verbs(args)[0] === 'format' && args.includes('--check-formatted'))],
  [bin('node'), args => args.includes('--test')],
  [bin('deno'), ([verb = '']) => /^(?:test|check|lint)$/i.test(verb)],
  [bin('python[\\d.]*|py'), args => args.some((word, i) => (word === '-m' && runsTool(args.slice(i + 1), args[i + 1] ?? '')) || /^-munittest$/.test(word) || (/^-m(?:pytest|mypy)$/.test(word) && runsTool([word.slice(2), ...args.slice(i + 1)], word.slice(2)))) || (args[args.indexOf('-m') + 1] ?? '') === 'unittest'],
  // go build -n prints the commands, go test -list=. the tests.
  [bin('go'), unless(/^--?(?:n|list=.*)$/, ([verb = '']) => /^(?:test|build|vet)$/i.test(verb))],
  [bin('cargo'), ([verb = '']) => /^(?:test|t|build|b|check|c|clippy|nextest)$/i.test(verb)],
  [bin('dotnet'), ([verb = '']) => /^(?:test|build)$/i.test(verb)],
  [bin('mvn|mvnw'), args => words(args).some(word => /^(?:test|verify|package|install)$/i.test(word))],
  // gradle help --task test describes the task; -m is the dry run.
  [bin('gradle|gradlew'), unless(/^-m$/, args => words(args)[0] !== 'help' && words(args).some(word => /^(?:.*:)?(?:test|build|check)$/i.test(word)))],
  // A bare make runs the default target, which is usually the build.
  [bin('g?make'), unless(MAKE_DRY, args => words(args).length === 0 || SCRIPT.test(words(args)[0] ?? ''))],
  // just -l and task -l list the recipes, -n is the dry run, just --show test (-s) prints one, task -i makes a Taskfile; alone
  // or clustered after flags that take no value (just -vn). task -s is silent.
  [bin('just'), unless(/^(?:-[quv]*[nles]|--(?:summary|dump|show|evaluate|variables|edit|groups|man|changelog)$)/, args => words(args).length === 0 || SCRIPT.test(words(args)[0] ?? ''))],
  [bin('task'), unless(/^(?:-[cfgpsvwxy]*[nlai]|--(?:summary|status|list-all)$)/, args => words(args).length === 0 || SCRIPT.test(words(args)[0] ?? ''))],
  // The subcommand is the first word: terraform show plan and terraform workspace select test check nothing.
  [bin('terraform|tofu'), args => /^(?:validate|plan|test)$/i.test(words(args)[0] ?? '')],
  [bin('swift|bazel|bazelisk'), ([verb = '']) => /^(?:test|build)$/i.test(verb)],
  [bin('cmake'), args => args.includes('--build')],
  [bin('claude'), ([verb = '', next = '']) => verb === 'plugin' && /^(?:test|validate)$/.test(next)],
  [bin('pre-commit'), ([verb = '']) => verb === 'run'],
]

// The files a shell command writes: a redirect's target, tee's, Set-Content's and the like, the file sed -i or perl -i edits, and
// cp's or mv's destination. '' is a file it writes but does not name plainly.
// A > inside a quoted string (jq '.n > 1', python -c 'print(2>1)', a commit message) is text, so quoted spans are blanked first,
// all but a redirect's own quoted target (> "src/a.py").
// shortcut: a script that writes files (python -c, node -e, git apply) is not seen, and a > in a heredoc body reads as a
// redirect; upgrade to the parser's own redirect list if either matters.
// Read the way the command's shell reads them, or a quote that is text (it\'s, 'C:\', "C:\" in PowerShell) pairs with a later
// one and hides the redirect between them. Bash: \x outside quotes is one character, '...' has no escapes, "..." has \x.
// $'...' has \x too. PowerShell: no backslash escapes; '' and "" double a quote, a backtick escapes in "..." and outside quotes.
// A comment (# after a space or at the start of a line) runs to the end of its line, quotes in it and all.
const QUOTED_BASH = /\\[\s\S]|(?<![^\s;&|()])#[^\n]*|(?<!>\s*)(?:\$'(?:\\[\s\S]|[^'\\])*'|'[^']*'|"(?:\\[\s\S]|[^"\\])*")/g
const QUOTED_POWERSHELL = /`[\s\S]|(?<![^\s;&|(){}])#[^\n]*|(?<!>\s*)(?:'(?:''|[^'])*'|"(?:`[\s\S]|""|[^"`])*")/g
// The shell a tool runs: one whose shell is not known (a terminal server, a preview's launch command) is read both ways.
const BASH_TOOLS = ['Bash', 'Monitor', 'mcp__workspace__bash']
const REDIRECT = /(?<![<>=-])(?:\b\d|&|\*)?>>?(?!&)\|?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|()<>"'`]+))/g
const NOWHERE = /^(?:\/dev\/(?:null|stdout|stderr)|\$null|nul)$/i
const VALUE_OPTION = /^-(?:path|filepath|literalpath|destination)$/i
const SCRIPT_OPTION = /^(?:-[a-zA-Z0-9]*[ef]|--expression|--file)$/
// cp's and mv's -t, alone or after common flags that take no value (cp -vt dir a); what follows the t is the directory (-tdir).
const TARGET_OPTION = /^(?:-[fiRruv]*t|--target-directory)(?:=?(.+))?$/
const shellWrites = (command: string, tool: string): string[] => {
  const isPowerShell = tool === 'PowerShell'
  const targets = [...(isPowerShell ? [] : [QUOTED_BASH]), ...(BASH_TOOLS.includes(tool) ? [] : [QUOTED_POWERSHELL])]
    .flatMap(quoted => [...command.replace(quoted, span => (!/^[\\`]/.test(span) ? "''" : /[>"']/.test(span[1] ?? '') ? '_' : span)).matchAll(REDIRECT)])
    .map(match => match[1] ?? match[2] ?? match[3] ?? '')
    .filter(target => !NOWHERE.test(target))
  const named = (binary: RegExp, pick: (args: string[]) => string[]) =>
    invocations(command, binary).flatMap(args => {
      const at = args.findIndex(word => VALUE_OPTION.test(word))
      const files = at >= 0 ? [args[at + 1] ?? ''] : pick(words(args))

      return files.length === 0 ? [''] : files
    })

  try {
    return [
      ...targets,
      // tee writes every file it names; Set-Content's second word is the value.
      ...named(bin('tee|tee-object'), files => files),
      ...named(bin('set-content|add-content|out-file|sc|ac'), files => files.slice(0, 1)),
      // Every file sed -i or perl -i names (perl -0pi too): the words after the script, which is the first word unless -e or -f
      // gave it (-e s/a/b/, -es/a/b/, --expression=s/a/b/). A word the shell fills in ($(git ls-files)) is a file not named.
      ...invocations(command, bin('g?sed|perl'), true)
        .filter(args => args.some(word => /^-[a-z0-9]*i/i.test(word) || word.startsWith('--in-place')))
        .flatMap(args => {
          const scripted = args.some(word => SCRIPT_OPTION.test(word) || (word !== DYNAMIC && /^(?:-[a-hj-zA-Z0-9]*[ef].|--expression=|--file=)/.test(word)))
          const files = args.filter((word, i) => word !== '' && (word === DYNAMIC || !word.startsWith('-')) && !SCRIPT_OPTION.test(args[i - 1] ?? '')).slice(scripted ? 0 : 1)

          return files.length === 0 ? [''] : files.map(file => (file === DYNAMIC ? '' : file))
        }),
      // The destination: -Destination's or -t's value (Copy-Item -Path a -Destination b, -Dest:b, cp -t dir a, cp -vt dir a,
      // cp -tdir a), or the last word.
      ...invocations(command, bin('cp|mv|copy-item|move-item|copy|move|cpi|mi')).map(args => {
        const option = [/^-des[a-z]*(?::(.+))?$/i, TARGET_OPTION].find(one => args.some(word => one.test(word)))
        const at = args.findIndex(word => option?.test(word))

        return at >= 0 ? (option?.exec(args[at] ?? '')?.[1] ?? args[at + 1] ?? '') : (words(args).at(-1) ?? '')
      }),
    ]
  } catch {
    return targets
  }
}

// A call that only prints its version, help or the tests it would run checks nothing; nor does looking a tool up (command -v pytest).
// -V is not here: mvn -V prints the version and still builds, ctest -V is verbose.
// terraform and go spell help -help; npm test --ignore-scripts runs no script. Any --list... lists (--list-tests, --listenvs-all,
// --list-sessions) but tsc's --listFiles and --listEmittedFiles, which compile; any --help... is help (pylint --help-msg=x).
const NOT_RUN = /^(?:--version|-version|--help[\w-]*(?:=.*)?|-help|-usage|-h|--collect-only|--collectonly|--co|--fixtures|--fixtures-per-test|--markers|--setup-plan|--cache-show|--list(?!(?:Emitted)?Files$)[\w-]*(?:=.*)?|-list|--showConfig|--showconfig|--show-settings|--show-files|--show-cops|-showsdks|-showBuildSettings|-showdestinations|-showTestPlans|--print-config|--inspect-config|--env-info|--clearCache|--init|--generate-rcfile|--dry-run|-dry-run|--dry|--notest|--install-only|-T|--tasks|--ignore-scripts)$/
const LOOKUP = /\b(?:command\s+-[vV]|which|where(?:\.exe)?|get-command|gcm|type)\s+[^\s;&|]+/gi
// A wrapper's call that runs nothing it names: a package added or installed (uv add pytest, uv -q pip install ruff, poetry add
// pytest, sudo pip install pytest, sudo npm install -g eslint, sudo apt-get install -y make), words only printed (time echo npm
// test, xargs echo npm test), a run on another machine (ssh host npm test). The parser takes any word after a wrapper for the
// program it runs, so these are cut first. A $( or a backtick ends the cut: a substitution among the words may still run a
// check (echo "$(npm test)"). Words piped to a shell are left, since it runs them (echo 'npm test' | sh), and so is a value (X=echo).
// shortcut: other programs after a wrapper still count (sudo cat pytest, time git commit -m 'npm test'); read the wrapper's
// program in place if that bites.
const NOT_A_RUN =
  /(?<![\w.$@%\\/=-])(?:(?:uv|poetry|pdm|pipenv|conda|mamba|micromamba|pixi|rye|hatch)(?:\.exe)?(?:\s+-[^\s;&|]+)*\s+(?:add|remove|install|uninstall|sync|lock|update|upgrade|pip|init|venv|tool\s+(?:install|uninstall|upgrade|list))|(?:pip[\d.]*|pipx|npm|pnpm|yarn|bun|gem|cargo|go)(?:\.exe|\.cmd)?(?:\s+-[^\s;&|]+)*\s+(?:install|i|add|uninstall|remove)|(?:apt|apt-get|aptitude|dnf|yum|zypper|apk|pacman|brew|choco|winget|scoop|snap)(?:\.exe)?|echo|printf|write-output|write-host|ssh(?:\.exe)?)(?=\s)(?![^;&|\n]*\|\s*(?:\S+\s+)?\S*sh\b)(?:[^;&|\n$`]|\$(?!\())*/gi
// npx -p eslint cowsay fetches eslint and runs cowsay.
const NPX_PACKAGE = /(?<=(?<![\w.-])(?:npx|pnpx|bunx)(?:\.cmd|\.exe)?\s(?:[^;&|\n]*\s)?)(?:-p|--package)(?:=|\s+)[^\s;&|]+/gi
const isCheck = (command: string, extra: RegExp | undefined) => {
  if (extra?.test(command)) {
    return true
  }

  try {
    return CHECKS.some(([binary, ok]) =>
      invocations(command.replace(LOOKUP, ':').replace(NOT_A_RUN, ':').replace(NPX_PACKAGE, ''), binary).some(args => !args.some(word => NOT_RUN.test(word)) && ok(args.filter(word => word !== DYNAMIC))),
    )
  } catch {
    return false
  }
}

// Paths compared with / and in lower case; Git Bash's /c/ is C:/.
// . and .. are resolved and // is one /, so C:/repos/other/../app/src/a.ts is inside C:/repos/app.
const norm = (path: string) => {
  const out: string[] = []

  for (const [i, part] of path.replace(/\\/g, '/').replace(/^\/([a-z])\//i, '$1:/').toLowerCase().split('/').entries()) {
    if (part === '.' || (part === '' && i > 0)) {
      continue
    }

    if (part === '..' && out.length > 0 && !/^(?:\.\.|[a-z]:|)$/.test(out.at(-1) ?? '')) {
      out.pop()
    } else {
      out.push(part)
    }
  }

  return out.join('/')
}
// A change that counts: not prose, and inside the project (a relative path is), so notes, memory and scratch files outside it pass.
const counts = (file: string, cwd: string) => {
  // $PWD/src/a.py is the relative src/a.py, and so is "$(pwd)/src/a.py" or one under $CLAUDE_PROJECT_DIR.
  const path = norm(file.replace(/^["']|["']$/g, '').replace(/^\$(?:\{?(?:PWD|CLAUDE_PROJECT_DIR)\}?|\(pwd\))[\\/]/i, ''))
  const root = norm(cwd)
  const isAbsolute = /^(?:[a-z]:)?\/|^~|^\$/i.test(path)

  return !DOC.test(path.startsWith(`${root}/`) ? path.slice(root.length + 1) : path) && (!isAbsolute || path.startsWith(`${root}/`))
}

type Block = { type?: string; id?: string; name?: string; input?: Record<string, unknown>; tool_use_id?: string; is_error?: boolean; content?: unknown }
type Entry = { type?: string; promptId?: string; isMeta?: boolean; message?: { content?: unknown } }

const textOf = (content: unknown): string =>
  typeof content === 'string' ? content : Array.isArray(content) ? content.map(part => textOf((part as Block)?.content ?? (part as { text?: unknown })?.text)).join('\n') : ''

/** Why this turn should not end yet, or undefined: a change to the project and no passing check after it. */
export const unverified = (
  transcript: string,
  cwd: string,
  promptId?: string,
  extra?: RegExp,
  launchJson?: string,
): { rule: string; change: string; why: string } | undefined => {
  // This turn only: a change an earlier turn left unchecked was named then. The turn opens at the first line that carries its
  // promptId (the prompt; assistant entries carry none), found in the raw text so only the turn's lines are parsed.
  const at = promptId === undefined ? -1 : transcript.indexOf(`"promptId":${JSON.stringify(promptId)}`)
  const parse = (text: string) =>
    text.split('\n').flatMap(line => {
      try {
        return [JSON.parse(line) as Entry]
      } catch {
        return []
      }
    })
  const entries = parse(at < 0 ? transcript : transcript.slice(transcript.lastIndexOf('\n', at) + 1))
  // With no promptId to find, the turn starts at the last prompt the person typed: a user entry whose content is text.
  const prompt = at < 0 ? entries.findLastIndex(entry => entry.type === 'user' && typeof entry.message?.content === 'string' && !entry.isMeta) : 0
  const turn = entries.slice(Math.max(prompt, 0))
  const blocks = (entry: Entry) => (Array.isArray(entry.message?.content) ? (entry.message.content as Block[]) : [])
  const results = new Map(turn.flatMap(blocks).filter(block => block?.type === 'tool_result').map(block => [block.tool_use_id, block]))
  const uses = turn.filter(entry => entry.type === 'assistant').flatMap(blocks).filter(block => block?.type === 'tool_use')
  // A failed command: an error result, or one that opens with its non-zero exit code.
  const passed = (id?: string) => {
    const result = results.get(id)

    return result !== undefined && result.is_error !== true && !/^Exit code [1-9]/.test(textOf(result.content))
  }
  let change: string | undefined
  let check: { command: string; isPassed: boolean } | undefined

  // A preview's launch command, read from launch.json as it is at the stop; one that cannot be read is skipped.
  const launched = (input: Record<string, unknown>) => {
    try {
      return launchCommandOf(input, launchJson)
    } catch {
      return ''
    }
  }

  for (const use of uses) {
    const input = PREVIEW_TOOLS.includes(use.name ?? '') ? { command: launched(use.input ?? {}) } : (use.input ?? {})

    if (EDIT_TOOLS.includes(use.name ?? '')) {
      const file = String(input.file_path ?? input.notebook_path ?? '')

      if (passed(use.id) && counts(file, cwd)) {
        change = file
        check = undefined
      }
    } else if ((SHELL_TOOLS.includes(use.name ?? '') || PREVIEW_TOOLS.includes(use.name ?? '')) && typeof input.command === 'string' && input.command !== '') {
      const written = shellWrites(input.command, use.name ?? '').find(file => file === '' || counts(file, cwd))

      if (written !== undefined) {
        change = written || 'a file from a shell command'
        check = undefined
      }

      // A preview starts a server and reports success when it starts: it is no check, whatever it runs.
      if (!PREVIEW_TOOLS.includes(use.name ?? '') && isCheck(input.command, extra)) {
        check = { command: input.command, isPassed: passed(use.id) }
      }
    }
  }

  if (change === undefined || check?.isPassed) {
    return undefined
  }

  const short = (command: string) => (command.length > 80 ? `${command.slice(0, 77)}...` : command).replace(/\s+/g, ' ')

  return check === undefined
    ? {
        rule: 'no-check',
        change,
        why: `you changed ${change} in this turn and ran no test, build, lint or typecheck after the last change. Run the project's tests or build now and report the result. If there is nothing to run or you cannot run it, say plainly in your reply that the change is not verified.`,
      }
    : {
        rule: 'check-failed',
        change,
        why: `the last check after your change failed: ${short(check.command)}. Fix it and run it again, or say plainly in your reply that it fails.`,
      }
}

// The block's text, or undefined to let the turn end. A function at the top of the file, so the engine can follow $ into it.
async function verdict(
  $: Parameters<Hook<'classic.Stop'>>[0],
  event: 'Stop' | 'SubagentStop',
  path: string | undefined,
  e: { stop_hook_active: boolean; cwd: string; prompt_id?: string },
): Promise<string | undefined> {
  // Never twice in a row: a stop this hook already sent back goes through.
  if (e.stop_hook_active || !path) {
    await logDecision($, { tool: event, rule: 'allow', decision: 'allow', reason: e.stop_hook_active ? 'sent back once already' : 'no transcript' })

    return undefined
  }

  const pattern = await $.env.get('DONE_CHECK_COMMANDS').catch(() => undefined)
  let extra: RegExp | undefined

  try {
    extra = pattern ? new RegExp(pattern, 'i') : undefined
  } catch {
    extra = undefined
  }

  const transcript = await $.fs.read(path).then(String, () => '')
  const launchJson = await $.fs.read(`${e.cwd}/.claude/launch.json`).then(String, () => undefined)
  const found = unverified(transcript, e.cwd, e.prompt_id, extra, launchJson)

  if (found === undefined) {
    await logDecision($, { tool: event, rule: 'allow', decision: 'allow', reason: 'no unchecked change' })

    return undefined
  }

  const { rule, change, why } = found
  // The changed file's path is the input; the transcript and the command are never logged.
  const input = change.startsWith('a file from') ? undefined : change
  // The failed check's text may hold a password the log's redact() has no shape for; the block shown to the model names it.
  const reason = rule === 'check-failed' ? 'the last check after your change failed.' : why

  if (/^(?:1|true|yes|warn)$/i.test((await $.env.get('DONE_CHECK_WARN').catch(() => undefined)) ?? '')) {
    $.ui.log(`${$.plugin.name}: ${why}`)
    await logDecision($, { tool: event, rule, decision: 'warn', reason, input })

    return undefined
  }

  await logDecision($, { tool: event, rule, decision: 'deny', reason, input })

  return `${$.plugin.name}: ${why}`
}

export const register: Register = on => {
  on('classic.Stop', async ($, e, next) => {
    const block = await verdict($, 'Stop', e.transcript_path, e)
    const ran = await next(e)

    return block === undefined || ran.block !== undefined ? ran : { ...ran, block }
  }).catch(($, e, next) => next(e))

  // A subagent's own transcript: its whole run is one task.
  on('classic.SubagentStop', async ($, e, next) => {
    const block = await verdict($, 'SubagentStop', e.agent_transcript_path, { ...e, prompt_id: undefined })
    const ran = await next(e)

    return block === undefined || ran.block !== undefined ? ran : { ...ran, block }
  }).catch(($, e, next) => next(e))
}
