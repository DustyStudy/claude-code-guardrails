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
// configures a build (requirements*.txt, CMakeLists.txt) is not prose; other files in docs/ (conf.py, a site's code) count.
const DOC = /(?:^|\/)(?!requirements[^/]*\.txt$|cmakelists\.txt$)[^/]*\.(?:md|mdx|markdown|rst|adoc|txt)$|(?:^|\/)(?:LICENSE|NOTICE|AUTHORS)(?:\.\w+)?$/i

const bin = (names: string) => new RegExp(String.raw`^(?:.*[\\/])?(?:${names})(?:\.(?:exe|cmd|bat|ps1))?$`, 'i')
// Tools that are a check whenever they run.
const TOOLS = 'tsc|vue-tsc|eslint|oxlint|biome|ruff|mypy|pyright|pytest|py\\.test|vitest|jest|mocha|ava|playwright|cypress|tox|nox|flake8|pylint|rubocop|rspec|phpunit|phpstan|shellcheck|tflint|golangci-lint|ctest|xcodebuild|stylelint|invoke-pester'
const TOOL = bin(TOOLS)
// A package script or make target that checks: test, build, lint, typecheck, check, verify (and test:unit, build-prod, ...).
// A rake or rails task that checks: test, spec, test:models; not test:prepare or db:migrate.
const RAKE = /^(?:test|spec|build|lint|check)(?::(?!prepare|setup)\w+)?$/
const SCRIPT = /^(?:test|tests|build|lint|typecheck|type-check|types|tsc|check|verify)(?:[:_-]\S*)?$/i
const words = (args: string[]) => args.filter(word => word !== DYNAMIC && !word.startsWith('-'))
// A package manager's words without its options, an option that takes a value (--prefix web, -C dir, --filter x) dropping that
// value too: pnpm -r test, npm --prefix web test and npm run -s test read as test.
const VALUED = /^(?:--prefix|-C|--dir|--cwd|--filter|-F|--workspace|-w)$/
const verbs = (args: string[]) => args.filter((word, i) => word !== DYNAMIC && !word.startsWith('-') && !VALUED.test(args[i - 1] ?? ''))
// Each program and when a call to it is a check, read from its words that are not options.
const CHECKS: [RegExp, (args: string[]) => boolean][] = [
  // Also reached through npx, bunx and pnpx, which run what follows them: playwright install, vitest list, cypress open are no check.
  [TOOL, args => !/^(?:install(?:-deps)?|init|list|open)$/i.test(verbs(args)[0] ?? '')],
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
        (/^(?:exec|dlx|x)$/i.test(verb) && TOOL.test(next)) ||
        // yarn build, pnpm lint, bun test: a script by name, or a tool from node_modules/.bin.
        (!/^(?:ci|install|i|add)$/i.test(verb) && (SCRIPT.test(verb) || TOOL.test(verb)))
      )
    },
  ],
  // npx vitest, but not npx playwright install, npx jest --init or npx vitest list; npx turbo run test, npx nx test app.
  [bin('npx|bunx|pnpx'), args => (TOOL.test(verbs(args)[0] ?? '') && !/^(?:install(?:-deps)?|init|list|open)$/i.test(verbs(args)[1] ?? '')) || (/^(?:turbo|nx)$/i.test(verbs(args)[0] ?? '') && verbs(args).slice(1).some(word => SCRIPT.test(word)))],
  [bin('turbo|nx'), args => verbs(args).some(word => SCRIPT.test(word))],
  [bin('php'), args => (args[args.indexOf('artisan') + 1] ?? '') === 'test' && args.includes('artisan')],
  [bin('bundle'), args => verbs(args)[0] === 'exec' && (/^(?:rspec|rubocop)$/.test(verbs(args)[1] ?? '') || (/^(?:rake|rails)$/.test(verbs(args)[1] ?? '') && RAKE.test(verbs(args)[2] ?? '')))],
  [bin('rake|rails'), args => words(args).some(word => RAKE.test(word))],
  [bin('sbt'), args => words(args).some(word => /^(?:test|testOnly|testQuick|compile|Test\/compile)$/.test(word))],
  [bin('dart|flutter'), args => /^(?:test|analyze|compile|build)$/i.test(verbs(args)[0] ?? '') || (verbs(args)[0] === 'format' && args.includes('--set-exit-if-changed'))],
  [bin('mix'), args => /^(?:test|compile)$/i.test(verbs(args)[0] ?? '') || (verbs(args)[0] === 'format' && args.includes('--check-formatted'))],
  [bin('node'), args => args.includes('--test')],
  [bin('deno'), ([verb = '']) => /^(?:test|check|lint)$/i.test(verb)],
  [bin('python[\\d.]*|py'), args => args.some((word, i) => word === '-m' && TOOL.test(args[i + 1] ?? '') || /^-m(?:pytest|unittest|mypy)$/.test(word)) || (args[args.indexOf('-m') + 1] ?? '') === 'unittest'],
  [bin('go'), ([verb = '']) => /^(?:test|build|vet)$/i.test(verb)],
  [bin('cargo'), ([verb = '']) => /^(?:test|t|build|b|check|c|clippy|nextest)$/i.test(verb)],
  [bin('dotnet'), ([verb = '']) => /^(?:test|build)$/i.test(verb)],
  [bin('mvn|mvnw'), args => words(args).some(word => /^(?:test|verify|package|install)$/i.test(word))],
  [bin('gradle|gradlew'), args => words(args).some(word => /^(?:.*:)?(?:test|build|check)$/i.test(word))],
  // A bare make runs the default target, which is usually the build.
  [bin('g?make|just|task'), args => words(args).length === 0 || SCRIPT.test(words(args)[0] ?? '')],
  [bin('terraform|tofu'), args => words(args).some(word => /^(?:validate|plan|test)$/i.test(word))],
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
const QUOTED = /(?<!>\s*)(["'])(?:\\.|(?!\1)[^\\])*\1/g
const REDIRECT = /(?<![<>=-])(?:\b\d|&|\*)?>>?(?!&)\|?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|()<>"'`]+))/g
const NOWHERE = /^(?:\/dev\/(?:null|stdout|stderr)|\$null|nul)$/i
const VALUE_OPTION = /^-(?:path|filepath|literalpath|destination)$/i
const shellWrites = (command: string): string[] => {
  const targets = [...command.replace(QUOTED, "''").matchAll(REDIRECT)].map(match => match[1] ?? match[2] ?? match[3] ?? '').filter(target => !NOWHERE.test(target))
  const named = (binary: RegExp, pick: (args: string[]) => string[]) =>
    invocations(command, binary).flatMap(args => {
      const at = args.findIndex(word => VALUE_OPTION.test(word))
      const files = at >= 0 ? [args[at + 1] ?? ''] : pick(words(args))

      return files.length === 0 ? [''] : files
    })

  try {
    return [
      ...targets,
      ...named(bin('tee|tee-object|set-content|add-content|out-file|sc|ac'), files => files.slice(0, 1)),
      ...invocations(command, bin('g?sed|perl'))
        .filter(args => args.some(word => /^-[a-z]*i/i.test(word) || word.startsWith('--in-place')))
        .map(args => words(args).at(-1) ?? ''),
      ...named(bin('cp|mv|copy-item|move-item|copy|move|cpi|mi'), files => files.slice(-1)),
    ]
  } catch {
    return targets
  }
}

// A call that only prints its version, help or the tests it would run checks nothing; nor does looking a tool up (command -v pytest).
// -V is not here: mvn -V prints the version and still builds, ctest -V is verbose.
const NOT_RUN = /^(?:--version|--help|-h|--collect-only|--co|--list|-list|--listTests|--showConfig|--print-config|--init|--dry-run|--dry|-T|--tasks)$/
const LOOKUP = /\b(?:command\s+-[vV]|which|where(?:\.exe)?|get-command|gcm|type)\s+[^\s;&|]+/gi
const isCheck = (command: string, extra: RegExp | undefined) => {
  if (extra?.test(command)) {
    return true
  }

  try {
    return CHECKS.some(([binary, ok]) =>
      invocations(command.replace(LOOKUP, ':'), binary).some(args => !args.some(word => NOT_RUN.test(word)) && ok(args.filter(word => word !== DYNAMIC))),
    )
  } catch {
    return false
  }
}

// Paths compared with / and in lower case; Git Bash's /c/ is C:/.
const norm = (path: string) => path.replace(/\\/g, '/').replace(/^\/([a-z])\//i, '$1:/').toLowerCase()
// A change that counts: not prose, and inside the project (a relative path is), so notes, memory and scratch files outside it pass.
const counts = (file: string, cwd: string) => {
  const path = norm(file.replace(/^["']|["']$/g, ''))
  const root = norm(cwd).replace(/\/+$/, '')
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
      const written = shellWrites(input.command).find(file => file === '' || counts(file, cwd))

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

  if (/^(?:1|true|yes|warn)$/i.test((await $.env.get('DONE_CHECK_WARN').catch(() => undefined)) ?? '')) {
    $.ui.log(`${$.plugin.name}: ${why}`)
    await logDecision($, { tool: event, rule, decision: 'warn', reason: why, input })

    return undefined
  }

  await logDecision($, { tool: event, rule, decision: 'deny', reason: why, input })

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
