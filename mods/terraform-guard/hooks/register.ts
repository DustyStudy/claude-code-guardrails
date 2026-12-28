import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { outsideSandbox, settle } from './policy'
import { DYNAMIC, commandOf, insideOf, invocations, launchCommandOf, namedByShell, unreadable } from './shell'

// The browser pane's preview_start, here and from a cloud session linked to this machine.
const PREVIEW = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// A version in the name too (terraform_1.9.8, tofu1.8), not another program (terraform-docs, terraform-provider-aws_v5); -bin is
// the real binary's name under a wrapper script (setup-terraform's and setup-opentofu's).
// A link or copy under another name is read only in the same command (COPIER). Also as Windows' 8.3 name (TERRAF~1.EXE), a package
// or module ref (nixpkgs#opentofu, pkgx terraform@1.9, go run github.com/hashicorp/terraform@v1.9.0), and a release asset's
// download name (terragrunt_linux_amd64).
const BINARY =
  /^(.*[\\/#])?(terraform|tofu|terragrunt|opentofu|terra[fg]~\d+)(-bin|[-_.]?v?\d[\w.]*|[-_](linux|darwin|windows|freebsd|openbsd|solaris)[-_]\w+)?(@[\w.-]+)?(\.(exe|cmd|bat))?$/i
const ATMOS = /^(.*[\\/])?atmos(\.exe)?$/i
// tfenv exec destroy is what tfenv's own terraform shim runs. tf is tenv's proxy for terraform or tofu,
// by name or full path: ./tf is a file of the folder's own.
const VERSION_MANAGER = /^(.*[\\/])?(tfenv|tofuenv|tgenv)(\.(exe|cmd|bat))?$/i
// cmake -E env, not cmake --build terraform --target apply.
const CMAKE = /^(.*[\\/])?cmake(\.exe)?$/i
const TF = /^((~|[A-Za-z]:|\$\{?HOME\}?)?[\\/](.*[\\/])?)?tf(\.(exe|cmd|bat))?$/i
// tfenv exec X is terraform X, and atmos tf X is atmos terraform X, wherever they stand: a launcher's line, inline code, a list of words.
const plainNames = (text: string) =>
  text
    .replace(/(?<![\w.-])(?:tfenv|tofuenv|(tgenv))(?:\.(?:exe|cmd|bat))?(?:[ \t]+|(["'])\s*,\s*["'])exec(?=["'\s]|$)/gi, (_, tg?: string) => (tg === undefined ? 'terraform' : 'terragrunt'))
    .replace(/(?<![\w.-])(atmos(?:\.exe)?(?:[ \t]+|["']\s*,\s*["']))tf(?=["'\s]|$)/gi, '$1terraform')
    // Python's sh module (sh.terraform.destroy(...)).
    .replace(/(?<![\w.])sh\.(?=(?:terraform|tofu|terragrunt)\.\w+\()/g, 'sh ')
// Programs that run the one named after them and are not among the shared parser's wrappers: a shell's builtin and noglob, and the
// package runners (npx terraform, npm exec, pnpm dlx terraform, yarn dlx tofu, uvx terragrunt, go run), and envdir and chpst.
// Also terraform's own wrappers (terramate run --, atmos terraform, tfcmt apply --), a machine or container reached another way
// (multipass exec, limactl shell, mosh, buildah run, crictl exec), fd -x, and more shells' -c.
const LAUNCHER =
  /^(.*[\\/])?(builtin|noglob|npx|npm|bunx|pnpm|yarn|uvx|go|envdir|chpst|terramate|atmos|tfcmt|tfnotify|flox|devenv|multipass|limactl|lima|colima|mosh|heroku|fly|flyctl|buildah|crictl|ctr|runc|lxc-attach|pct|fd|fdfind|elvish|xonsh|osh|orb)(\.(exe|cmd|bat))?$/i
// Remote and process runners that take a command line in a word, or a program after their own words (ansible -a, pssh, salt, pm2 start,
// launchctl submit, ncat -c, man -P, socat EXEC:, bundle exec): what they run is read as a line of its own (launchedOnce), so a host, a
// group or a task named terraform is no call.
const PROGRAM_BESIDE =
  /^(.*[\\/])?(pssh|parallel-ssh|pdsh|clush|tsh|autossh|plink|dbclient|ttyd|abduco|ts|task-spooler|timelimit|pm2(-runtime)?|forever|launchctl)(\.(exe|cmd|bat))?$/i
// The ones that run what follows one of their own words (bundle exec, foreman run, fab --), and the ones that take it only in a word.
const AFTER_WORD = /^(.*[\\/])?(bundle|foreman|overmind|honcho|fab)(\.(exe|cmd|bat))?$/i
const IN_A_WORD = /^(.*[\\/])?(ansible(-playbook|-console|-pull)?|salt(-call|-ssh|-run)?|knife|man|socat|nc|ncat)(\.exe)?$/i
// Container tools: the words after a terraform image (docker run hashicorp/terraform destroy), an entrypoint, a compose service or
// an exec'd program named terraform are its call.
const CONTAINER = /^(.*[\\/])?(docker|podman|podman-remote|nerdctl|finch|docker-compose|podman-compose|devcontainer)(\.exe)?$/i
const KUBE = /^(.*[\\/])?(kubectl|oc)(\.exe)?$/i
const IMAGE = /(^|\/)(terraform|opentofu|tofu|terragrunt|docker-terragrunt)(:[\w.-]+)?(@sha256:\w+)?$/i
// Flag values that can be named terraform or tofu, or filled in by the shell, and are no image or program (kubectl -n terraform apply -f
// x.yaml, docker run -v "$PWD:/w").
const VALUE_FLAG = /^(-n|--namespace|--context|--cluster|--kubeconfig|--user|-u|--name|--hostname|--network|-p|--project-name|-e|--env|-v|--volume|-w|--workdir|-l|--label|--env-file|--platform)$/
// A shell's command line in a container (sh -c "cd /w;terraform destroy"), read as one.
const SHELL_LINE = /^(-\w*c|--command|-Command|\/c)$/i
// More starts than a real container command has: denied unread, so the work stays linear.
const MOST_STARTS = 16
// Flags that stand alone. Any other flag written without `=` takes the next word as its value (-var-file prod.tfvars,
// --working-dir live), which must not pass for a plan file or a subcommand.
const BARE_FLAG =
  /^--?(no-color|json|compact-warnings|concise|show-sensitive|destroy|refresh-only|input|lock|refresh|non-interactive|terragrunt-non-interactive|all|a|graph)$/
const isValue = (args: readonly string[], i: number) => /^-[^=]*$/.test(args[i - 1] ?? '') && !BARE_FLAG.test(args[i - 1] ?? '')
// An empty word ('', "") is no plan file: Terraform loads one only when the path is not empty.
const positional = (args: readonly string[]) => args.filter((word, i) => word !== '' && !word.startsWith('-') && !isValue(args, i))
// Where a call's subcommand can stand: the first word past terragrunt's run, run-all and --, and every word before it that is a flag's
// value only if that flag takes one (terragrunt --source-update state rm x: --source-update takes none).
const subcommandsAt = (args: readonly string[]) => {
  const found: number[] = []

  for (const [i, word] of args.entries()) {
    if (word === '' || word.startsWith('-') || /^(run|run-all|stack)$/.test(word)) {
      continue
    }

    found.push(i)

    if (args[i - 1] === '--' || !isValue(args, i)) {
      break
    }
  }

  return found
}
const HOW = 'Run `terraform plan -out=tfplan`, review it, then `terraform apply tfplan`.'

// Subcommands that take `apply` or `destroy` only as a value (`terraform output apply`, `state show destroy`).
const OTHER_VERB =
  /^(output|show|state|console|fmt|validate|providers|workspace|import|init|plan|version|get|login|logout|taint|untaint|force-unlock|test|metadata|modules|refresh)$/
// The three spellings Terraform's CLI takes for help, wherever they stand before a `--`. `--h` is not one: after -backup it is a file name.
const HELP = /^(-h|-help|--help)$/
// Where the words Terraform reads for help end: its own `--`, and the ; or + that ends find's -exec (the rest is find's).
// Also GNU parallel's ::: and ::::, whose words go to one job each (parallel terraform destroy ::: a -h).
const STOP = /^(--|;|\+|:::\+?|::::\+?)$/
// Flags that stand alone beside BARE_FLAG's. Only for a word whose flag must be known to take no value: a -h or --no-auto-approve after
// any other flag can be its value (terragrunt --queue-exclude-dir -h). Not in BARE_FLAG, where a wrong one would hide a subcommand.
const SWITCH =
  /^--?((terragrunt-)?(no-[\w-]+|log-disable|log-show-abs-paths|source-update|inputs-debug|debug|tf-forward-stdout|forward-tf-stdout|fail-fast|queue-ignore-errors|queue-ignore-dag-order|queue-include-external|queue-strict-include|ignore-dependency-errors|ignore-dependency-order|ignore-external-dependencies|include-external-dependencies|strict-include|provider-cache|use-partial-parse-config-cache|backend-bootstrap|backend-require-bootstrap|fail-on-state-bucket-creation|disable-bucket-update|disable-command-validation|dependency-fetch-output-from-state|fetch-dependency-output-from-state|experiment-mode|strict-mode|strict-validate|destroy-dependencies-check|summary-disable|summary-per-unit|auto-init|auto-retry|filter-affected|filter-allow-destroy|dependencies|external|hidden|dag)|auto-approve|force|dry-run|ignore-remote-version|force-copy|migrate-state|reconfigure|upgrade|h|help|v|version)$/
const canBeValue = (args: readonly string[], i: number) => isValue(args, i) && args[i - 1] !== '--' && !SWITCH.test(args[i - 1] ?? '')
// Flags known to take a value, which can be named apply or destroy (terragrunt --working-dir apply output).
const TAKES_VALUE =
  /^--?((terragrunt-)?(config|config-path|working-dir|download-dir|source|source-map|queue-[\w-]*dir|queue-excludes-file|queue-include-units-reading|queue-construct-as|include-dir|exclude-dir|excludes-file|units-that-include|modules-that-include|log-level|log-format|log-custom-format|parallelism|tfpath|tf-path|iam-[\w-]+|filter|feature|auth-provider-cmd|provider-cache-[\w-]+|report-[\w-]+|graph-root|out-dir|json-out-dir)|chdir|var|var-file|target|replace|state|state-out|backup|out|lock-timeout|logs-level|logs-file|stack|s)$/
// A word the shell fills in from a variable or a glob, which the parser leaves as written: $v, ${v}, PowerShell's $_ and @splat,
// cmd's %v% and %v:~1%, !v!, and an unquoted *, ? or [ before any = (destr[o]y).
// Also cmd's for variable (%i, %%i) and a batch file's arguments (%1, %~1, %*).
const HIDDEN = /\$[\w{]|^@\w|%\w+(:[^%]*)?%|%%?[A-Za-z](?![\w%])|%~?[a-z]*\d|%\*|!\w+!|^[^=]*[*?[]/
// A word the shell fills in, wholly ($(x), marked DYNAMIC) or in part ("$(x)"). A flag's quoted value (-chdir="$(pwd)") stays that
// flag, when the rest of the word is plain: a ${ } or brace beside it can split it into words (-chdir=${x:-"}"$(y)"}").
// A dot outside every [ ] set, which a glob's match must hold (*.tfplan) and no approval flag does. From the first [ to the last ].
const hasPlainDot = (word: string) => (word.includes('[') ? word.slice(0, word.indexOf('[')) : '').concat(word.slice(word.lastIndexOf(']') + 1)).includes('.')
// Whether a glob can be one of these names, with its variables unset ($U[-]auto-approve). One too hard to read can.
const MOST_STARS = 8
const globCan = (word: string, names: readonly string[]) => {
  // Runs of stars are one star, and a glob with more than a few is denied unread: each .* backtracks against the next.
  const pattern = (word.includes('$') ? unset(word) : word).replace(/\*+/g, '*')

  if (!/[*?[]/.test(pattern)) return false
  if (/\[[:.=]/.test(pattern) || (pattern.match(/\*/g) ?? []).length > MOST_STARS) return true

  try {
    const glob = new RegExp(`^${pattern.replace(/[.+^$(){}|\\]/g, '\\$&').replace(/\[!/g, '[^').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 'i')

    return names.some(name => glob.test(name))
  } catch {
    return true
  }
}
const APPROVALS = ['-auto-approve', '--auto-approve', '-auto-approve=true', '-force', '--force']
const isUnread = (word: string) => word.includes('\0') && !/^--?[\w-]+=[\w./:\\-]*\0[\w ./:\\-]*$/.test(word)
// Terraform also takes flags from TF_CLI_ARGS and TF_CLI_ARGS_<verb>: set on the command line, or inherited (passed in as `inherited`).
// However it is set: VAR=, $env:VAR +=, [Environment]::SetEnvironmentVariable('VAR', ...).
// The rest of the command that sets one, quoted runs whole: a ; & or | inside the quotes is part of the value (-var=a=b&c -auto-approve).
// An escaped character is part of the value too (\;\ -auto-approve), whichever shell's escape it is.
const SET = /TF_CLI_ARGS\w*(?:[\\`^]\r?[\s\S]|"[^"]*"|'[^']*'|[^;&|\n])*/gi
const APPROVES = /-auto-approve(?!=(0|f|false)\b)/i
// The flag anywhere in a command's text, as a word of its own (not --no-auto-approve).
const ANY_APPROVES = /(?<![\w-])--?auto-approve(?!=(0|f|false)\b)/i
// The flag as one word; on destroy, Terraform 0.12-0.14's -force too.
const isApproval = (word: string, verb: string) =>
  (/^--?auto-approve(=.*)?$/.test(word) || (verb === 'destroy' && /^--?force(=.*)?$/.test(word))) && !/=(0|f|false)$/i.test(word)
// A word with its variables unset: ${v:-word}, ${v-word}, ${v:=word} and ${v:+word} give their word, $v and ${v} nothing, so
// ${F:--auto}-approve, ${F--auto-approve} and $A-auto-approve are all read as -auto-approve. Inner ones first, to a few levels.
const unset = (word: string) => {
  let text = cooked(word)

  for (let i = 0; i < 4 && text.includes('$'); i++) {
    text = text.replace(/\$\{\w*(?::?[-=+]([^{}$]*))?\}|\$\w+/g, (_, value: string = '') => value)
  }

  return text
}
const character = (point: number) => (point <= 0x10ffff ? String.fromCodePoint(point) : '')
// $'...' inside a word the parser leaves as written (${X:-$'\x2dauto-approve'}), its escapes read: \U takes up to 8 hex digits, \u up to 4.
const BASH_POINT = /\\(?:U([\da-fA-F]{1,8})|u([\da-fA-F]{1,4}))/g
const spelled = (word: string) =>
  word.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (_, body: string) => decoded(body.replace(BASH_POINT, (_, long?: string, short = '') => character(parseInt(long ?? short, 16)))))
// A variable the command puts together (V=-auto-; V+=approve) or cuts (V=x-auto-approve; ${V#x}, ${V,,}): the parser hands on each value
// it is given, not their sum. Followed in the order written: NAME=, +=, PowerShell's $V = $V + 'x', ${V:=x}, an array, a for loop's words
// and set --. A name keeps the last MOST_HELD values it was given, each cut to its last MOST_VALUE characters.
// shortcut: ##*/ and /old/new are worked out; with another operator (# % , ^) any value that holds the flag's letters counts. A value
// from read, printf -v or a function is not followed.
const ASSIGNS =
  /(?<![\w$@%.-])\$?(\w+)[ \t]*([+:]?)=[ \t]*((?:"[^"]*"|'[^']*'|[^\s;&|"'])*)|\b(?:for|foreach|select)[ \t]*\(?[ \t]*\$?(\w+)[ \t]+in\b([^;\n]*)|\bset[ \t]+--([^;\n&|]*)/gi
const USES_VAR = /\$\{(\w+|[@*])([^{}]*)\}|\$(\w+|[@*])/g
const LOOSE_APPROVES = /auto(?:[\W_]*|.{0,8})approve(?!=(0|f|false)\b)/i
// Operators that leave a value whole: a default (:-x, :=x, :?x, :+x, -x) and an array's index.
const WHOLE = /^(:?[-=?+][\s\S]*|\[[^\]]*\])?$/
// PowerShell's operators, methods and static calls on the right of an assignment: read by the letters of its strings.
const EXPRESSION = /(?<=[\s'")])-[ci]?(?:join|replace|split|f)(?![\w=-])/gi
const CALLS_METHOD = /\.\w+\(|\]::/
const MOST_VALUE = 256
const MOST_HELD = 8
const assembled = (command: string) => {
  const values = new Map<string, string[]>()
  const approving = new Set<string>()
  const lettered = new Set<string>()
  const cut = (value: string, how: string) => {
    const [, old = '', to = ''] = /^\/\/?([^/]+)\/?([\s\S]*)$/.exec(how) ?? []

    return how === '##*/' ? value.replace(/^.*\//, '') : old === '' ? value : how.startsWith('//') ? value.replaceAll(old, () => to) : value.replace(old, () => to)
  }
  // What a word can be with the values held put in.
  const fills = (word: string, most = MOST_HELD * MOST_HELD): string[] => {
    let texts = ['']
    let from = 0

    for (const use of [...word.matchAll(USES_VAR)].slice(0, MOST_STARTS)) {
      const [all, braced, how = '', plain] = use
      const held = values.get(braced ?? plain ?? '')?.map(value => cut(value, how)) ?? [unset(all)]
      const before = word.slice(from, use.index)

      texts = [...new Set(texts.flatMap(text => held.map(value => `${text}${before}${value}`.slice(-MOST_VALUE))))].slice(0, most)
      from = use.index + all.length
    }

    return texts.map(text => text + word.slice(from))
  }
  const give = (name: string, given: string[], isMore = false) => {
    const old = values.get(name) ?? []
    const next = (isMore && old.length > 0 ? old.flatMap(before => given.map(value => before + value)) : given).map(value => value.slice(-MOST_VALUE))

    values.set(name, [...new Set([...next, ...old])].slice(0, MOST_HELD))

    for (const value of next) {
      if (ANY_APPROVES.test(value)) approving.add(name)
      if (LOOSE_APPROVES.test(value)) lettered.add(name)
    }
  }
  // ${V} for $V, as the quotes that end the name go ("$V"approve).
  const read = (raw: string) => fills(cooked(spelled(raw).replace(/\$(\w+)/g, '${$1}')), MOST_HELD)
  const text = command.replace(/(["'\w}\])])[ \t]*\+[ \t]*(?=["'$])/g, '$1')

  for (const match of text.matchAll(ASSIGNS)) {
    const [all, name, more, raw = '', looped, list = '', params] = match

    if (looped !== undefined) {
      give(looped, list.split(/[\s,()]+/).filter(Boolean).slice(0, MOST_HELD).flatMap(read))
    } else if (params !== undefined) {
      const words = params.split(/\s+/).filter(Boolean).slice(0, MOST_HELD).map(read)

      words.forEach((given, i) => give(String(i + 1), given))
      give('@', words.flat())
      give('*', words.flat())
    } else if (name !== undefined) {
      const at = match.index + all.length - raw.length
      const rest = /^(?:"[^"]*"|'[^']*'|[^;\n"'])*/.exec(text.slice(at, at + MOST_VALUE))?.[0] ?? ''
      const items = /^@?\(([^)]*)\)/.exec(rest)?.[1]

      if (items !== undefined) {
        const words = items.split(/[\s,]+/).filter(Boolean).slice(0, MOST_HELD)

        give(name, [...words.flatMap(read), ...read(words.join(''))], more === '+')
      } else {
        // ${V:=x} and ${V=x} end at their brace.
        give(name, read(text[match.index - 1] === '{' ? raw.replace(/\}[\s\S]*$/, '') : raw), more === '+')
      }

      const letters = rest.replace(EXPRESSION, '').replace(/[^a-z]/gi, '')

      if ((letters.length < rest.replace(/[^a-z]/gi, '').length || CALLS_METHOD.test(rest)) && /auto/i.test(letters) && /approve/i.test(letters)) {
        approving.add(name)
      }
    }
  }

  return (word: string, verb: string) =>
    [...word.matchAll(USES_VAR)].length > MOST_STARTS ||
    fills(word).some(text => ANY_APPROVES.test(text) || text.split(/\s+/).some(one => isApproval(one, verb))) ||
    [...word.matchAll(USES_VAR)].some(([, braced, how = '', plain]) => {
      const name = braced ?? plain ?? ''

      return approving.has(name) || (lettered.has(name) && !WHOLE.test(how) && how !== '##*/')
    })
}
// A value built in pieces (+=, '-auto-' + 'approve', [char]45, ( ), -replace, -join) can be -auto-approve without the text.
const PIECED = /[+[(]|(?<=[\s'")])-[ci]?(join|replace|split|f)(?![\w=-])/i
// A prefix assignment's value ends at the first blank outside quotes: the rest is the command's (-var 'tags=["a"]').
const BASH_VALUE = /^TF_CLI_ARGS\w*=(?:[\\`^]\r?[\s\S]|"[^"]*"|'[^']*'|[^\s"'\\`^])*/i
// PowerShell's $env:NAME = takes any expression (Get-Content f): only one plain string or word is read, or no assignment at all.
const PLAIN_PS = /^TF_CLI_ARGS\w*\}?\s*(=\s*('[^']*'|"[^"]*"|[^\s'"]*)\s*)?$/i
// The value as the shell hands it on: quotes, escapes and line continuations gone (-auto-appr\ove, -auto-"approve").
const cooked = (set: string) => set.replace(/[\\`^]\r?\n/g, '').replace(/["'\\`^]/g, '')
// A name set at run time can be TF_CLI_ARGS: export $N=..., export "${N}"=..., [Environment]::SetEnvironmentVariable('TF_CLI_'+'ARGS', ...),
// and any use of PowerShell's Env: drive (New-Item -Path Env: -Name (...)), read with quotes and escapes gone.
// shortcut: Get-ChildItem Env: with an apply or destroy is denied too; read the cmdlet if that bites.
const EXPORT = /^(export|declare|typeset|local|readonly)$/
const DYNAMIC_ENV = /SetEnvironmentVariable\s*\((?!\s*\w+\s*,)|(?<![$\w{])env:/i
// The names printf -v and read write (printf -v "$N" ..., read -r TF_CLI_ARGS_apply < f), not read's option values (-p "$PROMPT").
const writtenNames = (command: string) => [
  ...invocations(command, /^printf$/, true).flatMap(args => args.flatMap((word, i) => (args[i - 1] === '-v' ? [word] : /^-v./.test(word) ? [word.slice(2)] : []))),
  ...invocations(command, /^read$/, true).flatMap(args =>
    args.filter((word, i) => (word === DYNAMIC || !word.startsWith('-')) && !/^-\w*[adinNptu]$/.test(args[i - 1] ?? '')),
  ),
]
// A program's calls, also after builtin (builtin eval, builtin declare -n).
const runs = (command: string, program: RegExp) => [
  ...invocations(command, program, true),
  ...invocations(command, /^builtin$/, true).flatMap(args => (program.test(args[0] ?? '') ? [args.slice(1)] : [])),
]
const SHELL = /^(.*[\\/])?(ba|da|k|z)?sh(\.exe)?$/i
// Exported with no export word: under set -a (-o allexport, -k) or bash -a, or a TF_CLI_ARGS variable exported before or after
// (export TF_CLI_ARGS_destroy; eval "$N=...").
const exportsAll = (command: string) =>
  invocations(command, /^set$/, true).some(args =>
    args.some((word, i) => /^-[a-zA-Z]*[ak]/.test(word) || (/^-\w*o$/.test(args[i - 1] ?? '') && /^(allexport|keyword)$/.test(word))),
  ) ||
  invocations(command, SHELL, true).some(args => args.some(word => /^-[a-zA-Z]*a/.test(word))) ||
  invocations(command, EXPORT, true).some(args => args.some(word => /^TF_CLI_ARGS/i.test(word)))
const exported = (command: string) => invocations(command, EXPORT, true).flatMap(args => args.filter(word => /^TF_CLI_ARGS/i.test(word)))
const setsDynamicName = (command: string) =>
  DYNAMIC_ENV.test(cooked(command)) ||
  invocations(command, EXPORT, true).some(args =>
    args.some((word, i) =>
      // A whole word the shell fills in names the variable too (export $(printf ...)), unless it is a value (FOO=$(pwd)).
      word === DYNAMIC ? !(args[i - 1] ?? '').endsWith('=') : !word.startsWith('-') && /[$\0]/.test(word.split('=')[0] ?? ''),
    ),
  ) ||
  // A nameref (declare -n R=TF_CLI_ARGS_destroy; export R=...) sets the variable it names.
  runs(command, /^(declare|typeset|local)$/).some(args => args.some(word => /^-[a-zA-Z]*n/.test(word))) ||
  writtenNames(command).some(name => /[$\0]/.test(name)) ||
  // eval "$N=..." of a variable that is exported.
  (runs(command, /^eval$/).some(args => args.some(word => /[$\0]/.test(word))) && exportsAll(command))
// What the shell fills in or expands is not read: $FLAGS, $(...), $'\x2d...', ` `, and env TF_CLI_ARGS=-auto-{,approve}.
// shortcut: the whole command that sets it is searched, so TF_CLI_ARGS=-no-color terraform apply $PLAN is denied too; read only the value if that bites.
const FILLED = /[$`{]/
// Terragrunt's apply-all and destroy-all, and the ways it runs every unit, where it adds -auto-approve itself.
const VERB = /^(apply|destroy)(-all)?$/
// Its older names for the two.
const OLD_NAMES = new Map([['tear-down', 'destroy-all'], ['spin-up', 'apply-all']])
const withNewNames = (args: string[]) => args.map(word => OLD_NAMES.get(word) ?? word)
const EVERY_UNIT = /^(run-all|graph|stack|destroy-all|apply-all|--?(a|all|graph)(=(?!(0|f|F|false|False|FALSE)$).*)?)$/
// --all and --graph set from the environment (TG_ALL=1 terragrunt destroy), in the command or inherited; only an explicit 0 or false passes.
const TG_EVERY_UNIT = /(?<!\w)TG_(ALL|GRAPH)(?!\w)(?!\s*=\s*['"]?(0|false)\b)/i
// A file written in the same command that a destroy can take flags from: an env file (dotenv, envdir, chpst, --env-file),
// terragrunt.hcl, or one that names TF_CLI_ARGS. Written in pieces (printf '-auto-%s' approve > f) it holds no -auto-approve text.
// shortcut: TF_CLI_ARGS=-no-color terraform destroy > log is denied too; read which file is written if that bites.
const WRITES = /(?<![\d&>])>(?!&)|(?<![\w-])(tee|Set-Content|Add-Content|Out-File|sc|ac)(?![\w-])/i
const FLAG_FILE = /TF_CLI_ARGS|extra_arguments|\.hcl\b|(?<![\w-])(dotenv|envdir|chpst|direnv)(?![\w-])|env-file/i
const isTrue = (value: string | undefined) => value !== undefined && !/^\s*(0|f|false)?\s*$/i.test(value)
// An answer fed to destroy's prompt approves it: a pipe before it, or its input redirected.
const PIPE = /(?<![|>])\|(?!\|)/g
// Quotes and escapes inside it too (des''troy, des\troy, des`troy), as the shell drops them.
const DESTROY = /(?<![\w.-])d["'\\`^]*e["'\\`^]*s["'\\`^]*t["'\\`^]*r["'\\`^]*o["'\\`^]*y(?![\w.-])/g
// The one pipeline known to end before the destroy: right after the pipe a command of plain words (no quote, escape, $, brace,
// parenthesis or comment), not a keyword that opens a loop or a group, then a ; or a newline (git log | head; terraform destroy).
// shortcut: every other pipe before a destroy counts as feeding it (yes | cd stack && terraform destroy); widen it only with a hostile review.
const ENDS = /[ \t]*(?!(?:while|until|if|for|case|select|do|then|else|elif|time|coproc|function|exec|repeat|foreach|nocorrect|noglob)\b)[\w./:=@%+,~-][\w \t./:=@%+,~-]*[;\n]/y
// Where the call can stand when its verb is written earlier (set -- destroy; yes | terraform "$@"): the program's name or a variable.
// shortcut: so terraform destroy | tee $LOG is denied too (a destroy's prompt cannot be answered from the Bash tool anyway).
const CALL_AT = /(?<![\w.-])(terraform|tofu|terragrunt|opentofu|terra[fg]~\d+)(\.exe)?(?![\w.-])|\$[\w@*{]|%\w/gi
// A destroy started in a terminal multiplexer waits for an answer that send-keys or stuff types in, in this command or a later one.
const MULTIPLEXER = /^(.*[\\/])?(tmux|screen|byobu|socat|dtach|abduco|zellij|wezterm|kitty|pueue|ttyd)(\.exe)?$/i
// Their subcommands that only list or stop (pueue status; terraform destroy). nc feeds a program only when it runs one.
const ONLY_LISTS = /^(status|log|follow|list[\w-]*|ls[\w-]*|clean|wait|kill[\w-]*|delete[\w-]*|setup|help|--?version|-V|--help|-h)$/
const ANY_SESSION = /^(.*[\\/])?(tmux|screen|byobu)(\.exe)?$/i
const NETCAT = /^(.*[\\/])?(nc|ncat)(\.exe)?$/i
const isMultiplexed = (command: string) =>
  invocations(command, ANY_SESSION).length > 0 ||
  invocations(command, MULTIPLEXER).some(args => !ONLY_LISTS.test(args[0] ?? '')) ||
  invocations(command, NETCAT).some(args => args.some(word => /^(-\w*[ce]|--(sh-)?exec(=.*)?)$/.test(word)))

// Each pipe is read once from where it stands, not the rest of the command from every pipe.
const isFed = (command: string, callAt = CALL_AT) => {
  const lastDestroy = Math.max([...command.matchAll(DESTROY)].at(-1)?.index ?? -1, [...command.matchAll(callAt)].at(-1)?.index ?? -1)
  // Functions, groups and aliases (alias w=while, alias d='terraform destroy') can take stdin from a pipe anywhere in the command.
  const grouped = /[{}()]|\bfunction\s+\w+|\b(alias|set-alias|new-alias|sal|nal)\s/i.test(command)

  return (
    command.includes('<') ||
    // Input with no < or | written: a process substitution written into (echo yes > >(terraform destroy)), a coproc's input, and
    // PowerShell's Start-Process -RedirectStandardInput or a process's StartInfo.RedirectStandardInput, any prefix of it.
    /[>]\(|\bcoproc\b|RedirectStandardI/i.test(cooked(command)) ||
    isMultiplexed(command) ||
    [...command.matchAll(PIPE)].some(pipe => {
      if (grouped) return true
      ENDS.lastIndex = pipe.index + 1
      const plain = ENDS.exec(command)

      return pipe.index < lastDestroy && (plain === null || plain[0].search(DESTROY) >= 0)
    })
  )
}

// An apply whose prompt is answered: piped into, or its input redirected (not from /dev/null), alone or in a group, loop, if or case that
// is (yes | (cd infra && terraform apply $PLAN), while ...; done < f). After exec < f or a coproc, every one is. Its own < /dev/null ends
// it. Narrower than isFed, as an apply with its plan in a variable is everyday work.
// shortcut: an alias or function that applies, piped into, is not followed (yes | tf apply $PLAN); isFed's grouped rule if that bites.
const PARTS = /(?:"[^"]*"|'[^']*'|\\[\s\S]|[<>]&|&>|[^;\n&|])+|[;\n&|]+/g
const CLOSER: Readonly<Record<string, string>> = { while: 'done', until: 'done', for: 'done', select: 'done', if: 'fi', case: 'esac', '{': '}' }
const PART_WORD = /[()<>]|[^\s()<>]+/g
const INPUT = /<(?!\(|\s*\/dev\/null(?=[\s)]|$))/
const SHELL_INPUT = /(?<![\d}])0?<(?!\(|\s*\/dev\/null(?=[\s)]|$))/
const NO_INPUT = /^[^<#()`]*(?<![\w&}])0?<\s*\/dev\/null(?=\s|$)[^<#()`]*$/
// A comment or a heredoc, whose text can hold a } or ) that closes nothing.
const NOT_CODE = /(?<![^\s(])#|(?<!<)<<(?!<)/
// What to look for in a part: an apply, or an init that moves the state (its overwrite prompt takes the same yes).
type Prompt = { word: RegExp; isCall: (args: readonly string[]) => boolean }
const APPLIES: Prompt = { word: /apply/, isCall: args => args.some(word => VERB.test(word)) }
const MOVES: Prompt = { word: /init/, isCall: args => args.includes('init') && args.some(word => /^--?migrate-state(=.*)?$/.test(word) && !/=(0|f|false)$/i.test(word)) }
type Group = { end: string; isFed: boolean; isCommand: boolean; from: number; parts: string[] }
const feeds = (command: string, prompt: Prompt, isAnswered = false): boolean => {
  const applies = (part: string) => prompt.word.test(cooked(part)) && (unreadable(part) !== undefined || calls(part).some(prompt.isCall))
  const open: Group[] = []
  let isPiped = false
  let isBlank = false
  // From an exec < f or a coproc on, or all of it in a tool that keeps the input open.
  let isAllFed = isAnswered
  let notCodeAt = -1

  for (const { 0: part, index: from } of command.matchAll(PARTS)) {
    if (/^[;\n&|]/.test(part)) {
      // A pipe holds over a line's end, a comment and PowerShell's call operator ('yes' | & terraform ...).
      isPiped = /(^|[^|])\|(?!\|)/.test(part) || (isPiped && isBlank)
      continue
    }

    isBlank = /^\s*(#.*)?$/.test(part)

    const text = part.replace(/"[^"]*"|'[^']*'|\\[\s\S]/g, one => (one === '\\\n' ? ' ' : '_'))

    if (NOT_CODE.test(text)) notCodeAt = from

    // A script in quotes is a command of its own (bash -c 'yes | terraform apply $PLAN').
    if ([...part.matchAll(/"([^"]*)"|'([^']*)'/g)].some(([, double, single]) => prompt.word.test(double ?? single ?? '') && feeds(double ?? single ?? '', prompt, isAnswered))) {
      return true
    }

    const closed: Group[] = []
    let closedAt = text.length
    let isFed = isAllFed || isPiped || INPUT.test(text) || (open.at(-1)?.isFed ?? false)
    // Whether a word here is a command's first, where { and the keywords are read; isNamed: the word after function or coproc.
    let isFirst = true
    let isNamed = false
    const push = (end: string, isGroupFed: boolean, isCommand = true) => open.push({ end, isFed: isGroupFed || (open.at(-1)?.isFed ?? false), isCommand, from, parts: [] })
    const pop = (at: number) => {
      const group = open.at(-1)

      // A fed group that holds a comment or a heredoc stays open: this can be its text.
      if (group !== undefined && !(group.isFed && notCodeAt >= group.from)) {
        open.pop()
        closed.push(group)
        closedAt = Math.min(closedAt, at)
      }

      return group
    }

    for (const { 0: word, index } of text.matchAll(PART_WORD)) {
      const before = text[index - 1] ?? ''

      if (word === '(') {
        push(')', isPiped || before === '>', !/[$<>=]/.test(before))
        isFirst = true
      } else if (word === ')') {
        // Not a case's pattern (y) cmd), which opened nothing.
        isFirst = open.at(-1)?.end === ')' ? (pop(index)?.isCommand ?? true) : true
      } else if (word === '<' || word === '>') {
        continue
      } else if (isFirst && word === open.at(-1)?.end) {
        pop(index)
      } else if (isFirst && Object.hasOwn(CLOSER, word)) {
        push(CLOSER[word] ?? '', isPiped)
        isFirst = /^(while|until|if|\{)$/.test(word)
      } else if (/(^|[^$])\{$/.test(word)) {
        // A PowerShell block (% { ... }) is not given the pipe as its input.
        push('}', false)
        isFirst = true
      } else if (isFirst && /^(function|coproc)$/.test(word)) {
        isAllFed ||= word === 'coproc'
        isNamed = true
      } else if (isFirst && word === 'exec') {
        isAllFed ||= SHELL_INPUT.test(text)
      } else if (!(isFirst && /^(then|else|elif|do|time|!)$/.test(word))) {
        isFirst = isNamed
        isNamed = false
      }
    }

    isFed ||= isAllFed

    const output = />\(([\s\S]*)/.exec(part)?.[1]

    if (output !== undefined && applies(output.replace(/\)[^)]*$/, ''))) {
      return true
    }

    if (prompt.word.test(cooked(part)) && !NO_INPUT.test(text)) {
      if (isFed && applies(part)) return true

      ;(closed[0] ?? open.at(-1))?.parts.push(part)
    }

    // What a group ran is read only once its input is known to be redirected (done < f).
    const ran = closed.flatMap(group => group.parts)

    if (INPUT.test(text.slice(closedAt)) && ran.some(applies)) return true

    open.at(-1)?.parts.push(...ran)
  }

  return false
}
// A plan word that is empty when its variables are ($PLAN, "$A$B", $env:PLAN, %PLAN%, $@, ${P%x}, ${P[0]}, ${!P}): terraform then plans
// afresh. A default (${P:-tfplan}) and ${P:?} are not empty. $null always is.
const canBeEmpty = (word: string) => {
  let text = cooked(word.replace(/(\$\{?)\w+:(?=[a-z_])/gi, '$1').replace(/%\w+%/g, ''))

  for (let i = 0; i < 4 && text.includes('$'); i++) {
    text = text.replace(/\$\{([^{}$]*)\}|\$(?:\w+|[@*])/g, (_, inner = '') => {
      const [, how, value = ''] = /^!?\w+(?:\[[^\]]*\])?:([-=?])([\s\S]*)$/.exec(inner) ?? []

      return how === '?' ? 'x' : value
    })
  }

  return text === ''
}

// What a name set in the same command stands for: an alias (alias tf=terraform, alias -- tf='terraform destroy', Set-Alias, sal,
// nal, -Name and -Value in any order) or a function (tf() { terraform "$@"; }, function tf { terraform $args }), as its words.
// shortcut: only one set in the same command is followed; one from a profile or a sourced file is not.
const BASH_ALIAS = /\balias\s+(?:-\S*\s+)*([\w.-]+)=(?:'([^']*)'|"([^"]*)"|([^\s;&|]*))/gi
const PS_ALIAS = /\b(?:set-alias|new-alias|sal|nal)\s+([^;\n|&]*)/gi
// A name starts where no name character stands before it, so a long a.a.a. run is not tried from every boundary in it.
const FUNCTION = /(?:\bfunction\s+([\w.-]+)\s*(?:\(\s*\))?|(?<![\w.-])([\w.-]+)\s*\(\s*\))\s*\{([^}]*)\}/gi
const ALL_ARGS = /^\$(@|\*|args)$/i
// Only up to the last }: past it every { would be read to the end and fail (a(){a(){... took ~0.5 s).
const upToBrace = (command: string) => command.slice(0, command.lastIndexOf('}') + 1)

const named = (command: string): [string, string[]][] => [
  ...[...command.matchAll(BASH_ALIAS)].map(([, name = '', ...value]): [string, string[]] => [name, value.join(' ').split(/\s+/)]),
  ...[...command.matchAll(PS_ALIAS)].map(([, rest = '']): [string, string[]] => {
    const words = rest.replace(/["']/g, '').split(/\s+/).filter(Boolean)
    const flag = (re: RegExp) => {
      const at = words.findIndex(word => re.test(word))

      return at < 0 ? undefined : words[at + 1]
    }
    const plain = words.filter((word, i) => !word.startsWith('-') && !/^-/.test(words[i - 1] ?? ''))

    return [flag(/^-n(ame?)?$/i) ?? plain[0] ?? '', [flag(/^-v(alue?)?$/i) ?? plain[1] ?? '']]
  }),
  ...[...upToBrace(command).matchAll(FUNCTION)].map(([, name, other, body = '']): [string, string[]] => [name ?? other ?? '', body.replace(/["';]/g, ' ').split(/\s+/)]),
]

// A call of an alias or function is a call of what it stands for: its own words, the call's in place of "$@" or after them. A
// function's definition (tf() { ... }) is no call of it. Each name and value is read once, and more than MOST_STARTS of them are
// denied unread, so 3000 definitions are not each read over the whole command.
const aliased = (command: string): string[][] => {
  const defs = new Map(
    named(command).flatMap(([name, value]): [string, [string, string[]]][] => {
      const words = value.filter(Boolean)
      const at = words.findIndex(word => BINARY.test(word))

      return at < 0 || name === '' ? [] : [[`${name}\n${words.join(' ')}`, [name, words.slice(at + 1)]]]
    }),
  )

  if (defs.size > MOST_STARTS) {
    return [[DYNAMIC]]
  }

  const cut = upToBrace(command).length
  const bare = defs.size === 0 ? '' : command.slice(0, cut).replace(FUNCTION, ' ') + command.slice(cut)

  return [...defs.values()].flatMap(([name, rest]) =>
    invocations(bare, new RegExp(`^${name.replace(/[^\w-]/g, '\\$&')}$`, 'i'), true).map(args =>
      rest.some(word => ALL_ARGS.test(word)) ? rest.flatMap(word => (ALL_ARGS.test(word) ? args : [word])) : [...rest, ...args],
    ),
  )
}

// In a container: the words after each image, entrypoint (podman's JSON list too), service or program named terraform, and a shell's
// command line. Which word is the image is not worked out, so each is read; the image stays in an entrypoint's call (docker run
// --entrypoint terraform img destroy). A word the shell fills in (hashicorp/terraform:$TF_VERSION, $IMG) can be the image or program
// too, when an apply or destroy follows it; for kubectl and oc only after the --, as kubectl's own words come before it.
const inContainer = (args: readonly string[], isKube: boolean): string[][] => {
  const lines = args.flatMap((word, i) => (SHELL_LINE.test(args[i - 1] ?? '') && /[\s;&|]/.test(word) ? calls(word) : []))
  const words = withNewNames(args.flatMap(word => word.replace(/^--entrypoint=|[[\]",]/g, ' ').split(/\s+/)).filter(Boolean))
  const isForcedInit = words.some(isForceCopy)
  const isChange = (word: string) => VERB.test(word) || (isForcedInit && word === 'init')
  const lastVerb = words.findLastIndex(isChange)
  const dashes = isKube ? words.indexOf('--') : -1
  const starts = words.flatMap((word, i) =>
    !VALUE_FLAG.test(words[i - 1] ?? '') &&
    (BINARY.test(word) ||
      IMAGE.test(word) ||
      (/[$\0]/.test(word) && i < lastVerb && (!isKube || (dashes >= 0 && i > dashes)) && !/=|:[\\/]/.test(word)))
      ? [i + 1]
      : [],
  )

  // An image or service with a house name (myorg/tf-runner, compose service tf) whose words hold apply or destroy and -auto-approve.
  const firstVerb = words.findIndex(word => VERB.test(word))
  const approved = firstVerb >= 0 && words.some(word => isApproval(word, 'apply')) ? [words.slice(firstVerb)] : []
  // So is a destroy, and a verb with TF_CLI_ARGS or an open stdin (-e TF_CLI_ARGS_destroy=..., echo yes | docker run -i img destroy,
  // img destroy -force): the call gets every check. For kubectl and oc only after the --, as kubectl apply is kubectl's own.
  const isRun = (i: number) => !isKube || (dashes >= 0 && i > dashes)
  const houseAt = words.findIndex((word, i) => isChange(word) && isRun(i))
  // Read from its first destroy too, which an apply before it would take for a plan file.
  const destroyAt = words.findIndex((word, i) => word.startsWith('destroy') && VERB.test(word) && isRun(i))
  const house =
    houseAt >= 0 && (/^(destroy|init$)|-all$/.test(words[houseAt] ?? '') || words.some(word => /TF_CLI_ARGS|^-[a-z]*i[a-z]*$|^--interactive/i.test(word)))
      ? [words.slice(houseAt)]
      : []

  if (destroyAt > houseAt) house.push(words.slice(destroyAt))

  return starts.length > MOST_STARTS ? [[DYNAMIC]] : [...lines, ...approved, ...house, ...starts.map(at => words.slice(at))]
}

// atmos's calls, with its short name for terraform (atmos tf apply vpc) written out.
const atmosCalls = (command: string) => invocations(command, ATMOS, true).map(args => args.map(word => (word === 'tf' ? 'terraform' : word)))
// Atmos adds -auto-approve to an apply itself when this is set (its apply_auto_approve setting).
const ATMOS_APPROVES = /ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE(?!\w)(?!\s*=\s*['"]?(0|f|false)\b)|(?<!TERRAFORM_)apply_auto_approve["']?\s*[:=]\s*["']?(t|true|1|y|yes|on)\b/i
// Where the variable is unset, set empty or only read.
const ATMOS_UNUSED =
  /(?:\bunset|(?<!\w)-u|\bRemove-Item)\s+(?:-v\s+)?(?:env:)?ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE(?!\w)|(?<!env:)ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=(?:""|'')?(?=[\s;&|]|$)|\$\{?ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE(?!\w)(?!\}?\s*[:+]?=)/gi
const isAtmosApproved = (command: string) => [command, cooked(command)].some(text => ATMOS_APPROVES.test(text.replace(ATMOS_UNUSED, '')))

// Not a plan of a stack named apply (atmos terraform plan vpc -s apply).
const isAtmosApply = (args: readonly string[]) => {
  const words = args.slice(args.indexOf('terraform') + 1)

  return args.includes('terraform') && subcommandsAt(words).some(at => words[at] === 'apply')
}

// A word that can follow the program's name, so that terraform is not a host's or a group's name (pdsh -w terraform kubectl apply).
const KNOWN_WORD = /^(tear-down|spin-up|backend|exec|run|run-all|stack|graph|hcl|show|deploy)$/
const isKnownCall = (args: readonly string[]) => {
  const starts = subcommandsAt(args)

  return (
    args.every(word => word.startsWith('-') && !isUnread(word)) ||
    starts.some(at => [OTHER_VERB, VERB, SURGERY, KNOWN_WORD].some(known => known.test(args[at] ?? ''))) ||
    ((args.some(isUnread) || starts.some(at => isFilledIn(args[at] ?? ''))) && args.some(word => isApproval(word, 'destroy')))
  )
}
// tf's own calls: tf is a common folder, user and namespace name too (su tf -c 'make apply', ssh tf uptime).
const isTfCall = (args: readonly string[]) => !/^(-|-[cflmps]|--(command|session-command|login|shell|preserve-environment))$/.test(args[0] ?? '') && isKnownCall(args)

// The command lines a word holds: itself, after a joined option (-a'terraform ...', --args=...) or socat's EXEC:, and a cmd= or "cmd": in it.
const KEYED = /(?:^|[\s{,"'])(?:\w+_)?(?:cmd|command|c|script|exec|shell|argv)["']?\s*[:=]\s*(?:'([^']*)'|"([^"]*)"|\[([^\]]*)\]|([^\s"'[][^\n]*))/gi
const linesIn = (word: string): string[] => [
  word.replace(/^(--[\w-]+=|-[a-zA-Z](?=[\w/(~$])|(exec|system|shell):)/i, ''),
  ...[...word.matchAll(KEYED)].map(([, single, double, list, bare]) => single ?? double ?? list?.replace(/["',]/g, ' ') ?? bare?.replace(/,/g, ' ') ?? ''),
]
// A call's words as a line again; what the shell fills in stays that.
const lineOf = (args: readonly string[]) =>
  args.map(word => (word === DYNAMIC ? '$(x)' : word.includes('\0') ? `"${word.replace(/["\\`$]/g, '\\$&').replaceAll('\0', '$(x)')}"` : quoted(word))).join(' ')
const NAMES_PROGRAM = /terra[fg]|tofu|atmos|cdktf|(?<![\w.-])tf(?![\w.-])/i
// A flag that takes a host, group, user or name, which can be terraform.
const TAKES_NAME = /^(-[wHhgxlu]|--(name|user|host|hosts))$/
// What the launchers of a command run, each line once.
const launchedOnce = (command: string): string[] => {
  const lines = [
    // npx -c "sh -c '...'", cmake -E env sh -c '...'.
    ...[...invocations(command, LAUNCHER, true), ...invocations(command, CMAKE, true).filter(args => args[0] === '-E')].flatMap(args =>
      args.flatMap((word, i) => (/\s/.test(word) && (SHELL_LINE.test(args[i - 1] ?? '') || /^(--call|-C)$/.test(args[i - 1] ?? '')) ? [word] : [])),
    ),
  ]

  for (const args of invocations(command, AFTER_WORD, true)) {
    const at = args.findIndex(word => /^(exec|run|--)$/.test(word))

    if (at >= 0) lines.push(lineOf(args.slice(args[at + 1] === '--' ? at + 2 : at + 1)))
  }

  const beside = invocations(command, PROGRAM_BESIDE, true)

  for (const args of [...beside, ...invocations(command, IN_A_WORD, true)]) {
    lines.push(...args.filter(word => /\s|argv=/.test(word)).flatMap(linesIn))
  }

  for (const args of beside) {
    const starts = args.flatMap((word, i) => (!TAKES_NAME.test(args[i - 1] ?? '') && (BINARY.test(word) || TF.test(word) ? isKnownCall(args.slice(i + 1)) : CDKTF.test(word) || ATMOS.test(word)) ? [i] : []))

    lines.push(...starts.slice(0, MOST_STARTS).map(i => lineOf(args.slice(i))))
  }

  return [...new Set(lines.map(line => line.replaceAll('\0', '$(x)')).filter(line => NAMES_PROGRAM.test(cooked(line))))]
}

// Every call of a terraform program: named itself, or after a launcher, whose quoted argument (npx -c "terraform ...") is split into words.
// The arguments stay in place, DYNAMIC where the shell fills one in; one that stood before the program is put last.
const calls = (command: string): string[][] => {
  // A program the shell names ($TF destroy) gets every check a written one does, once it has an apply or destroy. Read before
  // aliased, which parses another line: the parser keeps one line's reading, and a 64 KB line read twice is the bulk of the time.
  const byShell = namedByShell(command).map(withNewNames).filter(args => args.some(word => VERB.test(word) || /^--?auto-approve(=|$)/.test(word)) || stateSurgery(args.filter(word => !isFilledIn(word))) !== undefined)
  const launched = [...invocations(command, LAUNCHER, true), ...invocations(command, CMAKE, true).filter(args => args[0] === '-E'), ...atmosCalls(command)]

  return [
    // terragrunt exec -- terraform state rm x runs the program named after it, in a shell's line too (exec -- sh -c "terraform ...").
    ...invocations(command, BINARY, true).flatMap(args => {
      const words = args.includes('exec') ? args.flatMap(word => word.split(/\s+/)).filter(Boolean) : []
      const at = words.findIndex(word => BINARY.test(word))

      return at < 0 ? [args] : [args, words.slice(at + 1)]
    }),
    ...invocations(command, VERSION_MANAGER, true).flatMap(args => (args[0] === 'exec' ? [args.slice(1)] : [])),
    ...invocations(command, TF, true).filter(isTfCall),
    ...launched.flatMap(args => {
      const words = args.flatMap(word => word.split(/\s+/)).filter(Boolean)
      const at = words.findIndex(word => BINARY.test(word))

      // atmos terraform deploy is an apply with -auto-approve; terraform has no deploy of its own.
      const rest = words[at + 1] === 'deploy' ? ['apply', '-auto-approve', ...words.slice(at + 2)] : words.slice(at + 1)

      // A variable before the program can add words too (noglob env $FLAGS terraform apply tfplan).
      return at < 0 ? [] : [[...rest, ...(words.slice(0, at).some(word => isUnread(word) || /\$[\w{]/.test(word)) ? [DYNAMIC] : [])]]
    }),
    // atmos terraform apply vpc: the first word is the component, not a plan, so it counts as one that can be empty.
    ...atmosCalls(command).flatMap(args => {
      // Past its own flags (atmos --logs-level Debug terraform apply vpc).
      const words = args.slice(args.indexOf('terraform') + 1)
      const rest = args.includes('terraform') && positional(words)[0] === 'apply' ? words.toSpliced(words.indexOf('apply'), 1) : undefined
      const component = positional(rest ?? [])[0]

      return rest === undefined ? [] : [['apply', ...rest.map(word => (word === component ? '$component' : word))]]
    }),
    ...invocations(command, CONTAINER, true).flatMap(args => inContainer(args, false)),
    ...invocations(command, KUBE, true).flatMap(args => inContainer(args, true)),
    ...aliased(command),
    ...byShell,
  ].map(withNewNames)
}

// The TF_CLI_ARGS variables, set on the line or inherited: the words of each that change what a call does, under its suffix ('' for
// TF_CLI_ARGS). Only those words, each once, so a long value read for every call stays cheap; a flag with =1, so that it does not take
// the call's next word as its value.
type Flags = Map<string, Set<string>>
const CARRIED = /^(apply|destroy|state|workspace|env|rm|push|mv|delete|replace-provider|force-unlock|init|backend|--?(force|force-copy|state-out))$/
const addFlags = (flags: Flags, suffix: string, value: string) => {
  const words = cooked(value.replace(/[(),]/g, ' ')).split(/\s+/).filter(Boolean)
  const kept = words.flatMap((word, i) => {
    if (isApproval(word, 'apply') || (word.includes('$') && (ANY_APPROVES.test(word) || ANY_APPROVES.test(unset(word))))) {
      return ['-auto-approve=1']
    }

    if (/^[^=]*[$%]/.test(word)) {
      return ['$x']
    }

    const name = word.replace(/=.*$/, '')

    return !CARRIED.test(name) || /=(0|f|false)$/i.test(word) || (!word.startsWith('-') && isValue(words, i)) ? [] : [name.startsWith('-') ? `${name}=1` : name]
  })

  if (kept.length > 0) {
    flags.set(suffix, new Set([...(flags.get(suffix) ?? []), ...kept]))
  }
}
const suffixOf = (name: string) => name.replace(/^TF_CLI_ARGS_?/i, '').toLowerCase()
const flagsOf = (command: string, inherited: readonly (readonly [name: string, value: string])[]): Flags => {
  const flags: Flags = new Map()

  for (const text of [command, cooked(command)]) {
    for (const { 0: set, index } of text.matchAll(SET)) {
      const name = /^\w+/.exec(set)?.[0] ?? ''
      const quote = text[index - 1] ?? ''
      const end = /["']/.test(quote) && set[name.length] === '=' ? text.indexOf(quote, index) : -1
      const value = end >= 0 ? text.slice(index, end) : (set.match(BASH_VALUE)?.[0] ?? set)

      addFlags(flags, suffixOf(name), value.slice(name.length).replace(/^[\s+=}]+/, ''))
    }
  }

  for (const [name, value] of [...exported(command).map(word => [word.replace(/=[\s\S]*$/, ''), word.replace(/^[^=]*=?/, '')] as const), ...inherited]) {
    addFlags(flags, suffixOf(name), value)
  }

  return flags
}
// A call as it is written, and as Terraform reads it with those words put in after its subcommand (TF_CLI_ARGS_state=rm terraform state x),
// or first when it has none (TF_CLI_ARGS=destroy terraform).
const withFlags = (args: string[], flags: Flags): string[][] => {
  if (flags.size === 0) {
    return [args]
  }

  const verbAt = args.findIndex(word => VERB.test(word))
  const starts = subcommandsAt(args)

  // terraform -version shows the version, whatever else is there.
  if (starts.length === 0 && args.some(isVersion)) {
    return [args]
  }

  const firstAt = starts.find(at => SURGERY.test(args[at] ?? '')) ?? starts[0] ?? -1
  const secondAt = args.findIndex((word, i) => i > firstAt && !word.startsWith('-'))
  const first = args[firstAt] ?? ''
  const isFamily = SURGERY.test(first) && secondAt >= 0
  const second = `${first}_${args[secondAt] ?? ''}`.replaceAll('-', '_')
  const places: [suffix: string, at: number][] = [
    ['', firstAt],
    [first.replaceAll('-', '_'), firstAt],
    ...(isFamily ? ([['', secondAt], [second, secondAt]] as [string, number][]) : []),
    ...(verbAt >= 0 ? ([['', verbAt], [args[verbAt]?.startsWith('apply') ? 'apply' : 'destroy', verbAt]] as [string, number][]) : []),
  ]

  // A word the shell fills in can be the subcommand only where none is written: not in terraform graph, or in state list (state rm list
  // names no resource, so it fails).
  const isOpen = firstAt < 0 || (SURGERY.test(first) && !READS_STATE.test(args[secondAt] ?? ''))

  return [
    args,
    ...places.flatMap(([suffix, at]) => {
      const words = [...(flags.get(suffix) ?? [])].filter(word => word !== '$x' || isOpen)

      return words.length > 0 ? [[...args.slice(0, at + 1), ...words, ...args.slice(at + 1)]] : []
    }),
  ]
}
const isVersion = (word: string) => /^--?(v|version)$/.test(word)
// A flag's value named apply or destroy hides the subcommand after it (terragrunt --download-dir apply run --all destroy): the call is
// read once more from each later one, up to the first that is no flag's value (--working-dir apply run -- destroy).
const withoutValues = (args: string[]): string[][] => {
  const verbs = args.flatMap((word, i) => (VERB.test(word) ? [i] : []))
  const firstReal = verbs.findIndex(at => !isValue(args, at))
  const hidden = verbs.slice(1, firstReal < 0 ? undefined : firstReal + 1)

  return hidden.length > MOST_STARTS ? [[DYNAMIC]] : [args, ...hidden.map(at => args.map((word, i) => (i < at && VERB.test(word) ? 'value' : word)))]
}

// Interpreters that run code from their arguments (python -c, node -e, expect -c) or from stdin, which the parser hands on as
// their last words (python - <<EOF, echo ... | node): code that names a terraform program and then apply or destroy is not
// read, it is denied. Two searches, not one pattern, so the work stays linear.
// shortcut: a script file, and stdin from a file or a program (python < f, cat f | python), are not read; read them if that bites.
const INTERPRETER =
  /^(.*[\\/])?(i?python[\d.]*[tw]?|pypy[\d.]*|py|node(js)?|deno|bun|tsx|ts-node|perl|ruby|php|expect|tclsh|wish|lua|luajit|osascript|R|Rscript|julia|bb|elixir|guile|racket|jshell|groovy(?:sh)?|scala|cljs?|clojure)(\.exe)?$/i
// Strings joined where they stand ('terra' + 'form', "terra" "form", 'terra' . 'form') are read joined, and escapes decoded (\x74,
// \u plus 4 hex digits, \u{74}, \164).
// shortcut: a name built from variables (c = 'terra'; system(c + 'form destroy')) is not read, in any interpreter.
const JOINED = /["']\s*(?:[+.]\s*)?["']/g
const ESCAPE = /\\(?:x([\da-f]{2})|u([\da-f]{4})|u\{([\da-f]{1,6})\}|([0-7]{1,3}))/gi
// The names BINARY takes, inside a line: a version (terraform_1.9.8), opentofu and the 8.3 name.
const NAME_IN_TEXT = /(?<![\w.-])(terraform|tofu|terragrunt|opentofu|terra[fg]~\d+)(-bin|[-_.]?v?\d[\w.]*|[-_](linux|darwin|windows|freebsd|openbsd|solaris)[-_]\w+)?(?![\w-])/i
const decoded = (raw: string) =>
  raw.replace(ESCAPE, (_, hex?: string, uni?: string, braced?: string, oct?: string) => {
    const hexed = hex ?? uni ?? braced

    return character(hexed === undefined ? parseInt(oct ?? '', 8) : parseInt(hexed, 16))
  })
// The verb put in a variable counts wherever it stands (v="destroy -auto-approve"; system("terraform " v)), a comparison (== "destroy") not.
const SETS_VERB =
  /(?<![=!<>~])=(?!=)\s*(?:"[^"]*|'[^']*|[^\s"';=]*)(?<![\w-])(apply|destroy)(?![\w-])|(?<![\w-])set\s+--\s+["']?(apply|destroy)(?![\w-])|(?<![\w-])for\s+\w+\s+in\s[^;\n]{0,200}?(?<![\w-])(apply|destroy)(?![\w-])/i
// Also the changes to the state that no plan shows (terraform state rm x, 'init', '-force-copy').
const VERB_IN_TEXT =
  /(?<![\w-])(?:(?:apply|destroy|tear-down|spin-up|force-unlock)(?![\w-])|state[\s"',]{1,6}(?:rm|push)(?![\w-])|backend[\s"',]{1,6}delete(?![\w-])|--?force-copy(?!=(?:0|f|false)\b))/i
// The program itself, not a folder or file named for it (terraform/main.tf, terraform.log).
const PROGRAM_IN_TEXT = new RegExp(`${NAME_IN_TEXT.source}(?!/|\\.(?!(?:exe|cmd|bat)\\b)\\w)`, 'i')
// In a shell's line such a variable has to stand where the subcommand does (terraform -chdir=x $v): action=apply; terraform plan does not.
const VARIABLE_VERB = new RegExp(`${PROGRAM_IN_TEXT.source}["']?(?:\\s+["']?-\\S+)*\\s+["']?[$%]`, 'i')
const isVerbFirst = (text: string) => SETS_VERB.test(text) && VARIABLE_VERB.test(text)
// As written and decoded, so a decoded escape cannot hide a name that was readable before.
const runsVerb = (raw: string, isShell = false) =>
  [raw, decoded(raw)].some(text => {
    const code = text.replace(JOINED, '')
    const at = code.search(NAME_IN_TEXT)

    return at >= 0 && (VERB_IN_TEXT.test(code.slice(at)) || (isShell ? isVerbFirst(text) : SETS_VERB.test(text)))
  })
// Editors, pagers, debuggers and database clients that run a command line from an option (vim -c '!...', psql -c '\\! ...', sqlite3
// '.shell ...', gdb -ex 'shell ...', emacs --eval) or from stdin: read from what opens it in that program, as their files and queries can
// name terraform and apply too (vim terraform/apply.md, insert into log values ('Done! terraform apply ran')). One argument a line.
const BANG = String.raw`(?<!(?:[;&]|(?<!\w)(?:if|while)) ?)(?<![a-z])!(?!=)`
const CODE = String.raw`(?:system|systemlist|popen|execute|spawn|termopen|jobstart)\s*["'({[]|subprocess`
const ESCAPERS: readonly (readonly [program: RegExp, opens: RegExp])[] = [
  // Not a bang that ends a command (wq!, e!, set nowrap!), but :r!cmd. terminal can be cut to te, makeprg to mp.
  [
    /^(.*[\\/])?(n?vim?(\.\w+)?|gvim|rvim|rview|ex|view|vimdiff|ed|less)(\.exe)?$/i,
    new RegExp(String.raw`${BANG}|(?<![\w-])r(?:e(?:ad?)?)?!|${CODE}|(?<![\w-])te(?:r(?:m(?:i(?:n(?:al?)?)?)?)?)?\s|(?:make|grep|equal|format|keyword)(?:ex)?prg|(?<!\w)[mgefk]p=`, 'i'),
  ],
  [/^(.*[\\/])?emacs(client|-[\w-]+)?(\.exe)?$/i, /process|shell|compile|(?<!\w)term(?!\w)/i],
  // \! and a backtick in a backslash command, copy ... to program, \o |cmd and \g |cmd.
  [/^(.*[\\/])?psql(\.exe)?$/i, /\\!|\\\w+[^`\n]{0,200}`|(?<!\w)(to|from)\s+program(?!\w)|\\(o|out|gx?|w|write)\s*["']?\|/i],
  [/^(.*[\\/])?(mysql|mariadb)(\.exe)?$/i, /\\[!P]|--pager|(?:^|["';]|\\n|(?<!\w)echo\s|^-\w*e|--execute=)\s*(system|pager)\s/im],
  // A dot command can be cut short (.sh, .sys). edit() runs its second argument.
  [
    /^(.*[\\/])?(sqlite3|duckdb)(\.exe)?$/i,
    /(?:^|["']|\\n|(?<!\w)echo\s)\s*\.(?:s(?:h(?:e(?:ll?)?)?|y(?:s(?:t(?:em?)?)?)?)?\s|(?:o|r|i|e|w)\w*\s[^\n]{0,200}\|)|(?<!\w)edit\s*\(/im,
  ],
  [/^(.*[\\/])?(gdb|lldb)(\.exe)?$/i, new RegExp(String.raw`${BANG}|(?<![\w-])(?:shell|pipe|make)\s|${CODE}|^\s*\|`, 'im')],
]
// What reads its commands on stdin: not less, whose stdin is the text it shows.
const READS_STDIN = /^(.*[\\/])?(n?vim?(\.\w+)?|rvim|ex|ed|psql|mysql|mariadb|sqlite3|duckdb|gdb|lldb)(\.exe)?$/i
const escapes = (text: string, opens: RegExp) => {
  const at = text.search(opens)
  const code = at < 0 ? '' : text.slice(at)

  // Quotes as blanks too: a list of arguments (call-process "terraform" nil nil nil "destroy" "-auto-approve") reads joined otherwise.
  return [code, code.replace(/["']/g, ' ')].some(one => {
    const joined = decoded(one).replace(JOINED, '')
    const from = joined.search(PROGRAM_IN_TEXT)

    return from >= 0 && (VERB_IN_TEXT.test(joined.slice(from)) || isVerbFirst(one))
  })
}
// More programs that run a command line this guard does not read as one, when the command names terraform and apply or destroy:
// at and batch (from stdin), a git alias that starts with ! (git -c alias.d='!terraform destroy' d, git config alias.d ...), git config
// from the environment, and .NET's Process.Start.
const SCHEDULER = /^(.*[\\/])?(at|batch|schtasks|crontab)(\.exe)?$/i
// Environment variables whose value git, less, man or an editor's caller runs as a command line (GIT_SSH_COMMAND='terraform ...' git fetch).
// Any prefix too (GH_PAGER, SUDO_EDITOR, KUBE_EDITOR). Read from a word's start only, so the work stays linear.
const ENV_RUNNER =
  /(?<!\w)(?:\w*_)?(GIT_(SSH_COMMAND|SSH|EDITOR|SEQUENCE_EDITOR|PAGER|EXTERNAL_DIFF|ASKPASS|PROXY_COMMAND)|SSH_ASKPASS|PAGER|MANPAGER|EDITOR|VISUAL|LESSOPEN|LESSCLOSE|BROWSER|RSYNC_RSH|BASH_ENV)\b/
// make's recipes from its arguments or stdin (make --eval='x:;terraform destroy', make -f - <<EOF).
const MAKE = /^(.*[\\/])?(g?make|just)(\.exe)?$/i
const makeReadsText = (args: readonly string[]) =>
  args.some(
    (word, i) =>
      /^(--eval|-E)/.test(word) ||
      /^(--file|--makefile|--justfile)=(-|\/dev\/stdin)$/.test(word) ||
      (/^(-f|--file|--makefile|--justfile)$/.test(args[i - 1] ?? '') && /^(-|\/dev\/stdin)$/.test(word)),
  )
// PowerShell's other ways to start a process or run a string, scheduled tasks, git config from the environment, and tar's own commands.
const RUNNER_TEXT =
  /Diagnostics\.Process|ProcessStartInfo|\[Process\]|Process\.Start|Interaction\]?(::|\.)Shell|ShellExecute|CreateProcess|Win32_Process|scriptblock\]::Create|NewScriptBlock|InvokeScript|ScheduledTask|GIT_CONFIG_(VALUE_\d+|PARAMETERS)|--config-env|--checkpoint-action|--to-command|--use-compress-program|--info-script|--new-volume-script/i
const SOCAT = /^(.*[\\/])?socat(\.exe)?$/i
const GIT = /^(.*[\\/])?git(\.exe)?$/i
// A git config value or option that git runs (-c core.editor=..., -c alias.d='!...', --exec, git config ...), and the command lines
// of submodule foreach and bisect run. Also filter-branch's filters, fetch's and push's --upload-pack and --receive-pack (clone -u),
// and grep's pager (-O). A commit message (-m "terraform apply") or a search (git grep 'terraform apply') is none of them.
const GIT_RUNS_FLAG = /^(-[cxuO]|--(exec|extcmd|upload-pack|receive-pack|open-files-in-pager|(tree|index|msg|commit|env|parent|tag-name)-filter))$/
const GIT_RUNS_JOINED = /^(-[cxuO].|--(exec|extcmd|upload-pack|receive-pack|open-files-in-pager|(tree|index|msg|commit|env|parent|tag-name)-filter)=)/
const gitRuns = (args: readonly string[]) =>
  args.some((word, i) => (GIT_RUNS_FLAG.test(args[i - 1] ?? '') || GIT_RUNS_JOINED.test(word)) && runsVerb(word.replace(/^(-[cxuO]|--[\w-]+=)/, ''), true)) ||
  (args.some(word => /^(config|submodule|bisect)$/.test(word)) && runsVerb(args.join(' '), true))
// awk runs a command line only from system(), getline or a print to a pipe: only then is its program read, regexes (/a|b/) aside.
const AWK = /^(.*[\\/])?[gmn]?awk(\.exe)?$/i
const AWK_RUNS = /system\s*\(|getline|\|/
const AWK_COMPARES = /(?:[=!]=|!?~)\s*"[^"]*"/g
const awkRuns = (code: string) => {
  const plain = code.replace(/\/[^/\n;"]*\//g, ' ')

  // system( and getline as written too: a division (x=1/1 system(c)/1) reads like a regex. The verb can stand before the program's name in
  // any form (split("destroy", a), a function's return, for (v in a)), but not in a regex or a comparison.
  return (
    (AWK_RUNS.test(plain) || /system\s*\(|getline/.test(code)) &&
    (runsVerb(code, true) || (PROGRAM_IN_TEXT.test(decoded(code).replace(JOINED, '')) && VERB_IN_TEXT.test(decoded(plain.replace(AWK_COMPARES, ' ')).replace(JOINED, ''))))
  )
}
// GNU sed's e command (1e cmd, /x/e cmd) and s///e flag run a command line.
// shortcut: an s command with another delimiter than / (s|a|b|e) is not read for its e flag.
const SED = /^(.*[\\/])?g?sed(\.exe)?$/i
const SED_EXEC = /(?:^|[\d$/;{}!,\n])\s*e(?:\s|$)|\/[gpiImMw\d]*e[gpiImM\d]*$/
// The script in an option word (--expression='e cmd', -ee cmd, -nee cmd) is read without the option.
const sedScript = (word: string) => word.replace(/^(--expression=|-[a-zA-Z]*?e)/, '')
// A copy or link of terraform under another name (ln -s "$(command -v terraform)" tf; ./tf destroy -auto-approve).
// shortcut: one made by an earlier command is not seen.
const COPIER =
  /^(.*[\\/])?(ln|link|cp|mv|install|rsync|scp|cat|tee|dd|hash|fsutil|copy|xcopy|robocopy|ren|rename|base64|curl|tar|cpio|ditto|Copy-Item|cpi|Move-Item|mi|Rename-Item|rni|New-Item|ni|mklink)(\.exe)?$/i
// .NET's file copies, which are no program: [IO.File]::Copy((gcm terraform).Source, 'tf.exe').
const DOTNET_COPY = /IO\.File\]::(Copy|Move|Replace)|Create(Symbolic|Hard)Link/i
const LOOKUP = /(?<![\w-])(command\s+-[vV]|which|whence|where(\.exe)?|type|Get-Command|gcm)(\s+-\w+)*\s+(terraform|tofu|terragrunt)(?![\w-])/i
const NAMES_BINARY = /(?<![\w.-])(terraform|tofu|terragrunt)(\.exe)?(?![\w.-])/i
const SHORT_NAMES = ['terraform', 'tofu', 'terragrunt', 'terraform.exe', 'tofu.exe', 'terragrunt.exe']
// A copier's source word that is the program: by name, zsh's =terraform, or a glob that matches its name (/usr/local/bin/terr*).
const isSource = (word: string) => {
  const name = word.replace(/^=/, '').replace(/^.*[\\/=]/, '')

  if (BINARY.test(name) || !/[*?[]/.test(name)) {
    return BINARY.test(name)
  }

  // Matched only against the short names (14 characters at most), so with few stars the work stays small.
  return globCan(name, SHORT_NAMES)
}
const runsElsewhere = (command: string) => {
  const text = cooked(command)
  const copiers = invocations(command, COPIER)

  return (
    ESCAPERS.some(
      ([program, opens]) =>
        invocations(command, program, true).some(args => escapes(args.join('\n'), opens)) ||
        // What they read on stdin, a line at a time: psql <<EOF, echo '.shell ...' | sqlite3.
        (/\||<</.test(command) && command.split('\n').some(line => escapes(line, opens)) && invocations(command, program).length > 0 && invocations(command, READS_STDIN).length > 0),
    ) ||
    // Raw too, where an escape the shell keeps (\x74erraform) is the name.
    ((runsVerb(text, true) || runsVerb(command, true)) &&
      (invocations(command, SCHEDULER).length > 0 ||
        RUNNER_TEXT.test(text) ||
        // socat EXEC:'terraform destroy' SYSTEM:'echo yes': an apply here too, whose prompt the other address answers.
        invocations(command, SOCAT, true).some(args => runsVerb(args.join(' '), true)) ||
        invocations(command, GIT, true).some(gitRuns) ||
        invocations(command, SED, true).some(args => args.some(word => SED_EXEC.test(word) || SED_EXEC.test(sedScript(word))) && runsVerb(args.join(' '), true)) ||
        ENV_RUNNER.test(text) ||
        invocations(command, MAKE, true).some(makeReadsText) ||
        // A Dockerfile or manifest in a heredoc (docker build - <<EOF, kubectl apply -f - <<EOF).
        ((invocations(command, CONTAINER).length > 0 || invocations(command, KUBE).length > 0) && ANY_APPROVES.test(text)))) ||
    invocations(command, AWK, true).some(args => awkRuns(args.join(' '))) ||
    // Inline code that names the program can copy it too (python -c "shutil.copy(shutil.which('terraform'), 'tf')").
    (((copiers.length > 0 && (copiers.some(args => args.some(isSource)) || LOOKUP.test(text))) ||
      (DOTNET_COPY.test(text) && (LOOKUP.test(text) || NAMES_BINARY.test(command))) ||
      invocations(command, INTERPRETER).some(args => NAMES_BINARY.test(args.join(' ')))) &&
      /(?<![\w.-])(apply|destroy|tear-down|spin-up)(?![\w.-])/.test(text))
  )
}

// cdktf deploys and destroys through terraform, and its --auto-approve skips the review as terraform's does; so does a word the
// shell fills in, which can be that flag. Also as npx cdktf, and as the package's name (npx cdktf-cli).
const CDKTF = /^(.*[\\/])?cdktf(-cli)?(@[\w.-]+)?(\.(exe|cmd))?$/i
const cdktfCalls = (command: string, name = CDKTF, launcher = LAUNCHER) => [
  ...invocations(command, name, true),
  ...invocations(command, launcher, true).flatMap(args => {
    const words = args.flatMap(word => word.split(/\s+/)).filter(Boolean)
    const at = words.findIndex(word => name.test(word))

    return at < 0 ? [] : [words.slice(at + 1)]
  }),
]
const isFilledIn = (word: string) => isUnread(word) || HIDDEN.test(word)

// The other tools whose destroy asks first: cdk, pulumi (down and dn too) and cdktf, also as node runs them (node .../aws-cdk/bin/cdk).
// cloud-guard denies the flags that skip the question; an answer fed to it is denied here, as terraform's is.
// Also LocalStack's cdklocal and pulumilocal, and a nix package's name (nixpkgs#pulumi, nixpkgs#nodePackages.aws-cdk).
const CDK = /^(.*[\\/#])?(nodePackages\.)?(cdk(local)?|aws-cdk(-local)?|cdktf(-cli)?)(@[^\s\\/]*)?(\.(exe|cmd|ps1|js))?$/i
const PULUMI = /^(.*[\\/#])?pulumi(local)?(@[^\s\\/]*)?(\.(exe|cmd|ps1))?$/i
const NODE_LAUNCHER = new RegExp(`${LAUNCHER.source}|${String.raw`^(.*[\\/])?(node|bun|deno|tsx|ts-node(-\w+)?)(\.(exe|cmd))?$`}`, 'i')
// As CALL_AT, for these; quotes and escapes inside a name too (pul''umi), as the shell drops them.
const OTHER_AT = new RegExp(String.raw`(?<![\w.-])(?:${['cdk', 'cdklocal', 'cdktf', 'pulumi', 'pulumilocal'].map(name => [...name].join('["\'\\\\`^]*')).join('|')})(?![\w.-])|\$[\w@*{]|%\w`, 'gi')
const EXPECT = /^(.*[\\/])?(auto)?expect(\.exe)?$/i
const OTHER_NAME = /(?<![\w.-])(?:(?:aws-)?cdk(?:-?local)?|cdktf|pulumi(?:local)?)(?![\w.-])/i
const DESTROYS_IN_CODE = new RegExp(String.raw`${OTHER_NAME.source}[^\n;]{0,1000}(?<![\w.-])(?:destroy|down|dn)(?![\w.-])`, 'i')
// Code in another language that names one of them and its destroy: in one statement, or with either in a variable (c='pulumi'; system(c + ' destroy'))
// where the code starts a program, as expect's always does.
const codeDestroys = (raw: string, startsProgram = false) =>
  OTHER_NAME.test(decoded(raw).replace(JOINED, '')) &&
  [raw, decoded(raw)].map(text => text.replace(JOINED, '')).some(code => DESTROYS_IN_CODE.test(code) || ((startsProgram || STARTS_PROGRAM.test(raw)) && OTHER_NAME.test(code) && /(?<![\w.-])destroy(?![\w.-])/.test(code)))
// An option that hands an interpreter its code (python -c, node -e, perl -E), or stdin (python -). Without one, a word is code only if it
// names both the tool and the destroy: node node_modules/aws-cdk/bin/cdk destroy is a plain call.
const TAKES_CODE = /^(-|-\w*[ceE]|--(eval|print|execute|command)(=.*)?)$/
// Options whose value names no subcommand, so one the shell fills in is none (cdk -a $A synth, pulumi -s "$STACK" up).
const CDK_VALUED = /^(-[acopr]|--(app|build|context|output|plugin|profile|region|role-arn|toolkit-stack-name|require-approval))$/
const PULUMI_VALUED = /^(-[Csm]|--(cwd|stack|color|config-file|message|tracing|profiling))$/
const JOBS = /^:::?:?\+?$/
const isOtherDestroyFed = (command: string, isAnswered = false) => {
  const destroys = (args: readonly string[], verb: RegExp, valued: RegExp) => {
    const stopAt = args.findIndex(word => STOP.test(word) && !JOBS.test(word))
    const own = stopAt < 0 ? args : args.slice(0, stopAt)

    // Help and a preview destroy nothing; a later --help=false, or a word the shell fills in, can turn that off.
    if (own.some((word, i) => /^(-h|--help|--preview-only)$/.test(word) && !canBeValue(own, i)) && !args.some(word => /^--(help|preview-only)=/.test(word) || isFilledIn(word))) {
      return false
    }

    // The words that can be the subcommand: the first one, and each before it that is a flag's value only if that flag takes one. A word
    // the shell fills in may be it (yes | pulumi $V, cdk $(echo destroy)), in part too (cdk des$(echo troy)).
    for (const [i, word] of args.entries()) {
      const before = args[i - 1] ?? ''

      if (word === DYNAMIC || isFilledIn(word) ? !valued.test(before) : verb.test(word)) {
        return true
      }

      if (word === '' || word === DYNAMIC || word.startsWith('-') || JOBS.test(word)) {
        continue
      }

      if (args[i + 1] === DYNAMIC && ['destroy', 'down', 'dn'].some(one => one.startsWith(word))) {
        return true
      }

      // Not by isValue, whose bare flags are Terraform's: cdk's -a takes a value.
      if (before === '--' || before === DYNAMIC || !/^-[^=]*$/.test(before)) {
        break
      }
    }

    return false
  }
  // An input of /dev/null answers nothing.
  const isAnyFed = isAnswered || isFed(command.replace(/(?<![<>\d}&])0?<\s*\/dev\/null(?=[\s;&|)]|$)/g, ' '), OTHER_AT)
  // parallel hands its jobs the words after ::: and an input of its own.
  const feedsIt = (args: readonly string[]) => isAnyFed || args.some(word => JOBS.test(word))

  return (
    cdktfCalls(command, CDK, NODE_LAUNCHER).some(args => feedsIt(args) && destroys(args, /^destroy$/, CDK_VALUED)) ||
    cdktfCalls(command, PULUMI, NODE_LAUNCHER).some(args => feedsIt(args) && destroys(args, /^(destroy|down|dn)$/, PULUMI_VALUED)) ||
    // expect types the answer (expect -c 'spawn cdk destroy; send y'), and so can other code; socat's other address does.
    [...invocations(command, EXPECT, true), ...invocations(command, SOCAT, true)].some(args => codeDestroys(args.join(' '), true)) ||
    invocations(command, INTERPRETER, true).some(args => (args.some(word => TAKES_CODE.test(word)) ? [args.join(' ')] : args).some(code => codeDestroys(code)))
  )
}

// State changes no plan shows: state rm forgets resources (the next apply makes them again), state push overwrites the stored
// state, workspace delete -force drops a workspace's state with its resources still running, and force-unlock breaks another
// run's lock (its prompt can be answered from a pipe). A word the shell fills in where the verb or -force stands counts as one.
// A plan made earlier in the same command (terraform plan -out=p && terraform apply p, make plan, terragrunt --flag plan, plan-all):
// a terraform call with the word plan or a -out, or a make, just or task target named for a plan, and that word before the last
// apply in the text. shortcut: a plan of another file before an apply is denied too; run them apart.
const PLAN_WORD = /(?<![\w.-])plan(-all)?(?![\w.-])|(?<![\w-])-out(=|\s)/i
const APPLY_WORD = /(?<![\w.-])(?:apply|spin-up)(?![\w.-])/gi
const TASK_RUNNER = /^(.*[\\/])?(g?make|just|task|mage)(\.exe)?$/i
// What can run an apply after a plan written behind it: a trap, function, loop, alias, script, script block or background job. Read with
// ${NAME} gone. Also a variable that holds the apply (x='terraform apply p'; ...; $x), and an apply in a pipeline with the plan.
// shortcut: with none of them the text's order is the order run, so terraform apply p && terraform plan -out=next runs. An apply written to
// a file that the line then runs is not read.
const REORDERS =
  /\(\s*\)|\{|(?<![&>|])&(?![&>])|(?<![\w-])(trap|function|while|until|for|foreach|select|coproc|PROMPT_COMMAND|alias|set-alias|new-alias|sal|nal|eval|iex|invoke-expression|source|(ba|z|da|k)?sh|pwsh|powershell)(?![\w-])|\.(sh|ps1|bat|cmd)\b/i
const HOLDS_APPLY = /=\s*(?:"[^"]*|'[^']*)(?<![\w.-])apply(?![\w.-])/i
const SUBSHELL = /(?:^|[;&|\n])[ \t]*\(/
const isBesidePlan = (command: string) => {
  const pipedAt = (text: string, from: number) => {
    const applyAt = text.slice(from).search(/(?<![\w.-])apply(?![\w.-])/i)

    return applyAt < 0 ? -1 : from + applyAt
  }
  const openAt = command.search(SUBSHELL)
  const innerAt = openAt < 0 ? -1 : pipedAt(command, openAt)

  return (
    // (sleep 60; terraform apply p) | terraform plan -out=p
    (innerAt >= 0 && PLAN_WORD.test(command.slice(innerAt).split(/\)[ \t]*\|(?!\|)/).slice(1).join(' '))) ||
    // sleep 60 | terraform apply p | terraform plan -out=p
    command.split(/;|\n|&&|\|\|/).some(part => {
      const pipeAt = part.includes('|') ? part.indexOf('|', Math.max(0, pipedAt(part, 0))) : -1

      return pipeAt >= 0 && pipedAt(part, 0) >= 0 && PLAN_WORD.test(part.slice(pipeAt))
    })
  )
}
// Every plan file written has another name than every one applied, all in plain text, and nothing copies one to the other
// (terraform apply dev.tfplan; source env.sh; terraform plan -out=prod.tfplan).
const isOtherPlan = (command: string, all: readonly string[][]) => {
  const outs = all.flatMap(args => args.flatMap((word, i) => (/^--?out$/.test(word) ? [args[i + 1] ?? ''] : /^--?out=/.test(word) ? [word.replace(/^--?out=/, '')] : [])))
  const applied = all.flatMap(args => {
    const at = args.findIndex(word => VERB.test(word))

    return at < 0 ? [] : [positional(args.slice(at + 1))]
  })
  const nameOf = (word: string) => word.replace(/^.*[\\/]/, '').toLowerCase()
  const written = new Set(outs.map(nameOf))

  return (
    outs.length > 0 &&
    applied.every(words => words.length > 0) &&
    [...outs, ...applied.flat()].every(word => /^[\w./\\:@+-]+$/.test(word)) &&
    !applied.flat().some(word => written.has(nameOf(word))) &&
    invocations(command, COPIER).length === 0 &&
    invocations(command, INTERPRETER).length === 0
  )
}
const plansFirst = (command: string, all: readonly string[][]) => {
  const isTaskPlan = invocations(command, TASK_RUNNER).some(args => args.some(word => /plan/i.test(word)))
  const isPlan = (args: readonly string[]) => args.some(word => /^plan(-all)?$/.test(word))
  const writesPlan =
    isTaskPlan ||
    all.some(args => args.some(word => /^--?out(=|$)/.test(word)) || (isPlan(args) && args.some(word => /^--(terragrunt-)?out-dir(=|$)/.test(word)))) ||
    (all.some(isPlan) && (command.match(SET) ?? []).some(set => /-out\b/.test(set)))
  const hasPlan = writesPlan || all.some(isPlan)

  if (writesPlan && (REORDERS.test(command.replace(/\$\{\w+\}/g, '')) || HOLDS_APPLY.test(command) || isBesidePlan(command)) && (isTaskPlan || !isOtherPlan(command, all))) {
    return true
  }

  // With quotes and escapes gone, as the shell drops them (pl''an, a\\pply).
  return (
    hasPlan &&
    [command, cooked(command)].some(text => {
      const planAt = text.search(PLAN_WORD)

      return planAt >= 0 && planAt < Math.max(-1, ...[...text.matchAll(APPLY_WORD)].map(({ index = -1 }) => index))
    })
  )
}
const SURGERY = /^(state|workspace|env|force-unlock)$/
const READS_STATE = /^(list|show|pull|select|new|identities)$/
// A state or workspace command that a flag or verb from TF_CLI_ARGS can turn into one that drops state: not one that only reads, and not a
// flag's value before another subcommand (--working-dir state plan).
const isOpenToFlags = (args: readonly string[]) =>
  subcommandsAt(args).some(at => {
    const next = args.slice(at + 1).find(word => !word.startsWith('-')) ?? ''

    return /^(state|workspace|env)$/.test(args[at] ?? '') && !READS_STATE.test(next) && !OTHER_VERB.test(next) && !VERB.test(next)
  })
const stateSurgery = (args: readonly string[]): string | undefined => {
  // terragrunt run -- state rm x and run-all state rm x run terraform's own state rm.
  const starts = subcommandsAt(args).filter(at => SURGERY.test(args[at] ?? '') || /^(init|backend)$/.test(args[at] ?? ''))

  return starts.length > MOST_STARTS ? 'with this many flags' : starts.map(at => surgeryAt(args, at)).find(found => found !== undefined)
}
const isForceCopy = (word: string) => /^--?force-copy(=.*)?$/.test(unset(word)) && !/=(0|f|false)$/i.test(word)
const surgeryAt = (args: readonly string[], at: number): string | undefined => {
  const first = args[at] ?? ''
  const rest = args.slice(at + 1)
  const second = rest.find(word => !word.startsWith('-') || isFilledIn(word)) ?? ''
  // Past a flag's value (terragrunt backend --working-dir x delete).
  const later = positional(rest)[0] ?? ''
  const isForced = args.some(word => (/^--?force(=.*)?$/.test(word) && !/=(0|f|false)$/i.test(word)) || isFilledIn(word))

  // Each -dry-run must be on: the last one wins, and one after a flag that takes a value is that value (-backup -dry-run).
  const dryRuns = args.filter((word, i) => /^--?dry-run(=.*)?$/i.test(word) && !/^--?(backup|state|lock-timeout|var|var-file)$/.test(args[i - 1] ?? ''))
  const isDryRun = dryRuns.length > 0 && dryRuns.every(word => /^--?dry-run(=(1|t|true))?$/i.test(word))

  const change = [second, later].find(word => /^(rm|push)$/.test(word)) ?? second

  if (first === 'state' && (/^(rm|push)$/.test(change) || isFilledIn(change)) && !(change === 'rm' && isDryRun)) {
    return `state ${isFilledIn(change) ? 'with a filled-in subcommand' : change}`
  }

  // init -force-copy answers yes to overwriting the state already in the new backend.
  if (first === 'init') {
    // A word the shell fills in counts only beside -migrate-state, as init often takes its backend's settings that way.
    const isMove = MOVES.isCall(args)

    return rest.some((word, i) => isForceCopy(word) || globCan(word, ['-force-copy', '--force-copy']) || (isMove && word.includes('\0') && !/^--?[\w-]+=/.test(word) && !canBeValue(rest, i)))
      ? 'init -force-copy'
      : undefined
  }

  // terragrunt's backend delete removes the unit's stored state, and migrate --force overwrites another's.
  if (first === 'backend') {
    return [second, later].includes('delete') || isFilledIn(second) ? 'backend delete' : [second, later].includes('migrate') && isForced ? 'backend migrate --force' : undefined
  }

  // state mv -state-out moves a resource out of the state, as state rm does.
  if (first === 'state' && second === 'mv' && args.some(word => /^--?state-out(=|$)/.test(word))) {
    return 'state mv -state-out'
  }

  // replace-provider -auto-approve points the state's resources at another provider source, unasked.
  if (first === 'state' && second === 'replace-provider' && args.some(word => (/^--?auto-approve(=.*)?$/i.test(word) && !/=(0|f|false)$/i.test(word)) || isFilledIn(word))) {
    return 'state replace-provider -auto-approve'
  }

  // env is workspace's old name, which Terraform still takes.
  if (/^(workspace|env)$/.test(first) && (second === 'delete' || isFilledIn(second)) && isForced) {
    return 'workspace delete -force'
  }

  // Before another subcommand it is a flag's value (terragrunt --working-dir force-unlock plan); a lock's ID is no such word.
  return first === 'force-unlock' && !(args[at - 1] !== '--' && isValue(args, at) && (OTHER_VERB.test(second) || VERB.test(second))) ? 'force-unlock' : undefined
}

// isAnswered: the tool keeps the program's input open, so the agent's next call can answer its prompt.
type Inherited = { flags?: [name: string, value: string][]; tgAll?: string; tgGraph?: string; atmosApproves?: string; isAnswered?: boolean }

type Refusal = [rule: string, why: string] | undefined
// The command, then what its launchers run, read together so that what the command sets still counts. Lines first, as a heredoc or an open
// quote in the command would hide them; one of those in a line cannot hide the command, which is read alone before.
const refusal = (raw: string, env: Inherited = {}): Refusal => {
  const command = plainNames(raw)
  const found = judged(command, env)

  if (found !== undefined || !NAMES_PROGRAM.test(cooked(command))) {
    return found
  }

  const lines = new Set<string>()

  for (let from = command, i = 0; i < 4 && from !== ''; i++) {
    if (unreadable(from) !== undefined) {
      return runsVerb(from) ? ['unreadable', `a line that a launcher runs cannot be read. Write it more simply. ${HOW}`] : undefined
    }

    const more = launchedOnce(from).filter(line => !lines.has(line))

    more.forEach(line => lines.add(line))
    from = more.join('\n')
  }

  // Only the last line's heredoc hides nothing.
  const [plain, open] = [false, true].map(isOpen => [...lines].filter(line => line.includes('<<') === isOpen)) as [string[], string[]]

  if (open.length > 1) {
    return ['unreadable', `more than one heredoc in what a launcher runs. Run them apart. ${HOW}`]
  }

  return lines.size === 0 ? undefined : judged([...plain, command.includes('<<') ? '' : command, ...open].join('\n'), env)
}
const judged = (command: string, env: Inherited): Refusal => {
  const unread = unreadable(command)

  if (unread !== undefined) {
    return ['unreadable', `${unread}, so it is not run. Write it more simply.`]
  }

  // Read as written, with quotes and escapes gone, and as export gets its words (export TF_CLI_ARG''S_destroy=..., $'TF_CLI_ARG\x53').
  const sets = [
    ...(command.match(SET) ?? []),
    ...(cooked(command).match(SET) ?? []),
    ...exported(command),
  ]
  const isInjected = sets.some(set => APPROVES.test(cooked(set)))
  const isPieced =
    [...command.matchAll(SET)].some(set => PIECED.test(set[0].match(BASH_VALUE)?.[0] ?? set[0]) || (/env:$/i.test(command.slice(Math.max(0, set.index - 4), set.index)) && !PLAIN_PS.test(set[0]))) ||
    writtenNames(command).some(name => /^TF_CLI_ARGS/i.test(name))
  // Once per command: inside the loop it rescanned the whole command for every apply (64 KB of applies took ~2 s).
  const isDynamic = setsDynamicName(command)
  const approvesAnywhere = ANY_APPROVES.test(cooked(command)) || (WRITES.test(command) && FLAG_FILE.test(cooked(command)))
  const isEveryUnit = TG_EVERY_UNIT.test(command) || TG_EVERY_UNIT.test(cooked(command)) || isTrue(env.tgAll) || isTrue(env.tgGraph)

  for (const args of namedByShell(command)) {
    // A word the shell fills in before the program, under a wrapper or as the program, can add arguments or another subcommand
    // (env $(echo TF_CLI_ARGS=-auto-approve) terraform apply tfplan): any terraform call after one is denied.
    if (args.some(word => BINARY.test(word.replaceAll('\0', '')))) {
      return ['variable-before-program', `a $VAR or $( ) before terraform, under a wrapper or as the program, can add its arguments or subcommand. Write it out. ${HOW}`]
    }
  }

  // Joined: after a wrapper (sudo python -c, sudo python - <<EOF) the parser splits the code into words.
  if (invocations(command, INTERPRETER).some(args => runsVerb(args.join(' '))) || runsElsewhere(command)) {
    return ['inline-code', `inline code that names terraform and apply or destroy runs it where this guard cannot read it. Run it from the shell. ${HOW}`]
  }

  if (
    (isTrue(env.atmosApproves) || isAtmosApproved(command)) &&
    atmosCalls(command).some(args => isAtmosApply(args) && !args.some(word => /^--(from-plan(=true)?|planfile(=.+)?)$/.test(word)))
  ) {
    return ['auto-approve', `ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE makes atmos apply with no review. Unset it, or apply a reviewed plan with --from-plan.`]
  }

  for (const args of cdktfCalls(command)) {
    if (env.isAnswered && args.some(word => /^(deploy|apply|destroy|watch)$/.test(word))) {
      return ['cdktf-auto-approve', `the next call to this tool can answer cdktf's prompt. Run \`cdktf diff\` and give the user the deploy or destroy to run.`]
    }

    // watch deploys on every change; yargs takes the flag camel-cased too (--autoApprove).
    if (
      args.some(word => /^(deploy|apply|destroy|watch)$/.test(word) || isFilledIn(word)) &&
      args.some(word => (/^--?auto-?approve(=.*)?$/i.test(word) && !/=(0|f|false)$/i.test(word)) || isFilledIn(word))
    ) {
      return ['cdktf-auto-approve', `cdktf with --auto-approve, or a word the shell fills in, deploys or destroys without a review. Run \`cdktf diff\`, then \`cdktf deploy\` without it.`]
    }
  }

  if (isOtherDestroyFed(command, env.isAnswered)) {
    return ['destroy-fed-input', 'a cdk, cdktf or pulumi destroy takes its approval from the user, not from a pipe, a file or a script. Run `cdk diff` or `pulumi preview`, then give the user the exact command to run themselves with the `!` prefix.']
  }

  const flags = flagsOf(command, env.flags ?? [])
  const isAssembled = assembled(command)
  let isFedHere: boolean | undefined
  const isFedApply = () => (isFedHere ??= feeds(command, APPLIES, env.isAnswered))
  let isMoveFedHere: boolean | undefined
  const isMoveFed = () => (isMoveFedHere ??= isMultiplexed(command) || feeds(command, MOVES, env.isAnswered))

  const all = calls(command)
  // Once per command: thousands of applies each read the whole line again.
  let isPlanned: boolean | undefined
  const isPlannedHere = () => (isPlanned ??= plansFirst(command, all))

  for (const args of all.flatMap(withoutValues).flatMap(args => withFlags(args, flags))) {
    const verbAt = args.findIndex(word => VERB.test(word))
    // What is written before the first word the shell fills in: only that much is known to be where it looks.
    const unreadAt = args.findIndex(isUnread)
    const head = unreadAt < 0 ? args : args.slice(0, unreadAt)
    const stopAt = head.findIndex(word => STOP.test(word))
    const isHelp = head.slice(0, stopAt < 0 ? undefined : stopAt).some((word, i) => HELP.test(word) && !canBeValue(head, i))
    const surgery = isHelp ? undefined : stateSurgery(args)

    if (surgery !== undefined) {
      return ['state-surgery', `terraform ${surgery} changes the state with no plan to review. Give the user the exact command to run themselves with the \`!\` prefix.`]
    }

    // Its question, whether to overwrite the state already in the new backend, answered from a pipe, a file or the tool's next call.
    if (!isHelp && MOVES.isCall(args) && subcommandsAt(args).some(at => args[at] === 'init') && isMoveFed()) {
      return ['state-surgery', `terraform init -migrate-state takes its approval from the user, not from a pipe or a file. Give the user the exact command to run themselves with the \`!\` prefix.`]
    }

    if (!isHelp && (isPieced || isDynamic) && isOpenToFlags(args)) {
      return ['state-surgery', 'TF_CLI_ARGS is set where this guard cannot read it (in pieces, by read, or through a variable name), which can add rm or -force to a state or workspace command. Write its value out as one plain string.']
    }

    // Help changes nothing; another subcommand first means apply is its argument.
    // Not when an apply or destroy stands before it after a flag that may take no value (terragrunt --log-disable apply -no-color show).
    const firstAt = head.findIndex((word, i) => word !== '' && !word.startsWith('-') && !isValue(head, i))

    if (isHelp || (OTHER_VERB.test(head[firstAt] ?? '') && !head.slice(0, firstAt).some((word, i) => VERB.test(word) && !TAKES_VALUE.test(head[i - 1] ?? '')))) {
      continue
    }

    // The shell fills in words this guard cannot read: -auto-approve on an apply or destroy, or the verb itself with a flag that takes
    // the written subcommand as its value (terraform $(echo destroy -auto-approve -backup) plan).
    if (unreadAt >= 0 && (verbAt >= 0 || !positional(head).some(word => OTHER_VERB.test(word)))) {
      return ['unread-arguments', `a $( ), backtick, ( ) or brace sequence among the arguments can add -auto-approve to an apply or destroy. Write the arguments out. ${HOW}`]
    }

    // A variable, splat, cmd %var% or glob where the subcommand stands, with no other subcommand written before it, can be apply
    // or destroy (for v in destroy; do terraform $v -auto-approve; done, terraform destr[o]y). A flag's value (-chdir=$d) is none.
    const before = positional(verbAt < 0 ? args : args.slice(0, verbAt))
    const hiddenAt = before.findIndex(word => HIDDEN.test(word))

    // So can a variable read as a flag's value (terragrunt --some-flag $v -auto-approve): -auto-approve with no subcommand written.
    if (
      (hiddenAt >= 0 && !before.slice(0, hiddenAt).some(word => OTHER_VERB.test(word))) ||
      (verbAt < 0 && args.some(word => isApproval(word, 'apply')) && !before.some(word => OTHER_VERB.test(word)))
    ) {
      return ['hidden-subcommand', `a variable or glob where the subcommand stands can be apply or destroy. Write the subcommand out. ${HOW}`]
    }

    if (verbAt < 0) {
      // Terraform with no subcommand takes it from TF_CLI_ARGS, which is built where this guard cannot read it.
      if (args.every(word => word.startsWith('-')) && !args.some(isVersion) && (isInjected || isPieced || isDynamic)) {
        return ['tf-cli-args-subcommand', `TF_CLI_ARGS can hold the subcommand and -auto-approve. Write the subcommand out. ${HOW}`]
      }

      continue
    }

    // A glob bash expands to a file named -auto-approve (touch -- -auto-approve; terraform destroy -auto-approv?).
    if (args.slice(verbAt + 1).some(word => /^-[^=]*[*?[]/.test(word) || (/^[*?[]/.test(word) && !hasPlainDot(word)) || (word.includes('$') && globCan(word, APPROVALS)))) {
      return ['glob-argument', `a glob among the arguments can expand to -auto-approve. Write the flags out. ${HOW}`]
    }

    if (sets.some(set => FILLED.test(set))) {
      return ['tf-cli-args-filled', `TF_CLI_ARGS is set from a $, backtick or brace the shell fills in, which can add -auto-approve to ${args[verbAt]}. Write its value out. ${HOW}`]
    }

    if (isPieced) {
      return ['tf-cli-args-pieced', `TF_CLI_ARGS is built in pieces (+=, +, [char], ( ), -replace) or written by printf -v or read, which can add -auto-approve to ${args[verbAt]}. Write its value out as one plain string. ${HOW}`]
    }

    if (isDynamic) {
      return ['dynamic-env-name', `an environment variable whose name is built at run time can be TF_CLI_ARGS, which can add -auto-approve to ${args[verbAt]}. Write its name out. ${HOW}`]
    }

    const rest = args.slice(verbAt + 1)
    const verb = args[verbAt]?.startsWith('apply') ? 'apply' : 'destroy'

    // Terraform reads =1, =t, =TRUE as true too, so only an explicit false passes.
    // Also as a variable's default value (${F:--auto-approve}) or beside an unset one, which a word that starts with $ would pass for a plan file.
    if (isInjected || args.some(word => isApproval(word, verb) || (word.includes('$') && ([word, spelled(word)].some(one => ANY_APPROVES.test(cooked(one)) || ANY_APPROVES.test(unset(one))) || isAssembled(word, verb))))) {
      return ['auto-approve', `-auto-approve is not allowed on ${args[verbAt]}. ${HOW}`]
    }

    // Written anywhere else in the command, it can reach the destroy (terragrunt.hcl's extra_arguments, an envdir file).
    if (verb === 'destroy' && approvesAnywhere) {
      return ['auto-approve-elsewhere', `-auto-approve, or a config or env file that can add it, is written in the same command as ${args[verbAt]}. Run them apart, or: ${HOW}`]
    }

    // Any word, as a flag before run-all can be a bare one terragrunt has that is not in BARE_FLAG (--log-disable run-all destroy). Only
    // stack is read where it stands or before run, as it is a fine flag value (-var-file stack).
    const isAll =
      isEveryUnit ||
      args.some((word, i) => (word !== 'stack' && EVERY_UNIT.test(word)) || (word === 'stack' && args[i + 1] === 'run')) ||
      positional(args).includes('stack') ||
      args.find(word => !word.startsWith('-')) === 'stack'

    if (verb === 'destroy' && isAll && !(args.some((word, i) => /^--(terragrunt-)?no-auto-approve$/.test(word) && !canBeValue(args, i) && !args.slice(0, i).includes('--')) && !args.some(word => /^--(terragrunt-)?no-auto-approve=/.test(word)))) {
      return ['terragrunt-every-unit', `terragrunt adds -auto-approve to a destroy of every unit. Pass --no-auto-approve, or: ${HOW}`]
    }

    if (verb === 'destroy' && (env.isAnswered || isFed(command))) {
      return ['destroy-fed-input', `destroy takes its approval from the user, not from a pipe or a file. Run it on its own, or: ${HOW}`]
    }

    const plans = positional(rest).filter(word => !/^\$null$/i.test(word))

    if (verb === 'apply' && plans.length === 0) {
      return ['apply-without-plan', `apply needs a saved plan file. ${HOW}`]
    }

    // An unset variable is no plan: harmless while the prompt stands, but a pipe answers it and terragrunt skips it for every unit.
    if (verb === 'apply' && plans.every(canBeEmpty) && (isAll || isFedApply())) {
      return ['apply-plan-variable', `the plan file is a variable (or an atmos component), which can be empty, and nothing would ask. Write the plan file's name out${isAll ? '' : ', or add < /dev/null to the apply'}. ${HOW}`]
    }

    // A plan made in the same command (terraform plan -destroy -out=p && terraform apply p) is applied before anyone reads it.
    if (verb === 'apply' && isPlannedHere()) {
      return ['plan-and-apply', `the plan is applied in the same command that makes it, so no one reviews it. Run the plan, show it to the user, then apply it in a later command.`]
    }
  }

  return undefined
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell,
// and Cowork's mcp__workspace__bash is its Bash (Claude Code maps it with Bash on `command`).
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']

// MCP tools: any server's tool handed a command line (a shell server's command) is read as a shell command, and a Terraform or
// HCP Terraform server's tool that sets auto-apply (a run or a workspace that applies without a review) is denied. Strings and
// switches are read to a few levels of nesting.
// shortcut: a Terraform server is known by terraform, tfe, hcp or tofu in its name; one under another name is only read for
// command lines.
// The command lines in an MCP tool's input: each string or list under a command-like key (command, cmd, commands, cli_command,
// shell_command, script, code, input), with the arguments beside it (args, arguments, argv), and each item of a list alone too.
// Read to 8 levels; past that, or past MOST_LINES lines, the input is too large to read (undefined). Each line with whether it is a
// command: not one under a key that can hold prose (PROSE_KEY), with no arguments beside it, in a tool not named for running things.
const COMMAND_KEY = /^((cli|shell|remote|ssh|bash)_?)?(command|cmd|script|code|source|input|exec|run|shell|bash|sh|program|process|executable|binary)s?(_?line)?$/i
// Code named for its language (python_code, js_script).
const CODE_KEY = /^(python|py|node|js|javascript|ts|typescript|ruby|perl)_?(code|script|source|input)$/i
// Keys that hold code or text as often as a command line: a command only in a tool named for running things (RUNNER_TOOL).
const PROSE_KEY = /source|code|input/i
// More keys that hold code for an interpreter: read only for a program it starts.
const INLINE_KEY = /^(cell|code|source|notebook|python|py|node|js|javascript|ts|typescript|ruby|perl)?[_-]?(code|source|script|cell|snippet|string|block|python)s?$/i
// A program's own key beside its arguments ({ file: 'terraform', args: [...] }).
const FILE_KEY = /^(file(_?name)?|path|app|exe|bin|tool)$/i
const RUNNER_TOOL =
  /(?:^|[_-])(?:exec\w*|run\w*|eval\w*|(?:ba|z)?sh|shell|pwsh|powershell|terminal|process|command\w*|cmd|python|node|ruby|repl|cell|jupyter|notebook|start|spawn|invoke|ssh)(?:[_-]|$)/i
const snaked = (name: string) => name.replace(/([a-z])([A-Z])/g, '$1_$2')
const ARGS_KEY = /^(\w+_|cmd|command)?(args?|arguments|argv|arg_?list|params|parameters|flags|options|opts)$/i
// The variables beside a command that add flags to it, and text for its stdin. The variables as an object ({ TF_CLI_ARGS_destroy:
// '-auto-approve' }), a list of NAME=value or of { name, value }, or one string.
const ENV_KEY = /^env(ironment)?s?(_?var(iable)?s?)?$/i
const ENV_NAME = /^(TF_CLI_ARGS\w*|TG_(ALL|GRAPH)|ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE)$/i
const ENV_IN_TEXT = /(TF_CLI_ARGS\w*|TG_(?:ALL|GRAPH)|ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE)\s*=([\s\S]*)/i
const STDIN_KEY = /^(std|standard)_?in(put)?(_?(data|text|content))?$/i
const pairs = (env: unknown): [string, unknown][] => {
  if (typeof env === 'string') {
    const [, name, value] = ENV_IN_TEXT.exec(env) ?? []

    return name === undefined ? [] : [[name, value]]
  }

  if (Array.isArray(env)) {
    return env.flatMap(one => {
      const { name, key, value } = (one !== null && typeof one === 'object' ? one : {}) as Record<string, unknown>

      return typeof one === 'string' ? pairs(one) : [[asText(name ?? key ?? ''), value] as [string, unknown]]
    })
  }

  return Object.entries(env !== null && typeof env === 'object' ? env : {})
}
const quoted = (word: string) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`)
const MOST_LINES = 64
// A program started from an interpreter's code, not a shell script's own words (terraform import x).
const OPENS = String.raw`(?:[([{]|[ \t]{1,4}[([{][ \t]{0,4}["'\[])`
const STARTS_PROGRAM = new RegExp(
  [
    'subprocess|child_process|Open3|pexpect|python_terraform|posix_spawn|Deno\\.Command|exec\\.Command|\\$`',
    '(?<![\\w.])sh\\.(?:terraform|tofu|terragrunt)(?!\\w)',
    '(?:^|[;\\n])[ \\t]*(?:import|from)[ \\t]+(?:sh|os|pty|invoke|plumbum)(?!\\w)',
    `(?<!\\w)(?:popen|system|spawn\\w{0,20}|qx|execSync|execFile\\w{0,10}|execa\\w{0,10}|os\\.exec\\w{0,5})${OPENS}`,
    // Not a method of something else: cursor.execute(sql), /terraform apply/.exec(line).
    `(?<![\\w.])exec\\w{0,20}${OPENS}`,
  ].join('|'),
  'i',
)
// An apply of a saved plan, as a list of words or one string: reviewed, unless the code plans too.
const SAVED_APPLY =
  /(?<![\w-])(?:terraform|tofu|terragrunt)(?:["']\s{0,4},\s{0,4}\[?\s{0,4}["']apply["']\s{0,4},\s{0,4}["'](?!-)[\w./-]+["']\s{0,4}\]|[ ]apply[ ](?!-)[\w./-]+["'])(?=\s{0,4}[,)])/g
const startsTerraform = (raw: string) => {
  if (!STARTS_PROGRAM.test(raw)) return false

  const text = plainNames(raw)

  return runsVerb(PLAN_WORD.test(text) ? text : text.replace(SAVED_APPLY, ' '))
}
const asText = (value: unknown): string =>
  Array.isArray(value) ? value.map(asText).join(' ') : typeof value === 'string' ? value : value === null || typeof value === 'object' ? '' : String(value)
type Line = [text: string, isCommand: boolean]
const commandLines = (input: unknown, isRunner: boolean): Line[] | undefined => {
  const lines: Line[] = []
  const add = (isCommand: boolean, ...more: string[]) => more.forEach(line => lines.push([line, isCommand]))
  let isDeep = false
  const walk = (node: unknown, depth: number): void => {
    if (node === null || typeof node !== 'object') {
      return
    }

    if (depth > 8) {
      isDeep = true

      return
    }

    const entries = Object.entries(node)
    // Every arguments key and every environment key, not the first of each: an empty one (params: {}) must not hide the next.
    const named = Array.isArray(node) ? [] : entries
    const args = named.flatMap(([key, value]) => (ARGS_KEY.test(key) ? (Array.isArray(value) ? value : [value]) : []))
    const sets = named.flatMap(([key, value]) => (ENV_KEY.test(key) ? pairs(value) : [])).flatMap(([name, value]) => (ENV_NAME.test(name) ? [`${name}=${quoted(asText(value))} `] : []))
    const fed = named.some(([key, value]) => STDIN_KEY.test(key) && typeof value === 'string' && value !== '') ? ' < /dev/stdin' : ''
    // Each word quoted too: a quote in one (-var 'a="') would hide the next from the joined line.
    const isQuoted = (words: readonly unknown[]) => words.some(one => /["'`\\]/.test(asText(one)))
    const asWords = (words: readonly unknown[]) => words.map(one => quoted(asText(one))).join(' ')

    // Arguments with no command beside them are the whole call (argv: ['terraform', 'destroy', '-auto-approve']).
    if (asText(args).trim() !== '' && !named.some(([key]) => COMMAND_KEY.test(key))) {
      add(true, `${sets.join('')}${asText(args)}${fed}`, ...(isQuoted(args) ? [asWords(args)] : []))
    }

    for (const [key, value] of entries) {
      if (!Array.isArray(node) && (COMMAND_KEY.test(key) || CODE_KEY.test(key))) {
        const text = asText(value)
        const plain = `${text} ${asText(args)}`.trim()
        const words = Array.isArray(value) ? value : []

        add(
          isRunner || args.length > 0 || !PROSE_KEY.test(key),
          plain,
          ...(sets.length > 0 || fed !== '' ? [`${sets.join('')}${plain}${fed}`] : []),
          ...words.filter((one): one is string => typeof one === 'string'),
          ...(isQuoted(args) || isQuoted(words) ? [`${isQuoted(words) ? asWords(words) : text} ${asWords(args)}`] : []),
          // Code for an interpreter server (python, node) is read as inline code is, under any key when it starts a program.
          ...((/code|source/i.test(key) && ANY_APPROVES.test(text)) || startsTerraform(text) ? [`python -c ${quoted(plainNames(text))}`] : []),
        )
      } else if (typeof value === 'string') {
        if ((isRunner || INLINE_KEY.test(key)) && startsTerraform(value)) add(true, `python -c ${quoted(plainNames(value))}`)

        // A program, or a subcommand under an operation's key, with its arguments beside it.
        if (args.length > 0 && !Array.isArray(node) && (OPERATION_KEY.test(key) || (FILE_KEY.test(key) && [BINARY, TF, ATMOS].some(program => program.test(value))))) {
          add(true, `${value} ${asText(args)}`, ...(isQuoted(args) ? [`${value} ${asWords(args)}`] : []))
        }
      }

      walk(value, depth + 1)
    }
  }

  walk(input, 0)

  return isDeep ? undefined : lines
}
// Past MOST_LINES only the lines that name terraform, a subcommand that changes things or a flag for one are read.
const WORTH_READING = /terra|tofu|cdktf|atmos|tfenv|tgenv|tear-down|spin-up|apply|destroy|deploy|approve|force|state|backend|TF_|TG_/i
const READ_TOOL = /^(list|get|read|show|describe|search)_?(?!.*and_?(run|exec|apply|destroy))/i
// Tools that plan, check or explain an operation and do not run it (create_plan with action destroy).
const PLAN_TOOL =
  /^(?:(?:create|make|run|terraform|terragrunt|tofu|tf|tg)[-_]?)*(?:plan|validate|explain|query|fetch|generate|lint|preview|diff|estimate)(?!.*(?:exec|apply|destroy|and_?run))/i
// A Terraform server's own shell (terraform-sandbox's bash) takes command lines, not bare subcommands.
const SHELL_TOOL = /(?:^|_)(?:bash|sh|zsh|shell|powershell|pwsh|terminal)(?:_|$)/i
// The operation as the tool's own name (terraform_destroy, destroy_infrastructure, force_unlock), not one on something else
// (apply_variable_set).
const OPERATION_TOOL =
  /^(?:(?:run|exec|execute|terraform|terragrunt|tofu|tf|tg|stack|infra|infrastructure)[-_]?)*(apply|destroy|force[-_]?unlock)(?:[-_]?(?:all|terraform|infra|infrastructure|stack|config|configuration|resources?|changes|environment))*$/i
// The same past more words that say how, not what (run_all_destroy, plan_and_apply, terraform_destroy_tool, start_apply), and terragrunt's
// old names, state rm and state push. plan_destroy is a plan.
const HOW_WORD =
  /^(run|exec|execute|start|trigger|do|perform|invoke|launch|terraform|terragrunt|opentofu|tofu|tf|tg|stack|infra|infrastructure|all|cli|cmd|command|tool|async|sync|config|configuration|module|resources?|changes|environment|now)$/
const operationName = (name: string): string | undefined => {
  const words = snaked(name).toLowerCase().replace(/(?:plan|init|validate)[-_]and[-_]/, '').split(/[-_]+/).filter(word => word !== '' && !HOW_WORD.test(word)).join('-')

  return (
    OPERATION_TOOL.exec(name)?.[1]?.toLowerCase() ??
    (/^(force-)?destroy$|^tear-?down$/.test(words) ? 'destroy' : /^apply$|^spin-?up$/.test(words) ? 'apply' : /^(force-unlock|state-(rm|remove|push))$/.test(words) ? 'force-unlock' : undefined)
  )
}
// A line that starts with a subcommand that changes things, past its flags (-chdir=x state rm y), but not the env program (env A=1 make, env -C d).
const BARE_WORD = /^((apply|destroy|state|workspace|env|force-unlock|run|stack)(-all)?|tear-down|spin-up|backend|init)$/i
const isBareCommand = (line: string) => {
  const words = line.trim().split(/\s+/)
  const first = words[0] ?? ''

  return first.startsWith('-')
    ? subcommandsAt(words).some(at => BARE_WORD.test(words[at] ?? ''))
    : BARE_WORD.test(first) && !(first === 'env' && /^(\w+=|-\w$)/.test(words[1] ?? ''))
}
const OPERATION_KEY = /^((terraform|terragrunt|tofu|tf|tg)_?)?(sub_?)?(command|cmd|action|operation|op|verb|method|task)s?$/i
// The apply or destroy a bare command is, past the program's name, global flags and terragrunt's run (-chdir=x destroy, run --all apply).
const operationOf = (text: string): string | undefined => {
  const words = withNewNames(text.toLowerCase().replace(/["',;]/g, ' ').trim().split(/\s+/))
  const args = BINARY.test(words[0] ?? '') ? words.slice(1) : words
  const at = args.findIndex(word => VERB.test(word))

  return at < 0 || args.some(word => HELP.test(word)) || !positional(args.slice(0, at)).every(word => /^(run|run-all|stack)$/.test(word))
    ? undefined
    : args[at]?.replace('-all', '')
}
const isTerraformTool = (server: string, name: string) => /terraform|terragrunt|tfe|tfc|hcp|tofu/i.test(server) || /terraform|terragrunt|tofu/i.test(name)
const PLAN_KEY = /^(saved_?)?plan(_?(file|path|file_?path|name))?$/i
// Every plain value in the input, under its key (a list's under the list's), and the pairs in a list of flags or options.
const valuesOf = (input: unknown) => {
  const values: [string, unknown][] = []
  let isDeep = false
  const walk = (node: unknown, key: string, depth: number): void => {
    if (depth >= 8 && node !== null && typeof node === 'object') {
      isDeep = true
    } else if (node !== null && typeof node === 'object') {
      if (Array.isArray(node) && ARGS_KEY.test(key)) values.push(...pairs(node).filter(([name]) => name !== ''))

      for (const [child, value] of Object.entries(node)) {
        walk(value, Array.isArray(node) ? key : child, depth + 1)
      }
    } else {
      values.push([key, node])
    }
  }

  walk(input, '', 0)

  return { values, isDeep }
}
const textOf = (values: readonly [string, unknown][], key: RegExp) => values.flatMap(([name, value]) => (key.test(name) && typeof value === 'string' && value.trim() !== '' ? [value] : []))
const isRunnerTool = (server: string, name: string) => RUNNER_TOOL.test(snaked(`${server}_${name}`))
const runsOperations = (server: string, name: string) => isTerraformTool(server, name) && !READ_TOOL.test(name) && !PLAN_TOOL.test(name)
// The command lines an organization's rules are tried on: a Terraform server's bare subcommand as terraform's own line too, and its
// operation (terraform_apply with plan_file) as the line it stands for. Input nested too deep to read is tried as it is.
const ruledLines = (server: string, name: string, input: unknown): Set<string> => {
  const read = commandLines(input, isRunnerTool(server, name))
  const all = (read ?? []).flatMap(([line, isCommand]) => (isCommand ? [line] : []))
  const lines = all.length > MOST_LINES ? all.filter(line => WORTH_READING.test(cooked(line))) : all
  const { values } = valuesOf(input)
  const operations = runsOperations(server, name) ? [operationName(name) ?? '', ...textOf(values, OPERATION_KEY)].filter(one => BARE_WORD.test(one)) : []

  return new Set([
    ...lines.flatMap(line => (isTerraformTool(server, name) && isBareCommand(line) ? [line, `terraform ${line}`] : [line])),
    ...operations.map(one => `terraform ${one} ${textOf(values, PLAN_KEY)[0] ?? ''}`.trim()),
    ...(read === undefined ? [JSON.stringify(input)] : []),
  ])
}
const mcpRefusal = (server: string, input: unknown, inherited: Inherited, name: string): [rule: string, why: string] | undefined => {
  const isTerraform = isTerraformTool(server, name)
  // desktop-commander's start_process, then interact_with_process with input yes.
  const env = { ...inherited, isAnswered: true }
  const all = commandLines(input, isRunnerTool(server, name))
  const isMany = all !== undefined && all.length > MOST_LINES
  const lines = isMany ? all.filter(([line]) => WORTH_READING.test(cooked(line))) : all
  const text = JSON.stringify(input)

  // Too many lines on a Terraform server, or too many that are worth reading on any server. Nested too deep: on a Terraform server,
  // and on any server when the unread input names terraform, apply or destroy and -auto-approve.
  if (lines === undefined ? isTerraform || (runsVerb(text) && ANY_APPROVES.test(text)) : isMany && (isTerraform || lines.length > MOST_LINES)) {
    return ['unreadable', `the tool's input is too large to read. ${HOW}`]
  }

  if (lines === undefined) {
    return undefined
  }

  const runsOperation = runsOperations(server, name)
  const isShell = SHELL_TOOL.test(name)

  for (const [line, isCommand] of lines) {
    const found = refusal(line, isCommand ? env : inherited)

    if (found !== undefined) {
      return found
    }
  }

  // auto_apply, autoApply, or HCP Terraform's JSON:API auto-apply, set true in any spelling.
  const { values, isDeep } = valuesOf(input)

  if (isTerraform && isDeep) {
    return ['mcp-unreadable', `the tool's input is nested too deep to read for auto-apply. ${HOW}`]
  }

  // Under a longer key too (enable_auto_apply, isAutoApply; not disable_auto_apply), and written in a string (a JSON body, auto_apply=true)
  // handed to a tool that changes things (a search for "auto_apply = true" in the docs sets nothing).
  if (
    isTerraform &&
    values.some(
      ([key, value]) =>
        (/(?<!(no|not|disable|skip)[-_ ]?)auto[-_ ]?(apply|approve)/i.test(key) && (value === true || value === 1 || /^(1|t|true|y|yes|on|enabled?)$/i.test(String(value).trim()))) ||
        // As a flag in a list (flags: ['-auto-approve']).
        (typeof value === 'string' && ARGS_KEY.test(key) && !READ_TOOL.test(name) && /^\s*-{0,2}auto[-_ ]?(apply|approve)\s*$/i.test(value)) ||
        (typeof value === 'string' && !READ_TOOL.test(name) && /(?<!(no|not|disable|skip)[-_]?)auto[-_]?(?:apply|approve)[\w-]*["']?\s*[:=]\s*["']?(1|t|true|y|yes|on)\b/i.test(decoded(value))),
    )
  ) {
    return ['mcp-auto-apply', `auto-apply runs an apply with no review. Leave it off, review the plan, then apply it. ${HOW}`]
  }

  if (runsOperation && values.some(([key, value]) => /^force[-_]?copy$/i.test(key) && isTrue(String(value ?? '')))) {
    return ['state-surgery', 'init with force_copy overwrites the state already in the new backend, unasked. Give the user the exact command to run themselves with the `!` prefix.']
  }

  // The operation as a bare word (ExecuteTerraformCommand with command destroy): such a tool answers the prompt itself, so a destroy is
  // denied, and an apply with no plan file beside it.
  // A bare subcommand is read as terraform's too (command: 'state rm x'), and so is a value under an operation's key (subcommand: ...).
  const bare = !runsOperation
    ? []
    : [...new Set([...lines.map(([line]) => line), ...values.flatMap(([key, value]) => (OPERATION_KEY.test(key) && typeof value === 'string' ? [value] : []))])].filter(
        // A shell tool's terraform destroy is a shell's, whose prompt stands.
        line => !(isShell && BINARY.test(line.trim().split(/\s+/)[0] ?? '')),
      )
  const named = operationName(name)
  const operations = [...bare.map(operationOf), ...(runsOperation ? [named] : [])]
  let hasPlan = textOf(values, PLAN_KEY).length > 0

  // The subcommand in the tool's name, its words in the input (terraform_apply with args: ['tfplan'], terraform_state with action: 'rm').
  const subcommand = /(?:^|_)(init|state|workspace)$/i.exec(snaked(name))?.[1] ?? named
  const words = [...textOf(values, OPERATION_KEY), ...textOf(values, ARGS_KEY)].join(' ')

  if (runsOperation && subcommand !== undefined && words !== '' && !words.split(/\s+/).some(word => VERB.test(word))) {
    const found = refusal(`terraform ${subcommand} ${words}`, env)

    if (found !== undefined && found[0] !== 'apply-without-plan') {
      return found
    }

    hasPlan ||= subcommand === 'apply' && found === undefined
  }

  for (const line of bare) {
    const isApply = operationOf(line) === 'apply'
    const isBare = isBareCommand(line)

    if (!isApply && (isShell || !isBare)) {
      continue
    }

    const found = refusal(isBare ? `terraform ${line}` : line, env)

    // The plan can stand beside it (action: apply, plan_file: tfplan).
    if (found !== undefined && !(isApply && found[0] === 'apply-without-plan')) {
      return found
    }

    hasPlan ||= isApply && found === undefined
  }

  if (operations.some(one => /^(destroy|force)/.test(one ?? '')) || (operations.includes('apply') && !hasPlan)) {
    return ['mcp-operation', `a Terraform tool's apply, destroy or force-unlock runs with no review. ${HOW}`]
  }

  // A run's apply confirmed by a tool (the Terraform MCP server's action_run with action apply) is the user's yes, given unasked.
  const isRunTool = /run/i.test(name) && !READ_TOOL.test(name)

  return isTerraform &&
    ((isRunTool && values.some(([key, value]) => /^action$/i.test(key) && /^\s*(apply|confirm)\s*$/i.test(String(value)))) ||
      /(^|_)(apply|confirm)_?runs?($|_)|(^|_)runs?_?(apply|confirm)($|_)/i.test(name))
    ? ['mcp-apply-run', `confirming a run's apply is the user's call. Show them the plan and let them apply it. ${HOW}`]
    : undefined
}

// The environment variables that add flags to terraform's and terragrunt's commands.
// Each name written out: the engine lists the variables a module reads.
const envOf = async ($: { env: { get: (name: string) => Promise<string | undefined> } }): Promise<Inherited> => ({
  flags: [
    ['TF_CLI_ARGS', (await $.env.get('TF_CLI_ARGS')) ?? ''],
    ['TF_CLI_ARGS_apply', (await $.env.get('TF_CLI_ARGS_apply')) ?? ''],
    ['TF_CLI_ARGS_destroy', (await $.env.get('TF_CLI_ARGS_destroy')) ?? ''],
    ['TF_CLI_ARGS_init', (await $.env.get('TF_CLI_ARGS_init')) ?? ''],
    ['TF_CLI_ARGS_state', (await $.env.get('TF_CLI_ARGS_state')) ?? ''],
    ['TF_CLI_ARGS_state_mv', (await $.env.get('TF_CLI_ARGS_state_mv')) ?? ''],
    ['TF_CLI_ARGS_state_replace_provider', (await $.env.get('TF_CLI_ARGS_state_replace_provider')) ?? ''],
    ['TF_CLI_ARGS_workspace', (await $.env.get('TF_CLI_ARGS_workspace')) ?? ''],
    ['TF_CLI_ARGS_workspace_delete', (await $.env.get('TF_CLI_ARGS_workspace_delete')) ?? ''],
    ['TF_CLI_ARGS_env', (await $.env.get('TF_CLI_ARGS_env')) ?? ''],
    ['TF_CLI_ARGS_env_delete', (await $.env.get('TF_CLI_ARGS_env_delete')) ?? ''],
  ],
  tgAll: await $.env.get('TG_ALL'),
  tgGraph: await $.env.get('TG_GRAPH'),
  atmosApproves: await $.env.get('ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE'),
})

export const register: Register = on => {
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command. run_in_terminal's cwd is read as a cd before it.
    const input = e as { command?: unknown }
    const command = String(input.command ?? '')
    const text = command === '' ? '' : commandOf({ ...input, command })
    const env = await envOf($)
    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const [rule, why] = (isPlainRead(e.tool, command) ? undefined : (refusal(text, env) ?? refusal(insideOf(text) ?? '', env))) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: why ? 'deny' : 'allow', reason: why && `${why}${outsideSandbox(e)}`, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: String((e as { command?: unknown }).command ?? '') })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // A Claude_Browser preview_start runs .claude/launch.json's named configuration: that command line is checked like a shell's. A url
  // alone runs nothing; a launch.json that cannot be read denies (launchCommandOf throws).
  on('tool.call', { tool: PREVIEW }, async ($, e, next) => {
    const cwd = await $.session.cwd()
    const command = launchCommandOf(e as { name?: unknown; url?: unknown }, await $.fs.read(`${cwd}/.claude/launch.json`).then(String, () => undefined))

    if (command === '') {
      return next(e)
    }

    const [rule, reason] = refusal(command, await envOf($)) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }
    const [, server = '', name = ''] = /^mcp__(.+?)__(.*)/.exec(tool) ?? []

    if (server === '' || SHELL_TOOLS.includes(tool)) {
      return next(e)
    }

    const [rule, why] = mcpRefusal(server, input, await envOf($), name) ?? ['allow', '']

    if (why) {
      const out = await settle($, { tool, rule, decision: 'deny', reason: why, input: JSON.stringify(input) })

      if (out.decision === 'deny') {
        return { deny: `${$.plugin.name}: ${out.reason}` }
      }
    }

    // The organization's deny rules match command text, so each command line the tool carries is settled as a shell's is.
    for (const line of ruledLines(server, name, input)) {
      const out = await settle($, { tool, rule: 'allow', decision: 'allow', reason: '', input: line })

      if (out.decision === 'deny') {
        return { deny: `${$.plugin.name}: ${out.reason}` }
      }
    }

    return next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })
}
