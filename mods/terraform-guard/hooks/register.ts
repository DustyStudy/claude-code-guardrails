import type { Register } from 'claude-code'

import { DYNAMIC, invocations, namedByShell, unreadable } from './shell'

const BINARY = /^(.*[\\/])?(terraform|tofu|terragrunt)(\.(exe|cmd|bat))?$/i
// Programs that run the one named after them and are not among the shared parser's wrappers: a shell's builtin and noglob, and the
// package runners (npx terraform, pnpm dlx terraform, yarn dlx tofu, uvx terragrunt).
const LAUNCHER = /^(.*[\\/])?(builtin|noglob|npx|bunx|pnpm|yarn|uvx)(\.(exe|cmd|bat))?$/i
// Flags that stand alone. Any other flag written without `=` takes the next word as its value (-var-file prod.tfvars,
// --working-dir live), which must not pass for a plan file or a subcommand.
const BARE_FLAG =
  /^--?(no-color|json|compact-warnings|concise|show-sensitive|destroy|refresh-only|input|lock|refresh|non-interactive|terragrunt-non-interactive|all|a|graph)$/
const positional = (args: readonly string[]) =>
  args.filter((word, i) => !word.startsWith('-') && !(/^-[^=]*$/.test(args[i - 1] ?? '') && !BARE_FLAG.test(args[i - 1] ?? '')))
const HOW = 'Run `terraform plan -out=tfplan`, review it, then `terraform apply tfplan`.'

// Subcommands that take `apply` or `destroy` only as a value (`terraform output apply`, `state show destroy`).
const OTHER_VERB =
  /^(output|show|state|console|fmt|validate|providers|workspace|import|init|plan|version|get|login|logout|taint|untaint|force-unlock|test|metadata|modules|refresh)$/
// The three spellings Terraform's CLI takes for help, wherever they stand before a `--`. `--h` is not one: after -backup it is a file name.
const HELP = /^(-h|-help|--help)$/
// Where the words Terraform reads for help end: its own `--`, and the ; or + that ends find's -exec (the rest is find's).
const STOP = /^(--|;|\+)$/
// A word the shell fills in, wholly ($(x), marked DYNAMIC) or in part ("$(x)"). A flag's quoted value (-chdir="$(pwd)") stays that
// flag, when the rest of the word is plain: a ${ } or brace beside it can split it into words (-chdir=${x:-"}"$(y)"}").
const isUnread = (word: string) => word.includes('\0') && !/^--?[\w-]+=[\w./:\\-]*\0[\w ./:\\-]*$/.test(word)
// Terraform also takes flags from TF_CLI_ARGS and TF_CLI_ARGS_<verb>: set on the command line, or inherited (passed in as `inherited`).
// However it is set: VAR=, $env:VAR +=, [Environment]::SetEnvironmentVariable('VAR', ...).
// The rest of the command that sets one, quoted runs whole: a ; & or | inside the quotes is part of the value (-var=a=b&c -auto-approve).
// An escaped character is part of the value too (\;\ -auto-approve), whichever shell's escape it is.
const SET = /TF_CLI_ARGS\w*(?:[\\`^]\r?[\s\S]|"[^"]*"|'[^']*'|[^;&|\n])*/gi
const APPROVES = /-auto-approve(?!=(0|f|false)\b)/i
// The value as the shell hands it on: quotes, escapes and line continuations gone (-auto-appr\ove, -auto-"approve").
const cooked = (set: string) => set.replace(/[\\`^]\r?\n/g, '').replace(/["'\\`^]/g, '')
// A name set at run time can be TF_CLI_ARGS: export $N=..., export "${N}"=..., [Environment]::SetEnvironmentVariable('TF_CLI_'+'ARGS', ...),
// and any use of PowerShell's Env: drive (New-Item -Path Env: -Name (...)), read with quotes and escapes gone.
// shortcut: Get-ChildItem Env: with an apply or destroy is denied too; read the cmdlet if that bites.
const EXPORT = /^(export|declare|typeset|local|readonly)$/
const DYNAMIC_ENV = /SetEnvironmentVariable\s*\((?!\s*\w+\s*,)|(?<![$\w{])env:/i
const setsDynamicName = (command: string) =>
  DYNAMIC_ENV.test(cooked(command)) ||
  invocations(command, EXPORT, true).some(args =>
    args.some((word, i) =>
      // A whole word the shell fills in names the variable too (export $(printf ...)), unless it is a value (FOO=$(pwd)).
      word === DYNAMIC ? !(args[i - 1] ?? '').endsWith('=') : !word.startsWith('-') && /[$\0]/.test(word.split('=')[0] ?? ''),
    ),
  )
// What the shell fills in or expands is not read: $FLAGS, $(...), $'\x2d...', ` `, and env TF_CLI_ARGS=-auto-{,approve}.
// shortcut: the whole command that sets it is searched, so TF_CLI_ARGS=-no-color terraform apply $PLAN is denied too; read only the value if that bites.
const FILLED = /[$`{]/
// Terragrunt's apply-all and destroy-all, and the ways it runs every unit, where it adds -auto-approve itself.
const VERB = /^(apply|destroy)(-all)?$/
const EVERY_UNIT = /^(run-all|graph|stack|--all|-a|--graph|destroy-all)$/
// An answer fed to destroy's prompt approves it: a pipe before it, or its input redirected.
const PIPE = /(?<![|>])\|(?!\|)/g
const DESTROY = /(?<![\w.-])destroy(?![\w.-])/g
// The one pipeline known to end before the destroy: right after the pipe a command of plain words (no quote, escape, $, brace,
// parenthesis or comment), not a keyword that opens a loop or a group, then a ; or a newline (git log | head; terraform destroy).
// shortcut: every other pipe before a destroy counts as feeding it (yes | cd stack && terraform destroy); widen it only with a hostile review.
const ENDS = /[ \t]*(?!(?:while|until|if|for|case|select|do|then|else|elif|time|coproc|function|exec)\b)[\w./:=@%+,~-][\w \t./:=@%+,~-]*[;\n]/y

// Each pipe is read once from where it stands, not the rest of the command from every pipe.
const isFed = (command: string) => {
  const lastDestroy = [...command.matchAll(DESTROY)].at(-1)?.index ?? -1
  // Functions and groups can inherit stdin from a pipe anywhere in the command.
  const grouped = /[{}()]|\bfunction\s+\w+/.test(command)

  return (
    command.includes('<') ||
    // Input with no < or | written: a process substitution written into (echo yes > >(terraform destroy)), a coproc's input, and
    // PowerShell's Start-Process -RedirectStandardInput or a process's StartInfo.RedirectStandardInput, any prefix of it.
    /[>]\(|\bcoproc\b|RedirectStandardI/i.test(cooked(command)) ||
    [...command.matchAll(PIPE)].some(pipe => {
      if (grouped) return true
      ENDS.lastIndex = pipe.index + 1
      const plain = ENDS.exec(command)

      return pipe.index < lastDestroy && (plain === null || plain[0].search(DESTROY) >= 0)
    })
  )
}

// What a name set in the same command stands for: an alias (alias tf=terraform, alias -- tf='terraform destroy', Set-Alias, sal,
// nal, -Name and -Value in any order) or a function (tf() { terraform "$@"; }, function tf { terraform $args }), as its words.
// shortcut: only one set in the same command is followed; one from a profile or a sourced file is not.
const BASH_ALIAS = /\balias\s+(?:-\S*\s+)*([\w.-]+)=(?:'([^']*)'|"([^"]*)"|([^\s;&|]*))/gi
const PS_ALIAS = /\b(?:set-alias|new-alias|sal|nal)\s+([^;\n|&]*)/gi
const FUNCTION = /(?:\bfunction\s+([\w.-]+)\s*(?:\(\s*\))?|\b([\w.-]+)\s*\(\s*\))\s*\{([^}]*)\}/gi
const ALL_ARGS = /^\$(@|\*|args)$/i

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
  ...[...command.matchAll(FUNCTION)].map(([, name, other, body = '']): [string, string[]] => [name ?? other ?? '', body.replace(/["';]/g, ' ').split(/\s+/)]),
]

// Every call of a terraform program: named itself, or after a launcher, whose quoted argument (npx -c "terraform ...") is split into words.
// The arguments stay in place, DYNAMIC where the shell fills one in; one that stood before the program is put last.
const calls = (command: string) => [
  ...invocations(command, BINARY, true),
  ...invocations(command, LAUNCHER, true).flatMap(args => {
    const words = args.flatMap(word => word.split(/\s+/)).filter(Boolean)
    const at = words.findIndex(word => BINARY.test(word))

    // A variable before the program can add words too (noglob env $FLAGS terraform apply tfplan).
    return at < 0 ? [] : [[...words.slice(at + 1), ...(words.slice(0, at).some(word => isUnread(word) || /\$[\w{]/.test(word)) ? [DYNAMIC] : [])]]
  }),
  // A call of an alias or function is a call of what it stands for: its own words, the call's in place of "$@" or after them. A
  // function's definition (tf() { ... }) is no call of it.
  ...named(command).flatMap(([name, value]) => {
    const words = value.filter(Boolean)
    const at = words.findIndex(word => BINARY.test(word))
    const rest = words.slice(at + 1)

    return at < 0 || name === ''
      ? []
      : invocations(command.replace(FUNCTION, ' '), new RegExp(`^${name.replace(/[^\w-]/g, '\\$&')}$`, 'i'), true).map(args =>
          rest.some(word => ALL_ARGS.test(word)) ? rest.flatMap(word => (ALL_ARGS.test(word) ? args : [word])) : [...rest, ...args],
        )
  }),
  // A program the shell names ($TF destroy) gets every check a written one does, once it has an apply or destroy.
  ...namedByShell(command).filter(args => args.some(word => VERB.test(word))),
]

// Interpreters that run code from their arguments (python -c, node -e, expect -c) or from stdin, which the parser hands on as
// their last words (python - <<EOF, echo ... | node): code that names a terraform program and then apply or destroy is not
// read, it is denied. Two searches, not one pattern, so the work stays linear.
// shortcut: a script file, and stdin from a file or a program (python < f, cat f | python), are not read; read them if that bites.
const INTERPRETER = /^(.*[\\/])?(i?python[\d.]*|py|node(js)?|deno|bun|perl|ruby|php|expect|tclsh|wish|lua|osascript)(\.exe)?$/i
const runsVerb = (code: string) => {
  const at = code.search(/(?<![\w.-])(terraform|tofu|terragrunt)(?![\w-])/i)

  return at >= 0 && /(?<![\w-])(apply|destroy)(?![\w-])/i.test(code.slice(at))
}

type Inherited ={ all?: string; apply?: string; destroy?: string }

const refusal = (command: string, env: Inherited = {}): string | undefined => {
  const unread = unreadable(command)

  if (unread !== undefined) {
    return `${unread}, so it is not run. Write it more simply.`
  }

  // Read as written, with quotes and escapes gone, and as export gets its words (export TF_CLI_ARG''S_destroy=..., $'TF_CLI_ARG\x53').
  const sets = [
    ...(command.match(SET) ?? []),
    ...(cooked(command).match(SET) ?? []),
    ...invocations(command, EXPORT, true).flatMap(args => args.filter(word => /^TF_CLI_ARGS/i.test(word))),
  ]
  const isInjected = sets.some(set => APPROVES.test(cooked(set)))
  // Once per command: inside the loop it rescanned the whole command for every apply (64 KB of applies took ~2 s).
  const isDynamic = setsDynamicName(command)

  for (const args of namedByShell(command)) {
    // A word the shell fills in before the program, under a wrapper or as the program, can add arguments or another subcommand
    // (env $(echo TF_CLI_ARGS=-auto-approve) terraform apply tfplan): any terraform call after one is denied.
    if (args.some(word => BINARY.test(word.replaceAll('\0', '')))) {
      return `a $VAR or $( ) before terraform, under a wrapper or as the program, can add its arguments or subcommand. Write it out. ${HOW}`
    }
  }

  // Joined: after a wrapper (sudo python -c, sudo python - <<EOF) the parser splits the code into words.
  if (invocations(command, INTERPRETER).some(args => runsVerb(args.join(' ')))) {
    return `inline code that names terraform and apply or destroy runs it where this guard cannot read it. Run it from the shell. ${HOW}`
  }

  for (const args of calls(command)) {
    const verbAt = args.findIndex(word => VERB.test(word))
    // What is written before the first word the shell fills in: only that much is known to be where it looks.
    const unreadAt = args.findIndex(isUnread)
    const head = unreadAt < 0 ? args : args.slice(0, unreadAt)
    const stopAt = head.findIndex(word => STOP.test(word))

    // Help changes nothing; another subcommand first means apply is its argument.
    if (head.slice(0, stopAt < 0 ? undefined : stopAt).some(word => HELP.test(word)) || OTHER_VERB.test(positional(head)[0] ?? '')) {
      continue
    }

    // The shell fills in words this guard cannot read: -auto-approve on an apply or destroy, or the verb itself with a flag that takes
    // the written subcommand as its value (terraform $(echo destroy -auto-approve -backup) plan).
    if (unreadAt >= 0 && (verbAt >= 0 || !positional(head).some(word => OTHER_VERB.test(word)))) {
      return `a $( ), backtick, ( ) or brace sequence among the arguments can add -auto-approve to an apply or destroy. Write the arguments out. ${HOW}`
    }

    if (verbAt < 0) {
      continue
    }

    if (sets.some(set => FILLED.test(set))) {
      return `TF_CLI_ARGS is set from a $, backtick or brace the shell fills in, which can add -auto-approve to ${args[verbAt]}. Write its value out. ${HOW}`
    }

    if (isDynamic) {
      return `an environment variable whose name is built at run time can be TF_CLI_ARGS, which can add -auto-approve to ${args[verbAt]}. Write its name out. ${HOW}`
    }

    const rest = args.slice(verbAt + 1)
    const verb = args[verbAt]?.startsWith('apply') ? 'apply' : 'destroy'
    // Terraform splits the value like a shell does, so a quoted flag is the flag.
    const inherited = `${env.all ?? ''} ${env[verb] ?? ''}`.replace(/["']/g, '').split(/\s+/).filter(Boolean)

    // Terraform reads =1, =t, =TRUE as true too, so only an explicit false passes.
    if (isInjected ||[...args, ...inherited].some(word => /^--?auto-approve(=.*)?$/.test(word) && !/=(0|f|false)$/i.test(word))) {
      return `-auto-approve is not allowed on ${args[verbAt]}. ${HOW}`
    }

    if (verb === 'destroy' && [...positional(args), ...args.filter(word => word.startsWith('-'))].some(word => EVERY_UNIT.test(word)) && !args.some(word => /^--(terragrunt-)?no-auto-approve$/.test(word))) {
      return `terragrunt adds -auto-approve to a destroy of every unit. Pass --no-auto-approve, or: ${HOW}`
    }

    if (verb === 'destroy' && isFed(command)) {
      return `destroy takes its approval from the user, not from a pipe or a file. Run it on its own, or: ${HOW}`
    }

    if (verb === 'apply' && positional(rest).length === 0) {
      return `apply needs a saved plan file. ${HOW}`
    }
  }

  return undefined
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal']
// shortcut: any other MCP tool that runs a command is not read; deny it by name in managed settings (permissions.deny) or add it here.

export const register: Register = on => {
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command.
    const command = String((e as { command?: unknown }).command ?? '')
    const why = refusal(command, {
      all: await $.env.get('TF_CLI_ARGS'),
      apply: await $.env.get('TF_CLI_ARGS_apply'),
      destroy: await $.env.get('TF_CLI_ARGS_destroy'),
    })

    return why ? { deny: `${$.plugin.name}: ${why}` } : next(e)
  }).catch(($, e, next) =>
    next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` },
  )
}
