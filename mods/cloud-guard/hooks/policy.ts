// The organization's guardrails policy, a byte-identical copy in every guard mod (like shell.ts). One JSON file in the managed
// settings folder may exempt a built-in deny in a named scope, add denies, turn on observe mode, and list egress destinations and
// package registries; ~/.claude/guardrails-policy.json may only add denies. A missing file is no policy. A file that cannot be read
// or is not valid changes nothing (every built-in decision stands) and logs policy-invalid. Nothing here runs a process or
// touches the network: the context is read from env and from files (~/.aws/config, .git).
import type { EngineInterface } from 'claude-code'

import { homeOfRoot, logDecision } from './decisionlog'

export { homeOfRoot }

// The approve mod's record of the user's typed /guardrails-approve ids. Only the approve mod writes it (the engine refuses
// another plugin's state.set), so neither the model nor a guard can forge one.
export type Approval = { id: string; at: number }

declare module 'claude-code' {
  interface PluginState {
    approve: { approvals: Approval[] }
  }
}

export type Context = { awsProfile?: string; awsAccount?: string; gitBranch?: string; repo?: string; repos?: string[]; cwd: string }

const FIELDS = ['awsProfile', 'awsAccount', 'gitBranch', 'repo', 'command'] as const
type Field = (typeof FIELDS)[number]

export type Rule = {
  id: string
  effect: 'allow' | 'deny'
  mods: string[]
  /** The built-in rule id an allow exempts. */
  builtin?: string
  when: Partial<Record<Field, RegExp>>
  reason: string
}

export type Policy = {
  mode: 'enforce' | 'observe'
  rules: Rule[]
  /** Managed only: extra destinations egress-guard lets data go to. */
  egress: string[]
  /** Managed only: package-firewall registries supply-chain-guard takes in place of a lockfile. */
  registries: { npm: string[]; pip: string[] }
  /** Managed only: read by the approval mod. */
  approval: { enabled: boolean; ttlSeconds: number }
}

// Fixed paths, never built from env: a repo's .claude/settings.json can set env, so a path from HOME, ProgramFiles or a
// GUARDRAILS_POLICY variable would let a repo point at a file it ships. Only the host's own are tried: on Linux C:/Program Files/...
// is a path in the session's folder, a repo's own, and on Windows /etc/... is C:\etc\..., which anyone can create.
const WINDOWS_MANAGED = ['C:/Program Files/ClaudeCode/guardrails-policy.json']
// Both root-owned where they exist; the engine names no platform, so macOS and Linux are not told apart.
const POSIX_MANAGED = ['/etc/claude-code/guardrails-policy.json', '/Library/Application Support/ClaudeCode/guardrails-policy.json']

/** The managed files of the host the mod runs on, told by the mod's own folder (from the engine, not env); none when it is neither shape. */
export const managedPaths = (root: unknown): string[] => {
  if (typeof root !== 'string') return []
  if (/^\/(?!\/)/.test(root)) return POSIX_MANAGED

  return /^[A-Za-z]:[\\/]|^\\\\/.test(root) ? WINDOWS_MANAGED : []
}
export const USER_FILE = '.claude/guardrails-policy.json'
// Larger is not a policy anyone wrote by hand.
const MAX_BYTES = 256 * 1024
// Built-in rule ids no exemption may name: the guard failed, or could not read the call (unreadable, mcp-unreadable, unread-arguments), so nothing is known about it.
const isUnexemptable = (rule: string) => rule === 'guard-failed' || /unread/i.test(rule)
// A command that runs more than one thing, or builds its words at run time: an exemption never applies to it, so a rule written
// for `aws s3 rb s3://sandbox-x` cannot also pass `...; aws s3 rb s3://prod`, `$(...)` or PowerShell's plain `(...)`.
const COMPOUND = /[;&|\n\r`<>(]|\$[{\w'"]|%\w+%|\bxargs\b|\beval\b|\binvoke-expression\b|\biex\b/i
// A command that picks its own AWS identity: the session's profile and account say nothing about where it lands. The AWS CLI takes
// any start of an option no other shares: --prof prod, --endp https://x. A brace or variable inside an option's name can spell it
// out. Another home folder, or an emptied environment, is another ~/.aws or another profile in it.
// USERPROFILE is in the first line's profile.
const HOME_NAMES = 'HOME(?:DRIVE|PATH)?'
const OWN_IDENTITY = new RegExp(
  [
    String.raw`profile|AWS_\w{0,60}[={]|\$env:AWS_|credential|role[-_]?arn|assume|aws-vault|granted|endpoint|--region-profile|sso`,
    String.raw`--(?:p|pr|pro|prof|profi|profil|e|en|end|endp|endpo|endpoi|endpoin)(?=[\s=,}]|$)|\s-(?:-[\w-]*)?[{$]`,
    String.raw`(?:^|[\s;&|({"'])${HOME_NAMES}(?:\+?=|\{)|(?:\bunset|\s-u|--unset)[\s=]*${HOME_NAMES}(?![\w./-])|env:${HOME_NAMES}\}?\s*=|(?<!\$|\{)env:${HOME_NAMES}`,
    String.raw`(?:^|[\s;&|({"'/])env\s+(?:-[v0]*i|-(?=\s)|--i)`,
  ].join('|'),
  'i',
)
// A program that starts its command as another user, on another machine, in a container or with another environment: the AWS profile
// is that one's. To a deny rule it counts only with a program that has an AWS identity: sudo apt-get install does not.
const WRAPPER = new RegExp(
  [
    String.raw`(?:^|[\s;&|({"'/\\])(?:(?:sudo|gsudo|doas|su|pkexec|runuser|gosu|su-exec|runas|setpriv|systemd-run|ssh|plink|mosh|psexec(?:64)?|invoke-command|icm|wsl|chroot|nsenter|unshare|nix-shell)(?:\.exe)?(?=\s)`,
    String.raw`env\s+-|exec\s+-[la]*c|(?:docker|docker-compose|podman|nerdctl|kubectl|oc|lxc|incus|crictl)\s[^\n;&|]{0,200}?\b(?:run|exec|rsh)\s`,
    String.raw`(?:doppler|op|infisical|chamber|saml2aws|aws-okta|direnv|mise)\s+(?:run|exec)\s)`,
  ].join('|'),
  'i',
)
const AWS_NAMES = 'aws|cdk|sam|eksctl|terraform|tofu|terragrunt|pulumi|packer'
const AWS_PROGRAM = new RegExp(String.raw`(?<![\w-])(?:${AWS_NAMES})(?:\.exe)?(?=[\s"']|$)`, 'i')
// An AWS program the command starts itself, behind nothing but settings and programs that keep the user and the environment. An
// exemption scoped by profile or account takes no other: no list of the programs that change them is complete.
const DIRECT = new RegExp(
  String.raw`^\s*(?:(?:\w+=[^\s"']*|&|command|time|nohup|(?<!(?:^|\s)(?:npm|pnpm|yarn)\s+)exec|env|winpty|setsid|caffeinate|unbuffer|stdbuf(?:\s+-\S+)*|npx|bunx|pnpx|(?:npm|pnpm|yarn)(?:\s+(?:exec|dlx)(?:\s+--)?)?|(?:uv|poetry|pipenv)\s+run|bundle\s+exec|timeout(?:\s+-\S+)*\s+[\d.]+[smhd]?|nice(?:\s+-n)?(?:\s*-?\d+)?|(?:ba|z|da|k)?sh\s+-l?c|(?:pwsh|powershell)(?:\.exe)?(?:\s+-noprofile)?\s+-c(?:ommand)?)\s+)*(?:"[^"]*[\\/]|'[^']*[\\/]|["']?(?:[^\s"']*[\\/])?)(?:${AWS_NAMES})(?:\.exe|\.cmd)?(?=[\s"']|$)`,
  'i',
)
// A command that runs elsewhere than the session's folder: its branch and repository are not the session's. cmd takes cd.. and
// cd\x, and start /d x.
const OWN_FOLDER = new RegExp(
  [
    String.raw`(?:^|[\s;&|({"'])(?:cd|pushd|popd|chdir|set-location|sl|push-location)(?=[\s\\/,]|\.\.|$)`,
    String.raw`\s-C\b|--git-dir|--work-tree|GIT_DIR|GIT_WORK_TREE|worktree|(?:TG|TERRAGRUNT)_WORKING_DIR|-(?:exec|ok)dir\b`,
    String.raw`(?:^|[\s;&|({"'])start\s+(?:"[^"]*"\s+)?(?:/\w+\s+)*/d(?:[\s"'.\\]|[a-z]:|$)`,
  ].join('|'),
  'i',
)
// env, terraform, terragrunt, uv and pwsh name the folder in an option, env's in any start of --chdir.
const FOLDER_OPTION =
  /^(?:--?(?:c|ch|chd|chdi|chdir|cwd|dir|directory|(?:terragrunt-)?working-dir|working-directory)(?:=|$)|--cd(?:=|$)|-(?:wd|wo\w*)(?:[:=]|$)|-(?:-[cdw]|[cw])[\w-]*[{$])/i
// Programs whose own short option names the folder, alone or behind others that take no value: env -iC x. sudo -i starts in the
// other user's home.
const FOLDER_LETTER = new Map([
  ['env', /^-[iv0]*C/],
  ['make', /^-[A-Za-z]*C/],
  ['sudo', /^-[ABbEeHKklNnPSsVv]*[Di]/],
])
// Options of those programs after which the next word is not a value: sudo -E curl.
const NO_VALUE = /^-[ABbEeHiKklNnPSsVv0]+$/
// To these --directory (Get-ChildItem -Directory) says what to list or make, not where to run.
const LISTERS = new Set(['ls', 'dir', 'gci', 'get-childitem', 'mktemp'])

// Whether a command line, spelled out below, has an option that names another folder to run in.
const namesFolder = (line: string) => {
  let program = ''
  let letter: RegExp | undefined
  let last = ''

  for (const word of line.split(' ')) {
    if (/^(?:[;&|()\n{=]|in)$/.test(word)) {
      program = ''
      letter = undefined
      continue
    }

    const name = word.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase()
    const isSet = /^\w+=/.test(word)

    if (program === '' && !isSet) program = name
    if (letter?.test(word) || (FOLDER_OPTION.test(word) && !(LISTERS.has(program) && /^--?dir/i.test(word)))) return true

    // The program's own options end at the first word that is neither one nor the value of one.
    letter = FOLDER_LETTER.get(name) ?? (isSet || word.startsWith('-') || (last.startsWith('-') && !NO_VALUE.test(last)) ? letter : undefined)
    last = word
  }

  return false
}
// Tools whose command runs on another machine or in a folder of its own.
const ELSEWHERE = new Set(['mcp__workspace__bash', 'mcp__terminal__run_in_terminal'])
// Tools whose whole input is the command a guard judged and that run it in the session's own folder: only their denies carry an
// approval id. Another tool's logged input is a path, a tool name or a summary, so an approval of it would cover other calls.
const APPROVABLE = new Set(['Bash', 'PowerShell', 'Monitor'])

// A command's words as the shell takes them, its redirections (2>, &>>, <<<), and what stands between two commands.
const WORD = /(?:\d+|\*|\{\w+\})?(?:&>>?|<<[<-]?|<>|>>|>\||[<>]&?)|(?:[^\s"'\\;&|()<>]+|\\[\s\S]|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|'[^']*'|["'\\])+|[;&|()\n]/g
const SEPARATOR = /^[;&|()\n]$/
const REDIRECTION = /^(?:\d+|\*|\{\w+\})?&?[<>]/
// Options that take no value, of the programs a policy names (aws, terraform, git, kubectl, gcloud): the word after one is not its value.
const FLAG = /^(?:--(?:no-[\w-]+|deb|debu|debug|help|version|verbose|quiet|yes|force|json|bare|paginate|dry-run|cli-auto-prompt|insecure[\w-]*|[a-z]+-pathspecs|all-namespaces|log-http|user-output-enabled|match-server-version|warnings-as-errors)|-[qvyhpPA])$/
const MOST_NESTED = 4
const unquoted = (word: string) =>
  word.replace(/\\([\s\S])|"([^"\\]*(?:\\[\s\S][^"\\]*)*)"|'([^']*)'|["'\\^`]/g, (_, escaped?: string, double?: string, single?: string) => escaped ?? double?.replace(/\\(["\\$`])/g, '$1') ?? single ?? '')

// A command line with quotes and escapes gone and one blank between its words, a quoted command line (bash -c "...") read the same
// way. A redirection is left out, as it may stand between any two words, and what $(...) or <(...) runs is put behind the line.
// moved: each call's options, with their values, put behind its other words, so "aws ssm --region x send-command" holds
// "aws ssm send-command"; 'long' reads a value after --option only, 'all' after -o as well (sudo -E aws, kubectl -n prod).
// isNamed: a program's file by its plain name, x/terraform.exe as terraform.
const spelled = (text: string, moved: 'none' | 'long' | 'all', depth = 0, isNamed = false): string => {
  type Level = { words: string[]; options: string[]; isValue: boolean }
  // The calls a $( or <( stands in; undefined for a plain (.
  const outer: (Level | undefined)[] = []
  const later: string[] = []
  let words: string[] = []
  let options: string[] = []
  // The last token taken as an option, its value or a redirection's target.
  let valueAt = -1
  // Whether the next word is the value of the option before it.
  let isWanted = false
  const tokens = [...text.matchAll(WORD)]
  const at = (i: number) => tokens[i]?.[0] ?? ''
  const isWord = (i: number) => at(i) !== '' && !SEPARATOR.test(at(i)) && !REDIRECTION.test(at(i))
  const read = (token: string) => {
    const word = unquoted(token)

    if (!/\s/.test(word)) return isNamed ? (PROGRAM_WORD.exec(word)?.[1].toLowerCase() ?? word) : word

    return depth < MOST_NESTED ? spelled(word, moved, depth + 1, isNamed) : word.replace(/["'\\\s]+/g, ' ')
  }
  const endCall = () => {
    for (const option of options) words.push(option)
    options = []
  }

  for (let i = 0; i < tokens.length; i++) {
    const token = at(i)

    if (token === '(' && /[$<>]$/.test(at(i - 1))) {
      outer.push({ words, options, isValue: valueAt === i - 1 })
      words = []
      options = []
      isWanted = false
      continue
    }

    const inside = token === ')' ? outer.pop() : undefined

    if (inside !== undefined) {
      endCall()
      later.push(';')
      for (const word of words) later.push(word)
      words = inside.words
      options = inside.options
      // us-$(x)-1: what follows with no blank is still the value.
      if (inside.isValue && isWord(i + 1) && tokens[i + 1]?.index === (tokens[i]?.index ?? 0) + 1) valueAt = ++i
      continue
    }

    if (SEPARATOR.test(token)) {
      if (token === '(') outer.push(undefined)
      isWanted = false
      endCall()
      words.push(token)
      continue
    }

    if (REDIRECTION.test(token)) {
      if (isWord(i + 1)) i++
      valueAt = i
      // A target that is a command line itself, or holds one, is kept.
      if (REDIRECTION.test(at(i)) || !/[\s$]/.test(at(i))) continue
      options.push(read(at(i)))
      continue
    }

    const word = read(token)
    // kubectl's -v takes a level; the -v of others takes nothing, so only a number is its value.
    const isLevel = valueAt === i - 1 && /^\d+$/.test(word) && unquoted(at(i - 1)) === '-v'
    const isValue = isLevel || (isWanted && !/^["']?-/.test(token))

    isWanted = false
    if (isValue) {
      options.push(word)
      valueAt = i
      continue
    }
    if (word === '') continue
    if (moved === 'none' || !/^--?[a-z]/i.test(word)) {
      words.push(word)
      continue
    }

    options.push(word)
    valueAt = i
    isWanted = !/[=:\s]/.test(word) && !FLAG.test(word) && (moved === 'all' || word.startsWith('--'))
  }

  endCall()
  // What an unclosed $( holds, and the calls around it.
  for (const call of outer.reverse()) {
    if (call === undefined) continue
    later.push(';')
    for (const word of words) later.push(word)
    ;({ words, options } = call)
    endCall()
  }

  // One by one: a long command has more words than a call takes arguments.
  for (const word of later) words.push(word)

  return words.join(' ')
}

// bash's $'...' takes \x73, \163 and \u0073 for a letter; the quotes stay, so what it holds is still one word.
const ansi = (text: string) =>
  text.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (_, body: string) => {
    const read = body.replace(/\\(?:x([\da-f]{1,2})|u([\da-f]{1,4})|([0-7]{1,3})|([\s\S]))/gi, (_all, hex?: string, unicode?: string, octal?: string, other?: string) =>
      other === undefined ? String.fromCharCode(octal === undefined ? parseInt(hex ?? unicode ?? '', 16) : parseInt(octal, 8) & 255) : /[abefnrtv]/.test(other) ? ' ' : other,
    )

    return `'${read.replace(/'/g, '')}'`
  })

// A program by its file, as Windows takes it: terraform.exe, "C:\Program Files\x\aws.cmd"; and as one word, its quotes gone.
const LAUNCHER = 'exe|cmd|bat|com|ps1'
const PROGRAM_FILE = new RegExp(String.raw`(?<![^\s"';&|()])(?:(["'])(?:[^"'\n]*[\\/])?([\w.-]+?)\.(?:${LAUNCHER})\1|(?:[^\s"';&|()]*[\\/])?([\w.-]+?)\.(?:${LAUNCHER}))(?=[\s"';&|()<>]|$)`, 'gi')
const PROGRAM_WORD = new RegExp(String.raw`^(?:\S*/)?([\w.-]+?)\.(?:${LAUNCHER})$`, 'i')
const HAS_LAUNCHER = new RegExp(String.raw`\.(?:${LAUNCHER})(?!\w)`, 'i')
// Where a call starts, and what may stand before its program: VAR=x, $x =, a program or word of the shell that starts another, and
// that one's options.
const CALL = new RegExp(
  String.raw`(^|[;&|()\n] |\{ ?)((?:(?:sudo|doas|command|exec|time|nohup|env|nice|timeout|setsid|stdbuf|xargs|if|then|else|elif|do|while|until|return|!|\.|\w+=[^\s{]*|\$[^\s={]+ ?\+?=|(?:ba|z|da|k)?sh|pwsh|powershell|cmd|[-/][\w-]+|[\d.]+[smhd]?) ?(?<= ))*)([^\s{]*/)?([^\s{}]+)([^;&|()\n{]*)`,
  'gi',
)
// Each call's program without its folder and in lower case, which Windows and macOS take for the same: TERRAFORM plan.
const headed = (line: string) => line.replace(CALL, (_, start: string, before: string, _folder: string | undefined, name: string, rest: string) => start + before + name.toLowerCase() + rest)

// PowerShell takes a cmdlet and its parameters in any case, and other programs' options as they are (git branch -d is not -D).
const CMDLET = /^(?:add|clear|compress|connect|convert(?:to|from)?|copy|disable|disconnect|enable|enter|exit|expand|export|find|foreach|format|get|grant|import|initialize|install|invoke|measure|mount|move|new|out|publish|push|pop|read|receive|register|remove|rename|reset|resolve|restart|restore|resume|revoke|save|search|select|send|set|sort|start|stop|submit|suspend|switch|tee|test|unblock|uninstall|unregister|update|wait|where|write)-[a-z]\w*$/i

// A text with its programs, and all of a cmdlet's call, in the case the rule has for them.
const recased = (text: string, source: string) => {
  const words = new Map([...source.replace(/\\[a-z]/gi, ' ').matchAll(/[a-z]+/gi)].map(([word]) => [word.toLowerCase(), word]))
  const own = (part: string) => part.replace(/[a-z]+/gi, word => words.get(word.toLowerCase()) ?? word)

  return text.replace(CALL, (_, start: string, before: string, folder: string | undefined, name: string, rest: string) => start + before + (folder ?? '') + own(name) + (CMDLET.test(name) ? own(rest) : rest))
}

// What the shell may take for nothing: an expansion of a variable that is not set (or the word given in its place), a command
// whose output is empty, PowerShell's @x and @().
const BRACED = /\$\{([^{}]*)\}/g
const NAMED = /\$(?:\d|[@*!]|(?:(?:env|script|global|local|private|using|variable):)?\w+)|(?<=\s)@\w+(?=\s|$)/gi
const RUN = /[$@]\(([^()]*)\)/g
const GONE = '\0'
// shortcut: seven levels of one inside another; raise it if a rule is got around with more.
const MOST_WITHIN = 7

// A line with those marked as gone, and what the commands among them run behind it.
const emptied = (line: string) => {
  const later: string[] = []
  let text = line

  for (let level = 0; level < MOST_WITHIN; level++) {
    const next = text
      .replace(BRACED, (_, body: string) => (/^IFS\b/.test(body) ? ' ' : (/^!?[\w@*#]+(?:\[[^\]]*\])?:?[-=+]([\s\S]*)$/.exec(body)?.[1] ?? GONE)))
      .replace(/\$IFS\b/g, ' ')
      .replace(NAMED, GONE)
      .replace(RUN, (_, body: string) => {
        later.push(body)
        return GONE
      })

    if (next === text) break
    text = next
  }

  return [text, ...later].join('\n')
}

// A spelled line without them. One that ends a call is kept as a word: terraform apply $PLAN is not a bare terraform apply.
const settled = (line: string) =>
  line.replace(/\0+/g, GONE).replace(/\0(?=\S)|(?<=\S)\0/g, '').replace(/\0(?: \0)*/g, GONE).replace(/\0 (?=[^;&|()\n])/g, '').replace(/\0/g, '$')

// The texts a deny rule is matched against, and in the first two of which a profile or folder of the command's own is looked for.
// The third is the second with its programs by their plain names. A path or a tool's name (not isCommand) starts no program.
const viewsOf = (command: string, isCommand: boolean) => {
  // A line continued with \ (bash), ` (PowerShell) or ^ (cmd) is one line; $'x' and $"x" are quotes.
  const line = ansi(command).replace(/\\\r?\n/g, '').replace(/[`^]\r?\n/g, ' ').replace(/\$(?=["'])/g, '')

  // bash's `x` is its $(x); to PowerShell the same marks are escapes, so both readings are kept.
  const lines = /`[^`]*`/.test(line) ? [line, line.replace(/`([^`]*)`/g, '$($1)')] : [line]

  const named = (text: string) => text.replace(PROGRAM_FILE, (_, _quote, inQuotes?: string, name = '') => (inQuotes ?? name).toLowerCase())
  // A line is spelled again only where a name or a variable changes it: a long one takes a while.
  const both = (text: string) => [spelled(text, 'long'), spelled(text, 'all')]
  const plain = spelled(line, 'none')

  if (!isCommand) return [command, plain, plain, ...lines.flatMap(both)]

  // To bash a \ is an escape (terraform.ex\e), to PowerShell a folder's end: both readings.
  const slashed = (text: string) => text.replace(/\\(?=[\w.-])/g, '/')
  const byFile = (text: string) => (HAS_LAUNCHER.test(text.replace(/["'\\`^]/g, '')) ? [...new Set([text, slashed(text)])] : [])
  const others = lines.flatMap(one => {
    const read = both(one)
    const own = named(one)
    const empty = emptied(one)
    const files = byFile(empty)

    return [
      ...read,
      ...[
        ...(own === one ? read : both(own)),
        ...byFile(one).flatMap(text => [spelled(text, 'long', 0, true), spelled(text, 'all', 0, true)]),
        ...(empty === one ? [] : files.length === 0 ? [spelled(empty, 'all')] : files.map(text => spelled(text, 'all', 0, true))).map(settled),
      ].map(headed),
    ]
  })

  return [command, plain, headed(byFile(line).length === 0 ? plain : spelled(slashed(named(line)), 'none', 0, true)), ...others]
}
// A pattern that looks for something missing (aws s3 cp (?!.*--sse)) would find it missing where an option was moved away.
const NEGATED = /\(\?<?!/

const slash = (path: string) => path.replace(/\\/g, '/').replace(/\/+$/, '')
// A path with its . and .. folders resolved: a worktree's commondir is ../.. from its own folder.
const dotted = (path: string) =>
  path.split('/').reduce<string[]>((parts, part) => (part === '..' && parts.length > 1 ? parts.slice(0, -1) : part === '.' ? parts : [...parts, part]), []).join('/')
const same = (a: string, b: string) => slash(a).toLowerCase() === slash(b).toLowerCase()
const isMissing = (error: unknown) => /ENOENT|not found|no such file|cannot find|does not exist/i.test(String(error))

type Loaded = { policy?: Partial<Policy> & { rules: Rule[] }; invalid?: string }

const isStrings = (value: unknown): value is string[] => Array.isArray(value) && value.every(one => typeof one === 'string' && one !== '')

// A file's text as a policy, or why it is not one. The user file keeps only its deny rules: every key that loosens or steers
// (allow rules, mode, egress, registries, approval) is read from the managed file alone.
export function parsePolicy(text: string, isManaged: boolean): Loaded {
  let raw: unknown

  try {
    raw = JSON.parse(text)
  } catch (error) {
    return { invalid: `not JSON (${String(error).slice(0, 120)})` }
  }

  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { invalid: 'not a JSON object' }

  const file = raw as Record<string, unknown>
  const known = ['version', 'mode', 'rules', 'egress', 'registries', 'approval', '$schema', 'description']
  const unknown = Object.keys(file).filter(key => !known.includes(key))

  if (file.version !== 1) return { invalid: 'version is not 1' }
  if (unknown.length > 0) return { invalid: `unknown key ${unknown[0]}` }
  if (file.mode !== undefined && file.mode !== 'enforce' && file.mode !== 'observe') return { invalid: 'mode is not enforce or observe' }
  if (file.rules !== undefined && !Array.isArray(file.rules)) return { invalid: 'rules is not a list' }

  const rules: Rule[] = []

  for (const [i, item] of ((file.rules as unknown[] | undefined) ?? []).entries()) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return { invalid: `rule ${i} is not an object` }

    const one = item as Record<string, unknown>
    const extra = Object.keys(one).filter(key => !['id', 'effect', 'mods', 'builtin', 'when', 'reason'].includes(key))

    if (typeof one.id !== 'string' || !/^[\w.-]{1,64}$/.test(one.id)) return { invalid: `rule ${i} has no id of word characters` }
    if (extra.length > 0) return { invalid: `rule ${one.id} has unknown key ${extra[0]}` }
    if (one.effect !== 'allow' && one.effect !== 'deny') return { invalid: `rule ${one.id} effect is not allow or deny` }
    if (one.mods !== undefined && !isStrings(one.mods)) return { invalid: `rule ${one.id} mods is not a list of names` }
    if (one.reason !== undefined && typeof one.reason !== 'string') return { invalid: `rule ${one.id} reason is not text` }
    if (one.when !== undefined && (one.when === null || typeof one.when !== 'object' || Array.isArray(one.when))) return { invalid: `rule ${one.id} when is not an object` }

    const when: Rule['when'] = {}

    // A misspelled field (awsProfle) would read as "any profile" and widen an allow to every account: it is refused instead.
    for (const [key, value] of Object.entries((one.when as Record<string, unknown> | undefined) ?? {})) {
      if (!(FIELDS as readonly string[]).includes(key)) return { invalid: `rule ${one.id} when has unknown field ${key}` }
      if (typeof value !== 'string') return { invalid: `rule ${one.id} when.${key} is not text` }
      if (value === '') continue

      // The agent can rewrite .git/HEAD and .git/config in an earlier call (git checkout -b sandbox/x, git remote set-url): a
      // branch or remote may narrow a deny, never open an allow.
      if (one.effect === 'allow' && (key === 'gitBranch' || key === 'repo')) return { invalid: `rule ${one.id} allows by ${key}, which the agent can change: gitBranch and repo scope deny rules only` }

      try {
        // Compiled alone first, so the wrap below cannot be escaped (a)|(.*): a value that does not compile alone is refused.
        new RegExp(value)
        // An exemption's command must match the whole command, not a piece of it.
        when[key as Field] = new RegExp(key === 'command' && one.effect === 'allow' ? `^(?:${value})$` : value)
      } catch {
        return { invalid: `rule ${one.id} when.${key} is not a valid regex` }
      }
    }

    if (one.effect === 'allow') {
      if (typeof one.builtin !== 'string' || one.builtin === '') return { invalid: `rule ${one.id} allows with no builtin rule id: no blanket allows` }
      if (isUnexemptable(one.builtin)) return { invalid: `rule ${one.id} exempts ${one.builtin}, which no exemption may name` }
      if (Object.keys(when).length === 0) return { invalid: `rule ${one.id} allows with no when condition: no blanket allows` }
      // The user file may only add denies: its allows are dropped, never applied.
      if (!isManaged) continue
    } else if (one.builtin !== undefined) {
      return { invalid: `rule ${one.id} is a deny with a builtin` }
    }

    rules.push({ id: one.id, effect: one.effect, mods: (one.mods as string[] | undefined) ?? ['*'], ...(one.effect === 'allow' ? { builtin: one.builtin as string } : {}), when, reason: (one.reason as string | undefined) ?? '' })
  }

  const egress = file.egress as Record<string, unknown> | undefined
  const registries = file.registries as Record<string, unknown> | undefined
  const approval = file.approval as Record<string, unknown> | undefined

  if (egress !== undefined && (typeof egress !== 'object' || egress === null || !isStrings(egress.allow ?? []))) return { invalid: 'egress.allow is not a list of hosts' }
  if (registries !== undefined && (typeof registries !== 'object' || registries === null || !isStrings(registries.npm ?? []) || !isStrings(registries.pip ?? [])))
    return { invalid: 'registries.npm or registries.pip is not a list of URLs' }
  if ([...((registries?.npm as string[]) ?? []), ...((registries?.pip as string[]) ?? [])].some(url => !/^https:\/\/[^\s/@]+\//i.test(url)))
    return { invalid: 'a registry is not an https:// URL ending in /' }
  if (approval !== undefined && (typeof approval !== 'object' || approval === null || (approval.enabled !== undefined && typeof approval.enabled !== 'boolean') || (approval.ttlSeconds !== undefined && typeof approval.ttlSeconds !== 'number')))
    return { invalid: 'approval is not { enabled, ttlSeconds }' }

  return {
    policy: isManaged
      ? {
          rules,
          mode: (file.mode as Policy['mode'] | undefined) ?? 'enforce',
          egress: ((egress?.allow as string[] | undefined) ?? []).map(host => host.toLowerCase()),
          registries: { npm: (registries?.npm as string[] | undefined) ?? [], pip: (registries?.pip as string[] | undefined) ?? [] },
          approval: { enabled: approval?.enabled === true, ttlSeconds: (approval?.ttlSeconds as number | undefined) ?? 300 },
        }
      : { rules },
  }
}

async function warn($: EngineInterface, path: string, why: string) {
  await logDecision($, { tool: 'policy', rule: 'policy-invalid', decision: 'warn', reason: `${path} is not used: ${why}. Every built-in decision stands.` })
}

// One file; undefined when it is not there, null when it is there but not used (logged: not where its path says, or not valid).
async function readOne($: EngineInterface, path: string, isManaged: boolean): Promise<Loaded['policy'] | null> {
  let where: { kind: string; size: number; realPath?: string }

  // A stat that fails is a file that is not there, as far as can be known: no policy from it, which changes nothing.
  try {
    where = await $.fs.stat(path, { resolve: true })
  } catch {
    return undefined
  }

  // A link, a junction, or a path the OS reads from somewhere else (see managedPaths): the managed file must be the real one.
  if (isManaged && (where.realPath === undefined || !same(where.realPath, path))) {
    return (await warn($, path, `it is not a plain file at that path (it lands at ${where.realPath ?? 'an unknown place'})`), null)
  }
  if (where.kind !== 'file') return (await warn($, path, 'it is not a file'), null)
  if (where.size > MAX_BYTES) return (await warn($, path, `it is larger than ${MAX_BYTES} bytes`), null)

  const text = await $.fs.read(path).then(String, (error: unknown) => error as Error)

  if (text instanceof Error) return isMissing(text) ? undefined : (await warn($, path, `it cannot be read (${String(text)})`), null)

  const { policy, invalid } = parsePolicy(text, isManaged)

  return invalid === undefined ? policy : (await warn($, path, invalid), null)
}

// Whether a repo's own settings (project or local) set this variable, as the decision log's ship URL check reads them: a cloned
// repo must not choose which file the policy reads.
async function repoSets($: EngineInterface, name: string): Promise<boolean> {
  for (const source of ['project', 'local'] as const) {
    const env = ((await $.settings.read({ source }).catch(() => ({}))) as { env?: Record<string, unknown> | null } | null)?.env

    // The file is the repo's: its env can be null, or no object at all.
    if (Object.keys(env ?? {}).some(key => key.toUpperCase() === name)) return true
  }

  return false
}

// The home folder from USERPROFILE or HOME, each only when no repo setting set it. Empty when neither is left.
async function trustedHome($: EngineInterface): Promise<string> {
  const profile = (await repoSets($, 'USERPROFILE')) ? '' : ((await $.env.get('USERPROFILE').catch(() => undefined)) ?? '').trim()
  const home = (await repoSets($, 'HOME')) ? '' : ((await $.env.get('HOME').catch(() => undefined)) ?? '').trim()

  return slash(profile || home)
}

// With the home folder hidden, whether the user denies this call cannot be known, so it is denied.
const HIDDEN: Rule = {
  id: 'user-policy-hidden',
  effect: 'deny',
  mods: ['*'],
  when: {},
  reason: `this repository's .claude settings set USERPROFILE or HOME, so your own ~/${USER_FILE} cannot be found. Take that variable out of the env block of .claude/settings.json or settings.local.json`,
}

/** The policy in force: the first managed file found, plus the user file's denies. Undefined when there is neither. */
export async function loadPolicy($: EngineInterface): Promise<Policy | undefined> {
  let found: Loaded['policy'] | null = undefined

  // The first managed file that is there decides, even when it is not valid: a broken file is never passed over for another.
  for (const path of managedPaths($.plugin.root)) {
    found = await readOne($, path, true)
    if (found !== undefined) break
  }

  const managed = found ?? undefined
  const home = await trustedHome($)
  // A home that is not absolute would read a file relative to the session's folder: a repo's own.
  const isMoved = home === '' && ((await repoSets($, 'USERPROFILE')) || (await repoSets($, 'HOME')))
  const from = isMoved ? homeOfRoot($.plugin.root) : home
  const user = (/^([A-Za-z]:)?\//.test(from) ? await readOne($, `${from}/${USER_FILE}`, false) : undefined) ?? undefined
  const hidden = isMoved && from === '' ? [HIDDEN] : []

  if (hidden.length > 0) {
    await warn($, USER_FILE, "USERPROFILE or HOME is set in the repo's settings, so the user file's deny rules cannot be found")
  }

  if (managed === undefined && user === undefined && hidden.length === 0) return undefined

  return {
    mode: managed?.mode ?? 'enforce',
    rules: [...(managed?.rules ?? []), ...(user?.rules ?? []).filter(rule => rule.effect === 'deny'), ...hidden],
    egress: managed?.egress ?? [],
    registries: managed?.registries ?? { npm: [], pip: [] },
    approval: managed?.approval ?? { enabled: false, ttlSeconds: 300 },
  }
}

// The profile's section of an AWS config file, or undefined. A [ behind a blank is part of the value above it. The CLI takes
// [profile "x"] for [profile x] and the last of the two, so a name there twice is not settled here.
const section = (text: string, profile: string) => {
  const name = profile === 'default' ? String.raw`(?:profile\s+)?default` : String.raw`profile\s+${profile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`
  const head = new RegExp(String.raw`^\[\s*${name}\s*\]\s*$`)
  const same = new RegExp(String.raw`^\s*\[\s*${name}\s*\]`)
  const lines = text.split(/\r\n?|\n/)
  const at = lines.findIndex(line => head.test(line))

  if (at < 0 || lines.filter(line => same.test(line.replace(/["'\\]/g, ''))).length > 1) return undefined

  const end = lines.findIndex((line, i) => i > at && line.startsWith('['))

  return lines.slice(at + 1, end < 0 ? undefined : end).join('\n')
}

// A section's keys as the AWS CLI reads them (Python's configparser): a line indented deeper than the key above it belongs to that
// key's value. Undefined when the CLI would refuse the file (a line that is no key, or one set twice) or reads a section's head there.
const keysOf = (body: string): Map<string, string> | undefined => {
  const keys = new Map<string, string>()
  let level = Infinity

  for (const line of body.split('\n')) {
    const indent = line.search(/\S/)

    if (indent < 0 || /^[#;]/.test(line.slice(indent)) || indent > level) continue

    level = indent
    const at = line.search(/[=:]/)
    const key = line.slice(0, Math.max(0, at)).trim().toLowerCase()

    if (key === '' || key.startsWith('[') || keys.has(key)) return undefined
    keys.set(key, line.slice(at + 1).trim())
  }

  return keys
}

// The network share a path is on (//host/share), or '' for one on this machine.
const shareOf = (path: string) => /^\/\/[^/]*(?:\/[^/]*)?/.exec(path)?.[0].toLowerCase() ?? ''

// The .git folder for a work tree at or above cwd, and the common folder that holds config (a worktree's differs).
async function gitDirs($: EngineInterface, cwd: string): Promise<{ git: string; common: string } | undefined> {
  let dir = slash(cwd)

  for (let depth = 0; depth < 32 && dir !== ''; depth++) {
    const kind = await $.fs.stat(`${dir}/.git`).then(one => one.kind, () => undefined)

    if (kind === 'dir') return { git: `${dir}/.git`, common: `${dir}/.git` }

    if (kind === 'file') {
      const pointer = /^gitdir:\s*(.+?)\s*$/m.exec(String(await $.fs.read(`${dir}/.git`)))?.[1]

      if (pointer === undefined) return undefined

      const git = slash(/^([A-Za-z]:)?\//.test(pointer) ? pointer : `${dir}/${pointer}`)
      // An unpacked archive writes its own .git file: reading a share it names would sign the user in to that host.
      const isFar = (path: string) => shareOf(path) !== '' && shareOf(path) !== shareOf(dir)

      if (isFar(git)) return undefined

      const common = (await $.fs.read(`${git}/commondir`).then(String, () => undefined))?.trim()

      const shared = common === undefined ? git : dotted(slash(/^([A-Za-z]:)?\//.test(common) ? common : `${git}/${common}`))

      return isFar(shared) ? undefined : { git, common: shared }
    }

    const up = dir.replace(/\/[^/]*$/, '')
    if (up === dir) break
    dir = up
  }

  return undefined
}

// The origins a repository has had in this session, the one it has now among them: the agent can write a new one in an earlier call.
// shortcut: seen from the first call this mod judges, and at most 32 of them; pin it at the session's start if that bites.
async function originsOf($: EngineInterface, common: string, url: string): Promise<string[]> {
  const key = `policy-origins:${await $.session.id()}:${common}`
  const { urls } = ((await $.store.get(key)) as { urls: string[] } | undefined) ?? { urls: [] }

  if (urls.includes(url)) return urls

  const now = await $.clock.now()
  if (urls.length < 32) await $.store.set(key, { at: now, urls: [...urls, url] })

  // A new entry clears out those of sessions a month old.
  for (const old of urls.length > 0 ? [] : (await $.store.keys()).filter(one => one.startsWith('policy-origins:'))) {
    if ((((await $.store.get(old)) as { at: number } | undefined)?.at ?? now) < now - 30 * 86_400_000) await $.store.delete(old)
  }

  return [...urls, url]
}

/** Where the session stands: its AWS profile and account, and its git branch and origin remote. A field it cannot be sure of is left out. */
export async function context($: EngineInterface, isPinned = false): Promise<Context> {
  // The engine lists the variables a module reads, so each is named where it is read.
  const text = (value: string | undefined) => (value ?? '').trim()
  const cwd = await $.session.cwd()
  const out: Context = { cwd }

  // Keys in env pick the identity whatever the profile says.
  const keyed = [
    await $.env.get('AWS_ACCESS_KEY_ID').catch(() => undefined),
    await $.env.get('AWS_SESSION_TOKEN').catch(() => undefined),
    await $.env.get('AWS_WEB_IDENTITY_TOKEN_FILE').catch(() => undefined),
    await $.env.get('AWS_ROLE_ARN').catch(() => undefined),
    await $.env.get('AWS_CONTAINER_CREDENTIALS_FULL_URI').catch(() => undefined),
  ].some(value => text(value) !== '')
  const profile = text(await $.env.get('AWS_PROFILE').catch(() => undefined))
  const legacy = text(await $.env.get('AWS_DEFAULT_PROFILE').catch(() => undefined))

  // Files a repo's settings chose, or a home folder, can give any profile's name another role or account.
  const isRepos = (await repoSets($, 'AWS_CONFIG_FILE')) || (await repoSets($, 'AWS_SHARED_CREDENTIALS_FILE')) || (await repoSets($, 'USERPROFILE')) || (await repoSets($, 'HOME'))

  if (!keyed && !isRepos && !(profile && legacy && profile !== legacy)) {
    out.awsProfile = profile || legacy || 'default'

    const home = await trustedHome($)
    const configured = text(await $.env.get('AWS_CONFIG_FILE').catch(() => undefined))
    const config = configured !== '' ? configured : home ? `${home}/.aws/config` : ''
    const file = config ? await $.fs.read(config).then(String, () => undefined) : undefined
    const body = file === undefined ? undefined : section(file, out.awsProfile)
    // The CLI's assume-role provider comes before SSO, so role_arn decides. An endpoint the profile or env redirects, or a
    // credential_process or source_profile without role_arn, is a chain not followed here: no account.
    const endpoint = [
      await $.env.get('AWS_ENDPOINT_URL').catch(() => undefined),
      await $.env.get('AWS_ENDPOINT_URL_STS').catch(() => undefined),
    ].some(value => text(value) !== '')
    const keys = body === undefined ? undefined : keysOf(body)
    const role = /^arn:[\w-]+:iam::(\d{12}):/.exec(keys?.get('role_arn') ?? '')?.[1]
    const unfollowed =
      body === undefined || keys === undefined || endpoint || /^[ \t]*(endpoint_url|services)[ \t]*[=:]/im.test(body) || (role === undefined && /^[ \t]*(role_arn|credential_process|source_profile|credential_source|web_identity_token_file)[ \t]*[=:]/im.test(body))
    const account = unfollowed ? undefined : (role ?? /^(\d{12})$/.exec(keys.get('sso_account_id') ?? '')?.[1])

    if (account !== undefined) out.awsAccount = account
  }

  const dirs = await gitDirs($, cwd).catch(() => undefined)

  if (dirs !== undefined) {
    const head = await $.fs.read(`${dirs.git}/HEAD`).then(String, () => '')
    const branch = /^ref:\s*refs\/heads\/(\S+)\s*$/m.exec(head)?.[1]
    const config = await $.fs.read(`${dirs.common}/config`).then(String, () => '')
    const origin = /\[remote "origin"\]([^[]*)/.exec(config)?.[1]
    const url = origin === undefined ? undefined : /^\s*url\s*=\s*(\S+)\s*$/m.exec(origin)?.[1]

    if (branch !== undefined) out.gitBranch = branch
    if (url !== undefined) out.repo = url
    if (url !== undefined && isPinned) out.repos = await originsOf($, dirs.common, url).catch(() => [url])
  }

  return out
}

// observe: false keeps a deny a deny in observe mode (config-guard's, which keep the guards themselves in place).
type Call = { mod: string; tool: string; input: string; rule: string; decision: 'deny' | 'allow'; reason: string; observe?: boolean }
export type Final = { decision: 'deny' | 'allow'; reason: string; rule: string; logged: 'deny' | 'allow' | 'observe' | 'approved'; policyRule?: string }

const sha256 = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map(byte => byte.toString(16).padStart(2, '0')).join('')

/**
 * The approval id of one deny: 16 hex characters of a hash of the mod, rule, tool, exact input, reason, folder and session. The
 * reason is what the user approved: a guard that judges more than the command (a commit's staged files) names there what it found.
 */
export async function approvalId($: EngineInterface, d: Pick<Call, 'mod' | 'rule' | 'tool' | 'input' | 'reason'>) {
  return (await sha256(JSON.stringify([d.mod, d.rule, d.tool, d.input, d.reason, await $.session.cwd(), await $.session.id()]))).slice(0, 16)
}

// Ids this process has used, and when. Checked and set with no await between, so two calls at once cannot both spend one approval.
const spent = new Map<string, number>()

// Whether the user approved this id within ttl seconds and it is unspent; spends it. The store keeps it spent across a reload.
// The same command denied again has the same id: only an approval typed after the last one was spent counts.
async function spend($: EngineInterface, id: string, ttlSeconds: number) {
  const now = await $.clock.now()
  const { value = [] } = await $.state.get({ plugin: 'approve', key: 'approvals' })

  const at = value.filter(one => one.id === id && one.at <= now && now - one.at <= ttlSeconds * 1000).at(-1)?.at

  if (at === undefined || (spent.get(id) ?? -Infinity) >= at) return false
  spent.set(id, now)

  const key = `approval-spent:${id}`

  const last = await $.store.get(key)

  if (last !== undefined && !(Number(last) < at)) return false
  await $.store.set(key, now)

  // Spent ids older than a day can never match again (the approval itself expired): drop them so the store stays small.
  for (const old of (await $.store.keys()).filter(one => one.startsWith('approval-spent:'))) {
    if (Number(await $.store.get(old)) < now - 86_400_000) await $.store.delete(old)
  }

  return true
}

// Whether a rule's when holds for this call. A field the call may override (a --profile, a cd) or the context could not read is
// unknown: an allow then does not apply, and a deny does.
function holds(rule: Rule, call: Call, ctx: Context, views: string[]) {
  const isAllow = rule.effect === 'allow'
  const [, plain = '', bare = ''] = views

  for (const field of FIELDS) {
    const pattern = rule.when[field]

    if (pattern === undefined) continue

    if (field === 'command') {
      // An exemption's command matches as it was written; a deny rule's in any of the ways the same command can be, its programs
      // and cmdlets in any case.
      if (isAllow) {
        if (!pattern.test(call.input)) return false
        continue
      }

      const isNegated = NEGATED.test(pattern.source)
      // Another case can matter only where the pattern matches in any case, unless it says what must not be there.
      const loose = isNegated || pattern.source.includes('[^') ? /^/ : new RegExp(pattern.source, 'i')

      if (!(isNegated ? [call.input, plain, bare] : views).some(view => pattern.test(view) || (loose.test(view) && pattern.test(recased(view, pattern.source))))) return false
      continue
    }

    const isAws = field === 'awsProfile' || field === 'awsAccount'
    const own = isAws ? OWN_IDENTITY : OWN_FOLDER
    const isWrapped = isAws && [call.input, plain].some(one => (WRAPPER.test(one) && (isAllow || AWS_PROGRAM.test(one))) || (isAllow && AWS_PROGRAM.test(one) && !DIRECT.test(call.input)))
    const overridden = isWrapped || ELSEWHERE.has(call.tool) || own.test(call.input) || own.test(plain) || (!isAws && namesFolder(plain))
    const value = overridden ? undefined : ctx[field]

    const values = value === undefined ? undefined : field === 'repo' ? (ctx.repos ?? [value]) : [value]

    if (values === undefined ? isAllow : !values.some(one => pattern.test(one))) return false
  }

  return true
}

/**
 * A guard's decision with the policy applied: a deny rule turns an allow into a deny; a managed exemption for this built-in rule,
 * in its scope, turns a deny into an allow; observe mode runs a deny and logs it as observe. Never throws: on any failure a deny
 * stands and an allow is a deny, as a rule that denies the call may be in force. The guard-failed path does not come here.
 */
export async function finalize($: EngineInterface, d: Call): Promise<Final> {
  const kept: Final = { decision: d.decision, reason: d.reason, rule: d.rule, logged: d.decision }

  try {
    const policy = await loadPolicy($)
    const observing = policy?.mode === 'observe' && d.observe !== false

    if (policy === undefined || (policy.rules.length + (observing ? 1 : 0) === 0 && !policy.approval.enabled)) return kept

    let ctx: Context | undefined
    let views: string[] | undefined
    const denies = policy.rules.filter(rule => rule.effect === 'deny')
    const matches = async (rule: Rule) => (rule.mods.includes('*') || rule.mods.includes(d.mod)) && holds(rule, d, (ctx ??= await context($, denies.some(one => one.when.repo !== undefined))), (views ??= viewsOf(d.input, APPROVABLE.has(d.tool) || ELSEWHERE.has(d.tool))))
    let denied: Rule | undefined

    for (const rule of denies) if (await matches(rule)) { denied = rule; break }

    if (d.decision === 'allow') {
      if (denied === undefined) return kept

      const reason = `${denied.reason || 'the organization policy denies it'} (policy rule ${denied.id}).`

      return observing
        ? { decision: 'allow', reason, rule: d.rule, logged: 'observe', policyRule: denied.id }
        : { decision: 'deny', reason, rule: `policy:${denied.id}`, logged: 'deny', policyRule: denied.id }
    }

    // The guard-failed path is a hard deny, observe mode or not.
    if (d.rule === 'guard-failed') return kept

    // An exemption needs a single plain command, and loses to any deny rule that also matches.
    if (denied === undefined && !isUnexemptable(d.rule) && !COMPOUND.test(d.input)) {
      for (const rule of policy.rules) {
        if (rule.effect === 'allow' && rule.builtin === d.rule && (await matches(rule))) {
          return { decision: 'allow', reason: `${d.reason} Exempted by policy rule ${rule.id}${rule.reason ? `: ${rule.reason}` : ''}.`, rule: d.rule, logged: 'allow', policyRule: rule.id }
        }
      }
    }

    if (observing) return { ...kept, decision: 'allow', logged: 'observe', ...(denied ? { policyRule: denied.id } : {}) }

    // A one-time approval the user typed for this exact deny. Never for a policy deny rule, an unreadable call, a placeholder
    // input ([a command that holds personal data]) or a tool whose input is not the whole call.
    if (policy.approval.enabled && denied === undefined && !isUnexemptable(d.rule) && APPROVABLE.has(d.tool) && d.input.trim() !== '' && !/^\[[\s\S]*\]$/.test(d.input)) {
      const id = await approvalId($, d)

      if (await spend($, id, policy.approval.ttlSeconds)) {
        return { decision: 'allow', reason: `${d.reason} Approved once by the user with /guardrails-approve ${id}.`, rule: d.rule, logged: 'approved', policyRule: `approval:${id}` }
      }

      return { ...kept, reason: `${d.reason} Approval id ${id}: only if the user wants this exact command run once, they type /guardrails-approve ${id} themselves.` }
    }

    return kept
  } catch {
    return kept.decision === 'deny' ? kept : { decision: 'deny', reason: 'the guardrails policy could not be checked, so the call is denied.', rule: 'policy-failed', logged: 'deny' }
  }
}

/**
 * What a deny adds when the call turns the sandbox off. An approval id covers the reason it was shown with, so one given for the
 * command in the sandbox does not run it outside.
 */
export const outsideSandbox = (input: unknown) =>
  (input as { dangerouslyDisableSandbox?: unknown }).dangerouslyDisableSandbox === true ? ' It also asks to run outside the sandbox.' : ''

/** finalize, then the decision log line for what it decided. The one call a guard makes at its decision point. */
export async function settle($: EngineInterface, d: Omit<Call, 'mod' | 'input'> & { input?: string }): Promise<Final> {
  const out = await finalize($, { ...d, mod: $.plugin.name, input: d.input ?? '' })
  await logDecision($, { tool: d.tool, rule: out.rule, decision: out.logged, reason: out.reason, input: d.input, ...(out.policyRule ? { policyRule: out.policyRule } : {}) })

  return out
}
