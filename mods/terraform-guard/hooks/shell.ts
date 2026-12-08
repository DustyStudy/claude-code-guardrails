// Finds where a command line really runs a given program. The same file sits in aws-guard, secret-read-guard, supply-chain-guard
// and terraform-guard: keep the copies identical.
//
// What a guard gets:
// - invocations(source, binary): the argument list of every call to `binary`. It THROWS Unreadable when the line cannot be read
//   (over 64 KB, nested too deeply, too costly to read), so a guard that does not catch it denies through its own .catch. A
//   wrapper's call (sudo, uv run, ssh host) gives the program it runs; the wrapper's own call too when `binary` names the wrapper.
//   An interpreter's call (python, node, ruby, perl, php, deno, bun, expect, tclsh, lua, osascript; first or after a wrapper)
//   ends with the code it reads on stdin, one word per source, after its written arguments: each heredoc body (python - <<EOF),
//   each here-string's text (python <<< "..."), and for a pipe into it (echo "..." | python) the piped command's arguments joined
//   by spaces, then that command's own heredoc bodies and here-strings (cat <<EOF | ruby). After a wrapper (sudo python - <<EOF)
//   these words are split on whitespace like the wrapper's other arguments. Input from a file or a program (python < f, cat f | python) is not read.
// - unreadable(source): the reason invocations would throw, or undefined; for a guard that wants to say why it denies.
// - DYNAMIC: the last argument of a call whose arguments are not all written out: a $( ), ` `, PowerShell ( ) or brace sequence
//   stood among them, so the shell can add any word there. A guard that reads flags or positions must deny a call it would deny
//   with any word added.
// - invocations(source, binary, true): the same calls with DYNAMIC where each such word stood, not at the end, and a NUL left in a
//   word a quoted substitution is part of ("$(x)" is one word), for a guard that must know what stands before the unread word. A
//   DYNAMIC at the end is one that stood before the program (sudo $(x) prog).
// - namedByShell(source): the argument list of every call whose program the shell names, which invocations cannot match by name:
//   a word with a variable in it ($NPM, ${NPM}, $env:NPM, "$NPM", $NPM.exe, $A$B) or a substitution ($(which npm), "$(x)", ` `),
//   first or as the first such word after a wrapper (sudo $NPM install x, env $(x) prog, env PATH=$P prog). Each list is in invocations(source, binary, true)'s form, the program
//   word itself left out: `$NPM install x` gives ['install', 'x'], `sudo $(x) terraform plan` ['terraform', 'plan']. Throws Unreadable.
//   invocations is unchanged: it still passes over a variable first and takes the next word as the program.

// A command that runs another: its target can sit anywhere after it.
const WRAPPER =
  /^(bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|busybox|eval|env|g?xargs|find|g?nice|ionice|g?stdbuf|doas|watch|parallel|chroot|setsid|unbuffer|script|flock|firejail|systemd-run|cmd|powershell|pwsh|wsl|sudo|run0|time|g?timeout|g?nohup|genv|winpty|exec|command|call|start|start-process|saps|invoke-expression|iex|invoke-command|icm|coproc|trap|su|runuser|pkexec|runas|sg|unshare|nsenter|taskset|chrt|numactl|strace|ltrace|torsocks|proxychains4?|caffeinate|xvfb-run|dbus-run-session|ssh-agent|fakeroot|tmux|screen|nocorrect|noglob|repeat|aws-vault|op|doppler|direnv|mise|asdf|dotenv|envchain|nix-shell|nix|devbox|saml2aws|aws-okta|awsume|assume|granted|chamber|infisical|dotenvx|teller|sops|aws-sso|aws2-wrap|cross-env|env-cmd|pkgx|hyperfine|watchexec|prlimit|setpriv|nu|aws-runas|envconsul|summon|uv|poetry|conda|mamba|micromamba|pixi|pipenv|hatch|pdm|rye|gsudo|ssh|sshpass)(\.exe)?$/i
// What can stand before a command's first word: VAR=x, !, a keyword, a redirection, PowerShell's dot call and `$out =`.
const LEAD = /^(\w+(\[[^\]]*\])?\+?=.*|!|-|\.|if|then|else|elif|do|while|until|\d*[<>].*|(\[[^\]]*\])*\$[\w:.{}[\]]*|[-+*/%]?=)$/
// PowerShell's assignment written as one word: $out=terraform runs terraform.
const ASSIGNED = /^(?:\[[^\]]*\])*\$[\w:.{}]+[-+*/%]?=(.+)$/s
// A heredoc's opening: its quote (a quoted tag keeps $( ) in the body unexpanded) and tag. <<< is a here-string, not one. A tag
// that goes on past its quote (<<"EO"F) ends at another line than the tag finds: not taken as one.
const OPENER = /<<(?!<)-?[ \t]*(["']?)(\w+)\1(?![\w"'\\])/y
// A shell named on a heredoc's opening line, or piped the heredoc after its end, reads the body as its script: bash <<EOF,
// cat <<EOF | sh, and cat <<EOF | ... EOF sh.
// source and . read it too where they are the program (. /dev/stdin <<EOF, not cp x . <<EOF or cat > source <<EOF), after
// VAR=x, a redirection, builtin, a wrapper (command, eval, exec, sudo, time, coproc), !, {, a keyword (if, then, do, while) and
// their flags, at the line's start or after ; | & ( ) or { (case x in x) source, f() { source, coproc JOB { source). Matched against the line as
// written and with its quotes and backslashes gone, as the shell drops them from a name (sou""rce, b\ash).
const SHELL = /(^|[\s;|&(\\/"'])(bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|pwsh|powershell)(\.exe)?(?=[\s;|&)"']|$)/i
// A redirection is one word (2>/dev/null, <<<x) or a bare one and its target (2> /dev/null); the target is never a redirection
// itself (2> 2>). Each word is taken once, by the first way that reads it ((?=(...))\2 does not backtrack): a target that also
// reads as a word of its own (2> -x, 2> time) would otherwise double the work for each one.
const SOURCE_LINE = new RegExp(
  String.raw`(^|[;|&(){])\s*(?:(?=((?:\w+(?:\[[^\]\s]*\])?\+?=\S*|\d*[<>]+&?[ \t]+(?!\d*[<>])[^\s;|&]+|\d*[<>][^\s;|&]*|builtin|${WRAPPER.source.slice(1, -1)}|!|\{|if|then|else|elif|do|while|until|-[\w-]*)\s+))\2)*(source|\.)(?=\s)`,
)
const readsHeredoc = (line: string) => [line, line.replace(/\$?["']|\\/g, '')].some(one => SHELL.test(one) || SOURCE_LINE.test(one))
// A function or alias defined anywhere in the command (f() { source /dev/stdin; }, function f { . x; }, alias s='bash') whose
// call can read its input as a script: then every heredoc, here-string and pipe in the command is read as one. A guess toward
// reading: any definition and any source, ., eval, read, xargs or shell word anywhere count, as the body is not matched to the call.
const DEFINES = /\w\s*\(\s*\)|\bfunction\s|\b(alias|set-alias|new-alias|sal|nal)\s/i
const SOURCE_WORD = /(^|[\s;&|({=])(source|\.|eval|read|xargs|parallel|iex|invoke-expression)(?=[\s;&|)}]|$)/i
const definesReader = (source: string) =>
  [source, source.replace(/\$?["']|\\/g, '')].some(one => DEFINES.test(one) && (SOURCE_WORD.test(one) || SHELL.test(one)))
// A program that reads its input as commands: what is piped to it is a command line (echo "prog ..." | bash).
const READER = /^(.*[\\/])?(bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|nu|pwsh|powershell|cmd|iex|invoke-expression)(\.exe)?$/i
// bash's builtins that run a file as a script, piped input too (echo "prog ..." | source /dev/stdin): only as the program word,
// after builtin or command and their flags if any.
const SOURCER = /^(source|\.)$/
const BUILTIN = /^(builtin|command|--|-[a-zA-Z]+)$/
// Wrappers that add words from their input to the call: what they run has arguments the shell fills in (echo apply | xargs prog),
// named on their own or inside a script a wrapper runs (sh -c 'xargs "$@"' sh prog).
const FEEDER = /(^|[\s;&|(`'"\\/])(g?xargs|parallel)(\.exe)?(?=[\s;&|)`'"]|$)/i
const FEEDER_NAME = /^(.*[\\/])?(g?xargs|parallel)(\.exe)?$/i
// xargs and parallel options that take the next word as their value when it is not attached (-n 2, -P4), BSD's -J and -R included.
const VALUED = 'adELnPsRSjN'

// Whether `list` runs source or . : first, or after wrappers, builtin, command, their flags, VAR=x, a redirection and its target
// and the like (eval source x, 2> /dev/null source x).
// A coproc's name and a { or ( that opens a body pass too (coproc JOB { source /dev/stdin; }).
const leads = (list: readonly string[]) =>
  list.every((word, i) => BUILTIN.test(word) || WRAPPER_NAME.test(word) || LEAD.test(word) || /^[{(]$/.test(word) || /^(\d*[<>]+[&|]?|coproc)$/.test(list[i - 1] ?? ''))
const sources = (list: readonly string[]) => {
  const at = list.findIndex(word => SOURCER.test(word))

  return at >= 0 && leads(list.slice(0, at))
}

// More replacement strings than this, or one we cannot read, and every word after the program counts as replaced: it bounds
// the work too.
const MOST_REPLACED = 8

// The strings xargs or parallel replace with their input wherever they stand in what runs after them, read generously so a
// misread marks more, never fewer: -I, -J, -i, any long option naming replace or a prefix of it (--replace, --rep,
// --extensionreplace) and every long option of parallel's give their attached value, its words and the next word, and -i and
// --replace {} too; parallel replaces {} always. Options are read up to the
// program; a long one without = may take the next word as its value, so that word is passed over too.
// shortcut: parallel's other replacement strings ({.}, {/}, {1}) are caught by its { alone.
// Also where the program stands: the words before it are the options' own (-I{} is not the input's).
const replacements = (words: readonly string[]): { found: string[]; program: number } => {
  const found: string[] = []
  let program = words.length
  // A feeder among the words an earlier one's options already read (xargs -a xargs -a ...) is not read again: linear work.
  let read = 0

  words.forEach((feeder, at) => {
    if (at < read || !FEEDER_NAME.test(feeder)) {
      return
    }

    const isParallel = /parallel/i.test(feeder)

    if (isParallel) {
      found.push('{')
    }

    let i = at + 1

    for (; i < words.length; i++) {
      const word = words[i] ?? ''

      if (word === '--') {
        i++
        break
      }

      if (!/^-./.test(word)) {
        break
      }

      if (word.startsWith('--')) {
        const [, name = '', value] = /^--([^=]*)(?:=([\s\S]*))?$/.exec(word) ?? []
        // Both take any unique prefix of a long option (--rep, --r are xargs' --replace); parallel has too many options that set
        // a replacement string (--er, --bnr, --rpl 'tag perl') to tell apart, so every value of its long options counts.
        const isReplace = isParallel || /replace/i.test(name) || 'replace'.startsWith(name.toLowerCase())
        const taken = (one: string) => (isReplace ? [one, ...one.split(/\s+/)] : [])

        if (isReplace) {
          found.push(...taken(value || '{}'))
        }

        if (value === undefined && !/^-/.test(words[i + 1] ?? '-')) {
          found.push(...taken(words[i + 1] ?? ''))
          i++
        }

        continue
      }

      for (let k = 1; k < word.length; k++) {
        const letter = word[k] ?? ''
        const rest = word.slice(k + 1)

        if (letter === 'I' || letter === 'J') {
          found.push(rest || (words[++i] ?? ''))
          break
        }

        // -i takes an attached value in xargs and the next word in parallel: both are taken, the next word left in place.
        if (letter === 'i') {
          found.push(rest || '{}', rest ? '' : (words[i + 1] ?? ''))
          break
        }

        if (VALUED.includes(letter)) {
          i += rest ? 0 : 1
          break
        }

        // -e and -l take an attached value only.
        if (letter === 'e' || letter === 'l') {
          break
        }
      }
    }

    // The first feeder's program: a later feeder's options stand in its arguments, which are marked anyway.
    program = Math.min(program, i)
    read = i
  })

  return { found: found.filter(Boolean), program }
}

// The strings replaced in a call through a wrapper, from its words as written and from each script split into words, so one
// standing feeder does not hide a script's (sh -c 'xargs -Iplan "$@"' xargs terraform plan); and where the first feeder's
// program stands.
const replacedBy = (words: readonly string[]) => {
  const tokens = words.flatMap(word => word.replace(/\$?["']|\\/g, '').split(/\s+/)).filter(Boolean)
  const { found, program } = replacements(words)

  return { replaced: [...new Set([...found, ...replacements(tokens).found])], program }
}

// DYNAMIC for each word from `start` on that holds a replaced string, or for every one past MOST_REPLACED strings.
const marked = (words: readonly string[], replaced: readonly string[], start: number) =>
  words.map((word, at) => (at >= start && word !== DYNAMIC && (replaced.length > MOST_REPLACED || replaced.some(one => word.includes(one))) ? DYNAMIC : word))

// A wrapper counts by its name wherever it is installed: /bin/bash, /usr/bin/env, C:\...\pwsh.exe.
const WRAPPER_NAME = new RegExp(String.raw`^(.*[\\/])?${WRAPPER.source.slice(1)}`, 'i')

// PowerShell's -EncodedCommand, by any prefix it takes (-e, -en, -enc, -ec), with - -- or /, its value next or after a colon.
const POWERSHELL = /^(.*[\\/])?(pwsh|powershell)(\.exe)?$/i
const encodedFlag = (word: string): { value?: string } | undefined => {
  const [, name = '', value] = /^(?:--?|\/)([a-z]+)(?::([\s\S]*))?$/i.exec(word) ?? []
  const lower = name.toLowerCase()

  return lower !== '' && (lower === 'ec' || 'encodedcommand'.startsWith(lower)) ? { value } : undefined
}
// Its value: base64 of the script as UTF-16LE. One that does not decode cleanly is refused, not passed.
const encodedScript = (base64: string, state: State): string => {
  const refuse = () => new Unreadable('a PowerShell -EncodedCommand cannot be decoded')
  let bytes: string

  spend(state, base64.length + 1)

  try {
    bytes = atob(base64)
  } catch {
    throw refuse()
  }

  if (bytes.length % 2 !== 0) {
    throw refuse()
  }

  let script = ''

  for (let i = 0; i < bytes.length; i += 2) {
    script += String.fromCharCode(bytes.charCodeAt(i) | (bytes.charCodeAt(i + 1) << 8))
  }

  if (/[\0\uFDD0-\uFDD2\uFDD5]/.test(script)) {
    throw refuse()
  }

  return script
}

/** Thrown for a command line the parser cannot read. A guard must deny it. */
export class Unreadable extends Error {}
export const DYNAMIC = '-\u0000'

const MOST = 65_536
const DEEPEST = 8
// Characters read in all, over every reading and nested command line: what stops a line built to be slow.
const WORK = 1 << 24
// Stand-ins for an unquoted { } and , while a word is put together: Unicode noncharacters, refused in the input.
const OPEN = '\uFDD0'
const CLOSE = '\uFDD1'
const COMMA = '\uFDD2'
// Marks where a heredoc stood, around its number in State.bodies: a noncharacter, refused in the input.
const BODY = '﷕'
// Programs that run code they read on stdin: what reaches it is handed to guards as their last words.
const CODE_READER = /^(.*[\\/])?(i?python[\d.]*|py|node(js)?|deno|bun|perl|ruby|php|expect|tclsh|wish|lua|osascript)(\.exe)?$/i
// A command's stdin text: its heredoc bodies and here-strings (<<< x, <<<x).
const stdinOf = (command: Command | undefined): string[] =>
  command === undefined
    ? []
    : [
        ...command.stdin,
        ...command.raw.flatMap((raw, at) =>
          /^\d*<<<$/.test(raw) ? [command.words[at + 1] ?? ''] : /^\d*<<</.test(raw) ? [(command.words[at] ?? '').replace(/^\d*<<</, '')] : [],
        ),
      ]
const PAIR = new RegExp(`${OPEN}([^${OPEN}${CLOSE}]*)${CLOSE}`)
// bash's {a..c} and {1..9..2}: the words it stands for are not worked out, it is marked like a substitution.
const SEQUENCE = new RegExp(`${OPEN}(?:-?\\d+\\.\\.-?\\d+|[A-Za-z]\\.\\.[A-Za-z])(?:\\.\\.-?\\d+)?${CLOSE}`, 'g')
// The escapes bash decodes inside $'...'.
const ANSI = /\\(x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|[0-7]{1,3}|c[\s\S]|[\s\S])/g
const NAMED: Record<string, string> = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }

// The line is read once as each shell would, and a call found by any reading counts. They differ in the character that escapes
// the next one (terraf`orm, terr\aform and terr^aform are terraform to one shell each), and: bash expands a brace list
// (-{auto-approve,x}) and runs ` `; PowerShell drops <# #> and takes ( ) as an argument; cmd has no # comment.
type Shell = 'bash' | 'powershell' | 'cmd'
const ESCAPE: Record<Shell, string> = { bash: '\\', powershell: '`', cmd: '^' }

// isAnsi: whether this reading takes $'...' as bash does. A shell without it (an older dash) reads a $ and plain quotes, and a \'
// closes there what it does not close in bash, so a line that holds one is read both ways.
// isReader: the whole command defines a function or alias that may read its input as a script (definesReader).
// isNamed: this is the reading with the names the line sets put in (withNamesSet), which is not done again inside it: a value
// that uses its own name (body=@body.md) would grow at each turn.
// isEvaluated: this is a string of a line that runs a variable as code, read as a command line; its own strings are not read
// again, so the work does not grow with each level.
type State = {
  left: number
  seen: Map<string, string[][]>
  isAnsi: boolean
  isReader: boolean
  bodies: string[]
  isNamed: boolean
  isEvaluated: boolean
}
// dynamic: how many words stood before each substitution, PowerShell ( ) or brace sequence in the command.
type Command = { raw: string[]; words: string[]; dynamic: number[]; isPiped: boolean; stdin: string[] }

const spend = (state: State, cost: number) => {
  state.left -= cost

  if (state.left < 0) {
    throw new Unreadable('the command is too complex to read')
  }
}

const unclosed = () => new Unreadable('a ${ } in the command is never closed')

// Where bash's ${ } that starts at `at` ends: a } quoted or nested in it does not end it (${a:-"}"}, ${a:-${b}}, ${a:-$(echo })}).
// Inside double quotes a ' in it quotes or not by bash version, so that line is refused, not guessed; so is one never closed.
const braceEnd = (text: string, at: number, state: State, isQuoted: boolean, depth = 0): number => {
  if (depth > DEEPEST) {
    throw new Unreadable('the command nests too deeply to read')
  }

  let end = at + 2

  while (end < text.length && text[end] !== '}') {
    const char = text[end]

    if (char === "'" && isQuoted) {
      throw new Unreadable("a ' inside a quoted ${ } cannot be read")
    }

    const next =
      char === '\\'
        ? end + 2
        : char === '$' && text[end + 1] === '{'
          ? braceEnd(text, end, state, isQuoted, depth + 1)
          : char === '$' && text[end + 1] === '('
            ? parenEnd(text, end + 1, state, depth + 1)
            : char === '$' && text[end + 1] === "'" && state.isAnsi && !isQuoted
              ? skip(text, end, 'bash', state, depth + 1)
              : char === '"'
                ? skip(text, end, 'bash', state, depth + 1)
                : char === "'" || char === '`'
                  ? text.indexOf(char, end + 1) + 1
                  : end + 1

    if (next <= end) {
      throw unclosed()
    }

    end = next
  }

  if (end >= text.length) {
    throw unclosed()
  }

  spend(state, end - at)

  return end + 1
}

// Where the $( ) whose ( stands at `at` ends, read for braceEnd: quotes and nested ( ) and ${ } in it.
const parenEnd = (text: string, at: number, state: State, depth: number): number => {
  let open = 0

  for (let end = at; end < text.length; ) {
    const char = text[end]

    if (char === '(' || char === ')') {
      open += char === '(' ? 1 : -1

      if (open === 0) {
        spend(state, end - at)

        return end + 1
      }
    }

    const next =
      char === '\\'
        ? end + 2
        : char === '$' && text[end + 1] === '{'
          ? braceEnd(text, end, state, false, depth + 1)
          : char === '"' || (char === '$' && text[end + 1] === "'" && state.isAnsi)
            ? skip(text, end, 'bash', state, depth + 1)
            : char === "'"
              ? text.indexOf("'", end + 1) + 1
              : end + 1

    if (next <= end) {
      throw unclosed()
    }

    end = next
  }

  throw unclosed()
}

// Where the quoted run, escaped character or ${VAR} that starts at `at` ends; `at` itself when none starts there (an open quote too).
const skip = (text: string, at: number, shell: Shell, state: State, depth = 0): number => {
  const char = text[at]

  if (char === ESCAPE[shell] && at + 1 < text.length) {
    return at + (text.startsWith('\r\n', at + 1) ? 3 : 2)
  }

  // $$ is one word of its own: the quote after it is a plain one ($$'a\' ends at the \').
  if (shell === 'bash' && char === '$' && text[at + 1] === '$') {
    return at + 2
  }

  // bash's $'...' ends at the first ' no backslash escapes.
  if (shell === 'bash' && state.isAnsi && char === '$' && text[at + 1] === "'") {
    let end = at + 2

    while (end < text.length && text[end] !== "'") {
      end += text[end] === '\\' ? 2 : 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  if (shell === 'bash' && char === '$' && text[at + 1] === '{') {
    return braceEnd(text, at, state, false, depth)
  }

  // PowerShell's here-string: @' or @" at a line's end, closed by '@ or "@ at a line's start; a quote inside it closes nothing.
  if (shell === 'powershell' && char === '@' && /['"]/.test(text[at + 1] ?? '') && /^[ \t]*\r?\n/.test(text.slice(at + 2, at + 260))) {
    const end = text.indexOf(`\n${text[at + 1]}@`, at + 2)

    spend(state, end < 0 ? text.length - at : end - at)

    if (end >= 0) {
      return end + 3
    }
  }

  // bash's double quotes: a ${ } in them is read whole ("${a:-"}"}" is one word).
  if (shell === 'bash' && char === '"') {
    let end = at + 1

    while (end < text.length && text[end] !== '"') {
      end = text[end] === '\\' ? end + 2 : text[end] === '$' && text[end + 1] === '{' ? braceEnd(text, end, state, true, depth) : end + 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  if (char === "'" || (char === '$' && text[at + 1] === '{')) {
    const end = text.indexOf(char === "'" ? "'" : '}', at + 1)

    spend(state, end < 0 ? text.length - at : 0)

    return end < 0 ? at : end + 1
  }

  if (char === '"') {
    let end = at + 1

    // cmd's ^ escapes nothing inside double quotes.
    while (end < text.length && text[end] !== '"') {
      end += shell !== 'cmd' && text[end] === ESCAPE[shell] ? 2 : 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  return at
}

// PowerShell's block comment. One never closed is left in.
const withoutBlocks = (text: string) => {
  let out = ''
  let at = 0

  for (let open = text.indexOf('<#'); open >= 0; open = text.indexOf('<#', at)) {
    const close = text.indexOf('#>', open + 2)

    if (close < 0) {
      break
    }

    out += `${text.slice(at, open)} `
    at = close + 2
  }

  return out + text.slice(at)
}

// Hands the body of every $( ) and, where the shell has them, ` ` to `nested`, innermost first, and leaves a NUL where each stood:
// what it puts there is not known.
// shortcut: quotes and escapes are not read here, so '$(prog)' and \$(prog) count as calls; read them if that bites.
// shortcut: a case inside $( ) is refused, not read: its pattern's ) would end the substitution early and hide the rest
// ($(case x in a) prog ;; esac)). Read the case if that bites.
const CASE = /(^|[\s;&|({])case\s[\s\S]*?\sin(\s|$)/
// bash 5.3's ${ cmd; } and ${| cmd; } run their body like $( ): a ${ followed by a blank or a |. Its end is found as braceEnd
// finds one, quotes read (${ echo '}'; prog; }).
// A backtick pair that spans lines is read as a command line, and its text is also left in place: quotes and escapes are not
// read here, so the pair may be no substitution at all (echo "\`" ... echo "\`"), and its lines must still be seen.
const substitute = (text: string, hasBackticks: boolean, nested: (body: string) => void, state: State): string => {
  // Each open one: the text before it and how it opened ('$(' or '(').
  const outer: [string, string][] = []
  let out = ''

  for (let at = 0; at < text.length; at++) {
    const char = text[at]
    const top = outer.at(-1)?.[1]

    if (char === '$' && text[at + 1] === '(') {
      outer.push([out, '$('])
      out = ''
      at++
    } else if (char === '$' && text[at + 1] === '{' && /[\s|]/.test(text[at + 2] ?? '')) {
      const end = braceEnd(text, at, state, false)

      nested(text.slice(at + (text[at + 2] === '|' ? 3 : 2), end - 1))
      out += '\0 '
      at = end - 1
    } else if (char === '(') {
      outer.push([out, '('])
      out = ''
    } else if (char === ')' && (top === '$(' || top === '(')) {
      const [before, opener] = outer.pop() ?? ['', '']

      if (opener === '$(') {
        if (CASE.test(out)) {
          throw new Unreadable('a case inside $( ) cannot be read')
        }

        nested(out)
        out = `${before}\0 `
      } else {
        out = `${before}${opener}${out}${char}`
      }
    } else if (char === '`' && hasBackticks) {
      const end = text.indexOf('`', at + 1)
      const body = text.slice(at + 1, end)

      if (end < 0) {
        out += char
      } else if (body.includes('\n')) {
        nested(body)
        out += char
      } else {
        nested(body)
        out += '\0 '
        at = end
      }
    } else {
      out += char
    }
  }

  // One never closed is no substitution: its text stays.
  for (let open = outer.pop(); open !== undefined; open = outer.pop()) {
    out = `${open[0]}${open[1]}${out}`
  }

  return out
}

// Takes out comments and heredoc bodies, read left to right with the quotes, so a quote in a comment opens nothing and a << in
// quotes, a comment or arithmetic (echo '<<EOF', ;# <<EOF, $((1<<2))) starts no heredoc. A body is data unless a shell runs it.
const cut = (text: string, shell: Shell, state: State, nested: (body: string) => void): string => {
  const waiting: [string, string, number, boolean][] = []
  let out = ''
  let lineAt = 0
  let isWordStart = true
  // How many ( are open since a (( or $(( began, and [ since a $[: arithmetic, where << is a shift. Not reset at a line end,
  // as arithmetic may span lines.
  let parens = 0
  let brackets = 0

  for (let at = 0; at < text.length; ) {
    const end = skip(text, at, shell, state)

    if (end > at) {
      out += text.slice(at, end)
      at = end
      isWordStart = false
      continue
    }

    const char = text[at] ?? ''

    // A # where a word starts runs to the end of its line, whatever ends the line. A substitution in it still counts, as it did.
    if (char === '#' && isWordStart && shell !== 'cmd') {
      const line = text.indexOf('\n', at)
      const stop = line < 0 ? text.length : line

      substitute(text.slice(at, stop), shell === 'bash', nested, state)
      at = stop
      continue
    }

    OPENER.lastIndex = at
    const opener = char === '<' && text[at - 1] !== '<' ? OPENER.exec(text) : null

    if (opener !== null) {
      // A mark where the heredoc stood, so lex can hand its body to the command as stdin. In arithmetic a << is a shift, but
      // the count of ( and [ may be wrong (\$[, a case's ((a)): taken as a heredoc whose body is also read as commands, so
      // its lines are read either way and a quote in them hides nothing after it.
      waiting.push([opener[1] ?? '', opener[2] ?? '', state.bodies.push('') - 1, parens > 0 || brackets > 0])
      out += ` ${BODY}${state.bodies.length - 1}${BODY}`
      at += opener[0].length
      isWordStart = false
      continue
    }

    if (char === '\n' && waiting.length > 0) {
      // The opening line as it runs: comments and the << tags gone, so a tag named SH names no shell.
      const opening = out.slice(lineAt)
      let from = at
      let resume = at

      for (const [quote, tag, id, isArithmetic] of waiting.splice(0)) {
        // The body ends at the first line that starts with the tag: never later than bash ends it, so no command hides in a body.
        const close = new RegExp(`^[ \\t]*${tag}\\b`, 'gm')
        close.lastIndex = from + 1
        const ends = close.exec(text)

        spend(state, (ends?.index ?? text.length) - from)

        // No end line: no heredoc, and the lines after it run.
        if (ends === null) {
          continue
        }

        const body = text.slice(from + 1, Math.max(from + 1, ends.index - 1))
        state.bodies[id] = body
        let after = ends.index + ends[0].length

        resume = after

        while (/\s/.test(text[after] ?? '')) {
          after++
        }

        spend(state, after - resume)
        // The whole line after the end, so a wrapped shell (env sh) counts too.
        const lineEnd = text.indexOf('\n', after)
        const pipedTo = opening.trimEnd().endsWith('|') ? text.slice(after, lineEnd < 0 ? text.length : lineEnd) : ''

        if (state.isReader || isArithmetic || readsHeredoc(opening) || readsHeredoc(pipedTo)) {
          nested(body)
        } else if (!quote) {
          // An unquoted body runs its substitutions wherever it goes: cat <<EOF $(terraform apply) EOF.
          substitute(body, true, nested, state)
        }

        const next = text.indexOf('\n', resume)
        from = next < 0 ? text.length : next
      }

      // The bodies go, and what follows the last end line joins the opening line: cat <<EOF | ... EOF sh.
      if (resume > at) {
        at = resume
        continue
      }
    }

    out += char

    if (char === '\n') {
      lineAt = out.length
    } else if (char === '(' && (parens > 0 || text[at + 1] === '(')) {
      parens++
    } else if (char === ')' && parens > 0) {
      parens--
    } else if (char === '[' && (brackets > 0 || text[at - 1] === '$')) {
      brackets++
    } else if (char === ']' && brackets > 0) {
      brackets--
    }

    // bash starts a comment only after a blank or ; | & ( : not after } { or a CR, nor after the ) that closes a $( ) ($(x)#; prog).
    isWordStart = (shell === 'bash' ? ' \t\n;|&(' : ' \t\r\n;|&(){}').includes(char)
    at++
  }

  return out
}

// What PowerShell makes of the inside of "...": `u{2d} is a dash, and a backtick keeps the character after it.
const psDecoded = (inner: string) =>
  inner.replace(/`u\{([\da-fA-F]{1,6})\}|`([\s\S])/g, (_, hex: string | undefined, kept: string) => {
    const code = hex === undefined ? -1 : parseInt(hex, 16)

    return hex === undefined ? kept : code > 0x10ffff || /[\0\uFDD0-\uFDD2\uFDD5]/.test(String.fromCodePoint(code)) ? '\uFFFD' : String.fromCodePoint(code)
  })

// What bash makes of the inside of $'...': \x2d, \055 and \u002d are all a dash.
const decode = (inner: string) =>
  inner
    .replace(ANSI, (_, code: string) =>
      /^[xuU]./.test(code)
        ? String.fromCodePoint(parseInt(code.slice(1), 16))
        : /^[0-7]/.test(code)
          ? String.fromCharCode(parseInt(code, 8) & 0xff)
          : code.length > 1
            ? String.fromCharCode(code.charCodeAt(1) & 31)
            : (NAMED[code] ?? (/[\\'"?]/.test(code) ? code : `\\${code}`)),
    )
    // A decoded character must not pass for one of the parser's own marks.
    .replace(/[\0\uFDD0-\uFDD2\uFDD5]/g, '\uFFFD')

// Every word a brace list stands for, as bash expands it: -{a,b} is -a -b. A pair with no comma inside is no list, and bash
// leaves its braces as written: {-a,-var={x}} is -a -var={x}.
const expand = (word: string, state: State, out: string[] = []): string[] => {
  const pair = PAIR.exec(word)

  spend(state, word.length + 1)

  if (pair === null) {
    out.push(word)
  } else {
    const inner = pair[1] ?? ''

    for (const one of inner.includes(COMMA) ? inner.split(COMMA) : [`{${inner}}`]) {
      expand(word.slice(0, pair.index) + one + word.slice(pair.index + pair[0].length), state, out)
    }
  }

  return out
}

// The commands of a line, each as its words: raw as written (to tell a quoted `>` from a redirection) and as the shell hands them
// on, quotes and escapes gone. ; | & and a newline end a command, and so do ( ) ` and a brace that is no list: a group, or a
// PowerShell script block.
const lex = (text: string, shell: Shell, state: State): Command[] => {
  const blank = (): Command => ({ raw: [], words: [], dynamic: [], isPiped: false, stdin: [] })
  let command = blank()
  const commands = [command]
  let raw = ''
  let word = ''
  let isOpen = false

  const endCommand = (isPiped: boolean) => {
    // Nothing between a pipe and a & or a line end (|& prog, a | at the end of a line): the pipe goes on to the next command.
    if (!isPiped && command.raw.length === 0 && commands.at(-2)?.isPiped === true) {
      return
    }

    command.isPiped = isPiped
    command = blank()
    commands.push(command)
  }

  const endWord = () => {
    if (!isOpen) {
      return
    }

    const [written, cooked] = [raw, word]

    raw = ''
    word = ''
    isOpen = false

    // Words the shell fills in: a PowerShell splat (@a) or $args, a %VAR% (cmd, and PowerShell after --%), cmd's %V%x and !V!.
    // A splat right after an option or `workspace` is taken for a name there (pnpm --filter @web, yarn workspace @web), as bash
    // reads it. bash's "$@" is not: a function's (tf() { terraform "$@"; }) is read through its calls (withNamesSet).
    const previous = command.words.at(-1) ?? ''
    const isSplat = /^@\w+$/.test(cooked) && !/^-|^workspace$/i.test(previous)

    if (
      (shell === 'powershell' && (isSplat || /^[@$]args$/i.test(cooked))) ||
      /^%\w+%$/.test(cooked) ||
      (shell === 'cmd' && /%\w+%|!\w+!/.test(cooked))
    ) {
      command.dynamic.push(command.words.length)
      return
    }

    if (!cooked.includes(OPEN) && !cooked.includes(CLOSE)) {
      command.raw.push(written)
      command.words.push(cooked.replaceAll(COMMA, ','))
      return
    }

    const listed = shell === 'bash' ? cooked.replace(SEQUENCE, '\0') : cooked

    if (listed !== cooked) {
      command.dynamic.push(command.words.length)
    }

    for (const one of shell === 'bash' ? expand(listed, state) : [cooked]) {
      for (const part of one.replaceAll(COMMA, ',').split(new RegExp(`([${OPEN}${CLOSE}])`))) {
        if (part === OPEN || part === CLOSE) {
          endCommand(false)
        } else if (part !== '') {
          command.raw.push(part)
          command.words.push(part)
        }
      }
    }
  }

  for (let at = 0; at < text.length; at++) {
    const end = skip(text, at, shell, state)
    const char = text[at] ?? ''

    if (end > at) {
      const part = text.slice(at, end)
      const inner = part.slice(1, -1)

      if (char === ESCAPE[shell] && /[\r\n]/.test(part[1] ?? '')) {
        // A line continuation: bash's leaves nothing behind (a split word is whole again), PowerShell's is a space.
        if (shell === 'powershell') {
          endWord()
        }
      } else if (shell === 'bash' && /^\$\{IFS(?!\w)/.test(part)) {
        // An unquoted ${IFS} splits the word: terraform${IFS}destroy is two words.
        endWord()
      } else if (char === '@') {
        // A PowerShell here-string: its lines, without the newline after the opening and before the closing.
        isOpen = true
        raw += part

        const lines = part.slice(2, -2).replace(/^[ \t]*\r?\n|\r?\n$/g, '')

        word += part[1] === '"' ? psDecoded(lines) : lines
      } else {
        isOpen = true
        raw += part
        word +=
          char === ESCAPE[shell]
            ? part.slice(1)
            : part.startsWith("$'")
              ? decode(part.slice(2, -1))
              : char === "'"
              ? inner
              : char === '$'
                ? part
                : shell === 'bash'
                  ? inner.replace(/\\(["\\$`]|\r?\n)/g, (_, kept: string) => (/\n/.test(kept) ? '' : kept))
                  : shell === 'powershell'
                    ? psDecoded(inner)
                    : inner
      }

      at = end - 1
    } else if ((char === '&' ? /[<>]/.test(text[at - 1] ?? '') : char === '|' && text[at - 1] === '>') && isOpen && text[at - 2] !== ESCAPE[shell]) {
      // 2>&1 is one word, and so are <&0, <&- and >|out. An escaped > is no redirection: echo \>| prog pipes to prog.
      raw += char
      word += char
    } else if (char === '\n' || char === ';' || char === '|') {
      endWord()
      endCommand(char === '|')
    } else if (char === '(' || char === ')') {
      endWord()

      // PowerShell takes ( ) among the arguments as one: terraform destroy ('-auto-approve').
      if (shell !== 'powershell') {
        endCommand(false)
      } else if (char === '(') {
        command.dynamic.push(command.words.length)
      }
    } else if (char === '&' || (char === '`' && shell !== 'powershell')) {
      endWord()
      endCommand(false)
    } else if (char === BODY) {
      // A heredoc's mark: its body is the command's stdin, not a word.
      const close = text.indexOf(BODY, at + 1)

      endWord()
      command.stdin.push(state.bodies[Number(text.slice(at + 1, close))] ?? '')
      at = close < 0 ? text.length : close
    } else if (char === '\0') {
      endWord()
      command.dynamic.push(command.words.length)
    } else if (shell === 'bash' && text.startsWith('$IFS', at) && !/\w/.test(text[at + 4] ?? '')) {
      endWord()
      at += 3
    } else if (/\s/.test(char) || (char === '\u0085' && shell === 'powershell') || char === '"' || char === "'") {
      // PowerShell takes U+0085 (NEL) as a blank too.
      // A quote never closed ends the word and is dropped, so what follows it is still read.
      endWord()
    } else if (char === ESCAPE[shell]) {
      // The last character of the line: it escapes nothing and is dropped (terraform destroy `-auto-approve`).
      isOpen = true
    } else if (char === '$' && /["']/.test(text[at + 1] ?? '')) {
      // bash's $"..." quotes too, and so does a $'...' another shell is handed: $'terraform' is terraform.
      isOpen = true
      raw += char
    } else {
      isOpen = true
      raw += char
      word += char === '{' ? OPEN : char === '}' ? CLOSE : char === ',' ? COMMA : char
    }
  }

  endWord()

  return commands
}

// A program that runs the one after it: a wrapper, or a container's exec or run (docker exec box prog, kubectl exec pod -- prog,
// oc rsh pod prog).
// exec, run, debug or rsh may stand after the program's own options and their values (kubectl --context c -n ns exec, docker --host h
// container exec): words are read up to the first that is not an option, a word after one (its value, or not) or a group.
const CONTAINER = /^(.*[\\/])?(docker|podman|nerdctl|kubectl|oc|docker-compose|podman-compose)(\.exe)?$/i
const containerRuns = (words: readonly string[]) => {
  let isAfterOption = false

  for (const word of words.slice(1)) {
    if (/^(exec|run|debug|rsh)$/i.test(word)) {
      return true
    }

    if (word === '--' || (!word.startsWith('-') && !isAfterOption && !/^(container|compose|alpha)$/i.test(word))) {
      return false
    }

    isAfterOption = word.startsWith('-') && !word.includes('=')
  }

  return false
}
const runsAnother = (words: readonly string[]) =>
  WRAPPER_NAME.test(words[0] ?? '') ||
  (CONTAINER.test(words[0] ?? '') && (words.slice(1, 6).some(word => /^(exec|run|debug|rsh)$/i.test(word)) || containerRuns(words)))
// PowerShell calls that take a string as code: [scriptblock]::Create('...'), [scriptblock]::Create.Invoke('...'),
// $ExecutionContext.InvokeCommand.NewScriptBlock('...').
const EVALUATES = /(\]::create|\.newscriptblock|\.invokescript|\.addscript)(?!\w)/i
// An expansion glued between other text (a${X}b, a$X.b), and any expansion, for splitting a word on them.
const GLUED = /\S(?:\$\{[^{}$]*\}|\$[A-Za-z_]\w*(?!\w))\S/
const EXPANSION = /\$\{[^{}$]*\}|\$[A-Za-z_]\w*/
// A variable set before the program (X=v, a[i]+=v): its value is a string the line holds.
const ASSIGNMENT = /^\w+(\[[^\]]*\])?\+?=/

// Names the line itself sets, and what each stands for: a variable set to a written value (F=-auto-approve, $a = 'x','y',
// $env:V = 'x', and $p = @{Terminate=$true}, which a splat @p hands on as -Terminate:$true), an alias (alias n=npm, Set-Alias n
// npm), a function (n() { npm "$@"; }, function n { npm @args }) and a program found by Get-Command.
// shortcut: every value a name is set to anywhere in the line stands for it at once; scope and order are not followed, and a
// value with a $ or backtick in it is not taken. No pattern repeats a part that overlaps what follows it, so the work stays linear.
const SET_VALUE = String.raw`(?:'[^']*'|"[^"$${'`'}]*"|[^\s;&|$${'`'}'"()<>{},]+)`
// PowerShell's scopes: $env:x, $script:x, ${global:x}.
const SCOPE = String.raw`(?:(?:env|script|global|local|private|using):)?`
// A value: written text, a list, a hashtable ([ordered]@{...}) or an array (@('a','b'), bash's (a b)).
const SETS = new RegExp(
  String.raw`(?<![\w$@%.-])(?:\$${SCOPE}(\w+)[ \t]*\+?|(\w+)\+?)=[ \t]*((?:\[ordered\])?@\{[^{}]*\}|@?\([^()]*\)|${SET_VALUE}(?:[ \t]*,[ \t]*${SET_VALUE})*)`,
  'gi',
)
// A key added to a hashtable later: $p.Terminate = $true, $p['Terminate'] = $true.
const MEMBER = new RegExp(String.raw`\$(\w+)(?:\.(\w+)|\[['"](\w+)['"]\])[ \t]*=[ \t]*(\$\w+|${SET_VALUE})`, 'gi')
// A PowerShell assignment's own target ($p = ...) is no use. ${c:-x}, ${=c} and the like use c.
const USES = new RegExp(
  String.raw`\$\{${SCOPE}[=~^#!]?(\w+)(?:[^\w}][^{}$]*)?\}|\$${SCOPE}(\w+)(?!\w)(?![ \t]*[-+*/%]?=(?!=))|(?<![\w@])@(\w+)(?=[\s;|&)]|$)|%(\w+)%|\$\{?([@*])\}?`,
  'gi',
)
// bash's set -- a b: "$@" and "$*" are a b.
const SET_ARGS = /\bset\s+--\s+([^;\n|&]*)/g
const BASH_ALIAS = /\balias\s+(?:-\S*\s+)*([\w.-]+)=('[^']*'|"[^"]*"|[^\s;&|]*)/gi
// Set-Alias, Set-Variable and an item on the Alias: drive (New-Item -Path Alias:n -Value npm).
const PS_SETTER = /\b(set-alias|new-alias|sal|nal|set-variable|new-variable|sv|nv|new-item|ni|set-item|si)\s+([^;\n|&]*)/gi
// A body in { } (one level of { } inside it) or ( ). A name starts only where no name character stands before it, so a run of
// them (a.a.a...) is not tried from each of its characters.
const FUNCTION =
  /(?:(?<![\w.:-])function\s+(?:\w+:)?([\w.-]+)\s*(?:\(\s*\))?|(?<![\w.-])([\w.-]+)\s*\(\s*\))\s*(?:\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}|\(([^()]*)\))/gi
const WORD = /(?<![\w.$@%\\/-])[\w.-]+(?![\w.-])/g
// A program found by Get-Command: & (Get-Command npm).Source, (gcm npm*)[0].Path, $c = gcm npm, other parameters too. Only in
// ( ) or as a value, so a lookup (Get-Command npm -Syntax) stays one. A wildcard is dropped (npm* is taken for npm). And
// $ExecutionContext.InvokeCommand.GetCommand('npm', 'Application').
const LOOKUP =
  /\(\s*(?:get-command|gcm)\s+(?:-name[:\s]\s*)?(['"]?)([\w.\\/:*?-]+)\1(?:\s+-[^()]*)?\s*\)(?:\[\d+\])?(?:\.\w+)*|\b(?:get-command|gcm)(?<==[ \t]*(?:get-command|gcm))\s+(?:-name[:\s]\s*)?(['"]?)([\w.\\/:*?-]+)\3(?=[ \t]*(?:[;|&\n)]|$))|\.getcommand\(\s*(['"])([\w.-]+)\5[^()]*\)/gi

const unquoted = (value: string) => value.replace(/^(['"])([\s\S]*)\1$/, '$2')

const withNamesSet = (source: string, state: State): string => {
  const looked = /get-?command|gcm/i.test(source)
    ? source.replace(LOOKUP, (_, _quote, inParens?: string, _other?: string, assigned?: string, _third?: string, method?: string) =>
        (inParens === undefined && method === undefined ? (assigned ?? '') : `(${inParens ?? method})`).replace(/[*?]/g, ''),
      )
    : source
  const values = new Map<string, Set<string>>()
  const commands = new Map<string, Set<string>>()
  const put = (map: Map<string, Set<string>>, name: string, value: string) => map.set(name.toLowerCase(), (map.get(name.toLowerCase()) ?? new Set()).add(value))
  // Each use is paid for as it is put in, so many uses of a long value stop at the work limit, not after.
  const joined = new Map<Set<string>, string>()
  const used = (map: Map<string, Set<string>>, name: string, use: string) => {
    const set = map.get(name.toLowerCase())
    const value = set === undefined ? use : (joined.get(set) ?? joined.set(set, [...set].join(' ')).get(set) ?? '')

    spend(state, value.length)

    return value
  }

  // A splat hands a hashtable on as -Key value, or -Key:value for $true, $false or a number.
  const parameter = (key: string, one: string) => (/^(\$\w+|\d+)$/.test(one) ? `-${key}:${one}` : `-${key} ${unquoted(one)}`)

  for (const [, psName, name, value = ''] of looked.matchAll(SETS)) {
    const words = /^(\[ordered\])?@\{/i.test(value)
      ? [...value.matchAll(/['"]?(\w+)['"]?\s*=\s*('[^']*'|"[^"]*"|[^;}\s]+)/g)].map(([, key = '', one = '']) => parameter(key, one))
      : value
          .replace(/^@?\(([\s\S]*)\)$/, '$1')
          .trim()
          // A literal comma, not a pattern with blanks around it: that one is quadratic on a long run of blanks.
          .split(',')
          .map(part => unquoted(part.trim()))

    put(values, psName ?? name ?? '', words.join(' '))
  }

  for (const [, name = '', key, quotedKey, one = ''] of looked.matchAll(MEMBER)) {
    put(values, name, parameter(key ?? quotedKey ?? '', one))
  }

  for (const [, value = ''] of looked.matchAll(SET_ARGS)) {
    put(values, '@', value.trim())
  }

  for (const [, name = '', value = ''] of looked.matchAll(BASH_ALIAS)) {
    put(commands, name, unquoted(value))
  }

  // -Name (-Path for an item) and -Value in any order, by any prefix, the value next or after a colon.
  for (const [, cmdlet = '', rest = ''] of looked.matchAll(PS_SETTER)) {
    const words = rest
      .replace(/["']/g, '')
      .split(/\s+/)
      .flatMap(word => (/^-\w+:/.test(word) ? [word.slice(0, word.indexOf(':')), word.slice(word.indexOf(':') + 1)] : [word]))
      .filter(Boolean)
    const flag = (re: RegExp) => {
      const at = words.findIndex(word => re.test(word))

      return at < 0 ? undefined : words[at + 1]
    }
    const plain = words.filter((word, i) => !word.startsWith('-') && !/^-/.test(words[i - 1] ?? ''))
    const isItem = /^(new|set)-item$|^(ni|si)$/i.test(cmdlet)
    const name = (isItem ? flag(/^-p(a(th?)?)?$/i) : flag(/^-n(a(me?)?)?$/i)) ?? plain[0] ?? ''
    const value = flag(/^-v(a(l(ue?)?)?)?$/i) ?? plain[1] ?? ''

    if (!isItem) {
      put(/variable$|^(sv|nv)$/i.test(cmdlet) ? values : commands, name, value)
    } else if (/^alias:/i.test(name)) {
      put(commands, name.slice(6), value)
    }
  }

  // A function's call stands for its body, its arguments where "$@" or @args was: n install x is npm install x.
  for (const [, name, other, braced, inParens] of looked.matchAll(FUNCTION)) {
    const body = braced ?? inParens ?? ''

    put(commands, name ?? other ?? '', body.replace(/"?\$(?:[@*]|\{[@*]\}|args\b)"?|@args\b/gi, ' ').replace(/[{}()]/g, ' ').trim().replace(/[\s;]+$/, ''))
  }

  if (values.size === 0 && commands.size === 0) {
    return looked
  }

  // "$@" and "${a[@]}" give each value its own word: their quotes go.
  const withValues =
    values.size === 0
      ? looked
      : looked.replace(/"(\$\{?[@*]\}?|\$\{\w+\[[@*]\]\})"/g, '$1').replace(USES, (use: string, ...names: (string | undefined)[]) => used(values, (names.slice(0, 5).find(Boolean) ?? '').replaceAll('*', '@'), use))

  return commands.size === 0 ? withValues : withValues.replace(FUNCTION, ' ').replace(WORD, word => used(commands, word, word))
}

// Every command in `source`, nested ones included, each as its words from the program on, redirections gone.
const read = (source: string, depth: number, state: State): string[][] => {
  const key = `${state.isNamed ? '\u0001' : ''}${state.isEvaluated ? '\u0002' : ''}${source}`
  const known = state.seen.get(key)

  if (known !== undefined) {
    return known
  }

  // Fail closed: a line nested deeper than this is not read, so it is refused, not passed.
  if (depth > DEEPEST) {
    throw new Unreadable('the command nests too deeply to read')
  }

  const found: string[][] = []
  const keys = new Set<string>()
  const add = (words: string[]) => {
    const key = words.join('\u0001')

    if (words.length > 0 && !keys.has(key)) {
      keys.add(key)
      found.push(words)
    }
  }
  // A command line fed by xargs or parallel has arguments the shell fills in: each call in it ends in DYNAMIC, and a second
  // reading marks each word holding a string they replace, the program's name too (xargs -Ici sh -c 'npm ci evil').
  const nested = (body: string, isFed = false, replaced: readonly string[] = []) => {
    const { isAnsi } = state

    for (const words of read(body, depth + 1, state)) {
      add(isFed ? [...words, DYNAMIC] : words)

      if (isFed && replaced.length > 0) {
        spend(state, words.length * Math.min(replaced.length, MOST_REPLACED))
        add([...marked(words, replaced, 0), DYNAMIC])
      }
    }

    state.isAnsi = isAnsi
  }

  // bash's &> is a redirection, and what follows its target still belongs to the program; sh ends the command at the &. Both are read.
  if (source.includes('&>')) {
    nested(source.replaceAll('&>', '>'))
  }

  // A second reading with the names the line itself sets put in where they are used.
  const named = state.isNamed ? source : withNamesSet(source, state)

  if (named !== source) {
    state.isNamed = true
    nested(named)
    state.isNamed = false
  }

  const shells: Shell[] = ['bash']

  // PowerShell's reading differs only where one of these is written; cmd's is taken where a ^, cmd itself or a %VAR% or !VAR!
  // is. A splat or here-string (@a, @'), a Unicode quote or dash, a NEL and a lone CR are PowerShell's too.
  if (/[`\\({‘-„\u0085\u2013-\u2015]|<#|@[\w'"]|\r(?!\n)/.test(source)) {
    shells.push('powershell')
  }

  if (/\^|\bcmd\b|%\w+%|!\w+!/i.test(source)) {
    shells.push('cmd')
  }

  // Whether the line runs code held in a variable (eval "$c", iex $c, $c, sudo $c): then every string it holds is read as a command
  // line too (evaluated), as the variable may hold any of them however it was set (printf -v c '...', read c <<< '...').
  let evaluates = false
  const strings = new Set<string>()

  for (const [shell, isAnsi] of shells.flatMap((shell): [Shell, boolean][] => (shell === 'bash' && source.includes("$'") ? [[shell, true], [shell, false]] : [[shell, false]]))) {
    state.isAnsi = isAnsi
    spend(state, source.length + 1)

    // PowerShell takes the Unicode quotes U+2018-201B as ' and U+201C-201E as ", the dashes U+2013-2015 as -, and a lone CR as a
    // line end.
    const text =
      shell === 'powershell'
        ? withoutBlocks(source).replace(/[‘-‛]/g, "'").replace(/[“-„]/g, '"').replace(/[\u2013-\u2015]/g, '-').replace(/\r(?!\n)/g, '\n')
        : source
    const visible = cut(text, shell, state, nested)
    let isQuoted = false
    const substituted = substitute(
      visible,
      shell === 'bash',
      body => {
        isQuoted ||= /['"]/.test(body)
        nested(body)
      },
      state,
    )
    // substitute does not read quotes, so where a body holds one, what it took for a substitution may be none or end elsewhere
    // ($(echo ')'; prog; echo ')'), echo '$('; prog; echo ')'): the text is read with them left in place too, so no command is hidden.
    const commands = [...lex(substituted, shell, state), ...(isQuoted ? lex(visible.replaceAll('$(', ' ('), shell, state) : [])]
    let feeds = false

    for (let i = commands.length - 1; i >= 0; i--) {
      const { raw = [], words = [], dynamic = [], isPiped = false } = commands[i] ?? {}
      const next = commands[i + 1]?.words ?? []
      // A { ends a command: what is piped to coproc JOB { source /dev/stdin; } or time { bash; } reaches the one after it.
      const body = next.length > 0 && leads(next) ? (commands[i + 2]?.words ?? []) : []

      // Piped to a shell, straight or through other commands (echo "prog ..." | tee log | bash).
      feeds =
        isPiped &&
        ([next, body].some(list => list.some(word => READER.test(word)) || sources(list)) || ((feeds || state.isReader) && next.length > 0))

      let from = 0

      while (from < raw.length && LEAD.test(raw[from] ?? '')) {
        // A bare redirection takes the next word as its target.
        from += /^\d*[<>]+[&|]?$/.test(raw[from] ?? '') ? 2 : 1
      }

      // Redirections (2>&1, >file, > file) are not arguments of the program.
      const isKept = (at: number) => !/^\d*[<>]/.test(raw[at] ?? '') && !(at > from && /^\d*[<>]+[&|]?$/.test(raw[at - 1] ?? ''))
      const kept = words.slice(from).filter((_, at) => isKept(from + at))
      const assigned = ASSIGNED.exec(kept[0] ?? '')

      if (assigned !== null) {
        kept[0] = assigned[1] ?? ''
      }

      // xargs or parallel among a wrapper's words, itself or in a script it runs: what it runs gets words from the input.
      // Quotes and backslashes go first, as the script's own shell drops them (sh -c 'x""args "$@"').
      // shortcut: any word counts, so a harmless one (find -name xargs) marks the call too; narrow it if that bites.
      const isFed = WRAPPER_NAME.test(kept[0] ?? '') && kept.some(word => FEEDER.test(word.replace(/\$?["']|\\/g, '')))
      const fedBy = isFed ? replacedBy(kept).replaced : []

      // source or . reads a here-string as its script too (source /dev/stdin <<< "..."), so its words are read as a wrapper's are;
      // so does any call with one in a command that defines a reader (f() { source /dev/stdin; }; f <<< "...").
      // So does PowerShell code made from a string ([scriptblock]::Create('...')).
      const readsAll = sources(words) || (state.isReader && raw.some(word => /^\d*<<</.test(word))) || words.some(word => EVALUATES.test(word))

      if (runsAnother(kept) || readsAll) {
        // A quoted argument of a wrapper is a command line of its own, an option's attached one (su --command="...") and a
        // here-string (bash <<< "...") too.
        // Every word for source: its here-string may stand before it (<<< "..." source /dev/stdin).
        for (let j = readsAll ? 0 : from + 1; j < words.length; j++) {
          // env -S takes \_ as a blank.
          for (const word of new Set([words[j] ?? '', (words[j] ?? '').replaceAll('\\_', ' ')])) {
            if (!/\s/.test(word)) {
              continue
            }

            nested(word.replace(/^(--?[\w-]+=|<<<)/, ''), isFed, fedBy)

            // A short option's attached script (env -vS'...', su -c'...', script -qefc'...'): what follows the letters where a quote
            // starts it as written, and otherwise what follows each of the first 4 letters and of the first 4 S or c letters.
            const letters = /^-[A-Za-z]+/.exec(word)?.[0].length ?? 0
            const quoted = /^-[A-Za-z]+(?=['"$])/.exec(raw[j] ?? '')?.[0].length ?? 0
            let scripts = 0

            for (let at = 2; at <= letters; at++) {
              const isScript = /[Sc]/.test(word[at - 1] ?? '') && ++scripts <= 4

              if (at <= 4 || isScript || at === quoted) {
                nested(word.slice(at), isFed, fedBy)
              }
            }
          }
        }

        // A PowerShell it runs with -EncodedCommand runs the decoded script (pwsh -enc ..., Start-Process pwsh -ArgumentList '-enc','...').
        const shellAt = kept.findIndex(word => POWERSHELL.test(word))
        const tokens = shellAt < 0 ? [] : kept.slice(shellAt + 1).flatMap(word => word.split(/[\s,]+/)).filter(Boolean)

        tokens.forEach((word, i) => {
          const flag = encodedFlag(word)

          if (flag !== undefined) {
            const value = flag.value ?? tokens[i + 1] ?? ''
            const after = flag.value === undefined ? i + 2 : i + 1
            let end = after

            while (end < tokens.length && /^[A-Za-z0-9+/=]+$/.test(tokens[end] ?? '')) {
              end++
            }

            nested(encodedScript(value, state), isFed, fedBy)

            // PowerShell drops whitespace inside a base64 value (-enc "dABl AHIA..."), which the split above cut apart.
            if (end > after) {
              nested(encodedScript([value, ...tokens.slice(after, end)].join(''), state), isFed, fedBy)
            }
          }
        })
      }

      if (feeds) {
        for (const word of kept.filter(one => /\s/.test(one))) {
          nested(word)
        }

        nested(kept.slice(1).join(' '))
      }

      // Kept as written: DYNAMIC where each unread word stood (one in the program's own place is not an argument), NULs left in.
      const marks = new Set(dynamic)
      const placed: string[] = []

      for (let at = from, taken = 0; at <= words.length; at++) {
        if (at > from && marks.has(at)) {
          placed.push(DYNAMIC)
        }

        if (at < words.length && isKept(at)) {
          placed.push(kept[taken++] ?? '')
        }
      }

      // An interpreter, first or after a wrapper, gets the code it reads on stdin as words at its end: each heredoc body and
      // here-string, and the arguments of the command piped into it with that command's own (cat <<EOF | ruby). Only when it
      // reads its code there: a `-`, or no word but flags (node task.mjs <<EOF reads data).
      const readerAt = CODE_READER.test(kept[0] ?? '') ? 0 : WRAPPER_NAME.test(kept[0] ?? '') ? kept.findIndex(word => CODE_READER.test(word)) : -1
      const readerArgs = readerAt < 0 ? [] : kept.slice(readerAt + 1)

      // /dev/stdin and fd 0 name stdin as the script (python /dev/stdin <<EOF).
      if (readerAt >= 0 && (readerArgs.some(word => /^(-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/.test(word)) || readerArgs.every(word => word.startsWith('-')))) {
        const before = commands[i - 1]
        const fed = [...stdinOf(commands[i]), ...(before?.isPiped ? [before.words.slice(1).join(' '), ...stdinOf(before)] : [])].filter(Boolean)

        spend(state, fed.join('').length)
        placed.push(...fed)
      }

      if (isFed) {
        placed.push(DYNAMIC)

        // A second reading where a word holding a string xargs or parallel replace is the input's, the program's name too
        // (xargs -IX X apply); the first, as written, still names the program for a guard that reads it. The strings come from
        // a script a wrapper runs too (sh -c 'xargs -Iplan "$@"' sh terraform plan), whose words are then all after its program.
        const direct = placed.some(word => FEEDER_NAME.test(word))
        const { replaced, program } = replacedBy(placed)

        spend(state, placed.length * Math.min(replaced.length, MOST_REPLACED))

        if (replaced.length > 0) {
          add(marked(placed, replaced, direct ? program : 1))
        }
      }

      add(placed)

      // A program the shell names: a word starting with a variable first, which LEAD passes over as PowerShell's `$out =` ($NPM install x), or a
      // substitution in the program's place ($(echo npm) install x). Kept for namedByShell, marked by a DYNAMIC first.
      // PowerShell's ( ) there is left out: (terraform plan) runs what is inside it.
      // shortcut: FOO=$(x) npm reads as a substitution in the program's place too; it errs toward a shell-named program.
      const isNamed = raw.slice(0, from).some((word, i) => word.startsWith('$') && !/^[-+*/%]?=/.test(raw[i + 1] ?? ''))

      if (isNamed || (shell !== 'powershell' && marks.has(from))) {
        add([DYNAMIC, ...placed])
      }

      // bash splits an unquoted expansion's value on blanks, and any value may hold one (${IFS[0]}, ${PS4:1}): a word with one
      // glued between other text (terraform${X}destroy) is read split there too.
      if (shell === 'bash' && placed.some(word => GLUED.test(word))) {
        add(placed.flatMap(word => (GLUED.test(word) ? word.split(EXPANSION).filter(Boolean) : [word])))
      }

      const isVariable = (word: string) => /\$[\w{@*]/.test(word)

      evaluates ||=
        isNamed ||
        isVariable(kept[0] ?? '') ||
        kept.some((word, k) => /^(eval|iex|invoke-expression)$/i.test(word) && kept.slice(k + 1).some(isVariable)) ||
        (WRAPPER_NAME.test(kept[0] ?? '') && kept.slice(1).some(isVariable))

      for (const word of words) {
        if (/\s/.test(word) || ASSIGNMENT.test(word)) {
          strings.add(word.replace(ASSIGNMENT, '').replace(/^<<</, ''))
        }
      }
    }
  }

  if (evaluates && !state.isEvaluated) {
    state.isEvaluated = true

    // IFS set in the line splits the value too (IFS=_; c=prog_x; $c).
    const ifs = [...source.matchAll(/(?<![\w$])IFS=('[^']*'|"[^"]*"|[^\s;&|'"]*)/g)].map(([, value = '']) => unquoted(value)).join('').replace(/\s/g, '')
    const splits = ifs === '' ? undefined : new RegExp(`[${ifs.replace(/[\]\\^-]/g, '\\$&')}]`, 'g')

    for (const one of strings) {
      nested(one)

      if (splits !== undefined) {
        nested(one.replace(splits, ' '))
      }
    }

    // PowerShell's 'a ' + 'b' is one string.
    const joined = source.replace(/['"][ \t]*\+[ \t]*['"]/g, '')

    if (joined !== source) {
      nested(joined)
    }

    state.isEvaluated = false
  }

  state.seen.set(key, found)

  return found
}

// A guard asks about one line many times, once for each program it knows.
let last: { source: string; commands?: string[][]; why?: string } | undefined

const commandsOf = (source: string): string[][] => {
  if (last?.source !== source) {
    try {
      if (source.length > MOST) {
        throw new Unreadable('the command is longer than 64 KB')
      }

      if (/[\0\uFDD0-\uFDD2\uFDD5]/.test(source)) {
        throw new Unreadable('the command holds a character no command line uses')
      }

      last = { source, commands: read(source, 0, { left: WORK, seen: new Map(), isAnsi: false, isReader: definesReader(source), bodies: [], isNamed: false, isEvaluated: false }) }
    } catch (error) {
      last = { source, why: error instanceof Unreadable ? error.message : 'the command could not be read' }
    }
  }

  if (last.commands === undefined) {
    throw new Unreadable(last.why)
  }

  return last.commands
}

/** Why `source` cannot be read (too long, nested too deeply, too complex), or undefined. A guard must deny a line that has a reason. */
export const unreadable = (source: string): string | undefined => {
  try {
    commandsOf(source)

    return undefined
  } catch (error) {
    return (error as Error).message
  }
}

// shortcut: a variable, alias or function is followed only where the line itself sets it to written text (withNamesSet), or,
// for a line that runs a variable as code (eval "$c", iex $c, $c), by reading every string the line holds; one from the
// environment or a profile is not ($FLAG stays a word, @args and $args are DYNAMIC), and a heredoc body
// is read only for its substitutions, unless a shell on its opening line or piped to after its end reads it all; a body saved to
// a file and run later is not followed, nor is input a shell reads from a file or a program (cat x | bash, source <(x)), and
// what xargs or parallel add is only marked DYNAMIC, not read; it errs toward finding a call, so `echo '$(prog …)'`,
// `bash -c echo prog …` and a quoted argument of any wrapper count as calls. Upgrade to a real shell parser if any of these bites.
/**
 * The argument list of every call to `binary` in `source`, wrappers, subshells and substitutions included. A list that ends with
 * DYNAMIC has arguments the shell fills in; with `inPlace`, DYNAMIC stands where each one does and a word that is partly one keeps
 * a NUL. Throws Unreadable for a line it cannot read: deny it.
 */
// What invocations reads of each call, worked out once per call rather than once per program a guard asks about: on a 64 KB
// line of thousands of words, the latter is the bulk of a guard's time.
type Facts = {
  names: string[]
  isContainer: boolean
  isRunner: boolean
  distinct: Map<string, number[]>
  // The first word the shell fills in, and Start-Process's first -ArgumentList: -1 if none.
  unreadAt: number
  listAt: number
  // Words read past each question's first place, and their sum over every question asked of the call.
  read: Map<string, number>
  extra: number
}
const callFacts = new WeakMap<string[], Facts>()
// Words a call's places past the first may hand on, summed over every program a guard asks about (dozens), as a multiple of the
// call's length: past it the rest are not read. Each place hands on the words after it, so a budget of places would not bound the work.
const MOST_REREADS = 2
const factsOf = (placed: string[]) => {
  let facts = callFacts.get(placed)

  if (facts === undefined) {
    // zsh's =prog is prog's path.
    const names = placed.map(word => word.replaceAll('\0', '').replace(/^=(?=[\w./\\])/, ''))
    // Each name after the first, with every place it stands: a program is looked for once per name, in the order they stand.
    const distinct = new Map<string, number[]>()

    names.forEach((name, i) => i > 0 && (distinct.has(name) ? distinct.get(name)?.push(i) : distinct.set(name, [i])))
    facts = {
      names,
      isContainer: CONTAINER.test(names[0] ?? ''),
      isRunner: runsAnother(names),
      distinct,
      unreadAt: placed.findIndex(word => word.includes('\0')),
      listAt: /^(start-process|saps|start)(\.exe)?$/i.test(names[0] ?? '') ? names.findIndex((name, i) => i > 0 && /^-a\w*(:|$)/i.test(name)) : -1,
      read: new Map(),
      extra: 0,
    }
    callFacts.set(placed, facts)
  }

  return facts
}

export const invocations = (source: string, binary: RegExp, inPlace = false): string[][] => {
  const found: string[][] = []

  // A g or y pattern's test moves its lastIndex, so the same name would match one time and not the next.
  if (binary.global || binary.sticky) {
    binary = new RegExp(binary.source, binary.flags.replace(/[gy]/g, ''))
  }

  for (const placed of commandsOf(source)) {
    // namedByShell's: a DYNAMIC never stands first in a call read here.
    if (placed[0] === DYNAMIC) {
      continue
    }

    const facts = factsOf(placed)
    const { names, isContainer, isRunner, distinct, unreadAt } = facts
    // The program a wrapper runs, and the wrapper's own call when it is the binary asked for (uv add x, poetry add x).
    // A container's image may carry a tag or digest (hashicorp/terraform:1.9). Every place the program is named is read, as the
    // first can be an option's value (kubectl --context terraform exec p -- terraform destroy, ssh -l terraform plan terraform destroy).
    const runAts = isRunner
      ? [...distinct].filter(([name]) => binary.test(name) || (isContainer && binary.test(name.replace(/[:@][\w.:-]*$/, '')))).flatMap(([, at]) => at)
      : []

    // The same question asked again (the same line in a later call of the tool) counts once, so the answer does not change.
    const asked = `${inPlace}/${binary.flags}/${binary.source}`
    const words = runAts.slice(1).reduce((sum, at) => sum + names.length - at, 0)
    const extra = facts.extra - (facts.read.get(asked) ?? 0) + words
    const isTooMany = extra > MOST_REREADS * names.length + 64

    // Past that, the first place is read and a call whose words are all the shell's stands for the rest: denied unread, so the
    // work stays linear.
    if (isTooMany) {
      found.push([DYNAMIC])
    } else if (words > 0) {
      facts.extra = extra
      facts.read.set(asked, words)
    }

    const ats = new Set([binary.test(names[0] ?? '') ? 0 : -1, ...(isTooMany ? runAts.slice(0, 1) : runAts)])

    for (const at of ats) {
      if (at < 0) {
        continue
      }

      // Start-Process's -ArgumentList may stand before the program (Start-Process -ArgumentList 'destroy' -FilePath terraform).
      // Its value next or after a colon (-ArgumentList:'destroy').
      const listAt = facts.listAt < at ? facts.listAt : -1
      const listWord = (inPlace ? placed : names)[listAt] ?? ''
      const listed = listAt < 0 ? [] : [listWord.includes(':') ? listWord.slice(listWord.indexOf(':') + 1) : ((inPlace ? placed : names)[listAt + 1] ?? '')]
      const rest = [...(inPlace ? placed.slice(at + 1) : names.slice(at + 1).filter((_, i) => placed[at + 1 + i] !== DYNAMIC)), ...listed]
      const args = at > 0 ? rest.flatMap(word => word.split(/[\s,]+/)).filter(Boolean) : rest
      // A container's own options (docker run -v $(pwd):/w img prog) add no words to the program.
      const isAfterUnread = !isContainer && unreadAt >= 0 && (!inPlace || unreadAt < at)

      found.push(isAfterUnread ? [...args, DYNAMIC] : args)
    }
  }

  return found
}

/** The argument list of every call whose program is a variable or a substitution, first or after a wrapper. Throws Unreadable. */
export const namedByShell = (source: string): string[][] => {
  // Any variable in the word counts, glued to other text too ($TF.exe, $T$F, TF_CLI_ARGS$A).
  const isFilled = (word: string) => word.includes('\0') || /\$[\w{]/.test(word)

  return commandsOf(source).flatMap(placed => {
    const at =
      isFilled(placed[0] ?? '')
        ? 0
        : WRAPPER_NAME.test((placed[0] ?? '').replaceAll('\0', ''))
          ? placed.findIndex((word, i) => i > 0 && isFilled(word))
          : -1

    // A wrapper's arguments may be a command line in one word (bash -c "$X install"): split, as invocations does.
    return at < 0 ? [] : [at > 0 ? placed.slice(at + 1).flatMap(word => word.split(/[\s,]+/)).filter(Boolean) : placed.slice(1)]
  })
}
