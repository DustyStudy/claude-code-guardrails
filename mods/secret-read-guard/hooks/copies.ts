// x=$GITHUB_TOKEN; echo $x, read x <<< $GITHUB_TOKEN, $x = $env:GITHUB_TOKEN; $x: a variable given a credential is read as that credential
// from there on, until a plain statement gives it another value.
// shortcut: the text is read in order, not run: a value that comes back through a file, a loop's input or a program that is no text
// filter, and one a script file is handed are not followed; add the form if one is seen.

// Past this depth of quotes and brackets the rest of the text is read as one piece, and a value counts as a copy.
const MAX_DEPTH = 20

// Where the quote, bracket or brace opened at `at` ends: past its close, or at the text's end.
const closeOf = (text: string, at: number, isPowerShell: boolean, depth = 0): number => {
  const open = text[at] ?? ''

  if (open === "'" || open === '`') {
    const end = text.indexOf(open, at + 1)

    return end < 0 ? text.length : end + 1
  }
  if (depth > MAX_DEPTH) {
    return text.length
  }

  const close = open === '"' ? '"' : open === '(' ? ')' : '}'
  const escape = isPowerShell ? '`' : '\\'

  for (let i = at + 1; i < text.length; ) {
    const char = text[i] ?? ''

    if (char === close) {
      return i + 1
    }
    if (char === escape) {
      i += 2
    } else if (open === '"' ? char === '$' && text[i + 1] === '(' : /["'({`]/.test(char)) {
      i = closeOf(text, open === '"' ? i + 1 : i, isPowerShell, depth + 1)
    } else {
      i++
    }
  }

  return text.length
}

// The text with what stands in quotes, brackets and braces blanked, each character in its place.
const outsideOf = (text: string, isPowerShell: boolean) => {
  let shown = ''

  for (let i = 0; i < text.length; ) {
    const char = text[i] ?? ''
    const end = char === (isPowerShell ? '`' : '\\') ? i + 2 : /["'({`]/.test(char) ? closeOf(text, i, isPowerShell) : i

    shown += end === i ? char : '_'.repeat(Math.min(end, text.length) - i)
    i = Math.max(end, i + 1)
  }

  return shown
}
const splitAt = (text: string, separator: RegExp, isPowerShell: boolean) => {
  const pieces: string[] = []
  let from = 0

  for (const { index, 0: found } of outsideOf(text, isPowerShell).matchAll(separator)) {
    pieces.push(text.slice(from, index))
    from = index + found.length
  }

  return [...pieces, text.slice(from)]
}

// The end of the shell word at `at` ($(...), quotes and an array's brackets whole), and of the statement or list there.
const wordEnd = (text: string, at: number, stops: RegExp) => {
  let i = at

  while (i < text.length && !stops.test(text[i] ?? '')) {
    const char = text[i] ?? ''

    i = char === '\\' ? i + 2 : /["'(`]/.test(char) ? closeOf(text, i, false) : i + 1
  }

  return Math.min(i, text.length)
}
const WORD_STOPS = /[\s;&|<>)]/
const LIST_STOPS = /[\n;&|)]/
// The end of a PowerShell statement: one that ends in an operator goes on with the next line.
const statementEnd = (text: string, at: number) => {
  let last = '='

  for (let i = at; i < text.length; ) {
    const char = text[i] ?? ''
    const goesOn = /[|,+=(]/.test(last) || (char === '\n' && /^\s*(?:else|catch|finally)/i.test(text.slice(i, i + 40)))

    if (/[;)}]/.test(char) || (char === '\n' && !goesOn) || (/[&|]/.test(char) && text[i + 1] === char) || (char === '#' && !goesOn && /\s/.test(text[i - 1] ?? ''))) {
      return i
    }
    if (char === '#' && /\s/.test(text[i - 1] ?? '')) {
      i = text.indexOf('\n', i) < 0 ? text.length : text.indexOf('\n', i)
    } else {
      last = /\s/.test(char) ? last : char
      i = char === '`' ? i + 2 : /["'({]/.test(char) ? closeOf(text, i, true) : i + 1
    }
  }

  return text.length
}

// The statements that surely run, once, in the shell itself: start and end of each, up to the first keyword, function, here-document or
// escape, and where that stands. One after && or ||, in a pipe or in the background is none.
const SHELL_KEYWORD =
  /(?:if|for|while|until|case|select|function|readonly|declare|typeset|local|trap|alias|eval|source|shopt|enable|exec|coproc|time|exit|return|\.|!|\[\[)(?![\w./-])|[{(]|[\w-]+[ \t]*\(/y
const PS_KEYWORD = /(?:trap|function|filter|foreach|for|while|do|return|exit|break|continue|throw)(?![\w-])|\.\s/iy
const surelyRun = (text: string, isPowerShell: boolean) => {
  const ends = new Map<number, number>()
  const keyword = isPowerShell ? PS_KEYWORD : SHELL_KEYWORD

  // A read-only or typed PowerShell variable may refuse the new value.
  if (isPowerShell && /-opt|\]\s*\$|[‘-„]|--%/i.test(text)) {
    return { ends, stop: -1 }
  }

  let isSure = true
  let start = -1
  let i = 0

  while (i <= text.length) {
    const char = text[i] ?? '\n'
    const next = text[i + 1]

    if (start < 0 && /[ \t\r]/.test(char)) {
      i++
      continue
    }

    const isDouble = (char === '&' || char === '|') && next === char
    const isRedirect = char === '&' && !isDouble && (/[<>]/.test(text[i - 1] ?? '') || next === '>' || (isPowerShell && start < 0))
    const goesOn = isPowerShell && char === '\n' && /[|,+=(][ \t\r]*$/.test(text.slice(Math.max(0, i - 20), i))

    if ((/[;\n|]/.test(char) || (char === '&' && !isRedirect)) && !goesOn) {
      if (start >= 0) {
        if (isSure && (isDouble || /[;\n]/.test(char))) {
          ends.set(start, start + text.slice(start, i).trimEnd().length)
        }
        isSure = /[;\n&]/.test(char) && !isDouble
      } else if (char !== '\n') {
        isSure = char === ';'
      }
      start = -1
      i += isDouble ? 2 : 1
      continue
    }

    if (char === '#' && (start < 0 || /\s/.test(text[i - 1] ?? ''))) {
      if (isPowerShell && text[i - 1] === '<') {
        return { ends, stop: -1 }
      }
      const line = text.indexOf('\n', i)

      i = line < 0 ? text.length : line
      continue
    }

    if (start < 0) {
      keyword.lastIndex = i
      if (keyword.test(text)) {
        return { ends, stop: isSure ? i : -1 }
      }
      start = i
    }

    if (
      char === '`' ||
      (isPowerShell ? (char === '@' && /["']/.test(next ?? '')) || (char === '<' && next === '#') : char === '\\' || (char === '<' && next === '<' && text[i + 2] !== '<') || (char === '{' && /\s/.test(text[i - 1] ?? ' ')))
    ) {
      return { ends, stop: -1 }
    }
    // The three < of a here-string are read as one.
    i = !isPowerShell && char === '<' && next === '<' ? i + 3 : /["'(]/.test(char) || (char === '{' && (isPowerShell || text[i - 1] === '$')) ? closeOf(text, i, isPowerShell) : i + 1
  }

  return { ends, stop: -1 }
}

// A value that surely takes the old one's place: written out, from other variables, or a command's output. $((1/0)), ${x?} and [int]"a"
// can fail and leave it.
const NEW_VALUE = /^(?:(?:[\w./:,@%+-]|\$\w)*|'[^']*'|"(?:[^"$\x60\\]|\$\w)*"|\$\([^()\x60]*\)|"\$\([^()\x60"]*\)")$/
const NEW_PS_VALUE = /^(?:\$null|\$true|\$false|-?\d+|'[^']*'|"[^"$\x60]*"|get-date|get-location|@\(\))$/i
// One that holds no credential, whatever its name says: written out, or a hash, a date, a count or resource names.
const NO_SECRET =
  /^(?:[^$\x60]*|"?\$\([ \t]*(?:(?:sha\d*sum|md5sum|shasum|cksum|date|wc|uuidgen|hostname|basename|dirname|seq|mktemp|git[ \t]+(?:rev-parse|describe|log|hash-object))(?![\w-])[^()\x60;&\n<]*|kubectl[ \t][^()\x60;&\n<|]*[ \t]-o[ \t=]?name[ \t]*)\)"?)$/

// Programs that print what they are handed or fed, changed or not. A count of it is not the credential.
const TEXT_FILTER = /^\s*(?:\w+=\S*\s+)*(?:(?:command|builtin|env)\s+)?(?:echo|printf|print|cat|tac|tr|rev|base64|basenc|base32|sed|cut|head|tail|tee|fold|xxd|od|hexdump|sort|uniq|nl|[gmn]?awk|e?grep|paste|column|printenv|xargs(?=\s*$|\s+echo\s))(?![\w-])(?!.*\s-[a-z]*[cq][a-z]*(?:\s|$))/i
const PS_WRITER = /^(?:[\w.]+\\)?(?:write-output|write|echo|out-string|join-string|gc|get-content|cat|type|gi|get-item|gci|get-childitem|ls|dir)$/i
const PS_FILTER = /^\s*(?:[\w.]+\\)?(?:write-output|write|echo|out-string|join-string|%|foreach-object|foreach|select-object|select|sort-object|sort|where-object|where|\?|tee-object|tee|get-unique|format-\w+|f[tlw]|convertto-(?:json|csv))(?![\w-])/i
// A call that only tests, measures or hashes what it is handed.
const PS_TEST = /^(?:contains|startswith|endswith|indexof|lastindexof|equals|compareto|gettype|gethashcode|is\w+|hashdata|computehash|tryparse)$/i
// A string's own methods; another method of an ordinary variable ($client.GetAsync($url)) uses what it is handed.
const PS_TEXT_METHOD = /^(?:replace|insert|append\w*|concat|format|join|trim\w*|pad\w*|tostring|getstring|getbytes|add|split|substring)$/i
const PS_COMPARES = /(?:^|[\s)\]])-(?:[ic]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin)|is|isnot|and|or|xor|not)(?![\w-])|^\s*(?:!|\[bool\])|-as\s*\[bool\]/i
// gci env: lists every variable; its names alone are none.
const LISTS_ENV = /(?<![$\w{])env:[\\/]?\*?(?=["'\s)|;]|$)/i
const ONLY_NAMES = /^\}?\.(?:name|keys?|count|length)(?!\w)|^\)*\s*\|\s*(?:measure|(?:select|sort|%|foreach)(?:-object)?\s(?![^|;\n]{0,80}value)[^|;\n]{0,60}\bname\b)/i
const HELD = '$env:GITHUB_TOKEN'

const SCOPE = '(?:(?<S>script|global|local|private|variable|env):)?'
const scoped = (letter: string) => SCOPE.replace('<S>', `<${letter}>`)
// What gives a variable a value, uses one, or hands one on by name. Every run is bounded or starts only where one can.
const POWERSHELL_EVENTS = [
  String.raw`\$(?:\{${scoped('braced')}(?<inBraces>\w+)\}|${scoped('scope')}(?<psSet>\w+))[ \t]*(?:\?\?|[-+*/%])?=(?!=)`,
  String.raw`(?<![\w-])foreach[ \t]*\([ \t]*\$(?<psEach>\w+)[ \t]+in[ \t]+`,
  String.raw`(?<![\w-])(?<setter>(?:set|new)-(?:variable|item|content)|[sn]v|si|ni|sc)[ \t]+(?=[^\n;|]{0,200}\$)`,
  String.raw`setenvironmentvariable["']?\([ \t]*["']?(?<envSet>\w+)["']?[ \t]*,`,
  // $h.t = value, $h['t'] = value, $h.a.t = value and $h.Add('t', value).
  String.raw`\$(?<owner>\w+)(?:\.(?<member>\w+)|\[["']?(?<entry>[\w-]+)["']?\])(?:\.\w+|\[["']?[\w-]+["']?\]){0,4}[ \t]*=(?!=)`,
  String.raw`\$(?<piped>\w+)[ \t]*\|[ \t]*add-member(?![\w-])`,
  String.raw`\$(?<adder>\w+)\.add\([ \t]*["']?(?<added>[\w-]+)["']?[ \t]*,`,
  String.raw`(?<![\w-])(?:(?:get-variable|gv)[ \t]+(?:-name[ \t]+)?|(?:gc|get-content|gi|get-item|cat|type)[ \t]+["']?variable:[\\/]?)["']?(?<got>\w+)["']?(?:[ \t]+-\w+){0,4}`,
]
const SHELL_EVENTS = [
  String.raw`(?<![^\s;&|()"'\x60])(?<set>\w+)(?<index>\[[^\]\n]{0,80}\])?\+?=(?!=)`,
  String.raw`(?<![\w-])(?<read>read|mapfile|readarray)(?<names>(?:[ \t]+(?:"[^"\n]{0,40}"|'[^'\n]{0,40}'|\$'[^'\n]{0,9}'|[\w.-]+)){0,14})[ \t]*<<<[ \t]*`,
  String.raw`(?<![\w-])for[ \t]+(?<each>\w+)[ \t]+in[ \t]+`,
  String.raw`(?<![\w-])(?<done>done)[ \t]*<<<[ \t]*`,
  String.raw`\\\$\{?\$\{?(?<evalled>\w+)`,
  String.raw`(?<![\w-])printf[ \t]+-v[ \t]*["']?(?<printed>\w+)`,
  String.raw`(?<![\w-])unset(?:[ \t]+-v)?(?<unset>(?:[ \t]+\w+){1,20})`,
  // printenv x, declare -p "x" and declare -x -p x.
  String.raw`(?<![\w-])(?:printenv|(?:declare|typeset|local|export|readonly)(?:[ \t]+-\w{1,9}){0,3}[ \t]+-(?=\w{0,8}p)\w{1,9})(?<shown>(?:[ \t]+["']?[\w-]+["']?){1,8})`,
  String.raw`(?<codeEnv>(?:(?<![$\w])(?:\w+\.)?env(?:iron)?b?(?:\.(?:get|fetch))?|getenv|\$ENV|\$_(?:ENV|SERVER))\s*[.[({]\s*b?\\?["']?)(?<inCode>\w+)`,
  String.raw`\$\{!(?<named>\w+)`,
  String.raw`\$(?<brace>\{?)${scoped('from')}(?<used>\w+)`,
]
const EVENTS = new RegExp(SHELL_EVENTS.join('|'), 'gi')
const ALL_EVENTS = new RegExp([...POWERSHELL_EVENTS, ...SHELL_EVENTS].join('|'), 'gi')
// while read -r x; do echo $x; done <<< $GITHUB_TOKEN: the names a loop reads.
const LOOP_READS = /(?:while|until)[ \t]+(?:IFS=\S{0,20}[ \t]+)?read((?:[ \t]+[\w-]+){0,12})/g
const USES = new RegExp(String.raw`\$(\{?)${SCOPE.replace('?<S>', '')}(\w+)`, 'gi')
// A loop, a function and a trap run their text again, or later: a name given a credential after it is held in it from the start.
const RUNS_AGAIN = /(?:^|[;&|\n({"'\x60]|(?<![\w-])(?:do|then|else))[ \t]*(?:(?:for|while|until|select|function|trap|alias)(?![\w=-])|foreach[ \t]*\(|\w+[ \t]*\(\))|foreach-object|%[ \t]*\{/i

// @{ a = 1; b = $x }, [pscustomobject]@{ ... } and [ordered]@{ ... }: the text between its braces.
const tableOf = (value: string) => {
  const [opener = ''] = /^(?:\[(?:pscustomobject|psobject|ordered|hashtable)\]\s*|new-object\s{1,9}(?:-t\w*\s{1,9})?["']?(?:(?:system\.)?management\.automation\.)?ps(?:custom)?object["']?\s{1,9}(?:-p\w*\s{1,9})?)?@\{/i.exec(value) ?? []

  return opener === '' || closeOf(value, opener.length - 1, true) < value.length ? undefined : value.slice(opener.length, -1)
}
// What of a table prints its values, beside the entry's own name: $h.Values, $h.GetEnumerator(), $h[$k].
const WHOLE_TABLE = /^\}?(?!\.\w|\[)|^\}?(?:\.(?:get_\w+|values|getenumerator|tostring|clone|psobject|item)(?!\w)|\[["']?[^\w"'-])/i

// Arguments: f() { echo "$1"; }; f "$GITHUB_TOKEN", set -- "$GITHUB_TOKEN"; echo "$1", and PowerShell's function f($t) { $t }; f $env:TOKEN.
// A call that hands a function a credential is written as the function's body, with what it was handed in the place of its parameters.
// A name may hold . : + and @ in bash, and script: before it in PowerShell. Its parameters' brackets and body are found by balance.
const DEFINES = /(?:^|[;&|\n({]|(?<![\w-])(?:then|do|else))[ \t]*(?:(?:function|filter)[ \t]+(?:(?:script|global|local|private):)?([\w.:+@-]{1,64})|([\w.:+@-]{1,64})[ \t]*\([ \t]*\))/gi
const CALLED = /(?<![\w$./"'+@:-])[\w.:+@-]{1,64}(?=[\s;&|)(<]|$)/g
const MOST_ARGUMENTS = 100
// Past these the command is read as one that prints it.
const MOST_WRITTEN = 64
const MOST_BODIES = 20_000
const UNFOLLOWED = 'echo $GITHUB_TOKEN'
const argumentsAt = (text: string, at: number) => {
  const words: string[] = []
  let i = at

  while (i < text.length && words.length < MOST_ARGUMENTS) {
    while (/[ \t]/.test(text[i] ?? '')) {
      i++
    }

    const end = wordEnd(text, i, WORD_STOPS)

    if (end === i) {
      break
    }
    words.push(text.slice(i, end))
    i = end
  }

  return { words, end: i }
}
// "for a; do" walks the arguments, and eval "echo \$1" reads one.
const spelledArguments = (body: string) => {
  const read = body.replace(/(?<![\w-])for[ \t]+(\w+)[ \t]*(?=;|\n|do(?!\w))/g, 'for $1 in "$@"')

  return /(?<![\w-])eval(?![\w-])/.test(read) ? read.replace(/\\\$(?=[1-9@*{])/g, '$') : read
}
// What the shell calls its arguments, how many shifts have run, and whether their places are no longer known: each may then be the
// credential.
type Arguments = { words: readonly string[]; held: string; shifts: number; isLoose: boolean }
// Whether the command at a place surely runs, once: a statement of its own, in no group, condition or loop, and not after && or ||.
const surelyAt = (text: string) => {
  const bare = outsideOf(text, false)
  const depths = new Int32Array(text.length + 1)
  let depth = 0
  let from = 0

  for (const { 0: { length }, 1: opens, index } of bare.matchAll(/(?<![\w-])(?:(if|for|while|until|case|select)|fi|done|esac)(?![\w-])/g)) {
    depths.fill(depth, from, index)
    depth = Math.max(0, depth + (opens === undefined ? -1 : 1))
    from = index + length
  }
  depths.fill(depth, from)

  // A here-document's lines are no statements. One in a pipe or in the background runs in a shell of its own.
  const document = text.search(/(?<!<)<<(?!<)/)

  return (at: number, end: number) =>
    (document < 0 || at < document) &&
    depths[at] === 0 &&
    bare[at] === text[at] &&
    /(?:^|[;\n])[ \t]*$/.test(`${at > 60 ? 'x' : ''}${bare.slice(Math.max(0, at - 60), at)}`) &&
    /^[^;\n|&]{0,200}(?:$|[;\n]|&&|\|\|)/.test(text.slice(end, end + 202))
}
type Surely = ReturnType<typeof surelyAt>
const AT_COMMAND = /(?:^|[;&|\n({!]|(?<![\w-])(?:then|do|else))[ \t]*$/
const LOOPS = /(?<![\w-])(?:for|while|until|select)(?![\w-])/
// $1, ${10}, ${1:-x}, ${!#}, $@ and $* outside '...', after the shifts that stand before them. After one that may not have run, and in a
// loop that shifts, each place may hold the credential.
const filledIn = (body: string, given: Arguments, isSure?: Surely): string => {
  const isShift = (at: number) => isSure !== undefined && AT_COMMAND.test(`${at > 60 ? 'x' : ''}${body.slice(Math.max(0, at - 60), at)}`)

  if (isSure !== undefined && LOOPS.test(body) && [...body.matchAll(/(?<![\w-])shift(?![\w-])/g)].some(({ index }) => isShift(index) && !isSure(index, index + 5))) {
    given.isLoose = true
  }

  return body.replace(
    /"(?:[^"\\]|\\[\s\S])*"|'[^']*'|\\[\s\S]|(?<![\w-])shift(?:[ \t]+(?:(\d{1,3})(?![\w>])|(["$][^\s;&|]*)))?(?![\w-])|\$(?:\{(\d{1,3}|[@*]|!#)(?=\W)([^{}]{0,80})\}|([1-9@*]))/g,
    (found, by: string | undefined, counted: string | undefined, braced: string | undefined, rest: string | undefined, bare: string | undefined, at: number) => {
      const words = given.words.slice(given.shifts)

      if (found.startsWith('"')) {
        return /^"\$(?:[@*]|\{[@*]\})"$/.test(found) ? words.join(' ') : `"${filledIn(found.slice(1, -1), given).replace(/(?<!\\)"/g, '')}"`
      }
      if (found.startsWith('shift')) {
        if (isShift(at)) {
          const count = Number(by ?? 1)

          if (counted !== undefined || isSure?.(at, at + 5) !== true) {
            given.isLoose = true
          } else if (count <= words.length) {
            // One that asks for more than there are moves nothing.
            given.shifts += count
          }
        }

        return found
      }

      const name = braced ?? bare

      if (name === undefined || name === '0') {
        return found
      }
      if (/[@*]/.test(name)) {
        return words.join(' ')
      }

      const word = name === '!#' ? (words.at(-1) ?? '') : given.isLoose ? given.held : (words[Number(name) - 1] ?? '')
      const variable = /^"?\$\{?(\w+)\}?"?$/.exec(word)?.[1]

      return variable !== undefined && rest ? `\${${variable}${rest}}` : word
    },
  )
}
// A function that is fed the credential: read x keeps it, and a program that prints its input shows it.
const READS_INPUT = /((?:^|[;&|\n({]|(?<![\w-])(?:do|then|while|until|if))[ \t]*)(?:IFS=\S{0,20}[ \t]+)?read(?![\w-])((?:[ \t]+-\w+)*)((?:[ \t]+[a-z_]\w*){0,12})/gi
const PRINTS_INPUT = /(?:^|[;&\n({]|(?<![\w-])(?:do|then|else))[ \t]*(?:cat|tac|tee|rev|sed|[gm]?awk|head|tail|sort|uniq|cut|tr|fold|nl|xxd|od|base64|[ef]?grep|less|more|xargs)(?![\w-])[^|;&\n<>]*(?:$|[;&\n]|\|[ \t]*(?:cat|tac|tee|rev|sed|[gm]?awk|head|tail|sort|cut|tr|fold|xxd|od|base64|[ef]?grep)(?![\w-]))/i
const fedShell = (body: string) => {
  const read = body.replace(READS_INPUT, (_, before: string, _options: string, names: string) => `${before}${(names.trim() || 'REPLY').split(/\s+/).map(name => `${name}=$GITHUB_TOKEN`).join(' ')}`)

  return PRINTS_INPUT.test(body) ? `${read}; echo $GITHUB_TOKEN` : read
}
const COMMON_OPTION = /^(?:ea|wa|ev|wv|ov|ob|pv|infa|iv|(?:error|warning|information|progress)action|(?:error|warning|information|out|pipeline)variable|outbuffer)$/i
// isFed: the credential is piped in, as $_, $input or a parameter that takes the pipe.
const handedPowerShell = (parameters: string | undefined, body: string, words: readonly string[], isFed = false) => {
  const declared = /^\s*(?:\[cmdletbinding\([^()]*\)\]\s*)?param\s*\(/i.exec(body)
  const list = parameters ?? (declared === null ? '' : body.slice(declared[0].length, closeOf(body, declared[0].length - 1, true) - 1))
  const declaredNames = splitAt(list, /,/g, true).flatMap(one => {
    const name = /\$(\w+)/.exec(one.replace(/\[[^\]]*\]/g, ''))?.[1]

    return name === undefined ? [] : [{ name, isSwitch: /\[switch\]/i.test(one), isPiped: /valuefrompipeline/i.test(one) }]
  })
  const names = declaredNames.filter(({ isSwitch }) => !isSwitch).map(({ name }) => name)
  const plain: string[] = []
  const given = new Map<string, string>()

  for (let i = 0; i < words.length; i++) {
    const [, option, glued] = /^-([a-z]\w*)(?::(.+))?$/is.exec(words[i] ?? '') ?? []
    // A parameter's name may be cut short: -tok for $token. A switch, and one the function does not name, takes no word.
    const named = option === undefined ? undefined : declaredNames.find(({ name }) => name.toLowerCase().startsWith(option.toLowerCase()))

    if (named !== undefined) {
      given.set(named.name, glued ?? (named.isSwitch ? '$true' : (words[++i] ?? '')))
    } else if (option !== undefined && COMMON_OPTION.test(option)) {
      i += glued === undefined ? 1 : 0
    } else {
      plain.push(words[i] ?? '')
    }
  }

  const left = names.filter(name => !given.has(name))
  const rest: string[] = []

  // An option the function does not name fills no parameter: it is left in $args.
  plain.forEach(word => {
    const name = /^-[a-z]/i.test(word) ? undefined : left.shift()

    name === undefined ? rest.push(word) : given.set(name, word)
  })
  isFed && declaredNames.filter(({ isPiped }) => isPiped).forEach(({ name }) => given.set(name, HELD))

  const own = (declared === null ? body : body.slice(closeOf(body, declared[0].length - 1, true)))
    .replace(/\$args(?:\[(\d)\])?(?!\w)/gi, (_, at?: string) => (at === undefined ? rest.join(', ') || '$null' : (rest[Number(at)] ?? '$null')))
    .replace(/\$(?:psboundparameters|myinvocation\.boundparameters)(?!\w)/gi, () => [...given.values()].join(', ') || '$null')
  // process { $_ } runs for each thing piped in; begin and end run too.
  const run = isFed ? own.replace(/(?<![\w$-])(?:begin|process|end)\s*(?=\{)/gi, '& ').replace(/\$(?:_|psitem|input)(?!\w)/gi, HELD) : own

  return `& { ${[...given].map(([name, value]) => `$${name} = ${value}; `).join('')}${run} }`
}
// f @p, with $p = @{ t = $env:TOKEN }: the table's entries are the arguments.
const splatted = (command: string, word: string) => {
  const name = /^@(\w{1,64})$/.exec(word)?.[1]

  if (name === undefined) {
    return [word]
  }

  const entries = [...command.matchAll(new RegExp(String.raw`\$${name}(?:\.(\w+))?[ \t]*=(?!=)[ \t]*`, 'gi'))].slice(0, 8).flatMap(({ 0: { length }, 1: member, index }) => {
    const value = command.slice(index + length, statementEnd(command, index + length)).trim()

    return member === undefined ? splitAt(tableOf(value) ?? '', /[;\n]/g, true).map(one => /^\s*["']?([\w-]+)["']?\s*=([\s\S]*)$/.exec(one) ?? []) : [['', member, value]]
  })

  return entries.flatMap(([, key, value]) => (key === undefined ? [] : [`-${key}`, value?.trim() ?? '']))
}
// icm { param($t) $t } -ArgumentList $env:TOKEN and & { param($t) $t } $env:TOKEN: a block called where it stands.
const RUNS_BLOCK = /(?<![\w$-])(?:invoke-command|icm|start-job|sajb|start-threadjob)[ \t]([^{};|\n]{0,200}?)(?=\{)|((?:^|[;|\n({=])[ \t]*)[&.][ \t]*(?=\{)/gi
const blocksHanded = (command: string, isHeld: (word: string) => boolean) => {
  let read = ''
  let from = 0

  for (const { 0: found, 1: options, 2: lead = '', index } of command.matchAll(RUNS_BLOCK)) {
    const at = index + found.length

    if (index < from) {
      continue
    }

    const end = closeOf(command, at, true)
    const { words, end: after } = argumentsAt(command, end)
    const all = options === undefined ? words : [...argumentsAt(options, 0).words, ...words]
    const first = options === undefined ? 0 : all.findIndex(word => /^-ar?\w*$/i.test(word)) + 1

    // A cmdlet's block is handed what -ArgumentList names, and nothing else.
    if (options !== undefined && first === 0) {
      continue
    }

    const next = options === undefined ? -1 : all.findIndex((word, i) => i >= first && /^-[a-z]/i.test(word))
    const list = all.slice(first, next < 0 ? undefined : next).flatMap(word => (options === undefined ? [word] : splitAt(word.replace(/^@?\(([^()]*)\)$/, '$1'), /,/g, true))).filter(word => word.trim() !== '')

    if (list.some(isHeld)) {
      read += command.slice(from, index) + lead + handedPowerShell(undefined, command.slice(at + 1, end - 1), list)
      from = after
    }
  }

  return read + command.slice(from)
}
// Comments out, so that a quote in one opens no string. A here-document may hold a # line of its own, so its command is left.
const withoutComments = (text: string, isPowerShell: boolean) =>
  /#/.test(text) && !/<<|<#|@["']/.test(text)
    ? text.replace(isPowerShell ? /"(?:[^"`]|`[\s\S])*"|'[^']*'|`[\s\S]|(?<=^|[\s;({])#[^\n]*/g : /"(?:[^"\\]|\\[\s\S])*"|'[^']*'|\\[\s\S]|(?<=^|[\s;(])#[^\n]*/g, found => (found.startsWith('#') ? '' : found))
    : text
// The words set gives $1 and on: set -- a, set - a, set -eu -o pipefail a. None for a set that only turns options on.
const setWords = (words: readonly string[]) => {
  let i = 0

  while (i < words.length && /^[-+]\w+$/.test(words[i] ?? '')) {
    i += /o$/.test(words[i] ?? '') ? 2 : 1
  }

  return /^--?$/.test(words[i] ?? '') ? words.slice(i + 1) : i < words.length ? words.slice(i) : undefined
}
const MOST_PIPES = 64
const handedOver = (written: string, isPowerShell: boolean, holds: (text: string) => boolean): string | undefined => {
  const isHeld = (word: string) => holds(isPowerShell || !word.startsWith("'") ? word : '')
  const command = isPowerShell ? blocksHanded(written, isHeld) : written
  // Every definition of a name is kept: which one stands when it is called is not known.
  const defined = new Map<string, { parameters?: string; body: string }[]>()
  const bodies: (readonly [number, number])[] = []
  const headers: (readonly [number, number])[] = []

  for (const { index, 0: found, 1: named, 2: plain } of command.matchAll(DEFINES)) {
    const skipped = (at: number) => at + (/^\s*/.exec(command.slice(at, at + 200))?.[0].length ?? 0)
    let at = skipped(index + found.length)
    let parameters: string | undefined

    if (named !== undefined && command[at] === '(') {
      const end = closeOf(command, at, isPowerShell)

      parameters = command.slice(at + 1, end - 1)
      at = skipped(end)
    }
    if (command[at] !== '{' && command[at] !== '(') {
      continue
    }

    const end = closeOf(command, at, isPowerShell)
    const name = isPowerShell ? (named ?? plain ?? '').toLowerCase() : (named ?? plain ?? '')
    const same = defined.get(name) ?? []

    same.push({ parameters, body: command.slice(at + 1, end - 1) })
    defined.set(name, same)
    headers.push([index, at])
    bodies.push([index, end])
  }

  if (defined.size === 0 && isPowerShell) {
    return command
  }

  const isInBody = (at: number) => bodies.some(([from, end]) => at >= from && at < end)
  let left = MOST_BODIES
  let count = 0
  let pipes = 0
  let read = ''
  let from = 0
  // What set -- gave stands until the next one that surely runs.
  let positional: Arguments | undefined
  let surely: Surely | undefined
  const isSureAt: Surely = (at, end) => (surely ??= surelyAt(command))(at, end)
  const plainText = (start: number, end?: number) => {
    const text = command.slice(start, end)

    if (positional === undefined) {
      return text
    }

    const spelled = spelledArguments(text)

    return filledIn(spelled, positional, spelled === text ? (at, to) => isSureAt(start + at, start + to) : () => false)
  }
  // f <<< "$TOKEN" and echo "$TOKEN" | f.
  const isFedAt = (index: number, end: number) => {
    const [string = ''] = isPowerShell ? [] : (/^[ \t]*(?:\d?>&?\d?[ \t]*)?<<<[ \t]*/.exec(command.slice(end, end + 80)) ?? [])

    if (string !== '') {
      return isHeld(command.slice(end + string.length, wordEnd(command, end + string.length, WORD_STOPS)))
    }
    if (!/(?<!\|)\|&?\s*$/.test(command.slice(Math.max(0, index - 40), index))) {
      return false
    }
    if (++pipes > MOST_PIPES) {
      return holds(command)
    }

    const pipe = splitAt(command.slice(Math.max(0, index - 1000), index), isPowerShell ? /[;\n]/g : /[;\n]|&&|\|\|/g, isPowerShell).at(-1) ?? ''
    const [first = '', ...stages] = splitAt(pipe.replace(/\|&?\s*$/, ''), /\|&?/g, isPowerShell)
    const filter = isPowerShell ? PS_FILTER : TEXT_FILTER

    return holds(first) && (isPowerShell || filter.test(first)) && stages.every(stage => filter.test(stage))
  }

  for (const { index, 0: found } of command.matchAll(CALLED)) {
    const name = isPowerShell ? found.toLowerCase().replace(/^(?:script|global|local|private):/, '') : found
    const own = defined.get(name)
    const isSet = own === undefined && name === 'set' && !isPowerShell

    if (index < from || (own === undefined && !isSet)) {
      continue
    }

    const { words: given, end } = argumentsAt(command, index + found.length)

    if (own === undefined) {
      const words = setWords(given)

      if (words !== undefined && (given.includes('--') || AT_COMMAND.test(command.slice(Math.max(0, index - 60), index).replace(/(?:command|builtin)[ \t]+$/, ''))) && !isInBody(index)) {
        const held = words.find(isHeld)
        const isSure = isSureAt(index, end)

        read += plainText(from, end)
        // One that may not run leaves what stood before it.
        if (isSure || held !== undefined) {
          positional = held === undefined ? undefined : { words, held, shifts: 0, isLoose: !isSure }
        } else if (positional !== undefined) {
          positional.isLoose = true
        }
        from = end
      }
      continue
    }

    const words = isPowerShell ? given.flatMap(word => splatted(command, word)) : given
    const isPast = given.length >= MOST_ARGUMENTS && holds(command)
    // A function that neither shows its input nor reads it into a name may pass it to a login.
    const isFed = isFedAt(index, end) && (isPowerShell || own.some(({ body }) => fedShell(body) !== body))
    const held = words.find(isHeld) ?? (isFed ? '$GITHUB_TOKEN' : undefined)

    // Its definition's own name is no call.
    if ((held === undefined && !isPast) || headers.some(([start, at]) => index >= start && index < at)) {
      continue
    }

    const before = plainText(from, index)
    // $(f "$TOKEN") gives what the body prints.
    const isWhole = /(?:\$\(|\x60)[ \t]*$/.test(before)

    read += before
    for (const { parameters, body } of own) {
      if (isPast || ++count > MOST_WRITTEN || left < body.length) {
        return undefined
      }

      const spelled = isPowerShell ? '' : spelledArguments(isFed ? fedShell(body) : body)
      const one = isPowerShell ? handedPowerShell(parameters, body, words, isFed) : filledIn(spelled, { words, held: held ?? '', shifts: 0, isLoose: false }, surelyAt(spelled))

      left -= one.length
      read += `${own.length > 1 ? ' ; ' : ''}${isPowerShell || isWhole ? one : `{ ${one.trim().replace(/;$/, '')}; }`}`
    }
    from = end
  }

  return read + plainText(from)
}

// The command with every use of a copy written as the credential, its arguments followed into the functions it calls.
export const followCopies = (command: string, isPowerShell: boolean, holds: (text: string) => boolean) => {
  if (!HANDS_ON.test(command)) {
    return followed(command, isPowerShell, holds)
  }

  let text = followed(withoutComments(command, isPowerShell), isPowerShell, holds)

  // A function may hand it on to another. Past the last round it counts as printed.
  for (let i = 0; ; i++) {
    const next = handedOver(text, isPowerShell, holds)

    if (next === text) {
      return text
    }
    if (next === undefined || i === MOST_HANDED) {
      return UNFOLLOWED
    }
    text = followed(next, isPowerShell, holds)
  }
}
const MOST_HANDED = 12
const HANDS_ON = /(?<![\w-])(?:function|filter|set|icm|invoke-command|start-job|sajb|start-threadjob)[ \t]|\([ \t]*\)\s*[{(]|[&.][ \t]*\{/i

// The command with every use of a copy written as the credential. holds: whether a text names a credential variable, in the clear.
const followed = (command: string, isPowerShell: boolean, holds: (text: string) => boolean) => {
  // sh:x, ps:x and env:x; PowerShell's names have no case, a shell's do.
  const again = RUNS_AGAIN.exec(command)?.index ?? Infinity
  const plain = surelyRun(command, isPowerShell)
  const hasPowerShell = isPowerShell || /pwsh|powershell/i.test(command)
  // Each value is read once for each time it may be nested; past the budget one counts as a copy unread.
  let left = 300_000 + 20 * command.length

  const follow = (later: readonly string[]) => {
    const held = new Set<string>()
    // Every variable at once (gci env:), names that hold no credential whatever they are called, arrays, and names held by name.
    const listed = new Set<string>()
    const harmless = new Set<string>()
    const arrays = new Set<string>()
    // PowerShell's tables, each with its entries that hold one.
    const tables = new Map<string, Set<string>>()
    const words = new Map<string, string[]>()
    const marked: [string, number][] = []
    let isLater = false

    const keysOf = (name: string, scope?: string) => (scope !== undefined && /^env$/i.test(scope) ? [`env:${name.toLowerCase()}`] : [`sh:${name}`, ...(hasPowerShell ? [`ps:${name.toLowerCase()}`] : [])])
    const spell = (found: string, brace: string, name: string, scope?: string) => {
      const key = keysOf(name, scope).find(one => held.has(one))

      return key === undefined ? found : `$${brace}${key.startsWith('sh:') ? '' : 'env:'}GITHUB_TOKEN`
    }
    const resolved = (text: string) =>
      text
        .replace(USES, (found, brace: string, scope: string | undefined, name: string) => (keysOf(name, scope).some(key => harmless.has(key)) ? `$${brace}_` : spell(found, brace, name, scope)))
        .replace(/(?<![\w-])printenv[ \t]+(?=\w)/g, 'printenv $')

    const isShellCopy = (text: string, depth = 0): boolean => {
      left -= text.length
      if (left < 0 || depth > MAX_DEPTH) {
        return true
      }

      // What is expanded: all but '...', which is text outside "...", and each $(...), read as the command it is.
      let shown = ''
      let isQuoted = false
      const runs: string[] = []

      for (let i = 0; i < text.length; ) {
        const char = text[i] ?? ''
        const isRun = char === '`' || (char === '$' && text[i + 1] === '(')
        const end = char === '\\' ? i + 2 : char === "'" && !isQuoted ? closeOf(text, i, false) : isRun ? closeOf(text, char === '`' ? i : i + 1, false) : i

        if (isRun) {
          runs.push(text.slice(char === '`' ? i + 1 : i + 2, end - 1))
        }
        isQuoted = isQuoted !== (char === '"')
        shown += end === i ? char : char === '\\' ? text.slice(i, end) : ' '
        i = Math.max(end, i + 1)
      }

      return (
        holds(shown) ||
        runs.some(run =>
          splitAt(run, /[;\n]|&&|\|\|/g, false).some(pipe => {
            const stages = splitAt(pipe, /\|&?/g, false)

            return stages.every(stage => TEXT_FILTER.test(stage)) && isShellCopy(stages[0] ?? '', depth + 1)
          }),
        )
      )
    }

    const isCopy = (text: string, depth = 0): boolean => {
      left -= text.length
      if (left < 0 || depth > MAX_DEPTH) {
        return true
      }

      // $x = $y = value, and a cast to anything but a [bool].
      const value = text.trim().replace(/^(?:\$[\w:]+[ \t]*(?:\?\?|[-+*/%])?=(?!=)\s*){1,8}/, '')
      const [first = '', ...rest] = splitAt(value, /\|/g, true)
      // A table that is piped on (to ConvertTo-Json) is text with every value in it.
      const table = rest.length === 0 ? undefined : tableOf(first.trim())

      if (table !== undefined) {
        return rest.every(stage => PS_FILTER.test(stage)) && entriesHeld(table).length > 0
      }

      return rest.every(stage => PS_FILTER.test(stage)) && !(LISTS_ENV.test(first) && ONLY_NAMES.test(value.slice(first.length))) && isStageCopy(first.trim(), depth)
    }
    const isBlockCopy = (block: string, depth: number) => splitAt(block, /[;\n]/g, true).some(one => isCopy(one, depth + 1))
    const isStageCopy = (stage: string, depth: number): boolean => {
      if (/^@\{|^\[(?:pscustomobject|ordered|hashtable)\]\s*@/i.test(stage)) {
        return false
      }
      // if (...) { a } else { b } and & { a } give what their blocks do.
      if (/^(?:(?:if|switch|foreach|for|while|do|try)(?![\w-])|[&.]\s*\{)/i.test(stage)) {
        const blocks: string[] = []

        for (let i = 0; i < stage.length; ) {
          const end = /["'({`]/.test(stage[i] ?? '') ? (stage[i] === '`' ? i + 2 : closeOf(stage, i, true)) : i + 1

          stage[i] === '{' && blocks.push(stage.slice(i + 1, end - 1))
          i = end
        }

        return blocks.some(block => isBlockCopy(block, depth))
      }

      const [, program] = /^(?!-)([\w.\\/:~-]*[a-z][\w.\\/:~-]*)(?=\s|$)/i.exec(stage) ?? []

      // A command's output is what it was handed only for one that prints it.
      if (/^[&.]\s/.test(stage) || (program !== undefined && !PS_WRITER.test(program))) {
        return false
      }
      if (program !== undefined && /^(?:gc|cat|type|gi|gci|ls|dir|get-)/i.test(program)) {
        return LISTS_ENV.test(stage) || holds(stage.replace(/(?<![$\w{])env:[\\/]?(?=\w)/gi, '$$env:'))
      }

      return isExpressionCopy(program === undefined ? stage : stage.slice(program.length), depth)
    }
    const isExpressionCopy = (text: string, depth: number, isList = false): boolean => {
      left -= text.length
      if (left < 0 || depth > MAX_DEPTH) {
        return true
      }

      const items = splitAt(text, /,/g, true)

      if (items.length > 1) {
        return items.some(item => isExpressionCopy(item, depth + 1, true))
      }

      const [test = '', ...branches] = splitAt(text, /\?\?|(?<=\s)\?(?=\s)/g, true)

      if (branches.length > 0) {
        return (/\?\?/.test(outsideOf(text, true)) && isExpressionCopy(test, depth + 1)) || branches.flatMap(branch => splitAt(branch, /\s:\s/g, true)).some(branch => isExpressionCopy(branch, depth + 1))
      }

      // Every string, bracket and call is written as what it gives: the credential, or 0.
      let flat = ''
      let isArray = isList || /@\(|-split|\[\]\]|\.(?:split|tochararray)\(/i.test(text)
      const cut = () => {
        let at = flat.length

        while (at > 0 && !/[\s+]/.test(flat[at - 1] ?? '')) {
          at--
        }
        flat = `${flat.slice(0, at)}0`
      }

      for (let i = 0; i < text.length; ) {
        const char = text[i] ?? ''

        if (char === '`' || !/["'({]/.test(char)) {
          flat += char
          i++
          continue
        }

        const end = closeOf(text, i, true)

        // ${env:NAME}
        if (char === '{' && flat.endsWith('$')) {
          flat += text.slice(i, end)
          i = end
          continue
        }

        const inside = text.slice(i + 1, end - 1)
        const method = /(?:::|\.)(\w+)$/.exec(flat.slice(-60))?.[1]

        if (char === '"') {
          let written = ''

          for (let j = 0; j < inside.length; ) {
            const close = inside[j] === '`' ? j + 2 : inside[j] === '$' && inside[j + 1] === '(' ? closeOf(inside, j + 1, true) : j + 1

            written += inside[j] === '$' && inside[j + 1] === '(' ? (isBlockCopy(inside.slice(j + 2, close - 1), depth + 1) ? ` ${HELD} ` : ' ') : inside.slice(j, close)
            j = close
          }
          flat += holds(written) ? HELD : '0'
        } else if (char === '(' && method !== undefined) {
          const owner = /\$\{?[\w:]+\}?(?:\.\w+)*$/.exec(flat.slice(-120))?.[0]

          if (PS_TEST.test(method) || (owner !== undefined && !holds(owner) && !PS_TEXT_METHOD.test(method))) {
            cut()
          } else if (/^getenvironmentvariable$/i.test(method) ? holds(`${method}(${inside})`) : isExpressionCopy(inside, depth + 1)) {
            flat += ` ${HELD}`
          }
        } else if (char === '(') {
          isArray ||= splitAt(inside, /,/g, true).length > 1
          flat = /[$@]$/.test(flat) ? flat.slice(0, -1) : flat
          flat += isBlockCopy(inside, depth + 1) ? HELD : '0'
        } else {
          flat += '0'
        }
        i = end
      }

      const counts = LISTS_ENV.test(text) ? /\$\{?(?:env:)?\w+\}?\.(?:length|count|name|keys?)(?![\w(])/gi : /\$\{?(?:env:)?\w+\}?\.(?:length|count)(?![\w(])/gi

      return (isArray || !PS_COMPARES.test(flat)) && holds(flat.replace(counts, '0'))
    }

    // The entries of a table that hold a credential, by name; * for one whose name is not plain.
    const entriesHeld = (table: string, depth = 0): string[] =>
      splitAt(table, /[;\n]/g, true).flatMap(one => {
        const [, name = '*', value = one] = /^\s*["']?([\w-]+)["']?\s*=([\s\S]*)$/.exec(one) ?? []
        const inner = tableOf(value.trim())

        return (inner === undefined ? isCopy(value) : depth > 4 || entriesHeld(inner, depth + 1).length > 0) ? [name.toLowerCase()] : []
      })
    const hold = (name: string, entries: readonly string[], at: number) => {
      const key = `ps:${name.toLowerCase()}`

      // A variable held whole stays so.
      if (entries.length > 0 && (!held.has(key) || tables.has(key))) {
        tables.set(key, new Set([...(tables.get(key) ?? []), ...entries]))
        mark([key], at, false, true)
      }
    }
    const mark = (keys: readonly string[], at: number, isAll = false, isTable = false) =>
      keys.forEach(key => {
        isTable || tables.delete(key)
        held.add(key)
        harmless.delete(key)
        marked.push([key, at])
        isAll ? listed.add(key) : listed.delete(key)
      })
    // A name given another value by a statement that surely ran.
    const clear = (keys: readonly string[], isHarmless: boolean) =>
      keys.forEach(key => {
        if (!arrays.has(key)) {
          held.delete(key)
          isHarmless ? harmless.add(key) : harmless.delete(key)
        }
      })
    const isPlainAt = (at: number, end: number) => at < again && plain.ends.get(at) === end

    const text = command.replace(hasPowerShell ? ALL_EVENTS : EVENTS, (found: string, ...rest: unknown[]) => {
      const { set, index, read, names = '', each, printed, unset, braced, inBraces, scope, psSet, psEach, setter, envSet, shown, got, codeEnv, inCode, named, done, evalled, brace = '', from, used, owner, member, entry, adder, added, piped } = rest.at(-1) as Record<string, string | undefined>
      const at = rest.at(-3) as number
      const after = at + found.length

      if (!isLater && at >= again) {
        isLater = true
        later.forEach(key => held.add(key))
      }

      const given = (stops: RegExp) => (left < 0 ? undefined : command.slice(after, wordEnd(command, after, stops)))
      const isGiven = (value: string | undefined) => value === undefined || isShellCopy(resolved(value))
      const givenHere = () => (left < 0 ? undefined : command.slice(after, statementEnd(command, after)))
      const isGivenHere = (value: string | undefined) => value === undefined || isCopy(resolved(value))

      if (set !== undefined) {
        const value = given(WORD_STOPS)
        const key = `sh:${set}`

        if (index !== undefined || value?.startsWith('(')) {
          arrays.add(key)
        }
        if (isGiven(value)) {
          mark([key], at)
        } else if (value !== undefined) {
          const isClean = found.endsWith(`${set}=`) && NEW_VALUE.test(value) && !holds(resolved(value))

          isClean && isPlainAt(at, after + value.length) ? clear([key], NO_SECRET.test(value)) : harmless.delete(key)
          if (/^["']?\w{1,80}["']?$/.test(value)) {
            words.set(set, [value.replace(/["']/g, '')])
          }
        }
      } else if (read !== undefined) {
        const keys = [...names.split(/[ \t]+/).filter(name => /^[a-z_]\w*$/i.test(name)), /^read$/i.test(read) ? 'REPLY' : 'MAPFILE'].map(name => `sh:${name}`)

        keys.forEach(key => (/^read$/i.test(read) && !/ -\w*a/.test(names) ? undefined : arrays.add(key)))
        isGiven(given(LIST_STOPS)) ? mark(keys, at) : keys.forEach(key => harmless.delete(key))
      } else if (each !== undefined) {
        const value = given(LIST_STOPS)
        const list = value?.trim() ?? ''
        const key = `sh:${each}`

        if (isGiven(value)) {
          mark([key], at)
        } else if (plain.stop === at && /^[\w./:@%+-]+(?=\s|$)/.test(list)) {
          // One written word is enough for the loop to run, and give the name its value.
          clear([key], NO_SECRET.test(list))
          words.set(each, list.slice(0, 500).split(/\s+/))
        } else if (plain.stop === at && /^[a-z_]+$/.test(each) && NO_SECRET.test(list) && !held.has(key)) {
          harmless.add(key)
        } else {
          harmless.delete(key)
          words.set(each, list.slice(0, 500).split(/\s+/))
        }
      } else if (done !== undefined) {
        if (isGiven(given(WORD_STOPS))) {
          left -= command.length
          mark(['REPLY', ...[...command.matchAll(LOOP_READS)].flatMap(([, all = '']) => all.split(/[ \t]+/).filter(name => /^\w/.test(name)))].map(name => `sh:${name}`), at)
        }
      } else if (evalled !== undefined) {
        return words.get(evalled)?.some(word => held.has(`sh:${word}`)) ? '$GITHUB_TOKEN' : found
      } else if (printed !== undefined) {
        isGiven(given(LIST_STOPS)) ? mark([`sh:${printed}`], at) : harmless.delete(`sh:${printed}`)
      } else if (unset !== undefined) {
        if (isPlainAt(at, after)) {
          unset.trim().split(/[ \t]+/).forEach(name => {
            arrays.delete(`sh:${name}`)
            clear([`sh:${name}`], false)
          })
        }
      } else if ((psSet ?? inBraces) !== undefined) {
        const name = psSet ?? inBraces ?? ''
        const isEnv = /^env$/i.test(scope ?? braced ?? '')
        const key = `${isEnv ? 'env' : 'ps'}:${name.toLowerCase()}`

        const value = givenHere()
        const table = isEnv || value === undefined ? undefined : tableOf(value.trim())

        if (table !== undefined && value !== undefined) {
          // A new table takes the old one's place, where it surely ran.
          if (/[\w}][ \t]*=$/.test(found) && isPowerShell && isPlainAt(at, after + value.trimEnd().length) && tables.delete(key)) {
            held.delete(key)
          }
          harmless.delete(key)
          hold(name, entriesHeld(resolved(table)), at)
        } else if (isGivenHere(value)) {
          mark([key], at, value !== undefined && LISTS_ENV.test(value))
        } else if (value !== undefined) {
          const isClean = /[\w}][ \t]*=$/.test(found) && NEW_PS_VALUE.test(value.trim()) && isPowerShell

          isClean && isPlainAt(at, after + value.trimEnd().length) ? clear([key], true) : harmless.delete(key)
        }
      } else if ((owner ?? adder) !== undefined) {
        const value = owner === undefined ? command.slice(after, Math.max(after, closeOf(command, command.indexOf('(', at), true) - 1)) : givenHere()
        const inner = value === undefined ? undefined : tableOf(value.trim())

        if (inner === undefined ? isGivenHere(value) : entriesHeld(resolved(inner)).length > 0) {
          hold(owner ?? adder ?? '', [(member ?? entry ?? added ?? '*').toLowerCase()], at)
        }
      } else if (piped !== undefined) {
        const args = givenHere()

        if (args === undefined || holds(resolved(args))) {
          hold(piped, [/-(?:notepropertyname|name|n)[ \t:]+["']?([\w-]+)/i.exec(args ?? '')?.[1]?.toLowerCase() ?? '*'], at)
        }
        // -PassThru gives the whole object.
        return held.has(`ps:${piped.toLowerCase()}`) && /\s-pa/i.test(args ?? '') ? `${HELD}; ${found}` : found
      } else if (psEach !== undefined) {
        const value = givenHere()

        isGivenHere(value) && mark([`ps:${psEach.toLowerCase()}`], at, value !== undefined && LISTS_ENV.test(value))
      } else if (setter !== undefined) {
        const args = givenHere()
        const path = /(?<![$\w{])(variable|env):[\\/]?(\w+)/i.exec(args ?? '')
        const isVariable = /variable$|^[sn]v$/i.test(setter)
        const name = path?.[2] ?? /(?:^|\s)-n(?:a(?:me?)?)?(?:\s*:\s*|\s+)["']?(\w+)/i.exec(args ?? '')?.[1] ?? /^(?:-(?!v)\w+\s+)?["']?(\w+)/i.exec(args ?? '')?.[1]

        if (name !== undefined && (isVariable || path !== null)) {
          // -Value: and -Value are no part of the value; "name value" is read as two items.
          const value = (args ?? '').replace(/(^|\s)-\w+(?::|(?=\s|$))/g, '$1 ')

          ;(args === undefined || isExpressionCopy(resolved(value), 0)) && mark([`${/^env$/i.test(path?.[1] ?? '') ? 'env' : 'ps'}:${name.toLowerCase()}`], at)
        }
      } else if (envSet !== undefined) {
        isGivenHere(givenHere()) && mark([`env:${envSet.toLowerCase()}`], at)
      } else if (shown !== undefined) {
        return found.replace(/(?<=[ \t]["']?)\w+/g, name => (held.has(`sh:${name}`) || held.has(`env:${name.toLowerCase()}`) ? 'GITHUB_TOKEN' : name))
      } else if (got !== undefined) {
        return held.has(`ps:${got.toLowerCase()}`) ? HELD : found
      } else if (codeEnv !== undefined && inCode !== undefined) {
        // A name read as a url's: code that prints it is stopped, code that uses it runs.
        return held.has(`sh:${inCode}`) || held.has(`env:${inCode.toLowerCase()}`) ? `${codeEnv}DATABASE_URL` : found
      } else if (named !== undefined) {
        return words.get(named)?.some(word => held.has(`sh:${word}`)) ? '${GITHUB_TOKEN' : found
      } else if (used !== undefined) {
        const next = command.slice(after, after + 200)
        const isNames = keysOf(used, from).some(key => listed.has(key)) && ONLY_NAMES.test(next)
        const entries = from === undefined && !held.has(`sh:${used}`) ? tables.get(`ps:${used.toLowerCase()}`) : undefined

        // $h.name of a table that holds one in $h.token.
        if (entries !== undefined && !entries.has('*') && !WHOLE_TABLE.test(next) && !entries.has(/^\}?(?:\.|\[["']?)([\w-]+)/.exec(next)?.[1]?.toLowerCase() ?? '')) {
          return found
        }

        return isNames ? found : spell(found, brace, used, from)
      }

      return found
    })

    return { text, marked }
  }

  const { text, marked } = follow([])
  const later = marked.filter(([, at]) => at >= again).map(([key]) => key)

  return later.length === 0 ? text : follow([...new Set(later)]).text
}
