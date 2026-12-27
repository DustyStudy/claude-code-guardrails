// x=$GITHUB_TOKEN; echo $x, read x <<< $GITHUB_TOKEN, $x = $env:GITHUB_TOKEN; $x: a variable given a credential is read as that credential
// from there on, until a plain statement gives it another value.
// shortcut: the text is read in order, not run: a value that comes back through a file, a loop's input or a program that is no text
// filter, one in a hashtable, and a function's or script's argument are not followed; add the form if one is seen.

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
  // printenv x, and declare -p x.
  String.raw`(?<![\w-])(?:printenv|(?:declare|typeset|local|export|readonly)[ \t]+-(?=\w{0,8}p)\w{1,9})(?<shown>(?:[ \t]+[\w-]+){1,8})`,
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

// The command with every use of a copy written as the credential. holds: whether a text names a credential variable, in the clear.
export const followCopies = (command: string, isPowerShell: boolean, holds: (text: string) => boolean) => {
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

    const mark = (keys: readonly string[], at: number, isAll = false) =>
      keys.forEach(key => {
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
      const { set, index, read, names = '', each, printed, unset, braced, inBraces, scope, psSet, psEach, setter, envSet, shown, got, codeEnv, inCode, named, done, evalled, brace = '', from, used } = rest.at(-1) as Record<string, string | undefined>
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

        if (isGivenHere(value)) {
          mark([key], at, value !== undefined && LISTS_ENV.test(value))
        } else if (value !== undefined) {
          const isClean = /[\w}][ \t]*=$/.test(found) && NEW_PS_VALUE.test(value.trim()) && isPowerShell

          isClean && isPlainAt(at, after + value.trimEnd().length) ? clear([key], true) : harmless.delete(key)
        }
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
        return found.replace(/(?<=[ \t])\w+/g, name => (held.has(`sh:${name}`) || held.has(`env:${name.toLowerCase()}`) ? 'GITHUB_TOKEN' : name))
      } else if (got !== undefined) {
        return held.has(`ps:${got.toLowerCase()}`) ? HELD : found
      } else if (codeEnv !== undefined && inCode !== undefined) {
        // A name read as a url's: code that prints it is stopped, code that uses it runs.
        return held.has(`sh:${inCode}`) || held.has(`env:${inCode.toLowerCase()}`) ? `${codeEnv}DATABASE_URL` : found
      } else if (named !== undefined) {
        return words.get(named)?.some(word => held.has(`sh:${word}`)) ? '${GITHUB_TOKEN' : found
      } else if (used !== undefined) {
        const isNames = keysOf(used, from).some(key => listed.has(key)) && ONLY_NAMES.test(command.slice(after, after + 200))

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
