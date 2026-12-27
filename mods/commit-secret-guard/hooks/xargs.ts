// xargs and GNU parallel handed words the line itself prints, read as the command they make: echo ~ | timeout 60 xargs rm -rf is
// echo ~ ; timeout 60 rm -rf ~. The words are followed through groups ({ echo a; } | xargs), stages that keep them (sort, tee) and
// xargs echo. Words the line does not hold stay an xargs, its -I marker written {}, which is how the guards read a word nobody can see.
// Edit shared/xargs.ts, then run node scripts/sync-shared.mjs: each mod that needs it carries a copy.
// shortcut: words that sed, awk, tr or a variable make are not followed; follow them if that is seen.

type Token = { text: string; start: number; end: number; isBreak: boolean }
// What a stage prints: its lines, each as shell words with the quotes they need.
type Lines = string[][]

const WRAPPER =
  /^(?:sudo|doas|env|command|exec|busybox|nohup|nice|time|stdbuf|setsid|ionice|unbuffer|chronic|g?timeout|flock|taskset|chrt|numactl|chroot|gosu|su-exec|unshare|nsenter|setpriv|setarch|strace|ltrace|caffeinate|systemd-run|firejail|fakeroot|torsocks|proxychains4?|builtin|run0|if|elif|then|else|do|while|until|!)$/
const PLAIN = /^[\w./:@%+=,-]+$/
const nameOf = (word = '') => unquoted(word).replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase()
const unquoted = (word: string) => word.replace(/\\(?=["'])/g, '').replace(/["']/g, '')
const quoted = (text: string, quote = '"') => (PLAIN.test(text) ? text : !text.includes(quote) ? quote + text + quote : !text.includes("'") ? `'${text}'` : text)

// Words and what splits a line into stages. A quote with no end is a plain character, and so is the & of 2>&1 and &>.
const tokensOf = (text: string): Token[] => {
  const found: Token[] = []
  // Every quote after the last one of its kind has no end.
  const last = { '"': text.lastIndexOf('"'), "'": text.lastIndexOf("'") }
  let from = -1
  const close = (end: number) => {
    if (from >= 0) {
      found.push({ text: text.slice(from, end), start: from, end, isBreak: false })
      from = -1
    }
  }
  const split = (at: number, end: number) => {
    close(at)
    found.push({ text: text.slice(at, end), start: at, end, isBreak: true })

    return end
  }

  for (let at = 0; at < text.length; ) {
    const char = text[at] ?? ''
    const next = text[at + 1] ?? ''

    if (/[ \t\r]/.test(char) || (char === '\\' && /[\r\n]/.test(next))) {
      close(at)
      at += char === '\\' ? (text.startsWith('\r\n', at + 1) ? 3 : 2) : 1
    } else if (char === '|' || (char === '&' && next !== '>' && !/[<>]/.test(text[at - 1] ?? ''))) {
      at = split(at, at + (next === char || (char === '|' && next === '&') ? 2 : 1))
    } else if (/[;\n()\x60]/.test(char) || (from < 0 && ((char === '{' && /\s/.test(next)) || (char === '}' && /^(?:[\s;&|)]|$)/.test(next))))) {
      at = split(at, at + 1)
    } else {
      from = from < 0 ? at : from

      if (char === '\\') {
        at += 2
      } else if ((char === '"' || char === "'") && at < last[char]) {
        let end = at + 1

        while (end < text.length && text[end] !== char) {
          end += char === '"' && text[end] === '\\' ? 2 : 1
        }

        at = end + 1
      } else {
        at++
      }
    }
  }

  close(text.length)

  return found
}

// A word as it prints: its lines, a written \n or \0 being the end of one, and each blank in quotes the end of a word. One with a
// substitution stays whole.
const piecesOf = (word: string): Lines => {
  const [quote = ''] = /["']/.exec(word) ?? []
  const text = quote === '' ? word : unquoted(word)

  return /\$\(|\x60/.test(text)
    ? [[word]]
    : (quote === '' ? text.replace(/^\\(?=\w)/, '') : text).split(/\\n|\\0|\n/).map(line => line.split(/\s+/).filter(piece => piece !== '').map(piece => (quote === '' ? piece : quoted(piece, quote))))
}
const joinedLines = (words: string[]): Lines =>
  words.map(piecesOf).reduce<Lines>((all, [first = [], ...more]) => {
    ;(all.at(-1) ?? all[all.push([]) - 1])?.push(...first)
    all.push(...more)

    return all
  }, [])

const REDIRECT = /^\d*(?:&?>>?|<)(?:&?\S*)$/
const withoutRedirects = (words: string[]) => words.filter((word, i) => !REDIRECT.test(word) && !/^\d*(?:&?>>?|<)$/.test(words[i - 1] ?? ''))
// The word a here-string holds: cat <<< x, xargs rm <<<x.
const hereWord = (words: string[]) => {
  const at = words.findIndex(word => word.startsWith('<<<'))

  return at < 0 ? undefined : (words[at] ?? '').slice(3) || words[at + 1]
}
const KEEPS_WORDS = /^(?:cat|bat|sort|gsort|uniq|head|tail|tac|tee|shuf|grep|egrep|fgrep|rg|sponge|column|pv)$/
const PRINTERS = /^(?:echo|printf|write-output|cat|ls|find|gfind)$/

// tr that only takes out or swaps blanks: tr -d '\n', tr ' ' '\n'.
const isBlankSwap = (words: string[]) => nameOf(words[0]) === 'tr' && words.slice(1).every(word => /^-[ds]+$/.test(word) || /^(?:\s|\\[nrt0]|\[:(?:space|blank):\])*$/.test(unquoted(word)))

// What a stage prints, read from its first word past the wrappers. isListed: a listing prints what it names (ls x.sh, find . -name x.sh).
const printedBy = (words: string[], isListed: boolean): Lines | undefined => {
  const first = nameOf(words[0]?.replace(/^\\/, ''))
  const at = PRINTERS.test(first) ? 0 : WRAPPER.test(first) || /^\w+=/.test(first) ? words.findIndex(word => PRINTERS.test(nameOf(word.replace(/^\\/, '')))) : -1
  const program = nameOf(words[at]?.replace(/^\\/, ''))
  const all = words.slice(at + 1)

  if (at < 0) {
    return undefined
  }

  if (program === 'cat') {
    const word = hereWord(all)

    return word === undefined ? undefined : piecesOf(word)
  }

  const args = withoutRedirects(all)

  if (program === 'printf') {
    const [format = '', ...values] = args[0] === '--' ? args.slice(1) : args
    const plain = unquoted(format)

    // printf '%s\n' a b prints each on a line; a format with words of its own is filled in, and repeats while values are left.
    if (!/%[-\d.]*[a-z]/i.test(plain)) {
      return piecesOf(format)
    }

    if (/^(?:%s|\\n|\\0|\s)+$/.test(plain)) {
      return /\\[n0]/.test(plain) ? values.flatMap(piecesOf) : joinedLines(values)
    }

    const parts = plain.split(/%[-\d.]*[a-z]/i)
    let text = ''

    for (let i = 0; i < Math.max(values.length, 1) && text.length < 100_000; i += parts.length - 1) {
      text += parts.map((part, n) => part + (n < parts.length - 1 ? unquoted(values[i + n] ?? '') : '')).join('')
    }

    return piecesOf(`"${text.replace(/"/g, '')}"`)
  }

  if (program === 'ls') {
    return isListed || args.some(word => /^-\w*d/.test(word)) ? args.filter(word => !word.startsWith('-')).map(word => [word]) : undefined
  }

  if (/find$/.test(program)) {
    return isListed ? args.filter((_, i) => /^-i?(?:name|path|wholename)$/.test(args[i - 1] ?? '')).map(word => [quoted(unquoted(word))]) : undefined
  }

  const start = args.findIndex(word => !/^-[neE]+$/.test(word))

  return start < 0 ? [] : joinedLines(args.slice(start))
}

// Options that take the next word, of xargs (GNU's and BSD's) and of parallel; any other - word stands alone.
const XARGS_VALUE = /^(?:-[0rtpxo]*[adEILnPsJRS]|--(?:max-procs|max-args|max-chars|arg-file|delimiter|process-slot-var))$/
const PARALLEL_VALUE =
  /^(?:-[jPnNSaIJCdELs]|--(?:jobs|max-procs|max-args|max-replace-args|max-lines|max-chars|delay|timeout|retries|joblog|sshlogin|sshloginfile|halt|tmpdir|load|nice|memfree|results|colsep|delimiter|arg-file|basefile|block|env|profile|recstart|recend|return|tagstring|workdir|wd))$/
const MOST_CALLS = 50

type Call = { prefix: string[]; line: string[]; marker?: string; per?: number; isParallel: boolean }
const callOf = (words: string[]): Call | undefined => {
  const first = nameOf(words[0]?.replace(/^\\/, ''))
  const isCall = (word: string) => /^(?:g?xargs|parallel|sem)$/.test(nameOf(word.replace(/^\\/, '')))
  const at = isCall(first) ? 0 : WRAPPER.test(first) || /^\w+=/.test(first) ? words.findIndex(isCall) : -1

  if (at < 0) {
    return undefined
  }

  const isParallel = !/xargs/i.test(words[at] ?? '')
  let marker: string | undefined
  let per: number | undefined
  let i = at + 1

  for (; i < words.length && /^-./.test(words[i] ?? '') && words[i] !== '--'; i++) {
    const word = unquoted(words[i] ?? '')
    const [, letters = '', held = ''] = /^-([0rtpxo]*[a-zA-Z])(.*)$/.exec(word) ?? []
    const isValued = (isParallel ? PARALLEL_VALUE : XARGS_VALUE).test(word)
    const value = isValued ? unquoted(words[++i] ?? '') : (/^--[\w-]+=(.*)$/.exec(word)?.[1] ?? held)

    if (/[IJ]$/.test(letters)) {
      marker = value
    } else if (/i$/.test(letters) || /^--replace/.test(word)) {
      marker = value || '{}'
    } else if (/n$/i.test(letters) || /^--max-args/.test(word)) {
      per = Number(value) || undefined
    }
  }

  return { prefix: words.slice(0, at), line: words.slice(words[i] === '--' ? i + 1 : i), marker: marker === '' ? undefined : marker, per, isParallel }
}
const withMarker = (line: string[], marker: string, item: string[]) => {
  const plain = item.map(unquoted).join(' ')
  const whole = item.length === 1 ? (item[0] ?? '') : quoted(plain)

  return line.map(word => (unquoted(word) === marker ? whole : word.replaceAll(marker, () => plain)))
}
const chunked = (lines: Lines, per: number | undefined): Lines => {
  const words = lines.flat()
  const groups: Lines = per === undefined ? [] : Array.from({ length: Math.min(Math.ceil(words.length / per), MOST_CALLS) }, (_, i) => words.slice(i * per, (i + 1) * per))

  return per !== undefined && words.length <= per * MOST_CALLS ? groups : [...groups, words]
}
const madeBy = ({ prefix, line: own, marker, per, isParallel }: Call, lines: Lines): Lines => {
  const isOnlyWord = isParallel && own.length === 1 && /^(["']).*\s.*\1$/s.test(own[0] ?? '')
  const line = isOnlyWord ? [(own[0] ?? '').slice(1, -1)] : own
  const items = lines.filter(words => words.length > 0)
  const some = items.length > MOST_CALLS ? [...items.slice(0, MOST_CALLS), items.flat()] : items
  const mark = marker ?? (isParallel && line.some(word => word.includes('{}')) ? '{}' : undefined)

  // parallel with no command runs each line, quotes and all, as one.
  return (mark !== undefined ? some.map(item => withMarker(line, mark, item)) : (isParallel ? some : chunked(lines, per)).map(words => [...line, ...(line.length === 0 ? words.map(unquoted) : words)])).map(words => [...prefix, ...words])
}

// Past this much made text the reading is over the parser's own limit, so the command is denied unread.
const MOST_TEXT = 200_000

const filledOnce = (command: string, isListed: boolean, depth: number): string => {
  if (depth > 3 || !/xargs|parallel|\bsem\b/i.test(command)) {
    return command
  }

  const edits: { start: number; end: number; text: string }[] = []
  // The groups open around the stage, each with what it was piped and what it has printed.
  const groups: { isPiped: boolean; given?: Lines; out: Lines }[] = []
  let made = 0
  let words: Token[] = []
  let isPiped = false
  let given: Lines | undefined
  let out: Lines = []
  // What the group just closed printed.
  let closed: Lines | undefined
  let pipe: Token | undefined

  const stage = (): Lines | undefined => {
    const texts = words.map(word => word.text)
    const call = callOf(texts)
    const first = words[0]
    const end = words.at(-1)?.end ?? 0

    // bash -c 'echo ~ | xargs rm -rf': the quoted line is read the same.
    for (const word of words.filter(({ text }) => /["']/.test(text) && /xargs|parallel|\bsem\b/i.test(text))) {
      const text = word.text.replace(/"((?:[^"\\]|\\[\s\S])*)"|'([^']*)'/g, (whole, double?: string, single?: string) => {
        const inner = double?.replace(/\\(["\\$\x60])/g, '$1') ?? single ?? ''
        const read = filledOnce(inner, isListed, depth + 1)

        return read === inner ? whole : double === undefined ? `'${read.replace(/'/g, '"')}'` : `"${read.replace(/["\\]/g, '\\$&')}"`
      })

      if (text !== word.text && call === undefined) {
        made += text.length
        edits.push({ start: word.start, end: word.end, text })
      }
    }

    if (call === undefined || first === undefined) {
      const program = nameOf(texts[0]?.replace(/^\\/, ''))

      return printedBy(texts, isListed) ?? (isPiped && (KEEPS_WORDS.test(program) || isBlankSwap(texts)) ? given : undefined)
    }

    const here = hereWord(call.line)
    const lines = here === undefined ? (isPiped ? given : undefined) : piecesOf(here)

    if (call.line.includes(':::')) {
      return undefined
    }

    if (lines === undefined) {
      if (call.marker !== undefined && call.marker !== '{}') {
        edits.push({ start: first.start, end, text: [...call.prefix, call.isParallel ? 'parallel' : 'xargs', '-I{}', ...call.line.map(word => word.replaceAll(call.marker ?? '', '{}'))].join(' ') })
      }

      return undefined
    }

    if (call.line.length === 0 && !call.isParallel) {
      return lines
    }

    const calls = madeBy(call, lines)
    const text = calls.map(one => one.join(' ')).join(' ; ')

    made += text.length

    if (calls.length > 0) {
      edits.push({ start: first.start, end, text })

      // xargs gives the program no input of its own.
      if (pipe !== undefined) {
        edits.push({ start: pipe.start, end: pipe.end, text: ';' })
      }
    }

    return /^(?:echo|printf)$/.test(nameOf(call.line[0])) ? calls.flatMap(one => printedBy(one, isListed) ?? []) : undefined
  }

  for (const token of [...tokensOf(command), { text: ';', start: command.length, end: command.length, isBreak: true }]) {
    if (!token.isBreak) {
      words.push(token)
      continue
    }

    // A newline after a | does not end the pipe.
    if (token.text === '\n' && words.length === 0 && pipe !== undefined) {
      continue
    }

    const printed = words.length > 0 ? stage() : closed
    const isEmpty = words.length === 0

    words = []
    closed = undefined

    if (made > MOST_TEXT) {
      break
    }

    if (token.text === '(' || token.text === '{') {
      groups.push({ isPiped, given, out })
      // A substitution's own command reads no pipe of the word it stands in.
      isPiped &&= isEmpty
      given = isPiped ? given : undefined
      out = []
      pipe = undefined
    } else if (token.text === ')' || token.text === '}') {
      const group = groups.pop()

      closed = [...out, ...(printed ?? [])]
      made += closed.length
      out = group?.out ?? []
      isPiped = false
      given = undefined
      pipe = undefined
    } else if (token.text === '|' || token.text === '|&') {
      isPiped = true
      given = printed
      pipe = token
    } else {
      if (groups.length > 0) {
        out.push(...(printed ?? []))
      }

      isPiped = false
      given = undefined
      pipe = undefined
    }
  }

  let read = ''
  let at = 0

  for (const { start, end, text } of edits.sort((a, b) => a.start - b.start || a.end - b.end)) {
    read += command.slice(at, start) + text
    at = end
  }

  return read + command.slice(at)
}

/** The command with each xargs or parallel call made into the commands it runs; the command itself where there is none. */
export const filledXargs = (command: string, isListed = false): string => {
  let read = command

  // A command xargs makes may hold another: xargs -I{} sh -c 'echo {} | xargs rm -rf'.
  for (let i = 0; i < 3 && read.length <= MOST_TEXT; i++) {
    const next = filledOnce(read, isListed, 0)

    if (next === read) {
      break
    }

    read = next
  }

  return read
}
