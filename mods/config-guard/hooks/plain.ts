// A strict reader for everyday Bash lines: text tools, git reads and scripts, written so plainly that what each word becomes is
// known. It proves a line harmless or says nothing: anything outside this small grammar is `undefined`, and the caller judges the
// line with the full parser as if this file were not here. So nothing is ever denied here. A construct, program or option is added
// only when it cannot run another program, write a file other than by a redirection reported in `writes`, or change what a later
// word means.

/** What a word can be. `values` holds every text it can become; none when the shell fills it in at run time. */
export type Word = {
  values?: string[]
  /** Only digits, blanks and line ends, whatever it becomes. A number not known stands as 7 in `values`: x-$n is not the path x-7. */
  isDigits: boolean
  /** It holds an unquoted wildcard or brace list: `values` is the pattern as written. */
  isGlob: boolean
  /** It may vanish or split in several words. */
  isLoose: boolean
  /** Not known, but made only of written text and of what calls of this same line print. */
  isMade?: boolean
}

export type Call = {
  /** The program's bare name. */
  name: string
  words: Word[]
  /** Files read by `<`. */
  reads: Word[]
  /** Files written by `>`, `>>` or `&>`, but /dev/null. */
  writes: Word[]
  /** The folder of each `cd` that may have run before it, in order; undefined once one of them cannot be known. Each may also have failed. */
  folders?: Word[]
  /** Another call's output reaches its input. */
  isFed: boolean
  /** The same, or it stands in a loop, an `if` or a $( ) that another call's output reaches. */
  hasInput: boolean
}

const MOST_CHARS = 20_000
const MOST_VALUES = 32
// All values a line's words and names stand for, together: 32 long ones in each of a thousand words take minutes.
const MOST_TOLD = 200_000
const MOST_DEPTH = 4
// Names, and substitutions: each substitution copies every name.
const MOST_NAMES = 100
// A longer name would be cut, and what is left of it read as text.
const LONGEST_NAME = 90

// A name that changes what a program or the shell does is written in capitals (PATH, IFS, PS4, LD_PRELOAD, GIT_PAGER, HOME).
// What TZ holds is printed by date and printf %(%Z)T.
const FREE_NAME = /^(?!TZ$)(?:[a-z][a-z0-9_]*|[A-Z]{1,2}|[A-Z]\d|START|END|LINE|FIRST|LAST|FROM|COUNT|NUM)$/
// zsh, the shell of a Mac, ties these to PATH and the like.
const TIED = /^(?:path|fpath|cdpath|manpath|mailpath|module_path|fignore|psvar|watch|status|pipestatus|argv|options|prompt|histchars|keymap|signals|functions\w*|aliases|commands|builtins|parameters|dirstack|userdirs|nameddirs|widgets|region_highlight)$/
const EXPORTED = /^PYTHON(?:PATH|UTF8|IOENCODING|DONTWRITEBYTECODE|UNBUFFERED|WARNINGS|HASHSEED)$/
const LOCALE = /^(?:LC_ALL|LANG|LC_CTYPE|LC_COLLATE|TZ|NO_COLOR)$/
const OPENS = new Set(['if', 'while', 'until'])
const CLOSES = new Set(['fi', 'done'])
const SKIPPED = new Set([...OPENS, ...CLOSES, 'then', 'else', 'elif', 'do', '!', 'time'])
const REFUSED = new Set(['{', '}', '[[', ']]', 'case', 'esac', 'function', 'select', 'coproc', 'in'])

const DEVICE = /(?:^|\n|\/)(?:proc|dev)(?:\/|$)/im

class NotPlain extends Error {}

const no = (): never => {
  throw new NotPlain()
}

const UNKNOWN: Word = { isDigits: false, isGlob: false, isLoose: true }
const MADE: Word = { ...UNKNOWN, isMade: true }
// What prints a number may print nothing, so -o may stand alone in "${n}-o".
const NUMBER: Word = { values: ['7', ''], isDigits: true, isGlob: false, isLoose: true }
const SURE_NUMBER: Word = { ...NUMBER, values: ['7'], isLoose: false }
const literal = (word: Word | undefined) => (word?.values?.length === 1 && !word.isGlob && !word.isLoose ? word.values[0]! : undefined)

// Every text two parts can make together.
const joined = (left: string[] | undefined, right: string[] | undefined) =>
  left === undefined || right === undefined || left.length * right.length > MOST_VALUES || (left[0]?.length ?? 0) + (right[0]?.length ?? 0) > MOST_CHARS ? undefined : left.flatMap(one => right.map(two => one + two))

// $( ) that prints only numbers: seq 1 9, or grep -n pattern file | head -1 | cut -d: -f1 of one file (of two, the name would stand first).
const printsNumbers = (made: readonly Call[]) => {
  const [first = [], ...later] = made.map(call => call.words.map(literal))

  if (made.some((call, i) => call.reads.length > 0 || call.writes.length > 0 || call.isFed !== i > 0) || later.flat().some(text => text === undefined)) return false
  if (made.length === 1) return made[0]!.name === 'seq' && first.every(text => /^\d+$/.test(text ?? ''))

  return (
    made[0]?.name === 'grep' &&
    first.length === 3 &&
    // The pattern or the file may be one of several known texts, none an option (-r and -l print names). Of a binary file grep prints
    // the name, which cut leaves as it is.
    made[0]!.words.slice(1).every((word, i) => word.values?.every(value => !value.startsWith('-') && !(i === 1 && /\s/.test(value))) === true && !word.isGlob && !word.isLoose) &&
    /^-[EFiwx]*n[EFiwx]*$/.test(first[0] ?? '') &&
    made.slice(1).some(call => !['grep', 'head', 'tail', 'cut'].includes(call.name)) === false &&
    made.at(-1)!.name === 'cut' &&
    later.at(-1)!.join(' ') === '-d: -f1' &&
    made.slice(1, -1).every((call, i) => (call.name === 'head' || call.name === 'tail') && /^(?:|-\d+|-n ?\d+)$/.test(later[i]!.join(' ')))
  )
}

// One reading of the line. `numeric` names the variables set more than once that are taken to hold only numbers; one that is
// set to anything else is reported in `broken`, and the line is read again without it.
const read = (line: string, sets: ReadonlyMap<string, number>, numeric: ReadonlySet<string>, broken: Set<string>): Call[] => {
  const calls: Call[] = []
  const names = new Map<string, Word>()
  const timesSet = new Map<string, number>()
  let folders: Word[] | undefined = []
  let at = 0
  let substitutions = 0
  let told = 0
  const spend = (values: readonly string[] | undefined) => {
    for (const value of values ?? []) told += value.length
    if (told > MOST_TOLD) no()
  }
  // A sum that fails (1/0, 08) ends its line there, and the next line runs with every name behind it empty.
  let hasSum = false
  // Another call's output reaches the input of the call at hand, and of what its $( ) hold.
  let hasInput = false

  const setName = (name: string, value: Word, isReached: boolean) => {
    const isSure = isReached && !hasSum

    if (!FREE_NAME.test(name) || TIED.test(name) || names.size > MOST_NAMES) no()
    // Set oftener than the line as written shows (read x'y' sets xy): what stands in `names` may be wrong at an earlier use.
    timesSet.set(name, (timesSet.get(name) ?? 0) + 1)
    if (timesSet.get(name)! > (sets.get(name) ?? 0)) no()
    // zsh runs the $( ) of an index where a number is due, also for a bare name that holds it: x='b[$(cmd)]'; [ x -eq 1 ].
    if (value.values?.some(text => text.includes('[') && /\$\(|`/.test(text))) no()
    // Set twice, a loop may bring the later value back to an earlier use: only that all of them are numbers is known.
    if ((sets.get(name) ?? 0) > 1) {
      if (!value.isDigits) broken.add(name)
      names.set(name, numeric.has(name) ? NUMBER : UNKNOWN)
    }
    // Set on one way through the line only, it may be empty instead.
    else names.set(name, isSure || value.values === undefined ? { ...value, isLoose: !isSure, isMade: isSure && value.isMade } : { ...value, values: [...value.values, ''], isLoose: true })
  }

  const named = (): Word => {
    const status = /^\$(?:\?|\{PIPESTATUS\[\d\]\})/.exec(line.slice(at, at + 20))
    // zsh takes a part of the value ($d[2,-1]) or edits it ($d:s/x/-/, $?:s/0/-/), and lets a name hold any letter ($d\u00e9). A line end
    // cut away may lengthen the name.
    const isEdited = () => /^(?:\[|:[A-Za-z&]|\\\n|[^\0-\x7f])/.test(line.slice(at, at + 2))

    if (status !== null) {
      at += status[0].length
      if (status[0] === '$?' && isEdited()) no()

      return status[0] === '$?' ? SURE_NUMBER : NUMBER
    }
    const match = /^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/.exec(line.slice(at, at + 200)) ?? no()
    at += match[0].length
    if (match[0].length > LONGEST_NAME) no()
    if (match[1] !== undefined && isEdited()) no()

    return names.get(match[1] ?? match[2] ?? '') ?? UNKNOWN
  }

  // $(( )) of numbers and names that hold only numbers: any other name's value is run as arithmetic, a $( ) in it too.
  const arithmetic = (): Word => {
    const end = line.indexOf('))', at)
    const text = end < 0 ? no() : line.slice(at + 3, end)

    if (!/^[\w\s+*/%-]*$/.test(text) || /--|\+\+/.test(text)) no()
    for (const [name] of text.matchAll(/\b[A-Za-z_]\w*/g)) if (names.get(name)?.isDigits !== true) no()
    at = end + 2
    hasSum = true

    return text.includes('-') ? { ...SURE_NUMBER, values: ['7', '-7'], isDigits: false } : SURE_NUMBER
  }

  const substitution = (depth: number): Word => {
    const from = calls.length
    // Names and folders set inside stay inside.
    const outside = [...names]
    const outsideFolders = folders
    const outsideInput = hasInput
    if (++substitutions > MOST_NAMES) no()
    at += 2
    list(depth + 1, ')')
    names.clear()
    outside.forEach(([name, value]) => names.set(name, value))
    folders = outsideFolders
    hasInput = outsideInput

    return printsNumbers(calls.slice(from)) ? NUMBER : MADE
  }

  const word = (depth: number): Word => {
    const from = at
    let values: string[] | undefined = ['']
    let isDigits = true
    let isGlob = false
    let isLoose = false
    let isWritten = false
    let isMade = true
    const add = (text: string, isQuoted = true) => {
      values = joined(values, [text])
      isDigits &&= /^\d*$/.test(text)
      isWritten ||= isQuoted || text !== ''
    }
    const expand = (isQuoted: boolean) => {
      const one = line.startsWith('$((', at) ? arithmetic() : line[at + 1] === '(' ? substitution(depth) : named()
      spend(one.values)
      const isSplit = !isQuoted && !one.isDigits && (one.values === undefined || one.values.some(value => /[\s*?[\\]/.test(value)))

      isLoose ||= !isQuoted && (one.isLoose || isSplit || (one.values?.includes('') ?? false))
      values = isSplit ? undefined : joined(values, one.values)
      isDigits &&= one.isDigits
      isMade &&= one.values !== undefined || one.isMade === true
    }

    while (at < line.length && !/[\s;&|()<>]/.test(line[at]!)) {
      const c = line[at]!
      const next = line[at + 1] ?? ''

      if (c === "'") {
        const end = line.indexOf("'", at + 1)
        add(end < 0 ? no() : line.slice(at + 1, end))
        at = end + 1
      } else if (c === '"') {
        add('')
        for (at++; line[at] !== '"'; ) {
          const inside = line[at] ?? no()
          const then = line[at + 1] ?? ''

          if (inside === '\\' && /["$`\\\n]/.test(then)) {
            add(then === '\n' ? '' : then)
            at += 2
          } else if (inside === '`') no()
          else if (inside === '$' && /[A-Za-z_{(?]/.test(then)) expand(true)
          // $1, $@ and the like are not known, "$[" is old arithmetic, and a line end cut away may put a ( behind it; a $ before
          // anything else is a plain one.
          else if (inside === '$' && (/[\w@*#$![-]/.test(then) || line.startsWith('\\\n', at + 1))) no()
          else {
            add(inside)
            at++
          }
        }
        at++
      } else if (c === '\\') {
        // A line end cut away inside a word: what stands before and behind it is one word.
        if (next === '\n' && !/[ \t]/.test(line[at + 2] ?? ' ')) no()
        add(next === '\n' ? '' : next === '' ? no() : next, next !== '\n')
        at += 2
      } else if (c === '$') {
        if (!/[A-Za-z_{(?]/.test(next)) no()
        expand(false)
      } else if (c === '`') no()
      else {
        isGlob ||= /[*?[{]/.test(c)
        add(c, false)
        at++
      }
    }

    // a<(ls) is one word to a shell.
    if (/^[<>]\(/.test(line.slice(at, at + 2))) no()
    // [ alone is the test, not a pattern.
    isGlob &&= line.slice(from, at) !== '['

    spend(values)

    // A word with a written letter in it does not vanish; one of numbers alone that splits is numbers still.
    return { values, isDigits, isGlob, isLoose: isLoose && !(isWritten && values !== undefined), ...(values === undefined && isMade ? { isMade } : {}) }
  }

  const blanks = () => {
    for (;;) {
      if (line[at] === ' ' || line[at] === '\t') at++
      else if (line.startsWith('\\\n', at)) {
        // Cut away between two signs it makes one of them: & and >, or | and |.
        if (!/(?:^|[ \t\n]|&&|\|\|)$/.test(line.slice(Math.max(0, at - 2), at)) && !/[ \t\n]/.test(line[at + 2] ?? ' ')) no()
        at += 2
      }
      else return
    }
  }

  // Commands up to `end`, or to the end of the line.
  const list = (depth: number, end?: string) => {
    if (depth > MOST_DEPTH) no()

    let blocks = 0
    // The name of each `for` still open, '' for a while.
    const loops: string[] = []
    let isBranch = false
    let isFed = false
    // A pipe into a loop or an `if` reaches every call in it: how many blocks stand open with the outermost of these.
    let fedFrom = 0
    const isInside = hasInput

    for (;;) {
      hasInput = isInside || isFed || fedFrom > 0
      const words: Word[] = []
      const reads: Word[] = []
      const writes: Word[] = []
      const assigned: [string, Word][] = []
      let isClosed = false

      for (;;) {
        blanks()
        const rest = line.slice(at, at + 6)
        const c = rest[0]

        if (c === '#') while (at < line.length && line[at] !== '\n') at++
        if (c === undefined || /^[\n;)|#]/.test(rest)) break

        const dup = /^\d?>&[012-](?=[\s;&|)]|$)/.exec(rest)
        // zsh takes >! for a > of its own.
        const into = /^(?:&>>?|\d?>>?|\d?<)(?![<>(&|!])/.exec(rest)

        if (dup) {
          at += dup[0].length
          continue
        }
        if (into) {
          at += into[0].length
          blanks()
          const file = /[\s;&|()<>]/.test(line[at] ?? '\n') ? no() : word(depth)

          // /dev/tcp opens a connection, and /proc/1/fd/0 answers another program's prompt; so may a file not known.
          if (file.isLoose || file.isGlob || file.values === undefined || (DEVICE.test(file.values.join('\n')) && !/^\/dev\/(?:null|stdout|stderr)$/.test(literal(file) ?? ''))) no()
          if (into[0].endsWith('<')) reads.push(file)
          else if (!literal(file)?.startsWith('/dev/')) writes.push(file)
          continue
        }
        if (rest.startsWith('<(')) {
          // A file the shell makes of what the calls inside print, themselves among the calls.
          substitution(depth)
          if (!/[\s;&|()<>]/.test(line[at] ?? ' ')) no()
          words.push({ values: ['/dev/fd/63'], isDigits: false, isGlob: false, isLoose: false })
          continue
        }
        if (/^[(<>]/.test(rest)) no()
        if (c === '&') break

        const start = at

        if (words.length === 0) {
          const [head = '', name = ''] = /^([A-Za-z_]\w*)=/.exec(line.slice(at, at + 100)) ?? []

          if (head !== '') {
            at += head.length
            const value = word(depth)

            // An assignment is neither split nor matched against files.
            assigned.push([name, value.isGlob ? { ...value, isGlob: false } : value])
            continue
          }
        }

        const one = word(depth)
        const raw = line.slice(start, at)

        // The digits before a > or < are the number of a descriptor, however many: 10>f is no word.
        if (/^\d+$/.test(raw) && /[<>]/.test(line[at] ?? '')) no()
        // {name}> sets that name, and runs a $( ) in its index.
        if (/^\{.*\}$/s.test(raw) && /[<>]/.test(line[at] ?? '')) no()
        // The names these set are counted in the line as written.
        if (words.length === 0 && /^(?:read|for)$/.test(literal(one) ?? '') && raw !== literal(one)) no()

        if (words.length === 0) {
          if (REFUSED.has(raw) || /^[A-Za-z_]\w*(?:\[|\+=)/.test(raw)) no()
          if (SKIPPED.has(raw)) {
            if (assigned.length + writes.length + reads.length > 0) no()
            if (raw === 'done') {
              // Behind a loop that may not have run, or ran in a pipe, its name is empty.
              const name = loops.pop() ?? ''
              const value = names.get(name)
              if (value?.values !== undefined) names.set(name, { ...value, values: [...value.values, ''], isLoose: true })
            }
            if (raw === 'while' || raw === 'until') loops.push('')
            isClosed ||= CLOSES.has(raw)
            blocks += OPENS.has(raw) ? 1 : CLOSES.has(raw) ? -1 : 0
            if (isFed && OPENS.has(raw)) fedFrom ||= blocks
            if (blocks < fedFrom) fedFrom = 0
            isBranch ||= blocks > 0
            continue
          }
        }
        words.push(one)
      }

      const isOwn = isFed || (line[at] === '|' && line[at + 1] !== '|')
      const [program, ...args] = words

      if (program === undefined) {
        // A redirection alone makes a file. One behind done is the loop's.
        if (assigned.length > 0 && (writes.length + reads.length > 0 || isOwn)) no()
        if (writes.length + reads.length > 0) calls.push({ name: ':', words: [], reads, writes, folders, isFed, hasInput })
        assigned.forEach(([name, value]) => setName(name, value, !isBranch))
      } else if (literal(program) === 'for') {
        const name = literal(args[0]) ?? no()
        const items = args.slice(2)

        if (literal(args[1]) !== 'in' || assigned.length + writes.length + reads.length > 0) no()
        blocks++
        if (isFed) fedFrom ||= blocks
        loops.push(name)
        isBranch = true
        const isKnown = items.every(item => item.values !== undefined && !item.isGlob && !item.isLoose)
        const values = isKnown ? items.flatMap(item => item.values!) : undefined

        // Behind the loop it is empty where no word stood to loop over.
        setName(name, items.length > 0 && items.every(item => item.isDigits) ? NUMBER : values !== undefined && values.length <= MOST_VALUES ? { ...UNKNOWN, values } : UNKNOWN, items.length > 0 && isKnown)
      } else {
        // $PY x.py, with PY=... in the line: where that was not run, x.py is the program, a script all the same.
        const isMaybe = program.values?.length === 2 && program.values[1] === '' && !program.isGlob
        const name = programOf(literal(program) ?? (isMaybe ? program.values![0]! : no()), folders)

        if (isMaybe && !INTERPRETER.test(name)) no()
        // date prints TZ as it stands, and a program its locale: neither may hold what is not known.
        if (assigned.some(([one, { values }]) => (LOCALE.test(one) ? values === undefined : !EXPORTED.test(one) || values?.some(holdsElsewhere)))) no()
        if (name === 'export' && !(args.length > 0 && args.every(arg => arg.values?.length === 1 && EXPORTED.test(/^(\w+)=/.exec(arg.values[0]!)?.[1] ?? '') && !holdsElsewhere(arg.values[0]!)))) no()
        if (name === 'read') {
          args.filter(arg => literal(arg) !== '-r').forEach(arg => setName(literal(arg) ?? no(), UNKNOWN, false))
        }
        calls.push({ name, words: args, reads, writes, folders, isFed, hasInput })
        if (name === 'cd') {
          const folder = args.length === 1 && args[0]!.values !== undefined && !args[0]!.isGlob && !args[0]!.isLoose && !args[0]!.values.some(value => /^-|^$/.test(value)) ? args[0] : undefined

          if (folder?.values!.some(value => DEVICE.test(value) || isElsewhere(value))) no()
          folders = folder && folders && [...folders, folder]
        }
      }

      if (end !== undefined && line[at] === end) {
        at++
        return
      }
      if (end === undefined && at >= line.length) return
      const op = /^(?:&&|\|\||\|&?|&|;(?!;)|\n)/.exec(line.slice(at, at + 2))?.[0] ?? no()

      at += op.length
      if (program === undefined && !isClosed && assigned.length + reads.length + writes.length === 0) {
        // The line end behind | or && ends nothing; no other sign stands behind one.
        if (op === '\n') continue
        no()
      }
      // What stands before & is set in a shell of its own.
      if (op === '&') names.forEach((_, name) => names.set(name, UNKNOWN))
      isFed = op === '|' || op === '|&'
      // What follows && or || may not run, to the end of that list.
      isBranch = blocks > 0 || op === '&&' || op === '||' || (isBranch && isFed)
    }
  }

  list(0)

  return calls
}

/** The calls a plain line makes, those in `$( )` and `<( )` among them, or undefined when any part of it is not plain. */
export const plainCalls = (line: string): Call[] | undefined => {
  // Blanks to JavaScript but letters to Bash (a no-break space, say) are left to the full parser too.
  if (line.length > MOST_CHARS || /[\0-\x08\x0b-\x1f\x7f]|(?![ \t\n])\s/.test(line)) return undefined

  // How often each name may be set. Counted in quotes and comments too: one too many only makes a value unknown.
  const flat = line.replaceAll('\\\n', '  ')
  const sets = new Map<string, number>()
  const count = (name: string) => sets.set(name, (sets.get(name) ?? 0) + 1)

  for (const [, name] of flat.matchAll(/(?<![\w$])([A-Za-z_]\w*)=/g)) count(name!)
  for (const [, name] of flat.matchAll(/\bfor\s+([A-Za-z_]\w*)/g)) count(name!)
  for (const [, rest] of flat.matchAll(/\bread\s([^;&|\n]*)/g)) for (const [name] of rest!.matchAll(/[A-Za-z_]\w*/g)) count(name)

  const numeric = new Set([...sets].filter(([, times]) => times > 1).map(([name]) => name))

  try {
    // Each round takes at least one name out.
    for (let round = 0; round < 8; round++) {
      const broken = new Set<string>()
      const calls = read(line, sets, numeric, broken)
      const wrong = [...broken].filter(name => numeric.has(name))

      if (wrong.length === 0) return calls
      wrong.forEach(name => numeric.delete(name))
    }

    return undefined
  } catch (error) {
    if (error instanceof NotPlain) return undefined
    throw error
  }
}

const INTERPRETER = /^(?:python(?:3(?:\.\d+)?)?|node|bash|sh)$/
// Where a dropper puts a program, and what a tool or a guard keeps: python from there is not the system's or the project's own.
const STRAY = /(?:^|[\\/])(?:te?mp|%\w+%|shm|downloads|public|programdata|_?npx|node_modules|hooks|mods|\.(?!\.?[\\/]|v?env)[^\\/]*)[\\/]|~\d/i
const baseOf = (spelled: string, folders: readonly Word[] = []) => {
  const path = spelled.replace(/\\/g, '/')
  const base = path.slice(path.lastIndexOf('/') + 1)
  const name = base.replace(/\.exe$/i, '')

  // cd /tmp; ./venv/bin/python x.py
  if (isElsewhere(path) || STRAY.test(path) || (/^(?![a-z]:)[^/]+\//i.test(path) && texts(folders).some(folder => STRAY.test(`${folder}/`)))) return undefined
  // The system's own only by its bare name or from /bin; python also from an environment or by its whole path.
  return path === base || /^\/(?:usr\/)?bin\/\w+$/.test(path) || (/^python/.test(name) && /^(?:[A-Za-z]:)?\/(?!\/)|(?:^|\/)\.?v?env\w*\/(?:bin|Scripts)\/[\w.]+$/i.test(path)) ? name : undefined
}
const programOf = (spelled: string, folders?: readonly Word[]) => baseOf(spelled, folders) ?? no()
// A file on another machine.
const isElsewhere = (text: string) => /^[\\/]{2}|:\/\//.test(text)
// The same, in a list of folders as well.
const holdsElsewhere = (text: string) => /(?:^|[=:;])[\\/]{2}/.test(text)

const texts = (words: readonly Word[]) => words.flatMap(word => word.values ?? [])
// Its texts are all there, and none that a wildcard finds can read as an option.
const isKnown = (word: Word) => word.values !== undefined && (word.isDigits || !word.isLoose) && !(word.isGlob && word.values.some(value => /^[-*?[{]/.test(value)))
const areKnown = (words: readonly Word[]) => words.every(isKnown)
const none = (pattern: RegExp) => (words: readonly Word[]) => areKnown(words) && !texts(words).some(text => pattern.test(text))
const only = (pattern: RegExp) => (words: readonly Word[]) => areKnown(words) && texts(words).every(text => pattern.test(text))
const always = () => true

// Sed commands that neither run (e, s///e) nor write (w, s///w): addresses with p, d, q and the like, and s with g, p, I and a count.
// The delimiter in a [set] ends nothing (s/[/]/g;s/e;/x/p is one s with the flag e), so a set stands whole and without it;
// one that starts with a ] of its own is left out.
const SED_PATTERN = String.raw`/(?:[^/\\\n[]|\\[^\n]|\[(?!\^?\])(?:\[:\w+:\]|[^\][/\\\n])*\])*/I?`
const SED_ADDRESS = String.raw`(?:\d+(?:~\d+)?|\$|${SED_PATTERN})`
const SED_COMMAND = new RegExp(
  String.raw`^\s*(?:${SED_ADDRESS}(?:\s*,\s*(?:[+~]?\d+|${SED_ADDRESS}))?\s*!?\s*)?(?:[pdq=nNgGhHxDP]|s([/|#,:@!~])(?:(?!\1)[^\\\n[]|\\[^\n]|\[(?!\^?\])(?:\[:\w+:\]|(?!\1)[^\][\\\n])*\])*\1(?:(?!\1)[^\\\n[]|\\[^\n]|\[(?!\^?\])(?:\[:\w+:\]|(?!\1)[^\][\\\n])*\])*\1[gpIi\d]*)\s*(?:[;\n]\s*|$)`,
)

// "$n,$((n+9))p", where the reader's empty or negative number makes a script that sed refuses whole: ,7p and -7,7p.
const NO_SCRIPT = /^(?:-?\d+)?,(?:-?\d+)?[pdq]$/

const isSedScript = (word: Word) =>
  isKnown(word) &&
  !word.isGlob &&
  // Long runs of blanks take SED_COMMAND long.
  word.values!.every(value => {
    if (value.length > 4_000 || /\s{9}/.test(value)) return false
    if (NO_SCRIPT.test(value)) return true
    let rest = value

    while (rest !== '') {
      const command = SED_COMMAND.exec(rest)?.[0]

      if (command === undefined) return false
      rest = rest.slice(command.length)
    }

    return true
  })

const sedReads = (words: readonly Word[]): boolean => {
  let isScripted = false

  for (let i = 0; i < words.length; i++) {
    const text = literal(words[i])

    // One that may vanish would make the next word the script.
    if (!isKnown(words[i]!) || words[i]!.isLoose) return false
    if (/^-[nErsuz]+$|^--(?:quiet|silent|regexp-extended)$/.test(text ?? '')) continue
    if (/^-[nErsuz]*e$/.test(text ?? '')) {
      if (words[i + 1] === undefined || !isSedScript(words[++i]!)) return false
      isScripted = true
    } else if (!isScripted) {
      if (!isSedScript(words[i]!) || words[i]!.values!.some(value => value.startsWith('-') && !NO_SCRIPT.test(value))) return false
      isScripted = true
    } else if (words[i]!.values!.some(value => value.startsWith('-'))) return false
  }

  return isScripted
}

// awk without system(), getline, a pipe, a redirection, @load or an indirect call; || is the one | it may hold. ARGV names files to
// read, SYMTAB is every name, and /inet/ is a connection.
const awkReads = (words: readonly Word[]): boolean => {
  let i = 0

  for (; /^-(?:F|v)/.test(literal(words[i]) ?? ''); i++) if (/^-(?:F|v)$/.test(literal(words[i])!) && literal(words[++i]) === undefined) return false
  const script = literal(words[i])

  return script !== undefined && !/^-/.test(script) && !/system|getline|extension|ARG[VC]|SYMTAB|\/inet|[>@]|(?<!\|)\|(?!\|)|\|{3}/.test(script) && none(/^-|^\/(?:inet|[^\\/]*[*?[{])/)(words.slice(i + 1))
}

// zsh takes a word for arithmetic where a number is due, and runs a $( ) in the index of a name there, or in what the name holds.
const isNumber = (text: string) => /^[-+]?\d*(?:\.\d+)?$/.test(text)
const COUNTED = /^-(?:eq|ne|lt|le|gt|ge|t)$/
// A printf format with a part other than %s, %b, %q, %c and %%, or a width of *.
const PRINTS_NUMBER = /%[-+ #0-9.'$]*(?![-+ #0-9.'$sbqc%])./
const printfReads = (words: readonly Word[]) => {
  const [format, ...rest] = literal(words[0]) === '--' ? words.slice(1) : words

  // -v and %n set a name. A first word that may vanish makes the next one the format.
  return none(/^-v|%[-+ #0-9.*'$hjlLqtzZ]*n/)(words) && format?.isLoose !== true && (!format?.values!.some(text => PRINTS_NUMBER.test(text.replaceAll('%%', ''))) || texts(rest).every(isNumber))
}

const TESTED = /^(?:=|==|!=|-eq|-ne|-lt|-le|-gt|-ge|-nt|-ot|-ef)$/
// -v and -R read a name's index, and run a $( ) in it. A word not known is safe only as what an operator written out compares.
const testReads = (words: readonly Word[]): boolean => {
  const all = words.filter(word => !/^(?:!|\])$/.test(literal(word) ?? ''))

  if (all.some((word, i) => word.isLoose || word.isGlob || (word.values?.some(value => COUNTED.test(value)) && !texts([all[i - 1], all[i + 1]].filter(one => one !== undefined)).every(isNumber)))) return false
  if (all.length === 2) return /^-[a-uw-zA-QS-Z]$/.test(literal(all[0]) ?? '')

  return (all.length === 3 && TESTED.test(literal(all[1]) ?? '')) || none(/^-[vR]$/)(all)
}

const GIT_READS = new Set(['status', 'log', 'show', 'diff', 'rev-parse', 'ls-files', 'ls-tree', 'grep', 'blame', 'merge-base', 'rev-list', 'shortlog', 'describe', 'show-ref', 'for-each-ref', 'check-ignore', 'name-rev'])
// Options, whole or cut short, that write a file or start a program.
const GIT_RUNS = /^--(?:he|o(?:u|p|=|$)|ext(?!ended)|textc|filters|upload|exec)|^-\w*O/

const gitReads = (words: readonly Word[]): boolean => {
  let i = 0

  while (/^(?:-C|--no-pager|-P)$/.test(literal(words[i]) ?? '')) i += literal(words[i]) === '-C' ? 2 : 1
  const verb = literal(words[i]) ?? ''
  const rest = words.slice(i + 1)

  // A folder that may vanish, or be several, makes the next word the verb.
  if (!none(GIT_RUNS)(rest) || words.slice(0, i).some(word => literal(word) === undefined)) return false
  if (verb === 'worktree' || verb === 'stash') return literal(rest[0]) === 'list'
  if (verb === 'branch') return only(/^(?:-a|-r|-v|-vv|--show-current|--list|--all|--remotes)$/)(rest)
  if (verb === 'remote') return only(/^-v$/)(rest)

  return GIT_READS.has(verb)
}

/** The programs that only read and print, each with a check of the words that could make it do more. */
const READERS = new Map<string, (words: readonly Word[]) => boolean>([
  ...'grep egrep fgrep cat head tail cut wc tr ls echo basename dirname nl paste comm cmp diff stat du df nproc uname whoami pwd true false : sleep seq column fold rev tac od md5sum sha256sum realpath readlink jq which cd export read'
    .split(' ')
    .map(name => [name, always] as const),
  ['printf', printfReads],
  ['wait', none(/^-\w*p/)],
  ...['exit', 'break', 'continue'].map(name => [name, only(/^\d*$/)] as const),
  ['test', testReads],
  ['[', testReads],
  ['file', none(/^-\w*[Cf]|^--[cf]/)],
  // -o, -T and a compress program; sort takes options behind its files too.
  ['sort', none(/^-\w*[oT]|^--[octf]/)],
  // Its second file is written.
  ['uniq', only(/^-(?:[cdiuDz]+|[fsw]\d+)$/)],
  ['date', only(/^\+|^-u$/)],
  ['sed', sedReads],
  ['awk', awkReads],
  // supply-chain-guard's full check refuses find . -name pip -name install, and its tests hold it to that.
  ['find', none(/^-(?:exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls|files0-from)$|^pip3?$/)],
  ['git', gitReads],
  ['xargs', words => xargsReads(words)],
])

const GH_READS = /^(?:(?:pr|issue|run|release|workflow|label) list|(?:pr|issue|run|release|repo) view|pr (?:checks|diff|status)|search (?:code|commits|issues|prs|repos))$/
// gh api path: a GET as long as no field, body or method is given. Its own host only.
const apiReads = (words: readonly Word[]): boolean => {
  let paths = 0

  for (let i = 0; i < words.length; i++) {
    const text = literal(words[i])

    if (text === undefined) return false
    if (/^(?:-i|--include|--paginate|--slurp|--silent)$/.test(text)) continue
    if (/^(?:-q|--jq)$/.test(text)) {
      if (/env/i.test(literal(words[++i]) ?? 'env')) return false
    // A file of a repository may be a credential: the caller judges it by its name.
    } else if (/^-|^\/*graphql|\/contents\//i.test(text) || isElsewhere(text) || ++paths > 1) return false
  }

  return paths === 1
}
// jq in gh reads the environment too: env and $ENV.
const ASKS_JQ = /^-\w*q|^--jq/
const readsEnv = (words: readonly Word[]) => texts(words).some(text => ASKS_JQ.test(text)) && words.some(({ values }, i) => values?.some(text => /env/i.test(text)) ?? ASKS_JQ.test(words[i - 1]?.values?.join('\n') ?? ''))
// A word not known (gh run view $r) is at worst --web, which opens the page.
const ghReads = (words: readonly Word[]) => literal(words[0]) === 'api' ? apiReads(words.slice(1)) : GH_READS.test(`${literal(words[0])} ${literal(words[1])}`) && !texts(words).some(text => /^-\w*w|^--web/.test(text)) && !readsEnv(words)

// timeout 60 cmd, with -k and -s before the time.
const unwrapped = (call: Call): Call | undefined => {
  if (call.name !== 'timeout') return call
  let i = 0

  for (; /^-[ks]$/.test(literal(call.words[i]) ?? ''); i += 2) if (!/^[\w.]+$/.test(literal(call.words[i + 1]) ?? '')) return undefined
  const [limit, program, ...words] = call.words.slice(i)
  const [spelled, empty, ...more] = program?.values ?? []

  if (!/^[\d.]+[smh]?$/.test(literal(limit) ?? '') || spelled === undefined || program!.isGlob || more.length > 0) return undefined
  const name = baseOf(spelled, call.folders)

  return name !== undefined && INTERPRETER.test(name) ? (empty === undefined || empty === '' ? { ...call, name, words } : undefined) : literal(program) === name && name !== 'timeout' ? { ...call, name, words } : undefined
}

// A file the script may write settings or history to, or the code of a hook or a guard.
const SETTINGS = /(?:^|[\\/=:,;\s])\.[a-z]|settings|~\d|~$|(?:^|[\\/=,;\s])(?:hooks|mods)(?:[\\/]|$)|claudecode/im
// python -m: the options each may have. Another may write a file, install or load a module; @file holds more options.
const MODULES: Record<string, RegExp> = {
  pytest: /^(?:-[qvxsl]+|-[km]|-r\w+|-n(?:\d+|auto)?|--(?:co|collect-only|lf|last-failed|ff|failed-first|sw|stepwise|no-header|no-summary|strict-markers|(?:tb|maxfail|durations|color|import-mode)(?:=\w+)?))$/,
  unittest: /^-(?:[vqfb]+|[kstp])$/,
  mypy: /^--(?:strict|pretty|ignore-missing-imports|no-error-summary|show-error-codes|no-incremental|check-untyped-defs)$/,
  ruff: /^(?:-q|--(?:quiet|no-cache|diff|statistics|(?:select|ignore|extend-select|output-format|line-length|target-version)(?:=[\w,-]+)?))$/,
  compileall: /^-[qf]+$/,
}
const runsModule = ([module, ...words]: readonly Word[]): boolean => {
  const name = literal(module) ?? ''
  const options = Object.hasOwn(MODULES, name) ? MODULES[name] : undefined

  if (options === undefined || !areKnown(words) || (name === 'ruff' && literal(words[0]) !== 'check')) return false

  // -p no:cacheprovider turns a plugin off; any other -p loads one.
  return words.every((word, i) => word.values!.every(text => (/^[-@]/.test(text) ? options.test(text) || (name === 'pytest' && text === '-p' && /^no:\w+$/.test(literal(words[i + 1]) ?? '')) : !isElsewhere(text))))
}
const SCRIPT = [/^[^-].*\.py$/, /^[^-].*\.[cm]?js$/, /^[^-].*\.sh$/]
// An installed tool started by its own file is that tool, not a script of the project: node_modules/npm/bin/npx-cli.js.
const INSTALLED = /(?:node_modules|(?:site|dist)-packages|corepack|claude-code|\.(?:yarn|pnpm|claude)|[\\/]s?bin|system32|syswow64)[\\/]|~\d/i
// The same for a script in a folder named for its tool, or named for it itself: rimraf/dist/esm/bin.mjs, npm/index.js, yarnpkg.js.
const TOOL_SCRIPT = /(?:^|[\\/])(?:p?np[mx]|yarn[\w-]*|corepack|rimraf|del|del-cli|trash|trash-cli|shx)(?:[\\/]|\.[cm]?js$)|^[\\/]+(?:usr|opt|snap|nix)[\\/]/i
// Programs a guard has rules for: a script told of one may run it, so its words go to the full parser.
const TOOLS =
  /rm_?(?:rf|tree|sync)|\brm_r\b|(?:rmdir|rename)sync|remove_?(?:tree|sync|dir|entry)|copy_?tree|unpack_archive|extract(?:all|todirectory)|zipfile|\b(?:fs|fsp|fse|promises|fileutils|shutil|os|directory)\.[a-z]|terra|tofu|hcp|tfe|cdk|pulumi|atmos|azd|ansible|wipefs|diskpart|fdisk|sgdisk|blkdiscard|clear-disk|[lpv]v(?:remove|reduce)|zpool|vssadmin|wevtutil|mppreference|systemctl|auditctl|iptables|remove-item|dropdb|mysqladmin|sqlite3|sqlcmd|mariadb|easy_install|composer|\b(?:aws|az|gcloud|gsutil|bq|kubectl|helm|sam|eksctl|npm|npx|pnpm|pnpx|yarn|bun|bunx|deno|pip\d*|pipx|uv|uvx|poetry|gem|bundle|cargo|go|brew|choco|scoop|winget|apt|docker|podman|git|gh|rm|rmdir|del|rimraf|shred|dd|mkfs|sudo|curl|wget|ssh|scp|nc|claude|codex|bash|sh|zsh|cmd|pwsh|powershell|eval|exec|schtasks|crontab|reg|find|truncate|packer|vault|conda|mamba|dotnet|ensurepip|perl|ruby|php|make|hub|rsync|robocopy|psql|mysql|mongosh?|redis-cli|zfs|wmic|chmod|chown|pdm)\b(?![\\/])(?<!\.sh)/i
// The same as a whole word: names that also stand in a path or before an ending (a.zip, x.py), and what PowerShell calls its own.
const NAMED_TOOL =
  /(?:^|\s)(?:python[\w.]*|pypy[\w.]*|ipython|py|node|tsx|ts-node|aws(?:v?2|cli\d?|curl)|samcli|setx|export|unset|nix|dnx|yay|apk|zypper|pacman|dnf|yum|msiexec|mas|netlify|ntl|eas|aria2c|bitsadmin|rclone|iwr|irm|iex|rcim|cp|mv|ln|7z|zip|cipher|(?:add|clear|copy|disable|enable|expand|get|invoke|move|new|register|remove|restart|set|start|stop|unregister|update|write)-\w+)(?=\s|$)/i
// What a machine, a shell or an app starts from, wherever it lies, and the names of what guards look for in any word.
const STARTS = /(?:^|[\\/=\s])etc(?:[\\/]|$)|launch(?:agents|daemons|ctl)|systemd|cron|spool|powershell|profile\.ps1|startup|start menu|roaming|application support|programdata|globalroot|env:|win32_|npm_config|(?:user|global)conf|(?:gem|mamba|conda)rc|registertask|(?:package-lock|lockfile)=|anydesk|rustdesk|teamviewer/i
// A variable that may set what a guard or a program does: CLAUDE_CONFIG_DIR, HOME=.
const VARIABLE = /(?<![\w.-])[A-Z][A-Z\d]*_[A-Z\d_]+(?![\w.])|(?:^|\s)[A-Z]{2,}\+?=/m
// A script told of a program may run it, and no list holds every one a guard has rules for (format C:, sc delete x): its words are options,
// numbers, a=1, one letter (W1) or files with an ending (fs.unlinkSync has a longer one). Another word goes to the full parser, a
// folder too: ./wipe is one or a program. So does ./a.b for a shell script.
const NO_PROGRAM = /^(?:-[^\s=]*|[\d.,:]+|\w\d*|[a-z\d-]+=(?:[\d.,:]*|\w\d*|[^\s=,]*\.[a-z]\w*)|[^\s.=][^\s\\/=]*\.[a-z]\w{0,4}|(?=\S*[\\/])[^\s.=][^\s=]*\.[a-z]\w*|\.)$/i
const FILE_HERE = /^\.\.?[\\/]\S*\.[a-z]\w*$/i
// Code, or a file from elsewhere, which a later call may run.
const CODE = /[();<>|&`$]|:\/\//
const PROGRAM_FILE = /\.(?:exe|scr|com|pif|cpl|cmd|bat|ps1|vb[se]|jse|ws[fh]|hta|msix?|appx|dll|ocx|sys|lnk|jar|phar|pyz)$/im
// python x.py, node x.mjs, bash x.sh and python -m pytest: no guard reads the script's own file. No -c code, none on its input, and no
// word that is not known.
const runsScript = ({ name, words, reads, hasInput }: Call): boolean => {
  const kind = name.startsWith('python') ? 0 : name === 'node' ? 1 : 2
  let i = 0

  // A wildcard may find a file named as a tool, but for one of a written ending: *.json.
  if (words.some(word => word.values === undefined || (word.isGlob && !word.values.every(value => /^[^-*?[{][^*?[{]*\*\.\w+$|^\*\.\w+$/.test(value))))) return false
  const told = texts(words).join('\n')

  if ([TOOLS, NAMED_TOOL, STARTS, VARIABLE, SETTINGS, PROGRAM_FILE].some(pattern => pattern.test(told))) return false
  // <(cmd) and /dev/stdin hand it what a call prints. A path on another machine may be a way to one that is not.
  if (DEVICE.test(told) || /^(?:[\\/]{2}|\\\?\?)/m.test(told)) return false
  while (kind === 1 && /^--(?:no-warnings|disable-warning=\w+|experimental-strip-types|test)$/.test(literal(words[i]) ?? '')) i++

  for (; kind === 0 && /^-(?:[BuOsSEIq]+|W)$/.test(literal(words[i]) ?? ''); i++) if (literal(words[i]) === '-W' && literal(words[++i]) === undefined) return false
  const first = words[i]
  // Node's test runner starts the file it is told of, and a shell script may.
  if ((kind === 2 || i > 0) && texts(words).some(value => STRAY.test(value) && /\.js$/i.test(value))) return false

  if (reads.length > 0 || first?.values === undefined || first.isGlob || first.isLoose) return false
  if (kind === 0 && literal(first) === '-m') return runsModule(words.slice(i + 1))

  return !hasInput && first.values.every(value => SCRIPT[kind]!.test(value) && !isElsewhere(value)) && !texts(words).some(value => INSTALLED.test(value) || TOOL_SCRIPT.test(value)) && texts(words.slice(i + 1)).every(value => NO_PROGRAM.test(value) || (kind !== 2 && FILE_HERE.test(value))) && !CODE.test(told)
}

// xargs wc -l: the words it adds are not known, so only a program no word can turn.
const xargsReads = (words: readonly Word[]): boolean => {
  let i = 0

  for (; /^-(?:0|r|0r|r0|[nPL]\d*)$/.test(literal(words[i]) ?? ''); i++) if (/^-[nPL]$/.test(literal(words[i])!) && !/^\d+$/.test(literal(words[++i]) ?? '')) return false
  const program = literal(words[i]) ?? ''

  return READERS.get(program) === always && !/^(?:cd|export|read|:)$/.test(program)
}

export type Allowed = {
  /** `>` into a file of plain output (`isOutput`) is fine. Never beside a script, which may be the file. */
  hasWrites?: boolean
  /** `python x.py` is fine, its words naming none of `TOOLS`. */
  hasScripts?: boolean
  /** `gh pr view` and other GitHub reads are fine. */
  hasGitHub?: boolean
}

// A file no program takes settings, code or a command from: a .txt, .log and the like, its folder and each `cd` before it written
// without a hidden or a short (GIT~1) name, or one zsh fills in (~x is what x holds). Nor in a folder of hooks, of guards or of Claude
// Code's managed settings, or in one that something starts from.
const HIDDEN = /^~[^\\/]|(?:^|[\\/])(?:hooks|claudecode|mods)(?:[\\/]|$)|\.git(?:[\\/]|$)|(?:^|[\\/])\.(?!\.?(?:[\\/]|$))|~\d|[. ](?:[\\/]|$)(?<!(?:^|[\\/])\.\.?[\\/]?)|:/i
const isPath = (text: string) => !isElsewhere(text) && !STARTS.test(text) && !HIDDEN.test(text.replace(/^[A-Za-z]:(?=[\\/])/, ''))
// A folder that Python takes the names of plugins from.
const isOutput = (file: Word) =>
  !file.isGlob &&
  // Repeats of a reserved name in a long path take the last test long.
  file.values?.every(value => value.length <= 1_000 && isPath(value) && /[^\\/.]\.(?:txt|log|out|csv|tsv|diff|patch)$/i.test(value) && !/(?:requirements|constraints|cmakelists|entry_points|top_level|conanfile)[^\\/]*$|-info[\\/]/i.test(value)) === true

// Git Bash keeps the registry, and any system what a process was started with, in files below /proc.
const PROC = /^(?:[^\s|()]*[\\/])?proc(?:[\\/]|$)/i
// A folder of that name in another one, written out: src/proc/a.c, C:/a/proc, HEAD:src/proc/a.c. Nothing behind it leads out again.
const OWN_PROC = /^(?:~[\\/]|[\\/](?:home|users|[a-z])[\\/])?(?:(?!proc[\\/])\w[\w.:@+-]*[\\/])+proc(?:[\\/]|$)(?!.*(?:\.[.*?[]|\{))/i

/** The calls of a line that only reads and prints, or undefined when that is not proven. */
export const readsOnly = (line: string, { hasWrites = false, hasScripts = false, hasGitHub = false }: Allowed = {}): Call[] | undefined => {
  const calls = (plainCalls(line) ?? []).map(unwrapped)
  // Every cd of the line: in a loop, one written later runs before the next round's writes.
  const folders = calls.filter(call => call?.name === 'cd').flatMap(call => (call!.words.length === 1 ? call!.words : [UNKNOWN]))
  const isAtHand = folders.every(folder => folder.values?.every(value => isPath(value) && !/^-|^$|-info$|^(?:[a-z]:)?[\\/]+$/i.test(value)) === true && !folder.isGlob && !folder.isLoose)
  const isInstalled = texts(folders).some(folder => INSTALLED.test(`${folder}/`) || TOOL_SCRIPT.test(`${folder}/`))
  // A file handed to a loop (done < f) is the input of the scripts in it.
  const isRead = calls.some(call => call?.name === ':' && call.reads.length > 0)
  const isScripted = calls.some(call => INTERPRETER.test(call?.name ?? ''))

  return calls.length > 0 &&
    calls.every(call => {
      if (call === undefined || (call.writes.length > 0 && (!hasWrites || isScripted || !isAtHand || !call.writes.every(isOutput)))) return false
      // find prints names alone, and is told of /proc to leave it out; ls does too, but another call may open what it names.
      if (call.name !== 'find' && !(call.name === 'ls' && calls.length === 1) && texts(call.words).some(text => PROC.test(text) && !OWN_PROC.test(text))) return false
      if (INTERPRETER.test(call.name)) return hasScripts && isAtHand && !isInstalled && !isRead && runsScript(call)
      if (call.name === 'gh') return hasGitHub && ghReads(call.words)

      return READERS.get(call.name)?.(call.words) === true
    })
    ? (calls as Call[])
    : undefined
}

/** A Bash call proven to only read, print and run the project's own scripts: nothing in it for a guard of changes to judge. */
export const isPlainRead = (tool: string, command: unknown) =>
  // \u2018 and \u201c are quotes to PowerShell: what they hide from Bash the full parser judges.
  tool === 'Bash' && !/[\u2018-\u201e]/.test(String(command)) && readsOnly(String(command ?? ''), { hasWrites: true, hasScripts: true, hasGitHub: true }) !== undefined
