import { Unreadable, unreadable } from './shell'

// The parser (shell.ts) gives a call's decoded arguments, but no redirection targets, and config-guard looks for paths and setting
// names in the line's text. This reads a line left to right as its shell does and writes it back in its plainest spelling, so those
// checks see what the shell will: ~/.claude/sett\ings.json, ~/.$'bashrc' and sett`ings.json spelled out, comments gone, and each
// $( ) and ` ` body on a line of its own.

export type Shell = 'bash' | 'powershell'
export type Reading = {
  /** The line and its nested command lines: one text, or several when together they are longer than the parser reads. */
  texts: string[]
  /** The target of every > and >>, in nested command lines too. */
  targets: string[]
  /** The words the shell fills in a piece of: each such piece between FROM and TO, with the words of its command and its place
   * among them (none for a redirection's target). */
  filled: { word: string; by?: readonly string[]; at: number }[]
  /** Where each << that opens a heredoc stands: not one in quotes or a comment. */
  openers: Set<number>
}

const DEEPEST = 32
// The parser's longest line (MOST in shell.ts).
const LONGEST = 65_536
// A quoted string or heredoc body is read as a command line of its own only when a word of the line names a shell, and this many
// levels deep; a commit or PR message never is.
const DEEPEST_STRING = 4
const MOST_ESCAPED = 2000
const POWERSHELL = /^(.*[\\/])?(pwsh|powershell|iex|invoke-expression)(\.exe)?$/i
const POSIX_SHELL = /^(.*[\\/])?(bash|sh|zsh|dash|ksh|fish|cmd|wsl|eval|ssh|su|xargs|parallel|watch|source|trap)(\.exe)?$/i
const MESSAGE = /^(-a?m|--message|--body|--title)$/
// Whether a command is git's or gh's, whose message is prose, by its first word; undefined for one that only stands before it.
// Words after which git runs another program: a -m behind them is that program's.
export const STARTS_OTHER = /^(bisect|submodule|foreach|(.*[\\/])?(bash|sh|zsh|dash|ksh|fish|cmd|pwsh|powershell)(\.exe)?)$/i
const LEAD = /^(\w+\+?=[\s\S]*|-.*|[{}!&]|sudo|time|nohup|command|builtin|if|then|else|elif|while|until|do)$/
export const messenger = (word: string) => (LEAD.test(word) ? undefined : /^(.*[\\/])?(git|gh)(\.exe)?$/i.test(word))
// A variable that names home stays as it is; any other is empty as far as a glued piece of a path goes (sett${x}ings.json).
const HOME = /^(env:)?(HOME|USERPROFILE|HOMEDRIVE|HOMEPATH)$/i
const VARIABLE: Record<Shell, RegExp> = { bash: /\$(\w+|[@*#?$!-])/y, powershell: /\$((?:\w+:)?\w+|[$?^])/y }
const ASSIGNS = /\$(?:\w+:)?\w+(?=[ \t]*[-+*/%?]{0,2}=(?!=))/y
const MEMBER = /\$(?:\w+:)?\w+(?:\.\w+|\[[^\][\s]{0,64}\])+/y
const TAG = /<<(-?)[ \t]*((?:[^\s;&|()<>'"\\]|\\[^\n]|'[^'\n]*'|"[^"\n]*")+)/y
// Around the name of a variable while its word is put together; '' is a $( ).
const [FROM, TO] = ['\uE000', '\uE001']
/** A filled piece of a word: the variable's name, with % when an expansion changes its value, or nothing for a $( ). */
export const FILLED = new RegExp(`${FROM}([^${FROM}${TO}]*)${TO}`, 'g')
// Around the number of a heredoc body, until it is known whether a shell reads the line's text.
const BODY = '\uE002'
// An unquoted { , and } of a bash word, until its brace lists are written out.
const [OPEN, COMMA, CLOSE] = ['\uE003', '\uE004', '\uE005']
const BRACE: Record<string, string> = { '{': OPEN, ',': COMMA, '}': CLOSE }
const PLAIN_BRACE: Record<string, string> = { [OPEN]: '{', [COMMA]: ',', [CLOSE]: '}' }
const BODIES = new RegExp(`${BODY}(\\d+)${BODY}`, 'g')
// PowerShell's cast of a variable ([System.IO.FileInfo]$f), where a value stands and not a command's argument.
const CAST = new RegExp(`^(?:\\[[A-Za-z][\\w.]*\\])+(?=${FROM})`)
const MARK = new RegExp(`${FROM}([^${FROM}${TO}]*)${TO}`, 'g')
// PowerShell's $( ) is an expression; bash runs what it prints.
const spell = (marked: string, shell: Shell, name = marked.replace(/%$/, '')) => (name === '' ? (shell === 'bash' ? '$SUBSTITUTION' : '$EXPRESSION') : /^\w/.test(name) && !/^null$/i.test(name) ? '${' + name + '}' : `$${name}`)

const ansi = (text: string) =>
  (text
    .replace(/\\(?:x([\da-f]{1,2})|u([\da-f]{1,4})|U([\da-f]{1,8})|([0-7]{1,3})|c[\s\S]|([\s\S]))/gi, (all, x?: string, u?: string, long?: string, octal?: string, kept?: string) => {
      const hex = x ?? u ?? long

      return hex !== undefined ? String.fromCodePoint(Math.min(parseInt(hex, 16), 0x10ffff)) : octal !== undefined ? String.fromCharCode(parseInt(octal, 8) & 0xff) : kept === undefined ? '' : /[nrtv]/.test(kept) ? ' ' : /[abef]/i.test(kept) ? '' : /[\\'"?]/.test(kept) ? kept : all
    })
    .split('\0')[0] ?? '')

// The words a bash word with brace lists stands for: x{a,b{c,d}} is xa xbc xbd. {b..e} is any one character, {1..9} its two ends.
const MOST_LISTED = 1024
const listed = (word: string): string[] => {
  if (!word.includes(OPEN)) return [word.replace(/[\uE003-\uE005]/g, mark => PLAIN_BRACE[mark] ?? '')]

  const pieces = word.match(/[\uE003-\uE005]|[^\uE003-\uE005]+/g) ?? []
  let at = 0
  let size = 0
  const joined = (lefts: string[], rights: string[]) => {
    const all = lefts.length * rights.length > MOST_LISTED ? [] : [...new Set(lefts.flatMap(left => rights.map(right => left + right)))]

    size += all.reduce((sum, one) => sum + one.length, 0)

    if (all.length === 0 || size > LONGEST * 16) throw new Unreadable('a brace list stands for more words than the guard reads')

    return all
  }
  // One list, from after its { to its } (depth 0: the word itself).
  const read = (depth: number): string[] => {
    if (depth > DEEPEST) throw new Unreadable('the command nests too deeply to read')

    const parts: string[][] = []
    let words = ['']

    while (at < pieces.length) {
      const piece = pieces[at++] ?? ''

      if (piece === OPEN) words = joined(words, read(depth + 1))
      else if (depth > 0 && piece === COMMA) {
        parts.push(words)
        words = ['']
      } else if (depth > 0 && piece === CLOSE) {
        if (parts.length > 0) return [...new Set([...parts, words].flat())]

        const [, first, last] = /^([A-Za-z]|-?\d+)\.\.([A-Za-z]|-?\d+)(?:\.\.-?\d+)?$/.exec(words[0] ?? '') ?? []

        return first === undefined || last === undefined ? words.map(one => `{${one}}`) : /\d/.test(first) ? [first, last] : ['?']
      } else words = joined(words, [PLAIN_BRACE[piece] ?? piece])
    }

    // One never closed is no list.
    return depth === 0 ? words : [...parts, words].reduce((lefts, rights, i) => joined(lefts, i === 0 ? rights : rights.map(one => `,${one}`)), ['{'])
  }

  return read(0)
}

// A variable glued to other text in one part of a path adds nothing to it; one that is the whole part stays named.
const settled = (word: string, shell: Shell) =>
  !word.includes(FROM)
    ? word
    : word
        .split(/([\\/\s]+)/)
        .map(part => {
          const rest = part.replace(MARK, '')

          return /\w/.test(rest) ? rest : part.replace(MARK, (_, name: string) => spell(name, shell))
        })
        .join('')

// A word quoted in part is quoted whole: PowerShell tells 'text' from a name.
const quoted = (word: string, wasQuoted: boolean, isWhole = false) => {
  // A script quoted whole that starts with an assignment (bash -c 'v=1; echo $v') is one string, not v='1; echo $v'.
  const [, lead = '', value = word] = isWhole && /^\w+=[^;&|\n]*[;&|\n]/.test(word) ? [] : (/^(-{0,2}\$?[\w:.-]*=)([\s\S]*)$/.exec(word) ?? [])

  return word === '' ? "''" : wasQuoted || /[\s;|&<>()"'`#\\]/.test(value) ? `${lead}'${value.replace(/'/g, '"')}'` : word
}

/** `source` as `shell` reads it. Throws Unreadable for one nested too deeply. */
export const spelled = (source: string, shell: Shell, strings = 0): Reading => {
  // PowerShell takes the typographic quotes as quotes.
  const text = (shell === 'powershell' ? source.replace(/[\u2018-\u201B]/g, "'").replace(/[\u201C-\u201E]/g, '"') : source).replace(/[\uE000-\uE005]/g, '?')
  const targets: string[] = []
  const openers = new Set<number>()
  const filledIn: Reading['filled'] = []
  const nested: string[] = []
  const isPs = shell === 'powershell'
  const inner = new Set<Shell>()
  const scripts: string[] = []
  const bodies: string[] = []
  // Heredoc ends looked for and not found: none after a later << either, so the text is searched once.
  const missing = new Set<string>()
  let previous = ''

  // A word alone (`~/.bashrc` in a message) runs a file and changes none.
  const keep = (body: string) => {
    if (/[\s>,]/.test(body.trim())) nested.push(body)
  }
  const again = (body: string, as: Shell, level: number, isScript = false) => {
    const reading = spelled(body, as, level)

    // A string that is no command line the parser reads (Python code on a line that names sh) stays the argument of a program.
    for (const one of reading.texts) keep(isScript && unreadable(one) !== undefined ? `script-text '${one.replace(/'/g, '"')}'` : one)

    targets.push(...reading.targets)
    filledIn.push(...reading.filled)
  }

  // What a $ or ` at `at` gives its word, and where it ends.
  const filled = (at: number, depth: number): [string, number] => {
    if (depth > DEEPEST) {
      throw new Unreadable('the command nests too deeply to read')
    }

    if (text[at] === '`') {
      let end = at + 1

      while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1

      if (end >= text.length) return ['', at + 1]

      const body = text.slice(at + 1, end).replace(/\\([\\`$])/g, '$1')

      if (strings >= DEEPEST_STRING) keep(body)
      else again(body, shell, strings + 1)

      return [`${FROM}${TO}`, end + 1]
    }

    if (text[at + 1] === '(' || (!isPs && text[at + 1] === '{' && /[\s|]/.test(text[at + 2] ?? ''))) {
      const body = run(at + 2, text[at + 1] === '(' ? ')' : '}', depth + 1)

      keep(body.out)

      return [`${FROM}${TO}`, body.end + 1]
    }

    if (text[at + 1] === '{') {
      const name = /^[!#]?[\w:]*/.exec(text.slice(at + 2, at + 130))?.[0].replace(/:$/, '') ?? ''
      const from = at + 2 + name.length
      const [rest, end] = within(from, '}', depth + 1)
      const value = /^:?[-=]([\s\S]*)$/.exec(rest)?.[1]

      // ${env:X} = 1 sets X, as $env:X = 1 does.
      if (isPs && /^[ \t]*[-+*/%?]{0,2}=(?!=)/.test(text.slice(end + 1, end + 40))) return [`$${name}${rest}`, end + 1]

      return [HOME.test(name) ? `\${${name}}` : isPs || value === undefined ? `${FROM}${name}${rest === '' ? '' : '%'}${TO}` : value, end + 1]
    }

    VARIABLE[shell].lastIndex = at
    const [all, name = ''] = VARIABLE[shell].exec(text) ?? []

    return all === undefined ? ['$', at + 1] : [HOME.test(name) ? all : `${FROM}${name}${TO}`, at + all.length]
  }

  // The inside of "..." or ${x:-...} from `at` to its closing character.
  const within = (at: number, close: string, depth: number): [string, number] => {
    let out = ''

    while (at < text.length && (text[at] !== close || (isPs && close === '"' && text[at + 1] === '"'))) {
      const char = text[at] ?? ''
      const next = text[at + 1] ?? ''

      if (isPs && char === '`') {
        const code = /^`u\{([\da-f]{1,5})\}/i.exec(text.slice(at, at + 9))

        out += code ? String.fromCodePoint(parseInt(code[1] ?? '', 16)) : /[nrtv\s]/.test(next) ? ' ' : /[0abef]/.test(next) ? '' : next
        at += code ? code[0].length : 2
      } else if (isPs && char === '"') {
        out += '"'
        at += 2
      } else if (!isPs && char === '\\') {
        out += next === '\n' ? '' : /["\\$`}]/.test(next) ? next : `\\${next}`
        at += 2
      } else if (close === '}' && (char === '"' || char === "'")) {
        // The quotes of a default (${x:-"a b"}) are not part of it.
        at++
      } else if (char === '$' || (!isPs && char === '`')) {
        const [piece, end] = filled(at, depth)

        out += piece
        at = end
      } else {
        out += char
        at++
      }
    }

    return [out, at]
  }

  // The commands from `at` to an unopened `close`, or the end.
  const run = (at: number, close: string, depth: number): { out: string; end: number } => {
    if (depth > DEEPEST) {
      throw new Unreadable('the command nests too deeply to read')
    }

    const waiting: { tag: string; mark: string; isQuoted: boolean; isDash: boolean }[] = []
    let out = ''
    let word = ''
    let isOpen = false
    let wasQuoted = false
    let isWhole = false
    let isTarget = false
    let isGit: boolean | undefined
    let said: string[] = []
    let parens = 0
    const endCommand = () => {
      isGit = undefined
      said = []
    }

    const add = (piece: string, end: number) => {
      word += piece
      isOpen = true
      at = end
    }
    const endWord = () => {
      if (!isOpen) return

      for (const [i, one] of listed(word).entries()) {
        const value = settled(one, shell)

        if (isTarget) targets.push(value)
        out += `${i === 0 ? '' : ' '}${quoted(value, wasQuoted, isWhole)}`

        if (POSIX_SHELL.test(value)) inner.add('bash')
        if (POWERSHELL.test(value)) inner.add('powershell')

        const isProse = isGit && (MESSAGE.test(previous) || /^--(message|body|title)=/.test(value))

        if (/\s/.test(value) && !isProse) scripts.push(value)
        // Text with blanks is a path only where it is written to or starts as one.
        if (one.includes(FROM) && !isProse && (isTarget || !/\s/.test(value) || /^([~/\\.]|[a-z]:)/i.test(value))) filledIn.push({ word: isPs && !isTarget && (said.every(before => /^[[$]/.test(before)) || /=$/.test(said.at(-1) ?? '')) ? one.replace(CAST, '') : one, at: said.length, ...(isTarget ? {} : { by: said }) })

        if (!isTarget) said.push(value)

        isGit = isGit && !isProse && STARTS_OTHER.test(value) ? false : (isGit ?? messenger(value))
        previous = value
      }

      word = ''
      isOpen = false
      wasQuoted = false
      isWhole = false
      isTarget = false
    }

    while (at < text.length) {
      const char = text[at] ?? ''
      const next = text[at + 1] ?? ''

      if (close !== '' && char === close && parens === 0 && (close === ')' || !isOpen)) break

      if (char === "'" || (!isPs && char === '$' && next === "'")) {
        const isAnsi = char === '$'
        let end = at + (isAnsi ? 2 : 1)

        while (end < text.length && (text[end] !== "'" || (isPs && text[end + 1] === "'"))) end += (isAnsi && text[end] === '\\') || text[end] === "'" ? 2 : 1

        const body = text.slice(at + (isAnsi ? 2 : 1), end)

        wasQuoted = true
        isWhole ||= !isOpen

        // One never closed is dropped, so what follows it is still read.
        if (end < text.length) add(isAnsi ? ansi(body) : isPs ? body.replace(/''/g, "'") : body, end + 1)
        else at++
      } else if (char === '"' || (!isPs && char === '$' && next === '"')) {
        const [body, end] = within(at + (char === '$' ? 2 : 1), '"', depth)

        // No shell runs such a line, and every later reading of it would look for that quote's end from each \" again.
        if (!isPs && strings === 0 && end >= text.length && (text.match(/\\"/g) ?? []).length > MOST_ESCAPED) throw new Unreadable('a quote is never closed')

        wasQuoted = true
        isWhole ||= !isOpen
        add(body, end + 1)
      } else if (isPs && char === '@' && /['"]/.test(next) && /^[ \t]*\r?\n/.test(text.slice(at + 2, at + 260))) {
        // A here-string.
        const end = text.indexOf(`\n${next}@`, at + 2)

        add(text.slice(at + 2, end < 0 ? text.length : end).trim(), end < 0 ? text.length : end + 3)
      } else if (isPs && char === '\\' && next === ';' && !isOpen && /\{\}[ \t]{0,8}$/.test(text.slice(Math.max(0, at - 12), at))) {
        // The end of find's -exec, typed in a tab that may be either shell's: not the root folder.
        add(';', at + 2)
      } else if (char === (isPs ? '`' : '\\')) {
        const code = isPs ? /^`u\{([\da-f]{1,5})\}/i.exec(text.slice(at, at + 9)) : null

        if (next === '\n' || next === '\r') {
          if (isPs) endWord()
          out += isPs ? ' ' : ''
          at += next === '\r' ? 3 : 2
        } else {
          add(code ? String.fromCodePoint(parseInt(code[1] ?? '', 16)) : isPs && /[nrtv]/.test(next) ? ' ' : isPs && /[0abef]/.test(next) ? '' : next, at + (code ? code[0].length : 2))
        }
      } else if (char === '$') {
        // $d="..." sets d, and PowerShell's $_.Length is a property, not a name with text glued to it.
        ASSIGNS.lastIndex = at
        MEMBER.lastIndex = at
        const whole = (!isOpen && ASSIGNS.exec(text)) || (isPs && MEMBER.exec(text))

        if (whole) add(whole[0], at + whole[0].length)
        else add(...filled(at, depth))
      } else if (char === '`') {
        add(...filled(at, depth))
      } else if (char === '#' && !isOpen) {
        const end = text.indexOf('\n', at)

        at = end < 0 ? text.length : end
      } else if (isPs && char === '<' && next === '#') {
        const end = text.indexOf('#>', at + 2)

        endWord()
        at = end < 0 ? text.length : end + 2
      } else if (char === '<' && next === '<' && text[at + 2] !== '<' && text[at - 1] !== '<') {
        TAG.lastIndex = at
        const opener = TAG.exec(text)

        endWord()

        if (opener === null) {
          out += '<<'
          at += 2
        } else {
          const written = opener[2] ?? ''
          const tag = written.replace(/\\([\s\S])|\$?'([^']*)'|\$?"([^"]*)"/g, (_, one?: string, two?: string, three?: string) => one ?? two ?? three ?? '')
          const isQuoted = /['"\\]/.test(written)
          const mark = /^\w+$/.test(tag) ? tag : 'EOF'

          openers.add(at)
          waiting.push({ tag, mark, isQuoted, isDash: opener[1] === '-' })
          out += isQuoted ? `<<'${mark}'` : `<<${mark}`
          at += opener[0].length
        }
      } else if (char === '\n' && waiting.length > 0) {
        endWord()

        for (const { tag, mark, isQuoted, isDash } of waiting.splice(0)) {
          const wanted = `${isDash}${close}${tag}`
          let line = missing.has(wanted) ? text.length + 1 : at + 1
          let end = -1

          while (line <= text.length && end < 0) {
            const stop = text.indexOf('\n', line)
            const one = text.slice(line, stop < 0 ? text.length : stop).replace(/\r$/, '')

            if ((isDash ? one.replace(/^\t+/, '') : one) === tag || (close === ')' && one.startsWith(`${tag})`))) end = line
            else if (stop < 0) break
            else line = stop + 1
          }

          // One never closed is no heredoc: its lines are read as commands.
          if (end < 0) {
            missing.add(wanted)
            continue
          }

          const body = text.slice(at + 1, Math.max(at + 1, end - 1))

          out += `\n${BODY}${bodies.length}${BODY}\n${mark}`
          bodies.push(body)
          scripts.push(body)

          // An unquoted body runs its substitutions, as a string in double quotes does.
          if (!isQuoted && strings < DEEPEST_STRING && /`|\$[({]/.test(body)) again(`: "${body.replace(/(?<!\\)"/g, isPs ? '`"' : '\\"')}"`, shell, strings + 1)

          at = text.indexOf(tag, end) + tag.length
        }

        if (text[at] === '\n') {
          out += '\n'
          at++
        }
      } else if (/\s/.test(char)) {
        endWord()
        if (char === '\n') endCommand()
        out += char
        at++
      } else if (/[;|&()<>]/.test(char) || (isPs && /[{}]/.test(char))) {
        const wasTarget = isTarget && !isOpen

        endWord()
        if (!/[<>]/.test(char)) endCommand()
        parens += char === '(' ? 1 : char === ')' ? -1 : 0
        parens = Math.max(0, parens)
        isTarget = char === '>' || (wasTarget && /[&|]/.test(char))
        out += char
        at++
      } else {
        add(isPs ? char : (BRACE[char] ?? char), at + 1)
      }
    }

    endWord()

    return { out, end: at }
  }

  const { out } = run(0, '', 0)
  const readsAgain = strings < DEEPEST_STRING && inner.size > 0
  const whole = [out, ...nested].map(one => one.replace(BODIES, (_, i: string) => (readsAgain ? '' : (bodies[Number(i)] ?? ''))))

  nested.length = 0

  for (const as of readsAgain ? inner : []) {
    // cmd's ^ escapes the next character.
    for (const script of scripts) again(/\bcmd\b/i.test(text) ? script.replace(/\^(?=\S)/g, '') : script, as, strings + 1, true)
  }

  // shortcut: past that length a nested line is read apart from a cd in the line around it; carry the cd over if it matters.
  const texts = whole.slice(0, 1)

  for (const one of [...whole.slice(1), ...nested]) {
    const joined = `${texts.at(-1)}\n${one}`

    if (joined.length > LONGEST) texts.push(one)
    else texts[texts.length - 1] = joined
  }

  return { texts, targets, filled: filledIn, openers }
}
