// Text a tr, sed or rev changes on its way to a shell, read as it comes out: echo 'ls@git reset --hard' | tr @ '\n' | sh.
// Edit shared/tr.ts, then run node scripts/sync-shared.mjs: each mod that needs it carries a copy.
// trReadings(command): other readings of the command to judge beside the one written; none when nothing in it changes text, and
// undefined when the stages make more text than a command may hold (a sed that doubles it twelve times), which nobody can read.
// shortcut: 50 such stages, and text the command itself holds. awk, cut, a sed pattern that is no plain text and tr -c are not worked
// out; do them if one is seen.

const WORD = String.raw`(?:\$?'[^']{0,300}'|"[^"]{0,300}"|(?:\\.|[^\s"'\\|;&<>()\x60]){1,300})`
// One such stage, with the | before it or, as the first of its line, with what it reads from a here-string or a file.
const STAGE = new RegExp(String.raw`(\|&?\s*|(?<=^|[;&\n({]\s{0,9}))(?:(g?tr|g?sed)((?:[ \t]{1,9}${WORD}){1,5})|(rev))(?=[ \t]*(?:[|<>;&\n)}]|$))`)
// What may run the text a stage prints.
const RUNS = /\||[<>]\(|\$\(|\x60|\b(?:eval|source|iex|invoke-expression)\b/i

const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', f: '\f', v: '\v' }
const plain = (word: string) => {
  const isAnsi = word.startsWith("$'")
  const text = word.replace(/^\$?(["'])([\s\S]*)\1$/, '$2')

  // A bare \n reaches the program as n.
  return isAnsi || text !== word ? text : text.replace(/\\(.)/g, '$1')
}
const decoded = (text: string) => text.replace(/\\([0-7]{1,3})|\\(.)/g, (_, octal?: string, char = '') => (octal === undefined ? (ESCAPES[char] ?? char) : String.fromCharCode(parseInt(octal, 8))))
// The characters of a tr set: a-z, [:lower:], \n.
const setOf = (text: string) => {
  const spelled = decoded(text.replace(/\[:lower:\]/g, 'a-z').replace(/\[:upper:\]/g, 'A-Z').replace(/\[:(?:space|blank):\]/g, ' \\t\\n'))

  return [...spelled.replace(/([\s\S])-([\s\S])/g, (whole, from: string, to: string) => {
    const [low, high] = [from.charCodeAt(0), to.charCodeAt(0)]

    return high < low || high - low > 300 ? whole : String.fromCharCode(...Array.from({ length: high - low + 1 }, (_, i) => low + i))
  })]
}

type Change = { mark?: string; change: (text: string) => string }
const changeOf = (program: string | undefined, args = ''): Change | undefined => {
  if (program === undefined) {
    return { change: text => text.split('\n').map(line => [...line].reverse().join('')).join('\n') }
  }

  const words = [...args.matchAll(new RegExp(WORD, 'g'))].map(([word]) => word)

  if (/tr$/.test(program)) {
    const isOption = (word: string) => /^-(?:[a-zA-Z]|-[a-z])/.test(word)
    const options = words.filter(isOption).join('')
    const [from, to = []] = words.filter(word => !isOption(word)).map(word => setOf(plain(word)))

    if (from === undefined || /c(?!har)/i.test(options.replace(/--(?:delete|squeeze-repeats|truncate-set1)/g, ''))) {
      return undefined
    }

    const isSqueezed = /-[a-zA-Z]*s|--sq/.test(options)
    const isDelete = /-[a-zA-Z]*d|--de/.test(options) || (to.length === 0 && !isSqueezed)
    const map = new Map(isDelete || to.length > 0 ? from.map((char, i) => [char, isDelete ? '' : (to[i] ?? to.at(-1) ?? '')]) : [])
    // -s takes out the repeats of its last set: tr -s t makes git of gitt.
    const once = new Set(isSqueezed ? (to.length > 0 ? to : from) : [])

    return {
      mark: from.length === 1 ? from[0] : undefined,
      change: text => {
        const made = [...text].map(char => map.get(char) ?? char).join('')

        return once.size === 0 ? made : [...made].filter((char, i, all) => char !== all[i - 1] || !once.has(char)).join('')
      },
    }
  }

  // s/@/\n/g, one or more in a row, each of a plain text.
  const changes = words
    .filter(word => !/^-/.test(word))
    .flatMap(word => plain(word).split(/;(?=\s*s\W)/))
    .map(script => /^\s*s([^\w\s])((?:\\.|(?!\1).)+)\1((?:\\[\s\S]|(?!\1)[\s\S])*)\1[gIi\d]*\s*$/.exec(script))
  const steps = changes.flatMap(found => {
    const mark = (found?.[2] ?? '').replace(/\\([^\w])/g, '$1')

    return found === null || mark === '' || /[[\]*^$]|\\/.test(mark) ? [] : [[mark, decoded(found[3] ?? '')] as const]
  })

  return steps.length === 0 || steps.length < changes.length
    ? undefined
    : { mark: steps.length === 1 ? steps[0]?.[0] : undefined, change: text => steps.reduce((all, [mark, into]) => within(all.replaceAll(mark, into)), text) }
}

// The parser reads no longer a command either.
const MOST_TEXT = 64 * 1024
// Nor is more than this changed in all: fifty stages over a 60 KB text took seconds.
const MOST_WORK = 4 * 1024 * 1024
let work = 0
class TooLong extends Error {}
const within = (text: string) => {
  work += text.length

  if (text.length > MOST_TEXT || work > MOST_WORK) {
    throw new TooLong()
  }

  return text
}

// Where the pipeline that ends at a place starts: after the last ; && || or newline outside quotes and brackets, or the bracket or $( it
// stands in. One that ends a loop or an if (done | tr) starts with the line that holds it.
const pipelineStart = (text: string, end: number) => {
  // Each group open, with the character that opened it, its own start and that of its last pipeline.
  const open: { by: string; from: number; at: number }[] = [{ by: '', from: 0, at: 0 }]
  const enter = (by: string, at: number) => open.push({ by, from: at, at })
  const top = () => open.at(-1) ?? { by: '', from: 0, at: 0 }
  const leave = (by: string) => top().by === by && open.length > 1 && open.pop()

  for (let i = 0; i < end; i++) {
    const char = text[i] ?? ''
    const isQuoted = top().by === '"'

    if (char === '\\') {
      i++
    } else if (char === '"') {
      isQuoted ? leave('"') : enter('"', i + 1)
    } else if (char === '\x60') {
      top().by === '\x60' ? leave('\x60') : enter('\x60', i + 1)
    } else if (char === '(' && (!isQuoted || text[i - 1] === '$')) {
      enter(')', i + 1)
    } else if (isQuoted && !/[;\n&|]/.test(char)) {
      continue
    } else if (char === "'") {
      const close = text.indexOf("'", i + 1)
      i = close < 0 ? i : close
    } else if (char === '{' && /\s/.test(text[i + 1] ?? '')) {
      enter('}', i + 1)
    } else if (char === ')' || char === '}') {
      leave(char)
    } else if (/[;\n]/.test(char) || (/[&|]/.test(char) && text[i + 1] === char)) {
      // A newline after a | goes on.
      if (char !== '\n' || !/\|&?\s*$/.test(text.slice(Math.max(0, i - 20), i))) {
        top().at = i + 1
      }
    }
  }

  const { by, from, at } = top()

  return /^\s*(?:done|fi|esac)\b/.test(text.slice(at, at + 40)) ? from : at
}
// The text before a stage with the change done to what is piped into it, and to the value of each variable that pipeline names.
const changedBefore = (before: string, change: (text: string) => string) => {
  const start = pipelineStart(before, before.length)
  const piped = before.slice(start)
  const names = new Set([...piped.matchAll(/\$\{?(\w{1,60})/g)].map(([, name = '']) => name))
  const earlier = names.size === 0 ? before.slice(0, start) : before.slice(0, start).replace(/(?<![\w$])(\w{1,60})=("[^"]{0,2000}"|'[^']{0,2000}'|[^\s;&|"'()]{1,2000})/g, (whole: string, name: string, value: string) => (names.has(name) ? `${name}=${change(value)}` : whole))

  return earlier + change(piped)
}
// The text after a stage that is the first of its line: to the end of its pipeline, or all of it for a heredoc.
const changedAfter = (after: string, change: (text: string) => string) => {
  const end = /<<(?!<)/.test(after) ? after.length : (/^(?:"[^"]*"|'[^']*'|[^"';\n&|]|\|(?!\|)|&(?!&))*/.exec(after)?.[0].length ?? 0)

  return change(after.slice(0, end)) + after.slice(end)
}
// The word that ends the heredoc the last line opens.
const heredocOf = (before: string) => /(?<!<)<<(?!<)-?[ \t]*["']?\\?(\w+)/.exec(before.slice(before.lastIndexOf('\n') + 1))?.[1]
const isHeredocOpen = (before: string) => heredocOf(before) !== undefined
const changedHeredoc = (before: string, after: string, change: (text: string) => string) =>
  after.replace(new RegExp(String.raw`\n(?:[\s\S]*?\n)??[ \t]*${heredocOf(before) ?? ''}(?=\s|$)|\n[\s\S]*$`), change)
const plainly = (text: string) =>
  text
    .replace(/<<</g, '')
    .replace(/<<-?\s*["']?\w+["']?/g, '')
    .replace(/(?<=^|[;&|\n({]\s{0,9}|\s)(?:echo|printf|cat)\s+(?:-[a-zA-Z]+\s+)?/g, '')
    .replace(/["']/g, '')
    .trim()

export const trReadings = (command: string): string[] | undefined => {
  work = 0

  try {
    return readings(command)
  } catch (error) {
    if (error instanceof TooLong) {
      return undefined
    }

    throw error
  }
}

const readings = (command: string): string[] => {
  // pwd | tr / '\n' at the end of a plain line only prints.
  if (!/tr|sed|rev/.test(command) || !STAGE.test(command) || !RUNS.test(command.replace(new RegExp(String.raw`${STAGE.source}\s*$`), ''))) {
    return []
  }

  // The command with each change done to all the text before it, for a mark that is part of no word; and only the text itself.
  let marked = command
  let printed = command
  let isMarked = false
  const all: Change[] = []
  // The same with every change done, for a line whose stages all read a pipe and which writes no file a later statement could read back.
  let scoped = command
  let isApart = !/>(?![&(]|[ \t]*\/dev\/null)/.test(command)

  for (let i = 0, from = 0; i < 50; i++) {
    const found = STAGE.exec(printed.slice(from))

    if (found === null) {
      break
    }

    const [whole, pipe = '', program, args, rev] = found
    const at = from + found.index
    const one = program === undefined && rev === undefined ? undefined : changeOf(program, args)

    if (one === undefined) {
      from = at + whole.length
      continue
    }

    all.push(one)
    printed = printed.slice(0, at) + (pipe === '' ? 'cat' : '') + printed.slice(at + whole.length)

    if (one.mark !== undefined && /^[^\w\s"'\\]+$/.test(one.mark)) {
      const place = marked.indexOf(whole)

      if (place >= 0) {
        const [before, after] = [marked.slice(0, place), marked.slice(place + whole.length)]
        // What it reads may stand after it: a here-string, or a heredoc's lines.
        marked = within(pipe === '' ? `${before}cat${changedAfter(after, one.change)}` : changedBefore(before, one.change) + (isHeredocOpen(before) ? changedHeredoc(before, after, one.change) : after))
        isMarked = true
      }
    }

    const place = isApart ? scoped.indexOf(whole) : -1

    if (place >= 0) {
      const before = scoped.slice(0, place)
      isApart = pipe !== '' && !isHeredocOpen(before)
      scoped = within(changedBefore(before, text => one.change(plainly(text))) + scoped.slice(place + whole.length))
    }
  }

  if (all.length === 0) {
    return []
  }

  const changed = (text: string) => within(all.reduce((made, { change }) => within(change(made)), text))
  const withoutShells = (text: string) => text.replace(/\s*\|&?\s*(?:sudo\s+)?(?:\S*\/)?(?:ba|z|da|k|a)?sh\b[^\n]*/g, '')
  // What a shell at the end of the line is handed, as its own command line.
  const text = isApart ? plainly(withoutShells(scoped)) : changed(plainly(withoutShells(printed)))
  // What xargs is handed: echo x/home | tr -d x | xargs rm -rf is echo /home | xargs rm -rf.
  const xargs = printed.search(/\|&?\s*(?:sudo\s+)?g?xargs\s/)
  const words = xargs < 0 ? '' : changed(plainly(printed.slice(0, xargs).replace(/^[\s\S]*(?:[;\n]|&&|\|\|)/, '')))
  const isRun = /\|&?\s*(?:sudo\s+)?(?:\S*\/)?(?:env\s+)?(?:ba|z|da|k|a)?sh\b|<\(|\b(?:eval|source|iex|invoke-expression|pwsh|powershell)\b|\bsh\s+-c\b/i.test(command)

  return [...(isMarked && marked !== command ? [marked] : []), ...(isRun ? [text] : []), ...(/^[\w./~$ \n:@%+=,-]+$/.test(words) ? [`echo ${words.replace(/\s+/g, ' ')} ${printed.slice(xargs)}`] : [])]
}
