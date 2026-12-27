// Personal data: US Social Security numbers and payment card numbers, ported from ai-agent-security-toolkit's redact.py
// (us_ssn, payment_card) and dlp.py (the published test values). The same file sits in commit-secret-guard and
// prompt-secret-guard: keep the copies identical.
// What a guard gets: piiAt(text), each kind and where it starts in the text as given. Never the value.
// The text is read as a person reads it: invisible characters (zero-width space, soft hyphen, variation selectors) dropped,
// fullwidth, Arabic-Indic and every other script's digits read as 0-9, every dash read as -, every space as a space.
// Passes, so fixtures and docs can show the shape:
// - The card networks' and processors' published test numbers (4111 1111 1111 1111, Stripe's 4242...), and any number
//   that fails Luhn, has no network's prefix and length, or is grouped unlike a card (4-4-4-4, 4-6-5, 4-6-4).
// - Digits after a decimal point (0.4539380125434538), a run of 13, 14 or 17-19 digits with no separator (a bigint id or a
//   snowflake; a real card of those lengths is rare), and a 4-4-4-4 run in a longer row of 4-digit groups (a 4-digit group on both sides or two on one: ports, a matrix).
// - An SSN that cannot be issued (area 000, 666 or 900-999, group 00, serial 0000) and those printed in ads
//   (078-05-1120, 219-09-9999, 123-45-6789). An ITIN (9xx) is not looked for, nor a bare 9-digit TIN or tax id (an EIN).
// - Spaced, dotted or bare 9-digit SSNs with no SSN label before them (on the line or the one above, or as the CSV/TSV
//   column's header): a row of numbers (256 32 4096) is not one.
// Not read: base64, hex or percent-encoded numbers, a number split across lines or glued to a letter (x4532...), email
// addresses and phone numbers. A bare 9-digit SSN is missed where its label is out of reach: a SQL INSERT's column list
// (INSERT INTO people (name, ssn) VALUES ('Doe', '234567891')), or CSV rows added under a header committed before. Read as a card, wrongly: four or five lone 4-digit numbers in a row whose first four have a
// network's prefix and a valid Luhn sum.

const SSN = 'a US Social Security number'
const CARD = 'a payment card number'

const SAMPLES = new Set([
  '4242424242424242', '4000056655665556', '4111111111111111', '5555555555554444', '2223003122003222', '5200828282828210',
  '5105105105105100', '378282246310005', '371449635398431', '6011111111111117', '6011000990139424', '3056930009020004',
  '36227206271667', '3566002020360505', '6200000000000005', '4012888888881881', '5431111111111111', '6011601160116611',
  '078051120', '219099999', '123456789',
])

// [lowest prefix, highest prefix, lengths], as agentsec has them.
const NETWORKS: readonly (readonly [number, number, readonly number[]])[] = [
  [4, 4, [13, 16, 19]], [51, 55, [16]], [2221, 2720, [16]], [34, 34, [15]], [37, 37, [15]], [6011, 6011, [16, 17, 18, 19]],
  [644, 649, [16, 17, 18, 19]], [65, 65, [16, 17, 18, 19]], [35, 35, [16, 17, 18, 19]], [30, 30, [14, 15, 16, 17, 18, 19]],
  [36, 36, [14, 15, 16, 17, 18, 19]], [38, 39, [14, 15, 16, 17, 18, 19]], [62, 62, [16, 17, 18, 19]],
]

// A plain loop: it runs for every number in a file, and a hook that runs out of time lets the call through.
const luhn = (digits: string) => {
  let sum = 0

  for (let i = 0; i < digits.length; i++) {
    const twice = (digits.charCodeAt(digits.length - 1 - i) - 48) * (i % 2 === 0 ? 1 : 2)
    sum += twice > 9 ? twice - 9 : twice
  }

  return sum % 10 === 0
}

const isCard = (run: string, around: () => [string, string]) => {
  const digits = run.replace(/\D/g, '')

  if (!luhn(digits)) {
    return false
  }

  const groups = run.split(/\D+/).map(group => group.length)
  const last = groups.at(-1) ?? 0
  const isFours = groups.slice(0, -1).every(n => n === 4) && last >= 1 && last <= 4
  // A row of 4-digit numbers (ports, a matrix) goes on past the four groups a card has: a 4-digit group on both sides, or
  // two on one, each set off by one of the card's own separators. One alone is a card's expiry, year or zip, and a group set
  // off otherwise (a TSV's tab around a spaced card) is another field (bypass review, passes 2 and 3).
  const [before, after] = last === 4 && isFours ? around() : ['', '']
  // Up to two groups of exactly 4 digits, each set off by sep, read outward from the card. Plain string checks: no pattern is
  // built from the text (CodeQL).
  const ahead = (sep: string) => {
    let [n, rest] = [0, after]

    for (; n < 2 && rest.startsWith(sep) && /^\d{4}(?!\d)/.test(rest.slice(sep.length)); n++) rest = rest.slice(sep.length + 4)

    return n
  }
  const behind = (sep: string) => {
    let [n, rest] = [0, before]

    for (; n < 2 && rest.endsWith(sep) && /(?:^|[^\d.])\d{4}$/.test(rest.slice(0, -sep.length)); n++) rest = rest.slice(0, -sep.length - 4)

    return n
  }
  const rows = [...new Set(run.match(/\D+/g) ?? [])].map(sep => [ahead(sep), behind(sep)])
  const isRow = rows.some(([ahead = 0, behind = 0]) => (ahead >= 1 && behind >= 1) || ahead >= 2 || behind >= 2)
  // Separators may differ (4532 0151-1283  0366): each is a run of at most 3 spaces, tabs, dots or dashes.
  const grouped = groups.length === 1 ? digits.length === 15 || digits.length === 16 : (isFours && !isRow) || ['4,6,5', '4,6,4'].includes(groups.join())

  return (
    grouped &&
    !SAMPLES.has(digits) &&
    NETWORKS.some(([low, high, lengths]) => {
      const head = +digits.slice(0, String(low).length)

      return head >= low && head <= high && lengths.includes(digits.length)
    })
  )
}

const isSsn = (area: string, group: string, serial: string) =>
  !/^(000|666|9\d\d)$/.test(area) && group !== '00' && serial !== '0000' && !SAMPLES.has(area + group + serial)

// Lazy, so a number written after a card ("<card> 2 items") does not make one too-long run; a rejected run is tried again one
// character on, so a digit glued before a card ("1 <card>") does not hide it. Not after a decimal point (0.4539..., .4539...:
// a float), but after a dot glued to a word (No.<card>). It starts as isCard's networks and groups do (a network's first digits, then
// 4 digits and a separator, or 15 digits in one run), so a file of other numbers is passed over fast.
const CARD_RUN = /(?<![A-Za-z0-9]|(?<![A-Za-z])\.)(?=[2-6]\d{3}(?:[ \t.-]|\d{11}))\d(?:[ \t.-]{0,3}\d){12,18}?(?![A-Za-z0-9]|\.\d)/g
// Dashed, with nothing number-like glued on (a part number 123-45-6789-01 is not one).
const SSN_DASHED = /(?<![A-Za-z0-9]|\d[.-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9]|[.-]\d)/dg
// Not TIN or tax id: a bare 9-digit one is as often an employer's EIN.
const LABEL = String.raw`(?:ssn|socsec|soc[\s_-]*sec(?:[\s_-]*(?:no|num))?|(?<![a-z])social[\s_-]*security(?:[\s_-]*(?:number|num|no))?)(?![a-z])`
// After a label (ssn, userSsn, "social security no.") on the line or the one above, any spelling: dashed, dotted, spaced,
// tabbed, mixed or bare. Not past a , or ; ({"ssn": null, "id": 234567891} is an id).
const SSN_LABELLED = new RegExp(String.raw`${LABEL}[^\d\n,;]{0,20}?(?:\n[^\d\n,;]{0,20}?)?(?<!\d)(\d{3})[-. \t]?(\d{2})[-. \t]?(\d{4})(?!\d)`, 'dgi')
// A header cell: short (a long run of spaces made this quadratic, bypass review), holding a label (SSN#, SSN (9), SSN/TIN,
// Employee's SSN, SSN:).
const HEADER = /^["']?[\p{L}\p{N} .#()/:*'&?_-]{0,40}["']?$/u
const IN_HEADER = new RegExp(LABEL, 'i')
const BARE = /^\s*["']?(\d{3})[-. \t]?(\d{2})[-. \t]?(\d{4})["']?\s*$/

// A row's cells and where each starts, quotes kept whole ("Doe, John" is one cell).
const cellsOf = (line: string, sep: string) => {
  const cells: [string, number][] = []
  let start = 0
  let isQuoted = false

  for (let i = 0; i <= line.length; i++) {
    if (i === line.length || (line[i] === sep && !isQuoted)) {
      cells.push([line.slice(start, i), start])
      start = i + 1
    } else if (line[i] === '"') {
      isQuoted = !isQuoted
    }
  }

  return cells
}

const bareSsn = (cell: string) => {
  const match = BARE.exec(cell)

  return match !== null && isSsn(match[1] ?? '', match[2] ?? '', match[3] ?? '')
}

// The CSV or TSV columns headed by an SSN label: each bare value under them, by where it starts. Also a key/value row
// (Doe,SSN,234567891): a label cell with a bare value right after it.
const inColumn = (text: string) => {
  const found: number[] = []

  if (!IN_HEADER.test(text)) {
    return found
  }

  let columns: number[] = []
  let sep = ''
  let at = 0

  // A header holds its columns until the next header: a short or blank row between (Codex review) does not end it. A row
  // with a bare 9-digit value is data, not a header, whatever its other cells say (bypass review, pass 3).
  for (const line of text.split('\n')) {
    const own = line.includes('\t') ? '\t' : line.includes(',') ? ',' : line.includes(';') ? ';' : line.includes('|') ? '|' : ''
    const mine = own === '' || line.length > 4096 ? [] : cellsOf(line, own)
    const labels = mine.flatMap(([cell], i) => (HEADER.test(cell.trim()) && IN_HEADER.test(cell) ? [i] : []))
    const isData = mine.some(([cell]) => BARE.test(cell))

    labels.forEach(i => {
      const [next = '', start = 0] = mine[i + 1] ?? []
      bareSsn(next) && found.push(at + start)
    })

    if (labels.length > 0 && !isData) {
      // At most 16 columns: a header of a thousand ssn cells must not make every later line slow.
      ;[sep, columns] = [own, labels.slice(0, 16)]
    } else if (columns.length > 0 && line !== '') {
      const cells = cellsOf(line, sep)

      for (const column of columns) {
        const [cell = '', start = 0] = cells[column] ?? []
        bareSsn(cell) && found.push(at + start)
      }
    }

    at += line.length + 1
  }

  return found
}

const ND = /\p{Nd}/u
const DIGITS = new Map<number, string>()
// A digit of any script, read by its place in its run of ten (Unicode keeps each script's 0-9 together and in order).
const digitOf = (code: number) => {
  let back = 0

  while (back < 60 && ND.test(String.fromCodePoint(code - back - 1))) {
    back++
  }

  return String(back % 10)
}

// The text as read, and for each of its characters the index it came from.
const fold = (text: string): [string, number[] | undefined] => {
  if (!/[^\x00-\x7f]/.test(text)) {
    return [text, undefined]
  }

  let out = ''
  const origin: number[] = []

  for (let i = 0; i < text.length; ) {
    const code = text.codePointAt(i) ?? 0
    const ch = String.fromCodePoint(code)
    let read = ch

    if (code >= 128) {
      read = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(ch) ? '' : ch.normalize('NFKC')
      read = /^[\p{Pd}\u2212]$/u.test(read) ? '-' : /^\s$/u.test(read) && read !== '\n' ? ' ' : ND.test(read) && !/^[0-9]$/.test(read) ? (DIGITS.get(code) ?? DIGITS.set(code, digitOf(code)).get(code)) : read.length > 6 ? ch : read
    }

    out += read
    for (let n = 0; n < read.length; n++) origin.push(i)
    i += ch.length
  }

  return [out, origin]
}

const scan = (pattern: RegExp, text: string, valid: (match: RegExpExecArray) => boolean) => {
  const found: number[] = []
  pattern.lastIndex = 0

  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
    if (valid(match)) {
      found.push(match.indices?.[1]?.[0] ?? match.index)
    } else {
      pattern.lastIndex = match.index + 1
    }
  }

  return found
}

// Each piece of personal data the text holds: its kind and where it starts, in order of place. Never the value.
export const piiAt = (text: string): { name: string; index: number }[] => {
  const [read, origin] = fold(text)
  const at = (index: number) => origin?.[index] ?? index
  const ssns = new Set([
    ...scan(SSN_DASHED, read, ([, area = '', group = '', serial = '']) => isSsn(area, group, serial)),
    ...scan(SSN_LABELLED, read, ([, area = '', group = '', serial = '']) => isSsn(area, group, serial)),
    ...inColumn(read),
  ])

  return [
    ...[...ssns].map(index => ({ name: SSN, index: at(index) })),
    ...scan(CARD_RUN, read, match => isCard(match[0], () => [read.slice(Math.max(0, match.index - 16), match.index), read.slice(match.index + match[0].length, match.index + match[0].length + 16)])).map(
      index => ({ name: CARD, index: at(index) }),
    ),
  ].sort((a, b) => a.index - b.index)
}

// The name of each kind the text holds.
export const piiIn = (text: string): string[] => [...new Set(piiAt(text).map(one => one.name))]

export const isPii = (name: string) => name === SSN || name === CARD
