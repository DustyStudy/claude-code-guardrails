// Personal data: US Social Security numbers and payment card numbers, ported from ai-agent-security-toolkit's redact.py
// (us_ssn, payment_card) and dlp.py (the published test values). The same file sits in commit-secret-guard and
// prompt-secret-guard: keep the copies identical.
// What a guard gets: piiAt(text), each kind and where it starts in the text as given. Never the value.
// The text is read as a person reads it: invisible characters (zero-width space, soft hyphen, variation selectors) dropped,
// fullwidth and other compatibility digits folded to 0-9, every dash folded to -, every space to a space.
// Passes, so fixtures and docs can show the shape:
// - The card networks' and processors' published test numbers (4111 1111 1111 1111, Stripe's 4242...), and any number
//   that fails Luhn, has no network's prefix and length, or is grouped unlike a card (4-4-4-4, 4-6-5, 4-6-4).
// - An SSN that cannot be issued (area 000, 666 or 900-999, group 00, serial 0000) and those printed in ads
//   (078-05-1120, 219-09-9999, 123-45-6789).
// - Spaced, dotted or bare 9-digit SSNs with no SSN or TIN label before them: a row of numbers (256 32 4096) is not one.
// Not read: base64, hex or percent-encoded numbers, a number split across lines, email addresses and phone numbers.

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

const luhn = (digits: string) =>
  [...digits].reverse().reduce((sum, c, i) => sum + (i % 2 === 0 ? +c : +c * 2 > 9 ? +c * 2 - 9 : +c * 2), 0) % 10 === 0

const isCard = (run: string) => {
  const digits = run.replace(/\D/g, '')
  const seps = new Set(run.match(/\D+/g) ?? [])
  const groups = run.split(/\D+/).map(group => group.length)
  const last = groups.at(-1) ?? 0
  const grouped =
    seps.size === 0 || (seps.size === 1 && ((groups.slice(0, -1).every(n => n === 4) && last >= 1 && last <= 4) || ['4,6,5', '4,6,4'].includes(groups.join())))

  return (
    grouped &&
    !SAMPLES.has(digits) &&
    luhn(digits) &&
    NETWORKS.some(([low, high, lengths]) => {
      const head = +digits.slice(0, String(low).length)

      return head >= low && head <= high && lengths.includes(digits.length)
    })
  )
}

const isSsn = (area: string, group: string, serial: string) =>
  !/^(000|666|9\d\d)$/.test(area) && group !== '00' && serial !== '0000' && !SAMPLES.has(area + group + serial)

// Lazy, so a number written after a card ("<card> 2 items") does not make one too-long run; a rejected run is tried again one
// character on, so a digit glued before a card ("1 <card>") does not hide it.
const CARD_RUN = /(?<![A-Za-z0-9])\d(?:[ .-]{0,3}\d){12,18}?(?![A-Za-z0-9])/g
// Dashed, with nothing number-like glued on (a part number 123-45-6789-01 is not one).
const SSN_DASHED = /(?<![A-Za-z0-9]|\d[.-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9]|[.-]\d)/g
// After a label (ssn, userSsn, "social security no.", TIN, ITIN), any spelling: dashed, dotted, spaced or bare.
const SSN_LABELLED = /(?:ssn|(?<![a-z])(?:social[\s_-]*security(?:[\s_-]*(?:number|num|no))?|i?tin))(?![a-z])[^\d\n]{0,20}?(?<!\d)(\d{3})([-. ]?)(\d{2})\2(\d{4})(?!\d)/gi

// The text as read, and for each of its characters the index it came from.
const fold = (text: string): [string, number[] | undefined] => {
  if (!/[^\x00-\x7f]/.test(text)) {
    return [text, undefined]
  }

  let out = ''
  const origin: number[] = []

  for (let i = 0; i < text.length; ) {
    const ch = String.fromCodePoint(text.codePointAt(i) ?? 0)
    let read = ch.charCodeAt(0) < 128 ? ch : /[\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(ch) ? '' : ch.normalize('NFKC')
    read = /^[\p{Pd}\u2212]$/u.test(read) ? '-' : /^\s$/.test(read) && read !== '\n' ? ' ' : read.length > 6 ? ch : read
    out += read
    origin.push(...Array<number>(read.length).fill(i))
    i += ch.length
  }

  return [out, origin]
}

const scan = (pattern: RegExp, text: string, valid: (match: RegExpExecArray) => boolean) => {
  const found: number[] = []
  pattern.lastIndex = 0

  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
    if (valid(match)) {
      found.push(match.index + match[0].indexOf(match[1] ?? match[0]))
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
    ...scan(SSN_LABELLED, read, ([, area = '', , group = '', serial = '']) => isSsn(area, group, serial)),
  ])

  return [
    ...[...ssns].map(index => ({ name: SSN, index: at(index) })),
    ...scan(CARD_RUN, read, ([run]) => isCard(run)).map(index => ({ name: CARD, index: at(index) })),
  ].sort((a, b) => a.index - b.index)
}

// The name of each kind the text holds.
export const piiIn = (text: string): string[] => [...new Set(piiAt(text).map(one => one.name))]

export const isPii = (name: string) => name === SSN || name === CARD
