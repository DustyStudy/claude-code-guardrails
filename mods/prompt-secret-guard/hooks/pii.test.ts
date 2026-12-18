import { expect, test } from 'claude-code/testing'

// Personal data in a prompt is sent with a warning, not dropped: it is the person's own to share. Built at run time, so the
// fixtures are no person's data to a scanner.
const luhn = (head: string) => {
  const sum = [...head].reverse().reduce((total, c, i) => total + (i % 2 === 0 ? (+c * 2 > 9 ? +c * 2 - 9 : +c * 2) : +c), 0)

  return `${head}${(10 - (sum % 10)) % 10}`
}
const VISA = luhn(['4532', '0151', '1283', '036'].join(''))
const SSN = ['536', '22', '8741'].join('-')
const GITHUB = `${'ghp'}_${'a1B2c3D4e'.repeat(4)}`

const submit = async ($: Parameters<Parameters<typeof test>[1]>[0], on: Parameters<Parameters<typeof test>[1]>[1], text: string) => {
  const toasts: string[] = []
  let hasEntered = false
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('prompt.submit', (_, e) => {
    hasEntered = true

    return { text: e.text }
  })

  const result = await $.prompt.submit({ text })

  return { result, hasEntered, toast: toasts.join('\n') }
}

// prompt, and what the warning names (undefined: no warning)
const PROMPTS: readonly (readonly [string, RegExp | undefined])[] = [
  [`why does the form reject ${VISA}?`, /a payment card number at line 1, column 26/],
  [`customer:\n  ssn: ${SSN}`, /a US Social Security number at line 2, column 8/],
  [`ssn ${SSN.replace(/-/g, '')} and card ${VISA.match(/.{4}/g)?.join(' ')}`, /Social Security number at line 1, column 5; a payment card number at line 1, column 24/],
  [`id\u200b ${[...SSN].join('\u200b')}`, /a US Social Security number at line 1, column 5/],
  ['test with 4111 1111 1111 1111 and 078-05-1120', undefined],
  ['build 1734567890123, uuid 12345678-1234-1234-1234-123456789012, call 415-555-2671', undefined],
]

for (const [text, warning] of PROMPTS) {
  test(`pii prompt ${warning === undefined ? 'passes quietly' : 'is sent with a warning'}: ${text.slice(0, 40)}`, async ($, on) => {
    const { result, hasEntered, toast } = await submit($, on, text)

    expect(result.drop).toBeUndefined()
    expect(hasEntered).toBe(true)

    if (warning === undefined) {
      expect(toast).toBe('')
    } else {
      expect(toast).toMatch(warning)
      expect(toast).toMatch(/It was sent/)
      expect(toast.includes(VISA) || toast.includes(SSN) || toast.includes(VISA.slice(4, 12))).toBe(false)
    }
  })
}

test('a secret beside personal data still drops the prompt', async ($, on) => {
  const { result, hasEntered } = await submit($, on, `${SSN} ${GITHUB}`)

  expect(hasEntered).toBe(false)
  expect(result.drop).toMatch(/GitHub token/)
})

test('a toast that fails does not drop the prompt', async ($, on) => {
  let hasEntered = false
  on('ui.toast', () => {
    throw new Error('no UI')
  })
  on('prompt.submit', (_, e) => {
    hasEntered = true

    return { text: e.text }
  })

  const result = await $.prompt.submit({ text: `card ${VISA}` })

  expect(result.drop).toBeUndefined()
  expect(hasEntered).toBe(true)
})
