import { expect, test } from 'claude-code/testing'

// Fake values built at run time, so no fixture reads as a real key to a scanner.
const PEM = `-----BEGIN ${'RSA PRIVATE'} KEY-----\nMIIEowIBAAKCAQEA${'q'.repeat(40)}\n-----END RSA PRIVATE KEY-----`

// CodeQL's report: header fields made of many ' -: ' once backtracked exponentially.
test('a private key header followed by 64 KB of field-like text is read quickly', async ($, on) => {
  on('prompt.submit', (_, e) => ({ text: e.text }))

  for (const filler of [' -: ', 'a:  -: ', 'a: \\n', 'A-: x\n ']) {
    const started = Date.now()
    const result = await $.prompt.submit({ text: `${PEM.split('\n')[0]}\na: ${filler.repeat(16000)}!` })

    expect(Date.now() - started).toBeLessThan(5_000)
    expect(result.drop).toBeUndefined()
  }
})
