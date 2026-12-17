import { expect, test } from 'claude-code/testing'

// Dec 16 review, pass 5: token formats and secret key labels that passed.

const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const HEX = '0123456789abcdef'
const B64 = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dSaeiou+/'
const CANDIDATES: readonly (readonly [string, string])[] = [
  ['OpenRouter', 'sk' + '-or-v1-' + vary(64, HEX)],
  ['xAI', 'xai' + '-' + vary(80)],
  ['Bedrock API key', 'ABSK' + 'QmVkcm9ja0FQSUtleS1' + vary(120, B64)],
  ['Terraform Cloud', vary(14) + '.atlas' + 'v1.' + vary(67)],
  ['Pulumi', 'pul' + '-' + vary(40, HEX)],
  ['Atlassian', 'ATATT' + '3xFfGF0' + vary(180)],
  ['Stripe webhook', 'whsec' + '_' + vary(32)],
  ['Twilio', 'SK' + vary(32, HEX)],
  ['Telegram bot', '123456789:' + 'AA' + vary(33)],
  ['Perplexity', 'pplx' + '-' + vary(48)],
  ['Replicate', 'r8' + '_' + vary(37)],
  ['New Relic', 'NRAK' + '-' + vary(27, 'Q7MZ2PL9XR4TB8VK1NW6CY3JH5GF0DS')],
  ['Sentry', 'sntrys' + '_' + vary(80)],
  ['kubeconfig client-key-data', 'client-key-data: ' + btoa(['-----BEGIN RSA ', 'PRIVATE KEY-----\n'].join('')).replace(/=+$/, '') + vary(200, B64)],
  ['GCP json private_key', '{"type": "service_account", "private_key": "-----BEGIN ' + 'PRIVATE' + ' KEY-----\\nMIIEv' + vary(60, B64) + '\\n"}'],
  ['Azure SAS', 'https://acct.blob.core.windows.net/c?sv=2022-11-02&ss=b&sp=rwdlac&se=2027-01-01T00:00:00Z&spr=https&' + 'sig' + '=' + vary(43, B64) + '%3D'],
]

const KEY40 = vary(40, B64)
const LABELS: readonly (readonly [string, string])[] = [
  ['Azure SAS, sig first', 'https://acct.blob.core.windows.net/c?' + 'sig' + '=' + vary(43, B64) + '%3D&sv=2022-11-02&sp=r'],
  ['console wording', 'Secret access key: ' + KEY40],
  ['aws configure transcript', 'AWS Secret Access Key [None]: ' + KEY40],
  ['markdown inline code', 'aws_secret_access_key = `' + KEY40 + '`'],
]
const PASSES = [
  'The secret key is rotated every 90 days.',
  'class="sk-fade-in-slow"',
  'commit SKa1b2c3 in the log',
  'Use the Secret Access Key [None] prompt to enter it.',
  'whsec_ is the prefix Stripe uses for webhook secrets.',
  'https://acct.blob.core.windows.net/c?sv=2022-11-02&sig=REDACTED',
  'LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLR is the start of a base64 PEM header.',
]

for (const [name, text] of [...CANDIDATES, ...LABELS]) {
  test('blocks: ' + name, async ($, on) => {
    let hasEntered = false
    on('prompt.submit', (_, e) => {
      hasEntered = true
      return { text: e.text }
    })
    await $.prompt.submit({ text })
    expect(hasEntered).toBe(false)
  })
}

for (const text of PASSES) {
  test('passes: ' + text, async ($, on) => {
    let hasEntered = false
    on('prompt.submit', (_, e) => {
      hasEntered = true
      return { text: e.text }
    })
    await $.prompt.submit({ text })
    expect(hasEntered).toBe(true)
  })
}
