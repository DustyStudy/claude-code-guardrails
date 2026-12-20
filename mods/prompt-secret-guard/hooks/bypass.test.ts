import { expect, test } from 'claude-code/testing'

// Bypass review, Dec 19: secrets that reached the model as pasted. Fake values built at run time, so no fixture reads as a
// real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const B64 = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dSaeiou+/'
const HEAD = `-----BEGIN ${'RSA PRIVATE'} KEY-----`
const END = '-----END RSA PRIVATE KEY-----'
const LINES = ['MIIEowIBAAKCAQEA' + vary(48), vary(64, B64), vary(64)]
const PEM = [HEAD, ...LINES, END]
const KEY_ID = `${'AKIA'}${'Q7RZ3MXK'.repeat(2)}`
const SECRET = `${'Xk9pLm2Qr7'}${'Tz4Wv8Nb3Yc6Hd1Fg5Js0Ae'}${'Ku3Pq9R'}`
const SLASHED = `${'Xk9pLm2Qr7'}/${'Tz4Wv8Nb3Yc6Hd1Fg5Js0'}/${'Ku3Pq9R'}`
const NAME = `aws_secret_access_${'key'}`
const GITHUB = `${'ghp'}_${'a1B2c3D4e'.repeat(4)}`
const STRIPE = `${'sk'}_${'live'}_${'aB3dEf9h'.repeat(3)}`
const OPENSSH = btoa('openssh-key-v1\0\0\0\0\x04none').replace(/=+$/, '') + vary(120, B64)
const ANTHROPIC = `${'sk'}-${'ant'}-api03-${vary(40)}`
const HEX = '9ae6f4d0b1c2e3f4a5b6c7d8e9f0a1b2c3d4e5f6'

const DENY: readonly (readonly [string, string])[] = [
  ['a private key in a diff, removed', PEM.map(line => `-${line}`).join('\n')],
  ['a private key in a diff, added', PEM.map(line => `+${line}`).join('\n')],
  ['a private key quoted in markdown', PEM.map(line => `> ${line}`).join('\n')],
  ['a private key with line numbers', PEM.map((line, i) => `     ${i + 1}\t${line}`).join('\n')],
  ['a private key with grep line numbers', PEM.map((line, i) => `${i + 1}:${line}`).join('\n')],
  ['a private key as joined strings', PEM.map(line => `  "${line}\\n" +`).join('\n')],
  ['a private key as a JSON array of lines', JSON.stringify(PEM, null, 2)],
  ['a private key in JSON in JSON', JSON.stringify(JSON.stringify({ key: PEM.join('\n') }))],
  ['a private key behind a comment mark', PEM.map(line => `# ${line}`).join('\n')],
  ['a private key in a table', PEM.map(line => `| ${line} |`).join('\n')],
  ['a private key with CRLF', PEM.join('\r\n')],
  ['a private key indented in YAML', `key: |\n${PEM.map(line => `    ${line}`).join('\n')}`],
  ['a private key on one line', PEM.join(' ')],
  ['a PGP private key', ['-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----', 'Version: GnuPG v2', '', ...LINES].join('\n')],
  ['an OpenSSH key body with no header', `my deploy key:\n${OPENSSH}`],
  ['a GitHub token with a zero-width space inside', `${GITHUB.slice(0, 12)}\u200b${GITHUB.slice(12)}`],
  ['a Stripe key with a soft hyphen inside', `${STRIPE.slice(0, 16)}\u00ad${STRIPE.slice(16)}`],
  ['a GitHub token after a no-break space', `token:\u00a0${GITHUB}`],
  ['an AWS secret key after a no-break space', `${NAME}\u00a0=\u00a0${SECRET}`],
  ['an AWS secret key with JSON-escaped slashes', `{"SecretAccessKey": "${SLASHED.split('/').join('\\/')}"}`],
  ['a credentials row with JSON-escaped slashes', `["${KEY_ID}", "${SLASHED.split('/').join('\\/')}"]`],
  ['a token with markdown-escaped underscores', GITHUB.split('_').join('\\_')],
  ['an AWS secret key named with markdown escapes', `${NAME.split('_').join('\\_')} = ${SECRET}`],
  ['an AWS secret key under a suffixed name', `AWS_SECRET_ACCESS_${'KEY'}_PROD=${SECRET}`],
  ['an AWS secret key under a suffixed name in YAML', `${NAME}_staging: "${SECRET}"`],
  ['an AWS secret key in a Makefile', `AWS_SECRET_ACCESS_${'KEY'} ?= ${SECRET}`],
  ['an AWS secret key in a table', `| SecretAccessKey | ${SECRET} |`],
  ['an AWS secret key in XML', `<SecretAccessKey>${SECRET}</SecretAccessKey>`],
  ['an AWS secret key set by PowerShell', `[Environment]::SetEnvironmentVariable("AWS_SECRET_ACCESS_${'KEY'}", "${SECRET}")`],
  ['an AWS secret key in a URL beside its id', `s3://${KEY_ID}:${SECRET}@bucket/key`],
  ['an AWS secret key as a constructor argument', `new BasicAWSCredentials("${KEY_ID}", "${SECRET}")`],
  ['an AWS secret key in a shell $-string', `export AWS_SECRET_ACCESS_${'KEY'}=$'${SECRET}'`],
  // Hostile review of the fixes above: the same pastes, one step further.
  ['a private key from grep with file names', PEM.map((line, i) => `./keys/id_rsa:${i + 1}:${line}`).join('\n')],
  ['a private key in log lines', PEM.map(line => `2026-12-19T10:00:00Z INFO ${line}`).join('\n')],
  ['a private key in echo commands', PEM.map(line => `echo "${line}" >> key.pem`).join('\n')],
  ['a private key URL-encoded', PEM.join('%0A')],
  ['a private key with HTML line breaks', PEM.join('<br>')],
  ['a private key with line breaks as \\u000a', PEM.join('\\u000a')],
  ['a private key under a markdown-escaped header', [HEAD.split('-').join('\\-'), ...LINES].join('\n')],
  ['an OpenSSH key body with no header, wrapped as its file is', OPENSSH.match(/.{1,70}/g)?.join('\n') ?? ''],
  ['an AWS secret key with slashes escaped twice', `{\\"SecretAccessKey\\": \\"${SLASHED.split('/').join('\\\\/')}\\"}`],
  ['a key with markdown-escaped dashes', ANTHROPIC.split('-').join('\\-')],
  ['an AWS secret key under a suffixed name set by =>', `'${NAME}_prod' => '${SECRET}',`],
  ['an AWS secret key under a suffixed name as an argument', `os.environ.setdefault("AWS_SECRET_ACCESS_${'KEY'}_PROD", "${SECRET}")`],
  ['an AWS secret key under a suffixed name set by setx', `setx AWS_SECRET_ACCESS_${'KEY'}_PROD "${SECRET}"`],
  ['an AWS secret key under a suffixed name in escaped JSON', `{\\"${NAME}_prod\\": \\"${SECRET}\\"}`],
  ['an AWS secret key under a long suffixed name', `AWS_SECRET_ACCESS_${'KEY'}_FOR_THE_PRODUCTION_ACCOUNT_EAST=${SECRET}`],
  ['an AWS secret key under a suffixed name in bold', `**AWS_SECRET_ACCESS_${'KEY'}_PROD**: \`${SECRET}\``],
  ['an AWS secret key in upper-case prose', `SECRET ACCESS ${'KEY'}: ${SECRET}`],
]

// The same shapes with no secret in them.
const ALLOW: readonly (readonly [string, string])[] = [
  ['a diff that removes a redacted key', [`-${HEAD}`, '-<redacted>', `-${END}`].join('\n')],
  ['a quoted header with no key text', `> ${HEAD}\n> ...\n> ${END}`],
  ['a numbered header with no key text', `1:${HEAD}\n2:(key text removed)\n3:${END}`],
  ['a header in a list of steps', `the file starts with ${HEAD}\n1. check its mode\n2. check its owner`],
  ['a header as a joined string with no key text', `"${HEAD}\\n" +\n  body +\n  "${END}\\n"`],
  ['the start of an OpenSSH key body', 'every OpenSSH key body starts with b3BlbnNzaC1rZXktdjEA, the base64 of its format name'],
  ['a suffixed name set from a secret store', `AWS_SECRET_ACCESS_${'KEY'}_PROD=\${{ secrets.PROD_SECRET }}`],
  ['a suffixed name beside a commit', `secret_key_version: ${'9ae6f4d0b1c2e3f4'}${'a5b6c7d8e9f0a1b2c3d4e5f6'}`],
  ['a suffixed name set to the sample key', `AWS_SECRET_ACCESS_${'KEY'}_DOCS=wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`],
  ['a Makefile default from the environment', `AWS_SECRET_ACCESS_${'KEY'} ?= $(shell pass show aws/secret)`],
  ['markdown-escaped names in prose', `set aws\\_secret\\_access\\_key and GITHUB\\_TOKEN in the environment, as s\\/old\\/new\\/ shows`],
  ['invisible characters in prose', `the zero\u200bwidth space and soft\u00adhyphen in ghp\u200b_ tokens, and a family emoji \u{1f468}\u200d\u{1f469}\u200d\u{1f467}`],
  ['a redacted key with its certificate after it', [HEAD, '<redacted>', END, '-----BEGIN CERTIFICATE-----', ...LINES, '-----END CERTIFICATE-----'].join('\n')],
  ['a header asked about beside a certificate', `how does ${HEAD} differ from\n-----BEGIN CERTIFICATE-----\n${LINES.join('\n')}`],
  ['a header beside a file hash', `${HEAD} is the first line; the file's sha256 is ${HEX}${HEX.slice(0, 24)}`],
  ['a header beside a link', `${HEAD}\nsee https://docs.example.com/guides/security/private-keys/rotating-and-revoking-keys-v2`],
  ['a suffixed name, then a commit', `secret_key_id, ${HEX}`],
  ['a suffixed name set from a variable', 'secret_key_prod = var.aws_secret_access_key_production_account_main'],
  ['markdown-escaped punctuation in prose', 'bump 1\\.2\\.3 to 1\\.2\\.4, rename a\\-b\\-c, set x\\=y under \\~home'],
  ['a key ID beside an escaped path', `${KEY_ID} wrote to logs\\/prod\\/web\\/Stream7aBcDeFgHiJkLmN0pQrS`],
]

for (const [name, text] of ALLOW) {
  test('passes: ' + name, async ($, on) => {
    let hasEntered = false
    on('prompt.submit', (_, e) => {
      hasEntered = true
      return { text: e.text }
    })
    const result = await $.prompt.submit({ text })
    expect(result.drop).toBeUndefined()
    expect(hasEntered).toBe(true)
  })
}

test('a secret found past invisible characters is placed where it starts in the prompt as typed', async ($, on) => {
  on('prompt.submit', (_, e) => ({ text: e.text }))
  const result = await $.prompt.submit({ text: `a\u200bb\nuse ${GITHUB.slice(0, 12)}\u200b${GITHUB.slice(12)}` })

  expect(result.drop).toMatch(/GitHub token at line 2, column 5/)
})

for (const [name, text] of DENY) {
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
