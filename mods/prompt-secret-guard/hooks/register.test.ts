import { expect, test } from 'claude-code/testing'

// Fake values built at run time, so no fixture reads as a real key to a scanner.
const KEY_ID = `${'AKIA'}${'Q7RZ3MXK'.repeat(2)}`
const SECRET = `${'Xk9pLm2Qr7'}${'Tz4Wv8Nb3Yc6Hd1Fg5Js0Ae'}${'Ku3Pq9R'}`
const SAMPLE_SECRET = `wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`
const GITHUB = `${'ghp'}_${'a1B2c3D4e'.repeat(4)}`
const ANTHROPIC = `${['sk', 'ant', 'api03'].join('-')}-${'Qw3_rT7y'.repeat(4)}`
const OPENAI = `${'sk'}-${'proj'}-${'Zx8vKm2p'.repeat(4)}`
const SLACK = `${'xoxb'}-${'1234567890'}-${'abcDEF'.repeat(3)}`
const STRIPE = `${'sk'}_${'live'}_${'aB3dEf9h'.repeat(3)}`
const GOOGLE = `${'AIza'}${'Sy'}${'B1c2D3e4F5'.repeat(3)}${'g6h'}`
const NPM = `${'npm'}_${'n0P1q2R3s'.repeat(4)}`
const PEM = `-----BEGIN ${'RSA PRIVATE'} KEY-----\nMIIEowIBAAKCAQEA${'q'.repeat(40)}\n-----END RSA PRIVATE KEY-----`
const SECRET_NAME = `aws_secret_access_${'key'}`

// Dec 16 review: other vendors' fixed-prefix tokens, built at run time so no scanner reads a fixture as a real key.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const HEX = '0123456789abcdef'
const VENDORS: readonly (readonly [string, string])[] = [
  ['Hugging Face token', `${'hf'}_${vary(34, 'QmZpLxRtBvKnWcYjHgFdSaeiouAEIOUrs')}`],
  ['SendGrid key', `${'SG'}.${vary(22)}.${vary(43)}`],
  ['PyPI token', `${'pypi'}-AgEIcHlwaS5vcmc${vary(60)}`],
  ['Docker Hub token', `${'dckr'}_pat_${vary(27)}`],
  ['DigitalOcean token', `${'dop'}_v1_${vary(64, HEX)}`],
  ['Databricks token', `${'dapi'}${vary(32, HEX)}`],
  ['Shopify token', `${'shpat'}_${vary(32, HEX)}`],
  ['Azure client secret', `${vary(3)}8${'Q~'}${vary(34)}`],
  ['HashiCorp Vault token', `${'hvs'}.${vary(95)}`],
  ['Doppler token', `${'dp'}.st.${vary(43)}`],
  ['Grafana token', `${'glsa'}_${vary(32)}_${vary(8, HEX)}`],
  ['Postman key', `${'PMAK'}-${vary(24, HEX)}-${vary(34, HEX)}`],
  ['Linear key', `${'lin'}_api_${vary(40)}`],
  ['Groq key', `${'gsk'}_${vary(52)}`],
]

// name, prompt, and the kind and place the block names (undefined: the prompt is sent)
const PROMPTS: readonly (readonly [string, string, RegExp | undefined])[] = [
  // Must block.
  ['an AWS secret key by name', `here is my config:\n[default]\n${SECRET_NAME} = ${SECRET}`, /AWS secret access key at line 3, column 5/],
  ['an AWS secret key in JSON', `{"AccessKeyId": "${KEY_ID}", "SecretAccessKey": "${SECRET}"}`, /AWS secret access key at line 1/],
  ['a credentials CSV row', `User name,Access key ID,Secret access key\ndeploy,${KEY_ID},${SECRET}`, /AWS secret access key at line 2, column 29/],
  ['an export line', `export AWS_SECRET_ACCESS_${'KEY'}=${SECRET}`, /AWS secret access key/],
  ['a GitHub token', `why does this fail?\ngit clone https://${GITHUB}@github.com/o/r`, /GitHub token at line 2, column 19/],
  ['an Anthropic key', `ANTHROPIC_API_KEY=${ANTHROPIC}`, /Anthropic or OpenAI key at line 1, column 19/],
  ['an OpenAI key', `use ${OPENAI} for the test`, /Anthropic or OpenAI key/],
  ['a Slack bot token', `token: ${SLACK}`, /Slack token/],
  ['a Stripe live key', STRIPE, /Stripe live key at line 1, column 1/],
  ['a Google API key', `key=${GOOGLE}`, /Google API key/],
  ['an npm token', `//registry.npmjs.org/:_authToken=${NPM}`, /npm token/],
  ['a private key', `deploy key:\n${PEM}`, /private key at line 2, column 1/],
  ['a GitHub token with EXAMPLE added', `${GITHUB}EXAMPLE`, /GitHub token/],
  ['a GitHub token with padding glued on', `${GITHUB}${'A'.repeat(16)}`, /GitHub token/],
  ['four secrets, three named', [GITHUB, STRIPE, NPM, SLACK].join('\n'), /GitHub token.*Stripe live key.*npm token.*, and 1 more/],
  ['a private key in a JSON string', `{"private_key": "${PEM.replace(/\n/g, '\\n')}"}`, /private key at line 1, column 18/],
  ['an encrypted private key with header fields', PEM.replace('-----\n', '-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C\n\n'), /private key/],
  // Must pass.
  ['a private key header alone', `what is the difference between ${PEM.split('\n')[0]} and an OpenSSH key?`, undefined],
  ['a private key header with no body', `${PEM.split('\n')[0]}\n...\n-----END RSA PRIVATE KEY-----`, undefined],
  ['a key ID beside a path of 40 characters', `${KEY_ID} wrote to logs/prod/web/Stream7aBcDeFgHiJkLmN0pQrS`, undefined],
  ['a key ID beside a URL path segment', `${KEY_ID} GET https://example.com/v1/${SECRET}/items`, undefined],
  ['plain prose', 'Refactor the S3 module so the bucket policy denies insecure transport.', undefined],
  ['a lone access key ID from CloudTrail', `"userIdentity": {"accessKeyId": "${KEY_ID}", "arn": "arn:aws:iam::123456789012:user/deploy"}`, undefined],
  ["AWS's sample keys", `${SECRET_NAME} = ${SAMPLE_SECRET}\naws_access_key_id = AKIAIOSFODNN7EXAMPLE`, undefined],
  ["AWS's sample key ID beside the sample secret", `AKIAIOSFODNN7EXAMPLE,${SAMPLE_SECRET}`, undefined],
  ['a token placeholder', 'GITHUB_TOKEN=ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE', undefined],
  ['an Anthropic key placeholder', 'ANTHROPIC_API_KEY=sk-ant-api03-EXAMPLEEXAMPLEEXAMPLE', undefined],
  ['a git SHA-1', 'git show 9ae6f4d0b1c2e3f4a5b6c7d8e9f0a1b2c3d4e5f6 broke the build', undefined],
  ['a SHA-256 digest', `image@sha256:${'3f9a1c7e'.repeat(8)}`, undefined],
  ['a lockfile integrity hash', `"integrity": "sha512-${'Zm9vYmFyQmF6'.repeat(7)}Qux+/w=="`, undefined],
  ['an ARN', 'arn:aws:kms:us-gov-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab', undefined],
  ['a 40-character hash with no key ID', `etag ${SECRET} changed`, undefined],
  ['an env var reference', 'run it with AWS_SECRET_ACCESS_KEY from the environment and $GITHUB_TOKEN', undefined],
  ['an obviously fake token', `GITHUB_TOKEN=${'ghp'}_${'x'.repeat(36)}`, undefined],
  ['a CSS class', 'the sk-fade-in-slow-and-then-out class flickers', undefined],
  ...VENDORS.map(([name, value]) => [`a ${name}`, `use ${value} here`, new RegExp(name)] as const),
  ['vendor prefixes in prose', 'the hf_hub cache, SG.version, dapi docs, shpat_ prefix and hvs. tokens', undefined],
]

for (const [name, text, expected] of PROMPTS) {
  test(`prompt: ${name}`, async ($, on) => {
    let hasEntered = false

    on('prompt.submit', (_, e) => {
      hasEntered = true

      return { text: e.text }
    })

    const result = await $.prompt.submit({ text })

    expect(hasEntered).toBe(expected === undefined)

    if (expected !== undefined) {
      expect(result.drop).toMatch(expected)
      expect(result.drop).toMatch(/rotate it/)
      expect(result.drop).toMatch(/environment variable/)
    }
  })
}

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

test('the block never repeats the secret',async ($, on) => {
  on('prompt.submit', (_, e) => ({ text: e.text }))

  for (const secret of [SECRET, GITHUB, ANTHROPIC, STRIPE, NPM]) {
    const result = await $.prompt.submit({ text: `${SECRET_NAME}=${secret}` })

    expect(result.drop).toBeDefined()
    // No run of 8 of the secret's characters.
    for (let i = 0; i + 8 <= secret.length; i++) {
      expect(result.drop?.includes(secret.slice(i, i + 8))).toBe(false)
    }
  }
})
