import { expect, test } from 'claude-code/testing'

// A GitHub expression, built so no template literal holds one.
const EXPR = (inner: string) => `$${'{{'} ${inner} }}`

// The new reads stay linear on 100 KB.
const SLOW: readonly (readonly [string, string])[] = [
  ['a secret key name beside a long slashed run', `aws_secret_access_${'key'} ${'aB3/'.repeat(25_000)}`],
  ['a long base64 run after a colon', `data: ${'QUtJ'.repeat(25_000)}`],
  ['many short base64 values', 'k: QUtJQUFCQ0RFRkdISUpL\n'.repeat(4_500)],
  ['a principal list never closed', 'AWS = ['.repeat(14_000)],
]

for (const [name, content] of SLOW) {
  test(`Write of ${name} is read quickly`, async ($, on) => {
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

    const started = Date.now()

    await $.tool.call({ tool: 'Write', file_path: 'main.tf', content })

    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

// The round 2 reads stay linear on 100 KB. [tool, file, text]
const R2_SLOW: readonly (readonly [string, string, string])[] = [
  ['Write', 'main.tf', 'x = <<EOT\n'.repeat(10_000)],
  ['Write', 'main.tf', 'StringNotLike = {'.repeat(6_000)],
  ['Write', 'main.tf', 'condition {'.repeat(9_000)],
  ['Write', 'main.tf', 'a:'.repeat(50_000)],
  ['Write', '.github/workflows/ci.yml', `aws-access-key-id: ${EXPR('env.').slice(0, -3)}`.repeat(4_000)],
  ['Write', '.github/workflows/ci.yml', `AWS_ACCESS_KEY_ID: ${EXPR('').slice(0, -3)}`.repeat(4_000)],
  ['Write', 'notes.txt', '\\x4'.repeat(33_000)],
  ['Write', 'notes.txt', `${btoa('x'.repeat(30))} `.repeat(2_500)],
  ['Bash', '', `npm config ${'-x '.repeat(33_000)} > a`],
  ['Bash', '', `cp ${'-t a '.repeat(20_000)} > a`],
  ['Bash', '', `echo x > a; ${'cp '.repeat(33_000)}/dev/sdin`],
  ['Bash', '', `echo x > a; ${'npm c '.repeat(16_000)}`],
  ['Bash', '', `echo x > a; ${"t''".repeat(25_000)}`],
]

for (const [tool, file_path, text] of R2_SLOW) {
  test(`${tool} of ${JSON.stringify(text.slice(0, 20))}... is read quickly`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))
    on('fs.read', () => {
      throw new Error('ENOENT')
    })

    const started = Date.now()

    await $.tool.call((tool === 'Write' ? { tool, file_path, content: text } : { tool, command: text }) as never)

    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
