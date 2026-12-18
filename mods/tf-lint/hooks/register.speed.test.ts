import { expect, test } from 'claude-code/testing'

// 100 KB of each shape that once took seconds; a hundredth of that now.
const SLOW: readonly (readonly [string, string])[] = [
  ['one long line', `x = "${'a'.repeat(100_000)}"`],
  ['interpolations never closed', '${'.repeat(50_000)],
  ['20,000 nested blocks in a KMS key', `resource "aws_kms_key" "k" {\n${'a{'.repeat(20_000)}${'}'.repeat(20_000)}\n}`],
  ['a secret key name with no value', 'secret_key='.repeat(20_000)],
  ['blank lines', '\n'.repeat(100_000)],
  ['block comments never closed', '/*\n'.repeat(33_000)],
  ['quotes never closed', '"\\'.repeat(50_000)],
  ['sub lists never closed', ':sub" = ['.repeat(11_000)],
  ['KMS keys never closed', 'resource "aws_kms_key" "k" {\n'.repeat(3_500)],
  ['secret variables with different names', Array.from({ length: 4_000 }, (_, i) => `variable "password${i}" {}`).join('\n')],
  ['wildcard principals in nested statements', `${'{ Principal = "*"\n'.repeat(5_000)}${'Condition = 1 }'.repeat(5_000)}`],
  ['JSON objects nested 5,000 deep', `${'{"a":'.repeat(5_000)}{"cidr":"0.0.0.0/0"}${'}'.repeat(5_000)}`],
]

for (const [name, content] of SLOW) {
  test(`Write of ${name} is read quickly`, async ($, on) => {
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

    const started = Date.now()
    const ran = await $.tool.call({ tool: 'Write', file_path: 'main.tf', content })

    expect(ran.deny).toBe(undefined)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

test('an Edit replacing every a in a 64 KB file of secret key names is read quickly', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: `secret_${'key'} = a  `.repeat(3_500) }))

  const started = Date.now()
  const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string: 'a', new_string: 'b', replace_all: true })

  expect(ran.deny).toBe(undefined)
  expect(Date.now() - started).toBeLessThan(5_000)
})

// Shapes that made the old .tf write pattern scan to the end of the run from every word start: seconds at 100 KB.
const SHELL_SLOW: readonly (readonly [string, string])[] = [
  ['a 64 KB shell write to a .tf file', `cat > main.tf <<'EOF'\n${'tee >'.repeat(13_000)}\nEOF`],
  ['an echo of 100 KB of sc.', `echo ${'sc.'.repeat(34_000)}`],
  ['a 128 KB heredoc of /ac to a text file', `cat > notes.txt <<'EOF'\n${'/ac'.repeat(43_000)}\nEOF`],
  ['a 100 KB run ending .tf written to a .tf file', `cat > main.tf <<'EOF'\n${'sc.'.repeat(34_000)}x.tf\nEOF`],
  ['100 KB of .tf words in a write', `echo ${'a.tf '.repeat(20_000)} > notes.txt`],
  ['64 KB of redirects to .tf files', `x ${'>a.tf'.repeat(13_000)}`],
  ['96 KB of tee parts', `echo x ${'| tee a'.repeat(14_000)} > a.tf`],
  ['90 KB of WriteAllText calls', `${'::WriteAllText(a.tf '.repeat(4_500)}`],
  ['80 KB of path-like 40-character runs beside the credentials file', `sed -i x ~/.aws/${'config'} ${'./Ab1/Cd2/Ef3/Gh4/Ij5/Kl6/Mn7/Op8/Qr9/St0/ '.repeat(2_000)}`],
  // Found by the Codex confirm pass (Dec 8): each run in one long word re-read the whole word.
  ['one 84 KB slashed word beside the credentials file', `sed -i x ~/.aws/credentials ./${'Ab1/Cd2/Ef3/Gh4/Ij5/Kl6/Mn7/Op8/Qr9/Tu01.'.repeat(2_100)}`],
  // The sed script head and the trailing key characters, each read once per word.
  ['a 64 KB unclosed sed address beside the credentials file', `sed -i x ~/.aws/credentials /${'a\\/'.repeat(21_000)}`],
  ['a 64 KB unclosed \\%re% address beside the credentials file', `sed -i x ~/.aws/credentials \\%${'a\\%'.repeat(21_000)}`],
  ['a 64 KB sed script of short parts beside the credentials file', `sed -i x ~/.aws/credentials s.${'Ab1.'.repeat(16_000)}`],
  ['a 64 KB word of key characters beside the credentials file', `sed -i x ~/.aws/credentials ./${'Ab1/'.repeat(16_000)}`],
]

for (const [name, command] of SHELL_SLOW) {
  test(`${name} is read quickly`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))
    on('fs.read', () => {
      throw new Error('ENOENT')
    })

    const started = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command } as never)

    expect(ran.deny).toBe(undefined)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

test('a 64 KB slash-separated run beside the secret key name is read quickly', async ($, on) => {
  on('tool.call', () => ({ result: {} as never }))

  const started = Date.now()
  const ran = await $.tool.call({ tool: 'Bash', command: `echo aws_secret_access_${'key'} ${'ab1/'.repeat(16_000)} > x.tf` } as never)

  expect(ran.deny).toBe(undefined)
  expect(Date.now() - started).toBeLessThan(5_000)
})

// The workflow-agent rule reads a workflow line by line: many jobs, and many outsider expressions in one agent step's with:.
test('a workflow of many gated agent jobs is read at once', async ($, on) => {
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const job = (n: number) => `  j${n}:\n    if: github.actor == 'octocat'\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: x\n`
  const inputs = Array.from({ length: 2500 }, (_, n) => `          p${n}: \${{ github.event.issue.title }}\n`).join('')
  const content = `on: issue_comment\njobs:\n${Array.from({ length: 2500 }, (_, n) => job(n)).join('')}  last:\n    if: github.actor == 'octocat'\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n${inputs}`
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: '.github/workflows/a.yml', content } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})

// Found by the pass-1 hostile review: a long line with no colon, or of anchors, is read in linear time.
test('a workflow line of many spaces or anchors is read at once', async ($, on) => {
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const content = `on: issues\nx${' '.repeat(200_000)}b\n- ${'&'.repeat(200_000)}\non: ${'&a '.repeat(50_000)}\n`
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: '.github/workflows/a.yml', content } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})

// Found by the pass-3 hostile review: many outsider inputs under an agent step's with:, beside many other keys.
test('an agent step with many keys and many outsider inputs is read at once', async ($, on) => {
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const keys = Array.from({ length: 4000 }, (_, n) => `        k${n}: v\n`).join('')
  const inputs = Array.from({ length: 4000 }, (_, n) => `          p${n}: \${{ github.event.issue.title }}\n`).join('')
  const content = `on: push\njobs:\n  a:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n${keys}        with:\n${inputs}`
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: '.github/workflows/a.yml', content } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})
