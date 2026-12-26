import { expect, test } from 'claude-code/testing'

// Found by the security scan of Dec 22: the reads that were quadratic, on 200 KB and more.
const LINES = `Private-${'Lines'}: 1`
const GH = 'token.actions.githubusercontent.com'
const ROLE = `resource "aws_iam_role" "r" {\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }\n      Condition = { StringEquals = { "${GH}:aud" = "sts.amazonaws.com" } }\n    }]\n  })\n}\n`
const SLOW: readonly (readonly [string, string])[] = [
  ['a PuTTY header and a run of empty lines', `${LINES}${'\n'.repeat(300_000)}!`],
  ['PuTTY headers with short runs of empty lines', `${LINES}\n\n\n\n!`.repeat(15_000)],
  ['an open interpolation repeated beside a secret key name', `aws_secret ${'${'.repeat(150_000)}`],
  ['open interpolations after closed ones', `aws_secret ${'${x}'.repeat(40_000)}${'${'.repeat(80_000)}`],
  ['one long base64 run beside a secret key name', `aws_secret: ${'QUtJ'.repeat(75_000)}`],
  ['base64 wrapped at 76 columns', `aws_secret: |\n${`${'QUtJ'.repeat(19)}\n`.repeat(4_000)}`],
  ['base64 wrapped at 40 columns', `aws_secret: |\n${`${'QUtJ'.repeat(10)}\n`.repeat(7_000)}`],
  ['marks between base64 lines', `${'QUtJ'.repeat(5)}${'"+ \\n'.repeat(9)}`.repeat(5_000)],
  ['open brackets beside a trust', `${ROLE}${'{('.repeat(100_000)}`],
  ['open descriptions beside a trust', `${ROLE}${'description = "x\\'.repeat(20_000)}`],
  ['many GitHub trusts', ROLE.repeat(700)],
  ...[`${'ghs'}_eyJ`, `${'ghs'}_1_eyJa`, `${'ghs'}_a_`, `${'cfut'}_`, `${'cfk'}_a1`].map(piece => [`${piece} repeated`, piece.repeat(Math.ceil(200_000 / piece.length))] as const),
  ['trust words in nested blocks', `${'{ Federated '.repeat(15_000)}${'}'.repeat(15_000)}`],
]

for (const [name, content] of SLOW) {
  test(`${name}: read quickly`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))

    const started = Date.now()

    await $.tool.call({ tool: 'Write', file_path: 'main.tf', content } as never)
    await $.tool.call({ tool: 'mcp__host__send', body: content } as never)

    expect(Date.now() - started).toBeLessThan(8_000)
  })
}
