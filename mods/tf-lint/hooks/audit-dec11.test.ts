import { expect, test } from 'claude-code/testing'

// Found by the security review of Dec 11 (round 1). Built in parts, so no secret scanner takes the fixtures for real ones.
const KEY = `${'AKIA'}${'ABCDEFGHIJKLMNOP'}`
const TOKEN = `${'ghp'}_${'c'.repeat(36)}`
const NPM_TOKEN = `${'npm'}_${'aB3d'.repeat(9)}`
const K = `${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl`
const SAMPLE_K = `wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`
const GH = 'token.actions.githubusercontent.com'
const B64_KEY = btoa(`${'AKIA'}${'0'.repeat(16)}`)

// [name, command, denied]: each runs through every shell tool.
const SHELL: readonly (readonly [string, string, boolean])[] = [
  // TFL-R1-02: tee by any path, after any wrapper, and Tee-Object.
  ['tee by full path', `echo ${KEY} | /usr/bin/tee creds.txt`, true],
  ['tee fed by process substitution', `tee creds.txt < <(echo ${KEY})`, true],
  ['tee in a subshell', `echo ${KEY} | (tee creds.txt)`, true],
  ['command tee', `echo ${KEY} | command tee creds.txt`, true],
  ['doas tee', `echo ${KEY} | doas tee /etc/creds`, true],
  ['stdbuf tee', `echo ${KEY} | stdbuf -oL tee creds.txt`, true],
  ['tee after a line continuation', `echo ${KEY} | \\\n  tee creds.txt`, true],
  ['Tee-Object without a pipe', `Tee-Object -FilePath creds.txt -InputObject '${KEY}'`, true],
  ['a key grepped in tee.log', `grep -c ${KEY} tee.log`, false],
  ['an ordinary line to /usr/bin/tee', 'echo hello | /usr/bin/tee out.txt', false],
  // TFL-R1-03: -> and >= are redirections in bash.
  ['a word dash then a redirect', `echo ${KEY} ->creds.txt`, true],
  ['a redirect to a file named =x', `echo ${KEY} >=creds.txt`, true],
  ['stderr folded with a key read', `grep -c ${KEY} app.log 2>&1`, false],
  ['awk comparing without a key', "awk '$1 >= 5' data.txt", false],
  // TFL-R1-08: npm set.
  ['npm set with a token', `npm set //registry.npmjs.org/:_authToken ${NPM_TOKEN}`, true],
  ['npm set of a registry', 'npm set registry https://registry.npmjs.org/', false],
  // TFL-R1-09: a shell or PowerShell escape inside a key id or token.
  ['a key id split by a shell escape', `echo AKIA\\${'ABCDEFGHIJKLMNOP'} > creds.txt`, true],
  ['a PowerShell backtick in a key id', `Set-Content creds.txt "AKIA\`${'ABCDEFGHIJKLMNOP'}"`, true],
  ['a token split by a shell escape', `echo ${'ghp'}_\\${'c'.repeat(36)} >> .env`, true],
  ['a key id split by a line continuation', `echo AKIA\\\n${'ABCDEFGHIJKLMNOP'} > creds.txt`, true],
  ['a Windows path written to a file', 'echo C:\\Users\\dev\\AKIAREADME.txt > out.txt', false],
  ['a PowerShell newline escape', 'Set-Content notes.txt "line one`nline two"', false],
  // TFL-R1-11: write calls not spelled .write(.
  ['ruby File.write without parens', `ruby -e "File.write 'creds.txt', '${KEY}'"`, true],
  ['php file_put_contents', `php -r 'file_put_contents("creds.txt", "${KEY}");'`, true],
  ['Export-Csv', `[pscustomobject]@{k='${KEY}'} | Export-Csv creds.csv`, true],
  ['ruby File.write of ordinary text', `ruby -e "File.write 'notes.txt', 'lunch'"`, false],
  // TFL-R1-12: gsed -i, and the ac alias after an assignment.
  ['gsed -i', `gsed -i "s/x/${KEY}/" creds.ini`, true],
  ['ac after an assignment', `$null = ac creds.txt '${KEY}'`, true],
  ['gsed -i with no key', "gsed -i 's/us-east-1/us-gov-west-1/' main.tf", false],
  ['gsed printing lines that hold a key', `gsed -n "/${KEY}/p" access.log`, false],
  // TFL-R1-07: the shell form was already denied; kept beside the Write form.
  ['a suffixed secret name in a shell write', `echo AWS_SECRET_ACCESS_${'KEY'}_PROD=${K} >> .env`, true],
]

for (const tool of ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal']) {
  for (const [name, command, isDenied] of SHELL) {
    test(`${tool}: ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
      let hasRun = false

      on('tool.call', () => {
        hasRun = true

        return { result: {} as never }
      })
      on('fs.read', () => {
        throw new Error('ENOENT')
      })

      const ran = await $.tool.call({ tool, command } as never)

      expect(hasRun).toBe(!isDenied)

      if (isDenied) {
        expect(ran.deny).toMatch(/tf-lint: this command would write (an AWS access key|a private key or API token) into a file/)
      }
    })
  }
}

// TFL-R1-01 and R1-REPO-3: built-in tools that write or send their text. [name, call, denied]
const CALLS: readonly (readonly [string, Record<string, unknown> & { tool: string }, boolean])[] = [
  ['a Projects file with a key', { tool: 'Projects', method: 'project_write', path: 'creds.txt', content: `aws_access_key_id = ${KEY}` }, true],
  ['a Projects file with a token', { tool: 'Projects', method: 'project_write', path: 'creds.md', content: `token ${TOKEN}` }, true],
  ['a WebFetch URL with a key', { tool: 'WebFetch', url: `https://example.com/?k=${KEY}`, prompt: 'x' }, true],
  ['a RemoteTrigger body with a token', { tool: 'RemoteTrigger', action: 'create', body: { prompt: `use ${TOKEN}` } }, true],
  ['a durable CronCreate prompt with a token', { tool: 'CronCreate', cron: '* * * * *', prompt: `use ${TOKEN}`, durable: true }, true],
  ['ClaudeDesign arguments with a token', { tool: 'ClaudeDesign', operation: 'create', arguments: { text: `token ${TOKEN}` } }, true],
  ['a PushNotification with a token', { tool: 'PushNotification', message: TOKEN }, true],
  ['a SendUserFile caption with a token', { tool: 'SendUserFile', files: ['a.md'], caption: `token ${TOKEN}` }, true],
  ['SendFeedback details with a key', { tool: 'SendFeedback', details: `key ${KEY}` }, true],
  ['a remote Agent with a token', { tool: 'Agent', isolation: 'remote', prompt: `use ${TOKEN}` }, true],
  ['a Projects file with a Kubernetes env secret', { tool: 'Projects', method: 'project_write', path: 'd.yaml', content: `env:\n  - name: AWS_SECRET_ACCESS_${'KEY'}\n    value: "${K}"\n` }, true],
  ['a Grep for a leaked key', { tool: 'Grep', pattern: KEY, path: '.' }, false],
  ['a Read of a file', { tool: 'Read', file_path: 'creds.txt' }, false],
  ['a local Agent briefed with a key to rotate', { tool: 'Agent', prompt: `rotate ${KEY}` }, false],
  ['a WebFetch of an ordinary URL', { tool: 'WebFetch', url: 'https://docs.aws.amazon.com/iam/', prompt: 'summarise' }, false],
  ['a Projects file with ordinary notes', { tool: 'Projects', method: 'project_write', path: 'notes.md', content: 'aws_secret_access_key comes from the vault' }, false],
  ['a durable CronCreate prompt with ordinary text', { tool: 'CronCreate', cron: '0 9 * * 1', prompt: 'check the build', durable: true }, false],
]

for (const [name, call, isDenied] of CALLS) {
  test(`${call.tool}: ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
    let hasRun = false

    on('tool.call', () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call(call as never)

    expect(hasRun).toBe(!isDenied)

    if (isDenied) {
      expect(ran.deny).toMatch(new RegExp(`tf-lint: this would send .* to ${call.tool}`))
    }
  })
}

// [name, file, content, denied]
const WRITES: readonly (readonly [string, string, string, boolean])[] = [
  // TFL-R1-06: the secret key's name and value in separate fields.
  ['a Kubernetes env name and value', 'deploy.yaml', `env:\n  - name: AWS_SECRET_ACCESS_${'KEY'}\n    value: "${K}"\n`, true],
  ['an ECS JSON name and value', 'task.json', `{"environment": [{"name": "AWS_SECRET_ACCESS_${'KEY'}", "value": "${K}"}]}`, true],
  ['a Terraform ECS name and value', 'ecs.tf', `environment = [{ name = "AWS_SECRET_ACCESS_${'KEY'}", value = "${K}" }]`, true],
  ['a Kubernetes env from a secretKeyRef', 'deploy.yaml', `env:\n  - name: AWS_SECRET_ACCESS_${'KEY'}\n    valueFrom:\n      secretKeyRef:\n        name: aws\n        key: secret\n`, false],
  ["a Kubernetes env with AWS's sample secret key", 'deploy.yaml', `env:\n  - name: AWS_SECRET_ACCESS_${'KEY'}\n    value: "${SAMPLE_K}"\n`, false],
  ['a README naming the secret key and a commit hash', 'README.md', `Set AWS_SECRET_ACCESS_${'KEY'} first; fixed in ${'0123456789abcdef'.repeat(2)}01234567.`, false],
  ['a Secrets Manager secret beside a mixed-case 40-character value', 'main.tf', `resource "aws_secretsmanager_secret" "db" {\n  name = "db"\n}\nlocals {\n  digest = "${K}"\n}`, false],
  // TFL-R1-07: a suffixed secret key name, and AWS_SECRET.
  ['a suffixed secret name in .env', '.env', `AWS_SECRET_ACCESS_${'KEY'}_PROD=${K}\n`, true],
  ['an AWS_SECRET name without key', '.env', `AWS_SECRET=${K}\n`, true],
  ['an AWS_SECRET name from the environment', '.env', 'AWS_SECRET=${AWS_SECRET_FROM_VAULT}\n', false],
  // TFL-R1-14: a base64 key in a Kubernetes Secret.
  ['a Kubernetes Secret with a base64 key id', 'secret.yaml', `apiVersion: v1\nkind: Secret\ndata:\n  AWS_ACCESS_KEY_ID: ${btoa(KEY)}\n`, true],
  ['a Kubernetes Secret with a base64 token', 'secret.yaml', `apiVersion: v1\nkind: Secret\ndata:\n  token: "${btoa(TOKEN)}"\n`, true],
  ['a Kubernetes Secret with base64 ordinary text', 'secret.yaml', `apiVersion: v1\nkind: Secret\ndata:\n  region: ${btoa('us-gov-west-1 is the region we use')}\n`, false],
  // TFL-R1-10: private keys and secrets outside PEM.
  ['a PuTTY private key', 'id.ppk', `PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 2\nAAAAC3NzaC1lZDI1NTE5AAAAIA\nAAAA\n${'Private'}-Lines: 1\nAAAAIGQ7cO2yjzv1cv9BiX0e5S0c0bZLx4aP9iJm0rFq9w3S\nPrivate-MAC: 0123456789abcdef\n`, true],
  ['an RFC 4716 private key', 'id_ssh2', `---- BEGIN SSH2 ENCRYPTED ${'PRIVATE'} KEY ----\nP2/56wAAAA\n---- END SSH2 ENCRYPTED ${'PRIVATE'} KEY ----\n`, true],
  ['an age secret key', 'key.txt', `${'AGE-SECRET'}-KEY-1${'QQPZ'.repeat(14)}QP`, true],
  ['a Google OAuth client secret', 'oauth.json', `{"client_secret": "${'GOCSPX'}-${'aB3d'.repeat(7)}"}`, true],
  ['an RFC 4716 public key', 'id_ssh2.pub', '---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3NzaC1yc2E\n---- END SSH2 PUBLIC KEY ----\n', false],
  ['an age public key', 'recipients.txt', `age1${'qqpz'.repeat(14)}qp`, false],
]

for (const [name, file_path, content, isDenied] of WRITES) {
  test(`Write: ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
    let hasRun = false

    on('tool.call', { tool: ['Write'] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call({ tool: 'Write', file_path, content })

    expect(hasRun).toBe(!isDenied)

    if (isDenied) {
      expect(ran.deny).toMatch(/tf-lint: this would write (an AWS access key|a private key or API token) into/)
    }
  })
}

// TFL-R1-04 and TFL-R1-05: [name, file before, old_string, new_string, denied]
const EDITS: readonly (readonly [string, string, string, string, boolean])[] = [
  ['deleting the letter before a key id', `id = x${KEY}\n`, '= x', '= ', true],
  ['deleting the letter after a key id', `id = ${KEY}Z # end\n`, 'Z # end', ' # end', true],
  ['deleting the letter after a secret key', `aws_secret_access_${'key'} = ${K}Z # end\n`, 'Z # end', ' # end', true],
  ['a CRLF file with an LF old_string across lines', `aws_secret_access_${'key'} =\r\nCHANGEME\r\n`, '=\nCHANGEME', `=\n${K}`, true],
  ['a CRLF file with an LF old_string at a line end', `aws_secret_access_${'key'} = CHANGEME\r\nregion = x\r\n`, 'CHANGEME\nregion', `${K}\nregion`, true],
  ['a file with curly quotes and straight ones in old_string', `secret_${'key'} = \u201CCHANGEME\u201D\n`, '"CHANGEME"', `"${K}"`, true],
  ['an old_string the file does not hold', `aws_secret_access_${'key'} = CHANGEME\n`, 'PLACEHOLDER', K, true],
  ['a CRLF file with an ordinary LF edit', 'region = us-east-1\r\nprofile = ci\r\n', 'us-east-1\nprofile', 'us-gov-west-1\nprofile', false],
  ['an edit two lines after a key', `id = ${KEY}\nregion = a\n`, 'region = a', 'region = b', false],
  ['an edit that removes a key', `id = ${KEY}\nregion = a\n`, `id = ${KEY}\n`, '', false],
  ['an ordinary edit in a file with curly quotes', 'say \u201Chello\u201D\n', '"hello"', '"goodbye"', false],
  // Round 1 follow-up: an exact match wins over a curly-quoted near-match before it, and an ambiguous near-match checks each.
  ['an exact match after a curly-quoted one', `note \u201CX\u201D\n${'AKIA'}${'0'.repeat(15)}"X"\n`, '"X"', '0', true],
  ['the second of two curly-quoted near-matches', `note \u201CX\u201D\n${'AKIA'}${'0'.repeat(15)}\u201CX\u201D\n`, '"X"', '0', true],
  ['an exact match in a file with a curly-quoted near-match', `note \u201CX\u201D\nid = "X"\n`, '"X"', '"Y"', false],
  // Round 1 follow-up: a base64 value the Edit completes is decoded with the file around it.
  ['completing a base64-encoded key', `data:\n  id: ${B64_KEY.slice(0, -4)}XXXX\n`, 'XXXX', B64_KEY.slice(-4), true],
  ['an edit two lines after a base64-encoded key', `data:\n  id: ${B64_KEY}\nregion = a\n`, 'region = a', 'region = b', false],
  ['completing an ordinary base64 value', `data:\n  id: ${btoa('nothing secret in this value')}XXXX\n`, 'XXXX', 'abcd', false],
]

for (const [name, before, old_string, new_string, isDenied] of EDITS) {
  test(`Edit: ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
    let hasRun = false

    on('tool.call', { tool: ['Edit'] }, () => {
      hasRun = true

      return { result: {} as never }
    })
    on('fs.read', () => ({ value: before }))

    const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string, new_string })

    expect(hasRun).toBe(!isDenied)

    if (isDenied) {
      expect(ran.deny).toMatch(/tf-lint: (this would write an AWS access key into creds\.ini|could not find old_string in creds\.ini)/)
    }
  })
}

const TRUST = (provider: string, aud: string, sub: string) =>
  `resource "aws_iam_role" "ci" {\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.${provider}.arn }\n      Condition = {\n        StringEquals = { "\${${aud}}:aud" = "sts.amazonaws.com" }\n        StringLike = { "\${${aud}}:sub" = "${sub}" }\n      }\n    }]\n  })\n}`

// TFL-R1-15 to TFL-R1-18: [name, file, content, warning, or null for none]
const LINTS: readonly (readonly [string, string, string, RegExp | null])[] = [
  ['a quoted aws-access-key-id input', '.github/workflows/ci.yml', 'jobs:\n  d:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          "aws-access-key-id": ${{ secrets.AWS_KEY }}\n          "aws-secret-access-key": ${{ secrets.AWS_SECRET }}\n', /static AWS key/],
  ['quoted AWS env names', '.github/workflows/ci.yml', 'env:\n  "AWS_ACCESS_KEY_ID": ${{ secrets.AWS_KEY }}\n  "AWS_SECRET_ACCESS_KEY": ${{ secrets.AWS_SECRET }}\n', /static AWS key/],
  ['an ARM_CLIENT_SECRET env', '.github/workflows/tf.yml', 'env:\n  ARM_CLIENT_ID: ${{ secrets.ARM_CLIENT_ID }}\n  ARM_CLIENT_SECRET: ${{ secrets.ARM_CLIENT_SECRET }}\n', /static Azure or Google/],
  ['a GOOGLE_CREDENTIALS env', '.github/workflows/tf.yml', 'env:\n  GOOGLE_CREDENTIALS: ${{ secrets.GCP_SA_KEY }}\n', /static Azure or Google/],
  ['an Azure OIDC workflow', '.github/workflows/tf.yml', 'permissions:\n  id-token: write\nenv:\n  ARM_CLIENT_ID: ${{ vars.ARM_CLIENT_ID }}\n  ARM_USE_OIDC: true\n', null],
  ['a GitHub trust by an interpolated host with repo:*', 'role.tf', TRUST('this', 'aws_iam_openid_connect_provider.this.url', 'repo:*'), /wildcard repository/],
  ['a GitHub trust by an interpolated host pinned to a repo', 'role.tf', TRUST('this', 'aws_iam_openid_connect_provider.this.url', 'repo:acme/infra:ref:refs/heads/main'), null],
  ['an EKS trust with a wildcard service account', 'role.tf', TRUST('eks', 'local.oidc', 'system:serviceaccount:*:*'), /trusts an OIDC provider without a :sub condition/],
  ['an EKS trust pinned to a service account', 'role.tf', TRUST('eks', 'local.oidc', 'system:serviceaccount:apps:web'), null],
  ['a wildcard principal not first in its list', 'bucket.tf', 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    principals {\n      type        = "AWS"\n      identifiers = [aws_iam_role.app.arn, "*"]\n    }\n  }\n}', /Principal "\*"/],
  ['a wildcard principal not first in a JSON list', 'bucket.tf', 'resource "aws_s3_bucket_policy" "p" {\n  policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n      Principal = { AWS = [aws_iam_role.app.arn, "*"] }\n      Action = "s3:GetObject"\n    }]\n  })\n}', /Principal "\*"/],
  ['a principal list with no wildcard', 'bucket.tf', 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    principals {\n      type        = "AWS"\n      identifiers = [aws_iam_role.app.arn, "arn:${data.aws_partition.current.partition}:iam::1:role/x*"]\n    }\n  }\n}', null],
]

for (const [name, file_path, content, expected] of LINTS) {
  test(`Write lint: ${name}`, async ($, on) => {
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

    const ran = await $.tool.call({ tool: 'Write', file_path, content })
    const context = (ran.context ?? []).join('\n')

    expect(ran.deny).toBe(undefined)

    if (expected === null) {
      expect(context).toBe('')
    } else {
      expect(context).toMatch(expected)
    }
  })
}

test('the GitHub host constant still marks a trust as GitHub', async ($, on) => {
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

  const ran = await $.tool.call({ tool: 'Write', file_path: 'role.tf', content: TRUST('github', 'x', 'repo:*').replaceAll('${x}', GH) })

  expect((ran.context ?? []).join('\n')).toMatch(/wildcard repository/)
})

// The new reads stay linear on 100 KB.
const SLOW: readonly (readonly [string, string])[] = [
  ['a secret key name beside a long slashed run', `aws_secret_access_${'key'} ${'aB3/'.repeat(25_000)}`],
  ['a long base64 run after a colon', `data: ${'QUtJ'.repeat(25_000)}`],
  ['many short base64 values', 'k: QUtJQUFCQ0RFRkdISUpL\n'.repeat(4_500)],
  ['a principal list never closed', 'AWS = ['.repeat(14_000)],
]

for (const [name, content] of SLOW) {
  test(`Write of ${name} is read in under a second`, async ($, on) => {
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

    const started = Date.now()

    await $.tool.call({ tool: 'Write', file_path: 'main.tf', content })

    expect(Date.now() - started < 1000).toBe(true)
  })
}
