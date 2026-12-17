import { expect, test } from 'claude-code/testing'

// The Dec 16 security review's rule gaps (CLOUD-P1-*): Terraform that hid a finding, each with the closest text that must stay quiet.
const SG = (cidr: string, extra = '', port = '22') => `resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = ${port}
  to_port           = ${port}
  protocol          = "tcp"
  cidr_blocks       = [${cidr}]
  security_group_id = "sg-1"
}
${extra}`
const V6 = (cidr: string) => SG(cidr).replace('cidr_blocks', 'ipv6_cidr_blocks')
const DYNAMIC = (ports: string) => `resource "aws_security_group" "s" {
  dynamic "ingress" {
    for_each = [${ports}]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
`
const KMS = (rotation: string) => `resource "aws_kms_key" "k" {\n  enable_key_rotation     = ${rotation}\n  deletion_window_in_days = 10\n}\n`
const PAB = (value: string) =>
  `resource "aws_s3_bucket_public_access_block" "b" {\n  bucket                  = "b"\n  block_public_acls       = ${value}\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\n`
const GRANT = (uri: string) => `resource "aws_s3_bucket_acl" "b" {
  bucket = "b"
  access_control_policy {
    grant {
      grantee {
        type = "Group"
        uri  = "${uri}"
      }
      permission = "READ"
    }
    owner {
      id = "x"
    }
  }
}
`
const JSON_SG = (cidr: string) =>
  JSON.stringify({
    resource: { aws_security_group_rule: { s: { type: 'ingress', from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: [cidr], security_group_id: 'x' } } },
    locals: { any: '0.0.0.0/0', office: '10.0.0.0/8' },
  })

// [name, file, content, the finding expected, or null for none]
const CASES: readonly (readonly [string, string, string, RegExp | null])[] = [
  // CLOUD-P1-10: a world CIDR named by a local or a variable's default.
  ['a local world CIDR', 'main.tf', SG('local.anywhere', 'locals {\n  anywhere = "0.0.0.0/0"\n}\n'), /port 22/],
  ['a variable world CIDR', 'main.tf', SG('var.anywhere', 'variable "anywhere" {\n  type    = string\n  default = "0.0.0.0/0"\n}\n'), /port 22/],
  ['a .tf.json local world CIDR', 'main.tf.json', JSON_SG('${local.any}'), /port 22/],
  ['a local office CIDR', 'main.tf', SG('local.office', 'locals {\n  office = "10.0.0.0/8"\n}\n'), null],
  ['a .tf.json local office CIDR', 'main.tf.json', JSON_SG('${local.office}'), null],
  // Codex review: a commented-out assignment names nothing.
  ['a commented world CIDR', 'main.tf', SG('local.anywhere', 'locals {\n  anywhere = "10.0.0.0/8"\n}\n# anywhere = "0.0.0.0/0"\n'), null],
  ['a local world CIDR on 443','main.tf', SG('local.anywhere', 'locals {\n  anywhere = "0.0.0.0/0"\n}\n', '443'), null],
  // Reviewer: a world CIDR second in a list, in a map, behind a resource for_each, a name collision, a PAB `true && false`.
  ['a world CIDR second in a list', 'main.tf', SG('"10.0.0.0/8", local.anywhere', 'locals {\n  anywhere = "0.0.0.0/0"\n}\n'), /port 22/],
  ['a map local world CIDR', 'main.tf', SG('local.c.any', 'locals {\n  c = {\n    any = "0.0.0.0/0"\n  }\n}\n'), /port 22/],
  ['a rule for_each over 22 and 3389', 'main.tf', 'resource "aws_vpc_security_group_ingress_rule" "r" {\n  for_each          = toset([22, 3389])\n  security_group_id = "sg-1"\n  cidr_ipv4         = "0.0.0.0/0"\n  from_port         = each.value\n  to_port           = each.value\n  ip_protocol       = "tcp"\n}\n', /port (22|3389)/],
  ['egress cidr_blocks beside a local of that name', 'main.tf', 'locals {\n  cidr_blocks = ["0.0.0.0/0"]\n}\nresource "aws_security_group_rule" "out" {\n  type              = "egress"\n  from_port         = 22\n  to_port           = 22\n  protocol          = "tcp"\n  cidr_blocks       = ["10.0.0.0/8"]\n  security_group_id = "sg-1"\n}\n', null],
  ['a PAB true && false', 'main.tf', PAB('true && false'), /public access block/],
  // CLOUD-P2-07: a port, a partition, a region or a setting named by a local or a variable's default in the same file.
  ['a port from a local', 'main.tf', 'locals {\n  ssh = 22\n}\n' + SG('"0.0.0.0/0"', '', 'local.ssh'), /port 22/],
  ['a port from a variable default', 'main.tf', 'variable "p" {\n  default = 3389\n}\n' + SG('"0.0.0.0/0"', '', 'var.p'), /port 3389/],
  ['a partition from a local', 'main.tf', 'locals {\n  part = "aws"\n  arn  = "arn:${local.part}:s3:::b"\n}\n', /partition/],
  ['a GovCloud region from a variable', 'main.tf', 'variable "region" {\n  default = "us-gov-west-1"\n}\nprovider "aws" {\n  region = var.region\n}\n', /use_fips_endpoint/],
  ['a PAB setting from a variable', 'main.tf', 'variable "x" {\n  default = false\n}\n' + PAB('var.x'), /public access block/],
  ['a port 443 from a local', 'main.tf', 'locals {\n  https = 443\n}\n' + SG('"0.0.0.0/0"', '', 'local.https'), null],
  ['a region from a variable', 'main.tf', 'variable "region" {\n  default = "us-east-1"\n}\nprovider "aws" {\n  region = var.region\n}\n', null],
  ['a local given two values', 'main.tf', 'locals {\n  p = 22\n}\nlocals {\n  p = 443\n}\n' + SG('"0.0.0.0/0"', '', 'local.p'), null],
  // Reviewer, pass 2: a map key of the same name, a validation block before the default, a decimal port.
  ['a local beside a map key of its name', 'main.tf', 'locals {\n  ssh = 22\n  labels = {\n    ssh = "on"\n  }\n}\n' + SG('"0.0.0.0/0"', '', 'local.ssh'), /port 22/],
  ['a default after a validation block', 'main.tf', 'variable "p" {\n  type = number\n  validation {\n    condition = var.p > 0\n    error_message = "x"\n  }\n  default = 22\n}\n' + SG('"0.0.0.0/0"', '', 'var.p'), /port 22/],
  ['a decimal port', 'main.tf', 'locals {\n  ssh = 22.0\n}\n' + SG('"0.0.0.0/0"', '', 'local.ssh'), /port 22/],
  // CLOUD-P2-08: a public access block with a setting left out, which Terraform sets false.
  ['a PAB with three settings', 'main.tf', PAB('true').replace('  block_public_policy     = true\n', ''), /public access block/],
  ['a PAB setting set null', 'main.tf', PAB('true').replace('block_public_policy     = true', 'block_public_policy     = null'), /public access block/],
  ['a PAB setting only in a string', 'main.tf', PAB('true').replace('  block_public_policy     = true\n', '  bucket_note = "block_public_policy = true"\n'), /public access block/],
  ['a PAB with unquoted labels', 'main.tf', PAB('true').replace('"aws_s3_bucket_public_access_block" "b"', 'aws_s3_bucket_public_access_block b').replace('  block_public_policy     = true\n', ''), /public access block/],
  // Codex, pass 2: a commented-out setting is no setting.
  ['a PAB setting commented out', 'main.tf', PAB('true').replace('  block_public_policy     = true\n', '  # block_public_policy = true\n'), /public access block/],
  ['an account PAB with one setting', 'main.tf', 'resource "aws_s3_account_public_access_block" "a" {\n  block_public_acls = true\n}\n', /public access block/],
  // CLOUD-P1-11: IPv6's /0 in other spellings, and a protocol in capitals.
  ['::0/0', 'main.tf', V6('"::0/0"'), /port 22/],
  ['0::/0', 'main.tf', V6('"0::/0"'), /port 22/],
  ['the long IPv6 /0', 'main.tf', V6('"0:0:0:0:0:0:0:0/0"'), /port 22/],
  ['protocol ALL', 'main.tf', SG('"0.0.0.0/0"', '', '0').replace('"tcp"', '"ALL"'), /port 22/],
  ['an IPv6 /32', 'main.tf', V6('"2001:db8::/32"'), null],
  ['an IPv6 /10', 'main.tf', V6('"fe80::/10"'), null],
  // CLOUD-P1-12: HCL's \u escapes and a literal interpolated.
  ['an escaped world CIDR', 'main.tf', SG('"0.0.0.0\\u002f0"'), /port 22/],
  ['an escaped partition', 'main.tf', 'locals {\n  r = "arn:\\u0061ws:iam::123456789012:role/x"\n}\n', /partition/],
  ['an escaped partition in .tf.json', 'main.tf.json', '{"locals":{"r":"arn:\\u0061ws:iam::123456789012:role/x"}}', /partition/],
  ['an interpolated partition', 'main.tf', 'locals {\n  r = "arn:${"aws"}:iam::123456789012:role/x"\n}\n', /partition/],
  ['a partition from data', 'main.tf', 'locals {\n  r = "arn:${data.aws_partition.current.partition}:iam::123456789012:role/x"\n}\n', null],
  ['an escaped quote', 'main.tf', 'locals {\n  r = "say \\u0022hi\\u0022"\n}\n', null],
  // CLOUD-P1-13: a dynamic block's ports from its for_each list.
  ['dynamic ports 22 and 3389', 'main.tf', DYNAMIC('22, 3389'), /port 22 and 3389/],
  ['dynamic port 443', 'main.tf', DYNAMIC('443'), null],
  // CLOUD-P1-14: rotation that is not plainly true, a negated public access block, a public grant by URI.
  ['rotation true && false', 'main.tf', KMS('true && false'), /rotation/],
  ['rotation true', 'main.tf', KMS('true'), null],
  ['rotation true with a comment', 'main.tf', KMS('true # yearly'), null],
  ['block_public_acls = !true', 'main.tf', PAB('!true'), /public access block/],
  ['block_public_acls = true', 'main.tf', PAB('true'), null],
  ['a grant to AllUsers', 'main.tf', GRANT('http://acs.amazonaws.com/groups/global/AllUsers'), /AllUsers/],
  ['a grant to AuthenticatedUsers', 'main.tf', GRANT('http://acs.amazonaws.com/groups/global/AuthenticatedUsers'), /AllUsers/],
  ['a grant to the log delivery group', 'main.tf', GRANT('http://acs.amazonaws.com/groups/s3/LogDelivery'), null],
  // CLOUD-P1-15: a path Windows writes as main.tf.
  ['main.tf.', 'C:\\repo\\main.tf.', SG('"0.0.0.0/0"'), /port 22/],
  ['main.tf with a trailing space', 'C:\\repo\\main.tf ', SG('"0.0.0.0/0"'), /port 22/],
  ['main.tf::$DATA', 'C:\\repo\\main.tf::$DATA', SG('"0.0.0.0/0"'), /port 22/],
  ['main.txt', 'C:\\repo\\main.txt', SG('"0.0.0.0/0"'), null],
]

// Codex review: a long blank run after an assignment is read in linear time.
test('a long blank run after an assignment is read at once', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repo' }))
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: 'main.tf', content: `locals { x = ${' '.repeat(100_000)}x }` } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})

test('a long run of 0: is read at once', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repo' }))
  on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
  const started = Date.now()

  await $.tool.call({ tool: 'Write', file_path: 'main.tf', content: `locals {\n  x = "${'0:'.repeat(40_000)}"\n}\n` } as never)

  expect(Date.now() - started).toBeLessThan(2000)
})

for (const [name, file, content, expected] of CASES) {
  test(`${expected === null ? 'no finding' : 'a finding'}: ${name}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repo' }))
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))

    const ran = await $.tool.call({ tool: 'Write', file_path: file, content } as never)
    const context = (ran.context ?? []).join('\n')

    if (expected === null) {
      expect(context).toBe('')
    } else {
      expect(context).toMatch(expected)
    }
  })
}
