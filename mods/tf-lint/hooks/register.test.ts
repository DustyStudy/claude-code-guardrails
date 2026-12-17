import { expect, test } from 'claude-code/testing'

const SSH_OPEN = `resource "aws_security_group" "bastion" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`
const RANGE_OPEN = `resource "aws_vpc_security_group_ingress_rule" "all" {
  from_port = 0
  to_port   = 65535
  cidr_ipv4 = "0.0.0.0/0"
}`
const CLEAN = `# was arn:aws:iam::123456789012:role/old
resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
locals {
  role = "arn:\${data.aws_partition.current.partition}:iam::\${var.account_id}:role/x"
}`
// A GitHub OIDC role trust in each of its three forms: a jsonencode map, heredoc JSON, and aws_iam_policy_document blocks.
const GH = 'token.actions.githubusercontent.com'
const AUD = `        StringEquals = { "${GH}:aud" = "sts.amazonaws.com" }`
const SUB = (value: string) => `        StringLike = { "${GH}:sub" = ${value} }`
const ROLE = (conditions: string) =>
  `resource "aws_iam_role" "deploy" {\n  assume_role_policy = jsonencode({\n    Statement = [{\n      Action    = "sts:AssumeRoleWithWebIdentity"\n      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }\n      Condition = {\n${conditions}\n      }\n    }]\n  })\n}`
const HEREDOC = (sub: string) =>
  `resource "aws_iam_role" "ci" {\n  assume_role_policy = <<EOF\n{\n  "Statement": [{\n    "Effect": "Allow",\n    "Principal": { "Federated": "arn:\${data.aws_partition.current.partition}:iam::1:oidc-provider/${GH}" },\n    "Action": "sts:AssumeRoleWithWebIdentity",\n    "Condition": {\n      "StringEquals": { "${GH}:aud": "sts.amazonaws.com" },\n      "StringLike": { "${GH}:sub": [${sub}] }\n    }\n  }]\n}\nEOF\n}`
const DOCUMENT = (sub: string) =>
  `data "aws_iam_policy_document" "trust" {\n  statement {\n    actions = ["sts:AssumeRoleWithWebIdentity"]\n    principals {\n      type        = "Federated"\n      identifiers = [aws_iam_openid_connect_provider.github.arn]\n    }\n    condition {\n      test     = "StringEquals"\n      variable = "${GH}:aud"\n      values   = ["sts.amazonaws.com"]\n    }\n    condition {\n      values   = [${sub}]\n      test     = "StringLike"\n      variable = "${GH}:sub"\n    }\n  }\n}`
const STATIC_KEYS =
  'jobs:\n  deploy:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}\n          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n          aws-region: us-gov-west-1'
const OIDC_WORKFLOW =
  'permissions:\n  id-token: write\n  contents: read\njobs:\n  deploy:\n    steps:\n      # aws-access-key-id: ${{ secrets.OLD_KEY }}\n      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n          role-to-assume: arn:aws-us-gov:iam::1:role/deploy\n          aws-region: us-gov-west-1'

// Built in parts, so no secret scanner takes the fixtures for real ones.
const KEY = `${'AKIA'}${'ABCDEFGHIJKLMNOP'}`
const TOKEN = `${'ghp'}_${'c'.repeat(36)}`
const K = `${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl`
const WORD = `${'asia'}pacificnortheast`
const EKS ='oidc.eks.us-east-1.amazonaws.com/id/ABC'
const BY_REFERENCE = (conditions: string) => ROLE(conditions).replace('.github.', '.this.')
const KEY_OUTPUTS =
  'outputs:\n  aws-access-key-id:\n    description: The temporary key id\n    value: ${{ steps.assume.outputs.aws-access-key-id }}\n  aws-secret-access-key:\n    value: ${{ steps.assume.outputs.aws-secret-access-key }}\nruns:\n  using: composite\n  steps:\n    - id: assume\n      uses: aws-actions/configure-aws-credentials@v4\n      with:\n        role-to-assume: ${{ inputs.role }}\n        output-credentials: true'
const SSH_RULE = (type: string, name: string) =>
  `resource "aws_vpc_security_group_${type}_rule" "${name}" {\n  from_port = 22\n  to_port = 22\n  ip_protocol = "tcp"\n  cidr_ipv4 = "0.0.0.0/0"\n}`

// What the model reads after the write, or undefined when the write was denied.
const FLAGS: readonly (readonly [string, string, string, RegExp | null | undefined])[] = [
  ['an ARN with a hardcoded partition', 'main.tf', 'role = "arn:aws:iam::1:role/x"', /partition/],
  ['a GovCloud ARN, hardcoded too', 'main.tf', 'role = "arn:aws-us-gov:iam::1:role/x"', /partition/],
  ['SSH open to the world', 'sg.tf', SSH_OPEN, /port 22 /],
  ['a port range covering SSH and RDP', 'sg.tf', RANGE_OPEN, /port 22 and 3389/],
  ['all-protocol ingress', 'sg.tf', 'ingress {\n  from_port = 0\n  to_port = 0\n  protocol = "-1"\n  cidr_blocks = ["0.0.0.0/0"]\n}', /port 22 and 3389/],
  ['an all-protocol ingress rule resource', 'sg.tf', 'resource "aws_vpc_security_group_ingress_rule" "all" {\n  ip_protocol = "-1"\n  cidr_ipv6 = "::/0"\n}', /port 22 and 3389/],
  ['all-protocol named only in a trailing comment', 'sg.tf', 'ingress {\n  protocol = "tcp" # protocol = "-1"\n  from_port = 443\n  to_port = 443\n  cidr_blocks = ["0.0.0.0/0"]\n}', null],
  ['clean Terraform', 'sg.tf', CLEAN, null],
  ['an ingress rule resource with tags', 'sg.tf', 'resource "aws_vpc_security_group_ingress_rule" "ssh" {\n  from_port = 22\n  to_port = 22\n  cidr_ipv4 = "0.0.0.0/0"\n  tags = { Name = "ssh" }\n}', /port 22 /],
  ['a KMS key with rotation only in its description', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "logs # enable_key_rotation = true"\n  deletion_window_in_days = 30\n}', /enable_key_rotation/],
  ['a KMS key with a window only in its description', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "logs # deletion_window_in_days = 30"\n  enable_key_rotation = true\n}', /7 to 30/],
  ['a KMS key with a key spec only in its description', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "logs # key_spec = \\"RSA_2048\\""\n  deletion_window_in_days = 30\n}', /enable_key_rotation/],
  ['a KMS key with neither setting', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "logs"\n  tags = {\n    team = "sec"\n  }\n}', /enable_key_rotation = true; and .*deletion_window_in_days of 7 to 30/],
  ['a KMS key whose rotation sits only in a nested block', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  deletion_window_in_days = 30\n  dynamic "x" {\n    content {\n      enable_key_rotation = true\n    }\n  }\n}', /enable_key_rotation/],
  ['a compliant KMS key with a brace in its description', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "closing } brace"\n  enable_key_rotation     = true\n  deletion_window_in_days = 30\n}', null],
  ['a KMS key whose only window sits in its tags', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation = true\n  tags = { note = "{}", deletion_window_in_days = 30 }\n}', /7 to 30/],
  ['a KMS key with a quoted 3-day window', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = true\n  deletion_window_in_days = "3"\n}', /7 to 30/],
  ['a KMS key with a negative window', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = true\n  deletion_window_in_days = -1\n}', /7 to 30/],
  ['a KMS key with a 3-day window','kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = true\n  deletion_window_in_days = 3\n}', /7 to 30/],
  ['a compliant KMS key', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = true\n  deletion_window_in_days = 30\n  tags = { team = "sec" }\n}', null],
  ['a KMS key whose window comes from a variable', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = true\n  deletion_window_in_days = var.window\n}', null],
  ['an asymmetric signing key, which cannot rotate', 'kms.tf', 'resource "aws_kms_key" "sign" {\n  customer_master_key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n  deletion_window_in_days = 7\n}', null],
  ['an edit inside a KMS key, its header out of sight', 'kms.tf', '  deletion_window_in_days = 30\n}', null],
  ['a GovCloud provider without FIPS', 'providers.tf', 'provider "aws" {\n  region = "us-gov-west-1"\n  assume_role {\n    role_arn = "arn:${data.aws_partition.current.partition}:iam::1:role/x"\n  }\n}', /use_fips_endpoint = true/],
  ['a GovCloud provider with FIPS', 'providers.tf', 'provider "aws" {\n  alias = "east"\n  region = "us-gov-east-1"\n  use_fips_endpoint = true\n}', null],
  ['a commercial provider', 'providers.tf', 'provider "aws" {\n  region = "us-east-1"\n}', null],
  ['an ARN outside Terraform', 'README.md', 'arn:aws:iam::1:role/x', null],
  ['a live access key, in any file', 'notes.md', `key ${'AKIA'}${'ABCDEFGHIJKLMNOP'}`, undefined],
  ["AWS's sample access key", 'notes.md', 'key AKIAIOSFODNN7EXAMPLE', null],
  // Built in parts, so no secret scanner takes the fixtures for real ones.
  ['a private key', 'deploy/key.txt', `-----BEGIN OPENSSH ${'PRIVATE'} KEY-----\nabc`, undefined],
  ['a GitHub token', '.github/notes.md', `token ${'ghp'}_${'a'.repeat(36)}`, undefined],
  ['a Slack token', 'config.yml', `slack: ${'xoxb'}-1234567890-abcdef`, undefined],
  ['a PGP private key block', 'backup.asc', `-----BEGIN PGP ${'PRIVATE'} KEY BLOCK-----\nabc`, undefined],
  ['an encrypted private key', 'k.txt', `-----BEGIN ENCRYPTED ${'PRIVATE'} KEY-----\nabc`, undefined],
  ['a fine-grained GitHub token', 'notes.md', `${'github'}_pat_${'A1b2'.repeat(20)}`, undefined],
  ['a GitLab token', '.gitlab-ci.yml', `TOKEN: ${'glpat'}-${'aB3_'.repeat(5)}`, undefined],
  ['an npm token', 'ci.yml', `NPM_TOKEN: ${'npm'}_${'aB3d'.repeat(9)}`, undefined],
  ['a Slack app token', 'config.yml', `slack: ${'xoxs'}-1234567890-abcdef`, undefined],
  ['a Slack app-level token', 'config.yml', `slack: ${'xapp'}-1-A0AB12CD3-1234567890-abcdef`, undefined],
  ['a Slack webhook', 'alerts.tf', `url = "https://${'hooks.slack'}.com/services/T0AB12CD3/B0AB12CD3/${'aB3d'.repeat(6)}"`, undefined],
  ['an Anthropic key', 'app.py', `key = "${'sk-ant'}-api03-${'aB3d'.repeat(6)}"`, undefined],
  ['an OpenAI project key', 'app.py', `key = "${'sk-proj'}-${'aB3d'.repeat(6)}"`, undefined],
  ['an older OpenAI key', 'app.py', `key = "${'sk'}-${'aB3d'.repeat(12)}"`, undefined],
  ['a Stripe live key', 'pay.ts', `const key = '${'sk_live'}_${'aB3d'.repeat(6)}'`, undefined],
  ['a Stripe restricted live key', 'pay.ts', `const key = '${'rk_live'}_${'aB3d'.repeat(6)}'`, undefined],
  ['a Google API key', 'maps.js', `key=${'AIza'}${'aB3d_-x'.repeat(5)}`, undefined],
  ['an Azure storage key', 'main.tf', `conn = "DefaultEndpointsProtocol=https;AccountName=x;${'AccountKey'}=${'aB3+/'.repeat(17)}a==;"`, undefined],
  ['a Supabase token', 'env.ts', `${'sbp'}_${'a1b2c3d4'.repeat(5)}`, undefined],
  ['a Supabase secret key', 'env.ts', `${'sb_secret'}_${'aB3d'.repeat(6)}`, undefined],
  // Dec 16 review: the formats commit-secret-guard added.
  ['a Hugging Face token', 'main.tf', `t = "${'hf'}_${'aB3d'.repeat(8)}aB"`, undefined],
  ['a SendGrid key', 'main.tf', `t = "${'SG'}.${'aB3d_'.repeat(4)}aB.${'aB3d-'.repeat(8)}aB3"`, undefined],
  ['a PyPI token', 'ci.yml', `t: ${'pypi'}-AgEIcHlwaS5vcmc${'aB3d'.repeat(13)}`, undefined],
  ['a Docker Hub token', 'ci.yml', `t: ${'dckr_pat'}_${'aB3d'.repeat(7)}`, undefined],
  ['a DigitalOcean token', 'main.tf', `t = "${'dop_v1'}_${'a1b2c3d4'.repeat(8)}"`, undefined],
  ['a Databricks token', 'main.tf', `t = "${'dapi'}${'a1b2c3d4'.repeat(4)}"`, undefined],
  ['a Shopify token', 'main.tf', `t = "${'shpat'}_${'a1B2c3D4'.repeat(4)}"`, undefined],
  ['an Azure client secret', 'main.tf', `t = "abc${'8Q~'}${'aB3d.'.repeat(6)}aB3"`, undefined],
  ['a Vault token', 'main.tf', `t = "${'hvs'}.${'aB3d_'.repeat(19)}"`, undefined],
  ['a Doppler token', 'main.tf', `t = "${'dp.st'}.${'aB3d'.repeat(11)}"`, undefined],
  ['a Grafana service account token', 'main.tf', `t = "${'glsa'}_${'aB3d'.repeat(8)}_${'a1b2c3d4'}"`, undefined],
  ['a Postman key', 'main.tf', `t = "${'PMAK'}-${'a1b2c3'.repeat(4)}-${'a1b2c3d4e5f6'.repeat(2)}a1b2c3d4e5"`, undefined],
  ['a Linear key', 'main.tf', `t = "${'lin_api'}_${'aB3d'.repeat(10)}"`, undefined],
  ['a Groq key', 'main.tf', `t = "${'gsk'}_${'aB3d'.repeat(13)}"`, undefined],
  // Dec 16 review, pass 5.
  ['an OpenRouter key', 'app.py', `key = "${'sk-or'}-v1-${'aB3d'.repeat(8)}"`, undefined],
  ['a Bedrock API key', 'main.tf', `t = "${'ABSKQmVkcm9ja0FQSUtleS'}${'aB3d'.repeat(6)}"`, undefined],
  ['a Terraform Cloud token', 'main.tf', `t = "${'aB3d'.repeat(3)}aB.${'atlasv1'}.${'aB3d'.repeat(16)}"`, undefined],
  ['a Pulumi token', 'ci.yml', `t: ${'pul'}-${'a1b2c3d4'.repeat(5)}`, undefined],
  ['a Stripe webhook secret', 'pay.ts', `const s = '${'whsec'}_${'aB3d'.repeat(7)}'`, undefined],
  ['an Atlassian token', 'main.tf', `t = "${'ATATT3'}${'aB3d'.repeat(13)}"`, undefined],
  ['an xAI key', 'app.py', `key = "${'xai'}-${'aB3d'.repeat(18)}"`, undefined],
  ['a Perplexity key', 'app.py', `key = "${'pplx'}-${'aB3d'.repeat(11)}"`, undefined],
  ['a Replicate token', 'app.py', `key = "${'r8'}_${'aB3d'.repeat(9)}a"`, undefined],
  ['a Twilio key', 'main.tf', `t = "${'SK'}${'a1b2c3d4'.repeat(4)}"`, undefined],
  ['a Telegram bot token', 'main.tf', `t = "123456789:${'AA'}${'aB3d'.repeat(8)}a"`, undefined],
  ['a New Relic key', 'main.tf', `t = "${'NRAK'}-${'A1B2C3D4E'.repeat(3)}"`, undefined],
  ['a Sentry token', 'main.tf', `t = "${'sntrys'}_${'aB3d'.repeat(16)}"`, undefined],
  ['an Azure SAS URL', 'main.tf', `u = "https://a.blob.core.windows.net/c?sv=2024-01-01&sp=r&${'sig'}=${'aB3d'.repeat(9)}"`, undefined],
  ['a base64 private key', 'kubeconfig', `client-key-data: ${'LS0tLS1CRUdJTi'}BSU0EgUFJJVkFURSBLRVktLS0tLQo${'aB3d'.repeat(16)}`, undefined],
  ['an Azure blob URL without a signature', 'main.tf', 'u = "https://a.blob.core.windows.net/c?sv=2024-01-01&sp=r"', null],
  ['a Hugging Face model id', 'main.tf', 'model = "hf_hub/bert-base"', null],
  // What looks close and is not a secret.
  ['a Stripe test key', 'pay.test.ts', `const key = 'sk_test_${'aB3d'.repeat(6)}'`, null],
  ['a CSS class that starts sk-', 'spinner.css', '.sk-fading-circle-container-animation { color: red }', null],
  ['an Anthropic key placeholder', 'README.md', 'ANTHROPIC_API_KEY=sk-ant-api03-EXAMPLEEXAMPLEEXAMPLE', null],
  ['a key named by its variable', 'main.tf', 'api_key = var.openai_api_key # sk-...', null],
  ['a Slack webhook placeholder', 'README.md', 'https://hooks.slack.com/services/T000/B000/XXXX', null],
  ['a PGP public key block', 'key.asc', '-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc', null],
  ['a JWT in a fixture', 'auth.test.ts', 'const t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"', null],
  ['an Azure connection string that uses a variable', 'main.tf', 'conn = "AccountName=x;AccountKey=${var.key};"', null],
  ['an ssh-ed25519 public line', 'id_ed25519.pub', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 me@host', null],
  ['an unquoted secret key in a .env file', '.env', `AWS_SECRET_ACCESS_${'KEY'}=${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl`, undefined],
  ["AWS's sample secret key, unquoted", '.env', `AWS_SECRET_ACCESS_${'KEY'}=wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`, null],
  // Found in red-team review.
  ['a provider secret_key', 'providers.tf', `provider "aws" {\n  secret_${'key'} = "${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl"\n}`, undefined],
  ['a secret key in STS JSON', 'creds.json', `{ "SecretAccess${'Key'}": "${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl" }`, undefined],
  ['a provider secret_key from a variable', 'providers.tf', 'provider "aws" {\n  region = "us-east-1"\n  secret_key = var.secret_key\n}', null],
  ['an SSH rule resource with a lifecycle block', 'sg.tf', 'resource "aws_security_group_rule" "ssh" {\n  type = "ingress"\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n  lifecycle {\n    create_before_destroy = true\n  }\n}', /port 22 /],
  ['an egress rule resource with a lifecycle block', 'sg.tf', 'resource "aws_security_group_rule" "out" {\n  type = "egress"\n  from_port = 0\n  to_port = 65535\n  cidr_blocks = ["0.0.0.0/0"]\n  lifecycle {\n    create_before_destroy = true\n  }\n}', null],
  ['clean Terraform with a lifecycle block', 'sg.tf', CLEAN.replace('  egress {', '  lifecycle {\n    create_before_destroy = true\n  }\n  egress {'), null],
  ['a KMS key with unquoted labels', 'kms.tf', 'resource aws_kms_key logs {\n  description = "logs"\n}', /enable_key_rotation = true; and .*7 to 30/],
  ['a GovCloud provider with an unquoted label', 'providers.tf', 'provider aws {\n  region = "us-gov-west-1"\n}', /use_fips_endpoint = true/],
  ['a KMS key whose rotation sits in a block comment', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  /* enable_key_rotation = true */\n  deletion_window_in_days = 30\n}', /enable_key_rotation/],
  ['a wildcard ARN path before a cron step', 'iam.tf', 'locals {\n  path = "bucket/*"\n  from_port = 22\n  to_port = 22\n  cidr = "0.0.0.0/0"\n  cron = "cron(0 */2 * * ? *)"\n}', /port 22 /],
  ['an ARN in an OpenTofu file', 'main.tofu', 'role = "arn:aws:iam::1:role/x"', /partition/],
  ['an ARN in an isolated partition', 'main.tf', 'role = "arn:aws-iso-b:iam::1:role/x"', /partition/],
  // Static IAM credentials.
  ['an IAM access key', 'iam.tf', 'resource "aws_iam_access_key" "ci" {\n  user = aws_iam_user.ci.name\n}', /static IAM access key/],
  ['an IAM access key with unquoted labels', 'iam.tf', 'resource aws_iam_access_key ci {\n  user = "ci"\n}', /static IAM access key/],
  ['an IAM access key in .tf.json', 'iam.tf.json', '{ "resource": { "aws_iam_access_key": { "ci": { "user": "ci" } } } }', /static IAM access key/],
  ['an IAM console password', 'iam.tf', 'resource "aws_iam_user_login_profile" "me" {\n  user = aws_iam_user.me.name\n}', /console password/],
  ['an IAM user without keys', 'iam.tf', 'resource "aws_iam_user" "ci" {\n  name = "ci"\n}', null],
  // Long-lived keys in other clouds.
  ['a Google service account key', 'gcp.tf', 'resource "google_service_account_key" "ci" {\n  service_account_id = google_service_account.ci.name\n}', /long-lived Google service account key \(google_service_account_key\); use workload identity federation/],
  ['a Google service account key in .tf.json', 'gcp.tf.json', '{ "resource": { "google_service_account_key": { "ci": { "service_account_id": "ci" } } } }', /long-lived Google service account key/],
  ['an Azure application password', 'azure.tf', 'resource "azuread_application_password" "ci" {\n  application_id = azuread_application.ci.id\n}', /long-lived Azure application client secret \(azuread_application_password\); use a federated identity credential/],
  ['an Azure service principal password, unquoted', 'azure.tf', 'resource azuread_service_principal_password ci {\n  service_principal_id = azuread_service_principal.ci.id\n}', /long-lived Azure service principal secret \(azuread_service_principal_password\); use a federated identity credential/],
  ['a Google service account and its IAM member', 'gcp.tf', 'resource "google_service_account" "ci" {\n  account_id = "ci"\n}\nresource "google_service_account_iam_member" "wif" {\n  role = "roles/iam.workloadIdentityUser"\n}', null],
  ['a longer type name than the key', 'gcp.tf', 'resource "google_service_account_key_rotation" "ci" {\n  name = "ci"\n}', null],
  ['an Azure federated identity credential', 'azure.tf', 'resource "azuread_application_federated_identity_credential" "ci" {\n  issuer = "https://token.actions.githubusercontent.com"\n}', null],
  // Over-broad actions.
  ['a jsonencode policy granting every action', 'iam.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect   = "Allow"\n    Action   = "*"\n    Resource = "*"\n  }]\n})', /grants every action \(Action "\*"\) in a policy; name the actions the identity needs/],
  ['a JSON policy with * in its action list', 'iam.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "*" }] }\nEOF', /grants every action/],
  ['a JSON policy with a bare * action', 'iam.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }] }\nEOF', /grants every action/],
  ['a policy document granting every action', 'iam.tf', 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions   = ["*"]\n    resources = ["*"]\n  }\n}', /grants every action/],
  ['an HCL action of *', 'iam.tf', 'statement {\n  action = "*"\n}', /grants every action/],
  ['a policy granting all IAM actions', 'iam.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect   = "Allow"\n    Action   = ["s3:GetObject", "iam:*"]\n    Resource = "*"\n  }]\n})', /grants all IAM or STS actions \(iam:\* or sts:\*\); name the actions it needs/],
  ['a policy document granting all STS actions', 'iam.tf', 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["sts:*"]\n  }\n}', /grants all IAM or STS actions/],
  ['an escaped JSON policy in .tf.json granting every action', 'iam.tf.json', '{"policy":"{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",\\"Resource\\":\\"*\\"}]}"}', /grants every action/],
  ['an escaped JSON policy with one action and a * resource', 'iam.tf.json', '{"policy":"{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"*\\"}]}"}', null],
  ['an action list with all of IAM, then *', 'iam.tf', 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["iam:*", "*"]\n  }\n}', /grants every action .*; and grants all IAM or STS actions/],
  ['specific actions on every resource', 'iam.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect   = "Allow"\n    Action   = ["s3:GetObject", "s3:List*"]\n    Resource = "*"\n  }]\n})', null],
  ['one action and a * resource on one line', 'iam.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*" }] }\nEOF', null],
  ['an action list and a * resource list on one line', 'iam.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"] }] }\nEOF', null],
  ['a KMS key-admin statement', 'kms.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Principal": { "AWS": "${local.root}" }, "Action": "kms:*", "Resource": "*" }] }\nEOF', null],
  ['a deny of everything but IAM and STS', 'scp.tf', 'data "aws_iam_policy_document" "d" {\n  statement {\n    effect      = "Deny"\n    not_actions = ["iam:*", "sts:*"]\n    resources   = ["*"]\n  }\n}\nlocals {\n  p = jsonencode({ Effect = "Deny", NotAction = ["iam:*"], Resource = "*" })\n}', null],
  // GitHub OIDC trust.
  ['a GitHub OIDC trust pinned to a branch', 'role.tf', ROLE(`${AUD}\n${SUB('"repo:acme/infra:ref:refs/heads/main"')}`), null],
  ['a GitHub OIDC trust for any repo in an org', 'role.tf', ROLE(`${AUD}\n${SUB('"repo:acme/*"')}`), /wildcard repository \(1 :sub value\)/],
  ['a GitHub OIDC trust listing repo:*', 'role.tf', ROLE(`${AUD}\n${SUB('["repo:acme/infra:*", "repo:*"]')}`), /wildcard repository \(1 :sub value\)/],
  ['a GitHub OIDC trust for a bare *', 'role.tf', ROLE(`${AUD}\n${SUB('"*"')}`), /wildcard repository \(1 :sub value\)/],
  ['a GitHub OIDC trust with two wildcard subs', 'role.tf', ROLE(`${AUD}\n${SUB('["repo:*", "*"]')}`), /wildcard repository \(2 :sub values\)/],
  ['a GitHub OIDC trust without sub', 'role.tf', ROLE(AUD), /without a :sub condition/],
  ['a GitHub OIDC trust without aud', 'role.tf', ROLE(SUB('"repo:acme/infra:*"')), /without a :aud condition/],
  ['a GitHub OIDC trust with an interpolated repo', 'role.tf', ROLE(`${AUD}\n${SUB('"repo:${var.org}/${var.repo}:*"')}`), null],
  ['a GitHub OIDC trust with an interpolated org and a wildcard repo', 'role.tf', ROLE(`${AUD}\n${SUB('"repo:${var.org}/*"')}`), /wildcard repository/],
  ['a GitHub OIDC trust in heredoc JSON', 'role.tf', HEREDOC('"repo:acme/infra:environment:prod"'), null],
  ['a wildcard GitHub OIDC trust in heredoc JSON', 'role.tf', HEREDOC('"repo:acme/*"'), /wildcard repository/],
  ['a GitHub OIDC trust in a policy document', 'role.tf', DOCUMENT('"repo:acme/infra:ref:refs/heads/main"'), null],
  ['a wildcard GitHub OIDC trust in a policy document', 'role.tf', DOCUMENT('"repo:acme/*"'), /wildcard repository/],
  ['a GitHub OIDC trust with no condition, its provider by reference', 'role.tf', ROLE(''), /without a :sub condition.*without a :aud condition/],
  ['an EKS OIDC trust by reference with no condition', 'role.tf', ROLE('').replace('.github.', '.eks.'), /trusts an OIDC provider without a :sub condition.*trusts an OIDC provider without a :aud condition/],
  ['the GitHub OIDC provider', 'oidc.tf', `resource "aws_iam_openid_connect_provider" "github" {\n  url            = "https://${GH}"\n  client_id_list = ["sts.amazonaws.com"]\n}`, null],
  // Wildcard principals.
  ['a bucket policy open to everyone', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect    = "Allow"\n    Principal = "*"\n    Action    = "s3:GetObject"\n    Resource  = "*"\n  }]\n})', /Principal "\*" with no condition/],
  ['an AWS "*" principal list in JSON', 'bucket.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Principal": { "AWS": ["*"] }, "Action": "sqs:SendMessage" }] }\nEOF', /Principal "\*"/],
  ['a policy document open to everyone', 'bucket.tf', 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    principals {\n      type        = "AWS"\n      identifiers = ["*"]\n    }\n  }\n}', /Principal "\*"/],
  ['a TLS-only deny to everyone', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect    = "Deny"\n    Principal = "*"\n    Action    = "s3:*"\n    Resource  = "*"\n    Condition = { Bool = { "aws:SecureTransport" = "false" } }\n  }]\n})', null],
  ['a wildcard resource and action, no principal', 'iam.tf', 'policy = <<EOF\n{ "Statement": [{ "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*" }] }\nEOF\ndata "aws_iam_policy_document" "d" {\n  statement {\n    actions   = ["s3:*"]\n    resources = ["*"]\n  }\n}', null],
  // Secret variables and outputs.
  ['a password variable without sensitive', 'variables.tf', 'variable "db_password" {\n  type = string\n}', /variable "db_password" without sensitive = true/],
  ['a sensitive password variable', 'variables.tf', 'variable "db_password" {\n  type      = string\n  sensitive = true\n  default   = ""\n}', null],
  ['a token variable with a literal default', 'variables.tf', 'variable "api_token" {\n  sensitive = true\n  default   = "hunter2"\n}', /variable "api_token" a literal default/],
  ['a secret variable defaulting to null', 'variables.tf', 'variable "client_secret" {\n  sensitive = true\n  default   = null\n}', null],
  ['a password variable with a heredoc default', 'variables.tf', 'variable "db_password" {\n  sensitive = true\n  default   = <<EOT\nhunter2\nEOT\n}', /variable "db_password" a literal default/],
  ['a password variable whose description names sensitive', 'variables.tf', 'variable "db_password" {\n  description = "Set sensitive = true on callers"\n}', /variable "db_password" without sensitive = true/],
  ['a secret ARN variable', 'variables.tf', 'variable "secret_arn" {\n  type = string\n}', null],
  ['a password length variable', 'variables.tf', 'variable "password_length" {\n  default = 16\n}', null],
  ['a token output without sensitive', 'outputs.tf', 'output "token" {\n  value = aws_x.y.token\n}', /output "token" without sensitive = true/],
  ['a sensitive token output', 'outputs.tf', 'output "token" {\n  value     = aws_x.y.token\n  sensitive = true\n}', null],
  // GitHub Actions workflows.
  ['a workflow with static AWS keys', '.github/workflows/deploy.yml', STATIC_KEYS, /role-to-assume and permissions: id-token: write/],
  ['a workflow with keys in env, on a Windows path', 'C:\\repo\\.github\\workflows\\ci.yaml', 'env:\n  AWS_ACCESS_KEY_ID:   ${{ secrets.KEY }}\n  AWS_SECRET_ACCESS_KEY: ${{secrets.SECRET}}', /static AWS key/],
  ['a workflow chaining a role from a static key', '.github/workflows/deploy.yml', `${STATIC_KEYS}\n          role-to-assume: arn:aws:iam::1:role/x`, /static AWS key/],
  ['a workflow with a quoted secret in env', '.github/workflows/deploy.yml', 'env:\n  AWS_SECRET_ACCESS_KEY: "${{ secrets.KEY }}"', /static AWS key/],
  ['a workflow with a bracketed secret in env', '.github/workflows/deploy.yml', "env:\n  AWS_ACCESS_KEY_ID: ${{ secrets['KEY'] }}", /static AWS key/],
  ["a workflow passing on an earlier step's temporary keys", '.github/workflows/deploy.yml', `${OIDC_WORKFLOW}\n      - uses: some/action@v1\n        with:\n          aws-access-key-id: \${{ steps.assume.outputs.aws-access-key-id }}\n          aws-secret-access-key: '\${{ needs.auth.outputs.secret }}'`, null],
  ['a workflow using OIDC', '.github/workflows/deploy.yml', OIDC_WORKFLOW, null],
  ['a workflow with an Azure client secret in env', '.github/workflows/deploy.yml', 'env:\n  AZURE_CLIENT_SECRET: ${{ secrets.AZURE_CLIENT_SECRET }}', /passes a static Azure or Google credential to the job; use workload identity federation \(id-token: write, with azure\/login client-id, tenant-id and subscription-id, or google-github-actions\/auth with workload_identity_provider\)/],
  ['a workflow with a Google key file', '.github/workflows/deploy.yml', "steps:\n  - uses: google-github-actions/auth@v2\n    with:\n      credentials_json: '${{ secrets.GCP_SA_KEY }}'", /static Azure or Google credential/],
  ['a workflow with Azure creds JSON', '.github/workflows/deploy.yml', 'steps:\n  - uses: azure/login@v2\n    with:\n      creds: ${{ secrets.AZURE_CREDENTIALS }}', /static Azure or Google credential/],
  ['a workflow with static AWS and Azure credentials', '.github/workflows/deploy.yml', `${STATIC_KEYS}\n      - uses: azure/login@v2\n        with:\n          creds: \${{ secrets.AZURE_CREDENTIALS }}`, /static AWS key.*; and passes a static Azure or Google credential/],
  ['a workflow with a quoted creds key', '.github/workflows/deploy.yml', 'steps:\n  - uses: azure/login@v2\n    with:\n      "creds": ${{ secrets.AZURE_CREDENTIALS }}', /static Azure or Google credential/],
  ['a workflow with a Google key file in a block scalar', '.github/workflows/deploy.yml', 'steps:\n  - uses: google-github-actions/auth@v2\n    with:\n      credentials_json: >-\n        ${{ secrets.GCP_SA_KEY }}', /static Azure or Google credential/],
  ['a workflow naming creds only in a trailing comment', '.github/workflows/deploy.yml', 'env:\n  OTHER: value # creds: ${{ secrets.OLD }}', null],
  ['a workflow using Azure OIDC', '.github/workflows/deploy.yml', 'permissions:\n  id-token: write\nsteps:\n  # creds: ${{ secrets.OLD }}\n  - uses: azure/login@v2\n    with:\n      client-id: ${{ secrets.AZURE_CLIENT_ID }}\n      tenant-id: ${{ secrets.AZURE_TENANT_ID }}\n      subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}', null],
  ['a workflow using Google workload identity', '.github/workflows/deploy.yml', 'steps:\n  - uses: google-github-actions/auth@v2\n    with:\n      workload_identity_provider: projects/1/locations/global/workloadIdentityPools/gh/providers/gh\n      service_account: ci@p.iam.gserviceaccount.com', null],
  ["a workflow passing on a step's or job's credential", '.github/workflows/deploy.yml', 'steps:\n  - uses: some/action@v1\n    with:\n      creds: ${{ steps.vault.outputs.creds }}\n      credentials_json: ${{ needs.auth.outputs.json }}\n    env:\n      AZURE_CLIENT_SECRET: ${{ steps.vault.outputs.secret }}', null],
  ['key inputs outside a workflow', 'docs/config.yml', 'aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}', null],
  // Found in the hardening pass. Secrets: an escaped quote, the key's other spellings, a key after _ and EXAMPLE added to a real value.
  ['a secret key behind escaped quotes in a script', 's.sh', `echo "secret_${'key'} = \\"${K}\\"" > t.tf`, undefined],
  ['a secret key behind backtick-escaped quotes', 's.ps1', `"secret_${'key'} = \`"${K}\`"" | Set-Content t.tf`, undefined],
  ['a secret key in JSON nested in a string', 'cfg.json', `{"cfg":"{\\"aws_secret_access_${'key'}\\":\\"${K}\\"}"}`, undefined],
  ['a secret key in JSON nested twice', 'cfg.json', JSON.stringify({ a: JSON.stringify({ b: JSON.stringify({ [`secret_${'key'}`]: K }) }) }), undefined],
  ['a hyphenated secret key in a workflow', '.github/workflows/deploy.yml', `with:\n  aws-secret-access-${'key'}: ${K}`, undefined],
  ['a secret key handed to aws configure set', 'setup.sh', `aws configure set aws_secret_access_${'key'} ${K}`, undefined],
  ['a secret key in STS XML', 'creds.xml', `<SecretAccess${'Key'}>${K}</SecretAccess${'Key'}>`, undefined],
  ['a dotted secret key in a properties file', 'app.properties', `aws.secret.${'key'}=${K}`, undefined],
  ['a secret key after a hash rocket', 'config.rb', `secret_access_${'key'} => '${K}'`, undefined],
  ['a secret key after a long run of spaces', 'terraform.tfvars', `secret_${'key'}${' '.repeat(40)}= "${K}"`, undefined],
  ['an access key after an underscore', 'notes.md', `KEY_${KEY}`, undefined],
  ['an access key before an underscore', 'notes.md', `${KEY}_OLD`, undefined],
  ['a secret key with EXAMPLE after it', '.env', `AWS_SECRET_ACCESS_${'KEY'}=${K}#EXAMPLE`, undefined],
  ['a placeholder-shaped secret key that is not the sample', '.env', `AWS_SECRET_ACCESS_${'KEY'}=${'abcdEXAMPLE'}${'x'.repeat(29)}`, undefined],
  ['a GitHub token with EXAMPLE after it', 'notes.md', `${'ghp'}_${'a'.repeat(36)}EXAMPLE`, undefined],
  ['a GitHub token with EXAMPLE inside it', 'notes.md', `${'ghp'}_${'a'.repeat(18)}EXAMPLE${'a'.repeat(18)}`, undefined],
  ["AWS's sample access key after an underscore", 'notes.md', 'KEY_AKIAIOSFODNN7EXAMPLE', null],
  ["AWS's second sample secret key", 'README.md', `aws_secret_access_${'key'} = je7MtGbClwBF/2Zp9Utk/${'h3yCo8nvb'}EXAMPLEKEY`, null],
  ["AWS's sample secret key behind escaped quotes", 'README.md', `{"a":"{\\"SecretAccess${'Key'}\\":\\"wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY\\"}"}`, null],
  ['a GitHub token placeholder', 'README.md', 'GITHUB_TOKEN=ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE', null],
  ['prose about the secret key', 'README.md', 'The secret key is rotated every ninety days; aws configure set aws_secret_access_key reads it from the vault.', null],
  ['a secret key path', 'main.tf', 'secret_key_path = "/etc/app/keys/current/service/account/main.pem"', null],
  // Ports: the rule's type decides its direction, not its name.
  ['an SSH ingress rule named for egress', 'sg.tf', SSH_RULE('ingress', 'egress_proxy_ssh'), /port 22 /],
  ['an SSH egress rule named for ingress', 'sg.tf', SSH_RULE('egress', 'ingress_ssh_out'), null],
  ['an inline egress block in a group named for ingress', 'sg.tf', 'resource "aws_security_group" "ingress" {\n  egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', null],
  // Workflows: a stored key in a run step or a block scalar, and composite actions.
  ['a workflow exporting a stored key in a run step', '.github/workflows/deploy.yml', 'steps:\n  - run: export AWS_ACCESS_KEY_ID=${{ secrets.K }}', /static AWS key/],
  ['a workflow writing a stored key to GITHUB_ENV', '.github/workflows/deploy.yml', 'steps:\n  - run: echo "AWS_SECRET_ACCESS_KEY=${{ secrets.K }}" >> "$GITHUB_ENV"', /static AWS key/],
  ['a workflow running aws configure set with a stored key', '.github/workflows/deploy.yml', 'steps:\n  - run: aws configure set aws_secret_access_key ${{ secrets.K }}', /static AWS key/],
  ['a workflow running aws configure set for a profile', '.github/workflows/deploy.yml', 'steps:\n  - run: aws configure set profile.ci.aws_access_key_id "${{ secrets.K }}"', /static AWS key/],
  ['a workflow with a stored key in a block scalar', '.github/workflows/deploy.yml', 'env:\n  AWS_SECRET_ACCESS_KEY: >-\n    ${{ secrets.K }}', /static AWS key/],
  ['a workflow setting a region with aws configure set', '.github/workflows/deploy.yml', 'steps:\n  - run: aws configure set region ${{ secrets.REGION }}\n  - run: export AWS_REGION=${{ secrets.REGION }}', null],
  ['a workflow exporting temporary keys from a step', '.github/workflows/deploy.yml', 'steps:\n  - run: export AWS_ACCESS_KEY_ID=${{ steps.assume.outputs.id }}', null],
  ['a composite action with static AWS keys', '.github/actions/aws-login/action.yml', STATIC_KEYS, /static AWS key/],
  ['a nested composite action on a Windows path', 'C:\\repo\\.github\\actions\\aws\\login\\action.yaml', 'runs:\n  steps:\n    - run: export AWS_ACCESS_KEY_ID=${{ secrets.K }}', /static AWS key/],
  ['a composite action using OIDC', '.github/actions/aws-login/action.yml', OIDC_WORKFLOW, null],
  ['another file beside a composite action', '.github/actions/aws-login/config.yml', STATIC_KEYS, null],
  ['an action.yml outside .github', 'vendor/actions/aws-login/action.yml', STATIC_KEYS, /static AWS key/],
  // Secret names: API keys.
  ['an API key variable with a literal default', 'variables.tf', 'variable "api_key" {\n  default = "abc123"\n}', /variable "api_key" without sensitive = true; and gives variable "api_key" a literal default/],
  ['an api-key variable', 'variables.tf', 'variable "stripe-api-key" {\n  type = string\n}', /variable "stripe-api-key" without sensitive = true/],
  ['an apikey output', 'outputs.tf', 'output "apikey" {\n  value = x.y.key\n}', /output "apikey" without sensitive = true/],
  ['a sensitive API key variable', 'variables.tf', 'variable "api_key" {\n  type      = string\n  sensitive = true\n}', null],
  ['an API key name variable', 'variables.tf', 'variable "api_key_name" {\n  default = "primary"\n}', null],
  ['an API key source variable', 'variables.tf', 'variable "api_key_source" {\n  default = "HEADER"\n}', null],
  ['an API key required switch', 'variables.tf', 'variable "api_key_required" {\n  type    = bool\n  default = false\n}', null],
  ['an API key type and file variable', 'variables.tf', 'variable "api_key_type" {\n  default = "ed25519"\n}\nvariable "api-key_file" {\n  default = "keys/api.pub"\n}', null],
  ['a bool variable named for an API key', 'variables.tf', 'variable "use_api_key" {\n  type = bool\n}\nvariable "rotate_apikey" {\n  default = true\n}', null],
  ['an API key variable with a string default beside a switch', 'variables.tf', 'variable "api_key_required" {\n  type = bool\n}\nvariable "apikey" {\n  type    = string\n  default = "abc123"\n}', /variable "apikey" without sensitive = true; and gives variable "apikey" a literal default/],
  // An output declared under a key input's name is not a key handed to the job.
  ['a composite action that outputs temporary keys', '.github/actions/aws-login/action.yml', KEY_OUTPUTS, null],
  ['a reusable workflow that outputs temporary keys', '.github/workflows/assume.yml', 'on:\n  workflow_call:\n    outputs:\n      aws-access-key-id:\n        description: "The temporary key id"\n        value: ${{ jobs.assume.outputs.id }}', null],
  ['a composite action that outputs a stored key', '.github/actions/aws-login/action.yml', 'outputs:\n  aws-access-key-id:\n    value: ${{ secrets.AWS_ACCESS_KEY_ID }}', /static AWS key/],
  ['a composite action with key outputs and a stored key in with', '.github/actions/aws-login/action.yml', `${KEY_OUTPUTS}\n        aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}`, /static AWS key/],
  ['a composite action with key outputs and a stored key in env', '.github/actions/aws-login/action.yml', `${KEY_OUTPUTS}\n      env:\n        AWS_SECRET_ACCESS_KEY: \${{ secrets.K }}`, /static AWS key/],
  ['a composite action that declares a key input', '.github/actions/aws-login/action.yml', 'inputs:\n  aws-access-key-id:\n    description: A static key id\n    required: true', /static AWS key/],
  ['a workflow with a key on the line after its name', '.github/workflows/deploy.yml', 'with:\n  aws-access-key-id:\n    ${{ secrets.AWS_ACCESS_KEY_ID }}', /static AWS key/],
  // OIDC trusts: any provider by reference, and a wildcard audience.
  ['an OIDC trust by reference with no condition', 'role.tf', BY_REFERENCE(''), /trusts an OIDC provider without a :sub condition, so any identity it issues can assume the role.*trusts an OIDC provider without a :aud condition/],
  ['an OIDC trust by reference without sub', 'role.tf', BY_REFERENCE(`        StringEquals = { "${EKS}:aud" = "sts.amazonaws.com" }`), /^(?!.*:aud condition).*trusts an OIDC provider without a :sub condition/],
  ['an OIDC trust by reference with a * sub', 'role.tf', BY_REFERENCE(`        StringEquals = { "${EKS}:aud" = "sts.amazonaws.com" }\n        StringLike = { "${EKS}:sub" = "*" }`), /trusts an OIDC provider without a :sub condition/],
  ['an OIDC trust by reference with sub and aud', 'role.tf', BY_REFERENCE(`        StringEquals = {\n          "${EKS}:aud" = "sts.amazonaws.com"\n          "${EKS}:sub" = "system:serviceaccount:app:api"\n        }`), null],
  ['an OIDC provider output, no trust', 'outputs.tf', 'output "oidc_arn" {\n  value = aws_iam_openid_connect_provider.this.arn\n}', null],
  ['a GitHub OIDC trust with a * aud', 'role.tf', ROLE(`        StringLike = { "${GH}:aud" = "*" }\n${SUB('"repo:acme/infra:*"')}`), /trusts GitHub Actions OIDC without a :aud condition/],
  ['a GitHub OIDC trust with a * aud in a policy document', 'role.tf', DOCUMENT('"repo:acme/infra:*"').replace('["sts.amazonaws.com"]', '["*"]'), /trusts GitHub Actions OIDC without a :aud condition/],
  // Every action, spelled *:*.
  ['a policy granting *:*', 'iam.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect   = "Allow"\n    Action   = "*:*"\n    Resource = "*"\n  }]\n})', /grants every action/],
  ['a policy document listing *:*', 'iam.tf', 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["s3:GetObject", "*:*"]\n  }\n}', /grants every action/],
  // Found by the 0.8 audit. Secrets: a key assigned through a call, an index, a heredoc or a block scalar.
  ['a secret key assigned through os.environ', 'app.py', `os.environ["AWS_SECRET_ACCESS_${'KEY'}"] = "${K}"`, undefined],
  ['a secret key assigned through a single-quoted index', 'app.js', `process.env['AWS_SECRET_ACCESS_${'KEY'}']='${K}'`, undefined],
  ['a secret key put in Java properties', 'App.java', `props.put("aws.secret.${'key'}", "${K}");`, undefined],
  ['a secret key handed to os.putenv', 'app.py', `os.putenv("AWS_SECRET_ACCESS_${'KEY'}", "${K}")`, undefined],
  ['a secret key in a literal block scalar', 'values.yaml', `aws_secret_access_${'key'}: |\n  ${K}`, undefined],
  ['a secret key in a folded block scalar', 'values.yaml', `aws-secret-access-${'key'}: >-\n    ${K}\n`, undefined],
  ['a secret key in a Terraform heredoc', 'terraform.tfvars', `secret_${'key'} = <<EOT\n${K}\nEOT`, undefined],
  ['a secret key in an indented, quoted heredoc', 'setup.sh', `AWS_SECRET_ACCESS_${'KEY'}=<<-'EOT'\n\t${K}\nEOT`, undefined],
  ["AWS's sample secret key through os.environ", 'README.md', `os.environ["AWS_SECRET_ACCESS_KEY"] = "wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY"`, null],
  ["AWS's sample secret key in a block scalar", 'README.md', `aws_secret_access_key: |\n  wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`, null],
  ['a secret key read from the environment by index', 'app.py', 'key = os.environ["AWS_SECRET_ACCESS_KEY"]\nprops.put("aws.secret.key", System.getenv("AWS_SECRET_ACCESS_KEY"));', null],
  ['prose with a comma after the secret key', 'README.md', 'Rotate the secret key, then run the deploy job again and check its output.', null],
  // The key id is upper case; a lower-case word of its length is a word. A Slack bot, user or legacy token leads with a digit.
  // Built in parts: the installed copy of this mod denies the whole words until this fix reaches it.
  ['a lower-case word that starts with asia', 'regions.md', WORD, null],
  ['a lower-case word that starts with akia', 'notes.md', `see ${'akia'}channelsettings1 for the list`, null],
  ['a mixed-case word that starts with Asia', 'regions.md', `${'Asia'}PacificNorthEast`, null],
  ['a session key id', 'notes.md', `key ${'ASIA'}${'ABCDEFGHIJKLMNOP'}`, undefined],
  ['an access key between lower-case words', 'notes.md', `id=${KEY} and more`, undefined],
  ['a Slack bot token placeholder', 'README.md', `SLACK_BOT_TOKEN=${'xoxb'}-your-bot-token-here`, null],
  ['a Slack user token placeholder', 'README.md', `SLACK_TOKEN=${'xoxp'}-xxxxxxxxxxxx-xxxxxxxxxxxx`, null],
  ['a Slack user token', 'config.yml', `slack: ${'xoxp'}-1234567890-1234567890-abcdef`, undefined],
  ['a Slack bot token after a placeholder', 'config.yml', `a: ${'xoxb'}-your-bot-token-here\nb: ${'xoxb'}-1234567890-abcdef`, undefined],
  ['a legacy Slack workspace token with no digit', 'config.yml', `slack: ${'xoxa'}-${'aBcDeFgHiJkL'}`, undefined],
  ['a Slack refresh token with no leading digit', 'config.yml', `slack: ${'xoxr'}-${'aBcDeFgHiJkL'}9`, undefined],
  // Ports: a dynamic block's content takes its direction, and a network ACL rule says egress = true.
  ['a dynamic egress block', 'sg.tf', 'resource "aws_security_group" "web" {\n  dynamic "egress" {\n    for_each = var.out\n    content {\n      from_port   = 0\n      to_port     = 0\n      protocol    = "-1"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}', null],
  ['a dynamic ingress block open to the world', 'sg.tf', 'resource "aws_security_group" "egress" {\n  dynamic "ingress" {\n    for_each = var.in\n    content {\n      from_port   = 0\n      to_port     = 0\n      protocol    = "-1"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}', /port 22 and 3389/],
  ['a content block outside a dynamic block, in a resource named egress', 'sg.tf', 'resource "aws_x" "egress" {\n  content {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', /port 22 /],
  ['a dynamic ingress block whose iterator is named egress', 'sg.tf', 'dynamic "ingress" {\n  for_each = var.egress\n  iterator = egress\n  content {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', /port 22 /],
  ['a network ACL egress rule', 'nacl.tf', 'resource "aws_network_acl_rule" "out" {\n  rule_number = 100\n  egress      = true\n  protocol    = "-1"\n  rule_action = "allow"\n  cidr_block  = "0.0.0.0/0"\n}', null],
  ['a network ACL ingress rule open to the world', 'nacl.tf', 'resource "aws_network_acl_rule" "in" {\n  rule_number = 100\n  egress      = false\n  protocol    = "-1"\n  rule_action = "allow"\n  cidr_block  = "0.0.0.0/0"\n}', /port 22 and 3389/],
  ['an SSH ingress rule whose description says egress = true', 'sg.tf', 'ingress {\n  description = "egress = true"\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}', /port 22 /],
  ['an SSH ingress rule with egress = true in a comment', 'sg.tf', 'ingress {\n  from_port = 22 # egress = true\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}', /port 22 /],
  ['an SSH ingress rule with not_egress = true', 'sg.tf', 'ingress {\n  not_egress = true\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}', /port 22 /],
  // A # inside a string is not a comment.
  ['a KMS key with a # in its one-line tags', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  tags = { Name = "DB #1" }\n}', /enable_key_rotation = true; and .*7 to 30/],
  ['a secret variable on one line with a # in its description', 'variables.tf', 'variable "db_password" { description = "DB #1" }', /variable "db_password" without sensitive = true/],
  ['an SSH rule on one line after a description with a //', 'sg.tf', 'ingress { description = "see //wiki", from_port = 22, to_port = 22, cidr_blocks = ["0.0.0.0/0"] }', /port 22 /],
  ['a compliant KMS key with a # in its description', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  description = "DB #1"\n  enable_key_rotation     = true\n  deletion_window_in_days = 30\n}', null],
  ['a trailing comment after a string with a #', 'sg.tf', 'ingress {\n  description = "rule #1" # protocol = "-1"\n  from_port = 443\n  to_port = 443\n  cidr_blocks = ["0.0.0.0/0"]\n}', null],
  ['a trailing comment after a string with an escaped quote', 'sg.tf', 'ingress {\n  description = "the \\"web\\" rule" # protocol = "-1"\n  from_port = 443\n  to_port = 443\n  cidr_blocks = ["0.0.0.0/0"]\n}', null],
  ['a workflow with a # in a string before a stored key', '.github/workflows/deploy.yml', 'steps:\n  - run: echo "build #1"; export AWS_ACCESS_KEY_ID=${{ secrets.K }}', /static AWS key/],
  // A finding is listed once, however often the text repeats it, and a long list is cut short.
  ['a secret variable repeated to 100 KB', 'variables.tf', 'variable "password" {}\n'.repeat(4500), /^tf-lint: the text just written to variables\.tf declares variable "password" without sensitive = true\. Fix it before finishing\.$/],
  ['more findings than are listed', 'variables.tf', Array.from({ length: 30 }, (_, i) => `variable "password_${i}x" {}`).join('\n'), /variable "password_19x" without sensitive = true; and has 10 more finding\(s\) not listed\. Fix/],
  // 0.10: composite actions anywhere.
  ['a composite action at the repo root', 'action.yaml', 'runs:\n  using: composite\n  steps:\n    - uses: azure/login@v2\n      with:\n        creds: ${{ secrets.AZURE_CREDENTIALS }}', /static Azure or Google credential/],
  ['a composite action on a Windows path outside .github', 'C:\\repo\\tools\\login\\action.yml', STATIC_KEYS, /static AWS key/],
  ['a composite action using OIDC outside .github', 'tools/login/action.yml', OIDC_WORKFLOW, null],
  ['a file whose name ends in action.yml', 'deploy/myaction.yml', STATIC_KEYS, null],
  // 0.10: a wildcard principal needs a condition in its own statement.
  ['a wildcard statement beside a conditioned one', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Effect    = "Allow"\n    Principal = "*"\n    Action    = "s3:GetObject"\n  }, {\n    Effect    = "Deny"\n    Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::1:root" }\n    Action    = "s3:*"\n    Condition = { Bool = { "aws:SecureTransport" = "false" } }\n  }]\n})', /Principal "\*" with no condition/],
  ['a wildcard AWS principal beside a conditioned statement in JSON', 'bucket.tf', 'policy = <<EOF\n{ "Statement": [\n  { "Effect": "Allow", "Principal": { "AWS": ["*"] }, "Action": "sqs:SendMessage" },\n  { "Effect": "Allow", "Principal": { "Service": "sns.amazonaws.com" }, "Action": "sqs:SendMessage", "Condition": { "ArnEquals": { "aws:SourceArn": "x" } } }\n] }\nEOF', /Principal "\*"/],
  ['a policy document wildcard beside a conditioned statement', 'bucket.tf', 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    principals {\n      type        = "AWS"\n      identifiers = ["*"]\n    }\n  }\n  statement {\n    actions = ["s3:PutObject"]\n    condition {\n      test     = "StringEquals"\n      variable = "aws:PrincipalOrgID"\n      values   = ["o-1"]\n    }\n  }\n}', /Principal "\*"/],
  ['a policy document wildcard with its own condition', 'bucket.tf', 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    principals {\n      type        = "AWS"\n      identifiers = ["*"]\n    }\n    condition {\n      test     = "StringEquals"\n      variable = "aws:PrincipalOrgID"\n      values   = ["o-1"]\n    }\n  }\n  statement {\n    actions = ["s3:ListBucket"]\n  }\n}', null],
  ['a JSON wildcard with its own condition beside a plain statement', 'bucket.tf', 'policy = <<EOF\n{ "Statement": [\n  { "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": { "StringEquals": { "aws:PrincipalOrgID": "o-1" } } },\n  { "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*" }\n] }\nEOF', null],
  ['a wildcard principal whose description has a brace', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Sid       = "open }"\n    Principal = "*"\n    Action    = "s3:GetObject"\n  }, {\n    Sid       = "x"\n    Condition = { Bool = { "aws:SecureTransport" = "false" } }\n  }]\n})', /Principal "\*" with no condition/],
  // Found by the 0.10 review: text inside a string never counts as a Condition key.
  ['a Condition spelled with braces inside a string', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Principal = "*"\n    Action    = "s3:GetObject"\n    Resource  = "arn:${data.aws_partition.current.partition}:s3:::example/Condi{tion}"\n  }]\n})', /Principal "\*" with no condition/],
  ['a Condition named only in a string value', 'bucket.tf', 'policy = jsonencode({\n  Statement = [{\n    Sid       = "Condition = none"\n    Principal = "*"\n    Action    = "s3:GetObject"\n  }]\n})', /Principal "\*" with no condition/],
  ['a quoted Condition key in heredoc JSON', 'bucket.tf', 'policy = <<EOF\n{ "Statement": [{ "Principal": "*", "Action": "s3:GetObject", "Condition": { "Bool": { "aws:SecureTransport": "true" } } }] }\nEOF', null],
  // 0.10: .tf.json forms of the KMS, provider, partition and port rules.
  ['a KMS key in .tf.json with neither setting', 'kms.tf.json', '{ "resource": { "aws_kms_key": { "logs": { "description": "logs" } } } }', /enable_key_rotation = true; and .*7 to 30/],
  ['a KMS key in .tf.json with a 3-day window', 'kms.tf.json', '{ "resource": { "aws_kms_key": { "logs": { "enable_key_rotation": true, "deletion_window_in_days": 3 } } } }', /^(?!.*enable_key_rotation).*7 to 30/],
  ['a KMS key in .tf.json with rotation off', 'kms.tf.json', '{ "resource": [{ "aws_kms_key": [{ "logs": [{ "enable_key_rotation": false, "deletion_window_in_days": "30" }] }] }] }', /^(?!.*7 to 30).*enable_key_rotation/],
  ['a compliant KMS key in .tf.json', 'kms.tf.json', '{ "resource": { "aws_kms_key": { "logs": { "enable_key_rotation": true, "deletion_window_in_days": 30 } } } }', null],
  ['a KMS key in .tf.json with a window from a variable', 'kms.tf.json', '{ "resource": { "aws_kms_key": { "logs": { "enable_key_rotation": true, "deletion_window_in_days": "${var.window}" } } } }', null],
  ['an asymmetric KMS key in .tf.json', 'kms.tf.json', '{ "resource": { "aws_kms_key": { "sign": { "customer_master_key_spec": "RSA_2048", "deletion_window_in_days": 7 } } } }', null],
  ['a GovCloud provider in .tf.json without FIPS', 'providers.tf.json', '{ "provider": { "aws": { "region": "us-gov-west-1" } } }', /use_fips_endpoint = true/],
  ['GovCloud providers in .tf.json, one without FIPS', 'providers.tf.json', '{ "provider": { "aws": [{ "region": "us-gov-east-1", "use_fips_endpoint": true }, { "alias": "w", "region": "us-gov-west-1" }] } }', /use_fips_endpoint = true/],
  ['a GovCloud provider in .tf.json with FIPS', 'providers.tf.json', '{ "provider": { "aws": { "region": "us-gov-west-1", "use_fips_endpoint": true } } }', null],
  ['an ARN in .tf.json', 'main.tf.json', '{ "locals": { "role": "arn:aws:iam::1:role/x" } }', /partition/],
  ['a GovCloud ARN in .tf.json', 'main.tf.json', '{ "locals": { "role": "arn:aws-us-gov:iam::1:role/x" } }', /partition/],
  ['SSH open to the world in .tf.json', 'sg.tf.json', '{ "resource": { "aws_security_group": { "bastion": { "ingress": [{ "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"] }] } } } }', /port 22 /],
  ['an all-protocol ingress rule resource in .tf.json', 'sg.tf.json', '{ "resource": { "aws_vpc_security_group_ingress_rule": { "egress_named": { "ip_protocol": "-1", "cidr_ipv6": "::/0" } } } }', /port 22 and 3389/],
  ['an SSH security group rule in .tf.json', 'sg.tf.json', '{ "resource": { "aws_security_group_rule": { "ssh": { "type": "ingress", "from_port": "22", "to_port": "22", "cidr_blocks": ["0.0.0.0/0"] } } } }', /port 22 /],
  ['a dynamic ingress block in .tf.json', 'sg.tf.json', '{ "resource": { "aws_security_group": { "egress": { "dynamic": { "ingress": { "for_each": "${var.x}", "content": { "from_port": 3389, "to_port": 3389, "cidr_blocks": ["0.0.0.0/0"] } } } } } } }', /port 3389 /],
  ['egress rules in .tf.json', 'sg.tf.json', '{ "resource": { "aws_security_group": { "ingress": { "egress": [{ "from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"] }], "dynamic": { "egress": { "content": { "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"] } } } } }, "aws_vpc_security_group_egress_rule": { "ingress_ssh": { "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0" } }, "aws_security_group_rule": { "out": { "type": "egress", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"] } }, "aws_network_acl_rule": { "out": { "egress": true, "protocol": "-1", "cidr_block": "0.0.0.0/0" } } } }', null],
  ['HTTPS open to the world in .tf.json', 'sg.tf.json', '{ "resource": { "aws_security_group": { "web": { "ingress": [{ "from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"] }, { "from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"] }] } } } }', null],
  ['a password variable in .tf.json', 'variables.tf.json', '{ "variable": { "db_password": { "type": "string", "default": "hunter2" } } }', /variable "db_password" without sensitive = true; and gives variable "db_password" a literal default/],
  ['a sensitive password variable and a switch in .tf.json', 'variables.tf.json', '{ "variable": { "db_password": { "type": "string", "sensitive": true }, "use_token": { "type": "bool" } }, "output": { "token_ttl": { "value": 60 } } }', null],
  // 0.10: more secret names.
  ['secret names ending in creds, credentials, pat, pwd or passphrase', 'variables.tf', 'variable "db_creds" {}\nvariable "azure_credentials" {}\nvariable "github_pat" {}\nvariable "admin_pwd" {}\nvariable "key_passphrase" {}\noutput "private_key_pem" {\n  value = x.y.pem\n}', /variable "db_creds" without .*variable "azure_credentials" without .*variable "github_pat" without .*variable "admin_pwd" without .*variable "key_passphrase" without .*output "private_key_pem" without sensitive = true/],
  ['a pat-named secret with a literal default', 'variables.tf', 'variable "ci-pat" {\n  default = "abc"\n}', /variable "ci-pat" without sensitive = true; and gives variable "ci-pat" a literal default/],
  ['names that only look like the new secret names', 'variables.tf', 'variable "path_prefix" {}\nvariable "patch_version" {}\nvariable "credentials_file" {}\nvariable "use_credentials" {\n  type = bool\n}\nvariable "creds_arn" {}\nvariable "dispatcher" {}', null],
  // Found by the production-readiness audit (Dec 8).
  ['the AWS-managed S3 key', 's3.tf', 'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm     = "aws:kms"\n      kms_master_key_id = "alias/aws/s3"\n    }\n  }\n}', /AWS-managed key alias\/aws\/s3 or alias\/aws\/ebs; use a customer-managed KMS key/],
  ['the AWS-managed EBS key by ARN', 'ebs.tf', 'resource "aws_ebs_volume" "d" {\n  encrypted  = true\n  kms_key_id = "arn:${data.aws_partition.current.partition}:kms:us-gov-west-1:1:alias/aws/ebs"\n}', /AWS-managed key/],
  ['the AWS-managed S3 key in .tf.json', 's3.tf.json', '{ "resource": { "aws_s3_bucket_server_side_encryption_configuration": { "b": { "rule": { "apply_server_side_encryption_by_default": { "kms_master_key_id": "alias/aws/s3" } } } } } }', /AWS-managed key/],
  ['a customer-managed key, and the managed alias named in a description', 's3.tf', 'resource "aws_ebs_volume" "d" {\n  description = "not alias/aws/ebs"\n  encrypted   = true\n  kms_key_id  = aws_kms_key.ebs.arn\n}\nresource "aws_kms_alias" "a" {\n  name = "alias/app/s3"\n}', null],
  ['a public access block turned off', 's3.tf', 'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket                  = aws_s3_bucket.b.id\n  block_public_acls       = false\n  block_public_policy     = false\n  ignore_public_acls      = false\n  restrict_public_buckets = false\n}', /turns off an S3 public access block setting; keep all four true/],
  ['a public-read bucket ACL', 's3.tf', 'resource "aws_s3_bucket_acl" "b" {\n  bucket = aws_s3_bucket.b.id\n  acl    = "public-read"\n}', /public canned ACL/],
  ['a public access block turned off in .tf.json', 's3.tf.json', '{ "resource": { "aws_s3_bucket_public_access_block": { "b": { "block_public_policy": false } } } }', /public access block setting/],
  ['a public access block on, and a private ACL', 's3.tf', 'resource "aws_s3_bucket_public_access_block" "b" {\n  description             = "was block_public_acls = false, acl = \\"public-read\\""\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\nresource "aws_s3_bucket_acl" "b" {\n  acl = "private"\n}', null],
  ['a network ACL rule that denies SSH from the world', 'nacl.tf', 'resource "aws_network_acl_rule" "deny_ssh" {\n  rule_number = 90\n  egress      = false\n  protocol    = "tcp"\n  rule_action = "deny"\n  from_port   = 22\n  to_port     = 22\n  cidr_block  = "0.0.0.0/0"\n}', null],
  ['an inline network ACL ingress that denies RDP', 'nacl.tf', 'resource "aws_network_acl" "main" {\n  vpc_id = aws_vpc.main.id\n  ingress {\n    rule_no    = 90\n    action     = "deny"\n    protocol   = "tcp"\n    from_port  = 3389\n    to_port    = 3389\n    cidr_block = "0.0.0.0/0"\n  }\n}', null],
  ['a network ACL rule that denies SSH in .tf.json', 'nacl.tf.json', '{ "resource": { "aws_network_acl_rule": { "deny_ssh": { "egress": false, "protocol": "tcp", "rule_action": "deny", "from_port": 22, "to_port": 22, "cidr_block": "0.0.0.0/0" } } } }', null],
  ['a network ACL allow rule whose description says deny', 'nacl.tf', 'resource "aws_network_acl_rule" "ssh" {\n  description = "rule_action = \\"deny\\" later"\n  rule_action = "allow"\n  protocol    = "tcp"\n  from_port   = 22\n  to_port     = 22\n  cidr_block  = "0.0.0.0/0"\n}', /port 22 /],
  ['an egress list in attribute syntax', 'sg.tf', 'resource "aws_security_group" "web" {\n  egress = [\n    {\n      from_port   = 0\n      to_port     = 0\n      protocol    = "-1"\n      cidr_blocks = ["0.0.0.0/0"]\n    },\n    {\n      from_port   = 0\n      to_port     = 0\n      protocol    = "-1"\n      cidr_blocks = ["::/0"]\n    }\n  ]\n}', null],
  ['an ingress list in attribute syntax after an egress list', 'sg.tf', 'resource "aws_security_group" "web" {\n  egress = [\n    {\n      protocol    = "-1"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  ]\n  ingress = [\n    {\n      from_port   = 443\n      to_port     = 443\n      cidr_blocks = ["0.0.0.0/0"]\n    },\n    {\n      from_port   = 22\n      to_port     = 22\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  ]\n}', /port 22 /],
  ['an egress block with a brace in its description', 'sg.tf', 'resource "aws_security_group" "web" {\n  egress {\n    description = "all out {"\n    from_port   = 0\n    to_port     = 0\n    protocol    = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', null],
  ['a KMS key with a quoted true rotation', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = "true"\n  deletion_window_in_days = 30\n}', null],
  ['a KMS key with a quoted false rotation', 'kms.tf', 'resource "aws_kms_key" "logs" {\n  enable_key_rotation     = "false"\n  deletion_window_in_days = 30\n}', /enable_key_rotation/],
  ['a GovCloud provider with a quoted true FIPS', 'providers.tf', 'provider "aws" {\n  region            = "us-gov-west-1"\n  use_fips_endpoint = "true"\n}', null],
  ['an IAM access key in list-form .tf.json', 'iam.tf.json', '{ "resource": [{ "aws_iam_access_key": [{ "ci": [{ "user": "ci" }] }] }] }', /static IAM access key/],
  ['an IAM access key in .tf.json with a list at the type', 'iam.tf.json', '{ "resource": { "aws_iam_access_key": [{ "ci": { "user": "ci" } }] } }', /static IAM access key/],
  ['a depends_on naming an IAM access key in .tf.json', 'iam.tf.json', '{ "resource": { "aws_iam_user": { "ci": { "name": "ci", "depends_on": ["aws_iam_access_key.ci"] } } } }', null],
  ['a db_pass variable without sensitive', 'variables.tf', 'variable "db_pass" {\n  type = string\n}\nvariable "admin-pass" {}', /variable "db_pass" without sensitive = true; and declares variable "admin-pass" without sensitive = true/],
  ['names that only hold pass', 'variables.tf', 'variable "passthrough" {}\nvariable "bypass_cache" {}\nvariable "compass_mode" {}\nvariable "pass_count" {}', null],
  // Found by the hostile review of the audit fixes (Dec 8).
  ['a db_passwd variable without sensitive', 'variables.tf', 'variable "db_passwd" {\n  type = string\n}', /variable "db_passwd" without sensitive = true/],
  ['a policy that denies the AWS-managed keys by alias', 'scp.tf', 'data "aws_iam_policy_document" "deny_managed_keys" {\n  statement {\n    effect    = "Deny"\n    actions   = ["kms:Encrypt", "kms:GenerateDataKey*"]\n    resources = ["*"]\n    condition {\n      test     = "ForAnyValue:StringEquals"\n      variable = "kms:ResourceAliases"\n      values   = ["alias/aws/s3", "alias/aws/ebs"]\n    }\n  }\n}', null],
  ['a policy in .tf.json that denies the AWS-managed keys by alias', 'scp.tf.json', '{ "data": { "aws_iam_policy_document": { "d": { "statement": [{ "condition": [{ "variable": "kms:ResourceAliases", "values": ["alias/aws/s3"] }] }] } } } }', null],
  ['a lookup of the AWS-managed S3 key alias', 'kms.tf', 'data "aws_kms_alias" "s3" {\n  name = "alias/aws/s3"\n}', /AWS-managed key/],
  ['the AWS-managed key as an SQS kms_master_key_id in .tf.json', 'q.tf.json', '{ "resource": { "aws_sqs_queue": { "q": { "kms_master_key_id": "alias/aws/s3" } } } }', /AWS-managed key/],
  ['a GovCloud remote state read without FIPS', 'data.tf', 'data "terraform_remote_state" "net" {\n  backend = "s3"\n  config = {\n    bucket = "state"\n    key    = "net.tfstate"\n    region = "us-gov-west-1"\n  }\n}', /GovCloud S3 backend without use_fips_endpoint = true/],
  ['a GovCloud remote state read with FIPS', 'data.tf', 'data "terraform_remote_state" "net" {\n  backend = "s3"\n  config = {\n    bucket            = "state"\n    region            = "us-gov-west-1"\n    use_fips_endpoint = true\n  }\n}', null],
  ['a GovCloud remote state read in .tf.json without FIPS', 'data.tf.json', '{ "data": { "terraform_remote_state": { "net": { "backend": "s3", "config": { "bucket": "state", "region": "us-gov-west-1" } } } } }', /GovCloud S3 backend/],
  ['a GovCloud S3 backend without FIPS', 'backend.tf', 'terraform {\n  backend "s3" {\n    bucket = "state"\n    key    = "a.tfstate"\n    region = "us-gov-west-1"\n  }\n}', /GovCloud S3 backend without use_fips_endpoint = true/],
  ['a GovCloud S3 backend with FIPS', 'backend.tf', 'terraform {\n  backend "s3" {\n    bucket            = "state"\n    region            = "us-gov-west-1"\n    use_fips_endpoint = true\n  }\n}', null],
  ['a commercial S3 backend', 'backend.tf', 'terraform {\n  backend "s3" {\n    bucket = "state"\n    region = "us-east-1"\n  }\n}', null],
  ['a GovCloud S3 backend in .tf.json without FIPS', 'backend.tf.json', '{ "terraform": { "backend": { "s3": { "bucket": "state", "region": "us-gov-east-1" } } } }', /GovCloud S3 backend/],
]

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


test('a notebook cell with a token is denied', async ($, on) => {
  let hasRun = false
  on('tool.call', { tool: ['NotebookEdit'] }, () => {
    hasRun = true

    return { result: {} as never }
  })
  const ran = await $.tool.call({ tool: 'NotebookEdit', notebook_path: 'a.ipynb', new_source: `t = "${'ghp'}_${'b'.repeat(36)}"` })

  expect(hasRun).toBe(false)
  expect(ran.deny).toMatch(/private key or API token into a\.ipynb/)
})

// What the deny says, or null when the call runs.
// Found by the 0.8 audit: the other ways a command writes a file. Each runs through every shell tool.
const WRITERS: readonly (readonly [string, string, RegExp | null])[] = [
  ['sed -i with a key', `sed -i "s|^key=.*|key=${KEY}|" creds.ini`, /AWS access key into a file/],
  ['sed --in-place with a key', `sed -e "s/x/${KEY}/" --in-place creds.ini`, /AWS access key into a file/],
  ['sed -Ei.bak with a token', `sed -Ei.bak "s/x/${TOKEN}/" .npmrc`, /private key or API token into a file/],
  ['perl -pi with a key', `perl -pi -e "s/x/${KEY}/" creds.ini`, /AWS access key into a file/],
  ['WriteAllText with a key', `[IO.File]::WriteAllText("creds.txt", "${KEY}")`, /AWS access key into a file/],
  ['AppendAllText with a token', `[System.IO.File]::AppendAllText('.npmrc', '${TOKEN}')`, /private key or API token into a file/],
  ['New-Item -Value with a token', `New-Item -Path .npmrc -ItemType File -Value "${TOKEN}"`, /private key or API token into a file/],
  ['ni -Value with a key', `ni creds.txt -Value ${KEY}`, /AWS access key into a file/],
  ['a key piped to sc', `"${KEY}" | sc creds.txt`, /AWS access key into a file/],
  ['a token piped to ac', `"${TOKEN}" |ac .npmrc`, /private key or API token into a file/],
  ['sc -Value with a key', `cd repo; sc creds.txt -Value ${KEY}`, /AWS access key into a file/],
  ['a key piped to dd', `echo ${KEY} | dd of=creds.txt`, /AWS access key into a file/],
  ['python -c writing a key', `python -c "open('creds.txt','w').write('${KEY}')"`, /AWS access key into a file/],
  ['python -c writing a secret key through os.environ', `python3 -c "import os; os.environ['AWS_SECRET_ACCESS_${'KEY'}'] = '${K}'; open('creds.txt','w').write(str(os.environ))"`, /AWS access key into a file/],
  ['node -e writing a token', `node -e "require('fs').writeFileSync('.npmrc', '${TOKEN}')"`, /private key or API token into a file/],
  ['git config with a token', `git config --global user.token ${TOKEN}`, /private key or API token into a file/],
  ['git -C config with a token', `git -C repo config user.token ${TOKEN}`, /private key or API token into a file/],
  ['sed -i with no key', "sed -i 's/us-east-1/us-gov-west-1/' main.tf", null],
  ["sed -i with AWS's sample key", "sed -i 's/KEY/AKIAIOSFODNN7EXAMPLE/' README.md", null],
  ['git config with a name', 'git config user.name "A Person"', null],
  ['dd copying an image', 'dd if=disk.img of=copy.img bs=1M', null],
  ['New-Item with ordinary text', 'New-Item -Path notes.txt -Value "lunch at noon"', null],
  ['python -c writing an ordinary word', `python -c "open('notes.txt','w').write('${WORD}')"`, null],
  ['sed printing lines that hold a key', `sed -n "/${KEY}/p" access.log`, null],
  ['git grep for a key', `git grep -c ${KEY}`, null],
  // 0.10: print to a file opened to write, Set-Item and WriteAllBytes.
  ['python -c printing a key to a file', `python -c "print('${KEY}', file=open('creds.txt','w'))"`, /AWS access key into a file/],
  ['python -c printing a token to a file opened to append', `python3 -c "print('${TOKEN}', file=open('t.txt', mode='a'))"`, /private key or API token into a file/],
  ['python -c printing a key through Path.open', `python -c "from pathlib import Path; print('${KEY}', file=Path('c').open('w'))"`, /AWS access key into a file/],
  ['Set-Item with a key', `Set-Item -Path creds.txt -Value ${KEY}`, /AWS access key into a file/],
  ['Set-Item with the value first', `Set-Item -Value '${KEY}' -Path Env:X`, /AWS access key into a file/],
  ['si with a token', `cd repo; si .npmrc ${TOKEN}`, /private key or API token into a file/],
  ['Set-Item to Env: and then to a file', `Set-Item Env:A x; Set-Item creds.txt ${KEY}`, /AWS access key into a file/],
  ['WriteAllBytes with a key', `[IO.File]::WriteAllBytes('creds.bin', [Text.Encoding]::UTF8.GetBytes('${KEY}'))`, /AWS access key into a file/],
  ['Out-File with a token', `'${TOKEN}' | Out-File .npmrc`, /private key or API token into a file/],
  ['Set-Item to Env: with a key', `Set-Item Env:AWS_ACCESS_KEY_ID ${KEY}`, null],
  ['si -Path to Env: with a token', `si -Path env:GH_TOKEN -Value ${TOKEN}`, null],
  ['Set-Item -LiteralPath: to Variable:', `Set-Item -LiteralPath:Variable:k '${KEY}'`, null],
  ['python -c reading a file that holds a key', `python -c "print(open('access.log').read().count('${KEY}'))"`, null],
  ['python -c reading a file opened rb', `python -c "print(open('access.log', 'rb').read().count(b'${KEY}'))"`, null],
  ['Set-ItemProperty with a key', `Set-ItemProperty -Path HKCU:\\x -Name n -Value ${KEY}`, null],
  // Found by the production-readiness audit (Dec 8): a secret value apart from its name, and commit, gh and cp writers.
  ['sed -i swapping in only the secret value', `sed -i 's/CHANGEME/${K}/' ~/.aws/credentials`, /AWS access key into a file/],
  ['printf with a format between the name and the value', `printf 'aws_secret_access_${'key'}=%s\\n' ${K} > creds`, /AWS access key into a file/],
  ['git commit with a key in the message', `git commit -am "rotate creds ${KEY}"`, /AWS access key into a file/],
  ['git tag with a token in the message', `git tag -a v1 -m "${TOKEN}"`, /private key or API token into a file/],
  ['gh posting a token in a PR comment', `gh pr comment 1 --body "key is ${TOKEN}"`, /private key or API token into a file/],
  ['gh creating an issue with a key in its title', `gh issue create -t "${KEY}" -b x`, /AWS access key into a file/],
  ['a key piped into cp /dev/stdin', `echo ${KEY} | cp /dev/stdin creds.txt`, /AWS access key into a file/],
  ['printf with the secret value from a variable', `printf 'aws_secret_access_${'key'}=%s\\n' "$SECRET" > creds`, null],
  ['a hex hash written beside the secret key name', `echo "aws_secret_access_${'key'} rotated at ${'a1b2c3d4e5'.repeat(4)}" >> rotation.log`, null],
  ["sed -i swapping in AWS's sample secret key", `sed -i 's|CHANGEME|wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY|' ~/.aws/credentials`, null],
  ['a mixed-case 40-character value written with no secret name', 'echo dGhpcyBpcyBhIHRlc3Qgb2YgYmFzZTY0IGVu > note.txt', null],
  ['git commit with an ordinary message', 'git commit -am "pin the aws provider to 5.x"', null],
  ['gh creating a PR from a body file', 'gh pr create --title "Fix the lint" --body-file body.md', null],
  ['cp /dev/stdin with ordinary text', 'echo lunch | cp /dev/stdin notes.txt', null],
  // Found by the hostile review of the audit fixes (Dec 8).
  ['sed -i swapping in a secret value with an escaped /', `sed -i 's/CHANGEME/${'wJalrXUtnFEMI'}\\/K7MDENGbPxRfiCYabcdefghijk/' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i swapping a secret value into the file the credentials variable names', `sed -i "s/CHANGEME/${K}/" "$AWS_SHARED_CREDENTIALS_FILE"`, /AWS access key into a file/],
  ['sed -i swapping a secret value into the AWS config file', `sed -i 's/CHANGEME/${K}/' ~/.aws/config`, /AWS access key into a file/],
  ['a -replace of a secret value into the credentials variable file', `(Get-Content $env:AWS_SHARED_CREDENTIALS_FILE) -replace 'CHANGEME','${K}' | Set-Content $env:AWS_SHARED_CREDENTIALS_FILE`, /AWS access key into a file/],
  ['gh api posting a token in a comment', `gh api repos/o/r/issues/1/comments -f body="key is ${TOKEN}"`, /private key or API token into a file/],
  ['a token piped to gh gist create', `echo ${TOKEN} | gh gist create --public -`, /private key or API token into a file/],
  ['gh release notes with a key', `gh release create v1 --notes "${KEY}"`, /AWS access key into a file/],
  ['gh pr comment with an attached -b', `gh pr comment 1 -b"key is ${TOKEN}"`, /private key or API token into a file/],
  ['a key piped into cp /dev/fd/0', `echo ${KEY} | cp /dev/fd/0 creds.txt`, /AWS access key into a file/],
  ['a key piped into cp "/dev/stdin"', `echo ${KEY} | cp "/dev/stdin" creds.txt`, /AWS access key into a file/],
  ['a region set in a credentials file under a long temp path', 'AWS_SHARED_CREDENTIALS_FILE=C:/Users/dev/AppData/Local/Temp/claude/s/720520375861/.aws/credentials aws configure set region us-gov-west-1 --profile gov', null],
  ['a commit message naming the secret key and a long temp path', `git commit -m "Stop logging aws_secret_access_${'key'} from C:/Users/dev/AppData/Local/Temp/claude/s/720520375861/run.log"`, null],
  ['gh api with an ordinary body', 'gh api repos/o/r/issues/1/comments -f body="LGTM, merging after CI"', null],
  // Found by the Codex review (Dec 8): a value with three or more / passed as a path.
  ['sed -i swapping in a secret value with three / between | delimiters', `sed -i 's|CHANGEME|${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi|' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i swapping in a secret value with three escaped /', `sed -i 's/CHANGEME/${'wJalrXUt'}\\/nFEMI\\/K7MD\\/ENGbPxRfiCYabcdefghi/' ~/.aws/credentials`, /AWS access key into a file/],
  ['printf with a secret value of three / as its own word', `printf 'aws_secret_access_${'key'}=%s\\n' ${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi >> ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i on the credentials file beside a long relative path', 'sed -i s/a/b/ ~/.aws/credentials modules/Network/Vpc2/Subnets/Private/Route3/Tables/mains.txt', null],
  ['a token-free text piped to gh gist create', 'echo notes | gh gist create -', null],
  // Found by the Codex confirm pass (Dec 8): a sed script whose delimiter is a path character read as one long path.
  ['sed -i swapping in a slashed secret value between . delimiters', `sed -i 's.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed redirecting a slashed secret value between . delimiters', `sed 's.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' creds.in > ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i swapping in a slashed secret value between _ delimiters', `sed -i 's_CHANGEME_${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi_' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i swapping in a slashed secret value between letter delimiters', `sed -i 'sQCHANGEMEQ${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghiQ' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with an address and a slashed secret value', `sed -i '3s.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with an attached -e and a slashed secret value', `sed -i -es.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi. ~/.aws/credentials`, /AWS access key into a file/],
  ['perl -pi swapping in a slashed secret value between - delimiters', `perl -pi -e 's-CHANGEME-${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi-' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i on the credentials file beside a long home path', 'sed -i s/a/b/ ~/.aws/credentials ~/work/Network/Vpc2/Subnets/Private/Route3/Tables/mains.txt', null],
  ['sed -i on the credentials file beside a long variable path', 'sed -i s/a/b/ ~/.aws/credentials $HOME/Network/Vpc2/Subnets/Private/Route3/Tables/mains.txt', null],
  // Found by the hostile confirm review (Dec 8): GNU sed's I and M address flags, a key behind a stripped folder, and paths
  // with /s in them read as sed scripts.
  ['sed -i with an I-flagged address and a slashed secret value', `sed -i '/CHANGEME/Is.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed redirecting with an I-flagged address and a slashed secret value', `sed '/CHANGEME/Is.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' creds.in > ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with an M-flagged address and a slashed secret value', `sed -i '/CHANGEME/Ms.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with a \\%re% address and a slashed secret value', `sed -i '\\%CHANGEME%s.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with a range, ! and a block around a slashed secret value', `sed -i '1,/x/I!{s.CHANGEME.${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi.}' ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i with a slashed secret value glued to text and an escaped letter delimiter', `sed -i 'saCHANGEMEaxyzwJ\\alrXUt/nFEMI/K7MD/ENGbPxRfiCY\\abcdefghia' ~/.aws/credentials`, /AWS access key into a file/],
  ['a slashed secret value behind a stripped relative folder', `v=x/${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi; printf '%s' "\${v#x/}" >> ~/.aws/credentials`, /AWS access key into a file/],
  ['a slashed secret value behind a stripped absolute folder', `v=/x/${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi; printf '%s' "\${v#/x/}" >> ~/.aws/credentials`, /AWS access key into a file/],
  ['sed -i on the credentials file beside a long relative path with a lower-case subnets folder', 'sed -i s/a/b/ ~/.aws/credentials modules/Network/Vpc2/subnets/Private/Route3/Tables/mains.txt', null],
  ['a copy of the AWS config file under a src folder', 'cat ~/.aws/config > /Users/devops/src/Infra2/backups/awsconfig.bak', null],
  // Found by the final review (Dec 8): a \ or an empty $VAR after or inside a key, which the shell drops.
  ['a slashed secret value ended by a line continuation', `printf 'aws_secret_access_key = %s' ${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi\\\n >> ~/.aws/credentials`, /AWS access key into a file/],
  ['a secret value split by a shell escape', `printf 'aws_secret_access_key = %s' ${'wJalrXUtnFEMI'}\\K7MDENGbPxRfiCYabcdefghi123 >> ~/.aws/credentials`, /AWS access key into a file/],
  ['a slashed secret value followed by an empty variable', `printf 'aws_secret_access_key = %s' ${'wJalrXUt/nFEMI/K7MD/ENGbPxRfiCY'}abcdefghi\$Z >> ~/.aws/credentials`, /AWS access key into a file/],
  ['a copy of the AWS config file to a Windows path', 'cat ~/.aws/config > C:\\Users\\devops\\src\\Infra2\\backups\\awsconfig.bak', null],
  ['a copy of the AWS config file to a path with an escaped space', 'cat ~/.aws/config > /Users/devops/My\\ Backups/Infra2/awsconfig.bak', null],
]

// Found in 0.10: an Edit's text holds only the :sub; the role and its provider are in the file around it.
test('an Edit to a trust policy sub is read with the file around it', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: ROLE(`${AUD}\n${SUB('"repo:acme/*"')}`) }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'role.tf', old_string: 'Statement', new_string: SUB('"repo:acme/*"') })

  expect(ran.deny).toBe(undefined)
  expect((ran.context ?? []).join('\n')).toMatch(/role\.tf, or the file around it, trusts GitHub Actions OIDC for a wildcard repository \(1 :sub value\)/)
})

// Found by the 0.10 review: a finding never echoes a value from the file, so a token there stays out of the context.
test('a finding about a file with a token in a sub or a name does not echo the token', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: `${ROLE(`${AUD}\n${SUB(`"repo:*${TOKEN}"`)}`)}\nvariable "password-${TOKEN}" {}` }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'role.tf', old_string: 'Statement', new_string: AUD })
  const context = (ran.context ?? []).join('\n')

  expect(context).toMatch(/wildcard repository \(1 :sub value\)/)
  expect(context.includes(`${'ghp'}_`)).toBe(false)
})

test('an Edit to a .tf.json fragment is read with the file around it', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: '{ "resource": { "aws_kms_key": { "logs": { "enable_key_rotation": true, "deletion_window_in_days": 3 } } } }' }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'kms.tf.json', old_string: '"deletion_window_in_days": 3', new_string: '"deletion_window_in_days": 3' })

  expect((ran.context ?? []).join('\n')).toMatch(/7 to 30/)
})

// The file is read before an Edit for the secret check, but only Terraform and workflows are linted.
test('an Edit to a file that is not Terraform or a workflow is not linted', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: 'role = "arn:aws:iam::1:role/x"' }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'notes.md', old_string: 'x', new_string: 'y' })

  expect(ran.deny).toBe(undefined)
  expect(ran.context ?? []).toEqual([])
})

// Found by the production-readiness audit (Dec 8): an Edit that fills in a secret value next to a name already in the file.
// [name, file before, old_string, new_string, replace_all, denied]
const EDITS: readonly (readonly [string, string, string, string, boolean, boolean])[] = [
  ['the secret value after an existing name', `[ci]\naws_secret_access_${'key'} = CHANGEME\n`, 'CHANGEME', K, false, true],
  ['the secret value in every placeholder', `a = CHANGEME\nsecret_${'key'} = "CHANGEME"\n`, 'CHANGEME', K, true, true],
  ['the rest of an access key id', `id = ${'AKIA'}XXXXXXXXXXXXXXXX\n`, 'XXXXXXXXXXXXXXXX', 'ABCDEFGHIJKLMNOP', false, true],
  ['an unrelated edit to a file that holds a key', `aws_secret_access_${'key'} = ${K}\nregion = us-east-1\n`, 'us-east-1', 'us-gov-west-1', false, false],
  ['a line added right after a key', `aws_secret_access_${'key'} = ${K}`, K, `${K}\nregion = us-east-1`, false, true],
  ["AWS's sample secret key after an existing name", `aws_secret_access_${'key'} = CHANGEME\n`, 'CHANGEME', `wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY`, false, false],
  ['a value from the environment after an existing name', `aws_secret_access_${'key'} = CHANGEME\n`, 'CHANGEME', '${AWS_SECRET_ACCESS_KEY}', false, false],
]

for (const [name, before, old_string, new_string, replace_all, isDenied] of EDITS) {
  test(`Edit of ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
    let hasRun = false
    on('tool.call', { tool: ['Edit'] }, () => {
      hasRun = true

      return { result: {} as never }
    })
    on('fs.read', () => ({ value: before }))

    const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string, new_string, replace_all })

    expect(hasRun).toBe(!isDenied)

    if (isDenied) {
      expect(ran.deny).toMatch(/would write an AWS access key into creds\.ini/)
    }
  })
}

// Found by the Codex review (Dec 8): a file that cannot be read must not leave the Edit read from its text alone.
test('an Edit whose file cannot be read is denied', async ($, on) => {
  let hasRun = false
  on('tool.call', { tool: ['Edit'] }, () => {
    hasRun = true

    return { result: {} as never }
  })
  on('fs.read', () => {
    throw new Error('EACCES')
  })
  on('fs.exists', () => ({ value: true }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string: 'CHANGEME', new_string: K })

  expect(hasRun).toBe(false)
  expect(ran.deny).toMatch(/could not read creds\.ini/)
})

// fs.exists is no longer asked (the confirm pass below), so a failed read is denied by its own message, not the .catch.
test('an Edit whose file can be neither read nor checked is denied', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => {
    throw new Error('EIO')
  })

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string: 'CHANGEME', new_string: K })

  expect(ran.deny).toMatch(/could not read creds\.ini/)
})

// Found by the Codex confirm pass (Dec 8): the host can answer fs.exists false for a file it cannot read (EACCES, EIO), and
// an Edit with an old_string only edits a file that is there, so the failed read is denied whatever fs.exists says.
for (const code of ['EACCES', 'EIO', 'ENOENT']) {
  test(`an Edit whose file read fails with ${code} is denied though fs.exists says it is not there`, async ($, on) => {
    let hasRun = false
    on('tool.call', { tool: ['Edit'] }, () => {
      hasRun = true

      return { result: {} as never }
    })
    on('fs.read', () => {
      throw new Error(code)
    })
    on('fs.exists', () => ({ value: false }))

    const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string: 'CHANGEME', new_string: K })

    expect(hasRun).toBe(false)
    expect(ran.deny).toMatch(/could not read creds\.ini/)
  })
}

test('a Write of a new file whose read would fail runs', async ($, on) => {
  let hasRun = false
  on('tool.call', { tool: ['Write'] }, () => {
    hasRun = true

    return { result: {} as never }
  })
  on('fs.read', () => {
    throw new Error('ENOENT')
  })
  on('fs.exists', () => ({ value: false }))

  const ran = await $.tool.call({ tool: 'Write', file_path: 'new.ini', content: 'region = us-gov-west-1' })

  expect(hasRun).toBe(true)
  expect(ran.deny).toBe(undefined)
})

test('an Edit that creates a new file runs', async ($, on) => {
  let hasRun = false
  on('tool.call', { tool: ['Edit'] }, () => {
    hasRun = true

    return { result: {} as never }
  })
  on('fs.read', () => {
    throw new Error('ENOENT')
  })
  on('fs.exists', () => ({ value: false }))

  const ran = await $.tool.call({ tool: 'Edit', file_path: 'new.ini', old_string: '', new_string: 'region = us-gov-west-1' })

  expect(hasRun).toBe(true)
  expect(ran.deny).toBe(undefined)
})

test('an Edit replacing every a in a 64 KB file of secret key names is read quickly', async ($, on) => {
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  on('fs.read', () => ({ value: `secret_${'key'} = a  `.repeat(3_500) }))

  const started = Date.now()
  const ran = await $.tool.call({ tool: 'Edit', file_path: 'creds.ini', old_string: 'a', new_string: 'b', replace_all: true })

  expect(ran.deny).toBe(undefined)
  expect(Date.now() - started).toBeLessThan(5_000)
})

// Terraform written from a shell is linted on the command's text, as a warning.
const SHELL_TF: readonly (readonly [string, string, RegExp | null])[] = [
  ['a heredoc writing SSH open to the world', `cat > sg.tf <<'EOF'\n${SSH_OPEN}\nEOF`, /writes Terraform whose text opens port 22 /],
  ['Set-Content writing a hardcoded partition', `Set-Content -Path main.tf -Value @'\nrole = "arn:aws:iam::1:role/x"\n'@`, /hardcodes a partition/],
  ['printf appending a GovCloud provider without FIPS', `printf 'provider "aws" {\\n  region = "us-gov-west-1"\\n}\\n' >> providers.tf`, /use_fips_endpoint = true/],
  ['tee writing a public-read ACL', `echo 'acl = "public-read"' | tee -a s3.tf`, /public canned ACL/],
  ['a heredoc writing clean Terraform', `cat > sg.tf <<'EOF'\n${CLEAN}\nEOF`, null],
  ['grep for a hardcoded partition into a text file', "grep -rn 'arn:aws:' modules/*.tf > hits.txt", null],
  ['terraform fmt with stderr folded', 'terraform fmt main.tf 2>&1 | tail -3', null],
  ['sed -i fixing a partition', "sed -i 's/arn:aws:/arn:${data.aws_partition.current.partition}:/' main.tf", null],
  // Found by the hostile review of the audit fixes (Dec 8): the usual PowerShell forms, and searches that are not writes.
  ['Set-Content with -Encoding before -Path', `Set-Content -Encoding utf8 -Path sg.tf -Value @'\n${SSH_OPEN}\n'@`, /writes Terraform whose text opens port 22 /],
  ['New-Item with -ItemType before -Path', `New-Item -ItemType File -Path sg.tf -Value @'\n${SSH_OPEN}\n'@`, /opens port 22 /],
  ['a here-string piped to Out-File with -Encoding', `@'\n${SSH_OPEN}\n'@ | Out-File -Encoding utf8 sg.tf`, /opens port 22 /],
  ['.NET WriteAllText to a .tf file', `[IO.File]::WriteAllText('sg.tf', @'\n${SSH_OPEN}\n'@)`, /opens port 22 /],
  ['tee --append to a .tf file', `echo '${SSH_OPEN}' | tee --append sg.tf`, /opens port 22 /],
  ['grep for a hardcoded partition in scripts/iam.tf', "grep -n 'arn:aws:' scripts/iam.tf", null],
  ['grep for a hardcoded partition in accounts.tf', 'grep -n "arn:aws:" accounts.tf', null],
  ['Select-String for a hardcoded partition', "Select-String -Pattern 'arn:aws:' -Path scripts/iam.tf", null],
  ['grep for a hardcoded partition in a .tf file into a text file', "grep -n 'arn:aws:' iam.tf > hits.txt", null],
]

for (const tool of ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal']) {
  for (const [name, command, expected] of SHELL_TF) {
    test(`${tool}: ${name} ${expected === null ? 'adds no warning' : 'is linted'}`, async ($, on) => {
      on('tool.call', () => ({ result: {} as never }))
      // The files are not there: each row is read from its command alone.
      on('fs.read', () => {
        throw new Error('ENOENT')
      })

      const ran = await $.tool.call({ tool, command } as never)
      const context = (ran.context ?? []).join('\n')

      expect(ran.deny).toBe(undefined)

      if (expected === null) {
        expect(context).toBe('')
      } else {
        expect(context).toMatch(expected)
      }
    })
  }
}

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

// A shell command that edits a .tf file in place is linted on the file, read before and after it runs, for what it added.
// [name, command, file before, file after, expected]
const SHELL_FILES: readonly (readonly [string, string, string, string, RegExp | null])[] = [
  ['sed -i turning FIPS off', "sed -i 's/use_fips_endpoint = true/use_fips_endpoint = false/' providers.tf", 'provider "aws" {\n  region            = "us-gov-west-1"\n  use_fips_endpoint = true\n}', 'provider "aws" {\n  region            = "us-gov-west-1"\n  use_fips_endpoint = false\n}', /use_fips_endpoint = true/],
  ['perl -pi opening SSH to the world', "perl -pi -e 's/10\\.0\\.0\\.0\\/8/0.0.0.0\\/0/' sg.tf", SSH_OPEN.replace('0.0.0.0/0', '10.0.0.0/8'), SSH_OPEN, /opens port 22 /],
  ['sed -i turning FIPS on', "sed -i 's/use_fips_endpoint = false/use_fips_endpoint = true/' providers.tf", 'provider "aws" {\n  region            = "us-gov-west-1"\n  use_fips_endpoint = false\n}', 'provider "aws" {\n  region            = "us-gov-west-1"\n  use_fips_endpoint = true\n}', null],
  ['grep of a file that hardcodes a partition into a text file', "grep -n 'arn:aws:' iam.tf > hits.txt", 'role = "arn:aws:iam::1:role/x"', 'role = "arn:aws:iam::1:role/x"', null],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [name, command, before, after, expected] of SHELL_FILES) {
    test(`${tool}: ${name} ${expected === null ? 'adds no warning' : 'is linted'}`, async ($, on) => {
      let hasRun = false
      on('tool.call', () => {
        hasRun = true

        return { result: {} as never }
      })
      on('fs.read', () => ({ value: hasRun ? after : before }))

      const ran = await $.tool.call({ tool, command } as never)
      const context = (ran.context ?? []).join('\n')

      expect(ran.deny).toBe(undefined)

      if (expected === null) {
        expect(context).toBe('')
      } else {
        expect(context).toMatch(expected)
      }
    })
  }
}

test('a 64 KB slash-separated run beside the secret key name is read quickly', async ($, on) => {
  on('tool.call', () => ({ result: {} as never }))

  const started = Date.now()
  const ran = await $.tool.call({ tool: 'Bash', command: `echo aws_secret_access_${'key'} ${'ab1/'.repeat(16_000)} > x.tf` } as never)

  expect(ran.deny).toBe(undefined)
  expect(Date.now() - started).toBeLessThan(5_000)
})

const CALLS: readonly (readonly [string, Record<string, unknown> & { tool: string }, RegExp | null])[] = [
  ['Bash echoing a key into a file', { tool: 'Bash', command: `echo ${KEY} > creds.txt` }, /command would write an AWS access key into a file/],
  ['Bash writing a key with a heredoc', { tool: 'Bash', command: `cat <<EOF\naws_access_key_id = ${KEY}\nEOF` }, /AWS access key into a file/],
  ['Bash piping a token to tee', { tool: 'Bash', command: `echo ${TOKEN} | tee -a ~/.npmrc` }, /private key or API token into a file/],
  ['PowerShell Set-Content with a key', { tool: 'PowerShell', command: `Set-Content -Path creds.txt -Value '${KEY}'` }, /AWS access key into a file/],
  ['Bash writing a key with >&file', { tool: 'Bash', command: `echo ${KEY} >&creds.txt` }, /AWS access key into a file/],
  ['Bash writing a key with =>file', { tool: 'Bash', command: `echo ${KEY}=>creds.txt` }, /AWS access key into a file/],
  ['Bash piping a key to sudo tee', { tool: 'Bash', command: `echo ${KEY} | sudo tee /etc/creds` }, /AWS access key into a file/],
  // 0.10.2 review: |& and sudo's own flags hid the tee.
  ['Bash piping a key and stderr to tee', { tool: 'Bash', command: `echo ${KEY} |& tee creds.txt` }, /AWS access key into a file/],
  ['Bash piping a key to sudo -E tee', { tool: 'Bash', command: `echo ${KEY} | sudo -E -u root tee /etc/creds` }, /AWS access key into a file/],
  ['Bash with a key and only stderr folded',{ tool: 'Bash', command: `echo ${KEY} 2>&1 | grep -c AKIA` }, null],
  ['Bash grepping a key in a tee.log', { tool: 'Bash', command: `grep -c ${KEY} tee.log` }, null],
  ['the terminal appending a token', { tool: 'mcp__terminal__run_in_terminal', command: `echo ${TOKEN} >> .env` }, /command would write a private key/],
  ['Monitor appending a token', { tool: 'Monitor', command: `echo ${TOKEN} >> .env` }, /command would write a private key/],
  ['Monitor tailing a log', { tool: 'Monitor', command: 'tail -f app.log' }, null],
  ["Bash writing AWS's sample key", { tool: 'Bash', command: 'echo AKIAIOSFODNN7EXAMPLE > notes.txt' }, null],
  ['Bash with stderr folded into a pipe', { tool: 'Bash', command: 'npm test 2>&1 | tail -5' }, null],
  ['Bash redirecting a log', { tool: 'Bash', command: 'git log > log.txt' }, null],
  ['Bash reading a key without writing a file', { tool: 'Bash', command: `grep -c ${KEY} access.log` }, null],
  ['an MCP send with a token in its body', { tool: 'mcp__gmail__send', to: 'x', body: `here it is: ${TOKEN}` }, /send a private key or API token to mcp__gmail__send/],
  ['an MCP send with ordinary text', { tool: 'mcp__gmail__send', to: 'x', body: 'lunch at noon -> room 4' }, null],
  // Found in the hardening pass.
  ['Bash echoing a secret key behind escaped quotes', { tool: 'Bash', command: `echo "secret_${'key'} = \\"${K}\\"" > t.tf` }, /AWS access key into a file/],
  ['PowerShell piping a secret key behind escaped quotes', { tool: 'PowerShell', command: `"secret_${'key'} = \`"${K}\`"" | Set-Content t.tf` }, /AWS access key into a file/],
  ['Bash handing a secret key to aws configure set', { tool: 'Bash', command: `aws configure set aws_secret_access_${'key'} ${K}` }, /AWS access key into a file/],
  ['PowerShell handing a secret key to aws configure set', { tool: 'PowerShell', command: `aws configure set aws_secret_access_${'key'} ${K} --profile ci` }, /AWS access key into a file/],
  ['Monitor handing an access key to aws configure set', { tool: 'Monitor', command: `aws configure set aws_access_key_id ${KEY}` }, /AWS access key into a file/],
  ['the terminal handing a token to npm config set', { tool: 'mcp__terminal__run_in_terminal', command: `npm config set //registry.npmjs.org/:_authToken ${TOKEN}` }, /private key or API token into a file/],
  ['Bash writing a key after an underscore', { tool: 'Bash', command: `echo KEY_${KEY} > creds.txt` }, /AWS access key into a file/],
  ['PowerShell writing a key after an underscore', { tool: 'PowerShell', command: `Add-Content creds.txt 'KEY_${KEY}'` }, /AWS access key into a file/],
  ['Bash appending a token with EXAMPLE after it', { tool: 'Bash', command: `echo ${TOKEN}EXAMPLE >> .env` }, /private key or API token into a file/],
  ['PowerShell writing a secret key with EXAMPLE after it', { tool: 'PowerShell', command: `Set-Content .env 'AWS_SECRET_ACCESS_${'KEY'}=${K}#EXAMPLE'` }, /AWS access key into a file/],
  ['Bash setting a region with aws configure set', { tool: 'Bash', command: 'aws configure set region us-gov-west-1' }, null],
  ['PowerShell setting a region with aws configure set', { tool: 'PowerShell', command: 'aws configure set region us-gov-west-1 --profile ci' }, null],
  ["Bash handing AWS's sample keys to aws configure set", { tool: 'Bash', command: `aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE && aws configure set aws_secret_access_key wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLEKEY` }, null],
  ['PowerShell writing a token placeholder', { tool: 'PowerShell', command: "Set-Content README.md 'GITHUB_TOKEN=ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE'" }, null],
  ['Bash reading a secret key without writing a file', { tool: 'Bash', command: `grep -c "secret_${'key'} = \\"${K}\\"" main.tf` }, null],
  ['an MCP call with a secret key in JSON nested twice', { tool: 'mcp__http__post', body: JSON.stringify({ cfg: JSON.stringify({ [`secret_${'key'}`]: K }) }) }, /send an AWS access key to mcp__http__post/],
  ['an MCP call with a secret key behind unicode escapes', { tool: 'mcp__http__post', body: `{"cfg":"secret_${'key'}=\\u0022${K}\\u0022"}` }, /send an AWS access key to mcp__http__post/],
  ['an MCP call with a token in a JSON string of a JSON string', { tool: 'mcp__http__post', body: JSON.stringify(JSON.stringify({ t: `${'ghp'}_\u0063${'c'.repeat(35)}` })) }, /send a private key or API token to mcp__http__post/],
  ['an MCP call with ordinary nested JSON', { tool: 'mcp__http__post', body: JSON.stringify({ cfg: JSON.stringify({ note: 'lunch at noon', secret_key: 'from the vault' }) }) }, null],
  ['an MCP call with a string that only looks like JSON', { tool: 'mcp__notes__create', note: '{ not json at all' }, null],
  ...['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal'].flatMap(tool =>
    WRITERS.map(([name, command, expected]) => [name, { tool, command }, expected] as const),
  ),
  ['an MCP call with a secret key in a nested string', { tool: 'mcp__notes__create', note: { text: `secret_${'key'} = "${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl"` } }, /send an AWS access key to mcp__notes__create/],
]

for (const [name, call, expected] of CALLS) {
  test(`${call.tool}: ${name}`, async ($, on) => {
    let hasRun = false

    on('tool.call', () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call(call as never)

    expect(hasRun).toBe(expected === null)

    if (expected !== null) {
      expect(ran.deny).toMatch(expected)
    }
  })
}

for (const tool of ['Write', 'Edit'] as const) {
  for (const [name, file_path, text, expected] of FLAGS) {
    test(`${tool} of ${name}`, async ($, on) => {
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: {} as never }
      })
      // The file around an Edit is not there, so the Edit creates it (an empty old_string): each row is read from its text alone.
      on('fs.read', () => {
        throw new Error('ENOENT')
      })

      const call =
        tool === 'Write'
          ? { tool, file_path, content: text }
          : { tool, file_path, old_string: '', new_string: text }
      const ran = await $.tool.call(call)
      const context = (ran.context ?? []).join('\n')

      expect(hasRun).toBe(expected !== undefined)
      // A warning or a clean row is never also a deny.
      expect(ran.deny === undefined).toBe(expected !== undefined)

      if (expected === null) {
        expect(context).toBe('')
      } else if (expected !== undefined) {
        expect(context).toMatch(expected)
      }
    })
  }
}
