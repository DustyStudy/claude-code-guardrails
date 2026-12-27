// Secret formats, named one by one. Edit shared/secrets.ts, then run node scripts/sync-shared.mjs: each secret guard and tf-lint carries
// a copy (npm test checks). A new format goes here; tf-lint's own older list (its KEY_ID, SECRET and TOKENS) needs no copy of it.
// What a guard gets: secretsIn(text), the name of each format the text holds, never the value.
// Passes, so docs and test fixtures can show a key's shape:
// - AWS's documented sample keys: an access key id ending EXAMPLE, and the two sample secret keys exactly (tf-lint's rule).
// - A token holding EXAMPLE that is no longer one once each EXAMPLE is cut to one letter (tf-lint's rule; not the AWS formats).
// - An obviously fake value: one character fills half or more of the match after its first 4 (a key id of AKIA and 16 X, ghp_
//   and x's, sk-ant- and 0's). A random key has no such character, and padding glued to a real one (Codex review: a token
//   ending in 16 A) does not reach half. Where a format has no end, more of it is read past: with each run of 8 or more of one
//   character cut to one, or by its first 44 characters alone, a match that is still a token, with a capital and a digit in it as a
//   random one has and a placeholder's words have not, was a real one. A private key's header always counts.
// A [ ] in a pattern stands for a space, so this file's own text is no key to a scanner.

// Built in parts, so no secret scanner takes them for real ones: gitleaks' generic rule reads KEY', then a quoted value as an
// assignment, so no piece ends in KEY before a comma.
const SAMPLE_BODIES = [`wJalrXUtnFEMI/K7MDENG/${'bPxRfiCY'}EXAMPLE${'KEY'}`, `je7MtGbClwBF/2Zp9Utk/${'h3yCo8nvb'}EXAMPLE${'KEY'}`].join('|')
// A quote, plain or escaped for JSON, a shell or PowerShell: " \" \\\" `"
const QUOTE = String.raw`(?:[\\\x60]{0,8}["']|\x60)?`

const anyCase = (word: string) => word.replace(/[a-z]/g, letter => `[${letter}${letter.toUpperCase()}]`)

// name, pattern, and whether the EXAMPLE rule applies
const FORMATS: readonly (readonly [string, RegExp, boolean])[] = [
  // The key id in upper case only (a lower-case word of its length is a word), with no letter or digit after it and no
  // capital or digit before it: glued to a lower-case word ("tokenAKIA...") it is still a key id.
  ['an AWS access key id', /(?<![A-Z0-9])(?:AKIA|ASIA)(?![A-Z0-9]{9}EXAMPLE)[A-Z0-9]{16}(?![A-Za-z0-9])/g, false],
  // The secret key by each of its names (secret_key, aws_secret_access_key, SecretAccessKey, aws-secret-access-key,
  // aws.secret.key), then ] = : > , or a space, maybe a block scalar or heredoc, then 40 characters.
  [
    'an AWS secret access key',
    new RegExp(
      String.raw`secret[_. -]?(?:access[_. -]?)?key${QUOTE}\]?(?:\s*\[[^\]\n]{0,12}\])?(?:\s*[=:>,]+|\s)\s*(?:[|>][-+\d]*\s*|<<[-~]?${QUOTE}\w+${QUOTE}\s*)?${QUOTE}(?!(?:${SAMPLE_BODIES})(?![A-Za-z0-9/+]))[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])`,
      'gi',
    ),
    false,
  ],
  // The same key under a name with more after it (AWS_SECRET_ACCESS_KEY_PROD), or set by ?=, := or +=. Its value must mix upper
  // case, lower case and digits, so a version id or a hash is not one: the name's letters are spelled in both cases, as an i flag
  // would blur that. As prompt-secret-guard's LOOSE_NAME, but for a value that goes on as a file name does.
  [
    'an AWS secret access key',
    new RegExp(
      String.raw`${anyCase('secret')}[_. -]?(?:${anyCase('access')}[_. -]?)?${anyCase('key')}[\w.-]{0,40}[\\\x60"'*\])]{0,8}(?:\s*[?+]?[=:>,]+|\s)\s*\$?[\\\x60"'(\[]{0,8}(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}\d)(?!${SAMPLE_BODIES})[A-Za-z0-9/+]{40}(?![\w/+=.-])`,
      'g',
    ),
    false,
  ],
  // PEM, RFC 4716 (SSH2), PuTTY's .ppk (its private lines) and age.
  ['a private key', /-----BEGIN (?:[A-Z]+ )*PRIVATE[ ]KEY(?: BLOCK)?-----|----[ ]BEGIN SSH2 ENCRYPTED PRIVATE[ ]KEY[ ]----|\bPrivate-Lines:\s*\d+[^\S\n]*\n\s*[A-Za-z0-9+/]{20,}|AGE-SECRET-KEY-1[0-9A-Z]{50,}/g, true],
  // Dec 19 red team: a prefix no word ends in is found with no boundary before it ("tokenghp_...", "my_glpat-..."). The
  // others keep their \b: "task-proj-...", "shelf_..." and "pnpm_..." are words.
  ['a Google OAuth client secret', /GOCSPX-[A-Za-z0-9_-]{24,}/g, true],
  // Glued to a word, a GitHub token needs a capital: "boroughs_" and a 40-character hash is a cache key.
  ['a GitHub token', /(?:\b|(?=gh[pousr]_[a-z0-9]*[A-Z]))gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}/g, true],
  // Since 2026 an installation token (Actions' GITHUB_TOKEN too) is ghs_, the app's id and a JWT, with _ and . in it.
  ['a GitHub token', /ghs_(?:[\w.-]{1,60}_)?eyJ[\w-]{10,1000}\.[\w-]{10,}/g, true],
  // GitLab's personal, runner, deploy, trigger, CI build, OAuth, feed, incoming mail and agent tokens.
  ['a GitLab token', /glpat-[A-Za-z0-9_-]{20,}|\bgl(?:rt|dt|ptt|cbt|oas|ft|imt|agent)-[A-Za-z0-9_-]{20,}/g, true],
  ['an npm token', /\bnpm_[A-Za-z0-9]{36}\b/g, true],
  // A bot, user or legacy token leads with a digit, so a placeholder made of words passes; a workspace or refresh token may not.
  ['a Slack token', /xox[bps]-\d[A-Za-z0-9-]{9,}|xox[ar]-[A-Za-z0-9-]{10,}|\bxapp-\d-[A-Za-z0-9-]{10,}|\bxoxe-\d-[A-Za-z0-9-]{10,}/g, true],
  ['a Slack webhook', /hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]{20,}/g, true],
  // sk-ant-..., sk-proj-..., and the older bare sk- with one long run (a CSS class sk-fade-in-... has none).
  // Glued to a word, only Anthropic's own shape (sk-ant-api03-...): "task-ant-table-..." is an Ant Design class.
  ['an Anthropic or OpenAI key', /\bsk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{20,}|sk-ant-[a-z]{2,8}\d\d-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{32,}/g, true],
  ['a Stripe live key', /\b[sr]k_live_[A-Za-z0-9]{20,}/g, true],
  ['a Google API key', /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, true],
  ['an Azure storage account key', /AccountKey=[A-Za-z0-9+/]{86}==/g, true],
  ['a Supabase key', /\bsbp_[a-f0-9]{40}\b|\bsb_secret_[A-Za-z0-9_-]{20,}/g, true],
  // Dec 16 review: other vendors' fixed-prefix tokens.
  ['a Hugging Face token', /\bhf_[A-Za-z0-9]{34}(?![A-Za-z0-9])/g, true],
  ['a SendGrid key', /\bSG\.[\w-]{22}\.[\w-]{43}(?![\w-])/g, true],
  ['a PyPI token', /pypi-AgEIcHlwaS5vcmc[\w-]{50,}/g, true],
  ['a Docker Hub token', /dckr_[po]at_[\w-]{27,}/g, true],
  ['a DigitalOcean token', /\bdo[por]_v1_[a-f0-9]{64}\b/g, true],
  // Cloudflare's prefixed keys and tokens (2026): 40 characters and a checksum. Letters of both cases and a digit tell one from a name.
  ['a Cloudflare token', /\bcf(?:k|ut|at|ast)_(?=[\w-]{0,60}\d)(?=[\w-]{0,60}[A-Z])(?=[\w-]{0,60}[a-z])[\w-]{40,}/g, true],
  ['a Databricks token', /\bdapi[a-f0-9]{32}(?:-\d)?\b/g, true],
  ['a Shopify token', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, true],
  ['an Azure client secret', /(?<![\w~.-])[\w~.]{3}\dQ~[\w~.-]{31,34}(?![\w~.-])/g, true],
  ['a HashiCorp Vault token', /\bhv[sb]\.[\w-]{90,}/g, true],
  ['a Doppler token', /\bdp\.(?:st|sa|ct|pt|scim|audit)\.[A-Za-z0-9_-]{40,}/g, true],
  ['a Grafana token', /\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b|\bglc_[A-Za-z0-9+/]{32,}/g, true],
  ['a Postman key', /\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b/g, true],
  ['a Linear key', /\blin_api_[A-Za-z0-9]{40}\b/g, true],
  ['a Groq key', /\bgsk_[A-Za-z0-9]{52}\b/g, true],
  // Dec 16 review, pass 5.
  ['an AWS Bedrock API key', /ABSKQmVkcm9ja0FQSUtleS[A-Za-z0-9+/=]{20,}/g, true],
  ['a Terraform Cloud token', /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}/g, true],
  ['a Pulumi token', /\bpul-[a-f0-9]{40}\b/g, true],
  ['a Stripe webhook secret', /whsec_[A-Za-z0-9+/=]{24,}/g, true],
  ['an Atlassian token', /ATATT3[A-Za-z0-9_=-]{50,}/g, true],
  ['an xAI key', /\bxai-[A-Za-z0-9]{70,}/g, true],
  ['a Perplexity key', /\bpplx-[A-Za-z0-9]{40,}/g, true],
  ['a Replicate token', /\br8_[A-Za-z0-9]{37}(?![A-Za-z0-9])/g, true],
  ['a Twilio key', /\bSK[0-9a-f]{32}\b/g, true],
  ['a Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g, true],
  ['a New Relic key', /\bNRAK-[A-Z0-9]{27}\b/g, true],
  ['a Sentry token', /sntry[su]_[A-Za-z0-9+/=_-]{60,}/g, true],
  // Dec 26 review: more vendors' fixed prefixes. A prefix that starts ordinary names (fw_, napi_ of Node-API) needs a random body.
  ['a Google OAuth access token', /\bya29\.(?:[a-z]\.)?(?=[\w-]{0,99}\d)(?=[\w-]{0,99}[A-Z])[\w-]{30,}/g, true],
  ['a 1Password service account token', /\bops_eyJ[\w+/=-]{100,}/g, true],
  ['an NVIDIA key', /\bnvapi-[\w-]{60,}/g, true],
  ['a Notion token', /\bntn_\d{8,}[A-Za-z0-9]{30,}/g, true],
  ['a Figma token', /\bfigd_(?=[\w-]{0,37}\d)[\w-]{38,}/g, true],
  ['a Tailscale key', /\btskey-(?:[a-z]+-)?[A-Za-z0-9]{8,}-[A-Za-z0-9]{20,}/g, true],
  ['a PlanetScale token', /\bpscale_(?:tkn|pw|oauth)_(?=[\w.-]{0,31}\d)[\w.-]{32,}/g, true],
  ['a Dynatrace token', /\b[dD][tT]0[A-Za-z]\d\d\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}/g, true],
  ['a Neon key', /\bnapi_(?=[a-z]*\d)[a-z0-9]{50,}/g, true],
  ['a Buildkite token', /\bbkua_[a-f0-9]{40}\b/g, true],
  ['a PostHog key', /\bphx_[A-Za-z0-9]{32,}/g, true],
  ['a Vercel token', /\bvc[pickar]_[A-Za-z0-9]{40,}/g, true],
  ['a Heroku key', /\bHRKU-[\w-]{36,}/g, true],
  // Digits in three places: a firmware function has one or two (fw_GetVersionInfo2Extended), a placeholder one run (1234567890).
  // One with fewer (three real Fireworks keys in ten) is read where a name of the vendor's or an Authorization header sets it.
  ['a Fireworks key', /\bfw_(?=(?:[A-Za-z]{0,24}\d{1,9}[A-Za-z]){2}[A-Za-z]{0,24}\d)(?=[a-z0-9]{0,26}[A-Z])(?=[A-Z0-9]{0,26}[a-z])[A-Za-z0-9]{22,26}(?![\w-])/g, true],
  ['a Fireworks key', /(?:(?:[Ff]ireworks|FIREWORKS)[\w.-]{0,30}["'\]]{0,2}\s{0,3}[:=]\s{0,3}["'\x60]?|\bBearer\s{1,3})fw_(?=[A-Za-z]{0,26}\d)(?=[a-z0-9]{0,26}[A-Z])(?=[A-Z0-9]{0,26}[a-z])[A-Za-z0-9]{22,26}(?![\w-])/g, true],
  ['a Tavily key', /\btvly-(?=(?:[A-Za-z_-]{0,40}\d{1,9}[A-Za-z_-]){2}[A-Za-z_-]{0,40}\d)[\w-]{30,}/g, true],
  ['a Tavily key', /\btvly-(?:dev-|prod-)?(?=[A-Za-z]{0,40}\d)(?=[a-z0-9]{0,40}[A-Z])(?=[A-Z0-9]{0,40}[a-z])[A-Za-z0-9]{32}(?![\w-])/g, true],
  ['a Langfuse secret key', /\bsk-lf-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b/g, true],
  ['a Discord webhook', /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d{17,20}\/[\w-]{60,}/g, true],
  ['an Azure shared access key', /SharedAccessKey=[A-Za-z0-9+/]{43}=/g, true],
  // Its parameters come in any order: sv= before or after sig=. Both are in the match, as a token is checked again on its own.
  ['an Azure SAS token', /[?&]sv=\d{4}-\d\d-\d\d&[^\s"'<>]{0,300}?\bsig=[A-Za-z0-9%+/]{30,}|[?&]sig=[A-Za-z0-9%+/]{30,}[^\s"'<>]{0,300}?&sv=\d{4}-\d\d-\d\d/g, true],
  // A PEM private key in base64 (a kubeconfig's client-key-data).
  ['a base64 private key', /\bLS0tLS1CRUdJTi[A-Za-z0-9+/]{0,40}?(?:UFJJVkFURSBLR|BSSVZBVEUgS0V|QUklWQVRFIEtF)[A-Za-z0-9+/]{60,}/g, true],
]

// Whether a text may hold a token of any format but AWS's, in one pass: for a caller with many short texts, before secretsAt.
const ANY_TOKEN = new RegExp(FORMATS.filter(([, , cutsExample]) => cutsExample).map(([, { source }]) => source).join('|'))
export const mayHoldToken = (text: string) => ANY_TOKEN.test(text)

const isFake = (found: string) => {
  const body = [...found.slice(4)]
  const counts = new Map<string, number>()
  body.forEach(one => counts.set(one, (counts.get(one) ?? 0) + 1))

  return Math.max(0, ...counts.values()) * 2 >= body.length
}

const once = (pattern: RegExp) => new RegExp(pattern.source, pattern.flags.replace('g', ''))
const isPadded = (found: string, pattern: RegExp) =>
  [found.replace(/(.)\1{7,}/g, '$1'), found.slice(0, 44)].some(cut => {
    // sk-ant-api03- has a digit of its own.
    const body = cut.replace(/^sk-ant-\w+-/, '')

    return cut !== found && !isFake(cut) && /[A-Z]/.test(body) && /\d/.test(body) && once(pattern).test(cut)
  })

// Each secret the text holds: its format's name, where it starts and how long it is, in order of place. Never the value.
// The text is read a second time with each percent escape (%3D, %253D) and JSON or shell escape (\u003d, \x3D, \n, \t)
// blanked to spaces of its length, so a token after one ("t%3Dghp_...", "a\nnpm_...") has a boundary before it and its place
// is unchanged; a token both readings find counts once.
export const secretsAt = (text: string): { name: string; index: number; length: number }[] => {
  const blanked = text.replace(/%(?:25)*[0-9A-Fa-f]{2}|\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[nrt])/g, escape => ' '.repeat(escape.length))

  // Two patterns may name one format: a secret both find in one place counts once.
  const seen = new Set<string>()

  return FORMATS.flatMap(([name, pattern, cutsExample]) => {
    const placesIn = (view: string) =>
      [...view.matchAll(pattern)]
        .filter(
          ([found]) =>
            (!isFake(found) || isPadded(found, pattern)) && (!cutsExample || once(pattern).test(found.replace(/EXAMPLE/g, 'X'))),
        )
        .map(match => [match.index ?? 0, match[0].length] as const)

    return [...new Map([...(blanked === text ? [] : placesIn(blanked)), ...placesIn(text)])].map(([index, length]) => ({ name, index, length }))
  })
    .filter(({ name, index }) => !seen.has(`${index} ${name}`) && seen.add(`${index} ${name}`))
    .sort((a, b) => a.index - b.index)
}

// The name of each format the text holds, in FORMATS order.
export const secretsIn = (text: string): string[] => {
  const found = new Set(secretsAt(text).map(one => one.name))

  return [...new Set(FORMATS.map(([name]) => name))].filter(name => found.has(name))
}
