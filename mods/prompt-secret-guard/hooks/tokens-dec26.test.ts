import { expect, test } from 'claude-code/testing'

import { secretsIn } from './secrets'

// Dec 26 review: more vendors' formats. Fake values built at run time, so no fixture reads as a real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const hex = (n: number) => vary(n, '3f9a0c7e1b52d864')
const lower = (n: number) => vary(n).toLowerCase()
const key = (...parts: string[]) => parts.join('')

const FOUND: readonly (readonly [string, string])[] = [
  ['a Google OAuth access token', key('ya', '29.', 'a0', vary(180))],
  ['a Google OAuth access token', key('ya', '29.', 'c.', vary(180))],
  ['a 1Password service account token', key('ops', '_eyJ', vary(300))],
  ['an NVIDIA key', key('nva', 'pi-', vary(64))],
  ['a Notion token', key('nt', 'n_', '12345678901', vary(35))],
  ['a Figma token', key('fi', 'gd_', vary(40))],
  ['a Tailscale key', key('ts', 'key-', 'auth-', vary(11), 'CNTRL-', vary(32))],
  ['a Tailscale key', key('ts', 'key-', 'api-', vary(11), 'CNTRL-', vary(32))],
  ['a PlanetScale token', key('psc', 'ale_', 'tkn_', vary(43))],
  ['a Dynatrace token', key('dt', '0c01.', vary(24).toUpperCase(), '.', vary(64).toUpperCase())],
  ['a Docker Hub token', key('dckr', '_oat_', vary(32))],
  ['a Neon key', key('na', 'pi_', lower(64))],
  ['a Buildkite token', key('bk', 'ua_', hex(40))],
  ['a PostHog key', key('ph', 'x_', vary(43))],
  ['a Vercel token', key('vc', 'p_', vary(56))],
  ['a Vercel token', key('vc', 'k_', vary(56))],
  ['a Heroku key', key('HR', 'KU-', 'AA', vary(58))],
  ['a Fireworks key', key('f', 'w_', vary(24))],
  ['a Tavily key', key('tv', 'ly-', 'dev-', vary(32))],
  // One digit only: read by the name or header that sets it, and Tavily's by its length.
  ['a Fireworks key', `FIREWORKS_API_KEY=${key('f', 'w_', 'QmZpLxRtBvKnWcYjHgFdSaE7')}`],
  ['a Fireworks key', `"fireworksApiKey": "${key('f', 'w_', 'QmZpLxRtBvKnWcYjHgFdSaE7')}"`],
  ['a Fireworks key', `Authorization: Bearer ${key('f', 'w_', 'QmZpLxRtBvKnWcYjHgFdSaE7')}`],
  ['a Tavily key', key('tv', 'ly-', 'dev-', 'QmZpLxRtBvKnWcYjHgFdSaEuIoPrTnM7')],
  ['a Langfuse secret key', key('sk', '-lf-', hex(8), '-', hex(4), '-', hex(4), '-', hex(4), '-', hex(12))],
  ['a Discord webhook', key('https://disc', 'ord.com/api/webhooks/', '123456789012345678/', vary(68))],
  ['an Azure shared access key', key('Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=Root;Shared', 'AccessKey=', vary(43), '=')],
]
const PASSES = [
  // Node-API's and firmware's own names, and a word that ends like a prefix.
  'napi_create_string_utf8(env, value, NAPI_AUTO_LENGTH, &result)',
  'napi_get_threadsafe_function_context_and_a_very_long_name_of_a_function_1',
  'fw_update_manager_configuration_v2',
  'fw_updateManagerConfigurations',
  `iptables -A ${'fw'}_${'0123456789abcdef01234567'} -j ACCEPT`,
  'nvapi-...',
  key('nva', 'pi-', 'x'.repeat(64)),
  key('ya', '29.', 'x'.repeat(60)),
  key('tv', 'ly-', 'YOUR_TAVILY_API_KEY_GOES_RIGHT_HERE'),
  key('sk', '-lf-', '00000000-0000-0000-0000-000000000000'),
  'pk-lf-3f9a0c7e-1b52-d864-3f9a-0c7e1b52d864',
  'https://discord.com/api/webhooks/<id>/<token>',
  'https://discord.com/channels/123456789012345678/123456789012345678',
  'SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=<key>',
  'SharedAccessKey=${{ secrets.SERVICE_BUS_KEY }}',
  'dt0c01.<id>.<secret>',
  'tskey-auth-<id>-<secret>',
  'pscale_tkn_<token>',
  'loops_eyJ',
  'fw_updateStatusReg32Handler();',
  'fw_GetVersionInfo2Extended',
  'fw_loadImageV2FromFlashBank',
  // The name alone, a placeholder under it, and firmware's functions beside it.
  'FIREWORKS_API_KEY=fw_YOURAPIKEYGOESINTHISFIELD',
  'FIREWORKS_API_KEY=fw_your_api_key_goes_here_1',
  'FIREWORKS_API_KEY=${{ secrets.FIREWORKS_API_KEY }}',
  'fireworks.show(); fw_updateStatusReg32Handler();',
  'tvly-dev-your-key-from-the-dashboard-page-1',
  key('tv', 'ly-', 'YOUR_API_KEY_1234567890_goes_here'),
  key('ya', '29.', 'your-token-here-goes-into-this-field'),
  key('fi', 'gd_', 'your_personal_access_token_goes_in_this_field'),
  key('psc', 'ale_tkn_', 'your_service_token_goes_in_this_field'),
]

for (const [name, text] of FOUND) {
  test(`finds ${name}: ${text.slice(0, 9)} (${text.length})`, () => {
    expect([secretsIn(text), secretsIn(`KEY="${text}"\n`), secretsIn(`x%3D${text}`)]).toEqual([[name], [name], [name]])
  })
}

for (const text of PASSES) {
  test(`leaves alone: ${text.slice(0, 60)}`, () => {
    expect(secretsIn(text)).toEqual([])
  })
}

test('a prompt with a new format is refused', async ($, on) => {
  let hasEntered = false

  on('prompt.submit', (_, e) => {
    hasEntered = true

    return { text: e.text }
  })
  await $.prompt.submit({ text: `use ${key('nva', 'pi-', vary(64))} for the call` })

  expect(hasEntered).toBe(false)
})
