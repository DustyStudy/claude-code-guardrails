import { expect, test } from 'claude-code/testing'

// Dec 26 review: the token formats of 2026 that commit-secret-guard's secrets.ts already read. Fake values built at run time, so no
// fixture reads as a real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const JWT = `${'eyJ'}${vary(30)}.${'eyJ'}${vary(300)}_-${vary(20)}.${vary(43)}`

const TOKENS = [
  `${'ghs'}_1234567_${JWT}`,
  `${'ghs'}_${JWT}`,
  `https://x-access-token:${'ghs'}_1234567_${JWT}@github.com/o/r`,
  ...['cfut', 'cfat', 'cfk', 'cfast'].map(prefix => `${prefix}_${vary(48)}`),
]
const PASSES = [
  `${'ghs'}_<app id>_<jwt>`,
  `${'cfut'}_${'x'.repeat(48)}`,
  `${'cfut'}_THIS_IS_A_LONG_PLACEHOLDER_NAME_FOR_THE_TOKEN_1`,
  'cfk_the_name_of_a_very_long_configuration_key_in_a_settings_file',
  '${{ secrets.GITHUB_TOKEN }}',
]
const calls = (text: string) => [
  { tool: 'Write', file_path: 'main.tf', content: `locals { t = "${text}" }\n` },
  { tool: 'Edit', file_path: 'main.tf', old_string: '', new_string: `locals { t = "${text}" }\n` },
  { tool: 'Bash', command: `echo '${text}' > token.txt` },
  { tool: 'PowerShell', command: `Set-Content token.txt '${text}'` },
  { tool: 'mcp__chat__post_message', text },
]

for (const [texts, isDenied] of [[TOKENS, true], [PASSES, false]] as const) {
  for (const text of texts) {
    for (const call of calls(text)) {
      test(`${call.tool}: ${text.slice(0, 40)} (${text.length}) ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
        let hasRun = false

        on('tool.call', () => {
          hasRun = true

          return { result: {} as never }
        })

        const ran = await $.tool.call(call as never)

        expect(hasRun).toBe(!isDenied)
        if (isDenied) expect(ran.deny).toMatch(/a private key or API token/)
      })
    }
  }
}
