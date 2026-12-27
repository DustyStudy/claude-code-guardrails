import { expect, test } from 'claude-code/testing'

// Dec 26: the vendor formats tf-lint reads from the shared list (secrets.ts), written by Write, Edit, a shell or an MCP call. Fake values
// built at run time, so no fixture reads as a real key to a scanner.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const hex = (n: number) => vary(n, '3f9a0c7e1b52d864')
const key = (...parts: string[]) => parts.join('')

const TOKENS = [
  key('ya', '29.', 'a0', vary(180)),
  key('ops', '_eyJ', vary(300)),
  key('nva', 'pi-', vary(64)),
  key('nt', 'n_', '12345678901', vary(35)),
  key('fi', 'gd_', vary(40)),
  key('ts', 'key-', 'auth-', vary(11), 'CNTRL-', vary(32)),
  key('psc', 'ale_', 'tkn_', vary(43)),
  key('dt', '0c01.', vary(24).toUpperCase(), '.', vary(64).toUpperCase()),
  key('dckr', '_oat_', vary(32)),
  key('na', 'pi_', vary(64).toLowerCase()),
  key('bk', 'ua_', hex(40)),
  key('ph', 'x_', vary(43)),
  key('vc', 'p_', vary(56)),
  key('HR', 'KU-', 'AA', vary(58)),
  key('f', 'w_', vary(24)),
  key('tv', 'ly-', 'dev-', vary(32)),
  key('sk', '-lf-', hex(8), '-', hex(4), '-', hex(4), '-', hex(4), '-', hex(12)),
  key('https://disc', 'ord.com/api/webhooks/', '123456789012345678/', vary(68)),
  key('Shared', 'AccessKey=', vary(43), '='),
]
const PASSES = [
  'napi_create_string_utf8(env, value, NAPI_AUTO_LENGTH, &result)',
  'fw_updateStatusReg32Handler();',
  'SharedAccessKeyName=RootManageSharedAccessKey',
  'nvapi-...',
  key('nva', 'pi-', 'x'.repeat(64)),
  key('ya', '29.', 'your-token-here-goes-into-this-field'),
  'tskey-auth-<id>-<secret>',
  'https://discord.com/api/webhooks/<id>/<token>',
  'var.neon_api_key',
]
const FILE = `locals {\n  region = "us-east-1"\n  t = "CHANGEME"\n}\n`
const calls = (text: string) => [
  { tool: 'Write', file_path: 'main.tf', content: `locals { t = "${text}" }\n` },
  { tool: 'Write', file_path: 'src/app.ts', content: `const t = '${text}'\n` },
  { tool: 'Edit', file_path: 'main.tf', old_string: 'CHANGEME', new_string: text },
  // The Edit gives the last characters only: the file holds the rest.
  { tool: 'Edit', file_path: 'part.tf', old_string: 'END', new_string: text.slice(-6) },
  { tool: 'Bash', command: `echo '${text}' > token.txt` },
  { tool: 'PowerShell', command: `Set-Content token.txt '${text}'` },
  { tool: 'Write', file_path: 'secret.yaml', content: `data:\n  t: ${btoa(`token: ${text}`)}\n` },
  { tool: 'mcp__chat__post_message', text },
]

for (const [texts, isDenied] of [[TOKENS, true], [PASSES, false]] as const) {
  for (const text of texts) {
    test(`${text.slice(0, 24)} (${text.length}) ${isDenied ? 'is denied' : 'runs'} in every tool`, async ($, on) => {
      let hasRun = false
      const wrong: string[] = []

      on('session.cwd', () => ({ value: '/repo' }))
      on('fs.read', (_, e) => ({ value: e.path.endsWith('part.tf') ? `locals { t = "${text.slice(0, -6)}END" }\n` : FILE }))
      on('tool.call', () => {
        hasRun = true

        return { result: {} as never }
      })

      for (const call of calls(text)) {
        hasRun = false
        const ran = await $.tool.call(call as never)

        if (hasRun === isDenied || (isDenied && !/a private key or API token/.test(String(ran.deny)))) {
          wrong.push(`${call.tool} ${'file_path' in call ? call.file_path : ''}: ${ran.deny ?? 'ran'}`)
        }
      }

      expect(wrong).toEqual([])
    })
  }
}

test('an edit elsewhere in a file that already holds a token runs', async ($, on) => {
  let hasRun = false

  on('session.cwd', () => ({ value: '/repo' }))
  on('fs.read', () => ({ value: `locals {\n  region = "us-east-1"\n  t = "${TOKENS[2]}"\n}\n` }))
  on('tool.call', () => {
    hasRun = true

    return { result: {} as never }
  })
  await $.tool.call({ tool: 'Edit', file_path: 'main.tf', old_string: 'us-east-1', new_string: 'us-west-2' } as never)

  expect(hasRun).toBe(true)
})
