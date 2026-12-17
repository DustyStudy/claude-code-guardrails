import { expect, test } from 'claude-code/testing'

import { redact } from './decisionlog'

// prompt-secret-guard's own decision log tests: a drop is logged with the kinds and places, never the prompt.
const GITHUB = `${'ghp'}_${'a1B2c3D4e'.repeat(4)}`
const PROMPT = `why does this fail?\ngit clone https://${GITHUB}@github.com/o/r`

type On = Parameters<Parameters<typeof test>[1]>[1]

// The engine stands in: the variables, a session id, plugin.json and a disk in memory, with fs.write failing when asked.
const setup = (on: On, vars: Record<string, string>, failing = false) => {
  const files = new Map<string, string>()

  on('env.get', (_, e) => ({ value: vars[e.name] }))
  on('session.id', () => ({ value: 'test-session' }))
  on('fs.read', (_, e) => (/plugin\.json$/.test(e.path) ? { value: '{"version":"1.2.3"}' } : { deny: 'ENOENT' }))
  on('fs.list', () => ({ value: [] }))
  on('fs.write', (_, e) => {
    if (failing) {
      return { deny: 'EACCES' }
    }

    files.set(e.path.replace(/\\/g, '/'), e.text)

    return { value: undefined }
  })
  on('prompt.submit', (_, e) => ({ text: e.text }))

  return files
}
const ON = { GUARDRAILS_LOG: '1', HOME: '/home/me', GUARDRAILS_LOG_VERBOSE: '1' }

test('with GUARDRAILS_LOG unset nothing is written', async ($, on) => {
  const files = setup(on, {})
  const result = await $.prompt.submit({ text: PROMPT })

  expect(String((result as { drop?: unknown }).drop)).toMatch(/GitHub token at line 2, column 19/)
  expect(files.size).toBe(0)
})

test('a drop logs its rule and the kinds it names, never the prompt or the secret', async ($, on) => {
  const files = setup(on, ON)
  await $.prompt.submit({ text: PROMPT })
  const text = [...files.values()].join('\n')
  const [line] = text.split('\n').filter(Boolean).map(one => JSON.parse(one) as Record<string, string>)

  expect(line).toMatchObject({ mod: 'prompt-secret-guard', rule: 'secret-in-prompt', tool: 'prompt.submit', decision: 'deny' })
  expect(line?.reason).toContain('GitHub token at line 2, column 19')
  expect(line?.input).toBeUndefined()
  expect(text).not.toContain(GITHUB.slice(4, 20))
  expect(text).not.toContain('why does this fail')
})

// The drop text with logging off, on and failing: the same each time.
const DROP = /^prompt-secret-guard: this prompt was not sent\. It holds a GitHub token at line 2, column 19\. If the secret is real/

for (const [name, vars, failing] of [['off', {}, false], ['on', ON, false], ['failing', ON, true]] as const) {
  test(`the drop is the same with logging ${name}`, async ($, on) => {
    setup(on, vars, failing)
    const result = await $.prompt.submit({ text: PROMPT })

    expect(String((result as { drop?: unknown }).drop)).toMatch(DROP)
  })
}

test('a clean prompt is sent unchanged with logging on', async ($, on) => {
  const files = setup(on, ON)
  const result = await $.prompt.submit({ text: 'hello' })

  expect((result as { drop?: unknown }).drop).toBeUndefined()
  expect([...files.values()].join('')).toContain('"decision":"allow"')
})

test('a reason that quotes a denied endpoint or flag keeps no query value and no secret-named setting', () => {
  // A reason that quotes a denied endpoint or flag keeps no query value and no secret-named setting.
  expect(redact(`gh api --method POST https://other.example/upload?${'tok'}en=hunter2&n=1 denied`)).toBe(
    'gh api --method POST https://other.example/upload?token=[redacted]&n=[redacted] denied',
  )
  expect(redact(`mysql --pass${'word'}=hunter2 -h db`)).toBe('mysql --password=[redacted] -h db')
  expect(redact('-auto-approve is not allowed on destroy, see main.tf')).toBe('-auto-approve is not allowed on destroy, see main.tf')
})
