import { expect, test } from 'claude-code/testing'

// The organization policy's deny rules on the calls this mod allows. Found by the security scan of Dec 22.
type Any = any
type Rule = Record<string, unknown>

// A session on any OS whose managed policy holds these rules; it counts the calls that ran and keeps the log's lines.
const session = (on: Any, rules: Rule[], extra: object = {}) => {
  const seen = { ran: 0, log: [] as Record<string, string>[] }
  const isPolicy = (path: string) => /(ClaudeCode|claude-code)\/guardrails-policy\.json$/.test(path.replace(/\\/g, '/'))
  const text = JSON.stringify({ version: 1, rules, ...extra })

  on('env.get', (_: unknown, e: { name: string }) => ({ value: ({ USERPROFILE: 'C:\\Users\\me', GUARDRAILS_LOG: '1' } as Record<string, string>)[e.name] }))
  on('settings.read', () => ({ value: {} }))
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: `tf-policy-${Math.random()}` }))
  on('fs.stat', (_: unknown, e: { path: string }) => (isPolicy(e.path) ? { value: { kind: 'file', size: text.length, mtimeMs: 0, isLink: false, realPath: e.path } } : { deny: 'ENOENT' }))
  on('fs.read', (_: unknown, e: { path: string }) => (/plugin\.json$/.test(e.path) ? { value: '{"version":"1.2.3"}' } : isPolicy(e.path) ? { value: text } : /main\.tf$/.test(e.path) ? { value: 'a = 1\n' } : { deny: 'ENOENT' }))
  on('fs.list', () => ({ value: [] }))
  on('fs.write', (_: unknown, e: { text: string }) => {
    seen.log = e.text.split('\n').filter(Boolean).map(line => JSON.parse(line))

    return { value: undefined }
  })
  on('tool.call', () => {
    seen.ran += 1

    return { result: {} }
  })

  return seen
}

const RULES: Rule[] = [
  { id: 'prod-module', effect: 'deny', mods: ['tf-lint'], when: { command: 'modules/prod/' }, reason: 'prod is frozen' },
  { id: 'no-tickets', effect: 'deny', mods: ['tf-lint'], when: { command: '^mcp__tickets__' } },
  { id: 'other', effect: 'deny', mods: ['aws-guard'], when: { command: 'modules/dev/' } },
  { id: 'top-only', effect: 'deny', mods: ['tf-lint'], when: { command: '^top\\.tf$' } },
  { id: 'no-plan',effect: 'deny', mods: ['tf-lint'], when: { command: '\\bterraform plan\\b' } },
]
const CALLS: readonly (readonly [Record<string, unknown>, boolean])[] = [
  ...['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash'].flatMap(tool => [
    [{ tool, command: 'sed -i s/a/b/ modules/prod/main.tf' }, true] as const,
    [{ tool, command: 'cp x modules/prod/notes.txt' }, true] as const,
    [{ tool, command: 'sed -i s/a/b/ modules/dev/main.tf' }, false] as const,
    [{ tool, command: 'git status' }, false] as const,
    // A program by its file, in another case, or beside a variable that is not set.
    [{ tool, command: 'terraform.exe plan' }, true] as const,
    [{ tool, command: '"C:\\Program Files\\x\\terraform.exe" -no-color plan' }, true] as const,
    [{ tool, command: 'TERRAFORM plan' }, true] as const,
    [{ tool, command: 'terraform $NONE plan' }, true] as const,
    [{ tool, command: 'terraform.exe version' }, false] as const,
  ]),
  [{ tool: 'Write', file_path: 'modules/prod/main.tf', content: 'a = 2\n' }, true],
  [{ tool: 'Edit', file_path: 'modules/prod/main.tf', old_string: 'a = 1', new_string: 'a = 2' }, true],
  [{ tool: 'NotebookEdit', notebook_path: 'modules/prod/a.ipynb', new_source: 'x' }, true],
  [{ tool: 'mcp__tickets__create', body: 'x' }, true],
  [{ tool: 'Write', file_path: 'top.tf', content: 'a = 2\n' }, true],
  // A path's folder is part of it, unlike a program's.
  [{ tool: 'Write', file_path: 'modules/dev/top.tf', content: 'a = 2\n' }, false],
  [{ tool: 'Write', file_path: 'modules/dev/main.tf', content: 'a = 2\n' }, false],
  [{ tool: 'Edit', file_path: 'modules/dev/main.tf', old_string: 'a = 1', new_string: 'a = 2' }, false],
  [{ tool: 'mcp__mail__send', body: 'x' }, false],
  [{ tool: 'Read', file_path: 'modules/prod/main.tf' }, false],
  [{ tool: 'WebFetch', url: 'https://example.com', prompt: 'x' }, false],
]

for (const [call, isDenied] of CALLS) {
  test(`${JSON.stringify(call)} ${isDenied ? 'is denied by the policy' : 'runs'}`, async ($, on) => {
    const seen = session(on, RULES)
    const out = await $.tool.call(call as never)

    expect(seen.ran).toBe(isDenied ? 0 : 1)
    if (isDenied) {
      expect(String(out.deny)).toContain('policy rule')
      expect(seen.log.map(line => line.decision)).toEqual(['deny'])
    } else {
      expect(out.deny).toBeUndefined()
      expect(seen.log).toEqual([])
    }
  })
}

test('observe mode logs what the rule would deny and runs it', async ($, on) => {
  const seen = session(on, RULES, { mode: 'observe' })

  expect((await $.tool.call({ tool: 'Bash', command: 'sed -i s/a/b/ modules/prod/main.tf' } as never)).deny).toBeUndefined()
  expect(seen.ran).toBe(1)
  expect(seen.log.map(line => line.decision)).toEqual(['observe'])
})
