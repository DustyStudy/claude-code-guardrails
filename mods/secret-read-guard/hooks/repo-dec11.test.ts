import { expect, mock, test } from 'claude-code/testing'

// Found in red-team (R2-REPO-1): Cowork's shell, mcp__workspace__bash, ran unread. Claude Code maps it with Bash on `command`.
const TOOL = 'mcp__workspace__bash'

const world = (on: Parameters<Parameters<typeof test>[1]>[1]) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.list', () => ({ value: [] }))
}

for (const command of ['cat .env', 'env', 'cat ~/.aws/credentials', 'grep -n PASSWORD .env', 'printenv']) {
  test(`${TOOL} is denied what Bash is: ${command}`, async ($, on) => {
    world(on)
    on('tool.call', () => ({ result: {} as never }))

    const denied = JSON.stringify(await $.tool.call({ tool: TOOL, command } as never))

    expect(denied).toContain('secret-read-guard: ')
    expect(denied).not.toContain('guard failed')
  })
}

for (const command of ['cat README.md', 'ls -la', 'git status', 'grep -rn TODO src', 'cat .env.example']) {
  test(`${TOOL} runs: ${command}`, async ($, on) => {
    world(on)
    const ran: string[] = []

    on('tool.call', (_, e) => {
      ran.push(String((e as { command?: unknown }).command))

      return { result: {} as never }
    })

    await $.tool.call({ tool: TOOL, command } as never)

    expect(ran).toEqual([command])
  })
}
