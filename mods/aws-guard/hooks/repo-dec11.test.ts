import { expect, test } from 'claude-code/testing'

// Found in red-team (R2-REPO-1): Cowork's shell, mcp__workspace__bash, ran unread. Claude Code maps it with Bash on `command`.
const TOOL = 'mcp__workspace__bash'

for (const command of ['aws iam delete-role --role-name admin', 'aws organizations leave-organization']) {
  test(`${TOOL} is denied what Bash is: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', { tool: [TOOL] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const denied = JSON.stringify(await $.tool.call({ tool: TOOL, command } as never))

    expect(denied).toContain('aws-guard: ')
    expect(denied).not.toContain('guard failed')
  })
}

for (const command of ['aws sts get-caller-identity', 'aws s3 ls', 'aws iam list-roles', 'git status']) {
  test(`${TOOL} runs: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    const ran: string[] = []

    on('tool.call', { tool: [TOOL] }, (_, e) => {
      ran.push(String(e.command))

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.tool.call({ tool: TOOL, command } as never)

    expect(ran).toEqual([command])
  })
}
