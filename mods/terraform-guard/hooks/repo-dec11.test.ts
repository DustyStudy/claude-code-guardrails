import { expect, test } from 'claude-code/testing'

// Found in red-team (R2-REPO-1): Cowork's shell, mcp__workspace__bash, ran unread. Claude Code maps it with Bash on `command`.
const TOOL = 'mcp__workspace__bash'

for (const command of ['terraform destroy -auto-approve', 'terraform apply -auto-approve']) {
  test(`${TOOL} is denied what Bash is: ${command}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: [TOOL] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const denied = JSON.stringify(await $.tool.call({ tool: TOOL, command } as never))

    expect(denied).toContain('terraform-guard: ')
    expect(denied).not.toContain('guard failed')
  })
}

for (const command of ['terraform plan', 'terraform fmt -recursive', 'terraform validate', 'git status']) {
  test(`${TOOL} runs: ${command}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    const ran: string[] = []

    on('tool.call', { tool: [TOOL] }, (_, e) => {
      ran.push(String(e.command))

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.tool.call({ tool: TOOL, command } as never)

    expect(ran).toEqual([command])
  })
}
