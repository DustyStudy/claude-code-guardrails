import { expect, test } from 'claude-code/testing'

// Found in red-team (R2-REPO-1): Cowork's shell, mcp__workspace__bash, is a shell like Bash and is read like one.
const TOOL = 'mcp__workspace__bash'
// Built at run time so a secret scanner does not flag the fixture.
const KEY = 'AKIA' + 'Q'.repeat(16)

test(`${TOOL} writing an AWS key into a file is denied as a shell write`, async ($, on) => {
  on('tool.call', () => ({ result: {} as never }))

  const denied = JSON.stringify(await $.tool.call({ tool: TOOL, command: `echo ${KEY} >> .env` } as never))

  expect(denied).toContain('tf-lint: ')
  expect(denied).toContain('command would write')
})

const ROWS: readonly (readonly [string, string, RegExp | null])[] = [
  ['printf appending a GovCloud provider without FIPS', `printf 'provider "aws" {\\n  region = "us-gov-west-1"\\n}\\n' >> providers.tf`, /use_fips_endpoint = true/],
  ['grep for a hardcoded partition into a text file', "grep -rn 'arn:aws:' modules/*.tf > hits.txt", null],
  ['terraform fmt', 'terraform fmt -recursive', null],
]

for (const [name, command, expected] of ROWS) {
  test(`${TOOL}: ${name} ${expected === null ? 'adds no warning' : 'is linted'}`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))
    on('fs.read', () => {
      throw new Error('ENOENT')
    })

    const ran = await $.tool.call({ tool: TOOL, command } as never)
    const context = (ran.context ?? []).join('\n')

    expect(ran.deny).toBe(undefined)

    if (expected === null) {
      expect(context).toBe('')
    } else {
      expect(context).toMatch(expected)
    }
  })
}
