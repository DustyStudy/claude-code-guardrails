import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, sixth round: text kept in a variable that the line runs. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["foreach ($r in aws iam delete-role --role-name prod-deploy) { $r }", false],
  ["read -r c <<'E'\naws iam delete-role --role-name x\nE\neval \"$c\"", false],
  ["while read -r l; do $l; done <<'E'\naws sts get-caller-identity\naws iam delete-role --role-name x\nE", false],
  ["IFS=, read -ra a <<< aws,iam,delete-role,--role-name,x; \"${a[@]}\"", false],
  ["mapfile -t a <<< $'aws\\niam\\ndelete-role\\n--role-name\\nx'; \"${a[@]}\"", false],
  ["trap 'eval \"$c\"' EXIT; eval \"mapfile -t c <<< 'aws iam delete-role --role-name x'\"", false],
  ["while read -r b; do aws s3 ls \"s3://$b\"; done <<'E'\nlogs-a\nlogs-b\nE", true],
  ["while IFS=, read -r name region; do aws s3 ls \"s3://$name\" --region \"$region\"; done <<'E'\na,us-east-1\nb,us-west-2\nE", true],
  ["read -r c <<'E'\naws sts get-caller-identity\nE\neval \"$c\"", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
