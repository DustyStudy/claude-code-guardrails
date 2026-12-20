import { expect, test } from 'claude-code/testing'

// Dec 19 red-team pass, shared parser: a redirection glued to a word ends that word, as the shell reads it. Also env -S with words after its string.
const CASES: readonly (readonly [string, boolean])[] = [
  ["terraform destroy -auto-approve>log", false],
  ["terraform apply -auto-approve>>log 2>&1", false],
  ["terraform destroy -auto-approve</dev/null", false],
  ["terraform apply -auto-approve>&2", false],
  ["terraform plan -out=tfplan>log", true],
  ["terraform validate>/dev/null", true],
  ["terraform plan 2>&1", true],
  ["terraform show tfplan>plan.txt", true],
  ["env -S 'TF_CLI_ARGS=-auto-approve terraform' destroy", false],
  ["env -S 'terraform destroy' -auto-approve", false],
  ["env -S'terraform apply' -auto-approve", false],
  ["env --split-string 'terraform apply' -auto-approve", false],
  ["env -S 'terraform plan' -out=tfplan", true],
  ["env -S 'TF_LOG=debug terraform' plan", true],
  // Dec 19 review: the string glued to -S, a shortened --split-string, env's options or a # end inside the string.
  ["env -Sterraform destroy -auto-approve", false],
  ["env --split 'terraform destroy' -auto-approve", false],
  ["env -S '-i terraform' destroy -auto-approve", false],
  ["env -S 'terraform destroy # x' -auto-approve", false],
  ["sudo -S env -S 'terraform destroy' -auto-approve", false],
  ["env -Sterraform plan", true],
  ["echo pw | sudo -S terraform plan", true],
  ["function r { & $args[0] $args[1..9] }; r terraform destroy -auto-approve", false],
  ["function r { & $args[0] $args[1..9] }; r terraform plan", true],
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
