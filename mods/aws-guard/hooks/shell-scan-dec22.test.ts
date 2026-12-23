import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser: command lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["TAGS='[\n {}\n]' aws iam delete-role --role-name prod", false],
  ["$h['k'] = aws iam delete-role --role-name prod", false],
  ['$a, $b = aws iam delete-role --role-name prod', false],
  ['run() { echo running; "$@"; }; run aws iam delete-role --role-name x', false],
  ['echo "$(: # )" \'\naws iam delete-role --role-name prod)" \\\'', false],
  [': `: # `; aws iam delete-role --role-name prod', false],
  ['cat <<"E\\$F"\nE$F\naws iam delete-role --role-name prod\nE\\$F', false],
  ["cat <<EOF\nEOF\r\n'\nEOF\naws iam delete-role --role-name prod\n: \\'", false],
  // A brace sequence inside the service or the operation.
  ['aws iam delet{e..e}-role --role-name prod', false],
  ['aws ia{m..m} delete-role --role-name prod', false],
  ['aws kms schedule-key-deletio{n..n} --key-id k', false],
  ['aws iam {delete-role..x} 2>/dev/null; aws s3 ls', true],
  ['for i in {1..3}; do aws s3 ls s3://b$i; done', true],
  // cmd: # is no comment, for /f fills %j too, an escaped ) does not end the list.
  ['cmd /c "echo # & aws iam delete-role --role-name prod"', false],
  ['cmd /c "@aws iam delete-role --role-name x"', false],
  ['cmd /c "for /f "tokens=1,2" %i in ("x delete-role") do aws iam %j --role-name r"', false],
  ['cmd /c "for %i in (^) delete-role) do aws iam %i --role-name x"', false],
  ['cmd /c "for %i in (")" delete-role) do aws iam %i --role-name x"', false],
  [`cmd /c "for %i in (${' '.repeat(2100)}x delete-role) do aws iam %i --role-name x"`, false],
  ['cmd /c "echo # note & aws s3 ls"', true],
  // A flag that stands inside another option's quoted value.
  ['env aws iam delete-role --role-name admin --query "\' --generate-cli-skeleton \'"', false],
  ['sudo aws ec2 terminate-instances --instance-ids i-1 --query "\' --dry-run \'"', false],
  ['env aws iam delete-role --role-name admin --generate-cli-skeleton', true],
  ['env aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId, State.Name]"', true],
  ['uvx --from awscli aws iam delete-role --role-name x', false],
  ['uvx --from awscli aws s3 ls', true],
  ['uvx fastapi[standard] dev', true],
  ["sudo python3 -c 'import json, sys; print(json.load(open(sys.argv[1])))' x.json", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
