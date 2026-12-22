import { expect, test } from 'claude-code/testing'

// Code handed to an interpreter by a quoted heredoc: a call whose first argument is indexed (print(r['a'])) is no wildcard in a
// program's name, and an AWS call anywhere beside it is still found.
const CMD = 'aws iam delete-role --role-name x'
const heredoc = (program: string, body: string) => `${program} <<'EOF'\n${body}\nEOF`

const CASES: readonly (readonly [string, boolean])[] = [
  [heredoc('python3 -', 'print(rows[0])'), true],
  [heredoc('python3 -', "for r in rows:\n    print(r['a'])"), true],
  [heredoc('python3 -', "import json\nd = json.load(open('x.json'))\nfor k in d['items']:\n    print(k['name'], k['id'])"), true],
  [heredoc('node -', "for (const r of rows) {\n  console.log(r['a']);\n}"), true],
  [heredoc('python3 -', `import os\nfor r in rows:\n    print(r['a'])\nos.system('${CMD}')`), false],
  [heredoc('python3 -', `import subprocess\nprint(r['a'])\nsubprocess.run(['aws', 'iam', 'delete-role', '--role-name', 'x'])`), false],
  [heredoc('python3 -', "import boto3\nprint(r['a'])\nboto3.client('iam').delete_role(RoleName='x')"), false],
  [heredoc('node -', `console.log(r['a'])\nrequire('child_process').execSync('${CMD}')`), false],
  [heredoc('bash -s', `print(rows[0])\n${CMD}`), false],
  [`${heredoc('python3 -', 'print(rows[0])')}\n${CMD}`, false],
  [`python3 - <<'EOF' | sh\nprint(rows[0])\n${CMD}\nEOF`, false],
  [`python3 - <<EOF\nprint(rows[0])\n$(${CMD})\nEOF`, false],
  [`p=python3\n$p - <<'EOF'\nprint(rows[0])\n${CMD}\nEOF`, false],
  // The call typed as a command line of its own, for zsh: a string its arithmetic may run is read as one.
  [`print(rows[0])\n${CMD}`, false],
  [`a='x[$(${CMD})]'\nprint(r['a'])`, false],
  ["/usr/bin/a[w]s iam delete-role --role-name x\nprint(rows[0])", false],
  ["x=(\naws(r[0])\niam\ndelete-role\n)\n\"${x[@]}\"", false],
  ["print(PbawsbPbiambPbdelete-roleb[1])", false],
  ["aw(s['s'])", true],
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

      await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
    })
  }
}
