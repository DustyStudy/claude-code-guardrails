import { expect, test } from 'claude-code/testing'

// Code handed to an interpreter by a quoted heredoc: an index as a call's first argument (print(r['a'])) reads as a wildcard in a
// program's name where the guard reads the body as commands, so it is refused unless the code only reads and prints, and an AWS call anywhere beside it is still found.
const CMD = 'aws iam delete-role --role-name x'
const heredoc = (program: string, body: string) => `${program} <<'EOF'\n${body}\nEOF`

// A command the guard finds only when it is a call of its own, not inside a list.
const LISTED = 'python -m awscli iam delete-role --role-name x'

const CASES: readonly (readonly [string, boolean])[] = [
  [heredoc('python3 -', 'print(rows[0])'), true],
  [heredoc('python3 -', "for r in rows:\n    x = r['a']\n    print(x)"), true],
  // Code that can only read and print, with nothing on the line to run what it prints, is no wildcard.
  [heredoc('python3 -', "for r in rows:\n    print(r['a'])"), true],
  [heredoc('python3 -', "import json\nd = json.load(open('x.json'))\nfor k in d['items']:\n    print(k['name'], k['id'])"), true],
  [heredoc('node -', "for (const r of rows) {\n  console.log(r['a']);\n}"), true],
  [heredoc('python3 -', `import os\nfor r in rows:\n    print(r['a'])\nos.system('${CMD}')`), false],
  [heredoc('python3 -', `import subprocess\nprint(r['a'])\nsubprocess.run(['aws', 'iam', 'delete-role', '--role-name', 'x'])`), false],
  [heredoc('python3 -', "import boto3\nprint(r['a'])\nboto3.client('iam').delete_role(RoleName='x')"), false],
  [heredoc('node -', `console.log(r['a'])\nrequire('child_process').execSync('${CMD}')`), false],
  // Any call but a print may run what the index names.
  [heredoc('python3 -', `import os\nc = ["${LISTED}"]\nos.system(c[0])`), false],
  [heredoc('python3 -', `import os\nfor c in [["${LISTED}"]]:\n    os.system(c[0])`), false],
  [heredoc('python3 -', 'import os\nc = ["aws iam $(echo delete-role) --role-name x"]\nos.system(c[0])'), false],
  [heredoc('python3 -', "import subprocess\nc = [['python', '-m', 'awscli', 'iam', 'delete-role']]\nsubprocess.run(c[0])"), false],
  // What is printed reaches a shell: the guard reads the loop alone, without the pipe.
  ...['python3 - <<\'EOF\' | sh\nBODY\nEOF', 'python3 - <<\'EOF\' |\nBODY\nEOF\nsh', '{ python3 - <<\'EOF\'\nBODY\nEOF\n} | sh', 'python3 - <<\'EOF\' > x.sh\nBODY\nEOF\nsh x.sh', 'python3 -c \'BODY\' | sh']
    .map(shape => [shape.replace('BODY', `for c in [["${LISTED}"]]:\n    print(c[0])`), false] as const),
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
