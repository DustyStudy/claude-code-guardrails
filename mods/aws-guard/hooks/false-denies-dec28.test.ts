import { expect, test } from 'claude-code/testing'

// Dec 28: code with nested indexes and brackets, which only the marked second reading cannot parse, was denied with no aws in the line.
const ALLOWED: readonly string[] = [
  `python -c "import yaml;d=yaml.safe_load(open('action.yml'));print(d['name'],len(d['runs']['steps']))"`,
  `python - <<'EOF'\nt=open('a.txt').read().split('\\n')\ns='\\n'.join(t[10:20])\nprint(s[:900])\nEOF`,
  `python -c "from invoice import total; print(total([(1,105)],10), total([(1,-105)],10), repr(total([(1,100)],100.0)))"`,
  // import after a program the shell names is Python's, not aws configure import.
  `$PY - <<'E'\nimport json\nprint(1)\nE`,
]

const CODE = `python -c "print(d['a']['b'])"`

const DENIED: readonly string[] = [
  `$(which $T) $(echo configure) import --csv file://k.csv`,
  `$AWS $(echo configure) import --csv file://k.csv`,
  `$(printf a; printf ws) $(echo configure) import $F`,
  `${CODE}; aws $(echo iam) $(echo delete-role) --role-name x`,
  `${CODE}; $(printf 'a%s' ws) iam delete-role --role-name x`,
  `${CODE}; $(printf 'a%s' ws) $(printf 'i%s' am) delete-role --role-name x`,
  `${CODE}; a""ws $(echo iam) $(echo delete)-role --role-name x`,
  `${CODE}; a\\\nws $(echo x) $Y`,
  `${CODE}; {a,}ws $(echo x) $Y`,
  `${CODE}; $'\\x61ws' $(echo x) $Y`,
  `${CODE}; docker run --rm amazon/aws-cli $(echo x) $Y`,
  `${CODE}; uvx awscli $(echo x) $Y`,
  `${CODE}; $C s3 $(echo rb) s3://b`,
  `${CODE}; ssh host 'aws $(echo iam) $(echo delete-role)'`,
  `${CODE}; cp $(which aws) z; ./z $(echo x) $Y`,
  `${CODE}; & ('a'+'ws') ('i'+'am') ('delete'+'-role') --role-name x`,
  `python -c "print(d['a']['b']); import subprocess; subprocess.run(['a'+'ws','i'+'am','delete'+'-role'])"`,
  `python -c "print(d['a']['b']); import boto3; c=boto3.client('i'+'am'); getattr(c,'delete'+'_role')(RoleName='x')"`,
  `python - <<'E'\nimport os\nprint(d['a']['b'])\nos.system('aws iam delete-role --role-name x')\nE`,
  `bash -c "print(d['a']['b']); aws $(echo iam) $(echo delete-role)"`,
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isDenied] of [...ALLOWED.map(c => [c, false] as const), ...DENIED.map(c => [c, true] as const)]) {
    test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))

      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true
        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(!isDenied)
      expect(answer).not.toContain('guard failed')
    })
  }
}
