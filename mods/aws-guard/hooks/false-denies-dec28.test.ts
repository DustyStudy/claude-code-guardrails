import { expect, test } from 'claude-code/testing'

// Dec 28: code with nested indexes and brackets, which only the marked second reading cannot parse, was denied with no aws in the line.
const ALLOWED: readonly string[] = [
  `python -c "import yaml;d=yaml.safe_load(open('action.yml'));print(d['name'],len(d['runs']['steps']))"`,
  `python - <<'EOF'\nt=open('a.txt').read().split('\\n')\ns='\\n'.join(t[10:20])\nprint(s[:900])\nEOF`,
  `python -c "from invoice import total; print(total([(1,105)],10), total([(1,-105)],10), repr(total([(1,100)],100.0)))"`,
  // import after a program the shell names is Python's, not aws configure import.
  `$PY - <<'E'\nimport json\nprint(1)\nE`,
  // Lines printed by number.
  `F=a.ts; L=$(grep -n "x(" $F | tail -1 | cut -d: -f1); sed -n "$((L-22)),$((L+4))p" $F | cut -c1-300; ls`,
  `for n in 49 213; do echo "$n: $(sed -n \${n}p $F | cut -c1-110)"; done; bash s.sh a:b | grep -o 'S.*'`,
  // A reading that only a cut or a changed line gives, with no aws in it.
  `python $D/p8.py && node $D/c.mjs $D/base | grep "^Bash D>a"; grep -n "DOWNLOAD\\w* =\\|PIPED\\w* =\\|toShell" a.ts | cut -c1-260`,
  `powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \\$_.CommandLine -match 'a.mjs|b c' } | ForEach-Object { \\$_.ProcessId.ToString() + ' ' + \\$_.CommandLine.Substring(0,[Math]::Min(170,\\$_.CommandLine.Length)) }"`,
  // An ARN in a long list of strings, and a long list beside a word that a scheduler or a pager has.
  `cat > a.py <<'E'\nfor a in ("2001:db8::1", "arn:aws:iam::123456789012:role/x:y", ${Array.from({ length: 80 }, (_, i) => `"w${i}"`).join(', ')}):\n    print(a)\nE\npython a.py`,
  `cat > a.py <<'E'\nPAGER = "less"\nfor a in (${Array.from({ length: 80 }, (_, i) => `"word ${i}, x"`).join(', ')}):\n    print(a)\nE\npython a.py`,
]

const CODE = `python -c "print(d['a']['b'])"`
const MANY = Array.from({ length: 70 }, (_, i) => `'word${i}'`).join(',')

const DENIED: readonly string[] = [
  `sed -n "$X" f`,
  `n='1e aws iam delete-role;'; sed -n \${n}p f`,
  `for n in 1 2; do n=$X; sed -n \${n}p f; done`,
  `for n in 1 2; do read n; sed -n \${n}p f; done`,
  `for n in $(cat x); do sed -n \${n}p f; done`,
  `for n in 1 $X; do sed -n \${n}p f; done`,
  `for n in 1 2; do sed -n \${n}\${m}p f; done`,
  `for n in 1 2; do sed -n "$((n+1))"$m f; done`,
  `sed -n "$((n+1)),$((n+3))p" f; sed -n \${m}p f`,
  `sed $(cat x) f`,
  `sed -n "$((L-2)),$(aws iam delete-role --role-name x)p" f`,
  `sed -n $((aws iam delete-role --role-name x))p f`,
  `for n in 1 2; do sed -n \${n}p f; done; aws $(echo iam) $(echo delete-role)`,
  `for n in 1 2; do sed -n \${n}p f; done; $X s3 $(echo rb) s3://b`,
  `A=$(which aws); python3 "$A" iam delete-role --role-name x; grep "D\\w* =\\|P\\w* =\\|t" a.ts`,
  `python $D/p.py; $X $Y delete-role; grep -n "D\\w* =\\|P\\w* =\\|t" a.ts`,
  `powershell -Command "'a'.Substring(0,[Math]::Min(170,3)); aws iam delete-role --role-name x"`,
  `schtasks /create /tn x /tr "cmd /c aws,iam,delete-role,[Math]::Min(1,2)"`,
  `schtasks /create /tn x /tr "/usr/bin/?ws i?m d*-role --role-name x"`,
  `schtasks /create /tn x /tr "/usr/bin/?ws i?m d*-role --role-name [Math]::Min(1,2)"`,
  `schtasks /create /tn x /tr "$X ?am ?elete-role"`,
  `python - <<'E'\nimport subprocess\nsubprocess.run(['x','arn:aws:'][1][4:7]+' iam delete-role')\nE`,
  `python - <<'E'\nimport os\nos.system('aws iam delete-role --role-name arn:aws:iam::1:role/x')\nE`,
  `python - <<'E'\nx = ['aws', ${Array.from({ length: 80 }, (_, i) => `'-w${i}'`).join(', ')}, 'iam', 'delete-role']\nE`,
  `cat > a.py <<'E'\nPAGER = "less"\nfor a in (${Array.from({ length: 80 }, (_, i) => `"word ${i}, x"`).join(', ')}, "s3 rb s3://b"):\n    print(a)\nE\npython a.py`,
  `cat > a.py <<'E'\nPAGER = "less"\nfor a in (${Array.from({ length: 80 }, (_, i) => `"word ${i}, x"`).join(', ')}, "Stop-CTLogging -Name x"):\n    print(a)\nE\npython a.py`,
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
  // A loop name that something else sets as well, or that no loop sets.
  'for n in 1 2; do read $m; aws s3 $n s3://b --force; done',
  'for n in 1 2; do read $m; sed -n ${n}p a; aws s3 $n s3://b --force; done',
  "for n in 1 2; do read -r $'\\x6e'; sed -n ${n}p a; done",
  'for n in 1 2; do printf -v $m 1e; sed -n ${n}p a; done',
  'for n in 1 2; do eval "$F"; sed -n ${n}p a; done',
  'for n in 1 2; do . ./f; sed -n ${n}p a; done',
  '# for n in 1 2; do\nsed -n ${n}p a',
  'echo "\nfor n in 1 2; do "; sed -n ${n}p a',
  // One string that hides the name among more than are read.
  `python -c "x=[${MANY}]"; schtasks /create /tn t /tr "/usr/bin/?ws i?m d*-role --role-name x"`,
  `python -c "x=[${MANY}]"; ssh h "a?s iam d*-role --role-name x"`,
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
