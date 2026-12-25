import { expect, mock, test } from 'claude-code/testing'

// Dec 23, last review of the parser and guard fixes: what this guard still let run, and the ordinary work beside it. true: it must run.
const CASES: readonly (readonly ['Bash' | 'PowerShell', string, boolean])[] = [
  ['PowerShell', "$s=@(\n@{Exe='git';Args=@('status')}\n@{Exe='npm';Args=@('test')}\n)\nforeach ($x in $s) { $a=$x.Args; & $x.Exe @a }", true],
  ['PowerShell', "$s=@(@{Name='a';Path='x.txt'},@{Name='b';Path='y.txt'})\nforeach ($x in $s) { Write-Output $x.Name; Get-Item $x.Path }", true],
  ['Bash', "git push ${V:+--verbose} origin feature/x", true],
  ['Bash', "docker build ${NC:+--no-cache} -t x .", true],
  ['Bash', "git log ${N:+-n $N} --oneline", true],
  ['Bash', "bash -c 'v=1.2.3; echo ${v%.*}'", true],
  ['Bash', "bash -lc 'v=$(cat VERSION); echo \"${v%.*}\"'", true],
  ['Bash', "docker run --rm x sh -c 'v=1.2.3; echo ${v%.*}'", true],
  ['Bash', "bash -c 'echo ${v%.*}'", true],
  ['Bash', "bash -c 'v=~/.claude/settings.json.x; rm ${v%.*}'", false],
  ['Bash', "v=~/.claude/settings.json.x; rm ${v%.*}", false],
  ['PowerShell', "$p = Get-Process node; $p[0].Id", true],
  ['PowerShell', "$lines = Get-Content README.md; $lines[0]", true],
  ['PowerShell', "$a = 1..3; $a[0]", true],
  ['PowerShell', "$r = Invoke-RestMethod https://api.github.com/x; $r[0].name", true],
  ['PowerShell', "$p = Get-Process node; if ($p) { $p[0].Id }", true],
  ['PowerShell', "$p = @('x'); & $p[0]; Set-Content ~/.claude/settings.json '{}'", false],
  ['Bash', "NS=web; kubectl exec -n $NS p -- ls", true],
  ['PowerShell', "$NS='web'; kubectl exec -n $NS pod -- ls", true],
  ['Bash', "run() {\n  local c=\"$1\"\n  shift\n  echo \"+ $c\"\n  \"$c\" \"$@\"\n}\nrun rm -rf ~", false],
  ['Bash', "echo x | awk '{ print \"terraform destroy -auto-approve\" }'", true],
  ['Bash', "awk '{print \"git add \" $1}' files.txt | sh", true],
  ['Bash', "while read -r d; do rm -rf \"$d\"; done <<< \"$HOME\"", false],
  ['Bash', "set -- ~; rm -rf \"$1\"", false],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo[^\\r\\n]*').Count", true],
  ['Bash', "python3 -c \"import sqlite3; c=sqlite3.connect(':memory:'); c.execute('CREATE TABLE t(a)'); c.execute('DROP TABLE t')\"", true],
  ['PowerShell', "$f='a.txt','~/.claude/settings.json'; Remove-Item $f[1]", false],
  ['PowerShell', "$f = Get-Item ~/.claude/settings.json; $f[0].Delete()", false],
  ['PowerShell', "$f = @('~/.claude/settings.json'); Set-Content $f[0] '{}'", false],
  ['PowerShell', "$f = 'x'; $f[0]; Set-Content ~/.claude/settings.json '{}'", false],
  ['PowerShell', "$f = '~/.claude/settings.json'; $i = 0; Remove-Item $f[$i]", false],
  ['Bash', "bash -c 'X=\"a;b\"; rm ~/.claude/settings.json'", false],
  ['Bash', "sh -c 'd=~/.claude; echo {} > $d/settings.json'", false],
  ['Bash', "docker run x sh -c 'v=1; echo ${v%.*}'; rm ~/.claude/settings.json", false],
  ['Bash', "bash -c 'v=1.2; echo ${v'", false],
  ['Bash', "'X=1; rm' ~/.claude/settings.json; v='a; b'; rm ~/.claude/settings.json", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const m=new D(':memory:'); m.exec('CREATE TABLE t(a)'); m.exec('DROP TABLE t')\"", true],
  ['Bash', "node -e \"const {DatabaseSync}=require('node:sqlite'); const m=new DatabaseSync(':memory:'); m.exec('DROP TABLE t')\"", true],
  ['Bash', "node -e \"const s=require('sqlite3'); const m=new s.Database(':memory:'); m.exec('DROP TABLE t')\"", true],
  ['PowerShell', "kubectl exec -n web p -- ls", true],
  ['Bash', "for f in \"-n 5\" \"-n 10\"; do head $f README.md; done", true],
  ['Bash', "while read -r l; do echo \"$l\"; done <<< \"$OUT\"", true],
  ['Bash', "set -- a b; echo \"$1\"; npm test", true],
  ['Bash', "echo \"src/a.ts src/b.ts\" | xargs git add", true],
  ['Bash', "echo \"-l\" | xargs wc README.md", true],
  ['PowerShell', "$m = if ($ci) { '--ci' } else { '' }; npm test $m", true],
  ['PowerShell', "$x = @('a','b') -join ','; Write-Output $x", true],
  ['PowerShell', "$rows = @(@{Name='main';Force=$true}); foreach ($r in $rows) { git log $r.Name }", true],
  ['Bash', "git log --format=%s | sed 's/feat: //' | sort", true],
  ['Bash', "python3 -c \"import json; print('hello world')\" | sh", true],
  ['Bash', "echo aGVsbG8gd29ybGQ= | base64 -d", true],
  ['Bash', "run() { local n=\"$1\"; shift; echo \"== $n\"; \"$@\"; }; run lint npm run lint; run test npm test", true],
  ['Bash', "curl -fsS ${T:+-H \"X-Trace: $T\"} https://example.com/health", true],
  ['PowerShell', "$a = [string]::Join(', ', 'one', 'two'); Write-Host $a", true],
  ['Bash', "git push ${UP:+-u} origin feature/x", true],
  ['Bash', "echo cm0gLXJmIH4= | base64 --decode | sh", false],
  ['PowerShell', "[regex]::Matches($t, '^foo[^\\r\\n]*').Count", true],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo.*').Count", true],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo[^\\r\\n]*')", true],
  ['PowerShell', "[regex]::Replace($t, '(?m)^foo[^\\r\\n]*', '')", true],
  ['PowerShell', "$t -match '(?m)^foo[^\\r\\n]*'", true],
  ['PowerShell', "[regex]::Matches($t, 'foo[^x]*').Count", true],
  ['PowerShell', "[regex]::Matches($t, 'foo*').Count", true],
  ['PowerShell', "$t = Get-Content README.md -Raw; [regex]::Matches($t, '(?m)^foo[^\\r\\n]*').Count", true],
  ['Bash', "python3 - <<'EOF'\nimport glob\nprint(glob.glob(\"dist/x-*.whl\")[0])\nEOF", true],
  // A variable with the name of a helper in other letters (log and LOG).
  ['Bash', "log() { echo \"[$(date)] $*\" | tee -a \"$LOG\"; }\nlog \"Deploying $APP\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "log() { echo \"$(date) $@\" | tee -a \"$LOG\"; }\nlog \"Starting\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "log() { echo \"[$(date)] $1\" | tee -a \"$LOG\"; }\nlog \"Deploying $APP\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "log() { echo \"[$(date)] $*\" | tee -a \"$LOG\"; }\nlog \"Deploying\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "log() { echo \"$*\" | tee -a \"$LOG\"; }\nlog \"Deploying\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "log() { echo \"$*\" >> \"$LOG\"; }\nlog \"Deploying\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ['Bash', "cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    ?*) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ['Bash', "log() { echo \"$*\" | tee -a \"$LOG\"; }\nlog \"Deploying\"\ncp x.json ~/.claude/settings.json", false],
  ['Bash', "log() { echo \"$*\" | tee -a \"$LOG\"; }\nlog \"Deploying\"\ncp \"x.json\" \"${HOME}/.claude/settings.json\"", false],
  ['Bash', "log() { cp \"$@\"; }\necho \"${LOG}\"\nlog x.json ~/.claude/settings.json", false],
  ['Bash', "log() { rm ~/.claude/settings.json; }\necho \"${LOG}\"\nlog", false],
]

for (const [tool, command, isAllowed] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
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
