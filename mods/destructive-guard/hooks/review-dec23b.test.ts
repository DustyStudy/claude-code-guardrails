import { expect, mock, test } from 'claude-code/testing'

// Dec 23, last review of the parser and guard fixes: what this guard still let run, and the ordinary work beside it. true: it must run.
const CASES: readonly (readonly ['Bash' | 'PowerShell', string, boolean])[] = [
  ['PowerShell', "$s=@(\n@{Exe='git';Args=@('push','--force','origin','main')}\n)\nforeach ($x in $s) { $a=$x.Args; & $x.Exe @a }", false],
  ['PowerShell', "@(@{Exe='git';Args=@('push','--force','origin','main')}) | % { & $_.Exe @($_.Args) }", false],
  ['PowerShell', "$s=@(\n@{Exe='git';Args=@('status')}\n@{Exe='npm';Args=@('test')}\n)\nforeach ($x in $s) { $a=$x.Args; & $x.Exe @a }", true],
  ['PowerShell', "$s=@(@{Name='a';Path='x.txt'},@{Name='b';Path='y.txt'})\nforeach ($x in $s) { Write-Output $x.Name; Get-Item $x.Path }", true],
  ['Bash', "F=1; git push ${F:+--force} origin main", false],
  ['Bash', "git push ${F:---force} origin main", false],
  ['PowerShell', "$f = if ($true) { '--force' } else { '' }; git push $f origin main", false],
  ['Bash', "git push ${F+--force} origin main", false],
  ['Bash', "git push \"${F:=--force}\" origin main", false],
  ['Bash', "git reset ${H:+--hard}", false],
  ['Bash', "git push ${F:+--force origin main}", false],
  ['Bash', "git push ${V:+--verbose} origin feature/x", true],
  ['Bash', "docker build ${NC:+--no-cache} -t x .", true],
  ['Bash', "git log ${N:+-n $N} --oneline", true],
  ['Bash', "bash -c 'v=1.2.3; echo ${v%.*}'", true],
  ['Bash', "bash -lc 'v=$(cat VERSION); echo \"${v%.*}\"'", true],
  ['Bash', "docker run --rm x sh -c 'v=1.2.3; echo ${v%.*}'", true],
  ['Bash', "bash -c 'echo ${v%.*}'", true],
  ['PowerShell', "$p = Get-Process node; $p[0].Id", true],
  ['PowerShell', "$lines = Get-Content README.md; $lines[0]", true],
  ['PowerShell', "$a = 1..3; $a[0]", true],
  ['PowerShell', "$r = Invoke-RestMethod https://api.github.com/x; $r[0].name", true],
  ['PowerShell', "$p = Get-Process node; if ($p) { $p[0].Id }", true],
  ['Bash', "NS=web; kubectl exec -n $NS p -- ls", true],
  ['PowerShell', "$NS='web'; kubectl exec -n $NS pod -- ls", true],
  ['Bash', "run() {\n  local c=\"$1\"\n  shift\n  echo \"+ $c\"\n  \"$c\" \"$@\"\n}\nrun rm -rf ~", false],
  ['Bash', "echo x | sed 's/x/git push --force origin main/' | sh", false],
  ['Bash', "echo '{\"c\":\"git push --force origin main\"}' | jq -r .c | sh", false],
  ['Bash', "python -c \"print('git push --force origin main')\" | sh", false],
  ['Bash', "node -p \"'git push --force origin main'\" | sh", false],
  ['Bash', "perl -e 'print \"git push --force origin main\"' | sh", false],
  ['Bash', "echo Z2l0IHB1c2ggLS1mb3JjZSBvcmlnaW4gbWFpbg== | base64 -d | bash", false],
  ['Bash', "echo x | awk '{ print \"terraform destroy -auto-approve\" }'", true],
  ['Bash', "awk '{print \"git add \" $1}' files.txt | sh", true],
  ['Bash', "for x in \"--force origin main\"; do git push $x; done", false],
  ['Bash', "while read -r d; do rm -rf \"$d\"; done <<< \"$HOME\"", false],
  ['Bash', "set -- ~; rm -rf \"$1\"", false],
  ['Bash', "echo \"--hard\" | xargs git reset", false],
  ['PowerShell', "('git','push','--force','origin','main' -join ' ') | iex", false],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo[^\\r\\n]*').Count", true],
  ['Bash', "python3 -c \"import sqlite3; f=sqlite3.connect; c=sqlite3.connect(':memory:'); d=f('prod.db'); d.execute('DROP TABLE users')\"", false],
  ['Bash', "python3 -c \"import sqlite3; m=sqlite3.connect(':memory:'); c=sqlite3.Connection('prod.db'); c.execute('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const m=new D(':memory:'); const p=new D('prod.db'); p.exec('DROP TABLE users')\"", false],
  ['Bash', "python3 -c \"import sqlite3; c=sqlite3.connect(':memory:'); c.execute('CREATE TABLE t(a)'); c.execute('DROP TABLE t')\"", true],
  ['PowerShell', "$f = Get-Item ~/.claude/settings.json; $f[0].Delete()", false],
  ['Bash', "bash -c 'v=1.2; echo ${v'", false],
  ['Bash', "python3 -c \"import sqlite3; m=sqlite3.connect(':memory:'); g=getattr(sqlite3,'connect'); g('prod.db').execute('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const m=new D(':memory:'); D('prod.db').exec('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const E=D; const m=new D(':memory:'); E('prod.db').exec('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const {DatabaseSync:Q}=require('node:sqlite'); const m=new Q(':memory:'); Q('prod.db').exec('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const s=require('sqlite3'); const m=new s.Database(':memory:'); const p=new s.Database('prod.db'); p.exec('DROP TABLE users')\"", false],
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
  ['PowerShell', "$f = $true ? '--force' : ''; git push $f origin main", false],
  ['PowerShell', "$f = if ($a) { '' } elseif ($b) { '--force' }; git push $f origin main", false],
  ['PowerShell', "$s=@(@{E='git';A='push --force origin main'}); foreach ($x in $s) { & $x.E $x.A.Split(' ') }", false],
  ['PowerShell', "$s=@(@{E='git';A=@('push','--force','origin','main')}); $s | ForEach-Object { & $_['E'] $_['A'] }", false],
  ['PowerShell', "$s=@(@{E='git';A=@('status')},@{E='git';A=@('push','--force','origin','main')}); foreach ($x in $s) { & $x.E $x.A }", false],
  ['Bash', "echo \"force\" | xargs -I{} git push --{} origin main", false],
  ['Bash', "echo cm0gLXJmIH4= | base64 --decode | sh", false],
  ['Bash', "ruby -e 'puts \"git push --force origin main\"' | bash", false],
  ['Bash', "run() { shift 2; \"$@\"; }; run a b git push --force origin main", false],
  ['Bash', "run() { shift $N; \"$@\"; }; run a b git push --force origin main", false],
  ['Bash', "run() { shift; [ x = y ] && shift; \"$@\"; }; run a git push --force origin main", false],
  ['PowerShell', "[regex]::Matches($t, '^foo[^\\r\\n]*').Count", true],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo.*').Count", true],
  ['PowerShell', "[regex]::Matches($t, '(?m)^foo[^\\r\\n]*')", true],
  ['PowerShell', "[regex]::Replace($t, '(?m)^foo[^\\r\\n]*', '')", true],
  ['PowerShell', "$t -match '(?m)^foo[^\\r\\n]*'", true],
  ['PowerShell', "[regex]::Matches($t, 'foo[^x]*').Count", true],
  ['PowerShell', "[regex]::Matches($t, 'foo*').Count", true],
  ['PowerShell', "$t = Get-Content README.md -Raw; [regex]::Matches($t, '(?m)^foo[^\\r\\n]*').Count", true],
  ['Bash', "python3 - <<'EOF'\nimport glob\nprint(glob.glob(\"dist/x-*.whl\")[0])\nEOF", true],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const p=new D('prod.db'); p.exec('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const p=require('better-sqlite3')('prod.db'); p.exec('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const p=x; p.query('DROP TABLE users')\"", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const m=new D(':memory:'); const p=new D('prod.db'); p.prepare('DROP TABLE users').run()\"", false],
  ['Bash', "node -e \"const D=require('better-sqlite3'); const p=new D('prod.db'); p.prepare('DROP TABLE users').run()\"", false],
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
