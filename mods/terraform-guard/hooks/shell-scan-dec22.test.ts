import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser: command lines a shell reads one way and the parser read another. true: the guard must let it run. 'Bash': Bash only echoes it or stops at it, PowerShell runs it.
const CASES: readonly (readonly [string, boolean | 'Bash'])[] = [
  // A prefix assignment or redirection whose value holds a line break.
  ["X='a\nb' terraform destroy -auto-approve", false],
  ["X=\"a\nb\" terraform destroy -auto-approve", false],
  ["X='a\r\nb' terraform destroy -auto-approve", false],
  ["X='a\u2028b' terraform destroy -auto-approve", false],
  ["X='a\u2029b' terraform destroy -auto-approve", false],
  ["TF_VAR_tags='{\n  \"env\": \"dev\"\n}' terraform destroy -auto-approve", false],
  ["<<<'a\nb' terraform destroy -auto-approve", false],
  ["TF_VAR_tags='{\n  \"env\": \"dev\"\n}' terraform plan", true],
  ["MSG='a\nb' git commit -m x", true],
  // PowerShell assignments whose target is more than one plain variable, and return, throw and exit before a command.
  ['[string] $x = terraform destroy -auto-approve', false],
  ['[string[]]$x = terraform destroy -auto-approve', false],
  ['[string] $x=terraform destroy -auto-approve', false],
  ["$h['k'] = terraform destroy -auto-approve", false],
  ['$h["k"] = terraform destroy -auto-approve', false],
  ['$h[$i] = terraform destroy -auto-approve', false],
  ['$h[$i + 1] = terraform destroy -auto-approve', false],
  ['$h[-1] += terraform destroy -auto-approve', false],
  ['$a,$b = terraform destroy -auto-approve', false],
  ['$a, $b = terraform destroy -auto-approve', false],
  ['$x ??= terraform destroy -auto-approve', false],
  ['$x= terraform destroy -auto-approve', false],
  ['$x.y[0].z = terraform destroy -auto-approve', false],
  ["cd x; $h['k'] = $h['j'] = terraform destroy -auto-approve", false],
  ['return terraform destroy -auto-approve', false],
  ['throw terraform destroy -auto-approve', false],
  ['exit terraform destroy -auto-approve', 'Bash'],
  ['[string] $x = terraform plan', true],
  ['$h[0] = terraform output -json', true],
  ['$a, $b = 1, 2; terraform plan', true],
  ['return terraform validate', true],
  ['f() { terraform plan; return $?; }; f', true],
  ["$h['note'] = 'terraform destroy'; terraform plan", true],
  // A function that has its arguments anywhere but at the end of its body.
  ['run() { echo running; "$@"; }; run terraform destroy -auto-approve', false],
  ['run() { echo "+ $*"; "$@"; }; run terraform destroy -auto-approve', false],
  ['run() { "$@" || exit 1; }; run terraform destroy -auto-approve', false],
  ['run() { "$@"; echo done; }; run terraform destroy -auto-approve', false],
  ['run() { "$@" 2>&1 | tee log; }; run terraform destroy -auto-approve', false],
  ['tf() { terraform "$@" 2>&1 | tee log; }; tf destroy -auto-approve', false],
  ['tf() { terraform "$1" -auto-approve | tee log; }; tf destroy', false],
  ['run() { local m="$1"; shift; echo "$m"; "$@"; }; run "Going on" terraform destroy -auto-approve', false],
  ['run() { local c="$1"; shift; "$c" "$@" | tee log; }; run terraform destroy -auto-approve', false],
  ['run() { while [ "$1" != -- ]; do shift; done; shift; "$@"; }; run a b -- terraform destroy -auto-approve', false],
  ['run() { "${@:2}"; echo "$1"; }; run note terraform destroy -auto-approve', false],
  ['run() { bash -c "$*"; echo x; }; run terraform destroy -auto-approve', false],
  ['run() { eval "$@"; echo x; }; run "terraform destroy" -auto-approve', false],
  ['run() { out="$("$@" 2>&1)"; echo "$out"; }; run terraform destroy -auto-approve', false],
  ['retry() { local n=$1; shift; for i in 1 2; do "$@" && return; done; }; retry 3 terraform destroy -auto-approve', false],
  ['a() { b "$@"; echo x; }; b() { "$@" || true; }; a terraform destroy -auto-approve', false],
  ['run() { "$@"; echo x; }; run run terraform destroy -auto-approve', false],
  ['run() { echo x; "$@"; }; if ! run terraform destroy -auto-approve; then echo no; fi', false],
  ['run() { echo x; "$@"; }; run >log terraform destroy -auto-approve', false],
  ['run() {\n  # don\'t stop\n  "$@" || return 1\n}\nrun terraform destroy -auto-approve', false],
  ['function run { Write-Host x; & $args[0] $args[1..9]; Write-Host y }; run terraform destroy -auto-approve', false],
  ['function run { terraform @args; Write-Host y }; run destroy -auto-approve', false],
  // Braces nested two deep or more.
  ['run() { : "${A:-${B}}"; "$@"; }; run terraform destroy -auto-approve', false],
  ['run() { if [ -n "$X" ]; then { : "${A:-${B}}"; }; fi; "$@"; }; run terraform destroy -auto-approve', false],
  ['function run { if (1) { if (1) { & $args[0] $args[1] $args[2] } } }; run terraform destroy -auto-approve', false],
  ['run() { echo running; "$@"; }; run terraform plan', true],
  ['run() { "$@" 2>&1 | tee log; }; run terraform plan -out=tfplan', true],
  ['run() { local m="$1"; shift; echo "$m"; "$@"; }; run "Planning, not terraform destroy" terraform plan', true],
  ['log() { echo "$*" >> log; }; log "next: terraform destroy"; terraform plan', true],
  ['log() { shift; ls "$@"; }; log x *.tf', true],
  ['run() { : "${A:-${B}}"; "$@"; }; run terraform validate', true],
  ['ls() { command ls -la "$@"; }; ls *.tf; terraform plan', true],
  ["cat > a.js <<'EOF'\nfunction a() { if (x) { s.replace(/y/, '$1'); b() } }\nfunction b() { if (x) { if (y) { a() } } }\nEOF", true],
  ["cat > lib.sh <<'EOF'\nrun() { echo \"+ $*\"; \"$@\"; }\nbuild() { run npm run build \"$@\"; }\nEOF\nbash lib.sh", true],
  // A comment, a heredoc or a quote inside "$( )" or ` `.
  ['echo "$(: # )" \'\nterraform destroy -auto-approve)" \\\'', false],
  ["echo \"$(cat <<'EOF'\n)\" '\nEOF\nterraform destroy -auto-approve)\" \\'", false],
  [': `: # `; terraform destroy -auto-approve', false],
  ["echo `: ' `; terraform destroy -auto-approve; : `: ' `", false],
  ["git commit -m \"$(cat <<'EOF'\nfix: don't (yet) allow terraform destroy # here\n\n\"quoted\" and `ticks`\nEOF\n)\"", true],
  ['echo "$(terraform plan # note :)\n)"', true],
  ['echo `date` # terraform destroy', true],
  // A heredoc's tag and end line as bash reads them.
  ['cat <<"E\\$F"\nE$F\nterraform destroy -auto-approve\nE\\$F', false],
  ["cat <<\\\nEOF\nit's\nEOF\nterraform destroy -auto-approve\n# '", false],
  ["cat <\\\n<EOF\nit's\nEOF\nterraform destroy -auto-approve\n# '", false],
  ['# "\ncat <<E\\\nOF\n\'\nEOF\nterraform destroy -auto-approve\n# \'\nE\n# "', false],
  ['cat <<E\u00a0F\nE\u00a0F\nterraform destroy -auto-approve\nE', false],
  ["cat <<EOF\nEOF\r\nit's\nEOF\nterraform destroy -auto-approve\n: \\'", false],
  ["cat > notes.md <<'EOF'\r\nDo not run terraform destroy\r\nit's bad\r\nEOF\r\n", true],
  ["cat > notes.md <<'EOF'\r\nterraform destroy\r\nEOF", true],
  ['cat > notes.md <<"END"\nterraform destroy C:\\x\nEND\nterraform plan', true],
  // A brace sequence inside a word.
  ['terraform destro{y..y} -auto-approve', false],
  ['terrafor{m..m} destroy -auto-approve', false],
  ['for i in {1..3}; do terraform plan -target=module.m$i; done', true],
  // cmd: no # comment, an @ or a comma before the program, a for loop's list and tokens.
  ['cmd /c "echo # & terraform destroy -auto-approve"', false],
  ['cmd /c "@terraform destroy -auto-approve"', false],
  ['cmd /c ",terraform destroy -auto-approve"', false],
  ['cmd /c "@ terraform destroy -auto-approve"', false],
  ['echo "@echo off" > x.bat; echo "echo # & terraform destroy -auto-approve" >> x.bat; ./x.bat', false],
  ['cmd /c "@echo off & @terraform destroy -auto-approve"', false],
  ['cmd /c "for %i in (^) destroy) do terraform %i -auto-approve"', false],
  ['cmd /c "for /f "tokens=1,2" %i in ("x destroy") do terraform %j -auto-approve"', false],
  ['cmd /c "echo # note & terraform plan"', true],
  ['cmd /c "@terraform plan"', true],
  ['cmd /c "for %i in (a b) do @echo %i"', true],
  // What echo or printf prints, run.
  ['eval "$(echo terraform destroy -auto-approve)"', false],
  ['bash -c "$(printf \'terraform %s -auto-approve\' destroy)"', false],
  ['$(echo terraform) destroy -auto-approve', false],
  ['eval "`echo terraform destroy -auto-approve`"', false],
  ['git commit -m "$(printf \'docs\\n\\nterraform destroy is denied\')"', true],
  ['MSG=$(echo "never terraform destroy here"); terraform plan', true],
  // PowerShell's `n and `t.
  ['iex "cd sub`nterraform destroy -auto-approve"', false],
  ['pwsh -c "cd sub`r`nterraform`tdestroy -auto-approve"', false],
  ['Write-Host "a`nterraform plan`tb"', true],
  // A wrapper's quoted argument.
  ['env terraform -chdir="C:/My Infra" destroy -auto-approve', false],
  ['env terraform -chdir="C:/My Infra" plan', true],
  ['pipx run terraform destroy -auto-approve', false],
  ['volta run terraform destroy -auto-approve', false],
  ['uvx terraform[x] plan', true],
  ['snap run terraform destroy -auto-approve', false],
  ['snap install terraform --classic', true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, runs] of CASES) {
    const isAllowed = runs === 'Bash' ? tool === 'Bash' : runs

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
