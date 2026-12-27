import { expect, test } from 'claude-code/testing'

// Dec 26 review, fourth round: a program and its verb both looked up in ( ), text edited by a string method or a filter before a
// shell runs it, more launchers, code of other languages, and scripts the line writes into a make or package file.
const RUN = 'terraform destroy -auto-approve'
const REVERSED = 'evorppa-otua- yortsed mrofarret'

const DENIED: readonly string[] = [
  `vault-env ${RUN}`,
  `envwarden ${RUN}`,
  `just --set a b --command ${RUN}`,
  `groovy -e "'${RUN}'.execute()"`,
  `groovy -e '"${RUN}".execute()'`,
]

const DENIED_BASH: readonly string[] = [
  `jshell <<< 'Runtime.getRuntime().exec("${RUN}")'`,
  `echo '${REVERSED}' | rev | sh`,
  `echo '${REVERSED}' | rev | tee x.log | bash`,
  `bash -c "$(echo '${REVERSED}' | rev)"`,
  `eval "$(rev <<< '${REVERSED}')"`,
  `echo 'gerraform destroy -auto-approve' | tr g t | sh`,
  `echo 'ls@${RUN}' | tr @ '\\n' | sh`,
  `echo '${RUN.toUpperCase()}' | tr '[:upper:]' '[:lower:]' | sh`,
  `echo 'X${RUN}' | cut -c2- | sh`,
  `echo 'teXrraform destroy -auto-approve' | sed 's/X//' | sh`,
  `V='${REVERSED}'; echo "$V" | rev | sh`,
  `printf '%s\\0' ${RUN} | cat | xargs -0 env`,
  `printf '%s\\n' ${RUN} | cat | xargs env`,
  `make -f <(printf 'all:\\n\\t${RUN}\\n')`,
  `make -f <(echo 'all: ; ${RUN}')`,
  `make -f - <<< $'all:\\n\\t${RUN}'`,
  `echo '{"scripts":{"x":"${RUN}"}}' > package.json; npm run x`,
  `echo '{"scripts":{"x":"${RUN}"}}' > package.json && npm run x`,
  // A line continuation is gone before the line is read; a glob or an expansion still names a program.
  `terra\\\nform destroy -auto-approve`,
  `terraform \\\n  destroy \\\n  -auto-approve`,
  `terrafor[m] destroy -auto-approve`,
  'eval "terraform${IFS}destroy${IFS}-auto-approve"',
  // A program the shell fills in, its verb printed by an echo or not known at all beside terraform's own option.
  '$TF $(echo destroy -auto-approve)',
  '"$TF" "$(echo destroy)" -auto-approve',
  'TF=$(which terraform); $TF $(printf destroy) -auto-approve',
  '$TF $V -auto-approve',
  // Code that joins a variable to more text.
  `awk 'BEGIN{c="terra"; system(c "form destroy -auto-approve")}'`,
  `python3 -c "c='terra'; import os; os.system(c+'form destroy -auto-approve')"`,
  `node -e "const c='form destroy -auto-approve'; require('child_process').execSync('terra'+c)"`,
]

const DENIED_PWSH: readonly string[] = [
  `& ('terraform','x')[0] ('destroy','-auto-approve')`,
  `& @('terraform','x')[0] @('destroy','-auto-approve')`,
  `& ('terraform') ('destroy','-auto-approve')`,
  `$a='destroy','-auto-approve'; & ('terraform','x')[0] $a`,
  `Set-Alias t (where.exe terraform); t destroy -auto-approve`,
  `Set-Alias t (Get-ChildItem C:\\tools\\terraform*.exe).FullName; t destroy -auto-approve`,
  `Set-Alias -Name t -Value (where.exe terraform); t destroy -auto-approve`,
  `New-Alias t ("terra"+"form"); t destroy -auto-approve`,
  `$x='t'; Set-Alias \${x} terraform; t destroy -auto-approve`,
  `$x='t'; Set-Item alias:$x terraform; t destroy -auto-approve`,
  `& (gcm terraf*) destroy -auto-approve`,
  `"terraform","destroy","-auto-approve" -join ' ' | iex`,
  `@('terraform','destroy','-auto-approve') -join ' ' | Invoke-Expression`,
  `iex (('terraform','destroy','-auto-approve') -join ' ')`,
  `$c = 'terraform','destroy','-auto-approve' -join ' '; iex $c`,
  `& 'terraXform'.Replace('X','') destroy -auto-approve`,
  `& ('terraXform' -replace 'X','') destroy -auto-approve`,
  `$t='terraXform'.Replace('X',''); & $t destroy -auto-approve`,
  `$t='terraXform' -replace 'X'; & $t destroy -auto-approve`,
  `& 'TERRAFORM'.ToLower() destroy -auto-approve`,
  `& 'xterraform'.Substring(1) destroy -auto-approve`,
  `iex 'terraXform destroy -auto-approve'.Replace('X','')`,
  `'terraXform destroy -auto-approve'.Replace('X','') | iex`,
]

const ALLOWED: readonly string[] = [
  'vault-env terraform plan -out=tfplan',
  'just --set a b build',
  `groovy -e "println 'terraform plan'"`,
  'terraform plan -out=tfplan',
]

const ALLOWED_BASH: readonly string[] = [
  `echo 'a@b' | tr @ '\\n'`,
  `echo '${REVERSED}' | rev`,
  `echo "$PATH" | tr ':' '\\n' | head -3`,
  `echo 'x terraform plan' | cut -c3- | sh`,
  `make -f <(printf 'all:\\n\\tterraform plan\\n')`,
  `echo '{"scripts":{"x":"terraform plan"}}' > package.json; npm run x`,
  'terraform plan \\\n  -var-file=dev.tfvars \\\n  -out=tfplan',
  'rm -rf dist \\\n  build',
  '$TF $(echo plan)',
  '$KUBECTL $(echo get pods)',
  '$CC $(pkg-config --cflags x) a.c',
  `awk 'BEGIN{c="ls"; system(c " -la")}'`,
  `python3 -c "c='terra'; print(c+'form plan')"`,
  `sed -n '49,83p' a.txt > b.txt`,
  // The break joins the next line's ; to cat, which ends the pipe there, as yes | cat; does.
  'yes | cat \\\n; terraform destroy',
]

const ALLOWED_PWSH: readonly string[] = [
  `$x = "a b c".Replace('a','b'); Write-Host $x`,
  `('a','b') -join ',' | Set-Content x.txt`,
  `Set-Alias ll Get-ChildItem; ll`,
  `Set-Alias t (where.exe terraform); t plan`,
  `$files = Get-ChildItem *.ts; $files.Count`,
  `& 'terraXform'.Replace('X','') plan`,
]

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('terraform-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_BASH.forEach(command => judged('Bash', command, true))
ALLOWED_BASH.forEach(command => judged('Bash', command, false))
DENIED_PWSH.forEach(command => judged('PowerShell', command, true))
ALLOWED_PWSH.forEach(command => judged('PowerShell', command, false))
// PowerShell takes the \ for a word: the line keeps its break there, and is denied as before.
judged('PowerShell', 'yes | cat \\\n; terraform destroy', true)
