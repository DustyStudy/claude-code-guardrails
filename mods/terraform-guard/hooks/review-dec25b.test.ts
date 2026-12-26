import { expect, test } from 'claude-code/testing'

// Dec 25 review, second pass: text a line prints or decodes and then runs, however the line is spelled, and PowerShell's
// quoted or member words glued to a flag.
const RUN = 'terraform destroy -auto-approve'
const CODE = btoa(RUN)
const PIPED = `$(echo '${RUN}' | cat)`
const DECODED = `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${CODE}'))`
const bytes = (text: string) => String.fromCharCode(...new TextEncoder().encode(text))
const WRAPPED = (btoa('terraform -chdir=infra/environments/prod destroy -auto-approve -var region=us-east-1 -lock=false').match(/.{1,76}/g) ?? []).join('\n')
const hex = [...RUN].map(char => char.charCodeAt(0).toString(16)).join('')
const BITS = [...RUN].map(char => char.charCodeAt(0).toString(2).padStart(8, '0')).join('')
const base32 = (BITS.match(/.{1,5}/g) ?? []).map(five => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(five.padEnd(5, '0'), 2)]).join('')

// Read the same way whichever tool the line is typed into.
const DENIED: readonly string[] = [
  // More than one statement in the $( ).
  `eval "$(true; echo '${RUN}')"`,
  `eval "$(echo '${RUN}'; true)"`,
  `eval "$(echo '${RUN}' && true)"`,
  `eval "$(if true; then echo '${RUN}'; fi)"`,
  `eval "$(\necho '${RUN}'\n)"`,
  `eval "$(echo 'terraform destroy' '-auto-approve'; )"`,
  `eval "$((echo '${RUN}') | cat)"`,
  `eval $(echo "$(true; echo '${RUN}')")`,
  `eval '$(true; echo '\\''${RUN}'\\'')'`,
  `eval 'eval "$(true; echo '\\''${RUN}'\\'')"'`,
  // Text printed in pieces, or a word a line.
  `$(printf 'terraform '; echo 'destroy -auto-approve')`,
  `eval "$(echo -n terra; echo 'form destroy -auto-approve')"`,
  `eval "$(printf '%s\\n' terraform destroy -auto-approve | tr '\\n' ' ')"`,
  // The $( ) is the program, or a variable that holds it is.
  `$(echo ${CODE} | base64 -d)`,
  `$(base64 -d <<< ${CODE})`,
  PIPED,
  `\`echo '${RUN}' | cat\``,
  `x=$(base64 -d <<< ${CODE}); $x`,
  `x=${PIPED}; $x`,
  `a=(${PIPED}); "\${a[@]}"`,
  `set -- ${PIPED}; "$@"`,
  `sudo -u root ${PIPED}`,
  `if true; then ${PIPED}; fi`,
  `case x in x) ${PIPED};; esac`,
  `2>/dev/null ${PIPED}`,
  // Anywhere among the words of an eval or a shell.
  `eval " ${PIPED}"`,
  `eval '' "${PIPED}"`,
  `eval \\\n"${PIPED}"`,
  `bash -c "set -e; ${PIPED}"`,
  `bash -o errexit -c "${PIPED}"`,
  `bash -c -- "${PIPED}"`,
  `bash +x -c "${PIPED}"`,
  `bash "-c" "${PIPED}"`,
  `bash -c "$(ec''ho '${RUN}' | cat)"`,
  `pwsh -Command "${PIPED}"`,
  `su -c "${PIPED}"`,
  `ssh h "${PIPED}"`,
  `"$SHELL" -c "${PIPED}"`,
  `echo "${PIPED}" | bash`,
  `. /dev/stdin <<< "${PIPED}"`,
  `eval "$(echo '${RUN}' | cat; base64 -d <<< eA==)"`,
  // PowerShell runs what a script block or InvokeScript is made from.
  `& ([scriptblock]::Create(${DECODED}))`,
  `[scriptblock]::Create(${DECODED}).Invoke()`,
  `$ExecutionContext.InvokeCommand.InvokeScript(${DECODED})`,
  `[powershell]::Create().AddScript(${DECODED}).Invoke()`,
  `$c = ${DECODED}; & ([scriptblock]::Create($c))`,
  // Encoded text that is not one plain token.
  `bash -c "$(echo ${btoa(bytes(`${RUN} #\u00e9`))} | base64 -d)"`,
  `iex (${DECODED.replace(CODE, btoa(bytes(`${RUN} #\u00e9`)))})`,
  `bash -c "$(echo ${btoa(`${RUN} #\u00ff`)} | base64 -d)"`,
  `eval "$(base64 -d <<EOF\n${WRAPPED}\nEOF\n)"`,
  `eval "$(base64 -d <<'E''OF'\n${WRAPPED}\nEOF\n)"`,
  `eval "$(echo '${WRAPPED}' | base64 -d)"`,
  `eval "$(echo ${CODE.slice(0, 11)}''${CODE.slice(11)} | base64 -d)"`,
  `eval "$(echo ${CODE.slice(0, 11)}\\\n${CODE.slice(11)} | base64 -d)"`,
  `iex (${DECODED.replace(CODE, `${CODE.slice(0, 11)} ${CODE.slice(11)}`)})`,
  `eval "$(basenc -d --base64 <<< ${CODE})"`,
  `eval "$(base64 <(echo ${CODE} | cat) -d)"`,
  `eval "$(ba''se64 -d <<< ${CODE})"`,
  `eval "$(base32 -d <<< ${base32.padEnd(Math.ceil(base32.length / 8) * 8, '=')})"`,
  `eval "$(xxd -r -p <<< ${hex})"`,
  `echo ${CODE} | base64 -d > x.sh; bash x.sh`,
  // Code in another language that decodes it and runs it.
  `python3 -c "import os,base64; os.system(base64.b64decode('${CODE}').decode())"`,
  `node -e "require('child_process').execSync(Buffer.from('${CODE}','base64').toString(),{stdio:'inherit'})"`,
  `python3 -c "import base64; exec(base64.b64decode('${btoa(`import os; os.system("${RUN}")`)}'))"`,
  `node -e "eval(atob('${btoa(`require('child_process').execSync('${RUN}')`)}'))"`,
  `eval "$(python3 -c "import base64;print(base64.b64decode('${CODE}').decode())")"`,
  `eval "$(perl -MMIME::Base64 -e 'print decode_base64("${CODE}")')"`,
  `eval "$(jq -rn '"${CODE}"|@base64d')"`,
]

// PowerShell's own: an argument that starts with a quoted string or a variable's member ends there.
const DENIED_POWERSHELL: readonly string[] = [
  `terraform apply 'it''s'-auto-approve`,
  `terraform apply "a""b"-auto-approve`,
  `terraform apply "a"'b'"c"'d'"e"'f'-auto-approve`,
  `terraform apply "tf\nplan"-auto-approve`,
  'terraform apply $x.Path-auto-approve',
  'terraform apply $x[0].Path-auto-approve',
  'terraform apply ${x}.Path-auto-approve',
]

const ALLOWED: readonly string[] = [
  // Printed or decoded, and not run.
  `echo "${PIPED}"`,
  `v=${PIPED}; echo "$v"`,
  `base64 -d <<< ${CODE} | head -5`,
  DECODED,
  `python3 -c "import base64; print(base64.b64decode('${CODE}'))"`,
  // Text the line runs, and nothing in it is denied.
  `$(echo ${btoa('terraform plan -out=tfplan')} | base64 -d)`,
  `eval "$(terraform output -raw env; echo)"`,
  `eval "$(ssh-agent -s; echo)"`,
  `eval "$(echo export A=1; echo export B=terraform)"; terraform plan`,
  `msg="$(echo 'Ran terraform plan.'; echo 'Next: destroy nothing')"; bash notify.sh "$msg"`,
  `x=$(echo "$LIST" | tr ' ' ','); bash deploy.sh "$x"`,
  `echo "$(( $(echo 1 | cat) + 2 ))"; bash x.sh`,
  // A message or a document on a line that also names a shell.
  `git commit -m "$(cat <<'EOF'\n${RUN} is denied; echo is not\nEOF\n)" && bash scripts/check.sh`,
  `git commit -m "$(printf 'docs: x\\n\\n${RUN} is denied')" && bash scripts/check.sh`,
  `body=$(cat <<'EOF'\n${RUN}\necho x\nEOF\n)\ngh pr create --body "$body"; bash x.sh`,
  // Quoted and member words with nothing of note after them.
  `terraform show 'it''s'`,
  'terraform apply $x.Path',
  'terraform apply "$dir"-tfplan',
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

DENIED_POWERSHELL.forEach(command => judged('PowerShell', command, true))

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}
