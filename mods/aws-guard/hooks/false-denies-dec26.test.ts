import { expect, test } from 'claude-code/testing'

// Dec 26: everyday commands the guard denied because a second reading took a sed address or a filter's pattern for part of a command line,
// and the calls each loosening must not let through.
const DENIED: readonly string[] = [
  // sed: an e command, a script the shell fills in, and a $ that is not surely quoted.
  `sed '1e aws iam delete-role --role-name x' f`,
  `sed '$e aws iam delete-role --role-name x' f`,
  `sed -n '$p;$e aws iam delete-role --role-name x' f`,
  `sed 's/x/aws iam delete-role --role-name x/e' f`,
  `sed -n '5,$p' f; aws iam delete-role --role-name x`,
  `sed -n '5,$p' f; aws --profile $P s3 ls`,
  // One word with a wildcard beside a remote call: a line or a list with the call in it is still read.
  `echo Win32_Process '/usr/bin/aws iam delete-role --role-name x'`,
  `echo Win32_Process '/usr/bin/aw* iam delete-role --role-name x'`,
  `echo Win32_Process 'aw* iam delete-role --role-name x'`,
  `echo Win32_Process '/usr/bin/aw*'`,
  `Invoke-CimMethod Win32_Process Create -Arguments @{CommandLine='aws iam delete-role --role-name x'}`,
  `aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=["aw*","iam","delete-role"]'`,
  `aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=["*ws*","iam","delete-role"]'`,
  `aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=["[a]ws","iam","delete-role"]'`,
  `aws ssm send-command --document-name AWS-RunShellScript --parameters '{"commands":["aw* iam delete-role"]}'`,
  `grep 'send-command|/usr/bin/aw* iam delete-role' f`,
  'aws iam delete-role --role-name x',
  'aws $(echo iam) delete-role',
  // The quoted word is joined to a path, or stands for aws in the folder of the job.
  `aws ssm send-command --document-name AWS-RunShellScript --targets Key=tag:a,Values=b --parameters commands=/usr/bin/'*ws'\\ iam\\ delete-role\\ --role-name\\ x`,
  `grep 'b*n' f; aws ssm send-command --document-name AWS-RunShellScript --parameters commands=/usr/'b*n'/aws\\ iam\\ delete-role`,
  `cd /usr/bin; echo '*ws' iam delete-role --role-name x | at now`,
  `echo Win32_Process -like '*ws' iam delete-role`,
  `schtasks /create /tn x /sc once /st 00:00 /tr ('wsl /usr/bin/' + '*ws' + ' iam' + ' delete-role --role-name x')`,
  // sed that writes a script, or whose lines a shell runs.
  `echo x | sed '$s/x/aws iam delete-role --role-name x/w s.sh'; sh s.sh`,
  `sed -i '$a aws iam delete-role --role-name x' run.sh; ./run.sh`,
  `sed -n '$p' cmds | sh`,
  `sed -n '$p' cmds | sudo /bin/bash`,
  `$(sed -n '$p' cmds)`,
  `Import-Alias a.txt; sed '$d'`,
  `Import-Alias a.txt; sed '$c'`,
  `. ./a.ps1; sed '$d'`,
]

// Of those, the ones Bash only prints or searches for: no shell reads the text again.
const TEXT_IN_BASH: ReadonlySet<string> = new Set([
  `echo Win32_Process '/usr/bin/aws iam delete-role --role-name x'`,
  `echo Win32_Process '/usr/bin/aw* iam delete-role --role-name x'`,
  `echo Win32_Process 'aw* iam delete-role --role-name x'`,
  `echo Win32_Process '/usr/bin/aw*'`,
  `grep 'send-command|/usr/bin/aw* iam delete-role' f`,
  `echo Win32_Process -like '*ws' iam delete-role`,
])

const DENIED_BASH: readonly string[] = [
  // A quote inside a heredoc whose << is split over two lines pairs with nothing.
  "p=$(cat ops); cat <\\\n<E\n'\nE\naws --profile '; sed -n '$p' ' s3 ls'",
  // A wildcard that can be aws.exe.
  "cd /usr/bin; printf '%.0s%s %s %s' -name '*ws.exe' iam delete-role --role-name x | at now",
  `sed "$S" f`,
  'sed "1,${n}e aws iam delete-role" f',
  'sed $S f',
  'sed -n 1,$n f',
  'sed -n 1,${n}p f',
  `sed -n '1,'$n f`,
  // bash closes the quote at \\', so $X is not quoted.
  `echo \\$'a\\'; aws --profile $X s3 ls`,
  `echo $$'a\\'; aws --profile $X s3 ls`,
  `echo \\$'a\\'; aws --profile ' ; sed -n '$p' ' s3 ls`,
  `aws --profile ' sed '$p' ' s3 ls`,
  `aws --profile '; sed -n '$p' ' s3 ls`,
  `echo it\\'s; aws --profile '; sed -n '$p' ' s3 ls`,
  `cat <<E\nit's\nE\naws --profile '; sed -n '$p' ' s3 ls`,
  // Read again by a shell that fills the $ in.
  `ssh host { sed '$p' f \\; }`,
  `parallel { sed '$p' {} \\; } ::: f`,
  `sh <(sed '$d' cmds)`,
  `x=$(sed -n '$p' cmds); $x`,
  `x=$(sed -n '$p' cmds); bash -c "$x"`,
  `crontab -l | { cat; echo '0 0 * * *' /usr/bin/'*ws' iam delete-role --role-name x; } | crontab -`,
  `eval sed '$p' f`,
  `ssh host sed '$p' f`,
  `ssh host \\; sed '$p' f`,
  `p='1e aws iam delete-role --role-name x'; bash -c "sed '$p' f"`,
  `p='1e aws iam delete-role --role-name x'; X="sed '$p' f"; eval "$X"`,
  `bash <<E\nsed '$p' f\nE`,
  `a=(\nsed '$p' f); eval "\${a[@]}"`,
  `sed() { eval "$2"; }; sed -n '$p'`,
]

const ALLOWED: readonly string[] = [
  `sed -n '/^x/,$p' f.md`,
  `sed -n '30,$p' f.md`,
  `sed '$d' f.md`,
  `cat -n docs/limits.md | sed -n '30,$p'`,
  `cd /c/repos/app; sed -n '/^## Failure handling/,$p' docs/limits.md; git diff --stat`,
  `head -40 a.md\nsed -n '/## Later run: AWS GovCloud gaps closed/,$p' "$f" | head -c 16000`,
  `sed -n '5p;$p' f.md`,
  `sed -i '$d' f.md`,
  `grep -rn 'create-document' --include='*.ts' src`,
  `grep -n 'create-document\\|MOST\\b.*slice' a.ts`,
  `git grep -n 'create-document\\|MOST\\b.*slice' a.ts`,
  `Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*x*' }`,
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
      expect(hasRun ? 'it ran' : answer).toContain('aws-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? 'it ran' : answer).toBe('it ran')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, tool !== 'Bash' || !TEXT_IN_BASH.has(command)))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_BASH.forEach(command => judged('Bash', command, true))

// Quotes PowerShell pairs otherwise: a curly one, a comment of several lines, and the rest of a line after --%.
for (const command of [
  "echo 'x’; aws --profile '; sed -n '$p' ' s3 ls'",
  "<#\n'\n#>; aws --profile '; sed -n '$p' ' s3 ls'",
  "cmd --% a'\naws --profile '; sed -n '$p' ' s3 ls'",
]) {
  judged('PowerShell', command, true)
}
