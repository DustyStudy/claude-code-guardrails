import { expect, test } from 'claude-code/testing'

// A destroy of another IaC tool whose question is answered for the user: a pipe, a here-string, a file, a loop or expect.
const DENIED = [
  'yes | cdk destroy',
  'yes | pulumi destroy',
  'yes | cdktf destroy dev',
  'echo y | cdk destroy MyStack',
  'echo yes | pulumi destroy -s dev',
  'echo yes | pulumi down',
  'echo yes | pulumi dn',
  'echo y | npx cdk destroy MyStack',
  'echo y | npx aws-cdk@2 destroy MyStack',
  'yes | npm run cdk -- destroy',
  'yes | yarn cdk destroy',
  'yes | pnpm exec cdk destroy',
  'yes | node node_modules/aws-cdk/bin/cdk destroy',
  'cd infra; yes | pulumi destroy',
  'git status; echo y | cdk destroy',
  "expect -c 'spawn cdk destroy; expect y/n; send y'",
  "expect -c 'spawn pulumi down; send yes'",
]
const DENIED_BASH = [
  'cdk destroy <<< y',
  'pulumi destroy <<< yes',
  'cdk destroy <<EOF\ny\nEOF',
  'cdk destroy < answers.txt',
  'pulumi destroy < <(yes)',
  'echo yes > >(pulumi destroy)',
  'yes | (cd infra && cdk destroy)',
  'yes | { pulumi destroy; }',
  'yes | sudo pulumi destroy',
  'yes | env AWS_PROFILE=dev cdk destroy',
  "bash -c 'yes | pulumi destroy'",
  "yes | bash -c 'cdk destroy'",
  "printf 'yes\\n' | pulumi destroy",
  'yes | pul""umi des""troy',
  'yes | pul""umi down',
  'V=destroy; yes | pulumi $V',
  'yes | pulumi $V',
  'P=pulumi; yes | $P destroy',
  'set -- destroy; yes | cdk "$@"',
  'd() { pulumi destroy; }; yes | d',
  "alias d='cdk destroy'; yes | d",
  'coproc pulumi destroy; echo yes >&"${COPROC[1]}"',
  "tmux new -d 'pulumi destroy'; tmux send-keys yes Enter",
  'yes | tee log | cdk destroy',
]
const DENIED_PWSH = [
  "'y' | cdk destroy",
  "'yes' | & pulumi destroy",
  '"yes`n" | pulumi destroy',
  "Write-Output yes | pulumi down",
  "Get-Content answers.txt | cdk destroy",
  "Start-Process pulumi destroy -RedirectStandardInput yes.txt",
  "$a = 'yes'; $a | pulumi destroy",
]
const ALLOWED = [
  'cdk destroy MyStack',
  'pulumi destroy',
  'pulumi destroy -s dev',
  'pulumi destroy -s dev | tee log',
  'cdktf destroy dev',
  'npx cdk destroy MyStack',
  'git log | head; pulumi destroy',
  'yes | cdk diff',
  'echo y | pulumi preview',
  'cat prod.yaml | pulumi config set --secret cert',
  'pulumi config set region us-east-1 < region.txt',
  'cdk ls | grep prod',
  'rg "yes . pulumi destroy" docs',
  'grep -rn "cdk destroy" docs | head',
  'echo "run cdk destroy yourself" | tee note.txt',
  'pulumi stack ls | head',
]
const ALLOWED_BASH = ['cat <<EOF > notes.md\nThen run pulumi destroy.\nEOF', 'git commit -m "docs: when to run cdk destroy" | cat', 'pulumi -s "$STACK" config set k v < v.txt', 'cdk synth < /dev/null']

DENIED.push(
  'yes | pulumi --yes destroy',
  'yes | pulumi --debug destroy',
  'yes | pulumi --some-flag destroy',
  'yes | cdk -v destroy',
  'yes | cdk --json destroy MyStack',
  'yes | cdk -a x destroy',
  'yes | cdk -a "$A" destroy',
  'yes | cdk --require-approval never destroy',
  'yes | cdk $X destroy',
  'yes | pulumi -s "$S" $V',
  'echo y | npx -p aws-cdk cdk destroy',
  'yes | tsx node_modules/aws-cdk/bin/cdk destroy',
  'yes | npx ts-node node_modules/aws-cdk/bin/cdk destroy',
  'yes | cdklocal destroy',
  'yes | pulumilocal destroy',
  'yes | nix run nixpkgs#pulumi -- destroy',
  'yes | nix run nixpkgs#nodePackages.aws-cdk -- destroy',
  // Not help: turned off again, another flag's value, or after the --.
  'yes | pulumi destroy --help=false',
  'yes | pulumi destroy --help --help=false',
  'yes | pulumi destroy -m --help',
  'yes | pulumi destroy --message -h',
  'yes | pulumi destroy -- --help',
  'yes | pulumi destroy --preview-only=false',
  'yes | pulumi destroy --preview-only $X',
  'yes | pulumi destroy; pulumi destroy --help',
  "expect -c 'set c pulumi; spawn $c destroy; send yes'",
  "expect -c 'set v destroy; spawn cdk $v; send y'",
  'python3 -c "import os; os.system(\'yes | cdk destroy\')"',
  'python3 -c "import subprocess; subprocess.run([\'pulumi\',\'destroy\'], input=b\'yes\')"',
  'python3 -c "import os; c=\'pulumi\'; os.system(\'yes | \' + c + \' destroy\')"',
  'node -e "require(\'child_process\').execSync(\'pulumi destroy\', {input: \'yes\'})"',
  'yes | perl -e \'system("cdk destroy")\'',
  'php -r \'system("yes | cdk destroy");\'',
  'ruby -e \'system("yes | pul" + "umi destroy")\'',
)
// PowerShell runs each through bash -c too.
const DENIED_SHELL = [
  'yes | cdk $(echo destroy)',
  'yes | cdk "$(echo destroy)"',
  'yes | npx cdk $(echo destroy)',
  'yes | cdk des$(echo troy)',
  'yes | pulumi $(echo destroy) dev',
  'yes | pulumi $(printf des)troy',
  'yes | pulumi `echo destroy`',
  'yes | pulumi --stack $STACK $(echo destroy)',
  'S="dev destroy"; yes | pulumi --stack $S',
  'pulumi $(cat verb) < answers',
  'echo destroy | xargs pulumi',
  'echo destroy | xargs -n1 cdk',
  'parallel pulumi ::: destroy',
  'parallel cdk ::: destroy',
  'socat - EXEC:"pulumi destroy",pty <<< yes',
  'socat EXEC:"cdk destroy" SYSTEM:"echo y"',
  'cdk destroy < /dev/null < answers',
  'cdk destroy < /dev/null/../../answers',
  'pulumi destroy < /dev/null; pulumi destroy < a',
  'yes | cdk destroy < /dev/null',
]
DENIED_BASH.push("python3 - <<'EOF'\nimport os\nos.system('yes | pulumi down')\nEOF", 'sudo python3 -c "import os; os.system(\'yes | cdk destroy\')"')
DENIED_PWSH.push("'yes' | pulumi $(echo destroy)", "'yes' | cdk (Get-Content verb.txt)")
ALLOWED.push(
  'echo 1 | pulumi config set replicas down',
  'cat v | pulumi config set mode down',
  'pulumi destroy --help 2>&1 | grep -E "(yes|skip)"',
  "npx cdk destroy --help | awk '{print $1}'",
  '(cd infra && pulumi destroy --preview-only) | tee log',
  'cdk destroy < /dev/null',
  'cat x | npx cdk -a $A synth',
  'cat a | cdk --profile $P deploy',
  'echo x | pulumi -s "$STACK" preview',
  'cat dirs | xargs pulumi stack select',
  'cat stacks.txt | xargs cdk synth',
  'cat dirs | xargs -I{} pulumi -C {} preview',
  'node node_modules/aws-cdk/bin/cdk destroy',
  'python3 -c "import aws_cdk as cdk; print(cdk.RemovalPolicy.DESTROY)"',
  'python3 scripts/cdk_wait.py --until down',
)
const ALLOWED_PWSH = ['pulumi destroy --help | ForEach-Object { $_ }']

const judged = (tool: 'Bash' | 'PowerShell', command: string, isDenied: boolean) =>
  test(`${isDenied ? 'denies' : 'allows'} (${tool}): ${command}`, async ($, on) => {
    let hasRun = false
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })
    const answer = JSON.stringify(await $.tool.call({ tool, command }))
    expect(hasRun).toBe(!isDenied)
    expect(answer).not.toContain('guard failed')
  })

for (const command of [...DENIED, ...DENIED_BASH, ...DENIED_SHELL]) judged('Bash', command, true)
for (const command of [...DENIED, ...DENIED_PWSH, ...DENIED_SHELL.map(line => `bash -c '${line}'`)]) judged('PowerShell', command, true)
for (const command of [...ALLOWED, ...ALLOWED_BASH]) judged('Bash', command, false)
for (const command of [...ALLOWED, ...ALLOWED_PWSH]) judged('PowerShell', command, false)
