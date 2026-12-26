import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { evaluate } from './evaluate.ts'

test('a new origin written in an earlier call of the session does not switch off a deny rule scoped by repository', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-origin-'))
  try {
    for (const folder of ['home/.claude', 'repo/.git']) mkdirSync(join(dir, folder), { recursive: true })
    const home = join(dir, 'home')
    const origin = (url: string) => writeFileSync(join(dir, 'repo', '.git', 'config'), `[remote "origin"]\n\turl = ${url}\n`)
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules: [{ id: 'prod-repo', effect: 'deny', when: { command: '\\bsts\\b', repo: 'acme/prod' }, reason: 'no' }] }))
    const run = async (command: string, sessionId: string) =>
      (await evaluate({ tool: 'Bash', input: { command }, cwd: join(dir, 'repo'), env: { HOME: home, USERPROFILE: home }, sessionId }, { mods: ['aws-guard'] })).decision
    origin('https://github.com/acme/prod')
    assert.equal(await run('aws s3 ls', 'a'), 'allow')
    origin('https://github.com/acme/other')
    assert.equal(await run('aws sts get-caller-identity', 'a'), 'deny')
    // A session that never saw the other origin is judged by the one there is.
    assert.equal(await run('aws sts get-caller-identity', 'b'), 'allow')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("the user's own deny rules hold in the engine, and a long command is matched against them in linear time", async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const rules = [{ id: 'no-ssm', effect: 'deny', when: { command: '\\bssm send-command\\b', gitBranch: 'x', awsProfile: 'prod' }, reason: 'not here' }]
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules }))
    const call = (command: string) => evaluate({ tool: 'Bash', input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })

    assert.match((await call('cd x && aws ssm --profile prod send-command')).reason ?? '', /policy rule no-ssm/)
    assert.equal((await call('aws ssm list-commands')).decision, 'allow')

    for (const piece of ['"', "'", '\\', '\\"', '"\\', '" ', '-a ', '--a b ', 'a', ' ', '\n', ';', '"a b" ', '`', '^\n', "$'", "$'\\", 'AWS_', ' -a-', '{', '>', '1', '1>', '$(', '(', ')', '$(a)', '--a $(b)', '--a=', 'env ', 'env -a ', 'start ', 'start "', 'start /a ', 'HOME ', '-u ', '{a', '`a` ', '`a', '{$a', '{a=', '${a', '$a ', '$(a $(', 'a.exe ', '`$a.exe` ']) {
      const started = performance.now()
      await call(`aws ssm ${piece.repeat(Math.ceil(1_000_000 / piece.length))} send-command`)
      const took = performance.now() - started
      assert.ok(took < 5_000, `${JSON.stringify(piece)}: ${Math.round(took)} ms`)
    }
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('a deny rule holds for a program by its file name, in another case, or beside a variable that is not set', async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const rules = ['\\bterraform plan\\b', '^kubectl get', 'Get-Content', 'aws s3 ls (?!.*--summarize)'].map((command, i) => ({ id: `r${i}`, effect: 'deny', when: { command }, reason: 'no' }))
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules }))
    const call = async (tool: string, command: string) => (await evaluate({ tool, input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })).decision
    const denied = ['terraform.exe plan', 'terraform.EXE -no-color plan', 'C:/bin/terraform.exe plan', '"C:\\Program Files\\x\\terraform.exe" plan', '.\\bin\\terraform.cmd plan', 'cd x; TERRAFORM plan', '"terraform.exe" plan', 'terraform $NONE plan', 'terraform ${NONE} plan', 'terraform ${NONE:-plan}', 'kubectl.exe get pods', '/usr/local/bin/kubectl get pods', 'aws.exe s3 ls s3://a']
    const allowed = ['terraform.exe version', 'terraform $NONE version', 'echo $HOME', 'kubectl.exe version', 'ls terraform.exe', './plan.exe terraform', 'aws.exe s3 ls s3://a --summarize', 'git status']
    for (const tool of ['Bash', 'PowerShell']) {
      for (const command of denied) assert.equal(await call(tool, command), 'deny', `${tool}: ${command}`)
      for (const command of allowed) assert.equal(await call(tool, command), 'allow', `${tool}: ${command}`)
    }
    for (const command of ['get-content a.txt', 'GET-CONTENT a.txt']) assert.equal(await call('PowerShell', command), 'deny', command)
    assert.equal(await call('Bash', 'echo get-content'), 'allow')
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('a deny rule holds however the program file, its case or an empty expansion is written, and takes options as they are', async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const judge = async (rule: string, tool: string, command: string) => {
      writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules: [{ id: 'r', effect: 'deny', when: { command: rule }, reason: 'no' }] }))
      return (await evaluate({ tool, input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })).decision
    }
    const both = ['Bash', 'PowerShell']
    const plan = '\\bterraform plan\\b'
    const cases: [rule: string, tools: string[], decision: string, commands: string[]][] = [
      // The program's file: quotes in its extension, a redirection behind it, a quoted folder, other launchers.
      [plan, both, 'deny', ['terraform".exe" plan', 'terraform.e""xe plan', "terraform.e'x'e plan", 'terraform.ex\\e plan', '"C:/Program Files/x"/terraform.exe plan', '"C:\\Program Files\\x"\\terraform.exe plan', 'terraform.exe>out plan', 'terraform.exe<in plan', 'terraform.ps1 plan', 'terraform.com plan', 'bash -c "/usr/bin/terraform.exe plan -out ./x.exe"']],
      ['gcloud projects delete', both, 'deny', ['gcloud.ps1 projects delete x', 'gcloud.cmd projects delete x']],
      // What gives nothing.
      [plan, both, 'deny', ['terraform p$@lan', 'terraform $@ plan', 'terraform $* plan', 'terraform ${@} plan', 'terraform ${X[0]} plan', 'terraform p${X:0:1}lan', 'terraform ${!X} plan', 'terraform ${X//a/b} plan', 'terraform "$@" plan', 'terraform $(true) plan', 'terraform $() plan', 'terraform `true` plan', 'terraform p$(true)lan', 'terraform ${NONE:-${ALSO:-plan}}', 'terraform${IFS}plan', 'terraform $A $B plan', 'x $(terraform $NONE plan)', 'terraform.exe $NONE plan']],
      [plan, ['PowerShell'], 'deny', ['terraform ${env:NONE} plan', 'terraform $script:x plan', 'terraform $($null) plan', 'terraform @x plan', 'terraform @() plan']],
      [plan, both, 'allow', ['terraform $(true) version', 'terraform version $@', 'echo ${X//a/b}', 'npm install @scope/x', 'git show $(git rev-parse HEAD)']],
      // The program behind what starts it, in any case.
      [plan, both, 'deny', ['sudo TERRAFORM plan', 'time TERRAFORM plan', 'X=1 TERRAFORM plan', 'nohup Terraform plan', 'bash -c "TERRAFORM plan"', 'if true; then TERRAFORM plan; fi', '{ TERRAFORM plan; }', '! TERRAFORM plan']],
      ['Remove-Item', ['Bash', 'Monitor', 'PowerShell'], 'deny', ['pwsh -c "remove-item a.txt"', 'powershell -NoProfile -Command "REMOVE-ITEM a.txt"']],
      ['Remove-Item .*-Recurse', ['PowerShell'], 'deny', ['remove-item a -recurse', 'ls | % {remove-item $_ -RECURSE}', '$x = remove-item a -recurse']],
      ['Remove-Item', both, 'allow', ['echo remove-item', 'git checkout -b remove-items']],
      // Options are told apart by their case.
      ['git branch -D', both, 'deny', ['git branch -D merged', 'GIT branch -D merged']],
      ['git branch -D', both, 'allow', ['git branch -d merged', 'git branch -d add-feature']],
      ['curl .*-k\\b', both, 'allow', ['curl -K cfg.txt https://x.test']],
      // A variable that ends the call stands for a word.
      ['terraform apply$', both, 'allow', ['terraform apply $PLAN', 'terraform apply "$PLAN_FILE"', 'terraform apply $PLAN; ls', 'terraform apply plan.out']],
      ['terraform apply$', both, 'deny', ['terraform apply', 'terraform $NONE apply']],
      ['rm -rf /( |$)', both, 'deny', ['rm -rf $BUILD_DIR/']],
    ]
    const wrong: string[] = []
    for (const [rule, tools, decision, commands] of cases) {
      for (const tool of tools) for (const command of commands) if ((await judge(rule, tool, command)) !== decision) wrong.push(`${rule} | ${tool} | ${command} | not ${decision}`)
    }
    assert.deepEqual(wrong, [])
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('the level kubectl takes after -v does not hide the command behind it', async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const rules = ['kubectl delete', 'tool run'].map((command, i) => ({ id: `r${i}`, effect: 'deny', when: { command }, reason: 'no' }))
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules }))
    const call = async (command: string) => (await evaluate({ tool: 'Bash', input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })).decision
    for (const command of ['kubectl -v 9 delete pod x', 'kubectl "-v" "9" delete pod x', 'kubectl -v=9 delete pod x', 'kubectl -v 9 -n prod delete pod x', 'kubectl -v delete pod x', 'tool -v run 9']) assert.equal(await call(command), 'deny', command)
    for (const command of ['kubectl -v 9 get pods', 'kubectl -v 9 get delete']) assert.equal(await call(command), 'allow', command)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})
