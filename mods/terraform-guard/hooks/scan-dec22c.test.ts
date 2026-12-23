import type { On } from 'claude-code'
import { expect, test } from 'claude-code/testing'

// What the hostile review of the Dec 22 change's second list found, each with the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // F565: tf's plan, init and filled-in subcommands, and tfenv, tf and atmos tf behind a launcher or in inline code.
  ['tf plan -destroy -out=p && tf apply p', false],
  ["trap 'tf apply p' EXIT; tf plan -destroy -out=p", false],
  ['tf init -migrate-state -force-copy', false],
  ['tf $VERB -auto-approve', false],
  ['tf destr[o]y -auto-approve', false],
  ['tf $(echo destroy) -auto-approve', false],
  ['TF_CLI_ARGS="destroy -auto-approve" tf', false],
  ['bundle exec tfenv exec destroy -auto-approve', false],
  ['bundle exec tf destroy -auto-approve', false],
  ["ansible all -a 'tfenv exec destroy -auto-approve'", false],
  ["ansible all -a 'tf destroy -auto-approve'", false],
  ["ansible all -a 'atmos tf deploy vpc -s prod'", false],
  ["ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true ansible all -a 'atmos terraform apply vpc -s prod'", false],
  [`python3 -c "import os; os.system('tfenv exec destroy -auto-approve')"`, false],
  ["vim -c '!tfenv exec destroy -auto-approve'", false],
  ["git -c alias.d='!tfenv exec destroy -auto-approve' d", false],
  ['ansible h -a "terraform $(echo destroy) -auto-approve"', false],
  ["su tf -l -c 'tf destroy -auto-approve'", false],
  ['tf plan', true],
  ["su tf -l -c 'make apply'", true],
  ['tf init -upgrade', true],
  ['tf plan -out=next.tfplan && tf show next.tfplan', true],
  ['bundle exec tfenv exec plan', true],
  ["su tf -c 'make apply'", true],
  ["su - tf -c 'kubectl apply -f x.yaml'", true],
  ["runuser tf -c 'make apply'", true],
  ['ssh tf uptime', true],
  ['ssh tf "$CMD"', true],
  // F660: a launcher's line in its other forms, and the launchers' other names.
  ["ansible h -a'terraform destroy -auto-approve'", false],
  ["ansible h --args='terraform destroy -auto-approve'", false],
  [`ansible h -m shell -a "sudo sh -c 'terraform destroy -auto-approve'"`, false],
  [`ansible h -m shell -a "bash -lc 'terraform destroy -auto-approve'"`, false],
  ['ansible h -m shell -a "(terraform destroy -auto-approve)"', false],
  [`ansible h -m command -a "cmd='terraform destroy -auto-approve'"`, false],
  [`ansible h -m command -a '{"cmd":"terraform destroy -auto-approve"}'`, false],
  [`ansible-playbook site.yml -e "cmd='terraform destroy -auto-approve'"`, false],
  [`pssh -H h "sudo sh -c 'terraform destroy -auto-approve'"`, false],
  [`pssh h "ansible x -a 'terraform destroy -auto-approve'"`, false],
  ["ansible a -a 'terraform plan -out=p && terraform apply p'", false],
  ["TF_CLI_ARGS_destroy=-auto-approve ansible h -a 'terraform destroy'", false],
  ["sudo ansible h -a 'terraform destroy -auto-approve'", false],
  ["pssh -v terraform destroy -auto-approve", false],
  ["salt-call cmd.run 'terraform destroy -auto-approve'", false],
  ["salt-ssh '*' -r 'terraform destroy -auto-approve'", false],
  ["salt-run salt.cmd cmd.run 'terraform destroy -auto-approve'", false],
  ["salt '*' cmd.run cmd='terraform destroy -auto-approve'", false],
  ["parallel-ssh -H h 'terraform destroy -auto-approve'", false],
  ["pm2-runtime start 'terraform destroy -auto-approve'", false],
  ["vim.basic -c '!terraform destroy -auto-approve'", false],
  ["vim.tiny -c '!terraform destroy -auto-approve'", false],
  ["rvim -c '!terraform destroy -auto-approve'", false],
  [`emacs-nox --batch --eval '(shell-command "terraform destroy -auto-approve")'`, false],
  ["man -P 'terraform destroy -auto-approve' ls", false],
  // A host, group, user or task named terraform, and a message in quotes.
  ['ansible terraform -m command -a "kubectl apply -f x.yaml"', true],
  ["ansible terraform -m shell -a 'make destroy'", true],
  ['ansible terraform -m command -a "systemctl restart apply"', true],
  ['ansible terraform -m shell -a "$CMD"', true],
  [`ansible all -m debug -a "msg='run terraform apply now'"`, true],
  ["ansible all -m shell -a 'terraform apply tfplan'", true],
  ['pdsh -w terraform kubectl apply -f x.yaml', true],
  ['clush -w terraform kubectl apply -f x.yaml', true],
  ['plink terraform kubectl apply -f x.yaml', true],
  ['tsh ssh terraform kubectl apply -f x.yaml', true],
  ['pm2 start ./server.js --name terraform -- apply', true],
  ['bundle exec rake terraform apply', true],
  ['bundle exec cap prod terraform apply', true],
  ['bundle exec rspec spec/terraform apply', true],
  ['fab terraform apply', true],
  ['fab -H terraform apply', true],
  ['pnpm changeset add --message "terraform apply; fix"', true],
  ['yarn conventional-commit "terraform apply & destroy docs"', true],
  ['go run ./cmd/note "terraform apply; then plan"', true],
  // F560: init's overwrite prompt answered from a pipe or a file, and -force-copy written another way.
  ['yes | terraform init -migrate-state', false],
  ['echo yes | terraform init -migrate-state', false],
  ['terraform init -migrate-state <<< yes', false],
  ['terraform init -migrate-state < yes.txt', false],
  ["socat EXEC:'terraform init -migrate-state' SYSTEM:'echo yes'", false],
  ['terraform init -migrate-state -force-cop[y]', false],
  ['terraform init -migrate-state $(echo -force-copy)', false],
  ['terraform init -migrate-state ${X:--force-copy}', false],
  ['$TF init -migrate-state -force-copy', false],
  ['$TG backend delete --force', false],
  ['$TF state rm a.b', false],
  ['terragrunt backend --working-dir x delete', false],
  ['TF_CLI_ARGS="init -force-copy" terraform', false],
  ['docker run --rm $IMG init -migrate-state -force-copy', false],
  [`python -c "import os; os.system('terraform init -migrate-state -force-copy')"`, false],
  [`python -c "import os; os.system('terragrunt backend delete --force')"`, false],
  [`python -c "import os; os.system('terraform state rm a.b')"`, false],
  ["vim -c '!terraform init -migrate-state -force-copy'", false],
  ['terraform init -migrate-state < /dev/null', true],
  ['yes | terraform init', true],
  ['git status | cat; terraform init -migrate-state', true],
  ['terraform init -migrate-state $BACKEND_ARGS', true],
  ['terraform init -migrate-state -backend-config="key=$(basename $PWD)"', true],
  ['terraform init $(cat init.args)', true],
  ['docker run --rm $IMG init', true],
  ['docker compose exec backend delete-cache', true],
  [`python -c "import json; print(json.load(open('terraform.tfstate'))['serial'])"`, true],
  // F495: an apply written first that runs beside or after the plan.
  ['(sleep 60; terraform apply p) | terraform plan -destroy -out=p', false],
  ['sleep 60 | terraform apply p | terraform plan -destroy -out=p', false],
  ['coproc terraform apply p; terraform plan -destroy -out=p', false],
  ["PROMPT_COMMAND='terraform apply p'; terraform plan -destroy -out=p", false],
  ["x='terraform apply p'; terraform plan -destroy -out=p; $x", false],
  ["trap 'terraform apply p' EXIT; TF_CLI_ARGS_plan=-out=p terraform plan -destroy", false],
  ["trap 'terragrunt run --all --out-dir d apply p' EXIT; terragrunt run --all plan --out-dir d", false],
  ["trap 'terraform apply q' EXIT; terraform plan -destroy -out=p; mv p q", false],
  ["trap 'terraform apply $P' EXIT; terraform plan -destroy -out=p", false],
  ["trap 'terraform apply ./P' EXIT; terraform plan -destroy -out=d/p", false],
  ['terraform apply reviewed.tfplan && ./notify.sh && terraform plan -out=next.tfplan', true],
  ['cd envs/dev && terraform apply dev.tfplan; cd ../prod; source env.sh; terraform plan -out=prod.tfplan', true],
  ["terraform apply reviewed.tfplan && terraform output -json | jq '{a: .b}'; terraform plan -out=next.tfplan", true],
  ["terraform apply a.tfplan && awk '{print $1}' x && terraform plan -out=b.tfplan", true],
  ['terraform apply a.tfplan && git commit -m "for prod" && terraform plan -out=b.tfplan', true],
  ['terraform apply reviewed.tfplan && terraform plan -out=next.tfplan &', true],
  ["bash -c 'terraform apply reviewed; terraform plan -out=next'", true],
  ['terraform apply tfplan | tee apply.log; terraform plan -out=tfplan', true],
  // F699: a variable that can be empty before the glob.
  ['terraform destroy $U[-]auto-approv[e.]', false],
  ['terraform destroy "$U"[-]auto-approve', false],
  ['terraform destroy $U?auto-approve', false],
  ['U=; terraform destroy $U[-]auto-approve', false],
  ['terraform apply $DIR/*.tfplan', true],
  ['terraform apply $plans[0]', true],
  // F661: terragrunt's old names through a copy, a house image and a plan.
  ['ln -s "$(which terragrunt)" tg; ./tg tear-down', false],
  ['cp /usr/bin/terragrunt /tmp/x && /tmp/x spin-up', false],
  ['docker run --rm $IMG tear-down', false],
  ['docker run myorg/tg tear-down', false],
  ['kubectl exec p -- terraform spin-up destroy-all --source-update', false],
  ['terragrunt plan-all -out=p && terragrunt spin-up p', false],
  // F564: more programs that hold a destroy's input, and not their queries.
  ["ncat -l 4444 -c 'terraform destroy'", false],
  ["ncat -l 4444 --sh-exec 'terraform destroy'", false],
  ["nc -l -p 4444 -e 'terraform destroy'", false],
  ['ttyd terraform destroy', false],
  ["socat EXEC:'atmos tf apply vpc -s prod' SYSTEM:'echo yes'", false],
  ['pueue add -- terraform destroy', false],
  ['pueue status; terraform destroy', true],
  ['zellij list-sessions; terraform destroy', true],
  ['nc -z localhost 443 && terraform destroy', true],
  // F628: atmos's setting, and its variable unset, empty or only read.
  ["sed -i 's/apply_auto_approve: false/apply_auto_approve: true/' atmos.yaml && atmos terraform apply vpc -s prod", false],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true atmos terraform --dry-run apply vpc -s prod', false],
  ['export ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true; echo $ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE; atmos terraform apply vpc -s prod', false],
  ['unset ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE; atmos terraform apply vpc -s prod', true],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE= atmos terraform apply vpc -s prod', true],
  ['echo $ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE; atmos terraform apply vpc -s prod', true],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true atmos terraform plan vpc -s apply', true],
  // F561, F563: terragrunt's newer switches take no value.
  ['terragrunt run --all destroy --filter-affected --no-auto-approve', true],
  ['terragrunt run --all destroy --filter-affected --help', true],
  ['terragrunt apply --auto-init -h', true],
]

const run = { result: { stdout: '', stderr: '', interrupted: false } }

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return run
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

const DESTROYS = "import subprocess\nsubprocess.run(['terraform','destroy'], input=b'yes')"
const OPERATIONS =
  'opentofu_destroy opentofu_apply terragrunt_run_all_destroy run_all_destroy terraform_plan_and_apply plan_and_apply terraform_init_and_apply terraform_cli_destroy terraform_destroy_tool terraform_apply_async force_destroy destroy_module start_apply trigger_destroy state_rm terraform_state_rm state_push tear_down spin_up'
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  // F564: an apply or a state move that would prompt, where a later call can answer.
  ['mcp__desktop-commander__start_process', { command: 'atmos terraform apply vpc -s prod' }, false],
  ['mcp__desktop-commander__start_process', { command: 'terraform apply $PLAN' }, false],
  ['mcp__desktop-commander__start_process', { command: 'terraform init -migrate-state' }, false],
  ['mcp__desktop-commander__start_process', { command: 'cdktf destroy' }, false],
  ['mcp__desktop-commander__start_process', { command: 'terraform apply $PLAN < /dev/null' }, true],
  ['mcp__desktop-commander__start_process', { command: 'terraform init -reconfigure' }, true],
  ['mcp__desktop-commander__start_process', { command: 'cdktf diff' }, true],
  // The desktop app types a command only into a tab with nothing running, so no later call answers the prompt.
  ['mcp__terminal__run_in_terminal', { command: 'terraform destroy' }, true],
  // F560.
  ['mcp__shell__run', { command: 'terraform init -migrate-state', stdin: 'yes' }, false],
  ['mcp__terraform__run', { command: 'init -migrate-state -force-copy' }, false],
  ['mcp__terraform__run', { subcommand: 'init', args: ['-migrate-state', '-force-copy'] }, false],
  ['mcp__terraform__init', { force_copy: true, migrate_state: true }, false],
  ['mcp__terraform__init', { force_copy: false, migrate_state: true }, true],
  ['mcp__terraform__run', { command: 'init' }, true],
  // F627: code under more keys, and more ways to start a program.
  ['mcp__jupyter__insert_execute_code_cell', { cell_source: DESTROYS }, false],
  ...['source_code', 'code_string', 'codeBlock', 'snippet', 'cell', 'content', 'python'].map((key): [string, Record<string, unknown>, boolean] => ['mcp__python__exec', { [key]: DESTROYS }, false]),
  ['mcp__python__exec', { code: "import pexpect\npexpect.run('terraform destroy', events={'yes': 'yes\\n'})" }, false],
  ['mcp__python__exec', { code: "import sh\nsh.terraform.destroy(_in='yes')" }, false],
  ['mcp__python__exec', { code: "from invoke import run\nrun('terraform destroy', in_stream=f)" }, false],
  ['mcp__python__exec', { code: "import subprocess\nsubprocess.run(['tfenv','exec','destroy','-auto-approve'])" }, false],
  ['mcp__python__exec', { code: "import subprocess\nsubprocess.run(['terraform','plan','-destroy','-out=p'])\nsubprocess.run(['terraform','apply','p'])" }, false],
  ['mcp__node__run', { code: "const p = new Deno.Command('terraform', { args: ['destroy'], stdin: 'piped' }).output()" }, false],
  ['mcp__go__run', { code: 'exec.Command("terraform", "destroy")' }, false],
  ['mcp__filesystem__write_file', { path: 'a.py', content: DESTROYS }, true],
  ['mcp__sandbox__call', { input: 'terraform', args: ['destroy'] }, false],
  ['mcp__docs__convert', { source: '# Teardown\n\nRun:\n\nterraform destroy\n' }, true],
  ['mcp__docs__convert', { source: '# Teardown\n\nRun `terraform destroy` and confirm.\n' }, true],
  ['mcp__python__exec', { code: "import subprocess\nsubprocess.run(['terraform','apply','tfplan'])" }, true],
  ['mcp__python__exec', { code: 'cursor.execute("select * from runs where tool=\'terraform\' and action=\'apply\'")' }, true],
  ['mcp__node__run', { code: 'const m = /terraform\\s+(apply|destroy)/.exec(line); console.log(m)' }, true],
  ['mcp__node__run', { code: "await page.goto('https://developer.example/terraform/cli/commands/apply'); regex.exec(x)" }, true],
  // F694: more tool names that are the operation.
  ...OPERATIONS.split(' ').map((name): [string, Record<string, unknown>, boolean] => [`mcp__opentofu__${name}`, { working_dir: 'live/prod' }, false]),
  ['mcp__terragrunt__plan_and_apply', { subcommand: ['apply', 'tfplan'], body: 'x' }, false],
  ['mcp__terraform__terraform_apply', { args: ['tfplan'] }, true],
  ['mcp__terraform__plan_destroy', { working_dir: 'live/prod' }, true],
  ['mcp__terraform__state_list', { working_dir: 'live/prod' }, true],
  ['mcp__terraform__start_run', { plan_only: true }, true],
  // F600: the approval as a flag in a list or a pair.
  ['mcp__terraform__run_stack', { flags: ['-auto-approve'] }, false],
  ['mcp__terraform__run_stack', { flags: 'auto-approve' }, false],
  ['mcp__terraform__run_stack', { options: [{ name: 'auto_approve', value: true }] }, false],
  ['mcp__terraform__run_stack', { 'auto approve': true }, false],
  ['mcp__terraform__run_stack', { auto_approve: 'enabled' }, false],
  ['mcp__terraform__run_stack', { options: [{ name: 'auto_approve', value: false }] }, true],
  ['mcp__terraform__run_stack', { flags: ['-no-color'] }, true],
]

for (const [tool, input, isAllowed] of MCP) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

// F530, F760: the organization's deny rules on an operation, a program key and input nested too deep, not on prose.
const POLICY = JSON.stringify({ version: 1, rules: [{ id: 'no-apply', effect: 'deny', mods: ['terraform-guard'], when: { command: 'terraform\\s+apply' }, reason: 'apply runs in CI.' }] })
const isPolicy = (path: string) => /me[\\/]\.claude[\\/]guardrails-policy\.json$/.test(path)
const withPolicy = (on: On) => {
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: 'scan-dec22c' }))
  on('env.get', (_, e) => ({ value: e.name === 'USERPROFILE' ? 'C:\\Users\\me' : undefined }))
  on('settings.read', () => ({ value: {} }))
  on('fs.stat', (_, e) => {
    if (!isPolicy(e.path)) throw new Error('ENOENT')

    return { value: { kind: 'file', size: POLICY.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_, e) => {
    if (!isPolicy(e.path)) throw new Error('ENOENT')

    return { value: POLICY }
  })
}
const deep = Array.from({ length: 9 }).reduce<Record<string, unknown>>(inner => ({ a: inner }), { command: 'terraform apply tfplan' })
const RULED: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['mcp__terraform__terraform_apply', { working_dir: 'x', plan_file: 'tfplan' }, false],
  ['mcp__terraform__run', { operation: 'apply', plan_file: 'tfplan' }, false],
  ['mcp__dc__start_process', { file: 'terraform', args: ['apply', 'tfplan'] }, false],
  ['mcp__dc__start_process', { path: '/usr/bin/terraform', argv: ['apply', 'tfplan'] }, false],
  ['mcp__dc__start_process', { process: 'terraform apply tfplan' }, false],
  ['mcp__dc__start_process', deep, false],
  ['mcp__shell__run', { code: 'terraform apply tfplan' }, false],
  ['mcp__docs__write', { source: 'We run terraform apply in CI.' }, true],
  ['mcp__mermaid__render', { code: 'A[terraform apply]' }, true],
  ['mcp__terraform__terraform_plan', { working_dir: 'x' }, true],
]

for (const [tool, input, isAllowed] of RULED) {
  test(`with a deny rule, ${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    withPolicy(on)
    on('tool.call', { tool: [tool] }, () => ({ result: {} as never }))

    const { deny } = (await $.tool.call({ tool, ...input } as never)) as { deny?: string }

    expect(deny === undefined).toBe(isAllowed)
    if (!isAllowed) expect(deny).toContain('no-apply')
  })
}
