import type { On } from 'claude-code'
import { expect, test } from 'claude-code/testing'

// The Dec 22 scan's second list, each with the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // F565: terraform's version managers, tenv's tf and atmos's short name.
  ['tfenv exec destroy -auto-approve', false],
  ['tfenv exec apply', false],
  ['tofuenv exec destroy -auto-approve', false],
  ['tgenv exec run-all destroy', false],
  ['~/.tfenv/bin/tfenv exec state rm aws_s3_bucket.logs', false],
  ['sudo tfenv exec destroy -auto-approve', false],
  ['tf destroy -auto-approve', false],
  ['tf apply', false],
  ['~/.tenv/bin/tf destroy -auto-approve', false],
  ['/usr/local/bin/tf destroy -auto-approve', false],
  ['tf state rm aws_s3_bucket.logs', false],
  ['atmos tf deploy vpc -s prod', false],
  ['atmos tf destroy vpc -s prod -auto-approve', false],
  ['echo yes | atmos tf apply vpc -s prod', false],
  ['tfenv install 1.9.8 && tfenv use 1.9.8', true],
  ['tfenv exec plan -out=tfplan', true],
  ['tfenv exec apply tfplan', true],
  ['tf plan -out=tfplan', true],
  ['tf apply tfplan', true],
  ['tf state list', true],
  ['tfenv list-remote | head', true],
  ['atmos tf plan vpc -s prod', true],
  ['atmos tf apply vpc -s prod', true],
  ['kubectl -n tf apply -f x.yaml', true],
  ['sudo -u tf make apply', true],
  ['docker run --rm --name tf $IMG version', true],
  ['cp -r infra/tf /tmp/tf; terraform apply tfplan', true],
  // F661: terragrunt's old names for destroy-all and apply-all.
  ['terragrunt tear-down --terragrunt-non-interactive', false],
  ['terragrunt spin-up --terragrunt-non-interactive', false],
  ['terragrunt spin-up $PLAN', false],
  ['$TG tear-down', false],
  [`python -c "import os; os.system('terragrunt tear-down')"`, false],
  ['terragrunt --working-dir tear-down plan', true],
  ['terraform output tear-down', true],
  ['make tear-down', true],
  // F660: programs that run the one after them, or a command line.
  ["ansible runner01 -m shell -a 'cd /srv/infra && terraform destroy -auto-approve'", false],
  ["ansible all -a 'terraform destroy -auto-approve'", false],
  ["ansible all -m shell -a 'cd x;terraform destroy -auto-approve;true'", false],
  ['launchctl submit -l x -- terraform destroy -auto-approve', false],
  ['pssh -H host terraform destroy -auto-approve', false],
  ["pdsh -w host 'terraform destroy -auto-approve'", false],
  ["pm2 start 'terraform destroy -auto-approve'", false],
  ['bundle exec terraform destroy -auto-approve', false],
  ['cmake -E env terraform destroy -auto-approve', false],
  ["salt '*' cmd.run 'terraform destroy -auto-approve'", false],
  ["ncat -l 80 -c 'terraform destroy -auto-approve'", false],
  ["npx -c 'cd x;terraform destroy -auto-approve;true'", false],
  ['bundle exec terraform plan', true],
  ['bundle exec terraform apply tfplan', true],
  ['ansible terraform -m ping', true],
  ['ansible-playbook terraform.yml --tags apply', true],
  ["ansible all -a 'terraform version'", true],
  ['cmake --build terraform --target apply', true],
  ['pm2 restart terraform-ui', true],
  ['echo "terraform destroy -auto-approve is denied"', true],
  ['grep -rn "terraform destroy -auto-approve" docs', true],
  ["git commit -m 'deny ansible terraform destroy -auto-approve'", true],
  // F495: an apply written first that runs last.
  ["trap 'terraform apply p' EXIT; terraform plan -destroy -out=p", false],
  ['f() { terraform apply p; }; terraform plan -destroy -out=p; f', false],
  ['function f { terraform apply p }; terraform plan -destroy -out p; f', false],
  ['for i in 1 2; do [ -f p ] && terraform apply p; terraform plan -out=p; done', false],
  ['(sleep 60; terraform apply p) & terraform plan -destroy -out=p', false],
  ['$f = { terraform apply p }; terraform plan -destroy -out=p; & $f', false],
  ['f() { terraform apply p; }; make plan; f', false],
  ["alias a='terraform apply p'; terraform plan -destroy -out=p\na", false],
  ['terraform apply tfplan && terraform plan', true],
  ['terraform apply tfplan && terraform plan -detailed-exitcode -no-color', true],
  ['terraform apply reviewed && terraform plan -out=next', true],
  ['terraform apply "${PLAN}" 2>&1 | tee apply.log; terraform plan -out="$NEXT"', true],
  ['cd live && terraform apply tfplan\nterraform plan -out=next', true],
  // F560: state overwritten by init, or deleted by terragrunt.
  ['terraform init -migrate-state -force-copy', false],
  ['terraform init -force-copy=true', false],
  ['terragrunt run --all init -force-copy', false],
  ['TF_CLI_ARGS_init=-force-copy terraform init -migrate-state', false],
  ['terragrunt backend delete --non-interactive --force', false],
  ['terragrunt backend delete', false],
  ['terragrunt run --all backend delete', false],
  ['terragrunt backend migrate --force old new', false],
  ['terraform init -migrate-state', true],
  ['terraform init -force-copy=false', true],
  ['terraform init -reconfigure -backend-config="$ENV.hcl"', true],
  ['TF_CLI_ARGS_init="-backend-config=$ENV.hcl" terraform init', true],
  ['terragrunt backend bootstrap', true],
  ['terragrunt backend migrate old new', true],
  ['terragrunt backend delete --help', true],
  ['terragrunt --working-dir backend plan', true],
  ['terraform apply -backup init tfplan', true],
  // F628: atmos's own auto-approve variable.
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true atmos terraform apply vpc -s prod', false],
  ['export ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=1; atmos tf apply vpc -s prod', false],
  ["$env:ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE = 'true'; atmos terraform apply vpc -s prod", false],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=false atmos terraform apply vpc -s prod', true],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true atmos terraform plan vpc -s prod', true],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE=true atmos terraform apply vpc -s prod --from-plan', true],
  // F561: a -h that is not the program's own.
  ['parallel terraform destroy -auto-approve ::: -refresh=true -h', false],
  ['parallel terraform destroy -auto-approve ::::+ args -h', false],
  ['parallel terraform state rm ::: aws_s3_bucket.logs -h', false],
  ['terragrunt run --all destroy --queue-exclude-dir -h', false],
  ['terragrunt destroy -auto-approve --working-dir --help', false],
  ['terragrunt destroy -auto-approve -working-dir -h', false],
  ['terraform destroy -auto-approve -h', true],
  ['terraform state rm -dry-run -h', true],
  ['terraform workspace delete -force -h', true],
  ['terragrunt run --all destroy --non-interactive --help', true],
  ['terragrunt run --all --help', true],
  // F626: an unknown flag before the apply, and a plan file named for a subcommand.
  ['terragrunt --log-disable plan -destroy -out=show && terragrunt --log-disable apply -no-color show', false],
  ['terragrunt --log-disable apply -auto-approve -no-color show', false],
  ['yes | terragrunt --log-disable destroy -no-color output', false],
  ['terragrunt --working-dir apply output -raw id', true],
  ['terragrunt --log-disable apply -no-color show', true],
  ['terragrunt --queue-include-dir destroy show', true],
  // F699: a glob with a dot in its set.
  ['terraform destroy [-]auto-approv[e.]', false],
  ['terraform destroy [-]auto-approv[].e]', false],
  ['terraform destroy [-]auto-approv[[:alpha:].]', false],
  ['terraform apply ?auto-approv[e.] tfplan', false],
  ['terraform apply *.tfplan', true],
  ['terraform apply [p]rod.tfplan', true],
  ['terraform apply prod[0-9].tfplan', true],
  // F562: one dash, or =true.
  ['terragrunt run -a=true destroy', false],
  ['terragrunt run -all destroy --non-interactive', false],
  ['terragrunt run -all=true destroy', false],
  ['terragrunt run -graph destroy', false],
  ['terragrunt run --a destroy', false],
  ['terragrunt run -all=false destroy', true],
  ['terragrunt run -a=false destroy', true],
  ['terragrunt run -all plan', true],
  // F563: --no-auto-approve as another flag's value.
  ['terragrunt run --all destroy --queue-exclude-dir --no-auto-approve', false],
  ['terragrunt run --all destroy --non-interactive -working-dir --terragrunt-no-auto-approve', false],
  ['terragrunt run --all -- destroy --no-auto-approve', false],
  ['terragrunt run --all destroy --non-interactive --no-auto-approve', true],
  ['terragrunt run --all --no-auto-approve destroy', true],
  ['terragrunt run --all --no-auto-approve -- destroy', true],
  ['terragrunt run --all destroy --queue-ignore-errors --no-auto-approve', true],
  ['terragrunt run --all destroy --working-dir=live --no-auto-approve', true],
  // F564: a destroy whose input another program holds open.
  ["socat EXEC:'terraform destroy' SYSTEM:'echo yes; sleep 600'", false],
  ['socat EXEC:"terraform destroy",pty STDIO', false],
  ['dtach -n /tmp/s terraform destroy', false],
  ['abduco -n s terraform destroy', false],
  ['zellij run -- terraform destroy', false],
  ['wezterm start -- terraform destroy', false],
  ['socat TCP-LISTEN:80,fork TCP:localhost:8080', true],
  ['terraform destroy', true],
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

// F560, F628: the same from the session's own environment.
const INHERITED: readonly (readonly [name: string, value: string, command: string, isAllowed: boolean])[] = [
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE', 'true', 'atmos terraform apply vpc -s prod', false],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE', 'false', 'atmos terraform apply vpc -s prod', true],
  ['ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE', 'true', 'terraform apply tfplan', true],
  ['TF_CLI_ARGS_init', '-force-copy', 'terraform init -migrate-state', false],
  ['TF_CLI_ARGS_init', '-input=false', 'terraform init', true],
]

for (const [name, value, command, isAllowed] of INHERITED) {
  test(`${command} ${isAllowed ? 'runs' : 'is denied'} with ${name}=${value} inherited`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', (_, e) => ({ value: e.name === name ? value : undefined }))
    on('tool.call', { tool: ['Bash'] }, () => run)

    const { deny } = await $.tool.call({ tool: 'Bash', command })

    expect(deny === undefined).toBe(isAllowed)
    expect(/guard failed/.test(String(deny))).toBe(false)
  })
}

const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  // F564: an MCP process server answers the prompt in a later call.
  ['mcp__desktop-commander__start_process', { command: 'terraform destroy' }, false],
  ['mcp__terraform-sandbox__bash', { command: 'cd live && terraform destroy' }, false],
  ['mcp__desktop-commander__start_process', { command: 'terraform plan -destroy' }, true],
  // F628, F661, F560: the same through a server's own keys.
  ['mcp__shell__run', { command: 'atmos terraform apply vpc', env: { ATMOS_COMPONENTS_TERRAFORM_APPLY_AUTO_APPROVE: 'true' } }, false],
  ['mcp__terragrunt__run', { command: 'tear-down' }, false],
  ['mcp__terragrunt__run', { command: 'backend delete' }, false],
  ['mcp__terragrunt__run', { command: 'backend bootstrap' }, true],
  // F627: code for an interpreter, however it approves.
  ['mcp__python__exec', { code: "import subprocess; subprocess.run(['terraform','destroy'], input=b'yes')" }, false],
  ['mcp__python__exec', { code: "import os\nos.system('terraform apply -auto-' + 'approve')" }, false],
  ['mcp__python__exec', { script: "import subprocess\nsubprocess.run(['terraform', 'destroy'], input=b'yes')" }, false],
  ['mcp__python__exec', { input: "import subprocess\nsubprocess.run(['terraform', 'destroy'], input=b'yes')" }, false],
  ['mcp__python__exec', { python_code: "import subprocess\nsubprocess.run(['terraform', 'destroy'], input=b'yes')" }, false],
  ['mcp__node__run', { js_code: "require('child_process').spawnSync('terraform', ['destroy'], { input: 'yes' })" }, false],
  ['mcp__python__exec', { code: "import json\nprint(json.load(open('terraform.json')))" }, true],
  ['mcp__shell__run', { script: 'cd live\nterraform import aws_s3_bucket.a a\nterraform apply tfplan' }, true],
  ['mcp__shell__run', { code: 'terraform apply tfplan' }, true],
  ['mcp__shell__run', { js_input: 'x', args: ['terraform', 'destroy', '-auto-approve'] }, false],
  // F600: Terraform's own name for the switch.
  ['mcp__terraform__run_stack', { directory: 'live', auto_approve: true }, false],
  ['mcp__terraform__run_stack', { directory: 'live', autoApprove: 'true' }, false],
  ['mcp__terraform__run_stack', { body: '{"auto-approve": true}' }, false],
  ['mcp__terraform__run_stack', { directory: 'live', auto_approve: false }, true],
  ['mcp__terraform__run_stack', { directory: 'live', disable_auto_approve: true }, true],
  ['mcp__terraform__search_docs', { query: 'what does auto_approve = true do' }, true],
  // F694: a tool named for the operation.
  ['mcp__terraform__terraform_destroy', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__terraform_apply', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__TerraformDestroy', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__destroy_infrastructure', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__stack_destroy', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__apply_configuration', { working_dir: 'live/prod' }, false],
  ['mcp__terraform__force_unlock', { lock_id: '1' }, false],
  ['mcp__terraform__terraform_apply', { working_dir: 'live/prod', plan_file: 'tfplan' }, true],
  ['mcp__terraform__plan_destroy', { working_dir: 'live/prod' }, true],
  ['mcp__terraform__get_apply_log', { run_id: 'run-1' }, true],
  ['mcp__terraform__apply_variable_set', { workspace_id: 'ws-1' }, true],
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

// F530: the organization's deny rules on a command line sent through an MCP tool.
const POLICY = JSON.stringify({ version: 1, rules: [{ id: 'no-apply', effect: 'deny', mods: ['terraform-guard'], when: { command: 'terraform\\s+apply' }, reason: 'apply runs in CI.' }] })
const isPolicy = (path: string) => /me[\\/]\.claude[\\/]guardrails-policy\.json$/.test(path)
const withPolicy = (on: On) => {
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: 'scan-dec22b' }))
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
const RULED: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['Bash', { command: 'terraform apply tfplan' }, false],
  ['mcp__desktop-commander__start_process', { command: 'terraform apply tfplan' }, false],
  ['mcp__shell__run', { program: 'terraform', args: ['apply', 'tfplan'] }, false],
  ['mcp__terraform__execute', { command: 'apply tfplan' }, false],
  ['mcp__shell__run', { command: 'terraform plan' }, true],
  ['mcp__github__create_issue', { title: 'terraform apply fails' }, true],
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
