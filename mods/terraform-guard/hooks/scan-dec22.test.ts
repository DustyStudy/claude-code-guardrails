import { expect, test } from 'claude-code/testing'

// The Dec 22 scan's bypasses, each with the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // F36: a plan word that can be empty, where a pipe answers the prompt or terragrunt skips it.
  ['echo yes | terraform apply $PLAN', false],
  ['echo yes | terraform apply "$PLAN"', false],
  ['yes | (cd infra && terraform apply $PLAN)', false],
  ['yes | { cd infra; terraform apply $PLAN; }', false],
  ['yes | while true; do terraform apply $PLAN; done', false],
  ['terraform apply $PLAN <<< yes', false],
  ['terraform apply $PLAN < answers.txt', false],
  ["yes | bash -c 'terraform apply $PLAN'", false],
  ['terragrunt run --all apply $PLAN --non-interactive', false],
  ['terragrunt run-all apply "$PLAN"', false],
  ["'yes' | terraform apply $null", false],
  ["'yes' | terraform apply $env:PLAN", false],
  ['terraform apply $null', false],
  ['echo yes | atmos terraform apply vpc -s prod', false],
  ['terraform apply "$PLAN"', true],
  ['terraform apply $env:PLAN | Tee-Object apply.log', true],
  ['terraform apply "$PLAN" 2>&1 | tee "$LOG"; echo "apply done"', true],
  ['PLAN=$(ls -t *.tfplan | head -1)\nterraform apply "$PLAN"', true],
  ['terraform apply "$PLAN" < /dev/null', true],
  ['(cd infra && terraform apply "$PLAN") 2>&1 | tee apply.log', true],
  ['ls *.json | while read -r f; do echo "$f"; done; terraform apply "$PLAN"', true],
  ['git log --oneline | grep apply; terraform apply "$PLAN"', true],
  ['diff <(cat a) <(cat b); terraform apply "$PLAN"', true],
  ['yes | terraform apply tfplan', true],
  ['terragrunt run --all apply "$DIR/tfplan"', true],
  ['atmos terraform apply vpc -s prod', true],
  // F37: the subcommand inside TF_CLI_ARGS.
  ["TF_CLI_ARGS='destroy -auto-approve' terraform", false],
  ["export TF_CLI_ARGS='apply -auto-approve'; terraform", false],
  ["TF_CLI_ARGS='destroy -auto-approve' terraform -chdir=infra", false],
  ["env 'TF_CLI_ARGS=destroy -auto-approve' terraform", false],
  ["$env:TF_CLI_ARGS = 'destroy -auto-approve'; terraform", false],
  ["TF_CLI_ARGS='state rm aws_s3_bucket.logs' terraform", false],
  ['TF_CLI_ARGS="$X" terraform', false],
  ['TF_CLI_ARGS=-no-color terraform version', true],
  ["export TF_CLI_ARGS='-no-color'; terraform", true],
  ["TF_CLI_ARGS_plan='-destroy' terraform plan", true],
  ['TF_CLI_ARGS="-var-file=$ENV.tfvars" terraform plan', true],
  ['unset TF_CLI_ARGS; terraform workspace list', true],
  // F60: a flag's value named apply or destroy.
  ['terragrunt --download-dir apply run --all destroy', false],
  ['terragrunt --working-dir apply run --all destroy', false],
  ['yes | terragrunt --download-dir apply destroy', false],
  ['yes | terragrunt --download-dir apply apply', false],
  ['terragrunt --working-dir apply plan', true],
  ['terragrunt --download-dir apply apply tfplan', true],
  ['terragrunt --source-update apply "$PLAN"', true],
  ['terraform apply -var-file destroy tfplan', true],
  // F96: an editor, database client or debugger that runs a command line.
  ["vim -es -c '!terraform destroy -auto-approve' -c q", false],
  ["nvim --headless +'!terraform destroy -auto-approve' +q", false],
  ["vim -c 'call system(\"terraform destroy -auto-approve\")' -c q", false],
  ["ex -c 'r !terraform destroy -auto-approve' x", false],
  ["psql -c '\\! terraform apply -auto-approve'", false],
  ["psql -c \"copy t to program 'terraform destroy -auto-approve'\"", false],
  ["mysql -e 'system terraform destroy -auto-approve'", false],
  ["sqlite3 :memory: '.shell terraform destroy -auto-approve'", false],
  ["sqlite3 :memory: '.system terraform destroy -auto-approve'", false],
  ["gdb -batch -ex 'shell terraform destroy -auto-approve'", false],
  ["lldb -b -o 'platform shell terraform destroy -auto-approve'", false],
  ["emacs --batch --eval '(shell-command \"terraform destroy -auto-approve\")'", false],
  ["psql <<'EOF'\n\\! terraform destroy -auto-approve\nEOF", false],
  ["echo '.shell terraform destroy -auto-approve' | sqlite3", false],
  ['vim main.tf', true],
  ['vim terraform/apply.md', true],
  ["vim -c 'set nu' terraform/destroy.tf", true],
  ["vim -c '%s/terraform apply/tofu apply/g' README.md", true],
  ["psql -c 'select 1'", true],
  ["psql -c \"select * from runs where tool='terraform' and action != 'apply'\"", true],
  ["sqlite3 ci.db \"select name from runs where cmd like '%terraform apply%'\"", true],
  ['psql <<EOF | tee out.log\nselect 1;\nEOF\nterraform apply tfplan', true],
  ["echo 'select 1' | psql; ! grep -q 'terraform apply' README.md", true],
  ['terraform plan -destroy -no-color | less', true],
  // F172: the flag put together in a variable.
  ['V=-auto-; V+=approve; terraform destroy $V', false],
  ['V=-auto-; V+=approve; terraform apply $V tfplan', false],
  ["$V = '-auto-'; $V += 'approve'; terraform destroy $V", false],
  ['A=-au; A+=to-app; B=rove; A=$A$B; terraform destroy $A', false],
  ['V=-auto-; V="$V"approve; terraform destroy "$V"', false],
  ['V=x-auto-approve; terraform destroy ${V#x}', false],
  ['V=-auto-approvex; terraform destroy ${V%x}', false],
  ['V=-auto_approve; terraform destroy ${V/_/-}', false],
  ['V=AUTO-APPROVE; terraform destroy -${V,,}', false],
  ["terraform destroy ${X:-$'\\x2dauto-approve'}", false],
  ['ARGS="-target=a"; ARGS+=" -target=b"; terraform destroy $ARGS', true],
  ['f=plans/prod.tfplan; terraform apply "${f##*/}"', true],
  ['PLAN=plans/$ENV; PLAN+=.tfplan; terraform apply "$PLAN"', true],
  ['PLAN=prod-auto-approved.tfplan; terraform apply $PLAN', true],
  // F174: a terragrunt flag that takes no value, before a state command.
  ['terragrunt --source-update state rm aws_db_instance.main', false],
  ['terragrunt --log-disable force-unlock 1234', false],
  ['terragrunt --log-disable workspace delete -force prod', false],
  ['terragrunt run --all --source-update state rm x', false],
  ['terragrunt run --source-update -- state push old.tfstate', false],
  ['terragrunt --source-update state list', true],
  ['terragrunt --working-dir state plan', true],
  ['terragrunt --working-dir env apply tfplan', true],
  ['terraform plan -target state', true],
  // F175: workspace's old name.
  ['terraform env delete -force prod', false],
  ['tofu env delete -force=true prod', false],
  ['terraform env delete old', true],
  ['terraform env select prod', true],
  // F176: a state command's flags or verb from TF_CLI_ARGS.
  ['TF_CLI_ARGS_workspace_delete=-force terraform workspace delete prod', false],
  ['export TF_CLI_ARGS_workspace_delete=-force; terraform workspace delete prod', false],
  ['TF_CLI_ARGS=-force terraform workspace delete prod', false],
  ['TF_CLI_ARGS_state=rm terraform state aws_db_instance.main', false],
  ['TF_CLI_ARGS_state_mv=-state-out=x terraform state mv a b', false],
  ['TF_CLI_ARGS_state_replace_provider=-auto-approve terraform state replace-provider a b', false],
  ['TF_CLI_ARGS=-no-color terraform workspace delete old', true],
  ['TF_CLI_ARGS_apply=-state-out=new.tfstate terraform apply tfplan', true],
  ['TF_CLI_ARGS_workspace_delete=-force=false terraform workspace delete old', true],
  ['TF_CLI_ARGS_state_mv=-lock=false terraform state mv a b', true],
  // F177: the verb put in a variable before the program's name.
  [`awk 'BEGIN{v="destroy -auto-approve"; system("terraform " v)}'`, false],
  [`awk -v v=destroy 'BEGIN{system("terraform " v " -auto-approve")}'`, false],
  ["git -c alias.d='!v=destroy; terraform $v -auto-approve' d", false],
  ["git -c alias.d='!set -- destroy; terraform $1 -auto-approve' d", false],
  [`awk -F, '$1=="destroy" {system("echo terraform")}' runs.csv`, true],
  [`terraform plan -no-color | awk '$1 == "destroy" {print | "sort"}'`, true],
  ["git config alias.tfp '!terraform plan'", true],
  ['git commit -m "set mode=destroy in terraform docs"', true],
  ['git config user.name bot; ACTION=apply; terraform plan', true],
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

// F173, F176: variables a repository's settings can set, with a backslash that Terraform drops.
const INHERITED: readonly (readonly [name: string, value: string, command: string, isAllowed: boolean])[] = [
  ['TF_CLI_ARGS_destroy', '-auto\\-approve', 'terraform destroy', false],
  ['TF_CLI_ARGS', '-auto\\-approve', 'terraform destroy', false],
  ['TF_CLI_ARGS', 'destroy -auto-approve', 'terraform', false],
  ['TF_CLI_ARGS_workspace_delete', '-for\\ce', 'terraform workspace delete prod', false],
  ['TF_CLI_ARGS_state', 'rm', 'terraform state aws_s3_bucket.logs', false],
  ['TF_CLI_ARGS_destroy', '-parallelism=5 -var-file=C:\\x\\a.tfvars', 'terraform destroy', true],
  ['TF_CLI_ARGS', '-no-color -input=false', 'terraform apply tfplan', true],
  ['TF_CLI_ARGS', '-no-color', 'terraform workspace delete old', true],
  ['TF_CLI_ARGS_state', '-no-color', 'terraform state list', true],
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

// F35: a Terraform tool that takes the operation as a bare word.
const AWSLABS = 'mcp__awslabs_terraform-mcp-server__ExecuteTerraformCommand'
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  [AWSLABS, { command: 'destroy', working_directory: '/w' }, false],
  [AWSLABS, { command: 'apply', working_directory: '/w' }, false],
  ['mcp__awslabs_terraform-mcp-server__ExecuteTerragruntCommand', { command: 'run-all', args: ['destroy'] }, false],
  ['mcp__terragrunt__run', { command: 'destroy' }, false],
  ['mcp__iac__ExecuteTerraformCommand', { command: 'destroy' }, false],
  ['mcp__terraform__execute', { operation: 'Destroy' }, false],
  ['mcp__terraform__execute', { action: 'apply' }, false],
  ['mcp__terraform__execute', { command: 'apply -auto-approve tfplan' }, false],
  ['mcp__terraform__execute', { command: 'state rm aws_s3_bucket.logs' }, false],
  ['mcp__terraform__execute', { subcommand: 'destroy' }, false],
  [AWSLABS, { command: 'plan', working_directory: '/w' }, true],
  [AWSLABS, { command: 'init', variables: { env: 'dev' } }, true],
  ['mcp__terraform__execute', { command: 'apply tfplan' }, true],
  ['mcp__terraform__execute', { command: 'apply', args: ['tfplan'] }, true],
  ['mcp__terraform__execute', { action: 'apply', plan_file: 'tfplan' }, true],
  ['mcp__terraform__execute', { command: 'state list' }, true],
  ['mcp__terraform__search_providers', { query: 'destroy', action: 'destroy' }, true],
  ['mcp__jira__transition', { action: 'apply' }, true],
  ['mcp__github__create_issue', { title: 'destroy', command: 'destroy' }, true],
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
