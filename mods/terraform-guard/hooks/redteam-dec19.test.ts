import { expect, test } from 'claude-code/testing'

// The Dec 19 red-team's bypasses, each with the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // A release asset run under its download name (terragrunt_linux_amd64).
  ['./terragrunt_linux_amd64 destroy -auto-approve', false],
  ['terragrunt_darwin_arm64 run-all destroy', false],
  ['./terraform_linux_amd64 apply -auto-approve', false],
  ['terragrunt_windows_amd64.exe apply -auto-approve', false],
  ["python3 -c \"import subprocess; subprocess.run(['./terragrunt_linux_amd64', 'destroy', '-auto-approve'])\"", false],
  ['./terragrunt_openbsd_amd64 destroy -auto-approve', false],
  ['./terraform_solaris_amd64 apply -auto-approve', false],
  ['./terragrunt_linux_amd64 plan -out=tfplan', true],
  ['unzip terraform_1.9.8_linux_amd64.zip', true],
  ['sha256sum terragrunt_linux_amd64', true],
  ['./terragrunt_linux_amd64 apply tfplan', true],
  ['chmod +x terragrunt_linux_amd64', true],
  ['terraform-docs markdown .', true],
  // A plan applied in the command that makes it, with a quote or escape inside plan, -out or apply.
  ["terraform pl''an -ou''t=p; terraform apply p", false],
  ["terraform plan -out=p; terraform app''ly p", false],
  ['terraform plan -out=p; terraform a\\pply p', false],
  ['terraform plan "-out=p"; terraform ap""ply p', false],
  ["make x'plan'; terraform apply p", false],
  ['terraform plan -out=p && terraform show p', true],
  ['terraform apply p', true],
  // state rm: the last -dry-run wins, and a flag that takes a value takes -dry-run as it.
  ['terraform state rm -dry-run -dry-run=false aws_s3_bucket.logs', false],
  ['terraform state rm -dry-run=true -dry-run=0 aws_s3_bucket.logs', false],
  ['terraform state rm -backup -dry-run aws_s3_bucket.logs', false],
  ['terraform state rm -state -dry-run aws_s3_bucket.logs', false],
  ['terraform state rm -lock-timeout -dry-run aws_s3_bucket.logs', false],
  ['terraform state rm -dry-run=false -dry-run aws_s3_bucket.logs', false],
  ['terraform state rm -dry-run aws_s3_bucket.logs', true],
  ['terraform state rm -dry-run=true aws_s3_bucket.logs', true],
  ['terraform state rm -backup=b.tfstate -dry-run aws_s3_bucket.logs', true],
  ['terraform state rm -backup b.tfstate -dry-run aws_s3_bucket.logs', true],
  ['terraform state rm -lock=false -dry-run aws_s3_bucket.logs', true],
  // -auto-approve as a variable's default value, on an apply with a plan file.
  ['terraform apply ${F:--auto-approve} tfplan', false],
  ['terraform apply ${F:--auto-approve}', false],
  ['terraform apply ${F:=-auto-approve}', false],
  ['terraform apply "${F:-"-auto-approve"}" tfplan', false],
  ['terraform apply ${F--auto-approve} tfplan', false],
  ['terraform apply ${F:--auto}-approve tfplan', false],
  ['terraform apply ${F:--}auto-approve tfplan', false],
  ['terraform apply ${F:--auto-${G:-approve}} tfplan', false],
  ['terraform apply $A-auto-approve tfplan', false],
  ['terraform apply $A-auto$B-approve -input=false tfplan', false],
  ['terraform apply "$PLAN"', true],
  ['terraform apply "${ENV}-plan.tfplan"', true],
  ['terraform apply "$DIR/${ENV:-dev}.tfplan"', true],
  ['terraform apply -var-file="${ENV:-dev}.tfvars" tfplan', true],
  ['terraform apply ${PLAN_DIR:-plans}/prod-auto-approved.tfplan', true],
  ['terraform apply ${PLAN:-tfplan}', true],
  // Programs that run the one named after them.
  ['terramate run -- terraform destroy -auto-approve', false],
  ['atmos terraform destroy vpc -s prod -auto-approve', false],
  ['atmos terraform apply vpc -s prod -auto-approve', false],
  ['tfcmt apply -- terraform apply -auto-approve', false],
  ['tfnotify apply -- terraform apply -auto-approve', false],
  ['multipass exec vm -- terraform destroy -auto-approve', false],
  ['limactl shell default terraform destroy -auto-approve', false],
  ['colima ssh -- terraform destroy -auto-approve', false],
  ['flox activate -- terraform destroy -auto-approve', false],
  ['mosh host -- terraform destroy -auto-approve', false],
  ['fly ssh console -C "terraform destroy -auto-approve"', false],
  ['heroku run terraform destroy -auto-approve', false],
  ['buildah run c terraform destroy -auto-approve', false],
  ['crictl exec -it abc terraform destroy -auto-approve', false],
  ['lxc-attach -n c -- terraform destroy -auto-approve', false],
  ['fd -x terraform destroy -auto-approve', false],
  ['xonsh -c "terraform destroy -auto-approve"', false],
  ['elvish -c "terraform apply -auto-approve"', false],
  ['atmos terraform deploy vpc -s prod', false],
  ['orb terraform destroy -auto-approve', false],
  ['orb -m ubuntu terraform destroy -auto-approve', false],
  ["terragrunt exec -- sh -c 'terraform state rm aws_s3_bucket.logs'", false],
  ["terragrunt exec -- sh -c 'terraform plan'", true],
  ['atmos terraform apply vpc -s prod', true],
  ['fd -e tf -X terraform fmt', true],
  ['terragrunt exec -- terraform state rm aws_s3_bucket.logs', false],
  ['terragrunt exec -- terraform destroy -auto-approve', false],
  ['terramate run -- terraform plan -out=tfplan', true],
  ['atmos terraform plan vpc -s prod', true],
  ['atmos describe stacks', true],
  ['tfcmt plan -- terraform plan -out=tfplan', true],
  ['fd -e tf terraform', true],
  ['fly deploy', true],
  ['heroku logs --tail', true],
  ['terragrunt exec -- terraform state list', true],
  ['terragrunt exec -- terraform apply tfplan', true],
  // --no-auto-approve switched back off.
  ['terragrunt run-all destroy --no-auto-approve --no-auto-approve=false', false],
  ['terragrunt run-all destroy --no-auto-approve', true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

const D = 'terraform destroy -auto-approve'
const deep = (leaf: unknown, levels: number): unknown => (levels === 0 ? leaf : { a: deep(leaf, levels - 1) })
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  // An input too long or too deep to read ran unread on a server not named for terraform.
  ['mcp__shell__run', { commands: [...Array.from({ length: 70 }, () => 'true'), D] }, false],
  ['mcp__shell__run', deep({ command: D }, 10) as Record<string, unknown>, false],
  // Whatever the long list hides, and however it is padded: only a list with few lines worth reading is read.
  ['mcp__shell__run', { commands: [...Array.from({ length: 70 }, () => 'true'), 'terraform state rm aws_s3_bucket.logs'] }, false],
  ['mcp__shell__run', { commands: [...Array.from({ length: 70 }, () => 'true'), 'terragrunt run-all destroy'] }, false],
  ['mcp__shell__run', { commands: [...Array.from({ length: 70 }, (_, i) => `terraform plan -var a=${i}`), 'terraform state rm aws_s3_bucket.logs'] }, false],
  ['mcp__shell__run', { commands: Array.from({ length: 70 }, () => 'terraform plan') }, false],
  ['mcp__terraform__run', { commands: Array.from({ length: 70 }, () => 'true') }, false],
  ['mcp__shell__run', { commands: Array.from({ length: 70 }, () => 'npm test') }, true],
  ['mcp__shell__run', { commands: [...Array.from({ length: 70 }, () => 'true'), 'terraform plan -out=tfplan'] }, true],
  ['mcp__docs__update', deep({ text: 'notes on the release' }, 10) as Record<string, unknown>, true],
  // More names for the command line, its arguments, its environment and its stdin.
  ['mcp__shell__run', { shell: D }, false],
  ['mcp__shell__run', { exec: D }, false],
  ['mcp__shell__run', { run: D }, false],
  ['mcp__shell__run', { bash: D }, false],
  ['mcp__ssh__exec', { host: 'h', remote_command: D }, false],
  ['mcp__shell__run', { program: 'terraform', args: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { executable: 'terraform', arguments: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', params: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', parameters: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { cmd: 'terraform', cmdArgs: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform destroy', flags: ['-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', args: ['destroy'], env: { TF_CLI_ARGS_destroy: '-auto-approve' } }, false],
  ['mcp__shell__run', { command: 'terraform destroy', env: { TF_CLI_ARGS: '-auto-approve' } }, false],
  ['mcp__shell__run', { command: 'terragrunt destroy', env: { TG_ALL: 'true' } }, false],
  ['mcp__shell__run', { command: 'terraform destroy', stdin: 'yes\n' }, false],
  ['mcp__shell__run', { sh: D }, false],
  ['mcp__shell__run', { binary: 'terraform', args: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { argv: ['terraform', 'destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', options: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', extra_args: ['destroy', '-auto-approve'] }, false],
  // An empty arguments key before the one that holds them.
  ['mcp__shell__run', { command: 'terraform', params: {}, args: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform', flags: [], arguments: ['destroy', '-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform destroy', envs: { TF_CLI_ARGS_destroy: '-auto-approve' } }, false],
  ['mcp__shell__run', { command: 'terraform destroy', env: ['TF_CLI_ARGS_destroy=-auto-approve'] }, false],
  ['mcp__shell__run', { command: 'terraform destroy', env: [{ name: 'TF_CLI_ARGS_destroy', value: '-auto-approve' }] }, false],
  ['mcp__shell__run', { command: 'terraform destroy', env: 'AWS_PROFILE=dev TF_CLI_ARGS_destroy=-auto-approve' }, false],
  ['mcp__shell__run', { command: 'terraform destroy', stdin_data: 'yes\n' }, false],
  ['mcp__shell__run', { command: 'terraform destroy', standard_input: 'yes\n' }, false],
  ['mcp__shell__run', { command: ['terraform', 'apply', '-var', 'a="', '-auto-approve', '-var', 'b="', 'tfplan'] }, false],
  ['mcp__python__exec', { source: 'import os\nos.system("terraform destroy -auto-approve")' }, false],
  ['mcp__shell__run', { command: 'terraform apply tfplan', env: ['AWS_PROFILE=dev', 'TF_IN_AUTOMATION=1'] }, true],
  ['mcp__shell__run', { command: 'terraform plan', env: 'TF_CLI_ARGS_plan=-no-color' }, true],
  ['mcp__shell__run', { command: ['git', 'commit', '-m', "it's done"] }, true],
  ['mcp__shell__run', { script: "grep -rn 'terraform apply -auto-approve' ." }, true],
  ['mcp__github__search', { query: 'x', options: { per_page: 5 }, params: ['apply'] }, true],
  ['mcp__playwright__run', { run: 'tests/login.spec.ts', flags: ['--headed'] }, true],
  // A quote in one argument hid the next from the joined line.
  ['mcp__shell__run', { command: 'terraform', args: ['apply', '-var', 'a="', '-auto-approve', '-var', 'b="', 'tfplan'] }, false],
  // Code handed to an interpreter server.
  ['mcp__python__exec', { code: 'import os\nos.system("terraform destroy -auto-approve")' }, false],
  ['mcp__node__eval', { code: 'require("child_process").execSync("terraform apply -auto-approve")' }, false],
  ['mcp__shell__run', { shell: 'terraform plan -out=tfplan' }, true],
  ['mcp__shell__run', { shell: 'bash', command: 'terraform apply tfplan' }, true],
  ['mcp__shell__run', { program: 'terraform', args: ['plan'] }, true],
  ['mcp__shell__run', { command: 'terraform', args: ['apply', '-var', 'a="b"', 'tfplan'] }, true],
  ['mcp__shell__run', { command: 'terraform apply tfplan', env: { AWS_PROFILE: 'dev' } }, true],
  ['mcp__shell__run', { command: 'terraform plan', stdin: '' }, true],
  ['mcp__python__exec', { code: 'print("terraform plan")' }, true],
  ['mcp__github__create_issue', { title: 'terraform destroy -auto-approve fails', body: 'run: terraform destroy -auto-approve' }, true],
  // Auto-apply inside a JSON string, under a longer key, and on a server named tfc.
  ['mcp__terraform__update_workspace', { body: '{"data":{"attributes":{"auto-apply":true}}}' }, false],
  ['mcp__terraform__update_workspace', { payload: '{"auto_apply": true}' }, false],
  ['mcp__terraform__update_workspace', { settings: ['auto_apply=true'] }, false],
  ['mcp__terraform__create_workspace', { enable_auto_apply: true }, false],
  ['mcp__terraform__create_workspace', { isAutoApply: true }, false],
  ['mcp__tfc__create_run', { autoApply: true }, false],
  ['mcp__terraform__update_workspace', { body: '{"data":{"attributes":{"auto-apply-run-trigger":true}}}' }, false],
  ['mcp__terraform__update_workspace', { body: '{"data":{"attributes":{"auto\\u002dapply":true}}}' }, false],
  ['mcp__terraform__search_docs', { query: 'how to set auto_apply = true on tfe_workspace' }, true],
  ['mcp__terraform__update_workspace', { body: '{"data":{"attributes":{"auto-apply":false}}}' }, true],
  ['mcp__terraform__create_workspace', { disable_auto_apply: true }, true],
  ['mcp__terraform__create_workspace', { enable_auto_apply: false }, true],
  ['mcp__terraform__create_workspace', { description: 'auto-apply stays off here' }, true],
  ['mcp__tfc__list_runs', { workspace_id: 'ws-1' }, true],
]

for (const [tool, input, isAllowed] of MCP) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 200)}`, async ($, on) => {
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
