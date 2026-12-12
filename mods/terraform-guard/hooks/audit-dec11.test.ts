import { expect, test } from 'claude-code/testing'

// Found in the Dec 11 security review (round 1): ways around the guard, and the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // TG-R1-01, R1-P17: a verb held in a variable, a pipeline variable, a cmd %var% or a splat stands where the subcommand does.
  ['for v in destroy; do terraform $v -auto-approve; done', false],
  ["'destroy' | ForEach-Object { terraform $_ -auto-approve }", false],
  ["foreach ($v in 'destroy') { terraform $v -auto-approve }", false],
  ['V=$(echo destroy); terraform $V -auto-approve', false],
  ['read -r V <<< destroy; terraform $V -auto-approve', false],
  ['read v; terraform $v -auto-approve', false],
  ['terraform $V -auto-approve', false],
  ['terraform ${V} -auto-approve', false],
  ['cmd /c "set X=xdestroy&& call terraform %X:~1% -auto-approve"', false],
  ["$a = @('destroy', '-auto-approve'); terraform @a", false],
  ['terraform $FLAGS destroy', false],
  ['terragrunt --some-flag $v -auto-approve', false],
  ['terraform -no-color $v -auto-approve', false],
  ['V=destroy; terraform -chdir=. $V -auto-approve', false],
  ['terraform output -json $NAME', true],
  ['terraform plan -out=tfplan', true],
  ['terraform apply tfplan', true],
  ['terraform apply $PLAN', true],
  ['terraform -chdir=$DIR plan', true],
  ['for d in envs/a envs/b; do terraform -chdir=$d validate; done', true],
  ["'a', 'b' | ForEach-Object { terraform -chdir=$_ plan }", true],
  ['foreach ($d in \'a\') { terraform -chdir="$d" validate }', true],
  ['terraform workspace select $WS && terraform apply tfplan', true],
  ['terraform output -raw $NAME', true],
  ['terraform plan -var "region=$REGION" -out=tfplan', true],
  // TG-R1-03: a pipe into a destroy whose verb is quoted, escaped or split.
  ["echo yes | terraform des''troy", false],
  ['echo yes | terraform des\\troy', false],
  ["'yes' | terraform des`troy", false],
  ['echo yes | terraform d""estroy', false],
  ['V=destroy; echo yes | terraform $V', false],
  ["$v = 'destroy'; 'yes' | terraform $v", false],
  ['git log | head; terraform destroy', true],
  ['terraform destroy', true],
  // TG-R1-04: a glob bash expands to -auto-approve or the verb.
  ['touch -- -auto-approve; terraform destroy -auto-approv?', false],
  ['terraform destroy -auto-approv*', false],
  ['terraform destroy -auto-approv[e]', false],
  ['terraform apply -auto-approv?', false],
  ['touch destroy; terraform destr[o]y -auto-approve', false],
  ["terraform destroy -target='aws_s3_bucket.b[\"x\"]'", true],
  ['terraform plan -target=module.x[0] -out=tfplan', true],
  ['terraform apply *.tfplan', true],
  // TG-R1-05: a copy or link made in the same command, by other programs or from a glob or a lookup.
  ['cp /usr/local/bin/terr* ./tf && ./tf destroy -auto-approve', false],
  // Round 1 follow-up: runs of stars are one star; a glob with too many stars is denied unread, not backtracked.
  ['cp /usr/local/bin/t*****e****r***raform ./tf && ./tf destroy -auto-approve', false],
  [`cp /usr/local/bin/${'*a'.repeat(30)}*b ./tf && ./tf destroy -auto-approve`, false],
  ['cp /usr/local/bin/t**ofu-x* ./tf && ./tf destroy -auto-approve', true],
  [`cp /usr/local/bin/${'*?'.repeat(8)}b ./tf && ./tf version`, true],
  ['cat $(which terraform) > tf && chmod +x tf && ./tf destroy -auto-approve', false],
  ['rsync /usr/bin/terraform ./tf && ./tf destroy -auto-approve', false],
  ['link /usr/bin/terraform tf && ./tf destroy -auto-approve', false],
  ['fsutil hardlink create tf.exe C:/tools/terraform.exe; ./tf.exe destroy -auto-approve', false],
  ['hash -p /usr/bin/terraform tf; tf destroy -auto-approve', false],
  ['cp $(whence -p terraform) ./tf && ./tf destroy -auto-approve', false],
  ['cp =terraform ./tf && ./tf destroy -auto-approve', false],
  ['dd if=/usr/bin/terraform of=tf && ./tf destroy -auto-approve', false],
  ["python -c \"import shutil; shutil.copy(shutil.which('terraform'),'tf')\" && ./tf destroy -auto-approve", false],
  ['fsutil hardlink create tf.exe C:\\tools\\terraform.exe; .\\tf.exe destroy -auto-approve', false],
  ["python -c \"import json; print(json.load(open('terraform.tfstate')))\" && terraform apply tfplan", true],
  ['cp terraform.tfvars.example terraform.tfvars && terraform plan -out=tfplan', true],
  ['cp *.tfvars backup/ && terraform apply tfplan', true],
  ['cat main.tf && terraform apply tfplan', true],
  ['which terraform && terraform version', true],
  // TG-R1-07: npm's own exec and x.
  ["npm exec -c 'terraform destroy -auto-approve'", false],
  ['npm exec -- terraform destroy -auto-approve', false],
  ["npm x -c 'terraform destroy -auto-approve'", false],
  ['npm exec -- prettier --check .', true],
  ['npm run test', true],
  ['npm exec -- terraform fmt -check', true],
  // TG-R1-09: a container whose image or service has a house name, and a heredoc Dockerfile or manifest.
  ['docker run --rm myorg/tf-runner destroy -auto-approve', false],
  ['docker compose run tf destroy -auto-approve', false],
  ["docker build -t x - <<'EOF'\nFROM hashicorp/terraform\nRUN terraform destroy -auto-approve\nEOF", false],
  ['kubectl apply -f - <<\'EOF\'\napiVersion: batch/v1\nkind: Job\nspec:\n  template:\n    spec:\n      containers:\n      - image: hashicorp/terraform\n        args: ["destroy", "-auto-approve"]\nEOF', false],
  ['docker run --rm myorg/tf-runner plan', true],
  ['docker compose run tf plan -out=tfplan', true],
  ['kubectl apply -f job.yaml', true],
  ["docker build -t x - <<'EOF'\nFROM hashicorp/terraform\nRUN terraform init -backend=false\nEOF", true],
  // TG-R1-10: command lines in environment variables git, less and make run, and make's own recipe text.
  ["GIT_SSH_COMMAND='terraform destroy -auto-approve' git fetch", false],
  ["GIT_SSH_COMMAND='terraform destroy -auto-approve;:' git fetch", false],
  ["export GIT_SSH_COMMAND='terraform destroy -auto-approve;:'; git fetch", false],
  ["$env:GIT_SSH_COMMAND = 'terraform destroy -auto-approve;:'; git fetch", false],
  ["GIT_EDITOR='terraform destroy -auto-approve' git commit", false],
  ["PAGER='terraform destroy -auto-approve' git log", false],
  ["GIT_PAGER='terraform destroy -auto-approve' git log", false],
  ["LESSOPEN='|terraform destroy -auto-approve %s' less x", false],
  ["make --eval='x:;terraform destroy -auto-approve' x", false],
  ["make -f - destroy <<'EOF'\ndestroy:\n\tterraform destroy -auto-approve\nEOF", false],
  ['GIT_PAGER=cat git log --oneline', true],
  ['make plan', true],
  ['make -f Makefile.ci lint', true],
  // TG-R1-12: names terraform runs under: Windows 8.3 names, go run module@version, nix run nixpkgs#terraform, pkgx terraform@version.
  ['C:/tools/TERRAF~1.EXE destroy -auto-approve', false],
  ['TERRAF~1 destroy -auto-approve', false],
  ["& 'C:/tools/TERRAF~1.EXE' destroy -auto-approve", false],
  ["& 'C:\\tools\\TERRAF~1.EXE' destroy -auto-approve", false],
  ['C:\\tools\\TERRAF~1.EXE destroy -auto-approve', false],
  ['go run github.com/hashicorp/terraform@v1.9.0 destroy -auto-approve', false],
  ['go run github.com/opentofu/opentofu/cmd/tofu@latest destroy -auto-approve', false],
  ['nix run nixpkgs#terraform -- destroy -auto-approve', false],
  ['nix run nixpkgs#opentofu -- destroy -auto-approve', false],
  ['pkgx terraform@1.9 destroy -auto-approve', false],
  ['go test ./...', true],
  ['go run ./cmd/tool', true],
  ['nix run nixpkgs#hello', true],
  ['pkgx terraform@1.9 plan -out=tfplan', true],
  // TG-R1-13: -auto-approve written in the same command where terragrunt or envdir adds it to the destroy.
  ["printf 'terraform { extra_arguments \"a\" { commands = [\"destroy\"] arguments = [\"-auto-approve\"] } }' > terragrunt.hcl && terragrunt destroy", false],
  ['mkdir e && echo -auto-approve > e/TF_CLI_ARGS_destroy && envdir e terraform destroy', false],
  ['envdir e terraform destroy -auto-approve', false],
  ['chpst -e e terraform destroy -auto-approve', false],
  ['terragrunt run-all destroy --no-auto-approve', true],
  ['envdir e terraform plan -out=tfplan', true],
  // TG-R1-14: Terraform 0.12-0.14's -force on destroy.
  ['terraform destroy -force', false],
  ['terraform destroy --force', false],
  ['terraform destroy -force=true', false],
  ['terraform force-unlock -force 1234', true],
  ['terraform destroy -force=false', true],

  // Round 2. TG-R2-01: an empty plan-file argument is no plan (Terraform loads one only when the path is not "").
  ["printf 'yes\\n' | terraform apply -destroy ''", false],
  ['terraform apply -destroy ""', false],
  ["yes | sh -c 'terraform apply -destroy \"\"'", false],
  ['echo yes | terraform apply ""', false],
  ['terraform apply ""', false],
  ["terraform apply ''", false],
  ['terraform apply -destroy tfplan', true],
  ['terraform apply -no-color tfplan', true],
  // TG-R2-02: the verb written before the pipe, the call after it.
  ['set -- destroy; yes | terraform "$@"', false],
  ['set -- destroy\necho yes | terraform "$@"', false],
  ['set -- destroy; yes yes | terraform "$@"', false],
  ["alias d='terraform destroy'\nyes | d", false],
  ["alias d='terraform destroy'\necho yes | d", false],
  ["shopt -s expand_aliases; alias d='terraform destroy'; echo yes | d", false],
  ['terraform destroy 2>&1 | tee destroy.log', true],
  ['terraform destroy 2>&1 | tee terraform-destroy.log', true],
  ['terraform plan -destroy -out=tfplan 2>&1 | tee plan.log', true],
  ['tar -czf backup.tgz terraform.tfstate && terraform apply tfplan', true],
  ['git log --oneline | head -5; terraform destroy', true],
  // TG-R2-04: a house image's destroy with TF_CLI_ARGS, a piped answer or -force, and kubectl run's.
  ['docker run --rm -e TF_CLI_ARGS_destroy=-auto-approve myorg/tf-runner destroy', false],
  ['echo yes | docker run -i myorg/tf-runner destroy', false],
  ['docker run --rm myorg/tf-runner destroy -force', false],
  ['kubectl run tf --image=myorg/tf-runner --env=TF_CLI_ARGS=-auto-approve -- destroy', false],
  ['docker run --rm -e TF_CLI_ARGS_apply=-auto-approve myorg/tf-runner apply', false],
  ['docker run --rm myorg/tf-runner destroy', true],
  ['docker run --rm myorg/tf-runner apply tfplan', true],
  ['docker run --rm -e TF_LOG=info myorg/tf-runner plan -out=tfplan', true],
  ['kubectl apply -f -  < job.yaml', true],
  ['kubectl apply -k overlays/prod', true],
  ['kubectl run tf --image=myorg/tf-runner -- plan', true],
  // TG-R2-08: more interpreters that run inline code.
  ["pypy3 -c \"import os; os.system('terraform destroy -auto-approve')\"", false],
  ["pythonw -c \"import os; os.system('terraform destroy -auto-approve')\"", false],
  ["python3.13t -c \"import os; os.system('terraform destroy -auto-approve')\"", false],
  ["R -e 'system(\"terraform destroy -auto-approve\")'", false],
  ["luajit -e 'os.execute(\"terraform destroy -auto-approve\")'", false],
  ["tsx -e \"require('child_process').execSync('terraform destroy -auto-approve')\"", false],
  ["ts-node -e \"require('child_process').execSync('terraform destroy -auto-approve')\"", false],
  ["pypy3 -c 'print(1)'", true],
  ["R -e 'print(1)'", true],
  ['tsx scripts/build.ts', true],
  // TG-R2-09: escaped and versioned program names in code and command lines.
  ["python -c \"import os; os.system('\\x74erraform destroy -auto-approve')\"", false],
  ["node -e \"require('child_process').execSync('\\u0074erraform destroy -auto-approve')\"", false],
  ["node -e \"require('child_process').execSync('\\u{74}erraform destroy -auto-approve')\"", false],
  ["python -c \"import os; os.system('\\164erraform destroy -auto-approve')\"", false],
  ["python -c \"import os; os.system('terraform_1.9.8 destroy -auto-approve')\"", false],
  ["echo 'terraform_1.9.8 destroy -auto-approve' | at now", false],
  ["GIT_SSH_COMMAND='opentofu destroy -auto-approve' git fetch", false],
  ["python -c \"import os; os.system('TERRAF~1.EXE destroy -auto-approve')\"", false],
  ["python -c \"print('\\x41 \\u{10FFFFF} \\777')\"", true],
  ["python -c \"import os; os.system('terraform-docs markdown . > apply.md')\"", true],
  ["node -e \"console.log('terraform version')\"", true],
  // TG-R2-10: pager and editor variables with a prefix.
  ["GH_PAGER='terraform destroy -auto-approve' gh pr list", false],
  ["GH_FORCE_TTY=1 GH_PAGER='terraform destroy -auto-approve' gh pr list", false],
  ["GH_EDITOR='terraform destroy -auto-approve;' gh pr create", false],
  ["SUDO_EDITOR='terraform destroy -auto-approve;' sudoedit x", false],
  ["KUBE_EDITOR='terraform destroy -auto-approve;' kubectl edit cm x", false],
  ["RSYNC_RSH='terraform destroy -auto-approve;' rsync x y:z", false],
  ['GH_PAGER=cat gh pr list', true],
  ['GH_PAGER=cat gh pr list && terraform plan -out=tfplan', true],
  // TG-R2-11: git options that run a command line.
  ["git filter-branch --tree-filter 'terraform destroy -auto-approve' HEAD", false],
  ["git filter-branch --index-filter='terraform destroy -auto-approve' HEAD", false],
  ["git fetch --upload-pack='terraform destroy -auto-approve;:' .", false],
  ["git push --receive-pack='terraform destroy -auto-approve;:' .", false],
  ["git grep -O'terraform destroy -auto-approve;:' x", false],
  ["git grep --open-files-in-pager='terraform destroy -auto-approve;:' x", false],
  ["git grep 'terraform apply' -- '*.md'", true],
  ["git log --grep 'terraform destroy' --oneline", true],
  ["git commit -m 'docs: terraform apply needs a plan'", true],
  ['git push -u origin main', true],
  // TG-R2-12: sed's e command in --expression=, an attached -e, and after a newline.
  ["echo | sed --expression='e terraform destroy -auto-approve'", false],
  ["echo | sed '-ee terraform destroy -auto-approve'", false],
  ["echo | sed 'p\ne terraform destroy -auto-approve'", false],
  ["echo | sed -ne 'e terraform destroy -auto-approve'", false],
  ["sed --expression='s/apply/plan/' notes.md && terraform apply tfplan", true],
  ["sed -e 's/destroy/plan/' -e 's/x/y/' notes.md", true],
  ["sed -n '/terraform destroy/p' notes.md", true],
  // TG-R2-13: awk's system() between two division slashes.
  ["awk -v c='terraform destroy -auto-approve' 'BEGIN{x=1/1 system(c)/1}'", false],
  ["awk '/terraform (apply|destroy)/ {n++} END {print n}' run.log", true],
  ["awk '/destroy|apply/' terraform.log", true],
  // TG-R2-14: zsh's repeat, and an alias for while, before the newline that seems to end the pipe.
  ['yes | repeat 1\ndo terraform destroy; done', false],
  ['echo yes | repeat 1\ndo terraform destroy; done', false],
  ['shopt -s expand_aliases\nalias w=while\nyes | w true\ndo terraform destroy; break; done', false],
  ['ls | wc -l\nterraform destroy', true],
  // TG-R2-15: an env file, envdir file or terragrunt.hcl written in pieces by the same command.
  ["printf 'TF_CLI_ARGS_destroy=-auto-%s\\n' approve > e; dotenv -e e -- terraform destroy", false],
  ["mkdir e; printf -- '-auto-%s' approve > e/TF_CLI_ARGS_destroy; envdir e terraform destroy", false],
  ["printf 'terraform {\\n extra_arguments \"a\" {\\n commands = [\"destroy\"]\\n arguments = [\"-auto-%s\"]\\n }\\n}\\n' approve > terragrunt.hcl; terragrunt destroy", false],
  ["printf -v x 'TF_CLI_ARGS_destroy=-auto-%s' approve; echo \"$x\" > e; dotenv -e e -- terraform destroy", false],
  ["'TF_CLI_ARGS_destroy=-auto-{0}' -f 'approve' | Set-Content e; dotenv -e e -- terraform destroy", false],
  ['terraform destroy 2>&1 | tee destroy.log', true],
  ['dotenv -e .env.ci -- terraform plan -out=tfplan > plan.log', true],
  ["echo 'inputs = {}' > terragrunt.hcl && terragrunt plan", true],
  // TG-R2-16: more ways to copy or rename the program in the same command.
  ['xcopy C:\\tools\\terraform.exe tf.exe; .\\tf.exe destroy -auto-approve', false],
  ['robocopy C:\\tools . terraform.exe; ren terraform.exe tf.exe; .\\tf.exe destroy -auto-approve', false],
  ['Rename-Item C:\\tools\\terraform.exe tf.exe; C:\\tools\\tf.exe destroy -auto-approve', false],
  ["[IO.File]::Copy((gcm terraform).Source, 'tf.exe'); ./tf.exe destroy -auto-approve", false],
  ["[System.IO.File]::Copy('C:\\tools\\terraform.exe', 'tf.exe'); ./tf.exe destroy -auto-approve", false],
  ['base64 /usr/local/bin/terraform | base64 -d > tf; chmod +x tf; ./tf destroy -auto-approve', false],
  ['curl -so tf file:///usr/local/bin/terraform; chmod +x tf; ./tf destroy -auto-approve', false],
  ['xcopy /E /I modules backup && terraform apply tfplan', true],
  ['curl -fsSL https://example.com/install.sh -o install.sh && terraform apply tfplan', true],
  ['Rename-Item plan.out tfplan; terraform apply tfplan', true],
  // TG-R2-17: .NET process starts that do not spell Diagnostics.Process.
  ["Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.Interaction]::Shell('terraform destroy -auto-approve')", false],
  ["Add-Type -TypeDefinition 'using System.Diagnostics; public class X { public static void R() { Process.Start(\"terraform\", \"destroy -auto-approve\"); } }'; [X]::R()", false],
  ["(New-Object -ComObject Shell.Application).ShellExecute('terraform','destroy -auto-approve')", false],
  ['Add-Type -AssemblyName System.Web; terraform apply tfplan', true],
  // TG-R2-20: cmd's for-loop variable and a batch argument where the subcommand stands.
  ['cmd /c "for %i in (destroy) do @echo yes| terraform %i"', false],
  ['cmd /c "for %i in (apply) do terraform %i"', false],
  ['cmd /c "for %%i in (destroy) do terraform %%i -auto-approve"', false],
  ['cmd /c "for %i in (a b) do terraform -chdir=%i plan"', true],
  ['cmd /c "terraform plan -out=tfplan"', true],
  // TG-R2-19: a function or alias that calls another, and a } inside quotes in a function's body.
  ['a() { terraform "$@"; }\nb() { a "$@"; }\nb destroy -auto-approve', false],
  ['a() { terraform "$@"; }; b() { a "$@"; }; c() { b "$@"; }; c destroy -auto-approve', false],
  ["tf() { : '}'; terraform \"$@\"; }\ntf destroy -auto-approve", false],
  ['tf() { echo "}"; terraform "$@"; }; tf destroy -auto-approve', false],
  ['alias a=terraform; alias b=a; b destroy -auto-approve', false],
  ['Set-Alias a terraform; Set-Alias b a; b destroy -auto-approve', false],
  ['function a { terraform $args }; function b { a $args }; b destroy -auto-approve', false],
  ['a() { terraform "$@"; }\nb() { a "$@"; }\nb plan', true],
  ['alias a=terraform; alias b=a; b plan', true],
]

// Round 2: the new patterns stay linear on 64 KB inputs built to make them backtrack.
for (const big of [
  `GH_PAGER='terraform destroy' ${'a_'.repeat(30_000)}x`,
  `yes | ${'$x '.repeat(20_000)}terraform destroy`,
  `python -c "${'\\1'.repeat(30_000)} terraform destroy"`,
  `python -c "terraform_1${'.1'.repeat(30_000)}- destroy"`,
  `awk '${'system( '.repeat(8_000)}' terraform destroy`,
  `echo | sed '${'-e'.repeat(30_000)}e terraform destroy'`,
  `printf x > e; ${'TF_CLI_ARGS'.repeat(5_000)} terraform destroy`,
  `terraform ${'%a'.repeat(30_000)} destroy`,
]) {
  test(`round 2: a 64 KB command is judged in under a second: ${big.slice(0, 40)}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    // Test files run side by side, so a slow first try may be CPU contention: try up to 3 times and judge the fastest.
    let fastest = Infinity
    let ran: unknown

    for (let i = 0; i < 3 && fastest >= 1_000; i++) {
      const began = Date.now()

      ran = await $.tool.call({ tool: 'Bash', command: big })
      fastest = Math.min(fastest, Date.now() - began)
    }

    expect(fastest).toBeLessThan(1_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      let hasRun = false

      on('env.get', () => ({ value: undefined }))
      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      // A guard that threw also stops the call: that is not the policy denying it.
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
