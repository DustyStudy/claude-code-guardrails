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
]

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
