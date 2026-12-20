import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Dec 19 red team: each DENIED command ran before 0.23.0. sudo or doas with a flag before env, awk and GNU tools under their
// other names, pagers, and stores whose CLI prints a secret under a command the guard did not list.
const world = (on: On) => {
  mock.env(on, { USERPROFILE: "C:\\Users\\me" })
  on("session.cwd", () => ({ value: "C:\\repos\\app" }))
  on("fs.exists", () => ({ value: false }))
  on("fs.list", () => ({ value: [] }))
}

const DENIED = [
  "sudo -E env",
  "sudo -u root env",
  "sudo -n printenv",
  "doas -n env",
  "sudo -E -- env",
  "sudo --preserve-env env",
  "sudo -u root -E export",
  "sudo -E echo $GITHUB_TOKEN",
  "mawk 1 .env",
  "nawk '{print}' .env",
  "original-awk 1 .env",
  "gsed -n p .env",
  "gcat .env",
  "ghead -n 3 ~/.aws/credentials",
  "gtac prod.tfvars",
  "most .env",
  "look AWS .env",
  "python -m keyring get github me",
  "python3 -m keyring get github me",
  "chamber env prod",
  "secret-tool search --all service github",
  "rclone config show",
  "rclone config dump",
  "dotnet user-secrets list",
  "dotnet user-secrets list --project src/Api",
  "security dump-keychain -d",
  "security dump-keychain -d login.keychain",
  "kubectl create configmap x --from-env-file=.env -o yaml --dry-run=client",
  "kubectl create secret generic x --from-file=.env --dry-run=client -o yaml",
  "kubectl create secret generic x --from-file key=prod.tfvars --dry-run=client --output=json",
  "mawk 'BEGIN{for(k in ENVIRON)print k,ENVIRON[k]}'",
  // Review: the same fixes under other spellings.
  "sudo -i env",
  "sudo -iu root env",
  "sudo --user root env",
  "sudo -p 'pw:' env",
  "sudo -u root -E cat ~/.aws/credentials",
  "doas -a style env",
  "nice sudo -u root env",
  "stdbuf -o0 sudo -u root env",
  "env -u HOME env",
  "env --unset HOME env",
  "command -p env",
  "exec -a x env",
  "goawk 1 .env",
  "nawk 'BEGIN{for(k in ENVIRON)print ENVIRON[k]}'",
  "/opt/homebrew/bin/gsed -n p .env",
  "ggrep '' .env",
  "gegrep . .env",
  "gfgrep = .env",
  "ggrep -r KEY ~/.aws",
  "ugrep '' .env",
  "ack KEY .env",
  "gzcat -f .env",
  "unexpand .env",
  "gunexpand .env",
  "tsort .env",
  "ptx .env",
  "gstrings .env",
  "gdiff .env.example .env",
  "pg .env",
  "ul .env",
  "python -Im keyring get a b",
  "python -m keyring.cli get a b",
  "py -m keyring get github me",
  "chamber list -e prod",
  "chamber list --expand prod",
  "rclone config --config x.conf show",
  "rclone --config x.conf config dump",
  "dotnet user-secrets --project src/Api list",
  "dotnet user-secrets -p src/Api list",
  "security dump-keychain -a -d",
  "kubectl create cm x --from-env-file .env -oyaml",
  "oc create secret generic x --from-file=k=./.env -o=yaml",
  "kubectl create secret generic x --from-file=ssh-privatekey=$HOME/.ssh/id_ed25519 -o yaml",
  "kubectl create secret tls x --cert=a.crt --key=tls.key --dry-run=client -o yaml",
  "kubectl create secret tls x --key ~/.ssh/id_rsa --cert a -oyaml",
]

// Ordinary commands beside them that must still run.
const ALLOWED = [
  "sudo -n apt-get install env",
  "sudo -u deploy printenv PATH",
  "sudo -n rm env",
  "command -v env",
  "command -V printenv",
  "sudo -E systemctl restart app",
  "sudo -u postgres psql -c 'select 1'",
  "sudo -E echo $HOME",
  "mawk 1 README.md",
  "gsed -n p README.md",
  "gsed -i s/a/b/ .env",
  "gcat README.md",
  "most README.md",
  "look AWS words.txt",
  "python -m keyring set github me",
  "python -m keyring --help",
  "chamber list prod",
  "secret-tool store --label x service github",
  "rclone config redacted",
  "rclone config file",
  "rclone listremotes",
  "dotnet user-secrets set Key value",
  "dotnet user-secrets init",
  "dotnet build",
  "security dump-keychain",
  "security list-keychains",
  "kubectl create secret generic x --from-env-file=.env",
  "kubectl create configmap x --from-file=app.conf -o yaml --dry-run=client",
  "kubectl create namespace x -o yaml",
  "kubectl apply -f deploy.yaml -o yaml",
  "sudo -u deploy ls env",
  "sudo -u root rm -rf env",
  "sudo -H pip install env",
  "sudo -a pam ls env",
  "sudo -g docker docker ps",
  "sudo -v",
  "sudo -l",
  "command -v printenv",
  "nice -n 5 make env",
  "env -u FOO npm test",
  "env -u FOO printenv PATH",
  "time -p make",
  "exec -a name ./server",
  "bash -eu ./ci.sh",
  "ls -la env",
  "git log -p",
  "mawk 'BEGIN{print ENVIRON[\"HOME\"]}'",
  "ggrep -r TODO src",
  "ggrep KEY .env.example",
  "ack TODO src",
  "ugrep -r TODO src",
  "gzcat logs.gz",
  "unexpand -t4 a.txt",
  "tsort deps.txt",
  "pg README.md",
  "gdiff a.txt b.txt",
  "python -m keyring list",
  "python -m keyring del a b",
  "python -m pytest tests/test_keyring.py -k get",
  "chamber list prod",
  "chamber exec prod -- make",
  "rclone config create r s3",
  "rclone config paths",
  "rclone copy a remote:b",
  "dotnet user-secrets remove Key",
  "dotnet list package",
  "security dump-keychain login.keychain",
  "kubectl create secret generic x --from-env-file=.env -o name",
  "kubectl create secret generic x --from-file=.env --output=name",
  "kubectl create secret generic x --from-file=.env -oname",
  "kubectl create secret tls x --cert=a.crt --key=tls.key",
  "kubectl create secret generic x --from-env-file=.env.example -o yaml",
  "kubectl create deployment x --image=nginx -o yaml --dry-run=client",
  "kubectl create -f deploy.yaml -o yaml",
]

for (const tool of ["Bash", "PowerShell"] as const) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? "runs" : "is denied"}: ${command}`, async ($, on) => {
      world(on)
      let hasRun = false

      on("tool.call", { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: "", stderr: "", interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
