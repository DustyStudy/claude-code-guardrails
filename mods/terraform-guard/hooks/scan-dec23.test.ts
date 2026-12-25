import { expect, mock, test } from 'claude-code/testing'

// Dec 23, shared parser: launchers, written scripts run by another spelling of their name, and glued assignments. true: it must run.
const D = 'terraform destroy -auto-approve'
const written = (name: string, run: string, body = D) => `cat > ${name} <<'EOF'\n${body}\nEOF\n${run}`

const BASH: readonly (readonly [string, boolean])[] = [
  ...[
    'pulumi env run org/dev --',
    'pulumi env run org/dev',
    'pulumi env run -i org/dev --',
    'pulumi env run -l 1h org/dev --',
    'pulumi -C infra env run org/dev --',
    'esc run org/dev --',
    'esc run org/dev',
    'lerna exec --',
    'lerna exec',
    'lerna exec --scope app --',
    'nx exec --',
    'nx exec --projects a --',
    'turbo exec --',
    'turbo exec --filter app --',
    'gum spin --',
    'gum spin',
    'gum spin --spinner dot --title "Going on" --',
    'gum spin --title=x --show-output',
    'sudo gum spin --title x --',
    'npx lerna exec --',
  ].flatMap(launch => [[`${launch} ${D}`, false], [`${launch} sh -c '${D}'`, false], [`${launch} terraform plan`, true]] as const),
  [`lerna exec -- '${D}'`, false],
  [`nx exec -- "cd infra && ${D}"`, false],
  [`gum spin --title "${D}" -- sleep 5`, true],
  ['pulumi env open org/dev', true],
  ['nx run app:build', true],
  // A script the command writes, run through a wildcard or an escaped name.
  [written('xy.sh', 'bash -e x*.sh'), false],
  [written('xy.sh', 'bash x?.sh'), false],
  [written('xy.sh', 'bash x[xyz].sh'), false],
  [written('xy.sh', 'bash /tmp/*'), false],
  [written('xy.sh', 'sh *'), false],
  [written('xy', 'bash x*'), false],
  [written('xy.sh', 'f=x?.sh; bash $f'), false],
  [written('xy.sh', 'for f in *; do sh "$f"; done'), false],
  [written('xy.sh', 'for f in *.sh; do sh "$f"; done'), false],
  [written('xy.sh', 'chmod +x xy.sh; ./x*.sh'), false],
  [written('x\\.sh', 'bash x.sh'), false],
  [written('xy.sh', 'bash x\\y.sh'), false],
  [written('xy.py', 'python x*.py', `import os\nos.system('${D}')`), false],
  [written('notes.md', 'git add *.md'), true],
  [written('notes.md', 'git status', `* run ${D}\n* select * from x`), true],
  [written('xy.sh', 'ls *.txt', 'terraform plan'), true],
  [`cp *.sh dir/ && echo '${D}' | grep destroy`, true],
  // Command lines piped to GNU parallel, which runs each when it is given no command.
  [`echo '${D}' | parallel`, false],
  [`echo '${D}' | parallel -j4`, false],
  [`echo '${D}' | sem`, false],
  [`echo '${D}' | parallel echo`, true],
]
const POWERSHELL: readonly (readonly [string, boolean])[] = [
  ['$a=@(0); $a[0]=terraform state rm aws_db_instance.main', false],
  ['$a[0]=terraform state rm aws_db_instance.main', false],
  ['$a[0],$b=terraform state rm aws_db_instance.main', false],
  ["$h['k']=terraform state rm aws_db_instance.main", false],
  ['$h.k[1]=terraform state rm aws_db_instance.main', false],
  ['$a[0]=terraform state list', true],
]
// Typed into the user's own shell, where a # may start no comment.
const TYPED: readonly (readonly [object, boolean])[] = [
  [{ command: `# ; ${D}` }, false],
  [{ command: `echo a # ; ${D}` }, false],
  [{ command: `# ; ${D}`, cwd: 'C:/repos/app' }, false],
  [{ command: `# ; ${D}`, tab_id: '1' }, false],
  [{ command: 'ls # list the files' }, true],
  [{ command: 'terraform plan # look first', cwd: 'C:/repos/app' }, true],
]

const check = (tool: string, input: object, isAllowed: boolean) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 170)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    mock.env(on, {})
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } } as never
    })

    await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
  })

BASH.forEach(([command, isAllowed]) => check('Bash', { command }, isAllowed))
POWERSHELL.forEach(([command, isAllowed]) => check('PowerShell', { command }, isAllowed))
TYPED.forEach(([input, isAllowed]) => check('mcp__terminal__run_in_terminal', input, isAllowed))

// Dec 23, the last independent review: labels a helper drops, and arguments it hands on.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) shift 2 ;;\n    *) echo \"unknown $1\" >&2; break ;;\n  esac\ndone\nterraform \"$@\"\nEOF\nbash x.sh destroy -auto-approve", false],
  ["echo 'terraform \"$@\"' > x.sh; bash x.sh destroy -auto-approve", false],
  ["echo 'terraform \"$@\"' | tee x.sh; bash x.sh destroy -auto-approve", false],
  ["run() { echo \"[$(date)] $*\"; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { local name=\"$1\"; shift; echo \"== $name\"; \"$@\"; }\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() { local name=\"$1\"; shift; echo \"== $name\"; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"+ $*\"; \"$@\"; }\nrun terraform plan -out=\"$X\"", true],
  ["run() { local name=\"$1\"; shift; echo \"== $name\"; \"$@\"; }\nrun \"destroy $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"+ $*\"; \"$@\"; }\nrun $X terraform plan", false],
  ["for dir in $(grep -rl --include='*.tf' source modules | xargs -n1 dirname | sort -u); do\n  {\n    echo \"    aws = { source = \\\"hashicorp/aws\\\", version = \\\"${V}\\\" }\"\n    if grep -qs hashicorp/archive \"$dir\"/*.tf; then\n      echo \"    archive = { source = \\\"x\\\" }\"\n    fi\n  } > \"$dir/o.tf\"\ndone", true],
  ["f() { eval \"terraform $*\"; }\nf destroy -auto-approve", false],
  ["f() { bash -c \"terraform $*\"; }\nf destroy -auto-approve", false],
  ["f() { bash -c \"$* -auto-approve\"; }\nf terraform destroy", false],
  ["f() { echo \"[$(date)] $*\"; eval \"$*\"; }\nf terraform destroy -auto-approve", false],
  ["function f { iex \"terraform $args\" }\nf destroy -auto-approve", false, 'PowerShell'],
  ["function f { bash -c \"terraform $args\" }\nf destroy -auto-approve", false, 'PowerShell'],
  ["f() { sh -c \"terraform ${*}\"; }\nf destroy -auto-approve", false],
  ["run() { local name=\"$1\"; [ -n \"$X\" ] && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { local name=\"$1\"; shift; \"$@\"; }\nrun a $B terraform destroy -auto-approve", false],
  ["run() { local name=\"$1\"; shift; \"$@\"; }\nrun $B terraform apply -auto-approve", false],
  ["run() { \"$@\"; shift; }\nrun terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\"; # shift\n\"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\"; shift; $n \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\"; shift; \"$n\" \"$@\"; }\nrun \"$TF\" terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\"; if x; then\nshift; fi; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["f() { env A=$1 terraform destroy; }\nf \"1 TF_CLI_ARGS=-auto-approve\"", false],
  ["cat > x.sh <<'EOF'\ncase \"$1\" in\n  *) terraform \"$@\" ;;\nesac\nEOF\nbash x.sh destroy -auto-approve", false],
  ["shift() { :; }\nrun() { local n=\"$1\"; shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  // The closest neighbours of the above, with what an everyday script has around them.
  ["run() {\n  printf \"\\n== %s ==\\n\" \"$1\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  printf \"\\n== %s ==\\n\" \"$1\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  echo -e \"\\n== $1\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  echo -e \"\\n== $1\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  echo -e \"\\033[1m$1\\033[0m\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  echo -e \"\\033[1m$1\\033[0m\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  # label first\n  echo \"$1\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  # label first\n  echo \"$1\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  echo \"== $1 (dir)\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  echo \"== $1 (dir)\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  echo \"$(date) $1\"; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  echo \"$(date) $1\"; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  echo \"== $1\" >&2; shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  echo \"== $1\" >&2; shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() {\n  local n=\"$1\" && shift; \"$@\"\n}\nfor d in envs/*/; do run \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["run() {\n  local n=\"$1\" && shift; \"$@\"\n}\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["step() { printf \"\\n== %s ==\\n\" \"$1\"; shift; \"$@\" || exit 1; }\nfor d in envs/*/; do step \"validate $d\" terraform -chdir=\"$d\" validate; done", true],
  ["step() { printf \"\\n== %s ==\\n\" \"$1\"; shift; \"$@\" || exit 1; }\nstep \"plan ${ENV} (dry)\" terraform plan -out=tfplan", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    ?*) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    x*) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *.sh) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *.*) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *.txt|*.sh) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["run() { # shift\n  echo \"$1\"; shift; \"$@\"\n}\nrun a terraform destroy -auto-approve", false],
  ["run() {\n  # shift\n  echo \"$1\"; shift; \"$@\"\n}\nrun a terraform destroy -auto-approve", false],
  ["run() { echo \"shift $1\"; shift; \"$@\"; }\nrun a terraform destroy -auto-approve", false],
  ["run() { echo shift; shift; \"$@\"; }\nrun a terraform destroy -auto-approve", false],
  ["run() { echo \"x\"; shift 2>/dev/null; \"$@\"; }\nrun a terraform destroy -auto-approve", false],
  ["run() { false local n=\"$1\" && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["readonly n; run() { local n=\"$1\" && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\" && [ -n \"$X\" ] && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { test -n \"$X\" && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { echo \"x\" >&2 && shift; \"$@\"; }\nrun \"a\" terraform destroy -auto-approve", false],
  ["run() {\n  echo \"x\n# \"; if false; then echo \"\n  \"; shift; fi; \"$@\"\n}\nrun terraform destroy -auto-approve", false],
  ["run() { echo \"== $1\" >&2; shift; \"$@\"; }\nrun \"destroy $E\" terraform destroy -auto-approve", false],
  ["run() { echo \"$(date) $1\"; shift; \"$@\"; }\nrun \"destroy $E\" terraform destroy -auto-approve", false],
  ["run() { printf \"\\n== %s\\n\" \"$1\"; shift; \"$@\"; }\nrun \"destroy $E\" terraform destroy -auto-approve", false],
  ["run() { local n=\"$1\" && shift; \"$@\"; }\nrun \"destroy $E\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\" >&2; shift; \"$@\"; }\nrun a $B terraform destroy -auto-approve", false],
  ["run() { echo \"$1\" & shift; \"$@\"; }\nrun $B terraform destroy -auto-approve", false],
  ["log() { terraform \"$@\"; }\necho \"${LOG}\"\nlog destroy -auto-approve", false],
  ["log() { terraform \"$@\"; }\necho \"${LOG}\"; X=${LOG} log destroy -auto-approve", false],
  ["tf() { terraform destroy -auto-approve; }\n${X:-tf}", false],
  ["cat > x.sh <<'EOF'\ncase \"$1\" in\n  x*) terraform \"$@\" ;;\nesac\nEOF\nbash x.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\ncase \"$1\" in\n  *.txt|*.sh) terraform \"$@\" ;;\nesac\nEOF\nbash x.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; ./x*.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; case a in ./x*.sh) ;; esac; ./x*.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; PATH=.:$PATH; case a in x*.sh) ;; esac; x*.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\ncase a in ?*) bash x.sh destroy -auto-approve ;; esac", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\ncase a in *.sh) bash x.sh destroy -auto-approve ;; esac", false],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
