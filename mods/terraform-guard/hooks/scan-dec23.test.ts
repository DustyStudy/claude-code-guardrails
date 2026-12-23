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
