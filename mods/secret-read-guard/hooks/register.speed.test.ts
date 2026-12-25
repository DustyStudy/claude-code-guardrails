import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// A test name holds a long command's first 200 characters and its length, so 64 KB commands do not bloat the report.
const short = (text: string) => (text.length > 300 ? `${text.slice(0, 200)}… (${text.length} characters)` : text)

const ENV = { USERPROFILE: 'C:\\Users\\me' }

const world = (on: On, env: Record<string, string> = ENV, exists = false, listsItself = false) => {
  mock.env(on, env)
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  // No folder of the made-up project is on disk: each lists as empty unless a test lists it. One that cannot be listed is denied,
  // whatever fs.exists answers.
  on('fs.exists', () => ({ value: exists }))
  if (!listsItself) {
    on('fs.list', () => ({ value: [] }))
  }
}

// Found in the 0.8 hardening audit: a wildcard that writes no credential name (cat *, cat prod*) is tried against the folder's files.
const LISTED: Record<string, string[]> = {
  'c:/repos/app': ['.env', 'README.md', 'main.tf', 'prod.tfvars', 'notes.txt', 'docs', 'deploy'],
  'c:/repos/app/deploy': ['server.key', 'run.sh'],
  'c:/repos/app/docs': ['README.md', 'intro.md'],
  'c:/repos/app/web': ['.env', 'index.html'],
  // Slow to match one by one: many long names, none a credential's, and a few that are but do not match.
  'c:/repos/app/big': [...Array.from({ length: 1000 }, (_, i) => `${'a'.repeat(200)}${i}.txt`), ...Array.from({ length: 20 }, (_, i) => `${'a'.repeat(200)}${i}.pem`)],
  'c:/repos/app/huge': Array.from({ length: 2001 }, (_, i) => `f${i}.txt`),
}
const ON_DISK = [
  ['Bash', 'cat prod*', false],
  ['Bash', 'cat *', false],
  ['Bash', 'head -3 p*', false],
  ['Bash', 'cat deploy/*', false],
  ['Bash', 'cat deploy/s*', false],
  ['Bash', 'cd deploy && cat *', false],
  ['Bash', 'cd docs/../deploy; tail ser*', false],
  ['Bash', 'grep -i password pro*', false],
  ['PowerShell', 'Get-Content *', false],
  ['PowerShell', 'gc prod*', false],
  ['PowerShell', 'gc ?env', false],
  ['PowerShell', 'Get-Content deploy\\*', false],
  ['Monitor', 'tail -f prod*', false],
  ['mcp__terminal__run_in_terminal', 'cat *', false],
  ['Bash', 'cat README*', true],
  ['Bash', 'cat ma*', true],
  ['Bash', 'cat n*', true],
  ['Bash', 'cat docs/*', true],
  // Which folder a read runs in is not followed: after a cd the wildcard is tried in the starting folder too.
  ['Bash', 'cd docs && cat *', false],
  ['Bash', 'cd nowhere; cat *', false],
  ['Bash', 'cd docs && cat intro*', true],
  ['Bash', 'grep -rn TODO docs/*', true],
  ['PowerShell', 'gc docs\\*', true],
  ['PowerShell', 'Get-Content READ*', true],
  // A dot file counts under Bash too: dotglob, or a PowerShell inside it, takes it.
  ['Bash', 'cat web/*', false],
  ['Bash', 'shopt -s dotglob; cat web/*', false],
  ['Bash', 'cd web && shopt -s dotglob && cat *', false],
  ['Bash', "pwsh -c 'Get-Content web/*'", false],
  ['Bash', 'cat web/in*', true],
  ['Bash', `cat big/${'*a'.repeat(100)}*z`, true],
  // More files than are checked: denied.
  ['Bash', 'cat huge/f*', false],
  // 0.10: a recursive search or upload of a folder that holds a credential file reads it, unless a filter leaves it out.
  ['Bash', 'grep -r TODO .', false],
  ['Bash', 'grep -rn TODO', false],
  ['Bash', 'grep -r TODO web', false],
  ['Bash', 'grep -r --exclude-dir node_modules TODO', false],
  ['Bash', 'cd deploy && grep -R x .', false],
  ['PowerShell', 'findstr /s /i TODO *.*', false],
  ['PowerShell', 'Get-ChildItem -Recurse | Select-String TODO', false],
  ['PowerShell', 'gci -r -Exclude *.md | sls TODO', false],
  ['Bash', 'aws s3 sync . s3://bucket/site', false],
  ['Bash', 'aws s3 cp . s3://bucket/site --recursive', false],
  ['Bash', 'aws s3 sync web s3://bucket/site --exclude "*.tf"', false],
  ['Bash', 'grep -r --include=*.ts TODO .', true],
  ['Bash', 'grep -r TODO docs', true],
  ['Bash', 'grep -r -l TODO .', true],
  // Dec 13: rg, ag, ack and git grep are read as grep -r; .gitignore may not name the file, or it may be tracked.
  ['Bash', 'rg TODO', false],
  ['PowerShell', 'rg TODO .', false],
  ['Bash', 'rg TODO deploy', false],
  ['Bash', 'cd deploy && rg TODO', false],
  ['Bash', 'rg --hidden TODO web', false],
  ['Bash', 'ag TODO', false],
  ['PowerShell', 'ack TODO deploy', false],
  ['Bash', 'ugrep -r TODO web', false],
  ['Bash', 'git grep TODO', false],
  ['Bash', 'git grep TODO HEAD', false],
  ['Bash', 'git grep TODO HEAD~2 -- deploy', false],
  ['Bash', 'git grep -n TODO -- .', false],
  ['Bash', 'rg TODO docs', true],
  ['PowerShell', 'rg -n TODO docs', true],
  ['Bash', "rg -g '*.ts' TODO", true],
  ['Bash', "rg -g '*.md' -g '!README.md' TODO", true],
  ['Bash', 'rg -l TODO', true],
  ['Bash', 'ag TODO docs', true],
  ['Bash', 'git grep TODO -- docs', true],
  ['Bash', 'git grep TODO main -- docs', true],
  ['Bash', 'git grep -l TODO', true],
  // Dec 13 review: rg's last matching glob decides; ag's -f and -t take no value; git -C and --work-tree move the search.
  ['Bash', "rg -g '!prod.tfvars' -g '*.tfvars' KEY", false],
  ['Bash', "rg --hidden -g '!.env' -g '.env' KEY", false],
  ['Bash', 'ag -f KEY deploy', false],
  ['PowerShell', 'ag -t KEY deploy', false],
  ['Bash', 'pt -f KEY deploy', false],
  ['Bash', 'ack --match KEY deploy', false],
  ['Bash', 'ag -f KEY docs', true],
  ['Bash', 'git -C deploy grep -e .', false],
  ['Bash', 'git --work-tree=deploy grep x', false],
  ['Bash', 'git --work-tree deploy grep x', false],
  ['Bash', 'git -C $DIR grep x', false],
  ['Bash', 'git -C docs grep TODO', true],
  ['PowerShell', 'git -C docs grep TODO', true],
  ['PowerShell', 'findstr /s TODO *.ts', true],
  ['PowerShell', 'gci -r -Include *.ts | sls TODO', true],
  ['PowerShell', 'gci docs -Recurse | sls TODO', true],
  ['Bash', 'aws s3 sync . s3://bucket/site --exclude .env --exclude "*.tfvars"', true],
  ['Bash', 'aws s3 sync . s3://bucket/site --exclude "*" --include "*.html"', true],
  ['Bash', 'aws s3 sync docs s3://bucket/site', true],
  ['Bash', 'aws s3 sync s3://bucket/site .', true],
  // 0.10 hostile review: the working folder under other names, or one that cannot be resolved.
  ['Bash', 'aws s3 sync ${PWD} s3://bucket/site', false],
  ['PowerShell', 'aws s3 sync $pwd s3://bucket/site', false],
  ['PowerShell', 'aws s3 sync .\\ s3://bucket/site', false],
  ['Bash', 'aws s3 sync $SRC s3://bucket/site', false],
  ['Bash', 'grep -r TODO $PWD', false],
  ['Bash', 'grep -d recurse TODO web', false],
  ['PowerShell', 'gci -Depth 2 web | sls TODO', false],
  ['PowerShell', 'gci -Depth 2 docs | sls TODO', true],
] as const

for (const [tool, command, isAllowed] of ON_DISK) {
  test(`with the folder listed, ${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 60)}`, async ($, on) => {
    const started = Date.now()
    world(on, ENV, false, true)
    on('fs.list', (_, e) => {
      // On Linux and macOS the engine reads C:\repos\app as a relative path and puts its own folder in front.
      const path = e.path.replace(/\\/g, '/').replace(/\/$/, '').toLowerCase()
      const names = LISTED[Object.keys(LISTED).find(dir => path === dir || path.endsWith(dir.slice(2))) ?? '']

      if (names === undefined) {
        throw new Error('ENOENT')
      }

      return { value: names.map(name => ({ name, kind: 'file' as const, size: 1, mtimeMs: 0, isLink: false })) }
    })
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call({ tool, command } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    // CI runs about 2.5 times slower than a desktop, where this takes under a second.
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}

test('64 KB of spaces and operators is read quickly', async ($, on) => {
  world(on)
  on('tool.call', { tool: ['PowerShell'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  for (const command of [`$${' '.repeat(65_000)}||`, `${' '.repeat(32_000)}(${' '.repeat(32_000)}x`, `"${' '.repeat(65_000)}`, `-join${' '.repeat(65_000)};`]) {
    const started = Date.now()

    await $.tool.call({ tool: 'PowerShell', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})

for (const [id, command] of [
  ['T01', `$${' '.repeat(60_000)}||`],
  ['T02', `${' '.repeat(30_000)}${'('.repeat(1)}${' '.repeat(30_000)}x`],
  ['T03', `$${' a'.repeat(30_000)}||`],
  ['T04', `x;${'$'.repeat(60_000)}`],
  ['T05', `($${'a'.repeat(30_000)}${' = @{}'.repeat(5_000)}`],
  ['T06', `@{${'='.repeat(60_000)}}`],
  ['T07', `(${'$a, '.repeat(5_000)}${'= @{'.repeat(7_000)}`],
  ['T08', `($h[${' '.repeat(30_000)}${'] = @{'.repeat(5_000)}`],
  ['T09', `${'% { $h=@{} } | '.repeat(4_000)}Write-Host`],
  ['T10', `${'$h = @{} | Write-Host;'.repeat(2_500)}`],] as const) {
  test(`PROBE ${id} is fast`, async ($, on) => {
    world(on)
    on('tool.call', { tool: ['PowerShell'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const started = Date.now()

    await $.tool.call({ tool: 'PowerShell', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

// One test per command and tool: together the 32 calls came close to the engine's 5 s limit for a test on CI.
for (const command of [
  `set ${'-a '.repeat(21_000)}`,
  `curl ${'-vvvvvvvv'.repeat(7_000)}X $GITHUB_TOKEN`,
  `env ${'-i '.repeat(21_000)}`,
  `${' '.repeat(30_000)}"set"${' '.repeat(30_000)}`,
  `cat ${'A~1/'.repeat(16_000)}`,
  `${'"set";'.repeat(10_000)}`,
  // Each cd, env -C and pwsh -wd is a folder the command is read in again.
  'cd a; pwsh -wd b '.repeat(3_700),
  'pwsh -wd a -c "b" '.repeat(3_500),
  'pwsh -wd a pwsh -c "x < y" '.repeat(2_400),
  'pwsh -wd a '.repeat(5_800),
  'env -C a '.repeat(7_000),
  'env -C a cat b; '.repeat(4_000),
  // sudo is dropped by the statement parser: its flags and their values lead the stage.
  `sudo ${'-u a '.repeat(12_000)}env`,
  'git grep '.repeat(6_500),
  '{ "env" }'.repeat(7_000),
  'ps -u e '.repeat(8_000),
  `if ${' '.repeat(60_000)}(`,
]) {
  for (const tool of ['Bash', 'PowerShell'] as const) {
    test(`AUDIT 64 KB of flags, quotes and short names is read quickly, ${tool}: ${short(command)}`, async ($, on) => {
      world(on)
      on('tool.call', { tool: ['PowerShell', 'Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

      const started = Date.now()

      await $.tool.call({ tool, command })
      expect(Date.now() - started).toBeLessThan(5_000)
    })
  }
}

test('cd words that are spellings of one name are judged quickly', async ($, on) => {
  on('session.cwd', () => ({ value: '/srv' }))
  on('fs.list', () => ({ value: [] }))
  on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  const names = Array.from({ length: 16 }, (_, i) => [...'libdeepx'].map((char, at) => ((i >> at) & 1 ? char.toUpperCase() : char)).join(''))
  const began = Date.now()

  await $.tool.call({ tool: 'Bash', command: `${Array.from({ length: 8 }, (_, i) => `cd ${names[2 * i]} ${names[2 * i + 1]}; `).join('')}cat Lib/a.ts` })
  expect(Date.now() - began).toBeLessThan(4_000)
})
