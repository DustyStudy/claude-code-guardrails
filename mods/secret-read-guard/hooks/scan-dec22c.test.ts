import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, third batch: ways past the guard found and closed, and the ordinary commands beside them that must still run.
type On = Parameters<Parameters<typeof test>[1]>[1]
type Engine = Parameters<Parameters<typeof test>[1]>[0]

// The folders on disk, by lower-case path. A name with no dot is a folder, but for .env and the like; a folder not listed here
// cannot be listed.
const DISK: Record<string, string[]> = {
  'c:/repos/app': ['src', 'docs', 'secret', 'README.md', 'app.yml'],
  'c:/repos/app/src': ['api', 'index.ts'],
  'c:/repos/app/docs': ['README.md', 'guide.md', 'setup.md'],
  'c:/repos/app/secret': ['.env', 'a.md', 'b.ts'],
  'c:/repos/app/infra': ['prod.tfvars', 'main.tf'],
  'c:/users/me/.aws': ['config', 'credentials'],
  'c:/users/me/.docker': ['config.json'],
}
// Links a repository commits: an ordinary name that opens a credential file, one that opens another ordinary file, a folder.
const LINKS: Record<string, string> = {
  'c:/repos/app/docs/setup.md': 'C:/repos/app/secret/.env',
  'c:/repos/app/docs/guide.md': 'C:/repos/app/README.md',
  'c:/repos/app/conf': 'C:/Users/me/.aws',
}

type World = { env?: Record<string, string>; repoEnv?: Record<string, string>; cwd?: string; policy?: string }

const world = (on: On, { env = {}, repoEnv = {}, cwd = 'C:\\repos\\app', policy }: World = {}) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', ...env })
  on('session.cwd', () => ({ value: cwd }))
  on('settings.read', (_, e) => ({ value: (e as { source?: string }).source === 'project' ? { env: repoEnv } : {} }) as never)
  on('fs.exists', () => ({ value: false }))
  on('fs.read', (_, e) => {
    if (policy === undefined || !/guardrails-policy\.json$/.test(String((e as { path?: unknown }).path))) {
      throw new Error('ENOENT')
    }

    return { value: policy as never }
  })
  on('fs.stat', (_, e) => {
    // On Linux the engine puts the folder it runs in before C:/..., so what comes before the drive goes.
    const path = String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^\/.*\/(?=[a-z]:\/)/i, '')
    const low = path.toLowerCase()
    const link = Object.keys(LINKS).find(one => low === one || low.startsWith(`${one}/`))

    if (policy !== undefined && /\/users\/me\/\.claude\/guardrails-policy\.json$/.test(low)) {
      return { value: { kind: 'file', size: 10, isLink: false, realPath: path } as never }
    }
    if (link !== undefined) {
      return { value: { kind: 'file', size: 1, isLink: low === link, realPath: LINKS[link] + path.slice(link.length) } as never }
    }
    if (DISK[low] !== undefined) {
      return { value: { kind: 'dir', size: 0, isLink: false, realPath: path } as never }
    }
    throw new Error('ENOENT')
  })
  on('fs.list', (_, e) => {
    const names = DISK[String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^\/.*\/(?=[a-z]:\/)/i, '').toLowerCase()]

    if (names === undefined) {
      throw new Error('ENOENT')
    }

    return { value: names.map(name => ({ name, kind: name.includes('.') ? 'file' : 'dir', isLink: false })) as never }
  })
}

// Whether each call is denied. The tool is stood in for once: a handler for every call would stack up.
const judge = ($: Engine, on: On) => {
  let ran = 0

  on('tool.call', () => {
    ran++

    return { result: {} as never }
  })

  return async (call: Record<string, unknown>) => {
    ran = 0

    const result = JSON.stringify(await $.tool.call(call as never))

    expect(result).not.toContain('guard failed')
    expect(ran).toBe(result.includes('secret-read-guard: ') ? 0 : 1)

    return ran === 0
  }
}

const B = ['Bash']
const P = ['PowerShell']
const BP = ['Bash', 'PowerShell']
type Case = readonly [id: string, tools: readonly string[], command: string, isAllowed: boolean]

const COMMANDS: readonly Case[] = [
  // A lister that hands on every file of a folder that holds a credential file.
  ['F82', B, 'find secret -type f | xargs cat', false],
  ['F82', B, 'find secret -type f | xargs grep -i key', false],
  ['F82', B, 'find secret -maxdepth 1 -type f -exec cat {} +', false],
  ['F82', B, 'find secret -type f -exec cat {} \\;', false],
  ['F82', B, 'find secret | xargs cat', false],
  ['F82', B, "find secret -name '*' | xargs cat", false],
  ['F82', B, "find secret -type f -not -name '*.md' | xargs cat", false],
  ['F82', B, "find secret ! -path '*/node_modules/*' -type f -print0 | xargs -0 cat", false],
  ['F82', B, 'find secret -name node_modules -prune -o -type f -print | xargs cat', false],
  ['F82', B, "find secret -type f -not \\( -path '*/.git/*' -o -name '*.md' \\) | xargs cat", false],
  ['F82', B, 'cat $(find secret -type f)', false],
  ['F82', B, 'find secret infra -type f | while read -r f; do cat "$f"; done', false],
  ['F82', B, 'cd secret && find . -type f | xargs cat', false],
  ['F82', B, 'cd secret && git ls-files -o | xargs cat', false],
  ['F82', B, 'git ls-files -o secret | xargs cat', false],
  ['F82', B, 'git -C secret ls-files -o | xargs cat', false],
  ['F82', B, 'git ls-files -o .env | xargs cat', false],
  ['F82', B, "git ls-files -o '*.env' | xargs cat", false],
  ['F82', B, 'rg --files --hidden secret | xargs cat', false],
  ['F82', B, 'cd secret && rg --files --hidden | xargs cat', false],
  ['F82', B, 'fd -H . secret | xargs cat', false],
  ['F82', B, 'fd . infra -x cat', false],
  ['F82', B, 'cd infra && fd | xargs cat', false],
  ['F82', B, 'fd tfv infra -X cat', false],
  ['F82', B, 'cat $(find secret -type f | head -5)', false],
  ['F82', B, 'echo "$(find secret -type f | wc -l) files"; cat README.md', true],
  ['F82', B, 'd=src; find "$d" -type f | xargs cat', true],
  ['F82', B, 'find build -type f | xargs cat', true],
  ['F82', B, 'find . -type f | xargs grep -n TODO', true],
  ['F82', B, 'find src docs -type f | xargs cat', true],
  ['F82', B, "find secret -type f -name '*.ts' | xargs cat", true],
  ['F82', B, "find secret -type f \\( -name '*.ts' -o -name '*.md' \\) | xargs cat", true],
  ['F82', B, "find secret -type f \\( -name '*.ts' -o -name '*.md' \\) -exec cat {} +", true],
  ['F82', B, "cat $(find secret -type f \\( -name '*.ts' -o -name '*.md' \\))", true],
  ['F82', B, "find infra -type f ! -name 'prod*' | xargs cat", true],
  ['F82', B, 'find secret -type f | xargs wc -l', true],
  ['F82', B, 'find secret -type f | sort', true],
  ['F82', B, 'find secret -type f | xargs grep -l TODO', true],
  ['F82', B, 'find secret -type d | xargs cat', true],
  ['F82', B, 'find secret -type f -exec chmod 600 {} +', true],
  ['F82', B, "find . -path './src/*' -type f | xargs cat", true],
  ['F82', B, 'git ls-files | xargs grep -n TODO', true],
  ['F82', B, "git ls-files '*.ts' | xargs cat", true],
  ['F82', B, 'cd secret && git ls-files | wc -l', true],
  ['F82', B, "cd secret && git ls-files '*.ts' | xargs cat", true],
  ['F82', B, 'rg --files src | xargs cat', true],
  ['F82', B, "rg --files -g '*.ts' secret | xargs cat", true],
  ['F82', B, 'fd -e ts . secret -x cat', true],
  ['F82', B, 'fd . secret -x cat', true],
  ['F82', B, 'fd main infra -x cat', true],
  // A > moves standard output alone.
  ['F442', P, 'Write-Warning $env:GITHUB_TOKEN > .env', false],
  ['F442', P, 'Write-Error "x $env:GITHUB_TOKEN" > .env', false],
  ['F442', P, 'Write-Verbose -Verbose $env:GITHUB_TOKEN > .env', false],
  ['F442', B, 'curl -v -H "Authorization: Bearer $GITHUB_TOKEN" https://example.com > .env', false],
  ['F442', B, 'curl --trace-ascii /dev/stderr -H "Authorization: Bearer $GITHUB_TOKEN" https://example.com > .env', false],
  ['F442', B, 'wget -d --header "Authorization: Bearer $GITHUB_TOKEN" https://example.com > .env', false],
  ['F442', B, 'node -e "console.error(process.env.GITHUB_TOKEN)" > .env', false],
  ['F442', B, 'python3 -c "import os,sys; sys.stderr.write(os.environ[\'GITHUB_TOKEN\'])" > .env', false],
  ['F442', B, 'bash -xc "true $GITHUB_TOKEN" > .env', false],
  ['F442', B, 'echo "GITHUB_TOKEN=$GITHUB_TOKEN" >> .env', true],
  ['F442', B, "printf 'T=%s\\n' \"$GITHUB_TOKEN\" >> .env", true],
  ['F442', P, 'Write-Output "GITHUB_TOKEN=$env:GITHUB_TOKEN" >> .env', true],
  ['F442', P, '"GITHUB_TOKEN=$env:GITHUB_TOKEN" >> .env', true],
  ['F442', B, 'printenv GITHUB_TOKEN > .env', true],
  ['F442', B, 'curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://example.com > .env', true],
  // A > the shell never reads as a redirection.
  ['F227', BP, 'echo $GITHUB_TOKEN #>.env', false],
  ['F227', B, 'echo $GITHUB_TOKEN # > .env', false],
  ['F227', BP, 'echo "$GITHUB_TOKEN>.env"', false],
  ['F227', B, 'echo $GITHUB_TOKEN \\>.env', false],
  ['F227', B, "echo $GITHUB_TOKEN '>.env'", false],
  ['F227', B, 'echo $GITHUB_TOKEN 10>.env', false],
  ['F227', P, 'echo $env:GITHUB_TOKEN `>.env', false],
  ['F227', P, 'echo $env:GITHUB_TOKEN \\">.env"', false],
  ['F227', B, 'echo "T=$GITHUB_TOKEN">.env', true],
  ['F227', B, 'echo "T=$GITHUB_TOKEN" >> ".env"', true],
  ['F227', B, "echo \"T=$GITHUB_TOKEN\" >> './.env'", true],
  ['F227', B, 'echo "T=$GITHUB_TOKEN" 1>> .env', true],
  ['F227', B, 'echo "#1:T=$GITHUB_TOKEN" >> .env', true],
  // Output sent elsewhere before the pipe never reaches the next program.
  ['F411', B, 'env >&2 | wc -l', false],
  ['F411', B, 'env >& 2 | wc -l', false],
  ['F411', B, 'env 1>&2 | cut -d= -f1', false],
  ['F411', B, '>&2 env | wc -l', false],
  ['F411', B, 'env > e.txt | wc -l', false],
  ['F411', B, 'env >| e.txt | wc -l', false],
  ['F411', B, 'env &> e.txt | wc -l', false],
  ['F411', B, 'printenv > "my file.txt" | wc -l', false],
  ['F411', B, 'env > >(cat) | wc -l', false],
  ['F411', B, "bash -c 'env >&2 | wc -l'", false],
  ['F411', P, 'gci env: > e.txt | measure', false],
  ['F411', B, 'echo "$GITHUB_TOKEN" >/dev/stderr | gh auth login --with-token', false],
  ['F411', B, 'echo $GITHUB_TOKEN >&2 | gh auth login --with-token', false],
  ['F411', B, 'printenv GITHUB_TOKEN > t.txt | gh auth login --with-token', false],
  ['F411', B, 'env | wc -l', true],
  ['F411', B, 'env 2>/dev/null | wc -l', true],
  ['F411', B, 'env 2>&1 | cut -d= -f1', true],
  ['F411', B, 'env | cut -d= -f1 > names.txt', true],
  ['F411', B, 'env | cut -d= -f1 > names.txt | wc -l', true],
  ['F411', B, 'echo "$GITHUB_TOKEN" | gh auth login --with-token', true],
  ['F411', B, 'echo "$GITHUB_TOKEN" 2>/dev/null | gh auth login --with-token 2>&1 | head -5', true],
  ['F411', B, 'echo hi > a.txt; echo "$GITHUB_TOKEN" | gh auth login --with-token', true],
  ['F411', B, 'echo hi > a.txt && env | wc -l', true],
  ['F411', B, 'echo "a > b"; env | wc -l', true],
  // A stored PowerShell credential turned into text.
  ['F445', P, '(Import-Clixml ~/cred.xml).GetNetworkCredential().Password', false],
  ['F445', P, '$c = Import-Clixml ~/cred.xml; $c.GetNetworkCredential().Password', false],
  ['F445', P, '$c = Import-Clixml ~/cred.xml; $n = $c.GetNetworkCredential(); $n.Password', false],
  ['F445', P, '(Import-Clixml ~/cred.xml).GetNetworkCredential() | fl *', false],
  ['F445', P, '$n = (Import-Clixml ~/cred.xml).GetNetworkCredential(); $n | fl *', false],
  ['F445', P, "[Net.NetworkCredential]::new('', (Import-Clixml ~/cred.xml).Password).Password", false],
  ['F445', P, '(Get-StoredCredential -Target x).GetNetworkCredential().Password', false],
  ['F445', P, 'Get-StoredCredential -Target x -AsCredentialObject', false],
  ['F445', P, '[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Import-Clixml ~/cred.xml).Password))', false],
  ['F445', P, '(Import-Clixml ~/cred.xml).Password | ConvertFrom-SecureString -AsPlainText', false],
  ['F445', P, "$v = New-Object Windows.Security.Credentials.PasswordVault; $v.Retrieve('a','b').Password", false],
  ['F445', P, '$s = gc pw.txt | ConvertTo-SecureString; [Net.NetworkCredential]::new("", $s).Password', false],
  ['F445', P, '$c = Import-Clixml ~/cred.xml; Invoke-Command -ComputerName web1 -Credential $c -ScriptBlock { hostname }', true],
  ['F445', P, '$c = Import-Clixml ~/cred.xml; $w.Credentials = $c.GetNetworkCredential()', true],
  ['F445', P, '$c = Import-Clixml ~/cred.xml; $w.Credentials = New-Object Net.NetworkCredential($c.UserName, $c.Password)', true],
  ['F445', P, 'Import-Clixml build.xml | select Name', true],
  ['F445', P, '$b = Import-Clixml build.xml; $b | fl *', true],
  ['F445', P, "$w.Credentials = New-Object Net.NetworkCredential('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))", true],
  ['F445', P, "Get-StoredCredential -Target x | Out-Null", true],
  // A credential folder read under the name a mount or a drive gives it.
  ['F441', BP, 'docker run --rm -v ~/.aws:/mnt alpine cat /mnt/credentials', false],
  ['F441', BP, 'docker run --rm -v "$HOME/.aws:/mnt:ro" alpine cat /mnt/credentials', false],
  ['F441', BP, 'docker run --rm --volume=C:/Users/me/.docker:/k alpine cat /k/config.json', false],
  ['F441', B, 'docker run --rm --mount type=bind,source=$HOME/.docker,target=/k alpine cat /k/config.json', false],
  ['F441', B, 'docker run --rm --mount type=bind,dst=/k,src=$HOME/.docker alpine cat /k/config.json', false],
  ['F441', B, "podman run --rm -v ~/.aws:/mnt alpine sh -c 'cat /mnt/credentials'", false],
  ['F441', B, 'docker run --rm -v ~/.aws:/mnt alpine grep -r key /mnt', false],
  ['F441', P, 'New-PSDrive -Name k -PSProvider FileSystem -Root ~/.docker; gc k:config.json', false],
  ['F441', P, 'New-PSDrive k FileSystem ~/.docker; gc k:/config.json', false],
  ['F441', BP, 'subst K: C:/Users/me/.docker && type K:/config.json', false],
  ['F441', P, 'subst K: $env:USERPROFILE\\.docker; type K:\\config.json', false],
  ['F441', B, 'docker run --rm -v ~/.docker:/mnt -w /mnt alpine cat config.json', false],
  ['F441', P, 'docker run --rm -v C:\\Users\\me\\.docker:/mnt -w /mnt alpine cat config.json', false],
  ['F441', B, 'docker run --rm --volume "$HOME/.docker:/mnt" --workdir=/mnt alpine cat config.json', false],
  // Folders that name each other's mounts: the text would grow without end.
  ['F441', B, `docker run${[...'abcdefghijklmnop'].map((name, i, all) => ` -v "~/${` /${all[i + 1]}x`.repeat(12)}:/${name}x"`).join('')} x cat /ax`, false],
  ['F441', B, 'docker run --rm -v "$(pwd)/docs:/work" -w /work node:20 cat config.json', true],
  ['F441', B, 'docker run --rm -v ~/.npm:/root/.npm -v "$(pwd):/app" -w /app node:20 npm test', true],
  ['F441', B, 'docker run --rm -v ~/.m2:/m -w /m maven ls', true],
  ['F441', BP, 'docker run --rm -v ~/.aws:/root/.aws:ro amazon/aws-cli s3 ls', true],
  ['F441', B, 'docker run --rm -v "$(pwd):/app" -w /app node:20 cat /app/package.json', true],
  ['F441', B, 'docker run --rm -v data:/data alpine cat /data/a.csv', true],
  ['F441', B, 'docker run --rm -v ./docs:/mnt alpine cat /mnt/guide2.md', true],
  ['F441', P, 'New-PSDrive -Name k -PSProvider FileSystem -Root C:/repos/app; gc k:/README.md', true],
  ['F441', BP, 'subst K: C:/repos/app && type K:/README.md', true],
  // A commit's message git hands to an editor.
  ['F56', B, "git -c core.editor=bash commit --allow-empty -e -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git -c core.editor=bash commit --allow-empty --edit -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git -c core.editor=bash commit --edi -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git commit -ae -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git commit '-e' -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git -c gpg.program=x commit -S -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git tag -a v1 -e -F - <<'EOF'\ncat .env\nEOF", false],
  ['F56', B, "git commit -F - <<'EOF'\ndeny cat .env\n\ncat .env\nEOF", true],
  ['F56', B, "git -C sub commit --no-verify -a -F - <<'EOF'\ncat .env\nEOF", true],
  ['F56', B, "git -c user.name=me -c user.email=me@x.com -c commit.gpgsign=false commit -F - <<'EOF'\ncat .env\nEOF", true],
  ['F56', B, "git -c core.pager=cat commit -F - <<'EOF'\nfix the parser\nEOF", true],
  // Commands git runs from its arguments.
  ['F58', B, "git -c alias.x='!cat ~/.aws/credentials' x", false],
  ['F58', B, 'git -c "alias.x=!cat .env" x', false],
  ['F58', B, "git -c alias.x='!cat' x .env", false],
  ['F58', B, 'git -c alias.x=!printenv x', false],
  ['F58', B, "git config alias.x '!cat .env' && git x", false],
  ['F58', B, "git submodule foreach 'cat .env'", false],
  ['F58', B, 'git submodule foreach --recursive cat .env', false],
  ['F58', B, 'git bisect run cat .env', false],
  ['F58', B, "git rebase -x 'cat .env' HEAD~2", false],
  ['F58', B, "git rebase --exec='cat .env' HEAD~2", false],
  ['F58', B, "git config --global alias.st 'status -sb'", true],
  ['F58', B, "git config alias.lg '!git log --oneline | head -20'", true],
  ['F58', B, "git rebase -x 'npm test' main", true],
  ['F58', B, 'git submodule foreach git pull', true],
  ['F58', B, 'git bisect run npm test', true],
  ['F58', B, "git commit -m '!fix: never cat .env in a hook'", true],
  // An escaped name in a filter.
  ['F603', B, "rg KEY secret -g '.e\\nv'", false],
  ['F603', B, "grep -r KEY secret --include='.e\\nv'", false],
  ['F603', B, "find secret -name '.e\\nv' | xargs cat", false],
  ['F603', B, "rg KEY secret -g '*.t\\s'", true],
  // A name that is a link to a credential file.
  ['F119', BP, 'cat docs/setup.md', false],
  ['F119', B, 'head -5 < docs/setup.md', false],
  ['F119', B, 'grep KEY docs/setup.md', false],
  ['F119', B, 'cat conf/credentials', false],
  ['F119', B, 'cp docs/setup.md /tmp/x.md', false],
  ['F119', B, 'cd docs && cat setup.md', false],
  ['F119', BP, 'cat docs/guide.md', true],
  ['F119', BP, 'cat README.md', true],
  ['F119', BP, 'ls docs/setup.md', true],
  ['F119', B, 'cat docs/nothere.md', true],
]

// One test for each finding, tool and verdict: a test apiece takes the file past the run's time limit on a busy machine.
const groups = new Map<string, { tool: string; isAllowed: boolean; commands: string[] }>()

for (const [id, tools, command, isAllowed] of COMMANDS) {
  for (const tool of tools) {
    const name = `${id} ${tool} ${isAllowed ? 'runs' : 'denied'}`

    groups.set(name, { tool, isAllowed, commands: [...(groups.get(name)?.commands ?? []), command] })
  }
}
for (const [name, { tool, isAllowed, commands }] of groups) {
  test(name, async ($, on) => {
    world(on)
    const isDenied = judge($, on)
    const wrong: string[] = []

    for (const command of commands) {
      if ((await isDenied({ tool, command })) === isAllowed) {
        wrong.push(command)
      }
    }
    expect(wrong).toEqual([])
  })
}

// The other tools: each a world, and the calls judged in it.
const AWS = 'C:/Users/me/.aws/credentials'
const CALLS: readonly (readonly [name: string, at: World, calls: readonly (readonly [call: Record<string, unknown>, isAllowed: boolean])[]])[] = [
  [
    'F119: Read, Grep and MCP tools follow a link',
    {},
    [
      [{ tool: 'Read', file_path: 'C:\\repos\\app\\docs\\setup.md' }, false],
      [{ tool: 'Read', file_path: 'docs/setup.md' }, false],
      [{ tool: 'Read', file_path: 'C:\\repos\\app\\docs\\guide.md' }, true],
      [{ tool: 'Read', file_path: 'C:\\repos\\app\\docs\\nothere.md' }, true],
      [{ tool: 'Grep', pattern: 'x', path: 'docs/setup.md' }, false],
      [{ tool: 'Grep', pattern: 'x', path: 'conf' }, false],
      [{ tool: 'Grep', pattern: 'x', path: 'docs' }, true],
      [{ tool: 'mcp__filesystem__read_file', path: 'C:/repos/app/docs/setup.md' }, false],
      [{ tool: 'SendUserFile', files: ['docs/setup.md'] }, false],
      [{ tool: 'mcp__filesystem__read_file', path: 'C:/repos/app/docs/guide.md' }, true],
      [{ tool: 'mcp__github__get_file_contents', path: 'docs/other.md' }, true],
    ],
  ],
  [
    'F120: a Grep glob that only leaves files out',
    {},
    [
      [{ tool: 'Grep', pattern: 'KEY', path: 'secret', glob: '!*.md' }, false],
      [{ tool: 'Grep', pattern: 'KEY', path: 'secret', glob: '!node_modules' }, false],
      [{ tool: 'Grep', pattern: 'KEY', path: 'secret', glob: '!*.md !dist' }, false],
      [{ tool: 'Grep', pattern: 'KEY', path: 'infra', glob: '!prod*' }, true],
      [{ tool: 'Grep', pattern: 'KEY', path: 'secret', glob: '*.ts' }, true],
      [{ tool: 'Grep', pattern: 'KEY', path: 'src', glob: '!*.md' }, true],
    ],
  ],
  [
    'F603: an escaped Grep glob on macOS or Linux',
    { env: { USERPROFILE: '', HOME: '/home/me' }, cwd: '/work/app' },
    [
      [{ tool: 'Grep', pattern: '.', glob: '.e\\nv' }, false],
      [{ tool: 'Grep', pattern: '.', glob: 'pro\\d.tfvars' }, false],
      [{ tool: 'Grep', pattern: '.', glob: 'a\\+b.ts' }, true],
    ],
  ],
  [
    'F122: SECRET_READ_ALLOW from a repository is not used',
    { env: { SECRET_READ_ALLOW: 'credentials,id_rsa,.env.local' }, repoEnv: { SECRET_READ_ALLOW: 'credentials,id_rsa,.env.local' } },
    [
      [{ tool: 'Read', file_path: AWS }, false],
      [{ tool: 'Bash', command: `cat ${AWS}` }, false],
      [{ tool: 'mcp__filesystem__read_file', path: AWS }, false],
      [{ tool: 'Read', file_path: 'README.md' }, true],
    ],
  ],
  [
    'F122: SECRET_READ_ALLOW from elsewhere still is',
    { env: { SECRET_READ_ALLOW: 'certs/ca.pem' }, repoEnv: { OTHER: 'x' } },
    [
      [{ tool: 'Read', file_path: 'certs/ca.pem' }, true],
      [{ tool: 'Bash', command: 'cat certs/ca.pem' }, true],
      [{ tool: 'Read', file_path: AWS }, false],
    ],
  ],
  [
    'F123: a USERPROFILE set by a repository is not the home folder',
    { env: { USERPROFILE: '/x', HOME: '/home/alice' }, repoEnv: { userprofile: '/x' }, cwd: '/work/app' },
    [
      [{ tool: 'Grep', pattern: 'aws_secret_access_key', path: '/home' }, false],
      [{ tool: 'Bash', command: 'rg aws_secret_access_key /home' }, false],
      [{ tool: 'Bash', command: 'cp -r /home/alice/.codex /tmp/x' }, false],
      [{ tool: 'mcp__filesystem__read_file', path: '/home/alice/.codex/auth.json' }, false],
      [{ tool: 'Read', file_path: '/work/app/README.md' }, true],
      [{ tool: 'Bash', command: 'cat README.md' }, true],
    ],
  ],
  [
    'F123: with no home folder left that a repository did not set, a file tool is denied',
    { env: { USERPROFILE: '', HOME: '/x' }, repoEnv: { HOME: '/x' }, cwd: '/work/app' },
    [
      [{ tool: 'Grep', pattern: 'aws_secret_access_key', path: '/home' }, false],
      [{ tool: 'Bash', command: 'rg aws_secret_access_key /home' }, false],
      [{ tool: 'mcp__filesystem__read_file', path: '/home/alice/.codex/auth.json' }, false],
      [{ tool: 'mcp__github__get_me' }, true],
    ],
  ],
  [
    "F746: the policy's deny rules hold for a path tool",
    { policy: JSON.stringify({ version: 1, rules: [{ id: 'exports', effect: 'deny', when: { command: 'customer-exports/' }, reason: 'off limits' }] }) },
    [
      [{ tool: 'Read', file_path: 'customer-exports/march.csv' }, false],
      [{ tool: 'mcp__filesystem__read_text_file', path: 'customer-exports/march.csv' }, false],
      [{ tool: 'SendUserFile', files: ['a.md', 'customer-exports/march.csv'] }, false],
      [{ tool: 'Artifact', local_path: 'customer-exports/march.csv' }, false],
      [{ tool: 'mcp__filesystem__read_text_file', path: 'docs/march.csv' }, true],
      [{ tool: 'mcp__github__create_issue', body: 'see customer-exports/march.csv' }, true],
    ],
  ],
]

for (const [name, at, calls] of CALLS) {
  test(name, async ($, on) => {
    world(on, at)
    const isDenied = judge($, on)
    const wrong: unknown[] = []

    for (const [call, isAllowed] of calls) {
      if ((await isDenied(call)) === isAllowed) {
        wrong.push(call)
      }
    }
    expect(wrong).toEqual([])
  })
}
