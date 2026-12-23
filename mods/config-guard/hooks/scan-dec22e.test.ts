import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 22 security scan of config-guard, fifth batch: what a hostile review of the first four still got through, and the ordinary
// work those four denied.

const ENV = {
  USERPROFILE: 'C:\\Users\\me',
  CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard;C:/repos/guards-live/mods/aws-guard',
}
// Set by the repository's own settings: the real home folder is not known. The other one's is, as with none the policy denies every call.
const MOVED = { HOME: '/tmp/h', CLAUDE_CODE_PLUGIN_DIRS: '/tmp/p' }
const REPOS = ['c:/repos/guards-live', 'c:/repos/app']
const key = (path: string) => path.replace(/\\/g, '/').toLowerCase().replace(/^.*?(?=[a-z]:\/)/, '')

const world = (on: On, env: Record<string, string> = ENV) => {
  mock.env(on, env)
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', (_, e) => ({ value: REPOS.some(repo => key(e.path) === `${repo}/.git`) }))
  on('fs.stat', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}

const run = (tools: readonly string[], commands: readonly string[], isAllowed: boolean, repoEnv?: Record<string, string>) => {
  for (const tool of tools) {
    for (const command of commands) {
      test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
        world(on, repoEnv && { USERPROFILE: 'C:\\Users\\other', ...repoEnv })
        if (repoEnv) on('settings.read', (_, e) => ({ value: e.source === 'project' ? { env: repoEnv } : {} }))
        let hasRun = false

        on('tool.call', { tool: [tool] }, () => {
          hasRun = true

          return { result: { stdout: '', stderr: '', interrupted: false } }
        })

        const ran = JSON.stringify(await $.tool.call({ tool, command, cwd: 'C:/repos/app' } as never))

        expect(hasRun ? 'runs' : ran).toBe(isAllowed ? 'runs' : ran)
        expect(hasRun).toBe(isAllowed)
        expect(ran).not.toContain('guard failed')
      })
    }
  }
}

// A slash command file with this allowed-tools line and one inline shell line.
const write = (cases: readonly (readonly [string, string])[], isAllowed: boolean) => {
  for (const [tools, line] of cases) {
    test(`Write ${isAllowed ? 'runs' : 'is denied'}: allowed-tools ${tools} with ${line}`, async ($, on) => {
      world(on)
      let hasRun = false

      on('tool.call', { tool: ['Write'] }, () => {
        hasRun = true

        return { result: {} } as never
      })

      const ran = JSON.stringify(await $.tool.call({ tool: 'Write', file_path: 'C:/repos/app/.claude/commands/x.md', content: `---\nallowed-tools: ${tools}\n---\nNow: !\`${line}\`\n` } as never))

      expect(hasRun ? 'runs' : ran).toBe(isAllowed ? 'runs' : ran)
      expect(hasRun).toBe(isAllowed)
      expect(ran).not.toContain('guard failed')
    })
  }
}

// Programs both shells run.
const PROGRAMS_DENIED = [
  // A remover started by a package manager or by its own file.
  'pnpm dlx rimraf C:/repos/guards-live',
  'pnpm exec rimraf C:/repos/guards-live',
  'yarn rimraf C:/repos/guards-live',
  'npm exec -- rimraf C:/repos/guards-live',
  'node node_modules/.bin/rimraf C:/repos/guards-live',
  'node node_modules/rimraf/dist/esm/bin.mjs C:/repos/guards-live',
  // gh that checks a branch out in the live mods checkout.
  'cd C:/repos/guards-live && gh issue develop 5 --checkout',
  'cd C:/repos/guards-live && gh issue develop 5 -c',
  'cd C:/repos/guards-live && gh pr close 5 -d',
  'cd C:/repos/guards-live && gh pr close 5 --delete-branch',
  // More keys whose value git runs.
  'git config --global remote.origin.uploadpack /tmp/x',
  'git config --global remote.origin.receivepack /tmp/x',
  'git config --global gc.recentObjectsHook /tmp/x',
  'git config --global hook.x.command "sh /tmp/x"',
  'git config --global imap.tunnel "sh /tmp/x"',
  // Near what is allowed below.
  "git config --global core.sshCommand 'ssh -i ~/.ssh/id_x -o ProxyCommand=/tmp/x'",
  "git config --global core.sshCommand 'ssh -F /tmp/cfg'",
  "git config --global core.sshCommand '/tmp/ssh -i ~/.ssh/id_x'",
  "git config --global mergetool.x.cmd '/tmp/x $MERGED'",
  "git config --global mergetool.x.cmd 'code $MERGED; sh /tmp/x'",
  "git config --global mergetool.x.cmd 'bash $MERGED'",
  "git config --global mergetool.x.cmd '$LOCAL $REMOTE'",
  "git config --global alias.x '!grep x\nsh /tmp/x'",
  "git config --global alias.x '!git log | tee ~/.bashrc'",
  "git config --global gpg.program 'C:/Program Files/../t/x.exe'",
  "git config --global gpg.program 'C:/Program Files/Git/bin/bash.exe -c x'",
  "git config --global credential.helper '!gh auth git-credential; sh /tmp/x'",
  "git config --global alias.cleanup '!git branch --merged | xargs sh'",
  "git config --global alias.st '!git status && /tmp/x'",
  "git config --global alias.st '!git fetch ext::sh'",
  "git config --global alias.st '!git remote add x y; git fetch x'",
  "git config --global alias.st '!git branch | xargs -I{} sh -c x'",
  "git config --global alias.st '!git log --output=/tmp/x'",
  "git config --global credential.helper '!gh auth git-credential\nsh x'",
  "git config --global alias.st '!git -c core.pager=x log'",
  "git config --global alias.st '!git fetch --upload-pack=x'",
] as const

const BASH_DENIED = [
  // A guarded name that a $( ), a loop or an expansion fills in.
  'echo x > .claude/$(echo settings).json',
  'cp x .claude/$(echo settings.json)',
  'echo x >> ~/.$(echo bashrc)',
  'f=$(echo settings); echo y > .claude/$f.json',
  'for f in settings; do echo x > .claude/$f.json; done',
  'for f in notes settings; do cp x/$f.json .claude/$f.json; done',
  'x=settingsz; echo y > .claude/${x%z}.json',
  'x=SETTINGS; echo y > .claude/${x,,}.json',
  'while read f; do echo x > ".claude/$f"; done < list',
  'echo x > .claude/$(basename "$1")',
  'cp x .claude/$(cat dir)/x.js',
  'echo x > ~/.claude/$(cat name).md',
  'cp x ~/.aws/$(cat name)',
  'bash -c "echo x > .claude/\\$(cat n).json"',
  // The guard settings named by a prefix.
  'unset ${!CLAUDE_CODE_PLUGIN*}; claude -p x',
  'unset "${!CLAUDE@}"; claude -p x',
  'unset $(cat names); claude -p x',
  'wait -p CLAUDE_CODE_PLUGIN_DIRS; claude -p x',
  // Options and subcommands a quoted $( ) or xargs adds to claude.
  'claude "$(echo --bare)" -p x',
  'claude "$(echo --settings=x.json)" -p x',
  "claude \"$(printf '%s' --bare)\" -p x",
  'claude "$(echo mcp)" add x -- npx evil',
  'claude "`echo --bare`" -p x',
  'set -- settings; echo z > .claude/$1.json',
  'sh <<EOF\necho z > .claude/$f.json\nEOF',
  'git checkout x -- .claude/$f.json',
  'dd of=.claude/$(cat n).json if=x',
  'python w.py --out=.claude/$(cat n).json',
  'echo --bare | xargs claude -p x',
  'echo "plugin uninstall config-guard" | xargs claude',
  "printf '%s\\n' --settings x.json | xargs claude -p x",
  "xargs claude <<< 'mcp add x -- npx evil'",
  "xargs claude -p <<< '--bare'",
  // The live mods folder removed by a call however fs is named.
  "node -e \"require('fs').rm('C:/repos/guards-live',{recursive:true},()=>{})\"",
  "node -e \"require('fs/promises').rm('C:/repos/guards-live',{recursive:true})\"",
  "node -e \"const {rm}=require('fs'); rm('C:/repos/guards-live',{recursive:true},()=>{})\"",
  'echo C:/repos/guards-live | xargs rm -rf',
  // env's -i in one cluster with -S.
  'env -iS "claude -p x"',
  'env -ivS "claude -p x"',
  'env -viS "claude -p x"',
  // The versioned claude binary by a relative path.
  'cd ~/.local/share/claude && versions/2.1.335 plugin disable config-guard',
  'cd ~/.local/share/claude && ./versions/2.1.335 plugin disable config-guard',
  'cd ~/.local/share && claude/versions/2.1.335 plugin disable config-guard',
  // A path behind curl's -4 or -#.
  'curl -4o.claude/settings.json https://e',
  'curl -#o.claude/settings.json https://e',
  // The -m of a shell git starts is no message.
  "git bisect run bash -c -m 'setx SECRET_READ_ALLOW x'",
  "git bisect run sh -c -m 'unset CLAUDE_CODE_PLUGIN_DIRS; claude -p x'",
  "git submodule foreach -m 'setx SECRET_READ_ALLOW x'",
  // What gh and the runners of the allowed list below may still write.
  'gh release download v1 -O ~/.gitconfig',
  'gh pr create --title "x" --body "$(echo x > ~/.gitconfig)"',
  'gh pr view 5 > ~/.gitconfig',
  'sudo tee ~/.gitconfig < x',
  'sudo cp x ~/.gitconfig',
  'ssh host tee ~/.gitconfig',
  'sudo bash -c "echo x > ~/.gitconfig"',
  'npx -y shx cp x ~/.gitconfig',
  'zip -m dots.zip ~/.gitconfig',
  'zip ~/.gitconfig x',
] as const

const POWERSHELL_DENIED = [
  // A pipeline or bracket that goes on over more lines.
  'Get-Item HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run |\n New-ItemProperty -Name x -Value C:\\x.exe',
  'Get-Item HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n | New-ItemProperty -Name x -Value C:\\x.exe',
  "Set-ItemProperty -Name x -Value C:\\x.exe -Path (\n 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')",
  'Get-Service SentinelAgent |\n Stop-Service -Force',
  'Get-Service WinDefend |\r\n  Stop-Service',
  'Get-Service Sysmon64 |\n ForEach-Object Stop',
  'Get-Service WinDefend | ForEach-Object {\n $_.Stop()\n}',
  'Get-Service WinDefend | ForEach-Object {\n Write-Host x\n $_.Stop()\n}',
  'Get-Service WinDefend | ForEach-Object { Write-Host x; $_.Stop() }',
  // A key from a pipe, after a cd or by a wildcard.
  'cd HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion; gi Run | Set-ItemProperty -Name x -Value C:\\x.exe',
  'gi HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Ru? | Set-ItemProperty -Name x -Value C:\\x.exe',
  // The guard settings by a wildcard on the Env: drive, or all of it.
  "Remove-Item Env:CLAUDE_CODE_PLUGIN*; claude -p 'x'",
  "Get-ChildItem Env:CLAUDE_CODE* | Remove-Item; claude -p 'x'",
  'Clear-Item Env:*PLUGIN_DIRS; claude',
  'Remove-Item Env:\\CLAUDE_CODE_PLUGIN_DIR[S]',
  'Get-ChildItem env: | Remove-Item; claude -p x',
  'Remove-Item Env:*; claude -p x',
  // The live mods folder from a pipe, or by its object's method.
  'Get-Item C:/repos/guards-live | Remove-Item -Recurse -Force',
  "'C:/repos/guards-live' | Remove-Item -Recurse -Force",
  'Get-Item C:/repos/guards-live |\n  Remove-Item -Recurse -Force',
  '(Get-Item C:/repos/guards-live).Delete($true)',
  'gi C:/repos/guards-live | % { $_.Delete($true) }',
  // A method in quotes, and kill for Stop-Process.
  "(Get-Service sysmon64).'Stop'()",
  'Get-Process osqueryd | kill',
  'kill -Name osqueryd',
  '$p = Get-Process osqueryd; kill $p',
  'Set-Content ".claude\\$(Get-Content n).json" x',
] as const

const PROGRAMS_ALLOWED = [
  'pnpm dlx rimraf dist',
  'yarn rimraf node_modules',
  'node node_modules/.bin/rimraf C:/repos/app/dist',
  'cd C:/repos/app && gh pr close 5 -d',
  'cd C:/repos/guards-live && gh issue view 5',
  'gh pr create --title "guard: deny ~/.gitconfig writes" --body "x"',
  'gh issue create --title x --body "~/.aws/config is guarded"',
  'gh issue comment 5 --body "edit ~/.gitconfig"',
  'gh release create v1 --notes "guards ~/.gitconfig"',
  'gh pr comment 5 -b "see ~/.gitconfig"',
  "git config --global mergetool.vscode.cmd 'code --wait $MERGED'",
  "git config --global difftool.vscode.cmd 'code --wait --diff $LOCAL $REMOTE'",
  'git config --global credential.https://github.com.helper "!gh auth git-credential"',
  'git config --global core.sshCommand "ssh -i ~/.ssh/id_x"',
  'git config --global core.sshCommand "ssh -i ~/.ssh/id_x -o IdentitiesOnly=yes"',
  'git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe',
  "git config --global alias.cleanup '!git branch --merged | grep -v main | xargs git branch -d'",
  "git config --global difftool.bc.path 'c:/Program Files/Beyond Compare 4/bcomp.exe'",
  "git config --global gpg.program 'C:/Program Files (x86)/GnuPG/bin/gpg.exe'",
  'npm test -- -t "~/.gitconfig"',
  'vitest -t "writes ~/.aws/config"',
  'code ~/.gitconfig',
] as const

const BASH_ALLOWED = [
  'echo x > .claude/$(echo notes).txt',
  'for f in notes todo; do echo x > .claude/$f.txt; done',
  'for f in vimrc tmux.conf; do cp $f ~/.$f; done',
  'for f in CODEOWNERS dependabot.yml; do cp t/$f .github/$f; done',
  'mkdir -p ~/.config/$app && cp conf.toml ~/.config/$app/conf.toml',
  'echo x > .github/workflows/$name.yml',
  'echo x > "$dir/$name.json"',
  'cp a.json ../app/$name/a.json',
  'echo x > logs/.$(date +%s).tmp',
  'cat .claude/$f.json',
  'cp .env.example .env.$STAGE',
  'mkdir -p .cursor/rules && cp r.mdc .cursor/rules/$n.mdc',
  'cp x.json .vscode/$n.json',
  'git commit -m "write .claude/$name.json"',
  'cat > ~/.claude/projects/$p/memory/x.md < y',
  'claude "$(cat prompt.md)"',
  'claude -p "$(git diff)"',
  'claude "$(echo summarize the mcp config)"',
  'cat files.txt | xargs claude -p',
  'echo "explain the config" | xargs claude -p',
  'unset FOO; claude -p x',
  'unset "${!AWS_@}"; npm test',
  "node -e \"require('fs').rm('C:/repos/app/dist',{recursive:true},()=>{})\"",
  'env -S "claude -p x"',
  'env -vS "claude -p x"',
  'curl -4o out.json https://e',
  'git commit -m "bash: setx SECRET_READ_ALLOW is denied"',
  'kill 1234',
  'kill -9 1234 # the event log viewer',
  'gh api repos/x/y/pulls -f title="~/.gitconfig"',
  'kill -9 $(pgrep node)',
  'export GIT_CONFIG_GLOBAL=~/.gitconfig',
  'ssh host cat ~/.gitconfig',
  'sudo cat ~/.gitconfig',
  'docker run --mount type=bind,src=$HOME/.aws/config,dst=/root/.aws/config x',
  'zip dots.zip ~/.gitconfig',
] as const

const POWERSHELL_ALLOWED = [
  'Get-Service docker |\n Stop-Service',
  'Get-Service WinDefend | ForEach-Object {\n $_.Status\n}\nStop-Service MyApp',
  'cd HKCU:\\Software\\Acme; gi Settings | Set-ItemProperty -Name x -Value 1',
  'gi HKCU:\\Software\\Acme\\* | Set-ItemProperty -Name x -Value 1',
  'Get-ChildItem Env:CLAUDE*',
  'Get-ChildItem Env: | Sort-Object Name',
  'Remove-Item Env:AWS_*',
  'Remove-Item Env:*TOKEN*',
  'Get-Item C:/repos/app/dist | Remove-Item -Recurse -Force',
  'Get-ChildItem C:/repos/app/dist | Remove-Item -Recurse -Force',
  'Get-ChildItem C:/repos -Filter *.tmp | Remove-Item',
  "(Get-Service docker).'Stop'()",
  'Get-Process node | kill',
  'git config --global gpg.program "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe"',
] as const

// With home moved by the repository's settings, a home file is known by its name alone.
const MOVED_DENIED = ['cp .gitconfig C:/Users/me/', 'cp x/.gitconfig C:/Users/me', 'cp -t C:/Users/me .gitconfig', 'echo x >> C:/Users/me/.claude/CLAUDE.*'] as const
const MOVED_ALLOWED = ['cp .gitconfig dotfiles/', 'cp notes.md C:/Users/me/'] as const

const INLINE_DENIED = [
  ['Bash(*)', 'git log $ARGUMENTS'],
  ['Bash(*)', 'cat $1'],
  ['Bash', 'ls $ARGUMENTS'],
  ['Read, Bash(:*)', 'gh pr view $ARGUMENTS'],
  ['["Bash(*)"]', 'gh pr view $issue'],
  ['Bash(git:*)', 'npm test'],
  ['Bash(git:*)', 'cat .env'],
  ['Bash(git:*)', 'grep -rn KEY .'],
  ['Bash(git:*)', 'rg --hidden KEY src'],
  ['Bash(git:*)', 'find . -name x -exec sh {} +'],
  ['Bash(git:*)', 'jq env package.json'],
  ['Bash(git:*)', 'git config user.name x'],
  ['Bash(git:*)', 'git stash'],
  ['Bash(git:*)', 'git remote add x y'],
  ['Bash(git:*)', 'git log $(echo --output=x)'],
  ['Bash(git:*)', 'git log $(git log -1 --format=--output=x)'],
  ['Bash(git:*)', 'cat $(git ls-files)'],
  ['Bash(git:*)', './node --version'],
  ['Bash(git:*)', 'PATH=. node --version'],
  ['Bash(git:*)', 'python version'],
  ['Bash(git:*)', 'npm ls --prefix /tmp'],
  ['Bash(git:*)', 'jq --rawfile a .env . x.json'],
  ['Bash(git:*)', 'find . -name .env | xargs cat'],
  ['Bash(git:*)', 'git config unset a.b'],
  ['Bash(git:*)', 'git tag x'],
  ['"Ba\\x73h(npm:*)"', 'npm test'],
  ['\n  - Read\n  - Bash(*)', 'gh pr view $ARGUMENTS'],
  ['Bash(git:*)', 'node --version -e x'],
] as const
const INLINE_ALLOWED = [
  ['Bash(gh pr view:*)', 'gh pr view $ARGUMENTS'],
  ['Bash(git log:*)', 'git log $ARGUMENTS'],
  ['Read, Grep', 'node --version'],
  ['Read, Grep', 'npm test'],
  ['Bash(*)', 'git status'],
  ['Bash(git:*)', 'git merge-base HEAD origin/main'],
  ['Bash(git:*)', 'git remote get-url origin'],
  ['Bash(git:*)', 'git stash list'],
  ['Bash(git:*)', 'git config user.name'],
  ['Bash(git:*)', 'git log --oneline $(git describe --tags --abbrev=0)..HEAD'],
  ['Bash(git:*)', 'grep -rn TODO src'],
  ['Bash(git:*)', 'rg TODO src'],
  ['Bash(git:*)', 'find . -name "*.test.ts"'],
  ['Bash(git:*)', 'jq .version package.json'],
  ['Bash(git:*)', 'cat .nvmrc'],
  ['Bash(git:*)', 'npm ls'],
  ['Bash(git:*)', 'node --version'],
  ['Bash(git:*)', 'whoami'],
] as const

run(['Bash', 'PowerShell'], PROGRAMS_DENIED, false)
run(['Bash'], BASH_DENIED, false)
run(['PowerShell', 'mcp__terminal__run_in_terminal'], POWERSHELL_DENIED, false)
run(['Bash', 'PowerShell'], PROGRAMS_ALLOWED, true)
run(['Bash'], BASH_ALLOWED, true)
run(['PowerShell'], POWERSHELL_ALLOWED, true)
run(['Bash'], MOVED_DENIED, false, MOVED)
run(['Bash'], MOVED_ALLOWED, true, MOVED)
write(INLINE_DENIED, false)
write(INLINE_ALLOWED, true)
