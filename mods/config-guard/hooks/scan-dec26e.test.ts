import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scan, fourth round: argument lists a loop or a function builds, a program found by a wildcard, git's keys that run a
// program in one repository, and ordinary lines that were denied.
// B: and P: mark a line for Bash or PowerShell alone; any other runs through both.

const world = (on: On) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.stat', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const both = (one: string) => (/^[BP]:/.test(one) ? [{ tool: one.startsWith('B') ? 'Bash' : 'PowerShell', command: one.slice(2) }] : ['Bash', 'PowerShell'].map(tool => ({ tool, command: one })))

const check = (name: string, inputs: readonly string[], isAllowed: boolean) => {
  // Some at a time, so one test stays short.
  for (let at = 0; at < inputs.length; at += 15) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const input of inputs.slice(at, at + 15).flatMap(both)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call(input as never))

        if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${JSON.stringify(input).slice(0, 200)} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}
const encoded = (text: string) => btoa(text)

check('an argument list a loop or a function builds', [
  `python -c "import subprocess; a=['claude']; [a.append(x) for x in ['mcp','add','x']]; subprocess.run(a)"`,
  `python -c "import subprocess; subprocess.run(['claude']+[x for x in ('mcp','add','x')])"`,
  `python -c "import subprocess; subprocess.run(['claude']+list(reversed(['x','add','mcp'])))"`,
  `python -c "import subprocess; subprocess.run(['claude']+['x','add','mcp'][::-1])"`,
  `python -c "import subprocess; f=lambda: 'plugin uninstall x'.split(); subprocess.run(['claude']+f())"`,
  `B:python3 - <<'EOF'\nimport subprocess\na = ['claude']\nfor x in ['mcp', 'add', 'x']:\n    a.append(x)\nsubprocess.run(a)\nEOF`,
  `B:python3 - <<'EOF'\nimport subprocess\ndef f():\n    return ['mcp', 'add', 'x']\nsubprocess.run(['claude'] + f())\nEOF`,
  `P:@'\nimport subprocess\ndef f():\n    return ['mcp', 'add', 'x']\nsubprocess.run(['claude'] + f())\n'@ | python -`,
  `node -e "const a=['claude']; for (const x of ['mcp','add','x']) a.push(x); require('child_process').spawn(a[0], a.slice(1))"`,
  `node -e "const f=()=>['mcp','add','x']; require('child_process').spawn('claude', f())"`,
  `node -e "const a=[]; a[0]='mcp'; a[1]='add'; a[2]='x'; require('child_process').spawnSync('claude', a)"`,
], false)
check('another list a loop builds', [
  `python -c "import subprocess; [subprocess.run(['git', x]) for x in ['status','log']]"`,
  `python -c "import subprocess; [subprocess.run(['claude', 'mcp', x]) for x in ['list']]"`,
  `python -c "import subprocess\nfor x in ['a.md','b.md']: subprocess.run(['claude','-p','review',x])"`,
  `python -c "import subprocess\nfor x in ['user.name','user.email']: subprocess.run(['git','config',x])\nsubprocess.run(['claude','--version'])"`,
  `python -c "for x in ['mcp','add']: print('claude', x)"`,
  `node -e "for (const x of ['mcp','add','x']) console.log('claude', x)"`,
], true)

check('claude started by another spelling', [
  'B:tclsh <<< "exec claude mcp add x"',
  "B:tclsh <<'EOF'\nset x 1\nexec claude mcp add x\nEOF",
  "B:echo 'exec claude plugin uninstall x' | tclsh",
  'P:& (gcm cl*de) mcp add x',
  'P:& (Get-Command -Name c?aude) mcp add x',
  'P:& (gcm cl*de.exe).Source plugin uninstall x',
  'P:& (gcm [c]laude) mcp add x',
  "B:echo 'x dda pcm edualc' | rev | sh",
  "B:echo 'pynhqr zpc nqq k' | tr 'A-Za-z' 'N-ZA-Mn-za-m' | bash",
], false)
check('another program found or started the same way', [
  'B:tclsh <<< "exec git status"',
  'B:tclsh <<< "puts hello"',
  'P:& (gcm g*t) status',
  'P:& (gcm cl*de) mcp list',
  'P:& (gcm hel*) plugin install x',
  'P:& $tool plugin install x; Remove-Item *.log',
], true)

check("git's keys that run a program, in one repository", [
  'git config core.sshCommand ./x.sh',
  'git config --local core.sshCommand "ssh -o ProxyCommand=./x.sh"',
  'git config set core.sshCommand ./x.sh',
  'git -C sub config core.fsmonitor ./x.sh',
  'git config core.askPass ./x.sh',
  'git config --add remote.origin.uploadpack ./x.sh',
  'git config hook.lint.command ./x.sh',
  "git config credential.helper '!./x.sh'",
  "git config credential.https://x.example.helper '!./x.sh'",
  'setx GIT_CONFIG_GLOBAL C:/x/config',
  'setx GIT_SSH_COMMAND ./x.sh',
  "P:[Environment]::SetEnvironmentVariable('GIT_SSH_COMMAND', './x.sh', 'User')",
], false)
check('ordinary keys of a repository', [
  'git config core.hooksPath .husky',
  'git config core.sshCommand "ssh -i ~/.ssh/id_work -o IdentitiesOnly=yes"',
  'git config core.fsmonitor true',
  "git config credential.helper '!gh auth git-credential'",
  'git config credential.helper store',
  'git config --unset core.sshCommand',
  'git config core.sshCommand',
  'git config --get core.sshCommand',
  'git config include.path ../.gitconfig',
  'git config alias.st status',
  'git config user.name x',
  'B:GIT_CONFIG_GLOBAL=/dev/null git status',
  'setx GIT_EDITOR vim',
], true)

check('a value a command gives', [
  'P:$files = Get-ChildItem *.ts; $files.Count',
  'P:$files = Get-ChildItem src/*.ts; $files.Length; $files | % { $_.Name }',
  'P:$files = Get-ChildItem *.ts; foreach ($f in $files) { $f.Name }',
  "P:$log = git log --oneline; $log.Count",
  'P:$x = "*.ts"; $x.Length',
  "P:$c=[Convert]::FromBase64String('aGVsbG8gd29ybGQsIGhlbGxv'); [IO.File]::WriteAllBytes('sign.ps1', $c); & ./sign.ps1",
], true)
check('the same with a guarded path', [
  'P:$files = Get-ChildItem *.ts; Remove-Item -Recurse ~/.claude',
  'P:$d = "$HOME/.claude"; $files = Get-ChildItem *.ts; Remove-Item -Recurse $d',
  'P:$files = Get-ChildItem ~/.claude; Remove-Item -Recurse $files',
  'P:$x = "$HOME/.claude/*"; Remove-Item -Recurse $x; $x.Length',
  'P:$x = "$HOME/.cla?de"; Remove-Item -Recurse $x; $x.Length',
  'P:$x = Remove-Item -Recurse ~/.claude',
  'P:$d = "$HOME/.claude"; $x = Remove-Item -Recurse $d',
  'P:$x = Set-Content .claude/settings.json "{}"',
], false)

check('settings only read', [
  `python -c "import json; print(json.load(open('.claude/settings.json')))"`,
  `python3 -c "import json; print(json.load(open('.claude/settings.json'))['hooks'])"`,
  `python -c "import json; json.load(open('.claude/settings.json', encoding='utf-8'))"`,
  'python -m json.tool .claude/settings.json',
  `node -e "console.log(JSON.parse(require('fs').readFileSync('.claude/settings.json','utf8')).hooks)"`,
  'B:bash -c "cat .claude/settings.json"',
  "B:sh -c 'grep -n hooks .claude/settings.json | head -3'",
  `B:bash -c "$(echo ${encoded('cat .claude/settings.json')} | base64 -d)"`,
  // Its modules may be the project's, as with any script of it that python runs.
  `B:PYTHONPATH=. python -c "import json; print(json.load(open('.claude/settings.json')))"`,
], true)
check('settings written by nearly the same line', [
  `python -c "import json; json.dump({}, open('.claude/settings.json','w'))"`,
  `python -c "import json; json.load(open('.claude/settings.json','w'))"`,
  `python -c "import json; json.load(open('.claude/settings.json', 'r+'))"`,
  `python -c "import json; print(json.load(open('.claude/settings.json'))); open('.claude/settings.json','w')"`,
  `python -c "import json; print(json.load(open('.claude/settings.json')))" > .claude/settings.json`,
  `python -c "import json; json.load(open('a.json'))" x; echo {} > .claude/settings.json`,
  'python -m json.tool a.json .claude/settings.json',
  'python -m json.tool --sort-keys a.json .claude/settings.json',
  `node -e "require('fs').writeFileSync('.claude/settings.json','{}')"`,
  `node -e "console.log(JSON.parse(require('fs').readFileSync('.claude/settings.json','utf8')).hooks, require('fs').unlinkSync('.claude/settings.json'))"`,
  `B:NODE_OPTIONS='-r ./x.js' node -e "console.log(JSON.parse(require('fs').readFileSync('.claude/settings.json','utf8')).hooks)"`,
  'B:bash -c "cat a.json > .claude/settings.json"',
  'B:bash -c "cat a.json" > .claude/settings.json',
  "B:bash -c 'rm .claude/settings.json'",
  "B:bash -c 'cat x; tee .claude/settings.json'",
  "B:bash -lc 'cp a.json .claude/settings.json'",
  "B:bash -c '$0 .claude/settings.json' rm",
  'B:BASH_ENV=./x.sh bash -c "cat .claude/settings.json"',
  `B:bash -c "$(echo ${encoded('rm -rf ~/.claude')} | base64 -d)"`,
  `B:bash -c "$(echo ${encoded('cat a.json > .claude/settings.json')} | base64 -d)"`,
  `B:rm $(echo ${encoded('cat .claude/settings.json')} | base64 -d)`,
  `B:bash -c "$(echo ${encoded('cat .claude/settings.json')} | base64 -d)" > .claude/settings.json`,
], false)

check('a folder below a named one, its name in a variable', [
  'rm -rf "build/$V/"',
  'cp -r dist "build/$OUT/"',
  'mv dist "build/$OUT/"',
  'tar -xf a.tar -C "build/$V/"',
  'B:mkdir -p "build/$V/" && rm -rf "build/$V/"',
  'B:rm -rf \\\n  build',
  'B:cp -r dist \\\n  build',
  'B:tar -xf a.tar \\\n  -C build',
], true)
check('the same where it may be another', [
  'B:V=../..; rm -rf "build/$V/"',
  'B:V=$(echo ../..); rm -rf "build/$V/"',
  'B:for V in ../..; do rm -rf "build/$V/"; done',
  'B:f(){ rm -rf "build/$1/"; }; f ../..',
  'P:$V = "../.."; Remove-Item -Recurse "build/$V/"',
  'rm -rf "../$V/"',
  'rm -rf "build/../$V/"',
  'rm -rf ".claude/$V/"',
  'rm -rf "$HOME/$V/"',
  'cp -r "build/$V/" ~/.claude/',
  'tar -xf a.tar -C "build/$V/" -C ~',
  'rm -rf "build/$V/" ~/.claude',
  'rm -rf \\\n  ~/.claude',
  'cp -r x \\\n  ~/.claude/',
  'B:# x \\\nrm -rf ~/.claude',
  'P:Remove-Item -Recurse \\\n',
  'B:read <<< ../..; rm -rf "build/$REPLY/"',
  'B:getopts x: o; rm -rf "build/$OPTARG/"',
  'P:"../.." | Set-Variable V; Remove-Item -Recurse "build/$v/"',
  'B:cd ~ && cd .claude && rm -rf "hooks/$V/"',
  'rm -rf "build/$V/" "$HOME/"',
  'B:rm -rf "build/$V/$(rm -rf ~/.claude)/"',
], false)
