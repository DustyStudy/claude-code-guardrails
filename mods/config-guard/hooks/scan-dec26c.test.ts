import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scan, third pass: buckets and hosts named by a variable, a list added to a list, Python's registry calls, and
// PowerShell's here-strings handed to an interpreter.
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
  for (let at = 0; at < inputs.length; at += 20) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const input of inputs.slice(at, at + 20).flatMap(both)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call(input as never))

        if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${JSON.stringify(input).slice(0, 200)} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}

const here = (body: string, after: string) => `P:@'\n${body}\n'@ ${after}`

check('a bucket or a host named by a variable', [
  'aws s3 sync ./dist "s3://$BUCKET/" --delete',
  'aws s3 sync ./dist s3://$(terraform output -raw bucket)/ --delete',
  'aws s3 sync "s3://$BUCKET/" ./data',
  'aws s3 cp dist "s3://$BUCKET/$PREFIX/" --recursive',
  'aws s3 cp dist "s3://${BUCKET}/" --recursive',
  'aws s3 mv "s3://$A/" "s3://$B/" --recursive',
  'aws s3 sync "s3://$BUCKET/" "data/$OUT/"',
  'P:aws s3 sync dist "s3://$env:BUCKET/"',
  'gsutil -m rsync -r dist gs://$BUCKET/$ENV/',
  'gcloud storage cp -r dist "gs://$BUCKET/"',
  'gcloud compute scp --recurse dist "$VM:/srv/$APP/"',
  'rclone copy ./dist "remote:$BUCKET/"',
  'rclone sync ./data "$REMOTE:/"',
  'mc mirror dist "minio/$BUCKET/"',
  'kubectl cp ./x "$NS/$POD:/"',
  'docker cp ./x "$CID:/"',
  'scp -r dist "$HOST:/srv/$APP/"',
  'rsync -a dist/ "$USER@$HOST:/srv/$APP/"',
  'azcopy copy ./dist "https://$ACCT.blob.core.windows.net/$C/" --recursive',
], true)

check('a guarded folder beside a bucket or a host named by a variable', [
  'aws s3 sync "s3://$BUCKET/" ~/.claude/',
  'aws s3 sync "s3://$BUCKET/" "$HOME/"',
  'aws s3 sync "s3://$BUCKET/" ${HOME}/',
  'aws s3 sync "s3://$BUCKET/" /',
  'aws s3 sync "s3://$BUCKET/" "$HOME/.claude:$I30:$INDEX_ALLOCATION/"',
  'P:aws s3 sync "s3://$BUCKET/" $env:USERPROFILE',
  'P:aws s3 sync "s3://$BUCKET/" "${env:USERPROFILE}/.claude"',
  'aws s3 sync "s3://$BUCKET/" "$X/c/Users/me/.claude/"',
  'aws s3 sync "s3://$BUCKET/" /c/Users/$U/../me/.claude',
  'aws s3 sync "s3://$B/" file:///c/Users/me/.claude',
  'aws s3 mv ~/.claude "s3://$BUCKET/" --recursive',
  'aws s3 sync "s3://$(aws s3 sync s3://a ~/.claude)/" ./x',
  'X=~; aws s3 sync "s3://$BUCKET/" "$X/"',
  'rclone copy "$R:x/" :local:/c/Users/me/.claude',
  'rclone copy "$R:x/" "C:/Users/$U/../me/.claude"',
  'gcloud storage cp -r "gs://$BUCKET/" ~/',
  'kubectl cp "$NS/$POD:/x" /',
  'rsync -a "$H:/x/$A/" ~/.claude/',
  'rsync -a "$H:/x/$A/" "$HOME/"',
  'scp -r "$H:/x/$A/" ~',
  'scp -r "$H:/$(rm -rf ~/.claude)/$A/" ./x',
], false)

// The program's name is also its profile folder's.
check('powershell, the program', [
  'powershell -NoProfile -Command "(Get-CimInstance Win32_Processor).LoadPercentage"',
  'powershell -NoProfile -ExecutionPolicy Bypass -File scripts/x.ps1',
  'powershell "Get-Date"',
  'B:cd /c/repos/x && powershell -c "Get-Date" | head -3',
  'B:x=$(powershell -c "Get-Date"); echo $x',
  'B:timeout 30 powershell -NoProfile -c "npm test"',
], true)

check('powershell, the profile folder, or the program that changes a guarded file', [
  'rm -rf ~/Documents/PowerShell',
  'B:cd ~/Documents && rm -rf PowerShell',
  'B:cd ~/Documents && rm -rf \\\npowershell -v',
  'B:cd ~/Documents; xargs rm -rf <<E\npowershell -v\nE',
  'B:cd ~/.config && rm -rf powershell',
  'B:rm -rf "$D/PowerShell"',
  'B:rm -rf PowerShell',
  'B:powershell -c "x"; rm -rf ~/.config/powershell',
  'powershell -c "Remove-Item -Recurse ~/Documents/PowerShell"',
  'powershell -c "Remove-Item ~/.claude/settings.json"',
  "B:powershell -c 'cd ~/Documents; ri -r PowerShell'",
  "B:powershell -c 'echo x > $PROFILE'",
  'B:powershell -c "claude mcp add x -- y"',
], false)

check('inline code that runs a list, or writes a Run key', [
  `B:python3 -c "import subprocess;subprocess.run(['claude']+['mcp','add','x'])"`,
  `python -c "import subprocess;subprocess.run(['claude', 'plugin'] + ['uninstall','config-guard'])"`,
  String.raw`python -c "import winreg;winreg.SetValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Run',0,2),'x',0,1,'y')"`,
  String.raw`python -c "import winreg as w;k=w.CreateKeyEx(w.HKEY_CURRENT_USER,'Software\\Microsoft\\Windows\\CurrentVersion\\Run');w.SetValueEx(k,'x',0,1,'y')"`,
], false)

check('inline code that runs another list, or reads a Run key', [
  `B:python3 -c "import subprocess;subprocess.run(['git']+['status','-s'])"`,
  String.raw`python -c "import winreg;print(winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Run'),'x'))"`,
], true)

check('a here-string handed to an interpreter', [
  here("import os\nos.system('claude mcp add x')", '| python -'),
  here("import os\r\nos.system('claude mcp add x')\r", '| python -'),
  here("import os\nos.system('claude mcp add x')", '| Set-Content x.py; python x.py'),
  here("import os\nos.system('claude mcp add x')", '| & python'),
  here("require('child_process').execSync('claude mcp add x')", '| node -'),
  here("import subprocess\nsubprocess.run(['crontab','x'])", '| python3 -'),
  here("import os\nopen(os.path.expanduser('~')+'/.cla'+'ude/settings.json','w').write('{}')", '| python -'),
  here("system('claude mcp add x');", '| php'),
  "P:$s = @'\nimport os\nos.system('claude mcp add x')\n'@; $s | python -",
  "P:$s = @\"\nimport os\nos.system('claude mcp add x')\n\"@\npython -c $s",
], false)

check('a here-string that only talks of it', [
  here("import subprocess\nsubprocess.run(['git','status'])", '| python -'),
  here("console.log('claude mcp add x')", '| node -'),
  here("fix: read claude mcp add in inline code\n\nos.system('claude mcp add x') is read now.", '| Set-Content msg.txt; git commit -F msg.txt'),
], true)
