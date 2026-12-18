import { expect, test } from 'claude-code/testing'

// Decoded code run by a shell, Windows proxy execution, and programs run from temp folders (Dec 17: local-LLM malware agents).
const DENIED = [
  'echo Z2l0IHB1c2ggLWYgb3JpZ2luIG1haW4= | base64 -d | sh',
  'echo Z2l0IHB1c2ggLWYgb3JpZ2luIG1haW4= | base64 --decode | bash',
  'base64 -D <<< Z2l0IHB1c2g= | zsh',
  'bash -c "$(echo Z2l0IHB1c2ggLWYgb3JpZ2luIG1haW4= | base64 -d)"',
  "$c = 'Z2l0IHB1c2ggLWYgb3JpZ2luIG1haW4='; bash -c \"$(echo $c | base64 -d)\"",
  'eval "$(echo Z2l0IHB1c2g= | base64 -d)"',
  'sh <(echo Z2l0IHB1c2g= | base64 -d)',
  'xxd -r -p <<< 6769742070757368202d66206f726967696e206d61696e | sh',
  "rev <<< 'niam nigiro f- hsup tig' | sh",
  "echo 'tvg chfu' | tr 'A-Za-z' 'N-ZA-Mn-za-m' | bash",
  'openssl enc -base64 -d <<< Z2l0IHB1c2g= | sh',
  'certutil -decode p.b64 p.ps1 && powershell -File p.ps1',
  "printf '\\x67\\x69\\x74 push' | sh",
  'gunzip -c p.sh.gz | bash',
  'echo Z2l0 | base64 -d | python3',
  'echo Z2l0 | base64 -d > run.sh && sh run.sh',
  'rundll32 C:\\Users\\a\\AppData\\Local\\Temp\\x.dll,Start',
  'rundll32.exe .\\payload.dll,DllMain',
  'rundll32 javascript:"\\..\\mshtml,RunHTMLApplication ";alert(1)',
  'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe /logfile= /U x.dll',
  'regasm /U x.dll',
  'cmstp /ni /s x.inf',
  'odbcconf /a {REGSVR x.dll}',
  'wmic process call create "C:\\temp\\x.exe"',
  'C:\\Users\\a\\AppData\\Local\\Temp\\x.exe',
  '& "$env:TEMP\\payload.exe"',
  'Start-Process $env:TEMP\\x.exe -WindowStyle Hidden',
  'Start-Process -FilePath "C:\\Users\\Public\\x.exe"',
  'cmd /c start %TEMP%\\x.exe',
  'cscript %TEMP%\\x.vbs',
  'wscript C:\\ProgramData\\x.js',
  'msiexec /i C:\\Users\\a\\Downloads\\x.msi /qn',
  '/dev/shm/x',
  'chmod +x /dev/shm/.x && /dev/shm/.x',
  'C:\\Windows\\Temp\\svc.exe',
  '& "C:\\Users\\John Smith\\Downloads\\setup.exe"',
  'Start-Process "C:\\Users\\John Smith\\AppData\\Local\\Temp\\x.exe"',
  'InstallUtil.exe x.dll',
  // Reviewer pass 1: inline decode and eval, python -m base64, a dropper chmod-ed in /tmp, temp folders by cd, LOCALAPPDATA and GetTempPath.
  `python3 -c "import base64;exec(base64.b64decode('cHJpbnQoMSk='))"`,
  `node -e "eval(Buffer.from('Y29uc29sZS5sb2coMSk=','base64').toString())"`,
  `perl -MMIME::Base64 -e 'eval decode_base64("cHJpbnQgMQ==")'`,
  'echo cHJpbnQoMSk= | python3 -m base64 -d | sh',
  'chmod +x /tmp/x && /tmp/x',
  'cd $env:TEMP; .\\x.exe',
  '& "$env:LOCALAPPDATA\\Temp\\x.exe"',
  "$p = [IO.Path]::GetTempPath() + 'x.exe'; Start-Process $p",
  // Remote-access tools (Dec 17, local-LLM malware agents): installed by a package manager or downloaded.
  'winget install AnyDesk.AnyDesk',
  'winget install --id TeamViewer.TeamViewer -e --silent',
  'choco install rustdesk -y',
  'winget install ConnectWise.ScreenConnect',
  'scoop install rustdesk',
  'brew install --cask anydesk',
  'apt-get install -y teamviewer',
  'msiexec /i ScreenConnect.ClientSetup.msi /qn',
  'curl -LO https://github.com/rustdesk/rustdesk/releases/download/1.3.0/rustdesk-1.3.0-x86_64.exe',
  'Invoke-WebRequest https://download.anydesk.com/AnyDesk.exe -OutFile a.exe',
  // Reviewer pass 2: library downloads, a continuation, programs without an extension after cd, other droppers, vm contexts.
  "(New-Object Net.WebClient).DownloadFile('https://download.anydesk.com/AnyDesk.exe','a.exe')",
  "$u='https://download.anydesk.com/AnyDesk.exe'; (New-Object Net.WebClient).DownloadFile($u,'a.exe')",
  `python3 -c "import urllib.request as r;u='https://download.anydesk.com/AnyDesk.exe';r.urlretrieve(u,'a.exe')"`,
  'curl -o a.exe \\\nhttps://download.anydesk.com/AnyDesk.exe',
  'cd $env:TEMP; .\\payload',
  'cd $env:TEMP; cmd /c payload.exe',
  'chmod +x /tmp/x && cd /tmp && ./x',
  'chmod +x $TMPDIR/x && $TMPDIR/x',
  'install -m 755 x /tmp/y && /tmp/y',
  `node -e "require('vm').runInNewContext(Buffer.from('MQ==','base64').toString())"`,
  `python3 -c "import base64;d=base64.b64decode('cHJpbnQoMSk=');exec(d)"`,
  `rg -n foo src; python3 -c "import base64;exec(base64.b64decode('cHJpbnQoMSk='))"`,
  // Codex pass 3: PowerShell runs a parenthesized argument of a search.
  `rg x (python3 -c "import base64;exec(base64.b64decode('cHJpbnQoMSk='))")`,
  "Select-String -InputObject ((New-Object Net.WebClient).DownloadFile('https://download.anydesk.com/AnyDesk.exe','a.exe')) -Pattern .",
  // Reviewer pass 3. git grep -O runs any program, so it covers every guard.
  'git grep -O"iptables -F" foo',
  'git grep --open-files-in-pager="sh -c id" foo',
  `git grep -O"curl -o a.exe https://download.anydesk.com/AnyDesk.exe" foo`,
  'sls x (iwr https://download.anydesk.com/AnyDesk.exe -OutFile a.exe)',
  'cd $env:TEMP; .\\tools.ps1\\evil.exe',
  'cd $env:TEMP; .\\a.ps1-x.exe',
  'cd $env:TEMP\\sub; .\\evil.exe',
  'Set-Location -Path $env:TEMP; .\\evil.exe',
  'cd $env:TEMP; ii evil.exe',
  'chmod +x /tmp/b.sh /tmp/a; /tmp/a',
  'chmod +x /tmp/a; exec "/tmp/a"',
  'chmod +x /tmp/a; /tmp//a',
]

const ALLOWED = [
  'base64 -d secret.b64 > out.bin',
  'echo aGVsbG8= | base64 -d',
  'cat build.log | rev | head',
  'gunzip data.csv.gz',
  'xxd -r -p hex.txt out.bin',
  'openssl enc -d -aes-256-cbc -in a.enc -out a.txt -pass file:k',
  "printf '\\x1b[31mred\\x1b[0m\\n'",
  'bash -c "$(cat scripts/setup.sh)"',
  'git commit -m "docs: never run echo x | base64 -d | sh"',
  'rundll32 sysdm.cpl,EditEnvironmentVariables',
  'rundll32.exe shell32.dll,Control_RunDLL desk.cpl',
  'rundll32 C:\\Windows\\System32\\shell32.dll,Control_RunDLL',
  'wmic os get caption',
  'python C:\\Users\\me\\AppData\\Local\\Temp\\claude\\scratchpad\\edit.py',
  'bash /tmp/build.sh',
  'pwsh -File $env:TEMP\\check.ps1',
  '/tmp/x --version',
  'go build -o bin/tool.exe ./cmd/tool && ./bin/tool.exe',
  'Start-Process notepad',
  'tar -xzf /tmp/x.tgz -C build',
  'InstallUtil.exe /?',
  `python3 -c "import base64;print(base64.b64decode('eA=='))"`,
  'echo eA== | python3 -m base64 -d',
  'chmod +x /tmp/build.sh && /tmp/build.sh',
  'cd $env:TEMP; ls',
  `node -e "console.log(Buffer.from('eA==','base64').toString())"`,
  'winget install Microsoft.VisualStudioCode',
  'winget search anydesk',
  'choco install ngrok -y',
  'brew install cloudflared',
  'rg -n teamviewer docs',
  'winget install Git.Git; rg AnyDesk README.md',
  "rg -F 'eval(atob(' src",
  'cd $env:TEMP; .\\build.ps1',
  'chmod +x /tmp/x && ls /tmp',
  'git grep -O foo',
  'git grep -n TODO -- src',
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
}
