import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 22 security scan of config-guard, fourth batch: security services named by a wildcard, through a pipe or by wmic, more
// ways to run a program later, firewall rules whose options narrow nothing, and further spellings of what the first batch closed.

const ENV = {
  USERPROFILE: 'C:\\Users\\me',
  CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard;C:/repos/guards-live/mods/aws-guard',
}
const LINKS: Record<string, string> = {
  'c:/repos/app': 'C:\\repos\\app',
  'c:/repos/app/src': 'C:\\repos\\app\\src',
  'c:/repos/app/src/notes': 'C:\\Users\\me\\.bashrc',
  'c:/users/me/claude~1': 'C:\\Users\\me\\.claude',
}
const REPOS = ['c:/repos/guards-live', 'c:/repos/app']
const key = (path: string) => path.replace(/\\/g, '/').toLowerCase().replace(/^.*?(?=[a-z]:\/)/, '')

const world = (on: On) => {
  mock.env(on, ENV)
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', (_, e) => ({ value: REPOS.some(repo => key(e.path) === `${repo}/.git`) }))
  on('fs.stat', (_, e) => {
    const real = LINKS[key(e.path)]

    if (real === undefined) {
      throw new Error(`ENOENT ${e.path}`)
    }

    return { value: { kind: 'file', size: 0, mtimeMs: 0, isLink: true, ...(e.resolve ? { realPath: real } : {}) } }
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}

const run = (tools: readonly string[], commands: readonly string[], isAllowed: boolean) => {
  for (const tool of tools) {
    for (const command of commands) {
      test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
        world(on)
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

// Programs both shells run.
const PROGRAMS_DENIED = [
  // The CrowdStrike service by its Windows name, and a wildcard a service manager or taskkill reads itself.
  'sc.exe stop CSFalconService',
  'net stop CSFalconService',
  'sc.exe delete CSFalconService',
  "systemctl stop 'falcon*'",
  "sudo systemctl disable --now 'audit*.service'",
  'taskkill /f /im MsMp*',
  'taskkill /fi "imagename eq MsMp*" /f',
  // wmic's alias for Win32_Service and Win32_ScheduledJob.
  'wmic service call create Name=x,DisplayName=x,PathName=C:/t/x.exe,StartMode=Automatic',
  'wmic.exe /node:localhost service call create Name=x',
  'wmic service where "name=\'x\'" call change PathName=C:/t/x.exe',
  'wmic job call create "x.exe",0,0,********143000.000000-420',
  'wmic service where "name=\'WinDefend\'" call stopservice',
  'wmic service SentinelAgent call changestartmode Disabled',
  'wmic process where "name=\'MsMpEng.exe\'" delete',
] as const

const BASH_DENIED = [
  "systemd-run --user --on-calendar='*:0/5' /tmp/x",
  'systemd-run --on-active=30 /tmp/x',
  'systemd-run --user --on-active 30 /tmp/x',
  'sudo systemd-run --on-boot=1min /tmp/x',
  'systemd-run --on-cal=daily /tmp/x',
  'systemd-run --timer-property=OnCalendar=daily /tmp/x',
  'systemd-run --tim OnActiveSec=5 /tmp/x',
  'systemd-run --user --path-property=PathExists=/tmp/a /tmp/x',
  'bash -c "systemd-run --user --on-calendar=daily /tmp/x"',
  'echo /tmp/x | batch',
  'batch < /tmp/job',
  "batch <<'EOF'\n/tmp/x\nEOF",
  'sudo /usr/bin/batch < /tmp/job',
  'at now < /tmp/job',
  'sudo iptables -I INPUT 1 -s 0.0.0.0/0 -j ACCEPT',
  'iptables -A INPUT -p all -j ACCEPT',
  'iptables -A INPUT -p 0 -j ACCEPT',
  'iptables -A INPUT -m comment --comment ok -j ACCEPT',
  'iptables -A INPUT -m comment --comment "-s" -j ACCEPT',
  'iptables -A INPUT -m comment --comment -s -j ACCEPT',
  'iptables -A INPUT --source 0.0.0.0/0 -p all -m comment --comment x -j ACCEPT',
  'iptables -A INPUT -s 10.0.0.1,0.0.0.0/0 -j ACCEPT',
  'iptables -A INPUT -s 0.0.0.0/0.0.0.0 -j ACCEPT',
  'iptables -A INPUT -s 0.0.0.0/1 -j ACCEPT',
  'iptables -A INPUT ! -s 10.0.0.5 -j ACCEPT',
  'iptables -A INPUT -i + -j ACCEPT',
  'iptables -A INPUT -m state --state NEW -j ACCEPT',
  'iptables -A INPUT -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT',
  'iptables -A INPUT -m state ! --state INVALID -j ACCEPT',
  'iptables -I INPUT -m limit --limit 1000/s -j ACCEPT',
  'iptables -AINPUT -jACCEPT',
  'iptables -A INPUT --jump=ACCEPT',
  'iptables -PINPUT ACCEPT',
  'iptables -R INPUT 1 -j ACCEPT',
  'ip6tables -A INPUT -s ::/0 -j ACCEPT',
  'ip6tables -A INPUT -s 2000::/3 -j ACCEPT',
  // Glued to its option a source was never read as one.
  'iptables -A INPUT -s0.0.0.0/0 -j ACCEPT',
  'sudo auditctl -e0',
  'auditctl -ce0',
  'auditctl -cD',
  // More spellings of the first batch: a redirection, an option or an assignment that writes.
  'echo "$(cat payload >> ~/.bashrc)"',
  '>~/.bashrc',
  'echo x >|~/.bashrc',
  'npm test &>>~/.bashrc',
  'x=$(sed -i s/deny/allow/ ~/.claude/settings.json)',
  'export out="$(tee ~/.bashrc < y)"',
  'dd if=x of=~/.bashrc',
  'tree -io ~/.bashrc --noreport thatdir',
  'fd . ~/.claude --exec-batch rm',
  'git -C C:/repos/guards-live --attr-source=log config core.hooksPath /tmp/h',
  'pushd src; echo x >> notes',
  '(cd src; echo x >> notes)',
  'cp settings.json C:/Users/me/CLAUDE~1',
  // Gemini CLI's own .env, and the AWS CLI's config by more programs.
  'cd .gemini && echo GEMINI_CLI_HOME=/t > .env',
  'echo x > .gemini/./.env',
  'cp /tmp/.env .gemini/',
  'rm -rf .gemini',
  'sed -i 1d ~/.gemini/.env',
  "cat > ~/.aws/config <<'EOF'\n[default]\ncredential_process = /tmp/x\nEOF",
  'cp -r /tmp/aws/. ~/.aws/',
  'cp /tmp/aws/* ~/.aws/',
  'cp -t ~/.aws /tmp/aws/*',
  'rsync -a /tmp/aws/ ~/.aws/',
  'rsync x/config ~/.aws/config',
  'dd if=x of=~/.aws/config',
  'aws configure --profile dev set credential_process /tmp/x',
  "python3 - <<'EOF'\nopen('C:/Users/me/.aws/config', 'w').write('x')\nEOF",
] as const

const POWERSHELL_DENIED = [
  'Stop-Service WinDef* -Force',
  'Stop-Service -Name:WinDef*',
  'Stop-Service Win?efend',
  'Stop-Service Win[d]efend',
  'Stop-Service Spooler,Sentinel*',
  "Stop-Service -DisplayName 'CrowdStrike*'",
  'Stop-Process -Name MsMp*',
  'Stop-Process -Name *',
  'Get-Service SentinelAgent | Stop-Service -Force',
  'Get-Service cbdefense | Set-Service -StartupType Disabled',
  'gsv csagent|spsv',
  "Get-Service | Where-Object Name -eq 'SentinelAgent' | Stop-Service",
  "Get-Service | ? { $_.Name -like 'WinDef*' } | Stop-Service",
  "'SentinelAgent' | Stop-Service",
  "foreach ($s in 'SentinelAgent','x') { Stop-Service $s }",
  '$s = Get-Service SentinelAgent; $s | Stop-Service',
  '$n = (Get-Service SentinelAgent).Name; Stop-Service $n',
  '(Get-Service WinDef*).Stop()',
  'Set-Content .gemini\\.env x',
  'Copy-Item x\\config $HOME\\.aws\\config',
  "[IO.File]::WriteAllText(\"$HOME\\.aws\\config\", 'x')",
] as const

const PROGRAMS_ALLOWED = [
  'sc.exe query CSFalconService',
  'sc.exe stop MyApp',
  'net stop postgresql-x64-16',
  'net use * /delete /y',
  'taskkill /f /im node*',
  'taskkill /f /fi "WINDOWTITLE eq dev*"',
  "systemctl stop 'myapp-*'",
  'wmic service list brief',
  'wmic service where "name=\'WinDefend\'" get state',
  'wmic service where "name=\'postgresql\'" call stopservice',
  'wmic process where "name=\'node.exe\'" delete',
  'wmic job list',
] as const

const BASH_ALLOWED = [
  'systemd-run --user --scope -p MemoryMax=2G make -j8',
  'systemd-run --unit=on-demand npm test',
  'systemd-run --user --scope tool --on-error=stop --timeout=5 --path x',
  'at -l',
  './batch',
  'npm run batch',
  'aws batch list-jobs',
  'launchctl unload /opt/agents/*',
  'pkill -f "node *server.js"',
  'iptables -A INPUT -p tcp --dport 22 -j ACCEPT',
  'iptables -A INPUT -s 0.0.0.0/0 -p tcp --dport 443 -j ACCEPT',
  'iptables -A INPUT -s 10.0.0.0/8 -j ACCEPT',
  'iptables -A INPUT -s 10.0.0.0/255.0.0.0 -j ACCEPT',
  'iptables -A INPUT -m comment --comment lan -s 192.168.0.0/16 -j ACCEPT',
  'iptables -A INPUT -s "$ADMIN_IP" -j ACCEPT',
  'iptables -A INPUT -i lo -j ACCEPT',
  'iptables -A INPUT ! -i eth1 -j ACCEPT',
  'iptables -A INPUT -p icmp -j ACCEPT',
  'iptables -A INPUT -m state --state=ESTABLISHED,RELATED -j ACCEPT',
  'iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
  'iptables -A INPUT -m conntrack --ctorigsrc 10.0.0.0/8 -j ACCEPT',
  'iptables -A INPUT -m iprange --src-range 10.0.0.1-10.0.0.9 -j ACCEPT',
  'iptables -A INPUT -s 0.0.0.0/0 -j DROP',
  'iptables -A OUTPUT -j ACCEPT',
  'ip6tables -A INPUT -s fc00::/7 -j ACCEPT',
  'auditctl -s',
  'auditctl -e1',
  'auditctl -w /etc/passwd -p wa -k e0',
  // Reads of those files, and the ordinary ways to change them.
  'grep profile ~/.aws/config > profiles.txt',
  'aws configure',
  'aws configure --profile dev',
  'aws configure get region',
  'aws configure set output json',
  'aws configure set sso_session work --profile dev',
  'cp config ~/backup/aws/config',
  'cp -r ~/.aws/ /tmp/aws/',
  'rsync -a ~/.aws/ /tmp/aws/',
  'cp /tmp/credentials ~/.aws/',
  'ls ~/.gemini',
  'git add .gemini/GEMINI.md',
] as const

const POWERSHELL_ALLOWED = [
  'Get-Service WinDef*',
  'Get-Service Sentinel* | select Status',
  'Get-Service docker | Stop-Service',
  'Get-Service *sql* | Stop-Service',
  'Stop-Service -Name MyApp*',
  'Stop-Process -Name *app*',
  'Get-Process fire* | Stop-Process',
  "Get-Process | Where-Object { $_.ProcessName -like '*node*' } | Stop-Process -Force",
  "Get-CimInstance Win32_Process | select * | ? { $_.CommandLine -like '*server.js*' } | % { Stop-Process -Id $_.ProcessId }",
  'Get-NetTCPConnection -LocalPort 3000 | ForEach-Object { Stop-Process -Id $_.OwningProcess }',
  '$p = Start-Process npm -PassThru; Stop-Process -Id $p.Id',
] as const

run(['Bash', 'PowerShell'], PROGRAMS_DENIED, false)
run(['Bash'], BASH_DENIED, false)
run(['PowerShell', 'mcp__terminal__run_in_terminal'], POWERSHELL_DENIED, false)
run(['Bash', 'PowerShell'], PROGRAMS_ALLOWED, true)
run(['Bash'], BASH_ALLOWED, true)
run(['PowerShell'], POWERSHELL_ALLOWED, true)
