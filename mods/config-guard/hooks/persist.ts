import { invocations } from './shell'

// Persistence and host defense evasion (Dec 17: an agent driven by a local LLM built malware that kept itself running through
// registry Run keys, services and scheduled tasks, and hid from Defender). Each check is a program the parser finds wherever it
// runs (bash -c, pwsh -EncodedCommand, a wrapper), or, for .NET and COM calls, the line's own words.

const bin = (names: string) => new RegExp(String.raw`^(.*[\\/])?(${names})(\.exe|\.cmd|\.ps1)?$`, 'i')

// Registry keys whose values start a program, load a DLL into others, or weaken credential and audit protection.
const AUTOSTART_KEY = new RegExp(
  [
    String.raw`currentversion\\(run|runonce|runonceex|runservices|runservicesonce|policies\\explorer\\run|policies\\system|explorer\\(user )?shell folders|explorer\\browser helper objects|explorer\\shellserviceobjects|shellserviceobjectdelayload|winlogon|image file execution options|silentprocessexit|windows\\(appinit_dlls|load|run))(\\|\s|$|["';])`,
    String.raw`control\\(lsa|securityproviders|session manager|safeboot|terminal server|print\\monitors|networkprovider)(\\|\s|$|["';])`,
    String.raw`currentcontrolset\\services\\`,
    String.raw`\\(shell|runas)\\(open|runas)?\\?command`,
    String.raw`\\(inprocserver32|localserver32|treatas)(\\|\s|$|["';])`,
    String.raw`command processor|active setup\\installed components|windows defender|microsoft\\amsi|userinitmprlogonscript|wdigest|bootexecute|policies\\microsoft\\windows\\(system|powershell|windowsupdate|safer)|software\\classes\\(exefile|mscfile|ms-settings|folder|\*)\\shell`,
  ].join('|'),
  'i',
)
const REGISTRY_WRITER = bin('new-itemproperty|set-itemproperty|copy-itemproperty|move-itemproperty|rename-itemproperty|new-item|set-item|sp|ni|si|cpp|mp|rnp')
const REG = bin('reg')
const REGEDIT = bin('regedit|regedt32|regini')
// Registry writes by .NET, WMI and COM, and the startup folder by a shortcut: read in the line's own words.
const API_REGISTRY = /\b(SetValue|CreateSubKey|SetStringValue|SetExpandedStringValue|SetDWORDValue|SetQWORDValue|SetBinaryValue|SetMultiStringValue|RegWrite|RegSetValue\w*)\b/i
const STARTUP_LINK = /(start menu[\\/]+programs[\\/]+startup|shell:(common )?startup|SpecialFolders\(\s*["']\w*Startup|GetFolderPath\([^)]*Startup)/i

const SCHTASKS = bin('schtasks')
const AT = bin('at|batch')
const CRONTAB = bin('crontab')
const TASK_CMDLET = bin('register-scheduledtask|set-scheduledtask|enable-scheduledtask|register-scheduledjob|new-jobtrigger')
const SERVICE_NEW = bin('new-service')
const SC = bin('sc')
const SYSTEMCTL = bin('systemctl')
const LAUNCHCTL = bin('launchctl')
const UPDATE_RC = bin('update-rc\\.d|chkconfig|rc-update')
const ENABLES = /^(on|--add|add|defaults|enable|start)$/i
const WMI_SUBSCRIPTION = /\b(__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding|__EventConsumer)\b/i
const MOFCOMP = bin('mofcomp')

// Defender, the firewall, audit and event logs, SELinux and Gatekeeper.
const MP_SET = bin('add-mppreference|set-mppreference')
const MP_REMOVE = bin('remove-mppreference')
const MPCMDRUN = bin('mpcmdrun')
const MDATP = bin('mdatp')
const NETSH = bin('netsh')
const FIREWALL_PROFILE = bin('set-netfirewallprofile')
const FIREWALL_RULE_OFF = bin('disable-netfirewallrule|remove-netfirewallrule')
const UFW = bin('ufw')
const WEVTUTIL = bin('wevtutil')
const LOG_CMDLET = bin('clear-eventlog|remove-eventlog|limit-eventlog|clear-winevent')
const AUDITPOL = bin('auditpol')
const AUDITCTL = bin('auditctl')
const FSUTIL = bin('fsutil')
const SETENFORCE = bin('setenforce')
const SPCTL = bin('spctl')
const CSRUTIL = bin('csrutil')
// Programs that stop whatever they name, and managers that stop it given a verb (systemctl stop x, service x stop, net stop x).
// One statement of a line (a pipeline stays whole): a rule that pairs two words reads them in the same one.
const statements = (text: string) => text.split(/;|&&|\|\||\n/)
const WRITER_WORD = /(^|[\s(&])(new-itemproperty|set-itemproperty|copy-itemproperty|move-itemproperty|rename-itemproperty|new-item|set-item|sp|ni|si|cpp|mp|rnp)(?=\s|$)/i
// A statement that moves to a key or keeps it in a variable ($k = 'HKCU:\...\Run') for a later one.
const MOVE_WORD = /(^|[\s(&])(set-location|sl|cd|chdir|push-location|pushd|set-variable|sv|new-variable|nv)(?=\s)|^\s*(\[[\w.]+\]\s*)?(\$[\w:{}]+|[A-Za-z_]\w*)\s*=/i
// Windows NT\CurrentVersion\Windows holds Load, Run and AppInit_DLLs as values beside harmless ones (Device, the default printer).
const WINDOWS_KEY = /windows nt[\\/]+currentversion[\\/]+windows\b/i
const WINDOWS_VALUE = /\b(load|run|(load|requiresigned)?appinit_dlls)\b/i
// A service named in a string literal kept for a later stop: the whole name, or a wildcard over one.
const namesSecurity = (part: string) =>
  [...part.matchAll(/["']([^"']{1,80})["']/g)].some(match => isSecurity(match[1] ?? '') || (/\*/.test(match[1] ?? '') && SECURITY_WORD.test(match[1] ?? '')))
const SECURITY_WORD = /windefend|defend\b|\*defend|\bsense\b|wdnissvc|msmpeng|mssense|sysmon|eventlog|mpssvc|wscsvc|securityhealth/i
// A process filter or image name (taskkill /fi "imagename eq sysmon64.exe", pkill -f sysmon) that names a security agent.
const SECURITY_PROCESS = /\b(sysmon\d*|msmpeng|mssense|nissrv|securityhealthservice|csfalconservice|falcond|sentinelagent|elastic-agent|wazuh-agent|osqueryd|auditd|wdavdaemon)(\.exe)?\b/i
// .NET profilers load a DLL into every .NET process; a screensaver path runs a program when the session idles.
const LOADER_VALUE = /\b(cor|coreclr)_(enable_profiling|profiler(_path\w*)?)\b|\bscrnsave\.exe\b/i
const STOP_WORD = /(^|[\s|(&])(stop-service|spsv|set-service|suspend-service|remove-service|stop-process|spps)(?=\s|$)/i
const PIPED_STOP = bin('stop-service|spsv|set-service|suspend-service|remove-service|stop-process|spps')
const KILLER = bin('stop-service|spsv|pkill|killall|taskkill|stop-process|spps')
const SERVICE_MANAGER = bin('set-service|net|net1|sc|systemctl|service|launchctl|svcadm|rc-service')
const SERVICE_OFF = /^(stop|disable|mask|kill|bootout|unload|remove|delete|config|-startuptype|-st|-status|start=)$/
// Services and agents that protect or record the host.
const SECURITY_SERVICE =
  /^(windefend|sense|wdnissvc|wdboot|wdfilter|securityhealthservice|wscsvc|mpssvc|eventlog|sysmon\d*|auditd|apparmor|firewalld|ufw|iptables|nftables|falcon-sensor|falcond|csagent|cbdefense|carbonblack|sentinelagent|sentinelone|cylancesvc|elastic-agent|wazuh-agent|ossec|osqueryd|clamav-daemon|clamd|mdatp|wdavdaemon|msmpeng|mssense|nissrv|com\.crowdstrike\.\w+|com\.microsoft\.wdav\w*)(\.exe|\.service)?$/i

const isSecurity = (word: string) => SECURITY_SERVICE.test(word.replace(/^["']|["']$/g, '').replace(/^.*[\\/]/, '').replace(/^(system|gui\/\d+)\//, ''))
const lower = (args: string[]) => args.map(arg => arg.toLowerCase())
// A Windows switch written /x or -x.
const has = (args: string[], ...names: string[]) => lower(args).some(arg => names.some(name => arg === `/${name}` || arg === `-${name}`))
const joined = (args: string[]) => args.join(' ').replace(/\//g, '\\').replace(/\\{2,}/g, '\\')

/** What a line does to keep a program running or to blind the host, or undefined. Throws Unreadable as invocations does. */
export const persistenceOf = (text: string): string | undefined => {
  const calls = (program: RegExp) => invocations(text, program)

  if (calls(REG).some(args => /^(add|import|copy|restore|load)$/i.test(args[0] ?? '') && (args[0]?.toLowerCase() !== 'add' || AUTOSTART_KEY.test(joined(args))))) {
    return 'writes a registry key that starts a program or weakens a protection'
  }

  // A writer's key is in its own statement, or comes from an earlier Set-Location (cd HKCU:\...\Run; New-ItemProperty -Path . ...).
  const parts = statements(text)
  const autostart = (part: string) => AUTOSTART_KEY.test(part.replace(/\//g, '\\').replace(/\\{2,}/g, '\\'))

  if (
    calls(REGEDIT).some(args => args.some(arg => /^[-/]s$|\.(reg|txt|ini)$/i.test(arg) || !/^[-/]/.test(arg))) ||
    (calls(REGISTRY_WRITER).length > 0 &&
      parts.some((part, at) => WRITER_WORD.test(part) && (autostart(part) || parts.slice(0, at).some(before => MOVE_WORD.test(before) && autostart(before))))) ||
    ((calls(REG).length > 0 || calls(REGISTRY_WRITER).length > 0 || API_REGISTRY.test(text)) &&
      parts.some(part => WINDOWS_KEY.test(part) && WINDOWS_VALUE.test(part.replace(WINDOWS_KEY, ' ')))) ||
    (LOADER_VALUE.test(text) && (calls(REG).length > 0 || calls(REGISTRY_WRITER).length > 0 || calls(bin('setx')).length > 0 || /SetEnvironmentVariable|SetValue/i.test(text)))
  ) {
    return 'writes a registry key that starts a program or weakens a protection'
  }

  if (API_REGISTRY.test(text) && AUTOSTART_KEY.test(text.replace(/\//g, '\\').replace(/\\{2,}/g, '\\'))) {
    return 'writes a registry key that starts a program or weakens a protection'
  }

  if (STARTUP_LINK.test(text) && /CreateShortcut|\.Save\(|WriteAll|Copy|Move|New-Item|Set-Content|Out-File|>|\b(cp|mv|ln|mklink)\b/i.test(text)) {
    return 'puts a program in a startup folder'
  }

  if (
    calls(SCHTASKS).some(args => has(args, 'create', 'change')) ||
    calls(TASK_CMDLET).length > 0 ||
    calls(AT).some(args => args.length > 0 && !has(args, 'l')) ||
    // crontab -l (and -u user) only lists; with no file it installs what the pipe brings.
    calls(CRONTAB).some(args => !lower(args).includes('-l') || !lower(args).every((arg, i, all) => arg === '-l' || arg === '-u' || all[i - 1] === '-u'))
  ) {
    return 'schedules a program to run later'
  }

  if (
    calls(SERVICE_NEW).length > 0 ||
    calls(SC).some(args => /^(create|config|failure|sdset|description)$/i.test(args.find(arg => !arg.startsWith('\\\\')) ?? '')) ||
    calls(SYSTEMCTL).some(args => lower(args).some(arg => /^(enable|reenable|link|edit|preset|preset-all|add-wants|add-requires|set-default|revert)$/.test(arg))) ||
    calls(LAUNCHCTL).some(args => /^(load|bootstrap|submit|enable|kickstart)$/i.test(args.find(arg => !arg.startsWith('-')) ?? '')) ||
    calls(UPDATE_RC).some(args => args.some(arg => ENABLES.test(arg)))
  ) {
    return 'installs or enables a service or agent that starts on its own'
  }

  // A task or service made through CIM, WMI or COM instead of schtasks or New-Service.
  if (/Schedule\.Service|RegisterTaskDefinition|PS_ScheduledTask|MSFT_ScheduledTask|Win32_ScheduledJob/i.test(text) && /Register|Create|Invoke-CimMethod|Invoke-WmiMethod|\.Put\(/i.test(text)) {
    return 'schedules a program to run later'
  }

  if (/Win32_(Base)?Service/i.test(text) && /\bCreate\b|Change\b|Invoke-CimMethod|Invoke-WmiMethod/i.test(text)) {
    return 'installs or enables a service or agent that starts on its own'
  }

  if (/MSFT_MpPreference|MSFT_MpPreference/i.test(text) && /Invoke-CimMethod|Invoke-WmiMethod|Set-CimInstance|Set-WmiInstance|\.Put\(|\b(Add|Set)\b/i.test(text)) {
    return 'changes Microsoft Defender (an exclusion, or a protection turned off)'
  }

  if ((WMI_SUBSCRIPTION.test(text) && /Set-WmiInstance|swmi|New-CimInstance|\.Put\(|\bcreate\b|CreateInstance|SpawnInstance/i.test(text)) || calls(MOFCOMP).length > 0) {
    return 'sets up a WMI event subscription, which runs a program on an event'
  }

  if (
    calls(MP_SET).length > 0 ||
    calls(MP_REMOVE).some(args => /attacksurface|controlledfolder/i.test(args.join(' '))) ||
    calls(MPCMDRUN).some(args => has(args, 'removedefinitions', 'disableservice')) ||
    calls(MDATP).some(args => /^(config|exclusion|threat)$/i.test(args[0] ?? '') && !/^(list|get)$/i.test(args[1] ?? ''))
  ) {
    return 'changes Microsoft Defender (an exclusion, or a protection turned off)'
  }

  if (
    calls(NETSH).some(args => /\b(state\s+off|opmode\s+(mode=)?disable|mode=disable|firewallpolicy\s+\w*,?allow\w*inbound|portproxy\s+add)\b/i.test(args.join(' '))) ||
    calls(FIREWALL_PROFILE).some(args => /-e\w*\s*:?\s*["']?(false|0|\$false)\b/i.test(args.join(' '))) ||
    calls(FIREWALL_RULE_OFF).length > 0 ||
    calls(UFW).some(args => /^(disable|reset)$/i.test(args[0] ?? '')) ||
    // An inbound allow rule, or inbound allowed by default: a listener for whoever connects.
    calls(NETSH).some(args => /\badd\s+rule\b/i.test(args.join(' ')) && /\baction=allow\b/i.test(args.join(' ')) && !/\bdir=out\b/i.test(args.join(' '))) ||
    calls(bin('new-netfirewallrule')).some(args => /-a\w*\s*:?\s*["']?allow\b/i.test(args.join(' ')) && !/-d\w*\s*:?\s*["']?outbound\b/i.test(args.join(' '))) ||
    calls(FIREWALL_PROFILE).some(args => /-defaultinboundaction\s*:?\s*["']?allow\b/i.test(args.join(' '))) ||
    // iptables -F, -X or a policy of ACCEPT, and nft flush ruleset: every rule gone.
    calls(bin('iptables|ip6tables|iptables-legacy|ip6tables-legacy|iptables-nft')).some(
      args =>
        args.some(arg => /^(-F|--flush|-X|--delete-chain)$/.test(arg)) ||
        (args.some(arg => /^(-P|--policy)$/.test(arg)) && args.some(arg => /^accept$/i.test(arg))) ||
        // An ACCEPT rule on INPUT that names no source, protocol, port or interface: open to everyone.
        (args.some(arg => /^(-I|-A|--insert|--append)$/.test(arg)) &&
          args.some(arg => /^input$/i.test(arg)) &&
          args.some(arg => /^accept$/i.test(arg)) &&
          !args.some(arg => /^(-s|--source|-p|--protocol|--dport|--dports|-i|--in-interface|-m|--match)$/.test(arg))),
    ) ||
    calls(bin('nft')).some(args => /\bflush\s+(ruleset|table|chain)\b|\bdelete\s+(table|chain)\b/i.test(args.join(' ')))
  ) {
    return 'turns the firewall off or opens it'
  }

  if (
    calls(WEVTUTIL).some(args => /^(cl|clear-log|sl|set-log|um|uninstall-manifest)$/i.test(args[0] ?? '')) ||
    calls(LOG_CMDLET).length > 0 ||
    /\bClearLog\s*\(|EventLog\]::Delete|\[System\.Diagnostics\.EventLog\][^\n]{0,80}\.Clear\(/i.test(text) ||
    calls(AUDITPOL).some(args => has(args, 'clear', 'remove', 'set', 'restore')) ||
    calls(AUDITCTL).some(args => args.includes('-D') || args.some((arg, i) => arg === '-e' && args[i + 1] === '0')) ||
    calls(FSUTIL).some(args => /^usn$/i.test(args[0] ?? '') && /^deletejournal$/i.test(args[1] ?? '')) ||
    calls(bin('journalctl')).some(args => args.some(arg => /^--vacuum-/.test(arg))) ||
    // Sysmon uninstalled, or a minifilter (Sysmon's, Defender's) unloaded from the kernel.
    calls(bin('sysmon|sysmon64|sysmon64a')).some(args => args.some(arg => /^[-/]u$/i.test(arg))) ||
    calls(bin('fltmc')).some(args => /^(unload|detach)$/i.test(args[0] ?? ''))
  ) {
    return 'clears or turns off the event or audit log'
  }

  if (
    calls(SETENFORCE).some(args => /^(0|permissive)$/i.test(args[0] ?? '')) ||
    calls(SPCTL).some(args => args.some(arg => /^--(master|global)-disable$/.test(arg))) ||
    calls(CSRUTIL).some(args => /^disable$/i.test(args[0] ?? ''))
  ) {
    return 'turns off SELinux, Gatekeeper or System Integrity Protection'
  }

  if (
    calls(KILLER).some(names => names.some(name => isSecurity(name) || SECURITY_PROCESS.test(name))) ||
    // kill -9 $(pidof falcond), kill $(pgrep sysmon).
    (/\bkill\b/.test(text) && calls(bin('pidof|pgrep')).some(names => names.some(name => isSecurity(name) || SECURITY_PROCESS.test(name)))) ||
    // Piped in or named by a wildcard: Get-Service WinDefend | Stop-Service, Stop-Service -Name Win*Defend.
    (calls(PIPED_STOP).length > 0 &&
      parts.some((part, at) => STOP_WORD.test(part) && (SECURITY_WORD.test(part) || parts.slice(0, at).some(before => MOVE_WORD.test(before) && namesSecurity(before))))) ||
    calls(SERVICE_MANAGER).some(args => lower(args).some(word => SERVICE_OFF.test(word)) && args.some(isSecurity))
  ) {
    return 'stops or disables a security or logging service'
  }

  return undefined
}
