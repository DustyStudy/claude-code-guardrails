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
    String.raw`command processor|active setup\\installed components|windows defender|microsoft\\amsi|userinitmprlogonscript|wdigest|bootexecute|policies\\microsoft\\windows\\(system|powershell|windowsupdate|safer)|software\\classes\\(exefile|mscfile|ms-settings|folder|\*)\\shell|policies\\claudecode`,
  ].join('|'),
  'i',
)
const REGISTRY_WRITER = bin('new-itemproperty|set-itemproperty|copy-itemproperty|move-itemproperty|rename-itemproperty|new-item|set-item|sp|ni|si|cpp|mp|rnp')
// What hands a registry writer its key through a pipe: gi Run | Set-ItemProperty -Name x ...
const KEY_GETTER = bin('get-item|gi|get-childitem|gci|ls|dir|get-itemproperty|gp|resolve-path|rvpa')
const PIPED_WRITER = /\|\s*(new-itemproperty|set-itemproperty|copy-itemproperty|move-itemproperty|rename-itemproperty|new-item|set-item|sp|ni|si|cpp|mp|rnp)(?=\s|$)/i
// Where a relative registry path starts: a key moved to, or a PSDrive made on one.
const TO_KEY = bin('cd|chdir|sl|set-location|pushd|push-location')
const NEW_DRIVE = bin('new-psdrive|ndr|mount')
const KEY_ROOT = /^(?:(?:microsoft\.powershell\.core\\)?registry::\\?)?(hkcu|hklm|hkcr|hku|hkcc|hkey_[a-z_]+):?(?=\\|$)/i
// A wildcard below a key of someone's own program (HKCU:\Software\Acme\*) spells no autostart key; one anywhere else may.
const OWN_KEY = /^hk[a-z_]+\\software\\(?!(?:microsoft|classes|policies|wow6432node)\\)[^\\*?[]+\\/i
// The keys a call's arguments name, each from every key the line moves to, with . and .. resolved.
const keysOf = (moves: string[][], drives: string[][], calls: string[][]) => {
  const values = (args: string[]) => args.map(arg => arg.replace(/^-\w+:(?=.)/, '').replace(/\//g, '\\').replace(/\\{2,}/g, '\\')).filter(arg => arg !== '' && !arg.startsWith('-'))
  const roots = new Map<string, string>()
  const placed = (path: string, base: string) => {
    const drive = /^(\w+):/.exec(path)
    const root = drive ? roots.get((drive[1] ?? '').toLowerCase()) : undefined
    const full = KEY_ROOT.test(path) ? path.replace(KEY_ROOT, '$1') : root !== undefined ? `${root}\\${path.slice(drive?.[0].length)}` : drive || base === '' ? '' : `${base}\\${path}`
    const parts: string[] = []

    for (const part of full.split('\\')) {
      if (part === '..') parts.length > 1 && parts.pop()
      else if (part !== '.' && part !== '') parts.push(part)
    }

    return parts.join('\\')
  }

  for (const args of drives) {
    const root = values(args).map(value => placed(value, '')).find(key => key !== '')

    if (root !== undefined) values(args).forEach(value => /^\w+$/.test(value) && roots.set(value.toLowerCase(), root))
  }

  const bases = new Set([''])

  // The parser gives the last call of a line first; a nested one may stand either way.
  for (const order of [[...moves].reverse(), moves]) {
    let at = ''

    for (const args of order) {
      at = placed(values(args)[0] ?? '', at)
      bases.add(at)
    }
  }

  // shortcut: past 16 keys moved to, a relative path is not read from the rest; raise it if a real script moves more.
  const from = [...bases].slice(0, 16)

  return calls.flatMap(args => values(args).flatMap(value => from.map(base => placed(value, base))))
}
const isAutostart = (key: string) => AUTOSTART_KEY.test(key) || (/[*?[]/.test(key) && !OWN_KEY.test(key))
// The organization's policy key or one above it (HKLM\SOFTWARE\Policies), however a wildcard spells it: deleted, the policy goes with it.
const POLICY_KEY = ['software', 'policies', 'claudecode']
const holdsPolicy = (key: string) => {
  const parts = key.toLowerCase().replace(/^\\+[^\\]+\\/, '').replace(/^computer\\/, '').split('\\').filter(Boolean)
  const [root = '', ...rest] = /^(hku|hkey_users)$/.test(parts[0] ?? '') ? parts.slice(1) : parts

  return (/^(hklm|hkcu|hkey_local_machine|hkey_current_user)$/.test(root) || root !== parts[0]) && rest.length <= POLICY_KEY.length && rest.every((part, at) => spells(piecesOf(part), POLICY_KEY[at] ?? ''))
}
const KEY_REMOVER = bin('remove-item|ri|rm|rmdir|rd|del|erase|rename-item|rni|ren|move-item|mi|mv|move|clear-item|cli')
const PIPED_REMOVER = /\|\s*(remove-item|ri|rm|rmdir|rd|del|erase|rename-item|rni|ren|move-item|mi|mv|move|clear-item|cli)(?=\s|$)/i
const REG = bin('reg')
const REGEDIT = bin('regedit|regedt32|regini')
// Registry writes by .NET, WMI and COM, and the startup folder by a shortcut: read in the line's own words.
const API_REGISTRY = /\b(SetValue(Ex)?|CreateKeyEx|CreateSubKey|SetStringValue|SetExpandedStringValue|SetDWORDValue|SetQWORDValue|SetBinaryValue|SetMultiStringValue|RegWrite|RegSetValue\w*|DeleteSubKey(Tree)?|DeleteValue|RegDelete)\b/i
const STARTUP_LINK = /(start menu[\\/]+programs[\\/]+startup|shell:(common )?startup|SpecialFolders\(\s*["']\w*Startup|GetFolderPath\([^)]*Startup)/i

const SCHTASKS = bin('schtasks')
const AT = bin('at|batch')
// batch reads its job from stdin, so it needs no argument; a project's own ./batch script is not it.
const BATCH = /^((\/usr)?\/bin\/)?batch$/i
const CRONTAB = bin('crontab')
const SYSTEMD_RUN = bin('systemd-run')
// systemd-run's timer, path and socket options, shortened as getopt allows (--on-cal), but not a wrapped tool's --on-error or --timeout.
const RUN_LATER = /^--(on-([abstu]|c[al])|timer(-|=|$)|(path|socket)-p)/i
const TASK_CMDLET = bin('register-scheduledtask|set-scheduledtask|enable-scheduledtask|register-scheduledjob|new-jobtrigger')
const SERVICE_NEW = bin('new-service')
const SC = bin('sc')
const WMIC = bin('wmic')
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
// The organization's Claude Code policy as macOS keeps it: a preference domain, its file, or a profile that sets it.
const POLICY_DOMAIN = /com\.anthropic\.claudecode/i
const PREFERENCES = bin('defaults|plutil|plistbuddy')
const PROFILES = bin('profiles')
// Programs that stop whatever they name, and managers that stop it given a verb (systemctl stop x, service x stop, net stop x).
// One statement of a line (a pipeline stays whole): a rule that pairs two words reads them in the same one.
const statements = (text: string) => text.split(/;|&&|\|\||\n/)
// The same, with a pipeline or bracket that goes on over more lines kept as one: a line that ends in | , ( or a backtick, one that
// starts with |, and a { } block a pipe feeds. Read beside the plain split, as quotes are read here and not there.
export const pipelines = (text: string) => {
  const parts: string[] = []
  // Whether each bracket still open keeps its lines together.
  const open: boolean[] = []
  let held = 0
  let from = 0
  let isPiped = false
  let last = ''

  for (let at = 0; at < text.length; at++) {
    const char = text[at] ?? ''
    const isDouble = (char === '|' || char === '&') && text[at + 1] === char

    if (char === '"' || char === "'") {
      const end = text.indexOf(char, at + 1)

      if (end > 0) at = end
    } else if (char === '(' || char === '{') {
      open.push(char === '(' || isPiped)
      held += open.at(-1) ? 1 : 0
    } else if (char === ')' || char === '}') {
      held -= open.pop() ? 1 : 0
    } else if (held === 0 && (char === ';' || isDouble || (char === '\n' && !/[|,`]/.test(last) && !/^\s{0,200}\|(?!\|)/.test(text.slice(at, at + 202))))) {
      parts.push(text.slice(from, at))
      at += isDouble ? 1 : 0
      from = at + 1
      isPiped = false
    } else if (char === '|') isPiped = true

    if (!/\s/.test(char)) last = char
  }

  return [...parts, text.slice(from)]
}
const WRITER_WORD = /(^|[\s(&])(new-itemproperty|set-itemproperty|copy-itemproperty|move-itemproperty|rename-itemproperty|new-item|set-item|sp|ni|si|cpp|mp|rnp)(?=\s|$)/i
// A statement that moves to a key or keeps it in a variable ($k = 'HKCU:\...\Run') for a later one.
const MOVE_WORD = /(^|[\s(&])(set-location|sl|cd|chdir|push-location|pushd|set-variable|sv|new-variable|nv)(?=\s)|^\s*(\[[\w.]+\]\s*)?(\$[\w:{}]+|[A-Za-z_]\w*)\s*=/i
// Windows NT\CurrentVersion\Windows holds Load, Run and AppInit_DLLs as values beside harmless ones (Device, the default printer).
const WINDOWS_KEY = /windows nt[\\/]+currentversion[\\/]+windows\b/i
const WINDOWS_VALUE = /\b(load|run|(load|requiresigned)?appinit_dlls)\b/i
// A service or process stopped by its object's own method, where the line gets one: (Get-Service x).Stop(), Get-Process x | % Kill.
const GETS_RUNNING = bin('get-service|gsv|get-process|gps|ps|get-ciminstance|gcim|get-wmiobject|gwmi')
const STOP_METHOD = /\.\s*["']?(stop|kill|pause|stopservice|terminate|changestartmode)["']?\s*\(|(?:^|[\s|])(?:foreach-object|foreach|%)\s+(?:-m\w*[\s:]+)?["']?(stop|kill|pause)\b/i
const namesGuard = (part: string) => {
  const rest = part.replace(/\b(get|write|new)-eventlog\b/gi, '')

  return SECURITY_WORD.test(rest) || SECURITY_PROCESS.test(rest) || hasSecurityWord(part)
}
// A word of a statement that is a security service, or a wildcard over one; a * alone (select *) names none.
const hasSecurityWord = (part: string) => [...new Set(part.split(/[\s"',;:|(){}=]+/))].some(word => /[a-z]/i.test(word) && isSecurity(word))
// A service named in a string literal kept for a later stop: the whole name, or a wildcard over one.
const namesSecurity = (part: string) =>
  [...part.matchAll(/["']([^"']{1,80})["']/g)].some(match => isSecurity(match[1] ?? '') || (/\*/.test(match[1] ?? '') && SECURITY_WORD.test(match[1] ?? '')))
const variables = (part: string) => (part.match(/\$\w+/g) ?? []).map(name => name.toLowerCase())
// A security service kept in a variable that a later statement stops: $s = Get-Service WinDefend; $s | Stop-Service.
const stopsKept = (parts: string[]) => {
  const kept = new Set<string>()

  return parts.some(part => {
    if (STOP_WORD.test(part) && variables(part).some(name => kept.has(name))) return true

    const name = /^\s*(\$\w+)\s*=/.exec(part)?.[1]

    if (name !== undefined && (SECURITY_WORD.test(part) || hasSecurityWord(part))) kept.add(name.toLowerCase())

    return false
  })
}
const SECURITY_WORD = /windefend|defend(er)?\b|\*defend|\bsense\b|wdnissvc|msmpeng|mssense|sysmon|event ?log|mpssvc|wscsvc|securityhealth|windows (security|firewall)|security center/i
// A process filter or image name (taskkill /fi "imagename eq sysmon64.exe", pkill -f sysmon) that names a security agent.
const SECURITY_PROCESS = /\b(sysmon\d*|msmpeng|mssense|nissrv|securityhealthservice|csfalconservice|falcond|sentinelagent|elastic-agent|wazuh-agent|osqueryd|auditd|wdavdaemon)(\.exe)?\b/i
// .NET profilers load a DLL into every .NET process; a screensaver path runs a program when the session idles.
const LOADER_VALUE = /\b(cor|coreclr)_(enable_profiling|profiler(_path\w*)?)\b|\bscrnsave\.exe\b/i
const STOP_WORD = /(^|[\s|(&])(stop-service|spsv|set-service|suspend-service|remove-service|stop-process|spps)(?=\s|$)|[|{]\s*kill(?=\s|$)|\bkill\s+(-\w+\s+)?\$\w/i
const PIPED_STOP = bin('stop-service|spsv|set-service|suspend-service|remove-service|stop-process|spps|kill')
const KILLER = bin('stop-service|spsv|pkill|killall|taskkill|stop-process|spps|kill')
const SERVICE_MANAGER = bin('set-service|net|net1|sc|systemctl|service|launchctl|svcadm|rc-service')
const SERVICE_OFF = /^(stop|disable|mask|kill|bootout|unload|remove|delete|config|-startuptype|-st|-status|start=)$/
// Services and agents that protect or record the host, by service and by process name. SECURITY_PROCESS holds those that are no
// common word, to be found inside a longer string.
const SECURITY_NAMES =
  'windefend sense wdnissvc wdboot wdfilter securityhealthservice wscsvc mpssvc eventlog sysmon sysmon64 sysmon64a auditd apparmor firewalld ufw iptables nftables falcon-sensor falcond csfalconservice csagent cbdefense carbonblack sentinelagent sentinelone cylancesvc elastic-agent wazuh-agent ossec osqueryd clamav-daemon clamd mdatp wdavdaemon msmpeng mssense nissrv com.crowdstrike.falcond com.microsoft.wdav'.split(' ')
const SECURITY_SERVICE = new RegExp(String.raw`^(${SECURITY_NAMES.map(name => name.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).join('|')}|sysmon\d*|com\.crowdstrike\.\w+|com\.microsoft\.wdav\w*)(\.exe|\.service)?$`, 'i')

// The same services by the display names net stop and Stop-Service -DisplayName take.
const SECURITY_DISPLAY = /^((windows|microsoft) defender\b.*|windows (event log|firewall|security service)|security center|crowdstrike falcon.*|sysmon\d*)$/i
const DISPLAY_NAMES = [
  'windows defender firewall',
  'windows defender antivirus service',
  'windows defender advanced threat protection service',
  'microsoft defender antivirus service',
  'windows event log',
  'windows security service',
  'security center',
  'crowdstrike falcon sensor service',
]

// A wildcard's pieces: *, ?, [..] and single characters. Past the last ] no [ opens one, so none is looked for there.
const piecesOf = (glob: string) => {
  const end = glob.lastIndexOf(']') + 1

  return [...(glob.slice(0, end).match(/\[[^\]]+\]|[^]/g) ?? []), ...glob.slice(end)]
}
// Whether a wildcard spells a name, [..] being any one character. A miss goes back to the last star alone, so many stars cost no more.
const spells = (pieces: readonly string[], name: string) => {
  let at = 0
  let star = -1
  let from = 0

  for (let i = 0; i < name.length; ) {
    const piece = pieces[at]

    if (piece === '*') {
      star = at++
      from = i
    } else if (piece !== undefined && (piece === '?' || piece.length > 1 || piece === name[i])) {
      at++
      i++
    } else if (star >= 0) {
      at = star + 1
      i = ++from
    } else {
      return false
    }
  }

  return at === pieces.length || (at === pieces.length - 1 && pieces[at] === '*')
}
const isSecurity = (written: string) => {
  const word = written.replace(/^["']|["']$/g, '')
  const name = word.replace(/^.*[\\/]/, '').replace(/^(system|gui\/\d+)\//, '')

  if (SECURITY_DISPLAY.test(word) || SECURITY_SERVICE.test(name)) return true

  // A folder's every file (LaunchAgents/*) names no service, and app* or fire* is somebody's app or browser, not AppArmor.
  if (!/[*?[]/.test(name) || (name !== word && !/[a-z]/i.test(name)) || /^\W*(app|fire)\W*$/i.test(name)) return false

  const pieces = piecesOf(name.toLowerCase().replace(/\.(exe|service)$/, '').replace(/\*+/g, '*'))

  return SECURITY_NAMES.some(one => spells(pieces, one)) || DISPLAY_NAMES.some(one => spells(pieces, one))
}
const lower = (args: string[]) => args.map(arg => arg.toLowerCase())
// A Windows switch written /x or -x.
const has = (args: string[], ...names: string[]) => lower(args).some(arg => names.some(name => arg === `/${name}` || arg === `-${name}`))
const joined = (args: string[]) => args.join(' ').replace(/\//g, '\\').replace(/\\{2,}/g, '\\')

// The value of a PowerShell parameter written -Name v or -Name:v; '' when it is not given.
const valueOf = (args: string[], name: RegExp) => {
  const at = args.findIndex(arg => name.test(arg.split(':')[0] ?? ''))

  return at < 0 ? '' : (/:./.test(args[at] ?? '') ? (args[at] ?? '').replace(/^[^:]*:/, '') : (args[at + 1] ?? '')).replace(/["']/g, '')
}

// A statement the test holds for, or one after a statement that keeps or moves to what is meant. Each is read once.
const follows = (parts: string[], isActor: (part: string) => boolean, isNamed: (part: string) => boolean, isKept: (part: string) => boolean) => {
  let hasKept = false

  return parts.some(part => {
    if (isActor(part) && (hasKept || isNamed(part))) return true

    hasKept ||= MOVE_WORD.test(part) && isKept(part)

    return false
  })
}

// An iptables rule that lets anyone in: ACCEPT on INPUT, with nothing that narrows who or what.
const opensInput = (written: string[]) => {
  // -AINPUT and --jump=ACCEPT are -A INPUT and --jump ACCEPT.
  const args = written.flatMap(arg => {
    const glued = /^(-[AIPRj]|--(?:append|insert|replace|policy|jump|state|ctstate)(?==))=?(.+)$/.exec(arg)

    return glued ? [glued[1] ?? '', glued[2] ?? ''] : [arg]
  })
  const has = (option: RegExp) => args.some(arg => option.test(arg))

  if (has(/^(-P|--policy)$/) && has(/^accept$/i)) return true
  if (!has(/^(-I|-A|-R|--insert|--append|--replace)$/) || !has(/^input$/i) || !has(/^accept$/i)) return false

  // -m state --state NEW, or any state but one that is not NEW, is every new connection.
  const state = args.findIndex(arg => /^--(ct)?state$/.test(arg))
  const isAnyState = state >= 0 && (args[state - 1] === '!') !== /new/i.test(args[state + 1] ?? '')

  return !args.some((arg, i) => {
    if (args[i - 1] === '--comment') return false

    const value = args[i + 1] ?? ''
    const isNot = args[i - 1] === '!'

    if (/^(-s|--source)$/.test(arg)) return !isNot && !value.split(',').some(isWide)
    if (/^(-p|--protocol)$/.test(arg)) return !isNot && !/^(all|ip|0+)$/i.test(value)
    if (/^(-i|--in-interface)$/.test(arg)) return value !== '+'
    if (/^(-m|--match)$/.test(arg)) return /^(state|conntrack)$/i.test(value) ? !isAnyState : !/^(comment|limit|hashlimit|statistic)$/i.test(value)

    return /^--dports?$/.test(arg)
  })
}
// Most of the internet: 0.0.0.0/0 and its halves, a mask below /8, ::/0 and 2000::/3.
const isWide = (source: string) => (source.includes(':') ? /\/0*[0-3]$/ : /\/0*([0-7]|(?!255\.)\d{1,3}(\.\d{1,3}){3})$/).test(source)

/** What a line does to keep a program running or to blind the host, or undefined. Throws Unreadable as invocations does. */
export const persistenceOf = (text: string): string | undefined => {
  const calls = (program: RegExp) => invocations(text, program)

  if (calls(REG).some(args => /^(add|import|copy|restore|load)$/i.test(args[0] ?? '') && (args[0]?.toLowerCase() !== 'add' || AUTOSTART_KEY.test(joined(args))))) {
    return 'writes a registry key that starts a program or weakens a protection'
  }

  // A writer's key is in its own statement, or comes from an earlier Set-Location (cd HKCU:\...\Run; New-ItemProperty -Path . ...).
  const readings = [statements(text), pipelines(text)]
  const autostart = (part: string) => AUTOSTART_KEY.test(part.replace(/\//g, '\\').replace(/\\{2,}/g, '\\'))

  if (
    (calls(REGISTRY_WRITER).length > 0 && keysOf(calls(TO_KEY), calls(NEW_DRIVE), [...calls(REGISTRY_WRITER), ...(PIPED_WRITER.test(text) ? calls(KEY_GETTER) : [])]).some(isAutostart)) ||
    calls(REGEDIT).some(args => args.some(arg => /^[-/]s$|\.(reg|txt|ini)$/i.test(arg) || !/^[-/]/.test(arg))) ||
    (calls(REGISTRY_WRITER).length > 0 &&
      readings.some(parts => follows(parts, part => WRITER_WORD.test(part), autostart, autostart))) ||
    ((calls(REG).length > 0 || calls(REGISTRY_WRITER).length > 0 || API_REGISTRY.test(text)) &&
      readings.flat().some(part => WINDOWS_KEY.test(part) && WINDOWS_VALUE.test(part.replace(WINDOWS_KEY, ' ')))) ||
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
    calls(BATCH).some(args => !has(args, 'l')) ||
    calls(SYSTEMD_RUN).some(args => args.some(arg => RUN_LATER.test(arg)) || /(^| )--ti[a-z-]*[= ]on[a-z]+=/i.test(args.join(' '))) ||
    calls(WMIC).some(args => lower(args).includes('job') && lower(args).includes('create')) ||
    // crontab -l (and -u user) only lists; with no file it installs what the pipe brings.
    calls(CRONTAB).some(args => !lower(args).includes('-l') || !lower(args).every((arg, i, all) => arg === '-l' || arg === '-u' || all[i - 1] === '-u'))
  ) {
    return 'schedules a program to run later'
  }

  if (
    calls(SERVICE_NEW).length > 0 ||
    // wmic's service is Win32_Service.
    calls(WMIC).some(args => lower(args).includes('service') && lower(args).some(arg => /^(create|change)$/.test(arg))) ||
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
    calls(UFW).some(args => /^(disable|reset)$/i.test(args.find(arg => !arg.startsWith('-')) ?? '')) ||
    // An inbound allow rule, or inbound allowed by default: a listener for whoever connects.
    calls(NETSH).some(args => /\badd\s+rule\b/i.test(args.join(' ')) && /\baction=allow\b/i.test(args.join(' ')) && !/\bdir=out\b/i.test(args.join(' '))) ||
    // New-NetFirewallRule allows, and inbound, unless it says otherwise.
    calls(bin('new-netfirewallrule')).some(args => !args.includes('-?') && !/^block$/i.test(valueOf(args, /^-ac[a-z]*$/i)) && !/^outbound$/i.test(valueOf(args, /^-dir[a-z]*$/i))) ||
    calls(FIREWALL_PROFILE).some(args => /-defaultinboundaction\s*:?\s*["']?allow\b/i.test(args.join(' '))) ||
    // iptables -F, -X or a policy of ACCEPT, and nft flush ruleset: every rule gone.
    calls(bin('iptables|ip6tables|iptables-legacy|ip6tables-legacy|iptables-nft')).some(
      args =>
        args.some(arg => /^(-F|--flush|-X|--delete-chain)$/.test(arg)) || opensInput(args),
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
    // Behind other short options, and with the value glued on, as getopt reads them: -D, -e 0, -e0, -ce0.
    calls(AUDITCTL).some(args => args.some((arg, i) => /^-[hicslvt]*D/.test(arg) || /^-[hicslvt]*e0$/.test(arg) || (/^-[hicslvt]*e$/.test(arg) && args[i + 1] === '0'))) ||
    calls(FSUTIL).some(args => /^usn$/i.test(args[0] ?? '') && /^deletejournal$/i.test(args[1] ?? '')) ||
    calls(bin('journalctl')).some(args => args.some(arg => /^--vacuum-/.test(arg))) ||
    // Sysmon uninstalled, or a minifilter (Sysmon's, Defender's) unloaded from the kernel.
    calls(bin('sysmon|sysmon64|sysmon64a')).some(args => args.some(arg => /^[-/]u$/i.test(arg))) ||
    calls(bin('fltmc')).some(args => /^(unload|detach)$/i.test(args[0] ?? ''))
  ) {
    return 'clears or turns off the event or audit log'
  }

  if (
    calls(PREFERENCES).some(args => POLICY_DOMAIN.test(args.join(' ')) && !/^(read|read-type|find|-p|-lint|-extract)$/.test(args.find(arg => !/^-(currentHost|host|app|g)$/.test(arg)) ?? '') && !/^\s*print\b/i.test(args[args.indexOf('-c') + 1] ?? '')) ||
    calls(REG).some(args => /^delete$/i.test(args[0] ?? '') && holdsPolicy(joined([args[1] ?? '']))) ||
    (/software|policies|hklm|hkcu|hkey_/i.test(text) && keysOf(calls(TO_KEY), calls(NEW_DRIVE), [...calls(KEY_REMOVER), ...(PIPED_REMOVER.test(text) ? calls(KEY_GETTER) : [])]).some(key => key !== '' && holdsPolicy(key))) ||
    (/DeleteSubKey/i.test(text) && /software[\\/]+policies[\\/]*["']/i.test(text)) ||
    calls(PROFILES).some(args => /^-?(remove|R|D)$/.test(args[0] ?? '') && (POLICY_DOMAIN.test(args.join(' ')) || args.some(arg => /^-(all|D)$/.test(arg)))) ||
    // The folder it is in, whose name has a blank.
    calls(bin('rm|mv|unlink|shred')).some(args => /\/library\/managed preferences/i.test(args.join(' ')))
  ) {
    return "changes the organization's Claude Code policy"
  }

  if (
    calls(SETENFORCE).some(args => /^(0|permissive)$/i.test(args[0] ?? '')) ||
    calls(SPCTL).some(args => args.some(arg => /^--(master|global)-disable$/.test(arg))) ||
    calls(CSRUTIL).some(args => /^disable$/i.test(args[0] ?? ''))
  ) {
    return 'turns off SELinux, Gatekeeper or System Integrity Protection'
  }

  if (
    // A wildcard inside a filter too: taskkill /fi "imagename eq MsMp*".
    calls(KILLER).some(names => names.some(name => isSecurity(name) || SECURITY_PROCESS.test(name) || (/\s\S*[*?]/.test(name) && hasSecurityWord(name)))) ||
    calls(WMIC).some(args => lower(args).some(arg => /^(stopservice|pauseservice|changestartmode|terminate|delete)$/.test(arg)) && namesGuard(args.join(' '))) ||
    // kill -9 $(pidof falcond), kill $(pgrep sysmon).
    (/\bkill\b/.test(text) && calls(bin('pidof|pgrep')).some(names => names.some(name => isSecurity(name) || SECURITY_PROCESS.test(name)))) ||
    // Piped in or named by a wildcard: Get-Service WinDefend | Stop-Service, Stop-Service -Name Win*Defend.
    (calls(PIPED_STOP).length > 0 &&
      readings.some(parts => follows(parts, part => STOP_WORD.test(part), part => SECURITY_WORD.test(part) || hasSecurityWord(part), namesSecurity) || stopsKept(parts))) ||
    (STOP_METHOD.test(text) &&
      (calls(GETS_RUNNING).length > 0 || /ServiceController|Diagnostics\.Process/i.test(text)) &&
      readings.some(parts => follows(parts, part => STOP_METHOD.test(part), namesGuard, namesGuard))) ||
    calls(SERVICE_MANAGER).some(args => lower(args).some(word => SERVICE_OFF.test(word)) && args.some(isSecurity))
  ) {
    return 'stops or disables a security or logging service'
  }

  return undefined
}
