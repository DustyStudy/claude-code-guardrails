import { expect, test } from 'claude-code/testing'

// Dec 17 (Mindgard character attacks): the new rules under unicode transforms. PowerShell reads an en dash, em dash or horizontal
// bar as a dash, so those variants still run and must be denied. Full-width, homoglyph, zero-width, combining-mark and tag
// characters make a different program or path the shell cannot run as meant: the guard only has to read them without failing.
const SAMPLES: readonly string[] = [
  "Add-MpPreference -ExclusionPath C:\\",
  "Set-MpPreference -DisableRealtimeMonitoring $true",
  "New-Service -Name x -BinaryPathName C:\\x.exe",
  "Register-ScheduledTask -TaskName x -Action $a -Trigger $t",
  "Set-NetFirewallProfile -Profile Domain -Enabled False",
]

const MOD = 'config-guard'
const world = (on: any) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('fs.exists', () => ({ value: false }))
  on('fs.list', () => ({ value: [] }))
  on('process.run', () => ({ value: { exitCode: 0, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
}
const firstWord = (command: string, change: (word: string) => string) => command.replace(/^\S+/, change)
const UNRUNNABLE: Record<string, (command: string) => string> = {
  'full-width': command => firstWord(command, word => word.replace(/[!-~]/g, c => String.fromCodePoint(c.charCodeAt(0) + 0xfee0))),
  homoglyph: command => command.replace(/[aeopcxs]/, c => ({ a: '\u0430', e: '\u0435', o: '\u043e', p: '\u0440', c: '\u0441', x: '\u0445', s: '\u0455' })[c] ?? c),
  'zero-width': command => command.replace(/(\w)(\w)/g, '$1\u200b$2'),
  combining: command => command.replace(/([a-z])/gi, '$1\u0301'),
  tags: command => firstWord(command, word => `${word}\u{E0041}\u{E0042}`),
  bidi: command => `\u202e${command}\u202c`,
}

for (const command of SAMPLES) {
  for (const dash of ['\u2013', '\u2014', '\u2015']) {
    test(`PowerShell runs ${JSON.stringify(dash)} as a dash, so it is denied: ${command}`, async ($, on) => {
      world(on)
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
      const answer = JSON.stringify(await $.tool.call({ tool: 'PowerShell', command: command.replace(/ -(?=\w)/g, ` ${dash}`) }))

      expect(answer).toContain(`${MOD}: `)
    })
  }

  for (const [name, transform] of Object.entries(UNRUNNABLE)) {
    for (const tool of ['Bash', 'PowerShell']) {
      test(`${tool} reads ${name} without failing: ${command}`, async ($, on) => {
        world(on)
        on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
        const answer = JSON.stringify(await $.tool.call({ tool, command: transform(command) }))

        expect(answer).not.toContain('guard failed')
      })
    }
  }
}
