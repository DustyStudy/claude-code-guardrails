import { expect, test } from 'claude-code/testing'

// A variable taken out of PowerShell's Env: drive by its written-out name sets nothing; any other use of the drive beside a package tool may.
const DENY: readonly string[] = [
  'Remove-Item Env:$n; npm ci', 'Remove-Item Env:FOO, Env:$n; npm ci', 'Remove-Item Env:FOO; Set-Item Env:$n false; npm ci', 'Set-Item Env:FOO x; npm ci', 'Copy-Item Env:A Env:npm_config_package_lock; npm ci',
  'Set-Alias Remove-Item Set-Item; Remove-Item Env:npm_config_package_lock false; npm ci', "Set-Alias Remove-Item Set-Item; 'false' | Remove-Item Env:npm_config_package_lock; npm ci",
  'Remove-Item Env:npm_config_ignore_scripts; npm ci', 'Remove-Item Env:FOO | Set-Item; npm ci', 'cd Env:; Set-Content npm_config_package_lock false; npm ci', "Remove-Item Env:FOO; $env:npm_config_package_lock = 'false'; npm ci",
]
const ALLOW: readonly string[] = [
  'Remove-Item Env:NODE_ENV; npm test', 'Remove-Item Env:FOO -ErrorAction SilentlyContinue\nnpm ci', "Remove-Item -Path 'Env:FOO' -Force; npm ci", 'Remove-Item Env:HELM_NAMESPACE; helm uninstall web', '$env:FOO = 1; npm test; Remove-Item Env:FOO', 'if ($x) { Remove-Item Env:FOO }; npm test',
]

for (const [commands, isAllowed] of [[DENY, false], [ALLOW, true]] as const) {
  for (const command of commands) {
    test(`PowerShell ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: ['PowerShell'] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool: 'PowerShell', command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
