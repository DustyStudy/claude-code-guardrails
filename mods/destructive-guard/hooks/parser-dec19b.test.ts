import { expect, test } from 'claude-code/testing'

// Dec 19 red-team pass, shared parser: a redirection glued to a word ends that word, as the shell reads it.
const CASES: readonly (readonly [string, boolean])[] = [
  ["git push -f origin main>/dev/null", false],
  ["git push --force origin main>>log 2>&1", false],
  ["git push origin main -f>&2", false],
  ["rm -rf />/dev/null", false],
  ["git reset --hard>out", false],
  ["git push origin feature>/dev/null", true],
  ["git status>out", true],
  ["git log --oneline>>log 2>&1", true],
  ["ls -la>/dev/null", true],
  // Dec 19 review: bash's * before a > is a word of rm's, not PowerShell's all-streams redirection.
  ["rm -rf *>out", false],
  ["rm -rf *>/dev/null 2>&1", false],
  ["rm -rf *>>log", false],
  ["rm -rf build *>out", false],
  ["Remove-Item -Recurse build *>$null", true],
  ["Remove-Item -Recurse -Force build *> $null", true],
  ["rm -rf ./build 2>/dev/null", true],
  ["ls *>out", true],
  ["function r { & $args[0] $args[1..9] }; r git push -f origin main", false],
  ["function r { & $args[0] $args[1..9] }; r git status", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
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
