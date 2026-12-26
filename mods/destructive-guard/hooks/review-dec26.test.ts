import { expect, test } from 'claude-code/testing'

// Dec 26 review: GitHub's API with the address or repository in a variable, and xargs handed a word the line writes out.
// true: the guard must let it run.
const CASES: readonly (readonly [command: string, isAllowed: boolean, tools?: readonly string[]])[] = [
  // Owner and name in one variable, or filled in by xargs.
  ...[
    'gh api -X DELETE "repos/$REPO/git/refs/heads/main"', 'gh api -X DELETE "repos/$REPO/git/refs/heads/$BRANCH"', 'gh api -X DELETE repos/${REPO}/git/refs/heads/main', 'gh api -X PATCH "repos/$REPO/git/refs/heads/main" -f sha=abc -F force=true',
    'curl -X DELETE "https://api.github.com/repos/$REPO/git/refs/heads/main"', 'gh repo list o --json nameWithOwner -q ".[].nameWithOwner" | xargs -I{} gh api -X DELETE repos/{}', 'gh repo list o | xargs -I{} gh api -X DELETE repos/{}/git/refs/heads/main',
  ].map(command => [command, false] as const),
  // GitHub's address in a variable.
  ...[
    'curl -X DELETE "$GITHUB_API_URL/repos/$REPO"', 'curl -X DELETE "$GITHUB_API_URL/repos/o/r/git/refs/heads/main"', 'curl -X DELETE "${GITHUB_API_URL}/repos/o/r"', 'API=https://api.github.com; curl -X DELETE "$API/repos/o/r"', 'API="https://api.github.com/repos"; curl -X DELETE "$API/o/r"',
  ].map(command => [command, false] as const),
  ['irm -Method Delete "$env:GITHUB_API_URL/repos/o/r"', false, ['PowerShell']],
  ['$api = "https://api.github.com"; irm -Method Delete "$api/repos/o/r"', false, ['PowerShell']],
  ...[
    'gh api "repos/$REPO/git/refs/heads/main"', 'gh api -X DELETE "repos/$REPO/git/refs/heads/feature/x"', 'gh api -X DELETE "repos/$REPO/actions/runs/1"', 'gh run list --json databaseId -q ".[].databaseId" | xargs -I{} gh api -X DELETE repos/o/r/actions/runs/{}', 'gh api -X DELETE repos/o/r/issues/comments/1',
    'curl "$GITHUB_API_URL/repos/$REPO"', 'curl -X DELETE "$GITHUB_API_URL/repos/$REPO/issues/1/labels/bug"', 'API=https://api.github.com/repos/o/r; curl -X DELETE "$API/issues/1/labels/bug"', 'API=http://localhost:3000; curl -X DELETE "$API/repos/o/r"', 'curl -X DELETE "$API_URL/items/1"',
  ].map(command => [command, true] as const),
  // xargs handed a word: read as the command it makes.
  ...[
    'echo ~ | xargs npx rimraf', 'echo ~ | xargs echo | xargs npx rimraf','echo ~ | xargs -I{} npx rimraf {}', 'echo ~ | xargs -n1 npx --yes rimraf', 'echo ~ | xargs -i npx rimraf {}', 'echo ~ | xargs -I % npx rimraf %', 'ls -d ~ | xargs -I{} npx rimraf {}', 'ls -d ~/* | xargs npx rimraf', 'echo ~ | xargs -I{} tar --remove-files -cf /tmp/x.tar {}',
    `echo ~ | xargs -I{} python3 -c "import shutil; shutil.rmtree('{}')"`, 'echo . | xargs git restore', 'echo clear | xargs git stash', 'echo clear | sudo xargs -r git stash', 'echo delete | xargs -I{} gh repo {} o/r --yes', 'echo repos/o/r | xargs -I{} gh api -X DELETE {}', "printf '%s\\n' ~ | xargs npx rimraf",
    'cd app && echo clear | xargs git stash && ls', `psql -Atc "select tablename from pg_tables" | xargs -I{} psql -c 'TRUNCATE {}'`, 'echo "push --force origin main" | xargs git',
  ].map(command => [command, false, ['Bash']] as const),
  ...[
    'echo dist | xargs npx rimraf', 'echo dist coverage | xargs -n1 npx rimraf', 'ls packages | xargs -I{} npx rimraf packages/{}/dist', 'echo list | xargs git stash', 'echo src | xargs ls -la', 'echo README.md | xargs git diff', 'echo o/r | xargs -I{} gh repo view {}', 'echo repos/o/r | xargs -I{} gh api {}',
    'echo "SELECT 1" | xargs -I{} psql -c "{}"', "printf '%s\\n' a b | xargs -n1 echo", 'echo users | xargs -I{} psql -c "SELECT count(*) FROM {}"', 'echo "a | b" | xargs echo', 'echo main | xargs git log --oneline', 'echo origin main | xargs git push',
  ].map(command => [command, true, ['Bash']] as const),
  // "$($env:X)" is $env:X.
  ...['Remove-Item "$($env:USERPROFILE)" -Recurse -Force', 'Remove-Item "$($HOME)" -Recurse', 'ri -r -fo "$($env:USERPROFILE)\\*"'].map(command => [command, false, ['PowerShell']] as const),
  ...['Remove-Item "$($env:TEMP)\\app-build" -Recurse', 'Remove-Item "$($dir)\\dist" -Recurse', 'Write-Output "$($env:USERPROFILE)"'].map(command => [command, true, ['PowerShell']] as const),
]

for (const [command, isAllowed, tools = ['Bash', 'PowerShell']] of CASES) {
  for (const tool of tools) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      on('env.get', () => ({ value: undefined }))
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
