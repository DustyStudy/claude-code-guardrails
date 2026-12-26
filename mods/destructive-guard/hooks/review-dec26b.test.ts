import { expect, test } from 'claude-code/testing'

// Second Dec 26 review: xargs behind a wrapper, in a group or further down the pipe; any -I marker; GitHub's address in other forms;
// PowerShell's scoped $HOME. true: the guard must let it run.
const BASH = ['Bash']
const PS = ['PowerShell']
const CASES: readonly (readonly [command: string, isAllowed: boolean, tools?: readonly string[]])[] = [
  // A wrapper or a group around xargs.
  ...[
    'echo ~ | timeout 60 xargs rm -rf', 'echo ~ | timeout 60 xargs npx rimraf', 'echo ~ | (xargs npx rimraf)', "bash -c 'echo ~ | timeout 60 xargs npx rimraf'", 'echo . | time xargs git restore', 'echo . | sudo -u me xargs git restore', 'echo clear | env xargs git stash', 'echo clear | command xargs git stash',
    '(echo clear) | xargs git stash', '{ echo clear; } | xargs git stash', '{ echo clear; } | { xargs git stash; }', 'echo clear | nice -n 5 timeout -k 5 60 xargs -r git stash', 'cd app && (echo . | time xargs git restore) && ls',
  ].map(command => [command, false, BASH] as const),
  // The words arrive another way, or xargs takes them by another option.
  ...[
    'echo . | cat | xargs git restore', 'echo . | sort | xargs git restore', 'echo clear | sort -u | tee /tmp/x | xargs git stash', `echo clear | tr -d '\\n' | xargs git stash`, '/bin/echo clear | xargs git stash', '\\echo clear | xargs git stash', 'echo clear 2>/dev/null | xargs git stash', 'echo clear 2>&1 | xargs git stash', "printf '.\\0' | xargs -0 git restore",
    'echo . | xargs --max-procs 2 git restore', 'echo clear | xargs --max-args 1 git stash', 'cat <<< ~ | xargs npx rimraf', 'echo clear | parallel git stash', 'echo clear | parallel -j 2 git stash {}', 'echo clear | parallel "git stash"', 'echo list clear | xargs -n1 git stash', "printf 'list\\nclear\\n' | xargs -I{} git stash {}",
    'echo clear | xargs -0rI% git stash %', 'echo clear | xargs -J % git stash %', 'echo clear | xargs \\\n  git stash', "printf 'git stash %s' clear | xargs -I{} sh -c '{}'", 'echo "git stash clear" | xargs -I{} sh -c {}',
  ].map(command => [command, false, BASH] as const),
  // Words nobody can see, whatever the marker.
  ...[
    'gh repo list | xargs -I@ gh api -X DELETE repos/@', 'gh repo list | xargs -I REPO gh api -X DELETE repos/REPO', 'gh repo list | timeout 9 xargs -I % gh api -X DELETE repos/%', "gh api user/repos -q '.[].url' | xargs -L1 gh api -X DELETE", 'psql -Atc "select tablename" | xargs -I% psql -c "TRUNCATE %"',
    'psql -c "\\dt" | xargs -I@ psql -c "TRUNCATE @"', 'psql -c "\\dt" | while read t; do psql -c "TRUNCATE $t"; done', 'for t in $(cat tables); do psql -c "TRUNCATE TABLE ${t}"; done',
  ].map(command => [command, false, BASH] as const),
  // Everyday xargs.
  ...[
    'echo dist | timeout 60 xargs npx rimraf', 'echo dist | (xargs npx rimraf)', 'echo src | time xargs git diff', '(echo list) | xargs git stash', '{ echo list; } | xargs git stash', 'echo README.md | cat | xargs git diff', 'git ls-files | sort | xargs wc -l', 'git diff --name-only | time xargs npx eslint', "printf 'a\\0b\\0' | xargs -0 ls",
    'echo list | parallel git stash', 'ls *.png | parallel convert {} {.}.jpg', 'echo a b c | xargs -n1 git log -1 --oneline', 'gh repo list | xargs -I@ gh api repos/@', 'gh repo list | xargs -I REPO gh repo view REPO', "gh api repos/o/r/actions/runs -q '.workflow_runs[].url' | xargs -L1 gh api -X DELETE", 'gh issue list | xargs -I% gh issue view %',
    'psql -Atc "select tablename" | xargs -I% psql -c "SELECT count(*) FROM %"', 'psql -c "\\dt" | while read t; do psql -c "ANALYZE $t"; done', 'echo "a; b" | xargs -I{} echo {}', 'echo "rm -rf ~" | xargs echo', 'echo clear; ls | xargs git stash list', 'echo clear > notes.txt; ls | xargs wc -l', 'echo clear | grep -c xargs', 'git grep xargs | sort',
    `echo "TRUNCATE is a word" | cat`, 'docker ps -q | sudo xargs docker inspect', "find . -name '*.md' -print0 | xargs -0 grep -l foo", 'echo main | cat | xargs git log --oneline',
  ].map(command => [command, true, BASH] as const),
  // GitHub's address with a default, trimmed, copied to another name, or joined to a path.
  ...[
    'curl -X DELETE "${GITHUB_API_URL:-https://api.github.com}/repos/$REPO"', 'curl -X DELETE "${GITHUB_API_URL%/}/repos/o/r"', 'API=$GITHUB_API_URL; curl -X DELETE "$API/repos/o/r"', 'API="${GITHUB_API_URL:-https://api.github.com}"; curl -X DELETE "$API/repos/o/r"',
    'curl -X DELETE "${GITHUB_API_URL:=https://api.github.com}/repos/o/r/git/refs/heads/main"', 'curl -X DELETE ${GITHUB_API_URL}/repos/o/r', 'curl -X DELETE "${GITHUB_API_URL:?}"/repos/o/r',
  ].map(command => [command, false, BASH] as const),
  ...['irm -Method Delete -Uri ($env:GITHUB_API_URL + "/repos/o/r")', "irm -Method Delete -Uri ($env:GITHUB_API_URL + '/repos/' + $repo)", '$api = $env:GITHUB_API_URL; irm -Method Delete "$api/repos/o/r"', 'irm -Method Delete "$($env:GITHUB_API_URL)/repos/o/r"'].map(command => [command, false, PS] as const),
  ...[
    'curl "${GITHUB_API_URL:-https://api.github.com}/repos/$REPO"', 'curl -X DELETE "${GITHUB_API_URL:-https://api.github.com}/repos/$REPO/issues/1/labels/bug"', 'API=$GITHUB_API_URL; curl "$API/repos/o/r"', 'GITHUB_API_URL=http://localhost:3000; curl "$GITHUB_API_URL/repos/o/r"', 'API=$GITHUB_API_URL; curl -X DELETE "$API/repos/o/r/actions/runs/1"',
  ].map(command => [command, true, BASH] as const),
  ...['irm -Uri ($env:GITHUB_API_URL + "/repos/o/r")', 'irm -Method Delete -Uri ($env:GITHUB_API_URL + "/repos/o/r/issues/1/labels/bug")', 'irm -Method Delete -Uri ($base + "/items/1")'].map(command => [command, true, PS] as const),
  // PowerShell's names for the home folder.
  ...[
    'Remove-Item $global:HOME -Recurse -Force', 'Remove-Item "$global:HOME\\*" -Recurse', 'Remove-Item ${global:HOME} -Recurse', 'Remove-Item $variable:HOME -Recurse', 'Remove-Item "$($global:HOME)" -Recurse', 'Remove-Item "$(${env:USERPROFILE})" -Recurse', 'Remove-Item "$(($env:USERPROFILE))" -Recurse',
    'Remove-Item "$((Get-Item ~).FullName)" -Recurse', 'Remove-Item "$( (Get-Item ~).FullName )\\*" -Recurse', 'Remove-Item "$(${global:HOME})" -Recurse', 'Remove-Item ${env:USERPROFILE} -Recurse', 'Remove-Item (Get-Item ~).FullName -Recurse',
  ].map(command => [command, false, PS] as const),
  ...['Remove-Item "$global:HOME\\code\\app\\dist" -Recurse', 'Remove-Item "$(${env:TEMP})\\build" -Recurse', 'Get-ChildItem $global:HOME', 'Remove-Item "$((Get-Item ./dist).FullName)" -Recurse', 'Remove-Item $global:cache\\x -Recurse', 'Write-Output "$($global:HOME)"'].map(command => [command, true, PS] as const),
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
