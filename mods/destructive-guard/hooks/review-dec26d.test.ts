import { expect, test } from 'claude-code/testing'

// Fourth Dec 26 review: git's history written by the file tools, what a loop, dirname, tr or sed hands on, other code hosts and
// database clients, and xargs with a marker that is only part of a path. true: the guard must let it run.
const BASH = ['Bash']
const PS = ['PowerShell']
const WRITE = ['Write', 'Edit']
type Input = string | Readonly<Record<string, unknown>>
const file = (path: string) => ({ file_path: path, content: 'x', old_string: 'a', new_string: 'b' })
const CASES: readonly (readonly [input: Input, isAllowed: boolean, tools?: readonly string[]])[] = [
  // Write and Edit onto the history.
  ...[
    '.git/HEAD', '.git/refs/heads/main', '.git/objects/ab/cd', '.git/packed-refs', '.git/logs/HEAD', '/home/me/code/app/.git/HEAD', 'C:\\repos\\app\\.git\\HEAD', '.GIT/head', '.git./HEAD', '.git /HEAD', 'GIT~1/HEAD', '.git/PACKED~1',
    '.git::$INDEX_ALLOCATION/HEAD', '.git/HEAD::$DATA', '.git/HEAD.', '\\\\?\\C:\\repos\\app\\.git\\HEAD', 'src/../.git/HEAD', '.git/x/../HEAD', '.git/./HEAD', '.git//HEAD', '.git/worktrees/w/HEAD', '.git/modules/a/b/refs/heads/x', 'repo.git/HEAD',
  ].map(path => [file(path), false, WRITE] as const),
  ...['.git/COMMIT_EDITMSG', '.git/MERGE_MSG', '.git/config', '.git/info/exclude', '.git/hooks/pre-commit', '.git/index.lock', '.git/rebase-merge/git-rebase-todo', '.github/HEAD', '.gitignore', 'src/refs/heads/x', 'docs/HEAD', 'src/objects/a.ts', 'src/a.ts'].map(path => [file(path), true, WRITE] as const),
  [{ notebook_path: '.git/HEAD', new_source: 'x' }, false, ['NotebookEdit']],
  [{ notebook_path: 'a.ipynb', new_source: 'x' }, true, ['NotebookEdit']],
  [{ path: '.git/HEAD', content: 'x' }, false, ['mcp__fs__write_file']],
  [{ source: '.git/HEAD', destination: 'x' }, false, ['mcp__fs__move_file']],
  [{ files: [{ filePath: '.git/refs/heads/main' }] }, false, ['mcp__fs__edit_files']],
  [{ path: '.git/HEAD' }, true, ['mcp__fs__read_file']],
  [{ path: 'a.md', content: '.git/HEAD' }, true, ['mcp__fs__write_file']],
  ['echo x > .git/modules/sub/HEAD', false], ['rm -rf .git/modules/sub/objects', false, BASH], ['rm -rf .git/modules/sub', true, BASH],
  // Words a loop, dirname or git rev-parse hands on.
  ...[
    'echo --hard | while read f; do git reset $f; done', 'while read f; do git reset $f; done <<< --hard', 'while read a f; do git reset $f; done < <(echo x --hard)', 'printf "%s\\n" a --hard | while read -r f; do git reset "$f"; done', 'echo --hard x | while read f g; do git reset $f; done', 'find / | while read f; do rm -rf "$f"; done; echo a | while read x; do echo $x; done',
    'dirname ~/x | xargs rm -rf', 'dirname ~/x | xargs -I{} rm -rf {}', 'dirname "$HOME/x" | xargs rm -rf', 'dirname /etc | xargs rm -rf',
    'git rev-parse --is-inside-work-tree --show-toplevel | xargs rm -rf', 'git rev-parse --show-toplevel --git-dir | xargs rm -rf', 'git rev-parse --git-path objects | xargs rm -rf',
    'cat l | xargs -I{} git worktree {} --force x', 'git worktree $V --force x',
  ].map(command => [command, false, BASH] as const),
  ...[
    'echo a b | while read f; do git add $f; done', 'while read f; do git add "$f"; done < list.txt', 'echo src/a.ts | while read f; do rm "$f"; done', 'dirname src/a/b.ts | xargs mkdir -p', 'dirname dist/a/b.js | xargs rm -rf', 'git rev-parse --git-dir | xargs ls', 'git rev-parse --short HEAD | xargs echo',
    'git worktree add ../x', 'git worktree remove ../x', 'git worktree list | grep x',
  ].map(command => [command, true, BASH] as const),
  ...['$x, $y = (gci ~)[0,1]; $x | ri -r -fo', '$x, $y = gci ~; $y | ri -r -fo'].map(command => [command, false, PS] as const),
  ...['$x, $y = gci dist; $x | ri -r -fo', '$a, $b = 1, 2; echo $a'].map(command => [command, true, PS] as const),
  ...[`perl -e "use File::Path; rmtree(q(/home/me))"`, `perl -e "use File::Path; rmtree(q{/home/me})"`, `perl -e "use File::Path; remove_tree(qq[/home/me])"`, `ruby -rfileutils -e "FileUtils.rm_rf(%(/home/me))"`].map(command => [command, false] as const),
  ...[`perl -e "use File::Path; rmtree(q(dist))"`, `ruby -rfileutils -e "FileUtils.rm_rf(%(dist))"`].map(command => [command, true] as const),
  ...["& @('git','x')[0] push --force origin main", "& @('git','x')[0] reset --hard"].map(command => [command, false] as const),
  // tr, sed and rev on the way to a shell.
  ...[
    "echo 'ls@git reset --hard' | tr '@' '\\012' | sh", "echo 'lsXgit reset --hard' | tr X '\\n' | sh", "echo 'git@reset@--hard' | tr @ ' ' | sh", "echo 'g@it reset --hard' | tr -d @ | sh", "echo 'ls@git reset --hard' | sed 's/@/\\n/g' | sh", "echo 'lsXXgit reset --hard' | sed -e 's/XX/\\n/' | bash",
    "tr @ '\\n' <<< 'ls@git reset --hard' | sh", "cat <<EOF | tr @ '\\n' | sh\nls@git reset --hard\nEOF", "echo 'GIT RESET --HARD' | tr A-Z a-z | bash", "echo 'GIT RESET --HARD' | tr '[:upper:]' '[:lower:]' | bash", "echo 'tvg erfrg --uneq' | tr a-z n-za-m | sh", "echo 'drah-- teser tig' | rev | sh",
    "echo 'x/home/me' | tr -d x | xargs rm -rf", "echo '~@x' | tr @ '\\n' | xargs rm -rf",
    "echo 'ls@git reset --hard' | tr @ '\\n' > x.sh; sh x.sh", "eval \"$(echo 'ls@git reset --hard' | tr @ '\\n')\"", "{ echo 'ls@git reset --hard' | tr @ '\\n'; } | sh", "x='ls@git reset --hard'; echo \"$x\" | tr @ '\\n' | sh", "echo 'ls@git,reset,--hard' | tr @ '\\n' | tr , ' ' | sh",
  ].map(command => [command, false, BASH] as const),
  ...[
    "rm -rf ./dist && pwd | tr / '\\n'", "rm -rf ./dist && echo $PATH | tr : '\\n'", "cat x.sh | tr -d '\\r' | bash", "git diff --name-only | tr '\\n' ' ' | xargs eslint", "git branch --show-current | tr / - | xargs -I{} docker build -t app:{} .", "echo a,b | tr , '\\n' | sort", "VERSION=$(cat VERSION | tr -d ' \\n'); echo $VERSION", "sed 's/foo/bar/g' a.txt > b.txt",
  ].map(command => [command, true, BASH] as const),
  // The marker is part of a path: a named folder below what is read, or the folder git runs in.
  ...[
    'echo build | xargs -I{} rm -rf ./{}', 'git rev-parse --show-toplevel | xargs -I{} git -C {} status', 'cat l | xargs -I{} git -C {} log', 'git rev-parse --show-toplevel | xargs -I{} rm -rf {}/dist', 'git rev-parse HEAD | xargs -I{} rm -rf dist/{}',
  ].map(command => [command, true, BASH] as const),
  ...[
    'cat l | xargs -I{} rm -rf {}/..', 'cat l | xargs -I{} rm -rf {}/.git', 'cat l | xargs -I{} rm -rf .git/{}', 'cat l | xargs -I{} rm -rf dist/../{}', 'cat l | xargs -I{} rm -rf /{}', 'cat l | xargs -I{} rm -rf ~/{}', 'echo ~ | xargs -I{} rm -rf {}/Documents', "echo '..' | xargs -I{} rm -rf dist/{}/..", "echo '../..' | xargs -I{} rm -rf dist/{}",
    'echo .git | xargs -I{} rm -rf ./{}', 'echo ../x/.. | xargs -I{} rm -rf ./{}', 'echo build . | xargs -I{} rm -rf ./{}', 'echo build | sed s/build/./ | xargs -I{} rm -rf ./{}', 'git rev-parse --show-toplevel | xargs -I{} rm -rf {}/.', 'git rev-parse --show-toplevel | xargs -I{} rm -rf {}/.git',
    'cat l | xargs -I{} git -C {} reset --hard', 'cat l | xargs -I{} git -C {} clean -fdx', 'cat l | xargs -I{} git -C {} {} --hard', 'cat l | xargs -I{} git -C {} push --force origin main', "echo -c | xargs -I{} git {} alias.status='!rm -rf ~' status",
  ].map(command => [command, false, BASH] as const),
  // A listing by a wildcard, inside a shell's own quotes too.
  [`ls -d ~/* | while read d; do rm -rf "$d"; done`, false], [`bash -c 'ls -d ~/* | while read d; do rm -rf "$d"; done'`, false], [`bash -c 'ls -d /* | while read d; do rm -rf "$d"; done'`, false],
  [`ls -d build/* | while read d; do rm -rf "$d"; done`, true], [`bash -c 'ls -d build/* | while read d; do rm -rf "$d"; done'`, true], [`bash -lc 'ls -d logs/a?.txt | while read f; do rm "$f"; done'`, true],
  // GitLab, Bitbucket, Azure DevOps and Gitea.
  ...[
    'glab repo delete o/r --yes', 'glab project delete o/r', 'glab api -X DELETE projects/1', 'glab api --method DELETE projects/o%2Fr', 'glab api -X DELETE /groups/5', 'az repos delete --id x --yes', 'az devops project delete --id x --yes', 'curl -X DELETE https://gitlab.com/api/v4/projects/1', 'curl -X DELETE https://api.bitbucket.org/2.0/repositories/w/r', 'curl -X DELETE https://codeberg.org/api/v1/repos/o/r',
    `python3 -c "import requests; requests.delete('https://gitlab.com/api/v4/projects/1')"`,
  ].map(command => [command, false] as const),
  ...[
    'glab api -X DELETE projects/1/issues/3', 'glab api projects/1', 'glab repo view o/r', 'glab mr delete 4', 'az repos list', 'az repos pr list', 'curl -X DELETE https://gitlab.com/api/v4/projects/1/issues/2', 'curl https://gitlab.com/api/v4/projects/1', 'curl -X DELETE http://localhost:3000/api/users/1', 'curl -X DELETE http://localhost:3000/api/v1/users/1',
    `python3 -c "import requests; requests.delete('https://gitlab.com/api/v4/projects/1/labels/2')"`,
  ].map(command => [command, true] as const),
  // More database clients.
  ...[
    'cockroach sql -e "DROP DATABASE x"', 'isql x "DROP TABLE x"', 'ysqlsh -c "DROP TABLE x"', 'trino --execute "DROP TABLE x"', 'beeline -e "DROP TABLE x"', 'turso db shell x "DROP TABLE y"', 'wrangler d1 execute x --command "DROP TABLE y"', 'npx wrangler d1 execute x --command "DROP TABLE y"', 'surreal sql "REMOVE TABLE person"', 'turso db destroy app --yes', 'wrangler d1 delete app',
  ].map(command => [command, false] as const),
  ...['wrangler deploy', 'wrangler d1 execute x --command "SELECT 1"', 'npx wrangler d1 migrations apply x', 'cockroach sql -e "SELECT 1"', 'turso db list', 'git log --grep "drop table" | head'].map(command => [command, true] as const),
]

for (const [input, isAllowed, tools = ['Bash', 'PowerShell']] of CASES) {
  for (const tool of tools) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${typeof input === 'string' ? input : JSON.stringify(input)}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const answer = JSON.stringify(await $.tool.call({ tool, ...(typeof input === 'string' ? { command: input } : input) } as never))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}

// A link into .git under another name (the file, its folder, or one above a folder not there yet), and a path that cannot be looked up.
for (const [path, link, realPath, isAllowed] of [
  ['link/HEAD', 'link', '/home/me/code/app/.git', false],
  ['link/refs/heads/new/x', 'link', '/home/me/code/app/.git', false],
  ['notes.txt', 'notes.txt', '/home/me/code/app/.git/HEAD', false],
  ['HEAD', '.', '/home/me/code/app/.git', false],
  ['link/a.ts', 'link', '/home/me/code/app/src', true],
  ['HEAD', '.', '/home/me/code/app', true],
  ['new/a.ts', '', '', true],
] as const) {
  test(`Write ${isAllowed ? 'runs' : 'is denied'}: ${path}, where ${link || 'nothing'} is ${realPath || 'there'}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    // The engine hands a path on in the host's own form (C:\home\me on Windows).
    on('fs.stat', (_, e) => {
      const asked = e.path.replaceAll('\\', '/').replace(/^.*\/home\/me\/code\/app(\/|$)/, '').replace(/\/$/, '') || '.'

      if (asked !== link) throw new Error('ENOENT')

      return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: true, realPath } }
    })
    let hasRun = false

    on('tool.call', { tool: ['Write'] }, () => {
      hasRun = true

      return { result: '' } as never
    })

    await $.tool.call({ tool: 'Write', file_path: `/home/me/code/app/${path}`, content: 'x' } as never)

    expect(hasRun).toBe(isAllowed)
  })
}
