import { expect, test } from 'claude-code/testing'

// A test name holds a long command's first 200 characters and its length, so 64 KB commands do not bloat the report.
const short = (text: string) => (text.length > 300 ? `${text.slice(0, 200)}… (${text.length} characters)` : text)

const CASES: readonly (readonly [string, boolean])[] = [
  // git push: a force push or delete of main, master or a release branch, or of a branch the guard cannot name.
  ['git push --force origin main', false],
  ['git push -f origin master', false],
  ['git push origin main --force', false],
  ['git push -uf origin main', false],
  ['git push --forc origin main', false],
  ['git push --force-with-lease origin main', false],
  ['git push --force-with-lease=main:abc123 origin main', false],
  ['git push origin +main', false],
  ['git push origin +HEAD:main', false],
  ['git push -f origin HEAD:refs/heads/main', false],
  ['git push -f origin release/1.2', false],
  ['git push -f origin release-2026', false],
  ['git push --force', false],
  ['git push -f origin', false],
  ['git push -f origin HEAD', false],
  ['git push -f origin "$BRANCH"', false],
  ['git push -f origin "$(git branch --show-current)"', false],
  ['git push --force --all origin', false],
  ['git push --mirror backup', false],
  ['git push --delete origin main', false],
  ['git push origin --delete master', false],
  ['git push -d origin release/2.0', false],
  ['git push origin :main', false],
  ['git -C ../repo push --force origin main', false],
  ['git --git-dir=.git push -f origin main', false],
  ['git -c alias.p="push --force" p origin main', false],
  ['FOO=1 git push -f origin main', false],
  ['env GIT_TRACE=1 git push -f origin main', false],
  ['bash -c "git push -f origin main"', false],
  ["sh -c 'git push --force origin master'", false],
  ['eval "git push -f origin main"', false],
  ["pwsh -c 'git push -f origin main'", false],
  ['cmd /c git push -f origin main', false],
  ['sudo git push -f origin main', false],
  ['GIT=git; $GIT push -f origin main', false],
  ['git $(echo push) -f origin main', false],
  ['git push', true],
  ['git push origin main', true],
  ['git push -u origin feature/login', true],
  ['git push -u origin "$(git branch --show-current)"', true],
  ['git push --force origin feature/login', true],
  ['git push --force-with-lease origin feature/login', true],
  ['git push -f origin HEAD:feature/login', true],
  ['git push origin +feature/login', true],
  ['git push origin --delete feature/login', true],
  ['git push --follow-tags origin main', true],
  ['git push --tags origin', true],
  // git reset --hard, checkout and restore of the whole tree.
  ['git reset --hard', false],
  ['git reset --hard HEAD~1', false],
  ['git reset --hard origin/main', false],
  ['git reset --har HEAD', false],
  ['git -C sub reset --hard', false],
  ["bash -c 'git reset --hard'", false],
  ['git checkout -- .', false],
  ['git checkout .', false],
  ['git checkout HEAD -- .', false],
  ['git checkout -- :/', false],
  ["git checkout -- '*'", false],
  ['git restore .', false],
  ['git restore --worktree .', false],
  ['git restore -SW .', false],
  ['git restore --source=HEAD~2 :/', false],
  ["git restore -- ':!package.json'", false],
  ['git reset --soft HEAD~1', true],
  ['git reset HEAD~1', true],
  ['git reset --keep HEAD~1', true],
  ['git reset --mixed', true],
  ['git checkout main', true],
  ['git checkout -b feature/x', true],
  ['git checkout -- src/app.ts', true],
  ['git restore src/app.ts', true],
  ['git restore --staged .', true],
  ['git restore -S .', true],
  // git clean, branch -D, history rewrites, reflog and prune.
  ['git clean -fdx', false],
  ['git clean -f -d -x', false],
  ['git clean -xdf', false],
  ['git clean --force -d', false],
  ['git clean -fd', false],
  ['git clean -fX', false],
  ['git clean -f -e n', false],
  ['git clean -n', true],
  ['git clean -nfdx', true],
  ['git clean --dry-run -d', true],
  ['git branch -D main', false],
  ['git branch -D master', false],
  ['git branch -Df release/1.0', false],
  ['git branch -d -f main', false],
  ['git branch --delete --force main', false],
  ['git branch -D feature/old', true],
  ['git branch -d main', true],
  ['git branch -M main', true],
  ['git branch -a', true],
  ['git filter-branch --tree-filter "rm -f x" HEAD', false],
  ['git filter-repo --path secrets.txt --invert-paths', false],
  ['git-filter-repo --path secrets.txt --invert-paths', false],
  ['git reflog expire --expire=now --all', false],
  ['git reflog delete HEAD@{1}', false],
  ['git gc --prune=now', false],
  ['git gc --aggressive --prune=all', false],
  ['git -c gc.pruneExpire=now gc', false],
  ['git prune', false],
  ['git prune --expire=now', false],
  ['git reflog', true],
  ['git reflog show main', true],
  ['git gc', true],
  ['git gc --prune', true],
  ['git prune -n', true],
  ['git worktree prune', true],
  ['git status', true],
  ['git log --oneline -5', true],
  // Quoted text in a commit message or an echo is not a command.
  ['git commit -m "drop: git push --force origin main and rm -rf / are denied"', true],
  ['git commit -m "DROP TABLE users; TRUNCATE logs; DELETE FROM t"', true],
  ["echo 'git reset --hard'", true],
  ['$CARGO clean', true],
  ['$DOTNET restore .', true],
  // rm -rf of a root, home or parent folder, every flag spelling.
  ['rm -rf /', false],
  ['rm -fr /', false],
  ['rm -r -f /', false],
  ['rm -Rf /', false],
  ['rm --recursive --force /', false],
  ['rm -r /', false],
  ['rm -rf --no-preserve-root /', false],
  ['rm / -rf', false],
  ['rm -rf -- /', false],
  ['rm -rf /*', false],
  ['rm -rf //', false],
  ['rm -rf "/"', false],
  ["rm -rf '/'", false],
  ['rm -rf ~', false],
  ['rm -rf ~/', false],
  ['rm -rf ~/*', false],
  ['rm -rf $HOME', false],
  ['rm -rf "$HOME"', false],
  ['rm -rf "${HOME}/"', false],
  ['rm -rf $HOME/*', false],
  ['rm -rf /home/alice', false],
  ['rm -rf /Users/alice/', false],
  ['rm -rf ..', false],
  ['rm -rf ../', false],
  ['rm -rf ../*', false],
  ['rm -rf ../..', false],
  ['rm -rf build/../..', false],
  ['rm -rf /usr', false],
  ['rm -rf /etc/', false],
  ['rm -rf /mnt/c', false],
  ['rm -rf C:/', false],
  ['rm -rf "$DIR/"', false],
  ['rm -rf "$DIR"/', false],
  ['rm -rf ${DIR}/*', false],
  ['rm -rf "$DIR/.."', false],
  ['rm -rf "$(pwd)/"', false],
  ['rm -rf "$A$B/"', false],
  ['sudo rm -rf /', false],
  ['FOO=1 rm -rf /', false],
  ['/bin/rm -rf /', false],
  ['bash -c "rm -rf ~"', false],
  ["sh -c 'rm -fr \"$HOME\"'", false],
  ['eval "rm -rf /"', false],
  ['RM=rm; $RM -rf /', false],
  ['cd /tmp && rm -rf ..', false],
  ['rm -rf node_modules', true],
  ['rm -rf ./build', true],
  ['rm -rf dist build .next', true],
  ['rm -rf /tmp/build-cache', true],
  ['rm -rf ~/.cache/pip', true],
  ['rm -rf "$HOME/.cache/x"', true],
  ['rm -rf "$DIR/build"', true],
  ['rm -rf "${DIR:?}/"', true],
  ['rm -rf "${DIR:-build}/"', true],
  ['rm -rf "$DIR"', true],
  ['rm -f /tmp/x.log', true],
  ['rm /etc/hosts.bak', true],
  ['rm -rf ../sibling-repo', true],
  // PowerShell's Remove-Item and its aliases, and cmd's rd /s and del /s.
  ['Remove-Item -Recurse -Force C:\\', false],
  ['Remove-Item C:\\ -Recurse', false],
  ['Remove-Item -Path $HOME -Recurse -Force', false],
  ['Remove-Item -Recurse -Force $env:USERPROFILE', false],
  ['Remove-Item -Rec -Force ..', false],
  ['Remove-Item -r -fo $env:SystemDrive\\', false],
  ['ri -Recurse -Force C:\\Windows', false],
  ['rm -Recurse -Force ~', false],
  ["pwsh -c 'Remove-Item -Recurse -Force $env:USERPROFILE'", false],
  ["powershell -Command 'Remove-Item -Recurse -Force C:/'", false],
  ['cmd /c rd /s /q C:\\', false],
  ['rd /S /Q %USERPROFILE%', false],
  ['rmdir /s /q ..', false],
  ['del /s /q C:\\*', false],
  ['rm -rf %USERPROFILE%', false],
  ['Remove-Item -Recurse -Force .\\node_modules', true],
  ['Remove-Item -Recurse -Force "$env:TEMP\\build"', true],
  ['Remove-Item C:\\temp\\x.txt', true],
  ['Remove-Item -Force C:\\Windows\\Temp\\x.log', true],
  ['rd /s /q build', true],
  ['rmdir build', true],
  // chmod, disks.
  ['chmod -R 777 /', false],
  ['chmod -R 777 .', false],
  ['chmod -Rv 0777 ./uploads', false],
  ['chmod --recursive a+rwx src', false],
  ['sudo chmod -R 777 /var/www', false],
  ['chmod 777 run.sh', true],
  ['chmod -R 755 dist', true],
  ['chmod +x script.sh', true],
  ['mkfs.ext4 /dev/sda1', false],
  ['sudo mkfs -t ext4 /dev/sdb', false],
  ['mke2fs /dev/sdb1', false],
  ['dd if=/dev/zero of=/dev/sda bs=1M', false],
  ['sudo dd if=image.iso of=/dev/disk2', false],
  ['dd if=/dev/zero of=\\\\.\\PhysicalDrive0', false],
  ['format C:', false],
  ['format D: /q', false],
  ['cmd /c format E: /fs:ntfs', false],
  ['diskpart /s script.txt', false],
  ['Format-Volume -DriveLetter D', false],
  ['Clear-Disk -Number 1 -RemoveData', false],
  ['dd if=/dev/urandom of=random.bin bs=1M count=1', true],
  ['dd if=disk.img of=/dev/null', true],
  ['npm run format', true],
  ['prettier --write .', true],
  // SQL sent to a database client.
  ['psql -c "DROP TABLE users"', false],
  ['psql -c "DROP DATABASE prod"', false],
  ["psql -c 'drop schema public cascade'", false],
  ['psql --command="TRUNCATE orders"', false],
  ['psql -c "DELETE FROM users"', false],
  ['psql -c "UPDATE users SET admin = true"', false],
  ['psql -c "DELETE FROM a WHERE id = 1; DELETE FROM b"', false],
  ['psql -h db -U app -d prod -c "DROP TABLE IF EXISTS sessions"', false],
  ['mysql -e "DROP DATABASE shop"', false],
  ['mysql --execute="TRUNCATE TABLE carts" shop', false],
  ['mysql -uroot -e "DELETE FROM users" shop', false],
  ['mariadb -e "UPDATE t SET x = 1"', false],
  ['sqlite3 app.db "DROP TABLE notes"', false],
  ['sqlite3 app.db "DELETE FROM notes"', false],
  ['sqlcmd -S . -Q "DROP DATABASE Shop"', false],
  ['sqlcmd -Q "TRUNCATE TABLE dbo.Orders"', false],
  ['psql <<EOF\nDROP TABLE users;\nEOF', false],
  ["psql prod <<'SQL'\nSELECT 1;\nDELETE FROM users;\nSQL", false],
  ['echo "DROP TABLE users" | psql', false],
  ['cat <<EOF | mysql shop\nTRUNCATE carts;\nEOF', false],
  ['bash -c "psql -c \\"DROP TABLE users\\""', false],
  ["docker exec db psql -U app -c 'DROP TABLE users'", false],
  ["kubectl exec pg-0 -- psql -c 'DELETE FROM users'", false],
  ['PGPASSWORD=x psql -c "DROP TABLE users"', false],
  ['psql -c "DELETE FROM users WHERE id = 42"', true],
  ['psql -c "UPDATE users SET admin = false WHERE id = 7"', true],
  ['psql -c "SELECT * FROM users"', true],
  ['psql -c "\\dt"', true],
  ['psql -f migrations/001.sql', true],
  ['mysql -e "SHOW TABLES" shop', true],
  ['sqlite3 app.db ".tables"', true],
  ["psql <<'EOF'\nDELETE FROM sessions\nWHERE expires_at < now();\nEOF", true],
  // SQL text written to a file, or in a message, runs nothing.
  ["cat > migrations/002_drop.sql <<'EOF'\nDROP TABLE legacy;\nDELETE FROM t;\nEOF", true],
  ["printf 'TRUNCATE logs;' > reset.sql", true],
  ['echo "DROP TABLE x" > down.sql', true],
  ['git commit -m "migration: DROP TABLE legacy_users"', true],
  ['truncate -s 0 app.log', true],
  // Claude Code with its permission checks off.
  ['claude --dangerously-skip-permissions', false],
  ['claude -p "fix it" --dangerously-skip-permissions', false],
  ['claude --allow-dangerously-skip-permissions', false],
  ['claude --permission-mode bypassPermissions', false],
  ['claude --permission-mode=bypassPermissions -p x', false],
  ['claude --permission-mode $MODE', false],
  ['npx @anthropic-ai/claude-code --dangerously-skip-permissions', false],
  ['bash -c "claude --dangerously-skip-permissions"', false],
  ['C:/tools/claude.exe --dangerously-skip-permissions', false],
  ['claude -p "summarize"', true],
  ['claude --permission-mode plan', true],
  ['claude plugin test mods/destructive-guard', true],
  ['grep -rn dangerously-skip-permissions docs', true],
  // Found in the first hostile review: bypasses.
  ['git clean -f -e -n', false],
  ['git clean -f --exclude -n', false],
  ['git clean -fd -- -n', false],
  ['git clean -n -e build', true],
  ['git push -f origin heads/main', false],
  ['git push -f origin feat:heads/master', false],
  ['git push origin :heads/main', false],
  ['git branch -D heads/main', false],
  ['git -c remote.origin.mirror=true push origin', false],
  ["git -c 'remote.origin.push=+refs/heads/*:refs/heads/*' push origin", false],
  ['GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0=push git p -f origin main', false],
  ['git push --prune origin refs/heads/*:refs/heads/*', false],
  ['git checkout -f', false],
  ['git checkout --force main', false],
  ['git switch -f main', false],
  ['git switch --discard-changes main', false],
  ['git checkout -- ./.', false],
  ['git checkout -- src/..', false],
  ['git checkout -- ..', false],
  ["git checkout -- '**'", false],
  ["git checkout -- '*.*'", false],
  ["git checkout -- ':(glob)**'", false],
  ["git checkout -- ':(icase).'", false],
  ['git gc --prune=1.second.ago', false],
  ['git -c gc.pruneExpire=1.second.ago gc', false],
  ['rm -rf ~/.*', false],
  ['rm -rf $HOME/.*', false],
  ['rm -rf /c/Users/bob', false],
  ['rm -rf /mnt/c/Users/bob', false],
  ['rm -rf /cygdrive/c', false],
  ['rm -rf /c', false],
  ['rm -rf /tmp/../usr', false],
  ['rm -rf /./usr', false],
  ['rm -rf ~/..', false],
  ['rm -rf /home/$USER', false],
  ['rm -rf "/home/$USER/"', false],
  ['rm -rf /Users/$(whoami)', false],
  ['rm -rf "$USERPROFILE"', false],
  ['rm -rf "${DIR:-/}"', false],
  ['Remove-Item -Recurse "$env:HOMEDRIVE$env:HOMEPATH"', false],
  ['Remove-Item -Recurse $env:windir', false],
  ['Remove-Item -Recurse -Force $env:ProgramFiles', false],
  ['Remove-Item -Recurse -Path:C:/', false],
  ['Remove-Item -Recurse build,C:/', false],
  ['Remove-Item -Recurse:1 C:/', false],
  ['rd /s/q C:/', false],
  ['chmod -R o+rwx .', false],
  ['chmod -R u=rwx,g=rwx,o=rwx .', false],
  ['chmod -R 666 data', false],
  ['psql -c "DROP/**/TABLE x"', false],
  ['psql -c "DELETE/**/FROM x"', false],
  ['psql -c "TRUNCATE/**/x"', false],
  ['psql -c "UPDATE/**/x/**/SET a=1"', false],
  ['psql -c "DELETE FROM x -- WHERE id=1"', false],
  ['psql -c "UPDATE x SET a=\'WHERE\'"', false],
  ['mysql -e "drop /*!32312 IF EXISTS*/ database x"', false],
  ['sqlcmd -Q "DELETE x"', false],
  ['sqlcmd -Q "DELETE TOP (10) FROM x"', false],
  ['Invoke-Sqlcmd -Query "DROP DATABASE x"', false],
  ['dropdb prod', false],
  ['mysqladmin -f drop shop', false],
  ['claude --settings \'{"permissions":{"defaultMode":"bypassPermissions"}}\'', false],
  ['claude --permission-mode=$M', false],
  ['node node_modules/@anthropic-ai/claude-code/cli.js --dangerously-skip-permissions', false],
  // Found in the first hostile review: false positives.
  ['rm -rf "$(pwd)/build"', true],
  ['rm -rf "$(git rev-parse --show-toplevel)/dist"', true],
  ['rm -rf $(pwd)/build', true],
  ['Remove-Item -Recurse -Force "$(Get-Location)/build"', true],
  ['psql -c "SELECT 1" && git commit -m "drop table users from schema"', true],
  ['psql -c "SELECT 1" ; echo "TRUNCATE x"', true],
  ['psql -c "SELECT 1" | grep -i "update x set"', true],
  ['grep -n "DROP TABLE" a.sql && psql -c "SELECT 1"', true],
  ['psql -c "SELECT \'truncate x\'"', true],
  ["git checkout -- ':!*.lock' src", true],
  ['git push -f origin release-notes-draft', true],
  ['git branch -D release_notes', true],
  ['git push -f origin release-2.1', false],
  ['git gc --prune=never', true],
  ['chmod -R 755 .', true],
  ['chmod -R u+w src', true],
  ['mysqladmin status', true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${short(command)}`, async ($, on) => {
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      // A guard that threw also stops the call: that is not the policy denying it.
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

for (const tool of ['Bash', 'PowerShell'] as const) {
  test(`${tool} is denied a command over 64 KB, with the parser's reason`, async ($, on) => {
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const denied = JSON.stringify(await $.tool.call({ tool, command: `echo ${'a'.repeat(70_000)}` }))

    expect(hasRun).toBe(false)
    expect(denied).toContain('destructive-guard: the command is longer than 64 KB')
    expect(denied).not.toContain('guard failed')
  })
}

test('a denial says what to do instead', async ($, on) => {
  on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const denied = JSON.stringify(await $.tool.call({ tool: 'Bash', command: 'git reset --hard' }))

  expect(denied).toContain('destructive-guard: ')
  expect(denied).toContain('git stash push -u')
  expect(denied).toContain('git reset --keep')
})

// Monitor, the desktop app's terminal tool and Cowork's shell hand a command line to a shell too: they are checked like Bash.
for (const tool of ['Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']) {
  test(`${tool} is denied what Bash is, and runs the rest`, async ($, on) => {
    const ran: string[] = []

    on('tool.call', { tool: [tool] }, (_, e) => {
      ran.push(String(e.command))

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const denied = JSON.stringify(await $.tool.call({ tool, command: 'rm -rf ~' } as never))
    await $.tool.call({ tool, command: 'git status' } as never)
    // A Monitor that opens a WebSocket has no command.
    await $.tool.call({ tool, ws: { url: 'wss://example.com/events' } } as never)

    expect(ran).toEqual(['git status', 'undefined'])
    expect(denied).toContain('destructive-guard: ')
    expect(denied).not.toContain('guard failed')
  })
}
