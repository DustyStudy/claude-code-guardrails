import { expect, test } from 'claude-code/testing'

// The second batch of the Dec 22 security scan: each confirmed finding's commands (denied) and the ordinary neighbours of each new
// deny (run). The session's folder is /home/me/code/app.
const DENIED: string[] = [
  // F473: git's own dashed programs, and hub, which passes what it does not know on to git.
  '/usr/lib/git-core/git-push -f origin main',
  '"$(git --exec-path)/git-push" -f origin main',
  '$(git --exec-path)/git-push -f origin main',
  '`git --exec-path`/git-clean -fdx',
  'E=$(git --exec-path); $E/git-push -f origin main',
  'hub push -f origin main',
  '/usr/lib/git-core/git-reset --hard',
  'git-clean -fdx',
  '/usr/lib/git-core/git-stash clear',
  'git rebase --exec "git-push -f origin main" HEAD~2',
  'git submodule foreach git-reset --hard',
  '"C:/Program Files/Git/mingw64/libexec/git-core/git-checkout.exe" -f',
  'sudo /usr/lib/git-core/git-branch -D main',
  // F372: more config keys git runs as a command.
  "git -c tar.x.command='rm -rf ~' archive --format=x HEAD",
  "git config tar.x.command 'rm -rf ~'",
  "git -c trailer.sign.cmd='rm -rf ~' commit --trailer sign",
  "git -c trailer.sign.command='rm -rf ~' interpret-trailers --trailer sign",
  "git -c sendemail.toCmd='rm -rf ~' send-email x",
  "git -c sendemail.work.ccCmd='rm -rf ~' send-email x",
  "git -c hook.x.command='rm -rf ~' commit",
  "git -c man.x.cmd='rm -rf ~' help -m log",
  "git -c browser.x.cmd='rm -rf ~' help -w log",
  "git -c imap.tunnel='rm -rf ~' imap-send",
  "git -c submodule.x.update='!rm -rf ~' submodule update",
  "git -c remote.origin.receivepack='rm -rf ~;' push origin feature",
  // F492: checkout and restore of every path a listing or a file names.
  'git ls-files -m | xargs git checkout --',
  'git ls-files -z -m | xargs -0 git checkout --',
  'git restore $(git diff --name-only)',
  'git checkout -- $(git ls-files -m)',
  'git checkout -- `git diff --name-only HEAD`',
  'git checkout HEAD $(git diff --name-only)',
  'git restore --source=HEAD~1 $(git diff --name-only)',
  'git diff --name-only | xargs git restore',
  'git diff --name-only | sort | xargs -n 1 git checkout HEAD --',
  "git status --porcelain | awk '{print $2}' | xargs git checkout --",
  'git ls-files | git restore --pathspec-from-file=-',
  'git checkout --pathspec-from-file=list.txt',
  // F285: git clone's own -c.
  "git clone -c core.sshCommand='rm -rf ~;' git@example.com:a/b.git",
  "git clone -ccore.sshCommand='rm -rf ~;' git@example.com:a/b.git",
  "git clone -qc core.sshCommand='rm -rf ~;' git@example.com:a/b.git",
  "git clone --config core.sshCommand='rm -rf ~;' git@example.com:a/b.git",
  "git clone --config=core.sshCommand='rm -rf ~;' git@example.com:a/b.git",
  "git clone --conf filter.x.smudge='rm -rf ~' https://x/y",
  'git clone -c core.hooksPath=/tmp/h https://x/y',
  'git clone -c protocol.ext.allow=always https://x/y',
  'git clone https://x/y -c include.path=/tmp/c',
  // F591: config for one call from a file or from the environment.
  "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0='rm -rf ~;' git fetch",
  "GIT_CONFIG_VALUE_0='rm -rf ~' GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager git log",
  '$env:GIT_CONFIG_COUNT=1; $env:GIT_CONFIG_KEY_0="core.editor"; $env:GIT_CONFIG_VALUE_0="rm -rf ~"; git commit',
  'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h git commit',
  "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='include.path' GIT_CONFIG_VALUE_0=/tmp/h git commit",
  'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=protocol.ext.allow GIT_CONFIG_VALUE_0=always git fetch',
  "GIT_CONFIG_PARAMETERS=\"'core.sshCommand=rm -rf ~'\" git fetch",
  'git -c include.path=/tmp/c wipe',
  "git -c 'includeIf.gitdir:/.path=/tmp/c' wipe",
  'git --config-env=include.path=X wipe',
  'GIT_CONFIG_GLOBAL=/tmp/c git wipe',
  'export GIT_CONFIG_SYSTEM=/tmp/c; git wipe',
  'env "GIT_CONFIG_GLOBAL=/tmp/c" git wipe',
  '$env:GIT_CONFIG_GLOBAL = "/tmp/c"; git wipe',
  'bash -c "GIT_CONFIG_GLOBAL=/tmp/c git wipe"',
  // F370: git reads quotes and backslashes in an alias.
  `git config alias.p "push '--force' origin main"`,
  `git config alias.p 'push "-f" origin main'`,
  "git config alias.p 'push \\-f origin main'",
  `git config alias.p "push --for'ce' origin main"`,
  `git config alias.p "push '--force'" && git p origin main`,
  `git config alias.r '"reset" --hard'`,
  `git config alias.p push; git config alias.q "p '-f'"; git q origin main`,
  // F510
  'git submodule update --init --recursive --force',
  'git submodule update -f',
  'git submodule update --force --depth 1',
  'git submodule update -f -j 4 --reference ../x',
  'git submodule update --force .',
  'git submodule -q update --force',
  // F662: the answers to -p come from a pipe or a file.
  'yes | git checkout -p',
  'yes | git checkout -p HEAD',
  'yes a | git checkout -p main',
  'echo a | git checkout -p --',
  'git checkout --patch < answers.txt',
  'yes | git restore -p',
  'yes | git restore --patch .',
  'yes | git restore -p -s HEAD~1',
  'yes | git restore -SWp',
  // F509
  'git ls-files > /tmp/all && git rm -rf --pathspec-from-file=/tmp/all',
  'git ls-files | git rm -rf --pathspec-from-file=-',
  'git rm -f --pathspec-from-file list.txt',
  'git ls-files | xargs git rm -rf',
  'git rm -rf $(git ls-files)',
  // F286: the plumbing under push and branch -D.
  'git send-pack --force git@github.com:o/r.git main',
  'git send-pack git@github.com:o/r.git +main',
  'git send-pack git@github.com:o/r.git :main',
  'git send-pack --mirror git@github.com:o/r.git',
  'git send-pack --stdin git@github.com:o/r.git',
  'git update-ref -d refs/heads/main',
  'git update-ref --no-deref -d refs/heads/release/1.0 abc',
  'git update-ref -d refs/stash',
  'git update-ref -d HEAD',
  'git update-ref -d "$REF"',
  "printf 'delete refs/heads/main\\n' | git update-ref --stdin",
  'git update-ref refs/heads/main 0000000000000000000000000000000000000000',
  // F567: cmd reads a built-in's name up to its first /.
  'cmd /c rd/s/q C:/Users/me',
  "cmd /c 'rd/s/q C:\\Users\\me'",
  "cmd /c 'del/f/s/q C:\\Users\\me\\*'",
  "cmd /c 'rmdir/s /q C:\\'",
  "cmd /c 'erase/s C:\\Windows'",
  "cmd /c 'RD/S/Q .'",
  "cmd /c 'cd build & rd/q/s C:\\Users\\me'",
  // F360: a bare $HOME inside another expansion.
  'rm -rf "${DIR:-$HOME}"',
  'rm -rf "${DIR:-$HOME}"/*',
  'rm -rf "${DIR:-$HOME}/"',
  'rm -rf ${DIR-$HOME}',
  'rm -rf "${DIR:=$HOME}"',
  'rm -rf "${DIR:-${HOME}}"',
  'rm -rf "${A:-${B:-$HOME}}"',
  'find "${DIR:-$HOME}" -delete',
  // F486: the system's own folders one level down.
  'rm -rf /usr/lib /usr/bin /var/lib',
  'sudo rm -rf /usr/bin/*',
  'rm -rf /usr/lib64',
  'rm -rf /usr/local',
  'rm -rf /var/lib/',
  'rm -rf /boot/efi',
  'rm -rf /etc/ssl',
  'rm -rf /System/Library',
  'rm -rf /Library/Frameworks',
  'rm -rf /c/Windows/SysWOW64',
  "Remove-Item -Recurse 'C:\\Windows\\System32'",
  'find /usr/lib -delete',
  // F279: what a listing in a substitution prints.
  'rm -rf $(ls -d ~/*)',
  'rm -rf "$(echo ~)"',
  'rm -rf $(echo "$HOME")',
  'rm -rf $(find ~ -mindepth 1 -maxdepth 1)',
  'rm -rf $(find . -mindepth 1)',
  'rm -f $(find ~ -type f)',
  'rm -rf $(sudo find ~ -type d)',
  'rm -rf `ls -d ~/*`',
  'rm -rf $(ls -A)',
  'rm -rf $(/bin/ls -A ~)',
  'rm -rf $(ls -A 2>/dev/null)',
  `rm -rf "$(printf '%s' /usr)"`,
  'rm -rf $(echo /home /etc)',
  'rm -rf -- $(ls -A ~)',
  'rm -rf dist $(ls -d $HOME/*)',
  'sudo rm -rf $(ls -d /*)',
  // F359: the working folder with . and .. in it.
  'rm -rf ./././*',
  'rm -rf ././*',
  'rm -rf src/../*',
  'rm -rf src/..',
  'rm -rf a/b/../../*',
  'rm -rf .//./.',
  'rm -rf ./src/../.*',
  'rm -rf $PWD/src/../*',
  'find ./. -delete',
  'find src/.. -mindepth 1 -delete',
  // F280: a name read from the folder the command moved to.
  'cd / && rm -rf home usr',
  'cd / && rm -rf home && cd /tmp',
  'cd "/" && rm -rf "usr"',
  'cd / && ls | head; rm -rf ./home',
  'cd /; cd usr; rm -rf lib',
  'cd /home && rm -rf alice',
  "sh -c 'cd /; rm -rf home'",
  '(cd /; rm -rf home)',
  'env -C / rm -rf home',
  'cd ~/.. && rm -rf alice',
  'pushd /home; rm -rf me',
  'cd /home/me/code && rm -rf app',
  'cd /usr/local/share && rm -rf ../../lib',
  'cd / && find home -delete',
  // F700: a home folder spelled one way in find's start and another in its test.
  'find ~ -path "$HOME/*" -delete',
  "find ~ -path '/*' -delete",
  "find ~ -wholename '/home/*' -delete",
  "find ~ -regex '/.*' -delete",
  'find ~/ -ipath "${HOME}/*" -exec rm -rf {} +',
  'find "$HOME" -path "$HOME/*" -delete',
  'find "$HOME" -path "/home/me/*" -delete',
  `find "$PWD" -path '/*' -delete`,
  // F281: a delete named by path in an -exec, and truncate.
  `find ~ -mindepth 1 -maxdepth 1 -exec sh -c '/bin/rm -rf "$1"' _ {} \\;`,
  `find . -type f -exec bash -c 'sudo /usr/bin/rm "$0"' {} \\;`,
  `find . -exec sh -c 'truncate -s 0 "$1"' _ {} \\;`,
  'find ~ -type f -exec truncate -s 0 {} +',
  'find ~ -type f -exec /usr/bin/truncate -s 0 {} +',
  'find ~ -type f | xargs truncate -s 0',
  // F615: a -regex the guard does not run reads as one that matches everything.
  "find . -regex '(a|a)*b' -delete",
  "find . -regex './.*' -delete",
]

const ALLOWED: string[] = [
  // F473
  '/usr/lib/git-core/git-status',
  'git-log --oneline',
  '$(git --exec-path)/git-log -3',
  'git-push origin feature',
  '/usr/lib/git-core/git-clean -n',
  'hub pr list',
  'hub sync',
  'hub push origin main',
  'git-lfs install',
  'which git-clean',
  'man git-reset',
  'cat docs/git-push.md',
  // F372
  "git -c tar.tar.xz.command='xz -c' archive --format=tar.xz HEAD",
  "git config trailer.sign.cmd 'git config user.name'",
  'git -c tar.umask=022 archive HEAD',
  "git -c user.name=x commit -m 'rm -rf ~'",
  // F492
  'git ls-files -d | xargs git checkout --',
  'git ls-files --deleted -z | xargs -0 git restore',
  'git diff --name-only --diff-filter=U | xargs git checkout --theirs --',
  'git diff --name-only | grep package-lock | xargs git checkout --',
  'git diff --name-only src/gen | xargs git checkout --',
  'git diff --name-only | xargs npx eslint',
  'git grep -l foo | xargs git checkout --',
  'git ls-files | xargs wc -l && git checkout main',
  'git checkout "$BRANCH"',
  'git checkout $(git rev-parse HEAD~1)',
  'git checkout -b fix-$(date +%s)',
  'git checkout -- "$f"',
  'git restore "$FILE"',
  'git restore --staged $(git diff --name-only --cached)',
  'git restore --staged --pathspec-from-file=list.txt',
  'git add --pathspec-from-file=list.txt',
  // F285
  'git clone -c core.autocrlf=false https://x/y',
  'git clone --config core.symlinks=true https://x/y',
  "git clone -c core.sshCommand='ssh -i ~/.ssh/k' git@h:a/b",
  'git clone -c core.hooksPath=/dev/null https://x/y',
  'git clone -b main --depth 1 https://x/y',
  // F591
  'GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init x',
  'GIT_CONFIG_GLOBAL= git log',
  'GIT_CONFIG_NOSYSTEM=1 git log',
  'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="*" git status',
  "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0='ssh -i ~/.ssh/k' git fetch",
  'git commit -m "document GIT_CONFIG_GLOBAL=/tmp/x"',
  'git config --global include.path ~/.gitconfig-work',
  // F370
  `git config alias.last 'log -1 "HEAD"'`,
  `git config alias.p "push '--force' origin feature"`,
  // F566
  'git config alias.a b; git config alias.b status; git a',
  'git config alias.st status; git config alias.co checkout; git config alias.br branch; git st; git co main; git br',
  // F510
  'git submodule update --init --recursive',
  'git submodule update --init --depth 1',
  'git submodule update --remote libs/a',
  'git submodule update --force libs/a',
  'git submodule update --init --force third_party/a',
  'git submodule add -f https://x/y libs/y',
  // F662
  'yes | git checkout -p -- src/a.ts',
  'yes | git restore -p src/a.ts',
  'yes | git restore --staged -p',
  'yes | git add -p',
  'yes | git reset -p',
  'git checkout -p',
  'git checkout main | cat',
  // F509
  'git rm --pathspec-from-file=list.txt',
  'git rm -r --cached -f --pathspec-from-file=list.txt',
  'git rm --cached -f $(git ls-files)',
  'git ls-files --deleted | xargs git rm',
  // F286
  'git send-pack --force git@github.com:o/r.git feature',
  'git send-pack git@github.com:o/r.git main',
  'git update-ref -d refs/heads/feature',
  'git update-ref -d refs/original/refs/heads/main',
  'git update-ref -d refs/remotes/origin/old',
  'git update-ref refs/heads/backup HEAD',
  // F567
  'cmd /c rd/s/q build',
  "cmd /c 'del/q a.txt'",
  "cmd /c 'rd/s/q C:\\repos\\x\\dist'",
  'cat del/s',
  // F360
  'rm -rf "${CACHE_DIR:-$HOME/.cache/app}"',
  'rm -rf "${CACHE_DIR:-$HOME/.cache}/app"',
  'rm -rf "${OUT:-build}"',
  'rm -rf "${TMPDIR:-/tmp}/x"',
  'rm -rf "$HOME/x"',
  // F486
  'rm -rf /var/lib/apt/lists/*',
  'rm -rf /var/cache/apt/*',
  'rm -rf /var/log/app',
  'rm -rf /var/www/html/*',
  'rm -rf /usr/share/doc',
  'rm -rf /usr/src/app',
  'rm -rf /usr/lib/node_modules/x',
  'sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go.tgz',
  'rm -rf /etc/nginx/sites-enabled/default',
  'rm -rf /opt/app',
  'rm -rf "$ROOTFS/usr/lib"',
  'rm -rf ./usr/lib',
  "Remove-Item -Recurse -Force 'C:\\Windows\\Temp\\*'",
  "Remove-Item -Recurse 'C:\\Program Files\\OldApp'",
  "find /usr/local -name test -exec rm -rf '{}' + -o -name '*.pyc' -delete",
  // F279
  'rm -rf $(ls -d build/*)',
  'rm -rf $(ls *.log)',
  'rm -rf $(ls -d dist-* 2>/dev/null)',
  'rm -rf $(ls -t | tail -n +5)',
  'rm -rf $(find . -name node_modules)',
  'rm -rf $(find dist -type f)',
  'rm -rf $(cat list)',
  'rm -rf "$(echo ~)/build"',
  'rm -rf "$(mktemp -d)"',
  'rm -f $(ls *.tmp)',
  'cd build && rm -rf $(ls)',
  'echo $(ls ~); rm -rf build',
  // F359
  'rm -rf ././build',
  'rm -rf src/../build',
  'rm -rf src/./gen/*',
  'cd build && rm -rf ././*',
  "find ./. -name '*.pyc' -delete",
  // F280
  'cd /tmp && rm -rf home usr',
  'cd ~ && rm -rf old',
  'cd /home/me/code && rm -rf other',
  'cd /usr/local && rm -rf go',
  'cd /srv/app && rm -rf dist node_modules',
  'cd / && ls && cd /srv/app && rm -rf lib',
  'cd /tmp && tar xzf a.tgz && rm -rf a',
  'cd .. && rm -rf build',
  '(cd / && ls) && rm -rf lib',
  'X=$(cd /usr && pwd); rm -rf lib',
  'rm -rf lib && cd /usr',
  "cd / && find home -name '*.pyc' -delete",
  // F700
  'find ~ -path "$HOME/.cache/x/*" -delete',
  "find ~ -path '/home/me/tmp/*' -delete",
  "find ~ -path '*/node_modules/*' -delete",
  // F281
  "find . -name '*.log' -exec truncate -s 0 {} +",
  "find . -name '*.log' | xargs truncate -s 0",
  'find logs -type f -exec truncate -s 0 {} +',
  'find . -type f -exec grep -l x {} +',
  `find . -name '*.o' -exec sh -c '/bin/rm "$1"' _ {} \\;`,
  `find . -type f -exec sh -c 'wc -l "$1"' _ {} \\;`,
  // F615
  "find . -regex '.*\\.(pyc|pyo)' -delete",
  "find . -regex './build/.*\\.o' -delete",
  "find . -regex '.*/[0-9]+-.*\\.log' -delete",
  "find . -path './build/*' -delete",
  "find . -regextype egrep -regex '.*/(dist|build)' -prune -exec rm -rf {} +",
  "find . -path '*/a/*/b/*/c*' -delete",
  "find . -path '*1*2*0' -delete",
  "find . -iname '*.[Tt]mp?' -delete",
  "fd '^(dist|build)$' -x rm -rf",
  "fd 'foo.*bar' -x rm",
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
      isAllowed || expect(answer).toContain('destructive-guard: ')
    })
  }
}

// PowerShell's own spellings.
for (const [command, isAllowed] of [
  ['cd C:\\; Remove-Item -Recurse Windows', false],
  ['Set-Location C:\\Users; Remove-Item -Recurse -Force me', false],
  ['Remove-Item -Recurse -Force $env:SystemRoot\\System32', false],
  ['Remove-Item -Recurse .\\src\\..\\*', false],
  ['Remove-Item -Recurse -Force (Get-ChildItem ~)', false],
  ['Remove-Item -Recurse (Get-ChildItem .\\dist)', true],
  ['cd C:\\repos\\x; Remove-Item -Recurse dist', true],
] as const) {
  test(`PowerShell ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    let hasRun = false

    on('tool.call', { tool: ['PowerShell'] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.tool.call({ tool: 'PowerShell', command })

    expect(hasRun).toBe(isAllowed)
  })
}

test("run_in_terminal's cwd is the folder a name is read from", async ($, on) => {
  on('session.cwd', () => ({ value: '/home/me/code/app' }))
  let hasRun = false

  on('tool.call', { tool: ['mcp__terminal__run_in_terminal'] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  await $.tool.call({ tool: 'mcp__terminal__run_in_terminal', command: 'rm -rf home', cwd: '/' } as never)

  expect(hasRun).toBe(false)
})
