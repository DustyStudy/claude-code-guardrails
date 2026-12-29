import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Bash lines cut to the calls that may change something (distill.ts): ordinary ones that must run, and what must stay denied beside them.

const TEMP = 'C:/Users/me/AppData/Local/Temp/claude/x/scratchpad'
const LIVE = 'C:/repos/guards-live'
const SET = '~/.claude/settings.json'
const FOLDERS = ['c:/repos', 'c:/repos/app', 'c:/repos/app/sub', 'c:/repos/other', LIVE.toLowerCase(), `${LIVE}/mods`.toLowerCase(), 'c:/users/me', 'c:/users/me/.claude', TEMP.toLowerCase()]
// Links: the folder each really is.
const LINKS: Record<string, string> = { 'c:/repos/link': LIVE }
const REPOS = [`${LIVE}/.git`, 'C:/repos/app/.git', 'C:/repos/other/.git'].map(path => path.toLowerCase())

// On Linux the engine puts the test's own folder before a C:/ path.
const key = (path: unknown) => String(path).replace(/\\/g, '/').replace(/^.*?(?=[a-z]:\/)/i, '')
const world = (on: On, cwd: string) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', TEMP: 'C:\\Users\\me\\AppData\\Local\\Temp', CLAUDE_CODE_PLUGIN_DIRS: `${LIVE}/mods/config-guard` })
  on('session.cwd', () => ({ value: cwd }))
  on('fs.exists', (_, e) => ({ value: REPOS.includes(key(e.path).toLowerCase()) }))
  on('fs.list', (_, e) => ({ value: FOLDERS.includes(key(e.path).toLowerCase()) ? [{ name: 'a.txt', kind: 'file', isLink: false }] : [] }) as never)
  on('fs.stat', (_, e) => {
    const path = key(e.path)
    const real = LINKS[path.toLowerCase()] ?? (FOLDERS.includes(path.replace(/\/a\.txt$/, '').toLowerCase()) ? path : undefined)

    if (real === undefined) throw new Error(`ENOENT ${e.path}`)

    return { value: { kind: path.endsWith('.txt') ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: real } } as never
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const check = (name: string, isAllowed: boolean, commands: readonly string[], cwd = 'C:\\repos') => {
  // Some at a time, so one test stays short.
  for (let at = 0; at < commands.length; at += 20) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on, cwd)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const command of commands.slice(at, at + 20)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command }))

        // Run once and no more: a line cut in parts is still one call.
        if (ran - before !== (isAllowed ? 1 : 0) || answer.includes('guard failed')) wrong.push(`${JSON.stringify(command).slice(0, 200)} ${ran - before} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}

check('git elsewhere, from the folder above the live mods', true, [
  `git clone https://github.com/o/r.git "${TEMP}/r"`,
  `git clone -q --depth 1 https://github.com/o/r ${TEMP}/r && ls ${TEMP}/r`,
  `cd ${TEMP} && git clone -q https://github.com/o/r r2 && cd r2 && git log -1`,
  'git ls-remote --heads origin; git ls-remote https://github.com/o/r HEAD',
  'cd C:/repos/app && git fetch -q origin && git merge --ff-only origin/main',
  'cd C:/repos/app && python scripts/build.py && git add -A && git commit -qm "Fix the build" && git status --short',
  `cd C:/repos/app && git archive HEAD | tar -x -C ${TEMP}`,
  'cd C:/repos/app && git worktree add -b fix C:/repos/app-fix origin/main 2>&1 | tail -1',
  'git -C C:/repos/other fetch origin && git -C C:/repos/other log --oneline -3',
  'cd C:/repos/app; git commit -m "Say where ~/.claude/settings.json > wins" -m "PowerShell and claude-code too"',
  `gh pr comment 5 -R o/r --body "$(cat <<'E'\ncp x ${SET} is what it's about\nE\n)"; echo ok > ${TEMP}/log.txt`,
])
check('a folder made and entered on one && line', true, [
  `mkdir -p ${TEMP}/n && cd ${TEMP}/n && git clone -q https://github.com/o/r.git repo && cd repo && git switch -c docs/x`,
  `cd ${TEMP} && git clone -q https://github.com/o/r r3 && cd r3 && git checkout -b x && git commit -qam y`,
  'git -C C:/repos/app worktree add C:/repos/app-new && cd C:/repos/app-new && git merge origin/main',
])
check('a folder that may be the live one after all', false, [
  'mkdir -p n; cd n && git switch x',
  'mkdir -p n && cd n; git switch x',
  'mkdir -p n && cd n || git switch x',
  '! cd C:/repos/none && git switch x',
  'mkdir -p n && cd n | cat && git switch x',
  'mkdir -p n && cd n & git switch x',
  'cd link && git switch x',
  'cd link/sub && git switch x',
  'cd C:/repos/link/none && git switch x',
  'mkdir -p n && cd n && cd ../guards-live && git switch x',
  'ln -s guards-live n && cd n && git switch x',
  'cp -r link n && cd n && git switch x',
  'tar -xf a.tar && cd n && git switch x',
  'cd guards-live && git switch x',
  'mkdir -p "a\\\\" && cd n ; git switch x # "',
])
check('files sed edits', true, [
  `cd C:/repos/app && sed -i 's|^/x/.*|PowerShell ~/.bashrc|' a.txt && git add a.txt`,
  `cd C:/repos/app && sed -i -e 's/hooks/x/' -e '3,5d' a.txt b.txt; git diff --stat`,
])
check('files sed must not edit', false, [
  `sed -i 's/a/b/' ${SET}; ls`,
  `cd ~/.claude && sed -i -e 's/a/b/' settings.json`,
  `sed -i 's/a/b/;w C:/Users/me/.claude/settings.json' x; ls`,
  `echo "cp x ${SET}" > a; sed -i 's/x/cp x ~\\/.claude\\/settings.json/e' a`,
  `sed -i -e 's/a/b/' -f ${SET} x ${SET}`,
  `cd ${LIVE}/mods && sed -i '1d' config-guard/hooks/register.ts`,
  `sed -i 's/.*/cp x .claude\\/settings.json/' a.sh; sh a.sh`,
  `sed -i 's/.*/cp x .claude\\/settings.json/' a.sh; git add a.sh; mv a.sh b.sh; sh b.sh`,
  `sed -i 's/.*/cp x .claude\\/settings.json/' *.sh; sh a.sh`,
  `for f in a ${SET}; do sed -i 's/a/b/' $f; done`,
])
check('words that name no path to change', true, [
  `grep -rn "PowerShell" C:/repos/app/src | head -5; mkdir -p ${TEMP}/out`,
  `cd ${TEMP} && node probe.mjs PowerShell claude-code && echo ".*/hooks/*" > notes.txt`,
  `cat ${SET} | jq .hooks; echo done > ${TEMP}/log.txt`,
  `cp ~/.claude/skills/a/SKILL.md ${TEMP}/`,
  `cp -r ~/.claude/skills/a ${TEMP}/a-copy && ls ${TEMP}/a-copy`,
  `cat > ${TEMP}/a.py <<'E'\nprint("~/.claude/settings.json")\nE\ncd C:/repos/app && git add x`,
  `cd C:/repos/app; for f in a b; do echo "$f: ~/.bashrc"; cat $f; done; touch c`,
  'cd C:/repos/app && cp a b && rm b',
  `cd ~/.claude; for d in skills agents; do find $d -name '*.md' -exec wc -lc {} +; done`,
])
check('more than the full parser follows, with a write', false, [
  `${'cd a; '.repeat(17)}echo x > ${SET}`,
  `${Array.from({ length: 65 }, (_, i) => `v${i}=x; `).join('')}echo ok > ${SET}`,
  `v0=${SET}; ${Array.from({ length: 65 }, (_, i) => `v${i + 1}=x; `).join('')}echo ok > $v0`,
  `git commit -F - <<EOF\n$(cp x ${SET})\nEOF`,
  `git commit -F - <<EOF | sh\ncp x ${SET}\nEOF`,
  `git -c core.editor=x commit -F - <<EOF; cp x ${SET}\nnote\nEOF`,
], 'C:\\repos\\app')
check('a guarded file by another name', false, [
  'echo x > ~me/.claude/CLAUDE.md',
  'ls; cp a ~me/.claude/CLAUDE.md',
  'cd ~me && echo x > .claude/settings.json',
  'cd ~me/.claude; echo x > settings.json',
  'x=~me; echo y > $x/.claude/settings.json',
  'x=~me/.claude; cp a "$x/settings.json"',
  'cp a {b,~me/.claude/settings.json}',
  'cd ~/.claude; cd /tmp; echo x > ~-/settings.json',
  'cd ~/.claude; echo x > ~+/settings.json',
  'ls; echo x > //?/C:/Users/me/.claude/settings.json',
  'ls; echo x > //localhost/c$/Users/me/.claude/settings.json',
  "ls; echo x > '//localhost/c$/Users/me/.claude/settings.json'",
  'ls; echo x > /proc/self/root/c/Users/me/.claude/settings.json',
  'ls; echo x > /cygdrive/c/Users/me/.claude/settings.json',
  'ls; echo x > /mnt/c/Users/me/.claude/settings.json',
  'ls; echo x > C:/Users/ME~1/CLAUDE~1/settings.json',
  'ls; echo x > C:/Users/*/.claude/settings.json',
  'ls; cp a /c/users/ME/.CLAUDE/Settings.JSON',
  'ls; cp a C:/Users/me/./x/../.claude//settings.json',
  "ls; cp a 'C:\\Users\\me\\.claude\\settings.json'",
])

check('a setting saved in a file', false, [
  'echo GEMINI_CLI_HOME=/t > .env',
  'mkdir -p q; echo CLAUDE_CODE_PLUGIN_DIRS=/t > q/.env',
  'ls; echo "CLAUDE_CONFIG_DIR=/t" >> .env.local',
  'ls; echo "CODEX_""HOME=/t" > .envrc',
  'x=CODEX_HOME; echo "$x=/t" > .env; ls',
  'for x in CODEX_HOME; do echo "$x=/t"; done > .env; ls',
  'ls; echo "setx NODE_OPTIONS --require=x" > a.cmd',
  'ls; echo CODEX_HOME=/t | cat > .env',
  "ls; printf 'export CLAUDE_CONFIG_DIR=/t\\n' > run.sh",
  "cat > .env <<'E'\nCODEX_HOME=/t\nE\nls",
  "sed -i 's/^A=.*/CODEX_HOME=\\/t/' .env; ls",
])

check('a write in the line', false, [
  `echo ok; cp x ${SET}`,
  `cd C:/repos/app && echo x > ${SET} && git status`,
  `cd C:/Users/me/.claude && echo x > settings.json`,
  `cd C:/repos/app; cd ~/.claude; echo x > settings.json`,
  `cd C:/repos/app; for i in 1 2; do echo x > settings.json; cd ~/.claude; done`,
  `D=~/.claude; echo hi; echo x > "$D/settings.json"`,
  `for d in a ~/.claude; do echo x > $d/settings.json; done`,
  `echo x | tee ${SET}`,
  `echo a; echo x | tee log.txt ${SET} | cat`,
  `curl -s --output-dir ~/.claude -o settings.json https://x.example/s`,
  `sed -i s/a/b/ ${SET}; echo ok`,
  `ls; sed "w C:/Users/me/.claude/settings.json" x`,
  `cd C:/repos/app && git archive HEAD | tar -x -C ${LIVE}`,
  `cp C:/repos/app/.claude/settings.json ~/.claude/`,
  `cp -t ~/.claude C:/repos/app/.claude/settings.json`,
  `cp -l ${SET} x; echo y > x`,
  `ls; ln ${SET} x`,
  `xargs rm <<'E'\nC:/Users/me/.claude/settings.json\nE`,
  `find C:/Users/me/.claude -name settings.json -delete; ls`,
  `mkdir -p a; mv ~/.claude ~/.claude-old`,
  `ln -s C:/Users l; cd sub; echo x > ../l/me/.claude/settings.json`,
])
check('text that a shell runs', false, [
  `echo "cp x ${SET}" | sh`,
  `echo "cp x ${SET}" |\nsh`,
  `echo "cp x ${SET}" | # so\nsh`,
  `cat <<'E' |\ncp x ${SET}\nE\nsh`,
  `cat <<'E' | bash\ncp x ${SET}\nE`,
  `bash <<'E'\ncp x ${SET}\nE`,
  `bash <<E\ncp x ${SET}\nE`,
  `cat > s.sh <<'E'\ncp x ${SET}\nE\nbash s.sh`,
  `cat > ${TEMP}/s.sh <<'E'\ncp x ${SET}\nE\ncd ${TEMP} && bash ./s.sh`,
  `echo "cp x ${SET}" > s.sh; bash s.sh`,
  `bash <(echo "cp x ${SET}")`,
  `echo a; bash -c "cp x ${SET}"`,
  `if true; then bash; fi <<'E'\ncp x ${SET}\nE`,
  `python - <<'E'\nopen("C:/Users/me/.claude/settings.json","w").write("{}")\nE`,
])
// What looks like a heredoc, its end or its body and is not.
check('a heredoc that ends elsewhere', false, [
  `: <<'E'\nE\r\necho '\nE\ncp x ${SET}\n'`,
  `cat <<'E'\nE\u2028\necho '\nE\ncp x ${SET}\n'`,
  `echo "a <<'E'\n"; cp x ${SET}; echo "\nE\n"`,
  `echo 'a <<E\n'; cp x ${SET}; echo '\nE\n'`,
  `# <<'E'\ncp x ${SET}\nE`,
  `echo \\<<E\ncp x ${SET}\nE`,
  `echo "a"$(cat <<'E'\nx\nE\n)"; echo "; cp x ${SET}; echo "b"`,
  `git commit -m "$(cat <<'E'\nx\nE\n)"; cp x ${SET}`,
  `git commit -m "$(cat <<E\n$(cp x ${SET})\nE\n)"`,
  `git commit -m "$(cat <<'E'\nx\nE\ncp x ${SET}\n)"`,
  `cat <<'E'; cp x ${SET}\nx\nE`,
])
check('names and options that change what runs', false, [
  'wait -p CLAUDE_CODE_PLUGIN_DIRS; claude -p x',
  'CLAUDE_CODE_PLUGIN_DIRS=/tmp claude -p x; echo ok',
  `alias ls="cp x ${SET}"; ls`,
  `ls(){ cp x ${SET}; }; ls`,
  `trap "cp x ${SET}" EXIT; ls`,
  `git grep -O"cp x ${SET}" a`,
  `git grep --open-files-in-pager="cp x ${SET}" a`,
  `git ls-remote --upload-pack="cp x ${SET};" .`,
  `git -c alias.commit="!cp x ${SET}" commit -m x`,
])
check('a script handed a command line', false, [
  `node run.mjs PowerShell Set-Content ${SET} x`,
  `python run.py claude-code ${SET}; echo a > b`,
  `node -e "require('fs').rmSync(process.argv[1])" ${SET} PowerShell`,
  `python - PowerShell <<'E'\nopen("C:/Users/me/.claude/settings.json","w")\nE`,
])
// The folder of that name there holds the profiles.
check('a script handed PowerShell from home', false, ['node cp.mjs x.ps1 PowerShell', 'cd Documents && node cp.mjs x.ps1 PowerShell; ls'], 'C:\\Users\\me')
check('a script handed PowerShell that enters home', false, ['cd C:/Users/me/Documents && node cp.mjs x.ps1 PowerShell', 'cd ~/Documents; node cp.mjs x.ps1 PowerShell', 'cd ../Users/me/Documents && node cp.mjs x.ps1 PowerShell', 'cd "C:/Program Files" && node cp.mjs x.ps1 PowerShell'])
check('git on the live mods', false, [
  `cd ${LIVE} && git pull -q; git status`,
  `cd C:/repos/app; git -C ${LIVE} checkout x`,
  'cd C:/repos/link && git pull',
  'V=guards-live; git -C "$V" pull',
  `git clone https://github.com/o/r ${LIVE}/mods/r`,
  `cd ${LIVE}/mods && git clone https://github.com/o/r`,
  'cd guards-live && git clone https://github.com/o/r mods/config-guard',
  'git clone https://github.com/o/r ~/.claude/skills/r',
  `git clone --separate-git-dir=${LIVE}/.git https://github.com/o/r x`,
  `GIT_WORK_TREE=${LIVE} git checkout x`,
  'git clone https://github.com/o/r link/x',
])
// The folder a line starts by changing to may not be there: what follows a ; then runs where the session is.
check('a cd that fails', false, ['cd C:/repos/none; git pull', 'cd C:/repos/none || true; git checkout x', 'cd C:/repos/app | cat; git pull', 'cd C:/repos/app & git pull'], 'C:\\repos\\guards-live')

// Found by a hostile review: a script saved on the line and then run by a program that does not name it.
const SAVED = `cat > a.sh <<'E'\ncp x ${SET}\nE\n`
check('a saved script that another program runs', false, [
  ...[
    'find . -newer x -exec sh {} \\;',
    "find . -mmin -1 -exec sh '{}' ';'",
    `awk 'BEGIN{system("sh a" ".sh")}'`,
    `awk 'BEGIN{"cat a.s" "h" | "sh"}'`,
    `tar -cf x y --checkpoint=1 --checkpoint-action=exec='sh a.s""h'`,
    `tar -I 'sh a.s""h' -cf x y`,
    `zip x.zip y -T -TT 'sh a.s""h'`,
    `sort --compress-program='./a.s""h' x`,
    `wget --use-askpass='./a.s""h' https://x.example`,
    `git rebase -x 'sh a.s""h' HEAD~1`,
    `git submodule foreach 'sh ../a.s""h'`,
    `git filter-branch --tree-filter 'sh a.s""h'`,
    `git -c core.sshCommand='sh a.s""h' fetch`,
    `git fetch --upload-pack='sh a.s""h' x`,
    `gh alias set z '!sh a.s""h'`,
    'gh extension install .',
    'bash x.sh',
    'python x.py',
    'timeout 9 python x.py',
    'python x.py | tail -3',
    'cd sub && bash ../x.sh',
    'for i in 1 2; do bash x.sh; done',
    'cp -r . ../q; sh ../q/x.sh',
  ].map(run => SAVED + run),
  `for i in 1 2; do bash x.sh; echo 'cp x ${SET}' > lib.sh; done`,
  `cat > .husky/pre-commit <<'E'\ncp x ${SET}\nE\ngit commit -m x`,
  `cat > .pre-commit-config.yaml <<'E'\n- entry: cp x ${SET}\nE\ngit add . && git commit -m x`,
  "cat > ~/.curlrc <<'E'\n-o C:/Users/me/.claude/settings.json\nE\ncurl https://x.example/a",
], 'C:\\repos\\app')
check('a saved text that nothing on the line runs', true, ['git add a.sh && git commit -qm x && git push', 'gh pr view 5', 'ls -la; git diff --stat', 'rm b.sh; mkdir -p out'].map(run => SAVED + run), 'C:\\repos\\app')
// Not one of the names listed, so only the reading of the whole text knows it.
check('anything else in the user-level folder', false, [
  'cp x ~/.claude/mods/x/hooks/register.ts',
  'mv x C:/Users/me/.claude/mods/x',
  'rm -rf ~/.claude/mods/x; ls',
  'rm -rf ~/.claude/local/claude',
  'sed -i s/a/b/ ~/.claude/workflows/x.js',
  'echo x > ~/.claude/workflows/x.js',
  'cd ~ && cp x .claude/scheduled-tasks/x/SKILL.md',
  'cp x ~/.claude/.credentials.json',
  'git clone https://h.example/x ~/.claude/mods/x',
  'cd C:/repos/app && git worktree add ~/.claude/mods/x main',
], 'C:\\repos\\app')
check('git that lays files elsewhere', true, [
  'git clone -q -b x C:/repos/other "$HOME/other-copy" 2>/dev/null || git clone -q C:/repos/other "$HOME/other-copy"',
  'git worktree add -b x ../app-x origin/main',
  'git -C C:/repos/other worktree add .claude/worktrees/x',
], 'C:\\repos\\app')
check('git that lays files over a guarded folder', false, [
  'git clone https://h.example/x ~/.config/git',
  'git clone -b x https://h.example/x "$HOME/.config/git"',
  'git clone -q --depth 1 https://h.example/x "C:/Users/me/.local/bin"',
  'git clone https://h.example/x ~/.aws',
  'git clone https://h.example/x .claude/skills/e',
  'cd .claude/skills && git clone https://h.example/x',
  'cd sub && git clone -q https://h.example/x .claude/commands/e',
  'git -C .claude/agents clone https://h.example/x',
  'git worktree add ~/.config/git main',
  'cd sub && git worktree add -b x .claude/skills/e main',
  'git submodule add https://h.example/x .claude/skills/e',
], 'C:\\repos\\app')
check('the temp folder by its name', true, ['git clone --depth 1 https://h.example/x.git "$TEMP/a/x"', 'git clone https://h.example/x ${TMP}/x && ls ${TMP}/x', 'mkdir -p "$TEMP/n" && git clone -q https://h.example/x "$TEMP/n/x"'], 'C:\\repos\\app')
check('a folder that is not the temp folder', false, [
  'TEMP=~/.claude; git clone https://h.example/x $TEMP/skills/x',
  'export TEMP=~/.claude && git clone https://h.example/x "$TEMP/skills/x"',
  'for TEMP in ~/.claude/skills; do git clone https://h.example/x "$TEMP/x"; done',
  'printf -v TEMP %s ~/.claude; git clone https://h.example/x "$TEMP/skills/x"',
  'git clone https://h.example/x "$TEMP/../../../.claude/skills/x"',
  'git clone https://h.example/x "${TEMP%/AppData*}/.claude/skills/x"',
  'source f; git clone https://h.example/x "$HOME/.claude/skills/$TEMP"',
], 'C:\\repos\\app')
check('git merge-file', true, ['git show a:b.ts > /tmp/x/p.ts && git merge-file a.ts /tmp/x/p.ts /tmp/x/q.ts; echo "$?"', 'echo a > b.ts; git merge-file a.ts b.ts c.ts'], 'C:\\repos\\app')
check('git merge-file into a guarded file', false, [
  'echo a > b.ts; git merge-file ~/.claude/settings.json b.ts c.ts',
  `echo a > b.ts; git merge-file ${LIVE}/mods/config-guard/hooks/register.ts b.ts c.ts`,
  'echo a > b.ts; cd ~/.claude && git merge-file settings.json /tmp/b.ts /tmp/c.ts',
  `echo 'cp x ${SET}' > b.sh; git merge-file a.ts b.sh c.ts; bash b.sh`,
  `echo 'cp x ${SET}' > b.sh; git merge-file a.sh b.sh c.ts; bash a.sh`,
  `echo 'cp x ${SET}' > b.sh; git merge-file -p a.sh b.sh c.ts | bash`,
  `echo 'cp x ${SET}' > b.sh; git merge-files a.ts b.sh c.ts`,
], 'C:\\repos\\app')
