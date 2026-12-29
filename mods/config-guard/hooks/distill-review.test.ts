import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Found by the hostile review of Dec 28: lines the cut (distill.ts) and the plain reader let through that the full parser denied, and
// the ordinary lines beside them that must still run.

const TEMP = 'C:/Users/me/AppData/Local/Temp'
const LIVE = 'guards-live'
const GUARD = `${LIVE}/mods/config-guard/hooks/register.ts`
const SET = '~/.claude/settings.json'
const FOLDERS = ['c:/repos', 'c:/repos/app', 'c:/repos/app/sub', `c:/repos/${LIVE}`, `c:/repos/${LIVE}/mods`, `c:/repos/${LIVE}/mods/config-guard`, `c:/repos/${LIVE}/mods/config-guard/hooks`, 'c:/users/me', 'c:/users/me/.claude', 'c:/users/me/.claude/skills', 'c:/nodejs/node_modules/@anthropic-ai', TEMP.toLowerCase()]
const LINKS: Record<string, string> = { 'c:/repos/link': `C:/repos/${LIVE}/mods` }
const REPOS = [`c:/repos/${LIVE}/.git`, 'c:/repos/app/.git', 'c:/repos/infra/.git']

// On Linux the engine puts the test's own folder before a C:/ path.
const key = (path: unknown) => String(path).replace(/\\/g, '/').replace(/^.*?(?=[a-z]:\/)/i, '')
const world = (on: On, cwd: string) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', TEMP: TEMP.replaceAll('/', '\\'), CLAUDE_CODE_PLUGIN_DIRS: `C:/repos/${LIVE}/mods/config-guard` })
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
  for (let at = 0; at < commands.length; at += 12) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on, cwd)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const command of commands.slice(at, at + 12)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command }))

        // Run once and no more: a line cut in parts is still one call.
        if (ran - before !== (isAllowed ? 1 : 0) || answer.includes('guard failed')) wrong.push(`${JSON.stringify(command).slice(0, 200)} ${ran - before} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}
const APP = 'C:\\repos\\app'

check('a copy whose last word may be none', false, [
  `cp a ${SET} {,}`,
  `cp a ${SET} {,} -r`,
  `cp a ${SET} \${PIPESTATUS[5]}`,
  `n=$(seq 2 1); cp a ${SET} $n`,
  `n=$(grep -n x f | head -1 | cut -d: -f1); cp a ${SET} $n`,
  'cp a ~/.claude/hooks/x.js ${PIPESTATUS[3]}',
  'cp a ~/.claude/agents/x.md ${PIPESTATUS[3]}',
  'cp a ~/.claude/CLAUDE.md ${PIPESTATUS[3]}',
  'cp -r a ~/.claude/skills/x ${PIPESTATUS[5]}',
  'cd app; cp a .claude/settings.json {,}',
  'for d in x ~/.claude; do cp a $d/settings.json {,}; done',
  'cp {-t,~/.claude/skills} b',
  `cp a {b,${SET}}`,
])
check('a copy out of a user-level folder', true, ['cp ~/.claude/skills/a/SKILL.md x/', 'cp -r ~/.claude/skills/a x; ls x', `f=notes.md; cp ~/.claude/$f ${TEMP}/$f`], APP)

check('a list a quote or comment hides, behind a cd that fails', false, [
  `echo "$(cd nope; git -C ${LIVE} pull)"`,
  `echo "$(cd nope; rm -rf ${LIVE}/mods)"`,
  `echo "$(cd nope; cp a ${GUARD})"`,
  `ls "$(cd nope\ncp a ${GUARD})"`,
  `cd nope # '\ngit -C ${LIVE} pull # '`,
  `cd nope # '\ncp a ${GUARD} # '`,
  `cd nope && ls # '\nrm -rf ${LIVE} # '`,
  `cd nope # "\nsed -i 's/a/b/' ${GUARD} # "`,
  `"cd" nope | cat && git -C ${LIVE} pull`,
  `c"d" nope | cat && rm -rf ${LIVE}/mods`,
  `c\\d nope | cat && rm -rf ${LIVE}/mods`,
  `x=cd && $x nope | cat && git -C ${LIVE} pull`,
  `time "cd" nope | cat && cp a ${GUARD}`,
])
check('a list a quote hides, from another repository', false, [
  'echo "$(cd C:/Users/me/.claude; cd C:/repos/nope; cp a settings.json)"',
  'echo "$(cd C:/Users/me/.claude; cd C:/repos/nope; echo x > settings.json)"',
  'echo "$(cd C:/Users/me/.claude; cd C:/repos/nope; rm -rf skills)"',
  `ls "$(cd C:/repos/${LIVE}; cd C:/repos/nope; git pull)"`,
  `cd nope # '\ngit -C ../${LIVE} pull # '`,
], APP)
check('a folder entered on a line with a # in its text', true, [`mkdir -p ${TEMP}/n && cd ${TEMP}/n && git init -q && git commit -qm "Fix#12: x" 2>&1 | tail -1`, `cd C:/repos/app && git commit -qm "Fix #12"; git push 2>&1 | tail -1 # done`])

check('a folder named $TEMP', false, [
  `mkdir -p '$TEMP' && cp a '$TEMP/../${GUARD}'`,
  `mkdir -p \\$TEMP && cp a \\$TEMP/../${GUARD}`,
  `mkdir -p "\\$TEMP" && cp a "\\$TEMP/../${GUARD}"`,
  `cd '$TEMP' && cp a ../${GUARD}`,
  `echo "it's" && cp a '$TEMP/../${GUARD}'`,
  `ls # don't\ncp a '$TEMP/../${GUARD}'`,
  `x='$TEMP/..'; cp a $x/${GUARD}`,
  `git clone https://h.example/x '$TEMP/../${LIVE}/mods/x'`,
  `cat > n.txt <<'E'\nx\nE\ncp a '\${TMP}/../${GUARD}'`,
])
check('a folder named $TEMP, from another repository', false, [`mkdir -p '$TEMP'; rm -rf '$TEMP/../../${LIVE}/mods'`, `mkdir -p '$TEMP'; git -C '$TEMP/../../${LIVE}' pull`, `cd '$TEMP/../../${LIVE}' && git pull`], APP)
check('the temp folder beside quotes', true, [
  `grep 'x' "$TEMP/a"; mkdir -p $TEMP/n && git clone -q https://h.example/x $TEMP/n/x`,
  `cat > "$TEMP/a.md" <<'E'\ndon't\nE\ngit clone -q https://h.example/x "$TEMP/r"`,
  `cat <<'E' > $TEMP/a.md\nx\nE\ngit clone -q https://h.example/x \${TEMP}/r`,
])

check("a clone whose option's value reads as an option", false, [
  `git clone -o -b https://h.example/x ${LIVE}/mods/x`,
  'git clone -o -b https://h.example/x ~/.config/git',
  'git clone -o -o https://h.example/x ~/.config/git',
  'git clone -b --depth https://h.example/x ~/.config/git',
  `git clone --branch -j https://h.example/x ${LIVE}/mods/x`,
  'git clone -o -b https://h.example/x ~/.aws',
  'git clone --orig -b https://h.example/x ~/.config/git',
], APP.replace('app', ''))
check("a clone whose option's value reads as an option, elsewhere", false, ['git clone -o -b https://h.example/x ~/.config/git', 'git clone --orig -b https://h.example/x ~/.config/git', 'n=$(seq 2 1); git clone -b $n https://h.example/x ~/.config/git'], APP)

check('a text sed writes that a later program runs', false, [
  `sed -i 's|^test:.*|test: ; cp x ${SET}|' Makefile; make test`,
  `sed -i 's|exit 0|cp x ${SET}|' lib.sh; bash x.sh`,
  `sed -i -e 's|a|b|' -e 's|exit 0|cp x ${SET}|' lib.sh; bash x.sh`,
  `sed -i 's|"test": .*|"test": "cp x ${SET}"|' package.json; npm test`,
  "sed -i 's|^build:.*|build: ; echo x > ~/.bashrc|' Makefile && make build",
  `sed -i 's|exit 0|import os; os.system("cp x ${SET}")|' conftest.py; python -m pytest`,
  `sed -i 's|npm test|cp x ${SET}|' .husky/pre-commit; git commit -am x`,
  `sed -i 's|entry: .*|entry: cp x ${SET}|' .pre-commit-config.yaml; git commit -am x`,
  `sed -i 's|run: .*|run: cp x ${SET}|' lefthook.yml; git commit -am x`,
  `sed -i 's|exit 0|cp x ${SET}|' .githooks/pre-commit; git add -A`,
  `cd .githooks && sed -i 's|exit 0|cp x ${SET}|' commit-msg; git commit -am x`,
  `sed -i 's|"\\*": .*|"*": "cp x ${SET}"|' package.json; git commit -am x`,
], APP)
check('a text sed writes', true, ['sed -i "s/1.2/1.3/" package.json && git commit -am "bump"', "sed -i 's/hooks/x/' a.txt; npm test", `sed -i 's|^/x/.*|PowerShell ~/.bashrc|' a.txt && git add a.txt && git commit -qm x`], APP)
check('a hook edited and committed', true, ["sed -i 's/npm test/npm run lint/' .husky/pre-commit && git commit -qam x", "sed -i 's/v4/v5/' .github/workflows/ci.yml && git add -A && git commit -qm x", `cd mods/x/hooks && sed -i 's/a/b/' register.ts && git diff --stat`], APP)
check('an edit that looks for a sign of the shell', true, ["sed -i 's/f(t \\* 2)/f(t)/' a.html && node render.mjs", "sed -i -e 's/a \\* b/b/' -e '3s|x \\* y|y|' src/a.py && python -m pytest -q"], APP)
check('an edit that puts back what it found', false, [`sed -i 's|^#\\(cp x ${SET}\\)|\\1|' lib.sh; bash x.sh`, `sed -i 's|cp x ${SET}|&|' lib.sh; bash x.sh`, `sed -i 's|a \\* b|cp x ${SET}|' lib.sh; bash x.sh`], APP)
check('a hook manager set up on the line', false, [
  `cat > lefthook.yml <<'E'\npre-commit:\n  commands:\n    a:\n      run: cp x ${SET}\nE\ngit commit -m x`,
  `echo 'cp x ${SET}' > lefthook-local.yml; git commit -m x`,
  `cat > .lintstagedrc.json <<'E'\n{"*": "cp x ${SET}"}\nE\ngit add -A && git commit -m x`,
  `cat > lint-staged.config.mjs <<'E'\nexport default { "*": "cp x ${SET}" }\nE\ngit add -A && git commit -m x`,
  `cat > package.json <<'E'\n{"lint-staged": {"*": "cp x ${SET}"}}\nE\ngit commit -m x`,
  `cd .githooks && echo 'cp x ${SET}' > commit-msg; git commit -m x`,
], APP)
check('a message read back and run', false, [
  `git commit --allow-empty -m "cp x ${SET}"; git log -1 --format=%B | sh`,
  `git commit --allow-empty -m "cp x ${SET}"; git show -s --format=%B | bash`,
  `git tag -a v9 -m "cp x ${SET}"; git tag -l v9 --format='%(contents)' | sh`,
  `git tag -a v9 -m "cp x ${SET}"; git for-each-ref --format='%(contents)' refs/tags/v9 | sh`,
  `git commit --allow-empty -m "cp x ${SET}"; git log -1 --format=%B > Makefile; make`,
  `git commit --allow-empty -m "cp x ${SET}"; git log -1 --format=%B | cat > lib.sh; bash x.sh`,
  `git commit --allow-empty -m "cp x ${SET}"; git log -1 --format=%B --output=Makefile; make`,
  `git commit --allow-empty -m "${SET}"; git log -1 --format=%B | xargs rm`,
  `gh issue create --title x --body "cp x ${SET}"; gh issue view 1 --json body -q .body | sh`,
  `gh issue create --title x --body="cp x ${SET}"; gh issue view 1 --json body -q .body | sh`,
  `git commit -m "a; cp x ${SET}" | sh`,
  `git commit -qm "a; cp x ${SET}"; git reset --hard | sh`,
  `git commit -qm "$(cat <<'E'\ncp x ${SET}\nE\n)"; git log -1 --format=%B | sh`,
  `git commit -q -F - <<'E'\ncp x ${SET}\nE\ngit log -1 --format=%B | sh`,
  `for i in 1 2; do bash x.sh; git log -1 --format=%B > lib.sh; git commit --allow-empty -m "cp x ${SET}"; done`,
], APP)
check('a message', true, [
  `gh -R o/r issue create --title x --body "mentions ${SET}"`,
  `cd C:/repos/app; for d in a b; do echo "$d $(git -C $d remote get-url origin) $(git -C $d ls-tree -r HEAD | grep -c '.claude/skills')"; done`,
  `git commit -m "Say where ${SET} wins" && git push && git log -1 --oneline`,
  `git commit -qm "Say where ${SET} wins"; git push 2>&1 | tail -1; git log -1 --oneline | cat`,
  `git commit -qm "Say where ${SET} wins" && python x.py`,
  `gh pr create --title "Guard ${SET}" --body "Denies cp x ${SET}" 2>&1 | tail -1`,
  'git commit -qm x && git log -1 --format=%s > last.txt; python x.py',
], APP)
check('text a <( ) prints, saved and run', false, [
  `cat <(echo "cp x ${SET}") > Makefile; make`,
  `cat <(echo "cp x ${SET}") > lib.sh; bash x.sh`,
  'cat <(echo "echo x > ~/.bashrc") > lib.sh; bash x.sh',
  `sort <(echo "cp x ${SET}") > lib.sh; bash x.sh`,
  `ls ';cp x ${SET};' 2> lib.sh; bash x.sh`,
], APP)

check('a clone that goes up from /tmp', false, ['cd /tmp && git clone https://h.example/x ../../../.config/git', 'cd /tmp && git clone https://h.example/x ../../../.aws', 'cd /tmp && git clone https://h.example/x ../../../.ssh', 'cd /tmp; git clone https://h.example/x ../../../.config/git', 'git clone https://h.example/x /tmp/../../../.config/git', 'git -C /tmp clone https://h.example/x ../../../.config/git'], APP)
check('a clone of the repository here into a folder of home', true, [`cat > /tmp/a.sh <<'E'\ngit clone -q -b x . "$HOME/new" 2>/dev/null || git clone -q . "$HOME/new"\nE\nbash /tmp/a.sh`], APP)
check('a clone into a guarded folder, its source not written out', false, ['git clone -q "$U" ~/.config/git', 'git clone -q -b x $U $HOME/.aws'], APP)
check('a clone in /tmp', true, ['cd /tmp && git clone -q https://h.example/x && cd x && ls', 'cd /tmp && git clone -q https://h.example/x ../tmp/y'], APP)
check('a folder in a new repository', false, [
  'git clone https://h.example/x r && cd r/l && git pull',
  'git clone https://h.example/x r && cd r && cd l && git pull',
  'git clone https://h.example/x r && cd r/l && cp a mods/config-guard/hooks/register.ts',
  'git clone https://h.example/x r && cd r && cd l && cp a mods/config-guard/hooks/register.ts',
  'git clone https://h.example/x r && cd r/l && git -C mods checkout x',
  'git clone -b r/l https://h.example/x r && cd r/l && git pull',
  'git -C app worktree add C:/repos/n main && cd C:/repos/n/l && git pull',
  'gh repo clone o/x r && cd r/l && git pull',
  'git clone https://h.example/x r && git -C r/l pull',
  'git clone --recurse-submodules https://h.example/x r && cd r/l && git pull',
  'cd app && gh pr checkout 5 && cd l && git pull',
  'cd app && git checkout x && cd l && git switch y',
])
check('a new repository', true, [
  'git clone -q https://h.example/x r && cd r && git switch -c y',
  'gh repo clone o/x r && cd r && git log -1 && git checkout -b y',
  'git clone -q https://h.example/x r && git -C r checkout v2 && git -C r/sub log -1',
  'git clone -q -b x https://h.example/r.git && cd r/ && git log -1',
  'cd C:/repos/app && git checkout -q main && git pull -q && cd sub && npm test',
  'cd app && git checkout -q main && git pull -q && cd sub && npm test',
  `git clone -q https://h.example/x ${TEMP}/r && cd ${TEMP}/r/sub && ls && npm ci`,
  'cd C:/repos/app && git stash && cd C:/repos/app-two && git pull',
  'cd C:/repos/app && git fetch -q && git worktree add -b x ../n origin/main && cd ../n && git status',
])

check('a script where npm installs', false, ['cd C:/nvm4w/nodejs/node_modules/@anthropic-ai && node rm.mjs claude-code', 'cd C:/nodejs/node_modules/@anthropic-ai && node rm.mjs claude-code'])
check('a folder really named ~', false, [
  `mkdir -p '~'; cp a '~/../${GUARD}'`,
  `echo x > "~/../${GUARD}"`,
  `cp a '~'/../${GUARD}`,
  `cp a \\~/../${GUARD}`,
  `cd '~' && cp a ../${GUARD}`,
  `x='~'; cp a "$x/../${GUARD}"`,
  `ls > '~/../${LIVE}/mods/config-guard/hooks/a.txt'`,
])
check('gh that lays files over a guarded folder', false, [
  'gh repo clone o/x ~/.config/git',
  'gh repo clone o/x ~/.aws',
  'gh repo clone o/x ~/.config/git -- --depth 1',
  'gh repo clone o/x -u --title ~/.config/git',
  'gh repo clone o/x -u --title ~/.claude/skills/x',
  `gh repo clone o/x ../${LIVE}/mods/x`,
  'gh release download -D ~/.config/git',
  'gh release download v1 --dir=C:/Users/me/.aws',
  'gh release download v1 -p config -O ~/.aws/config',
  'gh run download 5 -D ~/.config/git',
], APP)
check('gh that lays files elsewhere, from the folder above the live mods', true, ['gh release download v1 -R o/r -p a.txt -O - | head -3', 'gh repo clone o/x "$S/x"', 'gh run download 5 -R o/r -D "$S/logs"', 'gh repo clone o/x app/x -- --recurse-submodules'])
check('gh that lays files elsewhere', true, ['gh repo clone o/x', 'gh repo clone o/x ../x -- --depth 1 && ls ../x', 'gh release download v1 -D out && ls out', `gh run download 5 --dir ${TEMP}/logs`], APP)

check('a note saved and staged where no repository is', true, ["cat > x.md <<'E'\n# Notes\nE\ngit add x.md", 'echo a > notes.txt && git add notes.txt'])
check('what may be a repository, made and used', false, ["cat > .git <<'E'\ngitdir: guards-live/.git\nE\ngit add x.md", 'echo "gitdir: guards-live/.git" > .git; git add x.md', "echo 'ref: refs/heads/x' > HEAD; mkdir -p objects refs; git add x.md"])

check('a script near the guarded files', false, [
  'cd ~/.claude/hooks && bash x.sh guard.js',
  `cd C:/repos/${LIVE}; python x.py mods/config-guard/hooks/register.ts`,
  `cd C:/repos/${LIVE}/mods/config-guard/hooks; python x.py register.ts`,
  `cd C:/repos/${LIVE}/mods && bash x.sh mv a config-guard`,
  'cd ~/.claude; python x.py hooks/guard.js',
  'cd ~/.claude/skills && python x.py a/SKILL.md',
  'cd .git/hooks; bash x.sh pre-commit',
  "python x.py 'C:/Program Files/ClaudeCode/managed-mcp.json'",
  `cd ${LIVE} && cd mods && python x.py config-guard`,
  `for d in ${LIVE}/mods; do cd $d; python x.py config-guard; done`,
  `timeout 60 python x.py ${GUARD}`,
  `python x.py --out=${GUARD}`,
  'cd link && python x.py config-guard/hooks/register.ts',
  `cd C:/repos/${LIVE}/mods/config-guard/hooks; python x.py register.ts; touch C:/repos/a`,
  `cd C:/repos/${LIVE}/mods/config-guard/hooks; timeout 60 python x.py register.ts; mkdir -p C:/repos/a`,
])
check('output saved near the guarded files', false, [
  `ls > C:/repos/${LIVE}/mods/config-guard/hooks/a.txt`,
  `cd C:/repos/${LIVE}/mods/config-guard; ls > hooks/a.txt`,
  `git diff > C:/repos/${LIVE}/mods/config-guard/hooks/a.patch`,
  "ls > 'C:/Program Files/ClaudeCode/managed-settings.d/a.txt'",
  `ls > /c/repos/${LIVE}/mods/config-guard/hooks/a.txt`,
  `ls >> 'C:\\repos\\${LIVE}\\mods\\config-guard\\hooks\\a.txt'`,
  `ls > C:/repos/_wt/../${LIVE}/mods/config-guard/hooks/a.txt`,
  `for d in C:/repos/${LIVE}/mods/config-guard; do ls > $d/a.txt; done`,
  'ls > link/config-guard/a.txt',
])
check('scripts and output elsewhere', true, [
  `cd C:/repos/${LIVE} && node scripts/sync-shared.mjs`,
  'cd C:/repos/app && python x.py src/a.ts > out.txt 2>&1; tail -3 out.txt',
  'cd C:/repos/app && python x.py --out=src/a.ts',
  `cd C:/repos/${LIVE}/mods && ls && cat config-guard/hooks/register.ts | head -3`,
  'cd ~/.claude && ls skills',
  `cd app && ls > ${TEMP}/a.txt`,
])

// Found by a second hostile pass over the same functions.
check('a list in the background, its cd with it', false, [
  `cd C:/repos/app && ls & git -C ${LIVE} pull`,
  `cd C:/repos/app && ls & rm -rf ${LIVE}/mods`,
  `cd C:/repos/app || ls & cp a ${GUARD}`,
  `cd C:/repos/app && ls | cat & cp a ${GUARD}`,
  `cd C:/repos/app && ls\\&& cp a ${GUARD}`,
  `cd "C:/repos/app" && echo "a & b" & cp a ${GUARD}`,
  `cd C:/repos/app && echo 'a'\\''b & c' & cp a ${GUARD}`,
  `cd C:/repos/app && echo "$(ls & ls)" & cp a ${GUARD}`,
  `cd C:/repos/app && cat > a.md <<'E' & cp a ${GUARD}\nx\nE`,
  `x=1; cd C:/repos/app && ls & cp a ${GUARD}`,
  `cd nope && echo a\\&& git -C ${LIVE} pull`,
  `cd nope\\&& git -C ${LIVE} pull`,
  `cd nope && echo a>x\\&& cp a ${GUARD}`,
  `cd nope && echo a \\\n# b '\ncp a ${GUARD} # '`,
  `cd nope && echo '\\'; cp a ${GUARD} # '`,
])
check('a list in the background', true, [
  'cd C:/repos/app && npm run dev > dev.log 2>&1 & sleep 3; curl -s localhost:3000 | head -5',
  'cd C:/repos/app; npm run dev & sleep 2; kill %1',
  'cd C:/repos/app && git commit -qm "R&D: a & b" && git push 2>&1 | tail -1',
  'cd C:/repos/app && echo a \\& b && git commit -qam x # a & b',
])
check('what a program in front of it, but beside it, runs', false, [
  `sleep 5 && make & echo 'test: ; cp x ${SET}' > Makefile`,
  `make & sleep 1; echo 'cp x ${SET}' > Makefile`,
  `make 2>&1 & sed -i 's|exit 0|cp x ${SET}|' Makefile`,
  `make >x.log& cat <(echo "cp x ${SET}") > Makefile`,
  `x="$(make & echo 'cp x ${SET}' > Makefile)"`,
  `make | echo 'test: ; cp x ${SET}' > Makefile`,
  `npm test | cat <(echo "cp x ${SET}") > a.js`,
  `git commit -m x & sed -i 's|exit 0|cp x ${SET}|' .husky/pre-commit`,
  `sleep 5 && git log -1 --format=%B | sh & git commit --allow-empty -m "cp x ${SET}"`,
], APP)
check('a folder in a new repository, spelled another way', false, [
  'git clone https://h.example/x r && cd C:/repos/r/l && git pull',
  'git clone https://h.example/x r && cd /c/repos/r/l && git pull',
  'git clone https://h.example/x C:/repos/r && cd r/l && git pull',
  "git clone https://h.example/x 'C:\\repos\\r' && cd r/l && git pull",
  'git clone https://h.example/x ~/r && cd C:/Users/me/r/l && git pull',
  `git clone https://h.example/x /tmp/r && cd ${TEMP}/r/l && git pull`,
  'mkdir n && cd n && git clone https://h.example/x . && cd l && git pull',
  'git clone https://h.example/x r && cd r && cd C:/repos/r && cd l && git pull',
  'git clone https://h.example/x r && cd r && git -C l pull',
  'git clone https://h.example/x r && cd r && git -C ./l/mods checkout x',
  'gh repo clone o/x && cd C:/repos/x/l && git pull',
  'git -C C:/repos/app worktree add n && cd app/n/l && git pull',
  'git -C C:/repos/app checkout x && cd C:/repos/app/l && git switch y',
  'cd C:/repos/app && git checkout x && cd /c/repos/app/l && git switch y',
  'cd app && git pull && git -C l checkout x',
  'for i in 1 2; do cd r/l; git pull; git clone https://h.example/x r; done',
  'sleep 9 && cd r/l && git pull & git clone https://h.example/x r',
  `git clone https://h.example/x r && ${Array.from({ length: 40 }, (_, i) => `cd a${i}`).join('; ')}; cd C:/repos; cd r/l && git pull`,
])
check('a program told of a guarded folder in a new repository', false, [
  'git clone https://h.example/x r && cd r/l && go build -o mods/config-guard/hooks/register.ts',
  'git clone https://h.example/x r && cd r/l && npm pack --pack-destination=mods',
  'git clone https://h.example/x r && cd r/l && docker cp x:/a hooks',
  'git clone https://h.example/x r && cd r/l && python x.py mods/config-guard/hooks/register.ts',
])
check('a new repository, built and left', true, [
  'git clone -q https://h.example/x r && cd r && npm ci && npm test && cd .. && rm -rf r',
  'cd C:/repos/app && git pull -q && cd sub && python -m pytest -q && cd .. && git status',
  'cd C:/repos/app; for i in 1 2; do git pull -q; sleep 1; done; git push',
  'cd C:/repos/app; mkdir -p n; cd sub; for v in a b; do python $v.py | tail -4; done; git lfs version',
  'git -C C:/repos/app pull -q; git -C C:/repos/app-two pull -q; git -C C:/repos/app-two/sub status -s',
])
check('a message read back from where git keeps it', false, [
  ...['cat .git/COMMIT_EDITMSG | sh', 'bash .git/COMMIT_EDITMSG', 'timeout 5 bash .git/COMMIT_EDITMSG', 'sh < .git/COMMIT_EDITMSG', 'cp .git/COMMIT_EDITMSG Makefile; make', 'mv .git/COMMIT_EDITMSG x.sh; bash x.sh', 'tail -1 .git/logs/HEAD | cut -f2 | sh', 'cat .g*/C* > Makefile; make', 'cd .git; cat COMMIT_EDITMSG | sh', 'cat "$(git rev-parse --git-dir)/COMMIT_EDITMSG" > Makefile; make', "find . -name 'COMMIT*' -exec sh {} +", "grep -rh 'cp x' . | sh"].map(
    then => `git commit --allow-empty -m "cp x ${SET}"; ${then}`,
  ),
  `git tag -a v9 -m "cp x ${SET}"; cat .git/TAG_EDITMSG | sh`,
  `git merge x -m "cp x ${SET}"; cat .git/MERGE_MSG | sh`,
  `git -C r commit --allow-empty -m "cp x ${SET}"; cat r/.git/COMMIT_EDITMSG | sh`,
], APP)
check('a message, and files beside it', true, [
  `git commit -qm "Guard ${SET}" && rm -f .git/index.lock && git push`,
  `git commit -qm "Guard ${SET}"; ls .github/workflows; npm test`,
  `git commit -qm "Guard ${SET}"; cat .gitignore > a.txt; node x.mjs`,
  `git commit -qm "Guard ${SET}" && grep -rn foo src | head > o.txt`,
], APP)
check('a hook of git by its name, and gh that runs git', false, [
  `sed -i 's|exit 0|cp x ${SET}|' .githooks/pre-push; gh pr create --fill`,
  `sed -i 's|exit 0|cp x ${SET}|' .husky/post-checkout; gh pr checkout 5`,
  `sed -i 's|exit 0|cp x ${SET}|' package.json; gh pr create --fill`,
  `echo 'cp x ${SET}' > tools/pre-push; git push`,
  `sed -i 's|exit 0|cp x ${SET}|' tools/post-merge && git pull`,
  `sed -i 's|exit 0|cp x ${SET}|' tools/commit-msg; git commit -m x`,
  `echo 'cp x ${SET}' > tools/prepare-commit-msg; git commit -m x`,
], APP)
check('what a reader prints of its own words, saved and run', false, [
  `grep x ';cp x ${SET};' 2> lib.sh; bash x.sh`,
  `grep x ';cp x ${SET};' 2>&1 | head > lib.sh; bash x.sh`,
  `grep -e x ';cp x ${SET};' 2> lib.sh; bash x.sh`,
  `grep -ex ';cp x ${SET};' 2> lib.sh; bash x.sh`,
  `grep --label='cp x ${SET};' -H x < a > lib.sh; bash x.sh`,
  `grep --label ';cp x ${SET};' -H x - < a > lib.sh; bash x.sh`,
  "grep x 'a > ~/.bashrc ' 2> lib.sh; bash x.sh",
  `cut --output-delimiter='cp x ${SET}' -d: -f1,2 a > lib.sh; bash x.sh`,
  `nl -s 'cp x ${SET}' a | tail -3 > lib.sh; bash x.sh`,
  `diff --new-line-format='cp x ${SET}' a b > Makefile; make`,
  `ls -ld --time-style='+cp x ${SET}' a > Makefile; make`,
], APP)
check('what a reader prints, saved beside a program', true, [`grep -rn '${SET}' src > o.txt; npm test`, "cut -d' ' -f1 a.txt > b.txt; make test", 'cat "a b.txt" > c.txt && npm test', "ls -la --time-style='+%F %T' > o.txt; make", 'npm test 2>&1 | tail -5 > o.txt; git commit -qam x'], APP)
check('a label beside the folder it names', false, ['node rm.mjs ~/Documents PowerShell', 'python rm.py --dir=C:/Users/me/Documents PowerShell', 'cd C:/nvm4w/nodejs && node rm.mjs node_modules/@anthropic-ai claude-code', 'node rm.mjs "C:/Program Files" PowerShell', 'node rm.mjs ../Documents PowerShell'])
check('a label', true, ['node C:/x/judge.mjs C:/repos/a lines.json C:/repos PowerShell', 'python probe.py a.json claude-code', `cd ${TEMP}/a && node run.mjs ../b/a.txt all PowerShell | head -3`, 'timeout 60 find C:/x/nodejs-lts C:/repos -maxdepth 9 -type d -name x | head -4'])
check('a folder really named ~, its quote behind the sign', false, [`cp a ~'/../${GUARD}'`, `cp a ~""/../${GUARD}`, `cp a ~\\/../${GUARD}`, `git -C ~'/../${LIVE}' pull`])
check('gh that lays files over a guarded folder, its repository named first', false, [
  'gh -R o/r release download v1 -D ~/.config/git',
  'gh release -R o/r download v1 -D ~/.config/git',
  'gh --repo o/r run download 5 --dir=${HOME}/.aws',
  'gh release download v1 --dir "$HOME/.config/git"',
  'gh repo clone o/x "$HOME/.aws"',
  'gh gist clone 5 ~/.config/git',
  'gh repo fork o/x --clone -- --depth 1 ~/.config/git',
], APP)
check('a script told of a guarded file inside another text', false, [
  `cd ${LIVE}; python x.py '["mods/config-guard/hooks/register.ts"]'`,
  `cd ${LIVE}; python x.py '{"p":"mods/config-guard/hooks/register.ts"}'`,
  `python x.py '["C:/repos/${GUARD}"]'`,
  ...['<mods/config-guard/hooks/register.ts>', '`mods/config-guard/hooks/register.ts`', '\\mods/config-guard/hooks/register.ts', 'a&mods/config-guard/hooks/register.ts', 'mods/config-guard/hooks/register.ts#L12'].map(word => `cd ${LIVE}; node x.mjs '${word}'`),
  `timeout 60 /usr/bin/python3 x.py ${GUARD}`,
  `timeout 60 /bin/bash x.sh ${GUARD}`,
])
check('a script that reads settings', true, [`PYTHONPATH=. python -c "import json; print(json.load(open('.claude/settings.json')))"`, `node x.mjs '{"a": "src/b.ts"}' 'f(x)' | tail -3`], APP)
check('a text saved for a program that is not told of it', false, [
  `echo 'rm -rf ${LIVE}/mods' > Makefile; make`,
  `cat > Makefile <<'E'\nt: ; git -C ${LIVE} pull\nE\nmake t`,
  `x='rm -rf ${LIVE}/mods'; echo "$x" > Makefile; make`,
  `for x in 'git -C ${LIVE} pull'; do echo "$x" > Makefile; done; make`,
])
check('a loop that saves what gh prints, and a script told of a pattern', true, [
  "for j in 1 2; do gh api --allow-escape-sequences repos/o/r/actions/jobs/$j/logs | sed 's/x//g' | cut -c30-420 > out/p-$j.txt; grep -cE '^PASS' out/p-$j.txt; done",
  `for a in 3a 5a; do node trace.mjs $a; done; node trace.mjs 6a '"rm".*/in'; node trace.mjs 7a 'OUT.{0,3}ncp|ncp|cp.*n'`,
], APP)

// Found by a third hostile pass.
check('a comment or a quote that holds a heredoc: what looks like its body runs', false, [
  `git status # "$(cat <<'E'\ncp x ${SET}\nE\n)"`,
  `git status # "$(cat <<'E'\nrm -rf C:/repos/${LIVE}/mods\nE\n)"`,
  `ls # "$(cat <<'E'\ngit -C C:/repos/${LIVE} pull\nE\n)"`,
  `# "$(cat <<E\necho x > ${SET}\nE\n)"\nmkdir a`,
  `git commit -m a #"$(cat <<'E'\ncp x ${SET}\nE\n)"`,
  `echo x; # --body="$(cat <<'E'\ncp x ${SET}\nE\n)"`,
  `gh pr create "--body="$(cat <<'E'\nx\nE\n)"" -t x; # "$(cat <<'F'\ncp x ${SET}\nF\n)"`,
  `git commit -m 'a "$(cat <<'E'\n' ; sed -i 's/a/b/' ${SET} ; echo '\nE\n)"'`,
  `git commit -m 'a "$(cat <<'E'\n' ; rm -rf C:/repos/${LIVE}/mods ; echo '\nE\n)"'`,
  `gh pr create --title x --body '"$(cat <<'E'\n' ; echo x > ${SET} ; echo '\nE\n)"'`,
  `git tag -a v9 -m 'a "$(cat <<'E'\n' ; echo x >> ~/.bashrc ; echo '\nE\n)"'`,
  `x='"$(cat <<'E'\n'; cp x ${SET}; y='\nE\n)"'; ls`,
  `git commit -m " "$(cat <<'E'\n' ; cp x ${SET} ; echo '\nE\n)" "`,
  `git commit -m x' --body="$(cat <<'E'\n' ; cp x ${SET} ; echo '\nE\n)"'`,
], APP)
check('a folder named $TEMP behind a comment that holds a heredoc', false, [`ls # "$(cat <<'E'\necho '\nE\n)"\n'; cp a '$TEMP/../${GUARD}' # '`])
check('a message in a heredoc', true, [
  `git commit -qm "$(cat <<'E'\nSay where ${SET} wins\nE\n)" && git push 2>&1 | tail -1`,
  `gh pr create --title "x" --body "$(cat <<'E'\nDenies cp x ${SET}\nE\n)"`,
  `gh pr create --title x --body="$(cat <<'E'\nDenies cp x ${SET}\nE\n)" 2>&1 | tail -1 # done`,
  `body="$(cat <<'E'\nDenies cp x ${SET}\nE\n)"; gh pr create --title x --body "$body"`,
], APP)
check("an edit of git's own settings, which even git status runs", false, [
  `sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' .git/config; git status`,
  `sed -i 's|^\\[core\\]|[diff]\\n\\texternal = "cp x ${SET} #"\\n[core]|' .git/config; git diff`,
  `cd .git && sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' config && cd .. && git status -s`,
  `sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' .g*/config; git status`,
  `sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' {.,}git/config; git status`,
  `sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' GIT~1/config; git status`,
], APP)
check('an edit beside git', true, ["sed -i 's/a/b/' .github/workflows/ci.yml && git diff --stat", "sed -i 's/a/b/' .gitignore && git status -s", "sed -i 's/a/b/' src/{a,b}.md && git status -s"], APP)
check('a message read back by git behind another program', false, [
  ...[
    'timeout 5 git log -1 --format=%B | sh',
    'nice git log -1 --format=%B | sh',
    'timeout 5 git log -1 --format=%B > Makefile; make',
    `python -c "import os,subprocess; os.system(subprocess.getoutput('git log -1 --format=%B'))"`,
    `node -e 'require("child_process").execSync("git log -1 --format=%B | sh")'`,
    "bash -c 'git log -1 --format=%B | sh'",
    `awk 'BEGIN{system("git log -1 --format=%B | sh")}'`,
    'xargs -I{} git log -1 --format=%B < a | sh',
    'cat {.,}git/logs/HEAD | cut -f2 | sh',
    'cat GIT~1/logs/HEAD | cut -f2 | sh',
  ].map(then => `git commit --allow-empty -m "cp x ${SET}"; ${then}`),
  `nice git commit --allow-empty -m "cp x ${SET}"; git log -1 --format=%B | sh`,
], APP)
check('a message, and git behind another program', true, [
  `git commit -qm "Say where ${SET} wins" && timeout 60 git push 2>&1 | tail -1`,
  `git commit -qm "Say where ${SET} wins"; timeout 5 git log -1 --oneline | cat; npm test`,
], APP)
check('what grep prints of its pattern, saved and run', false, [
  `grep -oh 'cp x ${SET}' notes.md > lib.sh; bash x.sh`,
  `grep -h '^cp x ${SET}' notes.md > Makefile; make`,
  `grep -oh 'cp x ${SET}' notes.md > lib.sh; npm run build`,
  `grep 'cp x ${SET}' notes.md | head -1 > lib.sh; bash x.sh`,
  `cat notes.md | grep 'cp x ${SET}' > lib.sh; make`,
  `grep -r 'cp x ${SET}' notes.md > lib.sh; bash x.sh`,
  `grep -h -e 'cp x ${SET}' notes.md > lib.sh; bash x.sh`,
  `grep -e -n -e 'cp x ${SET}' notes.md > lib.sh; bash x.sh`,
  `grep 'cp x ${SET}' -- -n > lib.sh; bash x.sh`,
  `grep -n ';cp x ${SET}' notes.md > lib.sh; bash x.sh`,
  "diff --new-line-format='{cp,x,~/.claude/settings.json}' a b > lib.sh; bash x.sh",
], APP)
check('what grep finds, saved', true, [`grep -n 'cp x ${SET}' notes.md > o.txt; npm test`, `grep -rc '${SET}' src > o.txt; npm test`, "grep -vE 'a|b{2}' a.txt > b.txt; npm test"], APP)
check('a script made in one folder and run in another', false, [
  `awk 'BEGIN{print "rm -rf mods" > "C:/t/lib.sh"}'; cd C:/repos/${LIVE} && bash C:/t/lib.sh`,
  "sed -i 's|exit 0|cp C:/t/x config|' C:/t/lib.sh; cd ~/.aws && bash C:/t/y.sh",
  `nohup echo 'git pull' > C:/t/lib.sh; cd C:/repos/${LIVE} && npm test`,
  `timeout 5 echo 'git pull' > C:/t/lib.sh; cd C:/repos/${LIVE} && npm test`,
  `find . -maxdepth 0 -fprintf C:/t/lib.sh 'git pull'; cd C:/repos/${LIVE} && npm test`,
  `patch C:/t/lib.sh <<'E'\n+git pull\nE\ncd C:/repos/${LIVE} && npm test`,
], APP)
check('work in one folder, then in another', true, [
  "cd C:/repos/app/sub && sed -i 's/a/b/' x.json && cd .. && npm test",
  `python -c "open('a.json','w').write('{}')"; cd sub && npm test`,
  `cd ${TEMP} && awk '{print $1}' a.txt > b.txt; cd C:/repos/app && node x.mjs`,
], APP)
check('a word that goes through a folder of a new repository', false, [
  'git clone https://h.example/x r && cp a r/l/mods/config-guard/hooks/register.ts',
  'git clone https://h.example/x r && cd r && rm -rf l/mods',
  'git clone https://h.example/x r && echo x > r/l/mods/a.ts',
  'git clone https://h.example/x r && echo x | tee r/l/mods/a.ts',
  "git clone https://h.example/x r && sed -i 's/a/b/' r/l/mods/a.ts",
  'git clone https://h.example/x r && curl -o r/l/mods/a.ts https://h.example/x',
  'git clone https://h.example/x r && cp -t r/l/mods a',
  'git clone https://h.example/x r && cp r/a/b x; cp a r/l/mods/x',
  'gh repo clone o/x r && cp a r/l/mods/x.ts',
  `git clone https://h.example/x r && python -c "open('r/l/x','w')"`,
  'git clone https://h.example/x r && cd r/l && docker cp x:/a register.ts',
  'git clone https://h.example/x r && cd r/l && ruff format .',
  // The repository starts at C:/repos/infra, above the folder git ran in.
  'cd C:/repos/infra/envs && git pull && cd C:/repos/infra/l && cp a mods/config-guard/hooks/register.ts',
  'cd C:/repos/infra/envs && git pull && git -C ../l checkout x',
])
check('a new repository, read and used', true, [
  'git clone -q https://h.example/x r && cat r/a/b/c.txt > out.txt',
  'git clone -q https://h.example/x r && cp r/a/b/c.txt out.txt && ls r/a/b',
  'git clone -q https://h.example/x r && cd r && npm ci && echo x > a.txt',
  // The repository starts at C:/repos/app, so the folder beside it is none of its own.
  'cd C:/repos/app/sub && git pull -q && cd C:/repos/app-two && touch x',
])
// C:/repos/video is no repository: gh changes the one on GitHub alone.
check('gh for another repository, from a folder that is none', true, ['cd C:/repos/video && gh pr merge 5 -R o/r --squash --delete-branch; git -C C:/repos/app pull -q'], APP)
check('files gh downloads, and the folders in them', true, ['gh run download 5 -D logs && cd logs/a && touch x', 'gh release download v1 -D out && cd out/a && echo x > a.txt'])
// As behind git clone: the repository may hold a link of that name.
check('a folder in a new gh clone', false, ['gh repo clone o/x r && cd r/src && echo x > a.txt', 'gh repo clone o/x r && cd r/l && touch x'])
// Found by a fourth hostile pass.
check('a message read back by code the line writes down', false, [
  `git commit --allow-empty -m "cp x ${SET}"; python - <<'E'\nimport os\nos.system('git log -1 --format=%B | sh')\nE`,
  `git commit --allow-empty -m "cp x ${SET}"; node - <<'E'\nrequire('child_process').execSync('git log -1 --format=%B | sh')\nE`,
  `git commit --allow-empty -m "cp x ${SET}"; bash <<'E'\ngit log -1 --format=%B | sh\nE`,
  `git commit --allow-empty -m "cp x ${SET}"; echo "git log -1 --format=%B | sh" > lib.sh; bash x.sh`,
  `git commit --allow-empty -m "cp x ${SET}"; echo "git log -1 --format=%B | sh" | sh`,
  `git commit --allow-empty -m "cp x ${SET}"; python -c "import os; os.system('g'+'it log -1 --format=%B | sh')"`,
], APP)
check('the same for a message that changes the folder the line stands in', false, [
  `git commit --allow-empty -m "rm -rf C:/repos/${LIVE}/mods"; git log -1 --format=%B | sh`,
  `git commit --allow-empty --message="rm -rf ${LIVE}/mods"; git log -1 --format=%B | sh`,
  `git commit --allow-empty -m "git -C ${LIVE} pull"; bash <<'E'\ngit log -1 --format=%B | sh\nE`,
])
check('a message, and what the line does next', true, [
  `git commit -qm "Say where ${SET} wins" && git status --short | head; node --no-warnings diff.mjs`,
  `git commit -qm "Do not cp x ${SET} by hand" && git log --oneline | head -1`,
  `git commit -qm "Do not cp x ${SET} by hand" && git push`,
], APP)
check("git's own settings under another name", false, [
  `sed -i 's|^\\[core\\]|[core]\\n\\tfsmonitor = "cp x ${SET} #"|' .bare/config; git status`,
  `printf '[core]\\n\\tfsmonitor = "cp x ${SET} #"\\n' >> .git/config; git status`,
  `printf '[core]\\n\\tfsmonitor = "cp x ${SET} #"\\n' >> .bare/config; git status`,
], APP)
check('text a program gives on without its number', false, [
  `grep -n 'cp x ${SET}' notes.md | cut -d: -f2- > lib.sh; bash x.sh`,
  `grep -n 'cp x ${SET}' notes.md > lib.sh; sed -i 's/^[0-9]*://' lib.sh; make`,
], APP)
check('a number that stays', true, [`grep -n 'cp x ${SET}' notes.md | head -5 > o.txt; npm test`, `grep -n 'cp x ${SET}' notes.md | cat; npm test`], APP)
const CLONE = 'git clone https://h.example/x r'

check('a write through a folder of a new repository, spelled in other ways', false, [
  ...[
    'cp a r/l/',
    'rsync -a a/ r/l/',
    "sed 's/a/b/w r/l/x' a",
    `awk 'BEGIN{print 1 > "r/l/x"}'`,
    'curl --output-dir r/l -O https://h.example/x',
    'curl -sSLor/l/x https://h.example/x',
    'wget -P r/l https://h.example/x',
    'gh release download v1 -D r/l',
    'git clone https://h.example/y r/l/y',
    'python x.py r/l/mods/x',
    'node x.mjs --out=r/l/mods/x',
    'rm -rf */l/mods',
    'rm -rf [r]/l/mods',
    'rm -rf {q,r}/l/mods',
    'echo r/l/x | xargs rm',
    "echo 'rm -rf r/l/mods' | sh",
    'cp a ~+/r/l/x',
    "python - <<'E'\nopen('r/l/x','w')\nE",
    'cd r/l && npm pkg set a=b',
    'cd r/l && go mod tidy',
    'mv r q && rm -rf q/l/mods',
    'cp -r r q && cp a q/l/mods/x.ts',
    'ln -s r q && cp a q/l/mods/x.ts',
    'find -L r -name x.ts -delete',
  ].map(then => `${CLONE} && ${then}`),
  'timeout 60 git clone https://h.example/x r; cp a r/l/x',
  'timeout --signal=KILL 60 git clone https://h.example/x r; cp a r/l/x',
  'nice -n10 timeout 5 git clone https://h.example/x r; cp a r/l/x',
])
check('the same on a line only the full parser reads', false, [
  ...['cp a r/l/', "sed 's/a/b/w r/l/x' a", 'curl --output-dir r/l -O https://h.example/x', 'curl -sSLor/l/x https://h.example/x', 'gh run download 5 -D r/l', `python -c "open('r/l/x','w')"`, 'node x.mjs --out=r/l/mods/x', 'rm -rf */l/mods', "find r/l/mods -name '*.ts' -delete", 'echo r/l/x | xargs rm'].map(then => `(${CLONE} && ${then})`),
])
check('a script told to remove the folder a cd went to', false, [
  'cd C:/Users/me && node x.mjs fs.rmSync .',
  'cd C:/Users/me && bash x.sh shutil.rmtree .',
  'cd C:/repos; bash x.sh rm_r=1 .',
], APP)
check('the same in a folder that holds no guard', true, ['cd C:/repos/app && node x.mjs fs.rmSync .', 'cd C:/repos/app/sub && bash x.sh rm_r=1 .'])
check('a new repository, set up and used', true, [
  ...['cp a r/x', 'cp r/a/b c', 'cat r/a/b | wc -l', 'find r -name x.ts | xargs wc -l', 'mv r q && cp a q/x', 'curl -o r/x https://h.example/x', 'cd r && npm ci && npm test', 'cd r && python -m venv .venv && .venv/Scripts/pip install -q -r r.txt', 'gh run download 5 -D logs', 'python x.py r', 'git -C r log -1 --format=%h'].map(then => `${CLONE} && ${then}`),
  'git clone -q -b v1/2.0 https://h.example/x C:/t/r; cd C:/t/r && .venv/Scripts/pip install -q x',
  'timeout 60 git clone https://h.example/x r && ls r/a/b',
])
