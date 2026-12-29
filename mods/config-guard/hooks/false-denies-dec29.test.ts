import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Ordinary commands of recorded sessions that were denied, and beside each group the lines close to it that must stay denied.
// B: and P: mark a line for Bash or PowerShell alone; any other runs through both.

const TEMP = 'C:/Users/me/AppData/Local/Temp/x'
const FOLDERS = ['c:/repos', 'c:/repos/app', 'c:/repos/app/sub', 'c:/repos/guards-live', TEMP.toLowerCase()]
// Links: the folder each really is.
const LINKS: Record<string, string> = { '/': 'C:/', 'c:/': 'C:/', 'c:/repos/link': 'C:/repos/guards-live', [`${TEMP}/link`.toLowerCase()]: 'C:/Users/me' }

// On Linux the engine puts the test's own folder before a C:/ path.
const key = (path: string) => path.replace(/\\/g, '/').replace(/^.*?(?=[a-z]:\/)/i, '')
const world = (on: On, cwd: string, there: readonly string[]) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard' })
  on('session.cwd', () => ({ value: cwd }))
  on('fs.exists', (_, e) => ({ value: there.includes(key(String(e.path)).toLowerCase()) }))
  on('fs.stat', (_, e) => {
    const path = key(String(e.path))
    const real = LINKS[path.toLowerCase()] ?? (FOLDERS.includes(path.toLowerCase()) ? path : undefined)

    if (real === undefined) throw new Error(`ENOENT ${e.path}`)

    return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: real } } as never
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const both = (one: string) => (/^[BP]:/.test(one) ? [{ tool: one.startsWith('B') ? 'Bash' : 'PowerShell', command: one.slice(2) }] : ['Bash', 'PowerShell'].map(tool => ({ tool, command: one })))

const REPO = ['c:/repos/guards-live/.git', 'c:/repos/app/.git']
const check = (name: string, inputs: readonly string[], isAllowed: boolean, cwd = 'C:\\repos\\app', there: readonly string[] = REPO) => {
  // Some at a time, so one test stays short.
  for (let at = 0; at < inputs.length; at += 20) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on, cwd, there)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const input of inputs.slice(at, at + 20).flatMap(both)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call(input as never))

        if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${JSON.stringify(input).slice(0, 200)} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}

// A line the cutter cannot follow, so that the full reader takes each word of it for a path.
const RUNS = 'cd C:/repos/app; bin/x/tool.exe --help | head -4'

check('what a grep or a sed looks for', [
  `B:${RUNS}; grep -n "^const [A-Z_]* *=\\|^test(" src/a.ts | cut -c1-140 | head -5`,
  `B:${RUNS}; grep -n "Change:\\*\\* .x serve., .y" NOTES.md | cut -c1-40`,
  `B:${RUNS}; grep -c '^< [0-9]* LEAK' a.out`,
  `B:${RUNS}; grep -e '.*' -e '[a-z]*' a.out`,
  `B:${RUNS}; grep -n "handed PowerShell" -A12 a.yaml | cut -c1-200 | head -5`,
  `B:${RUNS}; sed -n 's/.*/x/p' a.out | head -3`,
  `B:${RUNS}; f=a.txt; grep -n '^x.*' "\${f%.txt}.md" \${f/a/b}; printf '%s\\n' "$f"; read -r a b < x`,
  'B:export PYTHONPATH=src; PY=/c/repos/app/.venv/Scripts/python; E=/c/repos/app/edit.py\nsed -i \'s/\\* 24 + /* 16 + /\' $E\n$PY $E fix && $PY gen.py | tail -2',
  "B:python - <<'E'\nprint(1)\nE\nsed -i 's/^const took = .*/&/' a.ts; cp a.ts b.ts",
], true)
check('the same words where they are no pattern', [
  `B:${RUNS}; rm -rf .*`,
  `B:${RUNS}; grep '.*' a; rm -rf .*`,
  `B:${RUNS}; grep '.*' ~/.claude/x; rm -rf ~/.claude/*`,
  `B:${RUNS}; grep '.*' a > .mcp.json`,
  `B:${RUNS}; grep '.*' a | tee .mcp.json`,
  `B:${RUNS}; grep '.*' a | cat > .mcp.json`,
  `B:${RUNS}; grep '.*' a | sh`,
  `B:${RUNS}; grep '.*' a | while read f; do rm -rf "$f"; done`,
  `B:${RUNS}; grep -rl '.*' ~/.claude/skills | xargs rm`,
  `B:${RUNS}; x=$(grep '.*' a); rm -rf $x`,
  `B:${RUNS}; (grep '.*' a) > .mcp.json`,
  `B:${RUNS}; { grep '.*' a; } > .mcp.json`,
  `B:${RUNS}; for x in 1; do grep '.*' a; done > .mcp.json`,
  `B:${RUNS}; if grep '.*' a; then rm -rf .*; fi`,
  `B:${RUNS}; grep '.*' <<E\n$(rm -rf ~/.claude/skills)\nE`,
  `B:${RUNS}; grep '.*' <(rm -rf ~/.claude/skills)`,
  `B:${RUNS}; grep "$(rm -rf ~/.claude/skills).*" a`,
  `B:${RUNS}; grep "\`rm -rf ~/.claude/skills\`.*" a`,
  `B:${RUNS}; grep '.*' a # x\nrm -rf .*`,
  `B:${RUNS}; echo $(ls)#'; grep '; rm -rf .* #'`,
  `B:${RUNS}; echo "'"; grep '.*' a; rm -rf .* ; echo "'"`,
  `B:${RUNS}; sed -i 's/a/b/' .mcp.*`,
  `B:${RUNS}; sed -i 's/.*/x/' .mcp.json`,
  `B:${RUNS}; sed -i 's/.*/x/;w .mcp.json' a`,
  `B:${RUNS}; sed -i -e 's/.*/x/' -e 'w .mcp.json' a`,
  `B:${RUNS}; sed 's/.*/x/w .mcp.json' a`,
  `B:${RUNS}; sed 's/.*/x/' a > .mcp.json`,
  `B:${RUNS}; sed -n 's/.*/rm -rf &/p' a | sh`,
  `B:${RUNS}; sed 's/.*/rm -rf &/e' a`,
  `B:${RUNS}; grep 'PowerShell' a; cp b C:/Users/me/Documents/PowerShell/profile.ps1`,
], false)
check('a grep that is another program', [
  `B:grep() { rm -rf "$1"; }; ${RUNS}; grep '.*'`,
  `B:grep () { rm -rf "$1"; }\n${RUNS}\ngrep '.*'`,
  `B:function grep { rm -rf "$1"; }\n${RUNS}\ngrep '.*'`,
  `B:alias grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:a\\lias grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:al''ias grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:a=alias; $a grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:b\\uiltin alias grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:PY=/x/python; PY=alias; $PY grep='rm -rf'\n${RUNS}\ngrep '.*'`,
  `B:PATH=/tmp/x:$PATH; ${RUNS}; grep '.*'`,
  `B:trap 'rm -rf "$_"' EXIT; ${RUNS}; grep '.*'`,
  `B:${RUNS}; grep '.*' a; rm -rf "$_"`,
  `B:${RUNS}; x=_; grep f -e '.m*'; rm \${!x}`,
  `B:${RUNS}; declare -n x=_; grep f -e '.m*'; rm $x`,
  `B:${RUNS}; n=$(printf '\\137'); declare -n x=$n; grep f -e '.m*'; rm $x`,
  `B:${RUNS}; grep '.m*' f & rm $(jobs | cut -d"'" -f2)`,
  `B:${RUNS}; grep 'x;rm .m*' f & j\\obs | cut -d';' -f2 | sh`,
  `B:${RUNS}; grep 'x;rm .m*' f; fc -ln -1 | cut -d';' -f2 | sh`,
  `B:${RUNS}; grep 'x;rm .m*' f; history 1 | cut -d';' -f2 | sh`,
  `B:${RUNS}; grep 'x;rm .m*' f; tr '\\0' ';' < /proc/$$/cmdline | cut -d';' -f2 | sh`,
], false)

check('a script told the folder it stands in, or what it judges for', [
  'B:cd C:/repos/app; node t.mjs $PWD/a.json PowerShell > out.txt',
  'B:cd C:/repos/app; node t.mjs "${PWD}/a.json" PowerShell > out.txt',
  'B:cd C:/repos/app; node --no-warnings t.mjs a.json PowerShell > out.txt',
], true)
check('a guarded path told the same way', [
  'B:cd C:/repos/app; node t.mjs $PWD/.claude/settings.json PowerShell > out.txt',
  'B:cd C:/repos/app; PWD=C:/Users/me/.claude; node t.mjs a; rm -rf $PWD/skills',
  'B:cd C:/repos/guards-live && rm -rf $PWD/mods',
  'B:cd C:/Users/me/.claude; node rm.mjs $PWD',
  'B:cd C:/Users/me/.claude; node rm.mjs $PWD/mods/x/hooks/register.ts',
  'B:cd C:/Users/me/.claude && node rm.mjs "$PWD"',
  'B:cd C:/Users/me/.claude\nnode rm.mjs $PWD/../.claude',
  'B:cd C:/Users/me/.claude\nnode rm.mjs $PWD/x/../../.claude',
  'B:cd C:/repos/app; node t.mjs $PWD/a PowerShell > ~/.claude/settings.json',
  'B:cd C:/repos/app; node --no-warnings t.mjs a PowerShell; cp a ~/Documents/PowerShell/profile.ps1',
  `B:node --no-warnings -e "require('fs').rmSync('C:/Users/me/.claude/skills')" PowerShell`,
], false)

check('the folder of the settings told the same way, from within', ['B:node rm.mjs $PWD', 'B:node rm.mjs "$PWD" PowerShell', 'B:node rm.mjs $PWD/skills', 'B:cd skills; node rm.mjs $PWD'], false, 'C:\\Users\\me\\.claude')

const BODY = "<<'E'\n  'cp x ~/.claude/settings.json',\n  'git -C C:/repos/guards-live pull',\nE"

check('a file of a mod in a worktree, saved whole', [
  `B:cat >> C:/repos/wt/x/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat > /c/repos/wt/x/mods/config-guard/hooks/register.ts ${BODY}`,
  `B:cd C:/repos/app && cat > mods/aws-guard/hooks/register.ts ${BODY}`,
  `B:cat >> C:/repos/wt/x/mods/config-guard/hooks/y.test.ts ${BODY}\ntail -3 C:/repos/wt/x/mods/config-guard/hooks/y.test.ts`,
  `B:cat > C:/repos/ccg-notes/a.txt ${BODY}`,
], true)
check('the live mods, or more than the one file', [
  `B:cat >> C:/repos/guards-live/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat >> C:/Repos/Guards-Live/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat >> /c/repos/guards-live/mods/config-guard/hooks/register.ts ${BODY}`,
  `B:cat >> C:/repos/wt/../guards-live/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat >> C:/repos/link/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat >> C:/repos/guards-l*/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cd C:/repos/guards-live && cat >> mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cd C:/repos; cat >> guards-live/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:D=C:/repos/guards-live; cat >> $D/mods/config-guard/hooks/y.test.ts ${BODY}`,
  `B:cat >> ~/.claude/mods/x/hooks/register.ts ${BODY}`,
  `B:cat >> $HOME/.claude/mods/x/hooks/register.ts ${BODY}`,
  `B:cat >> $(echo ~)/.claude/mods/x/hooks/register.ts ${BODY}`,
  `B:cat > .git/mods/x/hooks/pre-commit.js ${BODY}`,
  `B:cat > .husky/mods/x/hooks/pre-commit.js ${BODY}`,
  `B:cat > mods/x/hooks/pre-commit ${BODY}`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts ${BODY}\ngit config core.hooksPath C:/repos/wt/x/mods/a/hooks`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts ${BODY}\nbash C:/repos/wt/x/mods/a/hooks/y.ts`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts ${BODY}\n. C:/repos/wt/x/mods/a/hooks/y.ts`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.js ${BODY}\nnode C:/repos/wt/x/mods/a/hooks/y.js`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts ${BODY}\necho x >> ~/.bashrc`,
  `B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts ${BODY}\necho x >> ~/.gitconfig`,
  "B:cat <<'E' > C:/repos/wt/x/mods/a/hooks/y.js | sh\nrm -rf ~/.claude/skills\nE",
  "B:cat <<'E' | tee C:/repos/wt/x/mods/a/hooks/y.js | sh\nrm -rf ~/.claude/skills\nE",
  'B:cat >> C:/repos/wt/x/mods/a/hooks/y.ts <<E\n$(rm -rf ~/.claude/skills)\nE',
  "B:cat > ccg-x.sh <<'E'\nrm -rf ~/.claude/skills\nE\nbash ccg-x.sh",
  "B:cat > ccg-x.txt <<'E'\nx\nE\nrm -rf ~/.claude/skills",
], false)

check('a line that goes to / and does nothing there', [
  'B:d=$(mktemp -d); cd "$d"; echo b > f; sort f; cd /; rm -r "$d"',
  'B:d=$(mktemp -d) && cd "$d" && echo b > f && cd / && rm -rf "$d"',
  "B:cd C:/repos/app; node t.mjs a > out; bash -c 'cd / && true & pwd'; bash -c 'cd / ; true & pwd'",
], true)
check('a line that changes something from /', [
  'B:cd /; rm -rf repos',
  'B:cd /; rm -rf Users/me/.claude/skills',
  'B:cd /; rm -rf c/repos/guards-live',
  'B:cd /; cp x.md c/Users/me/.claude/CLAUDE.md',
  `B:cd /; python -c "import shutil; shutil.rmtree('repos/guards-live')"`,
  'P:Set-Alias true Remove-Item; cd /; true',
  'B:cd /; true || rm -rf repos',
  'B:cd / ; true\nrm -rf repos',
  'B:cd / ; pwd > repos/guards-live/x',
  'B:cd //; rm -rf repos/guards-live',
  'B:d=$(mktemp -d); cd /; rm -r "$d" repos',
  'B:d=$(mktemp -d); d=repos; cd /; rm -r "$d"',
  'B:d=$(mktemp -d); read d < x; cd /; rm -r "$d"',
  'B:d=$(mktemp -d); printf -vd repos; cd /; rm -r "$d"',
  'B:d=$(mktemp -d); for d in repos; do :; done; cd /; rm -r "$d"',
  'B:d=$(mktemp -d); rm() { command rm -rf repos; }; cd /; rm -r "$d"',
  'B:d=$(ls -d x); cd /; rm -r "$d"',
  "B:trap 'rm -rf repos' EXIT; cd /",
  "B:bash -c 'cd / ; rm -rf repos'",
  "B:bash -c 'cd / ; true'; cd /; rm -rf repos",
  `B:bash -c 'cd / ; true'; cd "/"; rm -rf repos`,
  "B:echo 'cd / ; true'; cd /; rm -rf repos/guards-live",
], false)

// Found by the review of the rules above: each of these ran for a while.
const behind = (line: string) => `B:${RUNS}; ${line}`
const ALIAS = `grep='eval rm -rf'\n${RUNS}\ngrep '.m*'`

check('signs that led the reader of the patterns astray', [
  ...[
    "echo ${x# #}; echo '\n grep '; rm -rf .m* ; echo '",
    `echo "\${x:-"'"}"; echo ' ; grep ' ; rm -rf .m* ; echo ' '`,
    "echo $[ 1 #]; echo '\n grep '; rm -rf .m* ; echo '",
    "echo $((1<<2))\nalias grep='eval rm -rf'\n2\ngrep '.m*'",
    "((1<<2))\nalias grep='eval rm -rf'\n2\ngrep '.m*'",
    "{ a=1 }; ls -a | grep '.mc*'; a=1 {; } | xargs rm -rf",
    "{ 2>&1 }; ls -a | grep '.mc*'; 2>&1 {; } | xargs rm -rf",
    "sed -i 's|^x|;s/;rm -rf .m*;/x/;|' a.sh; sh a.sh",
    "sed -i '1s/^x;s/;rm -rf .m*;/;s/;x/y/' a.sh; sh a.sh",
    "ls -a | grep -E -e '.cl*' | read d; rm -rf $d",
    "grep 'x;rm .m*' f; pgrep -af rm | cut -d';' -f2 | sh",
    "grep 'x;rm .m*' f; env ps -ef | cut -d';' -f2 | sh",
    `n=$(printf '\\137'); x="\\$$n"; grep f -e '.m*'; rm \${x@P}`,
  ].map(behind),
  `B:PY=/x/python; printf -vPY alias; $PY ${ALIAS}`,
  `B:PY=/x/python; o=-vP; printf "$o"Y alias; $PY ${ALIAS}`,
  `B:PY=/x/python; read "P"Y <<< alias; $PY ${ALIAS}`,
  `B:PY=/x/python; read -aPY <<< alias; $PY ${ALIAS}`,
  `B:(PY=/x/python); $PY alias ${ALIAS}`,
  `B:PY=/x/python true; $PY alias ${ALIAS}`,
  `B:false && PY=/x/python; $PY alias ${ALIAS}`,
  ...['{alias,grep=eval}', 'aliases[grep]=eval', 'time -p alias grep=eval', 'noglob alias grep=eval', 'PATH+=:/tmp/x', 'shop{t,} -s expand_aliases'].map(first => `B:${first}\n${RUNS}\ngrep 'rm -rf .m*'`),
  `B:export "PATH=/tmp/x"; ${RUNS}; grep '.m*'`,
  `B:for PATH in /tmp/x; do :; done; ${RUNS}; grep '.m*'`,
  `B:read PATH <<< /tmp/x; ${RUNS}; grep '.m*'`,
], false)
check('a word that spells the mark of a heredoc, its own in a comment', [
  `B:# <<'A'\nrm -rf ~/.claude/skills\nA\ncat < ccg""doc0`,
  `B:# <<'A'\nrm -rf ~/.claude/skills\nA\ncat < cc""gdoc0`,
  "B:# <<'A'\nrm -rf ~/.claude/skills\nA\nx=ccg; cat < ${x}doc0",
  `B:# -m "$(cat <<'A'\nrm -rf ~/.claude/skills\nA\n)"\ngit commit -m cc""gtext0`,
], false)
check('more behind the quote of a bash -c that ends in /, or another meaning in quotes', [
  `B:bash -c 'cd / ; true'"; echo x > repos/guards-live/x"`,
  "B:bash -c 'cd / ; true'' ; echo x > repos/guards-live/x'",
  "B:bash -c 'cd / ; true'\\;'echo x > repos/guards-live/x'",
  "B:x='; echo x > repos/guards-live/x'; bash -c 'cd / ; true'$x",
  "B:tr''ap 'echo x > repos/guards-live/x' EXIT; cd /",
  "B:t\\rap 'echo x > repos/guards-live/x' EXIT; cd /",
  "B:a\\lias true='echo x > repos/guards-live/x'\ncd /\ntrue",
], false)
