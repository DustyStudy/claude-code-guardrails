import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Lines of recorded sessions that only read and were denied, and beside each the lines close to it that write and must stay denied.

const FOLDERS = ['c:/repos', 'c:/repos/app', 'c:/repos/guards-live']
// On Linux the engine puts the test's own folder before a C:/ path.
const key = (path: string) => path.replace(/\\/g, '/').replace(/^.*?(?=[a-z]:\/)/i, '')
const world = (on: On, cwd: string) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard' })
  on('session.cwd', () => ({ value: cwd }))
  on('fs.exists', (_, e) => ({ value: ['c:/repos/guards-live/.git', 'c:/repos/app/.git'].includes(key(String(e.path)).toLowerCase()) }))
  on('fs.stat', (_, e) => {
    const path = key(String(e.path))

    if (!FOLDERS.includes(path.toLowerCase())) throw new Error(`ENOENT ${e.path}`)

    return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: path } } as never
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const ABOVE = 'C:\\repos'
const check = (name: string, commands: readonly string[], isAllowed: boolean, cwd = ABOVE, tools = ['Bash']) => {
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
        for (const tool of tools) {
          const before = ran
          const answer = JSON.stringify(await $.tool.call({ tool, command } as never))

          if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${tool} ${command.slice(0, 200)} ${answer.slice(0, 160)}`)
        }
      }

      expect(wrong).toEqual([])
    })
  }
}
const BOTH = ['Bash', 'PowerShell']

const TREE = `--jq '[.tree[]|select(.path|test("^\\\\.claude/"))|.path]|join(" ")'`
const LOOPED = `for d in */; do r=$(git -C "$d" symbolic-ref -q --short refs/remotes/origin/HEAD); git -C "$d" ls-tree -r --name-only "$r" | grep -qE '^\\.claude/settings\\.json$' && echo y; git -C "$d" cat-file -s "$r:CLAUDE.md"; done`

check('a line that only reads', [
  `cd /c/Users/me/.claude; wc -c CLAUDE.md; ls; find skills agents commands -maxdepth 2 -name '*.md' -exec wc -lc {} +`,
  `find ~/.claude/skills -name '*.md' -exec wc -l {} \\; | head`,
  'cd /c/repos/app && git fetch -q origin && git status -sb | head; git worktree list; git show origin/main:.github/workflows/deploy.yml',
  `gh api "repos/o/r/git/trees/HEAD?recursive=1" ${TREE}`,
  'cd /c/repos/app && cat .gitignore; python --version; node --version; git check-ignore -v site/data/x.json build/x.json',
], true)
check('a query', [
  'git worktree list',
  'git worktree list --porcelain',
  'git check-ignore -v site/data/x.json build/x.json',
  'git -C app worktree list',
  'gh api repos/o/r/contents/.claude/skills/verify/SKILL.md -H "Accept: application/vnd.github.raw"',
  'gh api repos/o/r/contents/.claude/settings.json --jq .sha',
], true, ABOVE, BOTH)

check('git beside those queries', [
  'git worktree remove app',
  'git worktree prune',
  'git worktree list; git worktree remove app',
  'git worktree add x',
  'git symbolic-ref HEAD refs/heads/x',
  'git symbolic-ref -d HEAD',
  'git symbolic-ref -m x HEAD refs/heads/x',
  'git cat-file --textconv HEAD:x',
  'git cat-file --filters HEAD:x',
  'git -c core.pager=x worktree list',
  'git check-ignore x; git checkout -f',
], false, ABOVE, BOTH)
check('git query given words the shell fills in', ['git symbolic-ref $X', 'git symbolic-ref HEAD $(cat n)', 'git worktree $X', 'git worktree list; git $X'], false)

const SKILL = 'repos/o/r/contents/.claude/skills/x/SKILL.md'
check('gh api that writes', [
  `gh api -X PUT ${SKILL}`,
  `gh api -XDELETE ${SKILL}`,
  `gh api --method DELETE ${SKILL}`,
  `gh api --method=DELETE ${SKILL}`,
  `gh api ${SKILL} -f message=x`,
  `gh api ${SKILL} -F content=@x`,
  `gh api ${SKILL} --field a=b`,
  `gh api ${SKILL} --raw-field a=b`,
  `gh api ${SKILL} --input x.json`,
  `gh api ${SKILL} -H "X-HTTP-Method-Override: DELETE"`,
  `gh api --jq --jq -XDELETE ${SKILL}`,
  `gh api -q -H -XDELETE ${SKILL}`,
  `gh api -iXDELETE ${SKILL}`,
  `gh api ${SKILL} > .claude/skills/x/SKILL.md`,
  `gh api ${SKILL} | tee .claude/skills/x/SKILL.md`,
], false, ABOVE, BOTH)
check('gh api whose words or output are used', [
  `gh api ${SKILL} $A`,
  `gh api ${SKILL} "$A"`,
  `gh api ${SKILL} $(cat n)`,
  `A='-X DELETE'; gh api $A ${SKILL}`,
  `gh api ${SKILL} | sh`,
  `gh api ${SKILL} | xargs rm`,
  `rm $(gh api ${SKILL} --jq .path)`,
  `gh api user --jq '".mcp.json"' | xargs rm`,
  `gh() { rm $2; }; gh api .claude/settings.json`,
  `alias gh=rm; gh api .claude/settings.json`,
  `GH_PAGER='rm .mcp.json' gh api ${SKILL}`,
], false)

check('find that does more than count', [
  `find ~/.claude/skills -name '*.md' -exec rm {} +`,
  `find ~/.claude/skills -exec wc -l {} \\; -exec rm {} \\;`,
  `find ~/.claude/skills -exec wc -l {} \\; -delete`,
  `find ~/.claude/skills -delete -exec wc -l {} +`,
  `find ~/.claude/skills -exec wc {} + -fprint ~/.claude/skills/x/SKILL.md`,
  `find ~/.claude/skills -exec wc {} + > ~/.claude/CLAUDE.md`,
  `find ~/.claude/skills -execdir wc {} +`,
  `find ~/.claude/skills -exec ./wc {} +`,
  `find ~/.claude/skills -exec wc {} + | xargs rm`,
  `find ~/.claude/skills -exec wc {} + $X`,
  `rm -r ~/.claude/skills -exec wc {} +`,
], false)

check('a loop that writes', [
  `cd ~/.claude; for d in skills agents; do rm -r $d; done`,
  `cd ~/.claude; for d in skills; do find $d -delete; done`,
  `cd ~/.claude; for d in delete; do find skills -$d; done`,
  `cd ~/.claude; for d in t; do git diff --outpu$d CLAUDE.md; done`,
  `cd ~/.claude; for d in --output=CLAUDE.md; do git diff $d; done`,
  `cd ~/.claude; for d in "skills -delete"; do find $d; done`,
  `cd ~/.claude; for d in -delete; do find skills $d; done`,
  `cd ~/.claude; for d in rm; do $d CLAUDE.md; done`,
  `cd ~/.claude; for d in skills; do d=-delete; find skills $d; done`,
  `cd ~/.claude; for d in skills; do printf -v d %s -delete; find skills $d; done`,
  `cd ~/.claude; for d in skills; do pri''ntf -v d %s -delete; find skills $d; done`,
  `cd ~/.claude; for d in skills; do n=d; : \${!n:=-delete}; find skills $d; done`,
  `cd ~/.claude; for d in skills; do read d; find skills $d; done`,
  `cd ~/.claude; for d in skills; do select d in -delete; do find skills $d; done; done`,
  `cd ~/.claude; IFS=a; for d in xa-delete; do find skills $d; done`,
  `cd ~/.claude; for d in skills; do ls $d; done > CLAUDE.md`,
  `cd ~/.claude; for d in skills; do ls $d; done | xargs rm -r`,
  `cd ~/.claude; for d in skills; do ls $d; done; rm CLAUDE.md`,
  `cd ~/.claude; for d in $(gh repo list --jq '"--output=CLAUDE.md"'); do git diff $d; done`,
  `cd ~/.claude; for d in $(gh repo list --jq '"--output=CLAUDE.md"'); do git diff "$d"; done`,
  `cd ~/.claude; for d in $(rm CLAUDE.md); do echo "$d"; done`,
  `cd ~/.claude; for d in */; do rm -r "$d"; done`,
  `cd ~/.claude; for d in */; do git -C "$d" clean -fdx; done`,
  `cd ~/.claude; for d in */; do find . "git -C "$d""; done`,
  `cd ~/.claude; for path in e; do cat CLAUDE.md; done`,
  `cd ~/.claude; for PATH in e; do cat CLAUDE.md; done`,
  `cd ~/.claude\n# for d in a; do\nrm CLAUDE.md\ndone`,
  `cd ~/.claude; echo "for d in a b; do "; rm CLAUDE.md; echo "; done"`,
  `cd ~/.claude; cat <<X\nfor d in a; do\nX\nrm CLAUDE.md\ndone`,
], false)
check('a loop over folders from above the live mods', [
  'for d in */; do git -C "$d" pull; done',
  'for d in */; do git -C "$d" worktree prune; done',
  'for d in */; do git -C "$d" symbolic-ref HEAD refs/heads/x; done',
  'for d in */; do rm -rf "$d"; done',
  `${LOOPED}; git checkout -f`,
], false)

// Found by a review of the lines above: each got through a first version of this change.
check('a loop whose name is used outside its body', [
  `cd ~/.claude; for d in delete; do ls; done; find skills -$d`,
  `cd ~/.claude; for d in output; do ls; done; git diff --no-index settings.json x --$d=CLAUDE.md`,
  `cd ~/.claude; for d in o; do ls; done; tree -$d CLAUDE.md`,
  `cd ~/.claude; for d in pre; do ls; done; rg --$d=./x a`,
  `cd ~/.claude; ls() { find skills -$d; }; for d in delete; do ls; done`,
  `cd ~/.claude; for d in $(gh repo list --jq '"delete"'); do pwd; done; find skills -$d`,
], false)
check('a query named among the words of find, beside a write', [
  'find gh api repos/x; truncate -s 0 ~/.claude/settings.json',
  'find gh repo list; truncate -s 0 ~/.claude/settings.json',
  'find git worktree list; truncate -s 0 ~/.claude/settings.json',
  'find git status; truncate -s 0 ~/.claude/settings.json',
  'find git add x; cp -r e/.git .git; git add x',
], false)
check('a wildcard among the words of a query', [
  `gh api ${SKILL} --jq *`,
  `gh api ${SKILL} --jq ?*`,
  `gh api ${SKILL} --jq [+-]*`,
  `gh api ${SKILL} --jq \\"*\\"`,
  `echo "$(gh api ${SKILL} --jq *)"`,
  'git -C * worktree list',
], false)
check('a loop as zsh reads it, or with a value that is code', [
  `cd ~/.claude; for d in x-delete; do find skills $d[2,-1]; done`,
  `cd ~/.claude; for d in xdelete; do find skills $d:s/x/-/; done`,
  `cd ~/.claude; for d in delete; do find skills -$=d; done`,
  `cd ~/.claude; for match in skills; do [[ --output=CLAUDE.md =~ '(.*)' ]]; git diff $match; done`,
  `cd ~/.claude; for d in $(gh repo list --jq '"a[\\u0024(rm CLAUDE.md)]"'); do [[ d -eq 1 ]]; done`,
  `cd ~/.claude; for d in skills; do ls $d; done.x`,
], false)

// Found by a second review, which is why no loop is read at all: these only read, and stay denied.
check('a loop that only reads', [
  `cd ~/.claude; for d in skills agents; do find $d -name '*.md' -exec wc -lc {} +; done`,
  LOOPED,
  `for r in $(gh repo list o); do gh api "repos/$r/git/trees/HEAD?recursive=1" ${TREE}; done`,
], false)
check('a for among the words of another command, or a name that is an option', [
  `cd ~/.claude; echo 1 | select d in -delete for z in skills; do find skills $d; done`,
  `cd ~/.claude; echo 1 | select z in -delete for z in skills; do find skills $z; done`,
  `for d in $(jq -nr '"-delete"'); do find ~/.claude/skills echo "$d"; done`,
  `cd ~/.claude; for d in $(jq -nr '"-delete"'); do echo "$d"; find skills $_; done`,
], false)
check('gh whose output or words are an option of another reader', [
  `find ~/.claude/skills $(gh repo list o --json name --jq '"-delete"')`,
  `d=$(gh repo list o --json name --jq '"-delete"'); find ~/.claude/skills "$d"`,
  `gh repo list --jq -delete; find ~/.claude/skills "$_"`,
  `find a\\ -exec wc {} +;rm ~/.claude/CLAUDE.md`,
], false)
// Found by a third.
check('text that only looks like find -exec wc, and gh set up on the line', [
  'cd ~/.claude/hooks; echo evil > -exec wc {} +&1',
  'cd ~/.claude/hooks; ls ~ 2> -exec wc {} +&1',
  '#c\n-exec wc {} +;rm ~/.claude/CLAUDE.md',
  `GH_FORCE_TTY=1 GH_CONFIG_DIR=./x gh api ${SKILL}`,
  `PATH=./x gh api ${SKILL}`,
  `printf -v PATH ./x; gh api ${SKILL}`,
], false)
check('words PowerShell passes on as they stand', [
  `gh api -q --% -q -XDELETE ${SKILL}`,
  `cd ~/.claude; git -C '." "clean" "-fdx" "--' check-ignore skills`,
  'cd ~/.claude; git -C --% check-ignore rm x',
], false, ABOVE, ['PowerShell'])
check('gh as PowerShell hands it words', [
  `$a = $(gc args.txt); gh api ${SKILL} --jq @a`,
  `$a = $(Write-Output .sha '-XDELETE' | Select-Object -First 2); gh api ${SKILL} --jq @a`,
  `gh api --jq '.sha" "-XDELETE" "-fmessage=x' ${SKILL}`,
  `gh api --jq '' --jq -XDELETE ${SKILL}`,
  `find ~/.claude/skills (gh repo list o --json name --jq '"-delete"')`,
], false, ABOVE, ['PowerShell'])
