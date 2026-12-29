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
