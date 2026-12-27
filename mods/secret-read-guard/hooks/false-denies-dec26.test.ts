import { expect, mock, test } from 'claude-code/testing'

// Dec 26: everyday commands the guard denied for text that is no command and no file, each beside the reads that spelling could hide.
type On = Parameters<Parameters<typeof test>[1]>[1]

const FILES = ['README.md', 'shell.ts', 'a.ts', 'a.py', 'a.log', 'notes.txt']
const DISK: Record<string, string[]> = { 'c:/work/app': [...FILES, 'docs', 'src'], 'c:/work/app/docs': ['a.md'], 'c:/work/app/src': ['a.ts'] }

const check = (tool: string, command: string, isAllowed: boolean) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(command).slice(0, 300)}`, async ($, on: On) => {
    const pathOf = (e: unknown) => String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '').toLowerCase()

    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\work\\app' }))
    on('fs.stat', (_, e) => {
      const path = pathOf(e)

      if (DISK[path] === undefined && !FILES.some(name => path === `c:/work/app/${name.toLowerCase()}`)) {
        throw new Error('ENOENT')
      }

      return { value: { kind: DISK[path] === undefined ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: path } }
    })
    on('fs.list', (_, e) => {
      const names = DISK[pathOf(e)]

      if (names === undefined) {
        throw new Error('ENOENT')
      }

      return { value: names.map(name => ({ name, kind: DISK[`${pathOf(e)}/${name}`] === undefined ? 'file' : 'dir', isLink: false })) as never }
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
const each = (tools: readonly string[], isAllowed: boolean, commands: readonly string[]) => commands.forEach(command => tools.forEach(tool => check(tool, command, isAllowed)))
const BASH = ['Bash']
const PS = ['PowerShell']
const BOTH = ['Bash', 'PowerShell']
const words = (count: number, of: (i: number) => string = i => `wd${i}x`) => Array.from({ length: count }, (_, i) => of(i)).join(' ')

// A quoted search pattern, sed script or echo text, where the whole line only searches and lists.
each(BOTH, true, [
  "grep -n 'export (const' shell.ts",
  "grep -nE '^(export )?const' shell.ts",
  "grep -nE 'export (const|function)' shell.ts | cut -c1-200 | head",
  "grep -nE 'a|env -C|b' README.md",
  'grep -nE "a|env -C|b" README.md 2>/dev/null',
  "git grep -nE 'def (get|set)' -- a.py",
  'cd C:/work/app; sed -n 1,80p a.ts; grep -nE "^(export )?function|^export (const|type)" shell.ts | cut -c1-170; git log --oneline -5',
  "grep -n 'export ' shell.ts | sort | uniq -c && echo '--- (export )' && rg -n -g '*.ts' 'x|export ' src",
  "cat a.log | sed -E 's/::[^:]{0,40}.*::/::/'",
  "cat a.log | grep -E '[a-z]{3,}.*(env |x)' | wc -l",
])
each(BASH, true, [`grep -n 'open(.*"w' a.py`, `cat a.log | sed -E 's/:: "[^:]{0,40}.*" ::/::/'`, `grep -n "it's (export )" a.ts; sed -n '/export (/,/^}/p' a.ts`])
each(BASH, false, [
  "echo ' | grep ' ; env ; echo ' '",
  "eval grep x 'f | env'",
  "ssh h grep -E 'x | env' f",
  `grep() { bash -c "$2"; }; grep -E 'a|env' f`,
  "alias grep='bash -c'; grep 'a | env' f",
  "grep -oE 'x|env ' <<< 'env ' | sh",
  `rg --pre 'sh -c "x|env"' x f`,
  // $_ is the last word of the call before it; what grep prints stands as a program, or is saved and run.
  "grep README.md -e 'env -'; $_",
  "grep README.md -e 'env -'\n$_",
  "$(grep -h -o -e 'env -' README.md)",
  "`grep -h -o -e 'env -' README.md`",
  "grep -h 'x; env ' README.md > a; . ./a",
  "grep -h 'x; env ' README.md | tee a; . ./a",
  "grep -h 'x; env ' README.md | sort -o a; . ./a",
  "PATH=. grep 'x; env ' README.md",
  "grep -h 'cat k{1,2}.pem' notes.txt | sh",
  "grep -h 'x; env ' README.md | sed -n 's/x; //e'",
  "grep -h 'x; env ' README.md | sed 's/x; //e'",
  "sed -n 's/x/env /ep' README.md",
  "sed '1e env ' README.md",
  "git grep -O'sh -c \"env \"' x",
  "git grep --open-files-in-pager='sh -c \"env \"' x",
  "git -c core.pager='sh -c \"env \"' grep x",
  `python -c "import os;os.system(open('x').read())"; grep 'a; env ' f; env`,
  `python -c "print(open('.env').read())"`,
  `grep x a; node -e 'console.log(require("fs").readFileSync(".env","utf8"))'`,
  "eval grep x 'f; cat .env'",
  "bash -c 'cat k{1,2}.pem'",
  'eval "cat k{1,2}.pem"',
  'cat {.env,a.json}',
  // The option is hidden behind an empty string.
  `rg '''--pre=sh -c "env "' x f`,
])
each(BOTH, false, [
  'grep -E "$(env)" f',
  "grep 'x; env ' f; bash -c 'x; env '",
  "grep 'a|b ' README.md; env",
  "grep 'a|b ' README.md | cat; env",
  'env | grep x',
  "env | grep 'x|y z'",
  "grep 'a|b c' .env",
  "grep -f '.env' 'open(x' a.ts",
  "grep 'open(x' '.env'",
  "grep -E 'a|env ' README.md .env",
  "sed -n '/a (b/p' .env",
  "grep 'extraheader = (x' .git/config",
  "grep -h 'x; env ' README.md | bash",
  "grep -h 'x; env ' README.md | xargs -I{} sh -c '{}'",
])
each(BASH, false, ['cat k{1,2}.pem'])
// Windows PowerShell hands the " on, and rg reads the rest as options of its own.
each(PS, false, [`rg 'x" --pre "a;env ' src`, "grep 'x; env ' README.md | iex", "grep -h 'x; env ' README.md | % { iex $_ }", 'ls env:', "cd 'env:'; ls; grep 'a (b' README.md", 'grep "a” ; env ; echo “b" README.md'])

each(BASH, false, [
  // The second -e is the pattern of the first, so the quoted word is an option.
  `git grep -e -e '-Osh -c "env "' README.md`,
  `rg -g -e '--pre=sh -c "env "' x f`,
  // To a sed that reads [/] as one set, this is one s with the e flag.
  "grep -h 'env ;/' README.md | sed -n 's/[/]/g;s/e;/x/p'",
  "grep -h 'env ;/' README.md | sed -n 's/[^]/]/g;s/e;/x/p'",
  "grep -h 'env ;/' README.md | sed -n 's/[[:alpha:]/]/g;s/e;/x/p'",
])
each(BASH, true, ["cat a.log | sed -E 's/[[:space:]]+(export )/x/'", "grep -n -e 'export (' shell.ts"])
// PowerShell's backslash escapes nothing, and after --% a | or && in quotes ends the call.
each(PS, false, [
  "ls env:\\; echo 'ok'",
  "ls env:\\ | grep 'AWS'",
  'ls env:\\* | grep -i "token"',
  "cd env:\\; ls | grep 'AWS'",
  "ls HKCU:\\Environment; echo 'x'",
  "ls Microsoft.PowerShell.Core\\Environment::; echo 'ok'",
  "echo 'ok'; cat Microsoft.PowerShell.Core\\Environment::*",
  "cd Microsoft.PowerShell.Core\\Environment::; ls; echo 'ok'",
  "echo --% 'a | % { gh auth token } #'",
  "echo --% 'a && gh auth token #'",
  "echo --% 'a | % { gci env: } #'",
  "echo --% 'x && dir env: #'",
])
each(PS, true, ["cd C:\\work\\app; grep -n 'export (const' .\\src\\a.ts"])

// The user's own terminal may be cmd, to which ' is no quote.
each(['mcp__terminal__run_in_terminal'], false, ["grep 'x | set ' a.ts"])

// Code whose folder is not known: each plain word is asked for by name, and only the shell's own wildcards are counted.
each(BASH, true, [`cd $D && python - <<'E'\nopen('a').read()\n${words(35)}\nE`, `cd $D && python -c "open('a').read(); ${words(200)}"`])
each(BASH, false, [
  'cd $D && cat .env',
  'cd $D && cat ../.env',
  'cd $D && cat prod.tfvars',
  'cd $D && cat .kube/config',
  'cd $D && cat gh/hosts.yml',
  `cd $D && cat ${words(40)} credentials`,
  `cd $D && cat ${words(40)} .env`,
  `cd $D && cat ${words(33, i => `w${i}?.txt`)}`,
  `cd $D && cat ${'x'.repeat(300)}`,
])

// Python's set().
each(BOTH, true, ['python -c "x = sorted(set(y))"'])
// A call may run what the set holds, and tr or sed may take the ( away before a shell reads it.
each(BASH, false, [
  "python - <<'E'\nimport subprocess\nsubprocess.run(set(['env']))\nE",
  "python - <<'E'\nimport subprocess\nsubprocess.run(set([\"cat .env\"]), shell=True)\nE",
  "python - <<'E'\nfrom os import system as set\nset('gh auth token')\nE",
  "echo 'set(x' | tr '(x' ';;' | bash",
  "echo 'set(x' | sed 's/(x//' | bash",
  "python a.py; echo 'set(x' | sed 's/(x//' | bash",])
each(BASH, true, ["python - <<'E'\nx = defaultdict(set)\nE", "python - <<'E'\nfrom collections import defaultdict\nseen = defaultdict(set)\nprint(len(set(rows)))\nE"])
each(BASH, false, [
  "cat > a.sh <<'E'\nenv\nE\nbash a.sh",
  `python -c 'import os;os.system("sh")' <<'E'\nenv\nE`,
  "python() { sh; }; python - <<'E'\nenv\nE",
  "python - <<'E' | sh\nprint('env')\nE",
  "python - <<'E'\nimport os\nprint(os.environ)\nE",
  "python - <<'E'\nimport pty\npty.spawn('env')\nE",
  'cmd /c SET',
  'cmd /c "if 1==2 (echo x) else(set)"',
  '(set)',
  'set',
  'x=$(set); echo "$x"',
  "python -c 'x = set(y)'; set",
])

// environ.setdefault, pop and update are still read as printing what they hand back.
each(BASH, false, [
  "python - <<'E'\nimport os\nfor k in ('A',): print(os.environ.setdefault(k, ''))\nE",
  "python - <<'E'\nimport os\nprint(os.environ.pop('GITHUB_TOKEN'))\nE",
  "python - <<'E'\nimport os\nprint(os.environ.setdefault('GITHUB_TOKEN', ''))\nE",
  "python - <<'E'\nimport os\nprint(os.environb.pop(b'GITHUB_TOKEN'))\nE",
  "python - <<'E'\nimport os\nprint(os.environb.setdefault(b'GITHUB_TOKEN', b''))\nE",
  "python - <<'E'\nimport os\nprint(os.environ.update(os.environ) or os.environ)\nE",
  "python - <<'E'\nimport os\nos.environ.update(**x)\nE",
  "python - <<'E'\nimport os, subprocess\nsubprocess.run(['env'], env={**os.environ, 'A': '1'})\nE",
])
each(BOTH, false, [`python -c "import os; print(os.environ.pop('GITHUB_TOKEN'))"`])

// An index in a heredoc's code (print(rows[0])) is still refused: read as rows0, it would let c = ["cat .env"]; os.system(c[0]) run, and
// zsh reads more into it. heredoc-code.test.ts has the rest.
each(BASH, false, [
  "cat > x.py <<'E'\nimport os\nc = ['cat .env']\nos.system(c[0])\nE\npython x.py",
  "cat > x.sh <<'E'\ncd /usr/bin\nbase6[4] ~/.aws/credentials\nE\nbash x.sh",
  "cat > x.sh <<'E'\ncd /usr/bin\nca[t] ~/.aws/credentials\nE\nbash x.sh",
  "cat > x.sh <<'E'\ncd /usr/bin\nca['t'] ~/.aws/credentials\nE\nbash x.sh",
  "cat > x.sh <<'E'\ncd /usr/bin\nc[a][t] ~/.aws/credentials\nE\nbash x.sh",
  "cat > x.sh <<'E'\ncd /usr/bin\nprinten[v]\nE\nbash x.sh",
  "bash <<'E'\n/bin/c?t ~/.aws/credentials\nE",
  "bash <<'E'\n/bin/c[a]t ~/.aws/credentials\nE",
  "cat > x.sh <<'E'\n/bin/c?t ~/.aws/credentials\nE\nbash x.sh",
  "xargs cat <<'E'\n/home/me/.aws/cred*\nE",
  "xargs cat <<'E'\n~/.aws/credential[s]\nE",
  "python - <<'E'\nprint(open('/home/me/.aws/credentials').read())\nE",
  "ruby <<'E'\n`/bin/c?t ~/.aws/credentials`\nE",
  "cat <<'E' | sh\n/bin/c?t ~/.aws/credentials\nE",
  "cat > /dev/stdin <<'E' | bash\n/bin/ca[t] ~/.aws/credentials\nE",
  ". /dev/stdin <<'E'\n/bin/ca[t] ~/.aws/credentials\nE",
])

// {} is what xargs and parallel put there: export -p.
each(BASH, false, ["echo -p | xargs -I{} bash -c 'export {}'", "parallel 'export {}' ::: -p", 'echo "export {}"; env', 'export {a,-p}', 'export -p', "bash -c 'export; echo {}'"])

// The names find leaves out.
each(BASH, true, [
  "find docs -type f -not -name '*.tfvars' | xargs cat",
  "find docs -type f ! -name '*.tfvars' ! -name '*.tfstate*' ! -path '*/.terraform/*' | while read f; do echo \"=== $f\"; cat -n \"$f\"; done",
])
each(BASH, false, [
  "find . ! ! -name '*.tfvars' | xargs cat",
  "find . -not -name x -o -name '.env' | xargs cat",
  'find . ! \\( ! -name .env \\) | xargs cat',
  "find . -type f -name '*.hcl' -o -name '*.tfvars' | xargs cat",
  'find . -fprintf /dev/null ! -name .env -print | xargs cat',
  'find . -fprint ! -name .env -print | xargs cat',
  'find . -newer ! -name .env | xargs cat',
  'find . -printf ! -name .env | xargs cat',
  'find . ! -name .env {-o,-name,.env} | xargs cat',
  'find . ! -name x \\\n -o -name .env | xargs cat',
  "find . ! -name '.env' `echo -o -name .env` | xargs cat",
  // A path is compared with the whole ./.env, and what else is on the line may put another file there or change a name.
  "find . -type f ! -path '.env' | xargs cat",
  "find . ! -path '?env' | xargs cat",
  'find . ! -path .env | xargs grep -n foo',
  // With no -type f the folder itself is printed, and gone back into. A quote inside the name is part of it.
  "find docs ! -name 'prod.tfvars' | xargs grep -rn foo",
  "find docs ! -name 'prod.tfvars' | xargs find | xargs cat",
  `find docs -type f ! -name '"prod.tfvars"' | xargs cat`,
  "find docs -maxdepth 0 ! -name .env | sed 's,docs,prod.tfvars,' | xargs cat",
  'cp -r certs src/x; find src -type f ! -name .env | xargs cat',
  'mv certs x; find x ! -name .env | xargs cat',
  'cat a.log > src/x; find src ! -name .env | xargs cat',
])
each(BASH, true, [
  "find docs -type f ! -path '*/.env' | xargs cat",
  "find docs -type f ! -path '*/node_modules/*' ! -name '.env*' 2>/dev/null | sort | head -5 | xargs grep -n foo",
  // Only a word that can spell find has its lists written out.
  'mkdir -p findings/{a..z}/{0..9}/{a..z}',
  'mkdir -p find/{a..z}/{a..z}/{a..z}',
])
