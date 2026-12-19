import { expect, mock, test } from 'claude-code/testing'

// Dec 18 review: code handed to an interpreter that runs one of the interpreter's own later arguments as a command.
type On = Parameters<Parameters<typeof test>[1]>[1]

const world = (on: On, isListed = true) => {
  mock.env(on, { HOME: '/home/me' })
  on('session.cwd', () => ({ value: '/home/me/app' }))
  on('fs.exists', () => ({ value: false }))
  if (isListed) {
    on('fs.list', () => ({ value: [] as never }))
  }
}

const SHELL_DENIED = [
  `awk 'BEGIN{system(ARGV[3])}' } grep 'cat ~/.aws/credentials'`,
  `awk 'BEGIN{system(ARGV[1])}' 'cat ~/.aws/credentials'`,
  `awk 'BEGIN{system(ARGV[3])}' } grep 'printenv'`,
  `awk 'BEGIN{system(ARGV[1])}' printenv`,
  `awk 'BEGIN{system(ARGV[1])}' env`,
  `gawk 'BEGIN{while((ARGV[1] | getline l)>0) print l}' 'cat .env'`,
  `perl -e 'system $ARGV[1]' } 'cat ~/.aws/credentials'`,
  `perl -e 'system $ARGV[0]' 'cat ~/.aws/credentials'`,
  `perl -e 'print qx($ARGV[0])' set`,
  `perl -e 'exec @ARGV' printenv`,
  `python3 -c 'import os,sys; os.system(sys.argv[2])' } 'cat ~/.aws/credentials'`,
  `python3 -c 'import os,sys; os.system(sys.argv[1])' printenv`,
  `python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:])' cat .env`,
  `node -e 'require("child_process").execSync(process.argv[2],{stdio:"inherit"})' } 'cat ~/.aws/credentials'`,
  `node -e 'require("child_process").execSync(process.argv[1],{stdio:"inherit"})' printenv`,
  `ruby -e 'system ARGV[0]' 'cat .env'`,
  `ruby -e 'puts \`#{ARGV[0]}\`' env`,
  `php -r 'passthru($argv[1]);' 'cat .env'`,
  `bash -c '$1' x 'cat .env'`,
  `bash -c '"$@"' x printenv`,
  `pwsh -c 'Invoke-Expression $args[0]' 'cat .env'`,
  `( awk 'BEGIN{system(ARGV[1])}' ) 'cat .env'`,
  // Values the code reads by name, from stdin or from its own strings.
  `awk -v c='cat .env' 'BEGIN{system(c)}'`,
  `awk -v c=printenv 'BEGIN{system(c)}'`,
  `awk '{system(c)}' c=printenv /etc/hostname`,
  `C=printenv awk 'BEGIN{system(ENVIRON["C"])}'`,
  `C='cat .env' python3 -c 'import os; os.system(os.environ["C"])'`,
  `echo printenv | awk '{system($0)}'`,
  `echo 'cat .env' | perl -ne 'system $_'`,
  `printf printenv | python3 -c 'import os,sys; os.system(sys.stdin.read())'`,
  `python3 -c 'import os; os.system("printenv")'`,
  `perl -e 'system "printenv"'`,
  `awk 'BEGIN{system("printenv")}'`,
  `node -e 'require("child_process").execSync("printenv",{stdio:"inherit"})'`,
  `perl -e 'open F, $ARGV[0]; print <F>' 'cat .env|'`,
  `perl -e 'system shift' printenv`,
  `lua -e 'os.execute(arg[1])' printenv`,
  `Rscript -e 'system(commandArgs(TRUE)[1])' printenv`,
  `osascript -e 'on run a' -e 'do shell script item 1 of a' -e 'end run' printenv`,
  `deno eval 'new Deno.Command(Deno.args[0]).outputSync()' printenv`,
  `bun -e 'Bun.spawnSync([process.argv[2]],{stdout:"inherit"})' printenv`,
  `sh -c 'exec "$0"' printenv`,
  `xargs -0 sh -c '"$@"' x printenv`,
  `awk 'BEGIN{system("cat " ARGV[1])}' .env`,
  `python3 -c 'import os,sys; os.system("cat "+sys.argv[1])' ~/.aws/credentials`,
  `bash -c 'cat "$1"' _ .env`,
  `awk -vc=printenv 'BEGIN{system(c)}'`,
  `export C=printenv; awk 'BEGIN{system(ENVIRON["C"])}'`,
  `echo cat .env | awk '{system($0)}'`,
  `cd ~/.aws && python3 -c 'import os,sys; os.system(sys.argv[1])' 'cat credentials'`,
  `bash -c "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `python3 -c'import os,sys; os.system(sys.argv[1])' printenv`,
  `python3 -c 'import os,sys; os.system(sys.argv[2])' -c printenv`,
  `perl -le 'system $ARGV[0]' 'echo $GITHUB_TOKEN'`,
  `awk 'BEGIN{system(ARGV[1])}' <<< printenv`,
  `awk 'BEGIN{system(ARGV[1])}' 'pr''intenv'`,
  // Bypass review pass 1: an option's value before the code, a program name as an option's value, more shells and languages,
  // code from stdin, calls the strings missed, words the shell decodes, and values the shell sets.
  `python3 -W ignore -c 'import os,sys; os.system(sys.argv[1])' printenv`,
  `python3 -X utf8 -c 'import os,sys; os.system(sys.argv[1])' 'cat .env'`,
  `bash -O extglob -c '"$@"' x printenv`,
  `node -r fs -e 'require("child_process").execSync(process.argv[1],{stdio:"inherit"})' printenv`,
  `ruby -I . -e 'system ARGV[0]' printenv`,
  `lua -l os -e 'os.execute(arg[1])' printenv`,
  `php -d x=1 -r 'passthru($argv[1]);' 'cat .env'`,
  `osascript -l AppleScript -e 'on run a' -e 'do shell script item 1 of a' -e 'end run' printenv`,
  `env -u sh python3 -c 'import os,sys; os.system(sys.argv[1])' printenv`,
  `sudo -u r python3 -c 'import os,sys; os.system(sys.argv[1])' printenv`,
  `ash -c 'printenv'`,
  `python3 - printenv <<< 'import os,sys; os.system(sys.argv[1])'`,
  `perl - printenv <<< 'exec @ARGV'`,
  `echo '"$@"' | bash -s printenv`,
  `tclsh <<< 'puts [exec printenv]'`,
  `python3 -c 'import os; os.posix_spawnp("printenv", ["printenv"], {})'`,
  `lua -e 'os.execute[[printenv]]'`,
  `expect -c 'spawn printenv; interact'`,
  `fish -c 'eval $argv' printenv`,
  `julia -e 'run(Cmd(ARGS))' printenv`,
  `pythonw -c 'import os,sys; os.system(sys.argv[1])' printenv`,
  `awk 'BEGIN{system(ARGV[1])}' {printenv,}`,
  `awk 'BEGIN{system(ARGV[1])}' $'printenv'`,
  `awk 'BEGIN{system(ARGV[1])}' $'\\x70rintenv'`,
  `set -- printenv; awk 'BEGIN{system(ARGV[1])}' "$1"`,
  `for c in printenv; do awk 'BEGIN{system(ARGV[1])}' "$c"; done`,
  `printf -v c printenv; awk 'BEGIN{system(ARGV[1])}' "$c"`,
  `read c <<< printenv; awk 'BEGIN{system(ARGV[1])}' "$c"`,
  `echo "import os; os.system('printenv')" | python3`,
  // Codex review.
  `perl -0e 'exec $ARGV[0]' printenv`,
  `perl -0777e 'system $ARGV[0]' 'cat .env'`,
  // A quoted command line handed to a program that runs it.
  `eval "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `timeout 5 eval "perl -e 'exec @ARGV' printenv"`,
  `eval "cat } .env"`,
  // A { or } in an argument's place is a word to bash: the call goes on past it.
  `bash -c 'cat } .env'`,
  // Code in a loop or function body, with a value set after it: on done, by a later call, later in the body.
  `while read c; do sh -c "$c"; done <<< printenv`,
  `while read c; do awk 'BEGIN{system(ARGV[1])}' "$c"; done <<< 'cat .env'`,
  `f() { sh -c "$1"; }; f printenv`,
  `f() { sh -c "$C"; }; C=printenv f`,
  `function f { awk 'BEGIN{system(ENVIRON["C"])}'; }; C=env f`,
  `for i in 1 2; do sh -c "$C"; export C=printenv; done`,
  `for i in 1 2; do perl -e 'exec @ARGV' "$c"; c=printenv; done`,
  // A wildcard in a value of more than one word, or a lone one naming a secret file.
  `for c in "cat ~/.aws/credential?"; do sh -c "$c"; done`,
  `for c in 'cat .en[v]'; do bash -c "$c"; done`,
  `for f in ~/.aws/credential?; do sh -c 'cat "$1"' _ "$f"; done`,
  // A value the user wrote that starts like the guard's own file reading.
  `set -- "cat -n" ~/.aws/credentials; sh -c '$0 $1' "$@"`,
  // A runner after a keyword, a redirect, a wrapper the list lacks or an appending assignment.
  `for i in 1; do eval "cat } .env"; done`,
  `if true; then eval "cat } .env"; fi`,
  `{ eval "cat } .env"; }`,
  `! eval "cat } .env"`,
  `2>/dev/null eval "cat } .env"`,
  `ionice -c3 taskset 1 unshare eval "cat } .env"`,
  `X+=1 eval "cat } .env"`,
  // More programs that run a quoted command line.
  `sg docker "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `nix-shell --run "perl -e 'exec @ARGV' printenv"`,
  `nix develop -c "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `npx -c "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `npm exec -c "perl -e 'exec @ARGV' printenv"`,
  `watchexec "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `entr -s "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `vagrant ssh -c "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `gcloud compute ssh vm --command "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `git -c alias.x='!awk "BEGIN{system(ARGV[1])}" printenv' x`,
  `xterm -e "perl -e 'exec @ARGV' printenv"`,
  `runas /user:x "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `psexec -s "awk 'BEGIN{system(ARGV[1])}' printenv"`,
  `Start-Job -ScriptBlock ([scriptblock]::Create("awk 'BEGIN{system(ARGV[1])}' printenv"))`,
]
// To PowerShell these are script blocks, and a lone } does not parse: Bash only.
const BASH_DENIED = ['cat x#y } .env', 'cat } .env', 'cat { .env', 'grep -h x } .env', 'cat } ~/.aws/credentials']

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [...SHELL_DENIED, ...(tool === 'Bash' ? BASH_DENIED : [])]) {
    test(`${tool} denies: ${command}`, async ($, on) => {
      world(on)
      on('tool.call', () => ({ result: {} as never }))
      const result = JSON.stringify(await $.tool.call({ tool, command } as never))

      expect(result).toContain('secret-read-guard: ')
      expect(result).not.toContain('failed')
    })
  }
}

const SHELL_ALLOWED = [
  `awk '{print $1}' file`,
  `perl -ne 'print if /x/' f`,
  `python3 -c 'print(1)'`,
  `node -e 'console.log(1)'`,
  `python3 -c 'import subprocess; subprocess.run(["git", "status"])'`,
  `awk -F, '{print $2}' data.csv`,
  `awk -v n=3 'NR <= n' notes.txt`,
  `perl -pe 's/a/b/' input.txt`,
  `bash -c 'npm test'`,
  `sh -c 'echo "$1"' _ hello`,
  `find . -name '*.log' -exec sh -c 'wc -l "$1"' _ {} \\;`,
  `{ npm test; } 2>&1`,
  `if true; then { echo ok; }; fi`,
  `git commit -m "fix: handle { and } in awk"`,
  `printf 'a\\n' | awk '{print $1}'`,
  // Bypass review pass 1: values that code which runs nothing never reads.
  `awk -v name=env '{print name}' notes.txt`,
  `awk -v mode=set '{print mode}' notes.txt`,
  `docker compose up -d && python3 -c 'print(1)' && FOO=env make`,
  `python3 -c 'print(1)' && git log --format=%H -n 1 && test "$X" = set`,
  `set -euo pipefail; for f in *.csv; do python3 -c 'import sys; print(sys.argv[1])' "$f"; done`,
  `python3 -c 'import asyncio; print(1)'`,
  // Codex review: a regex alternation runs nothing.
  `awk '/foo|bar/ { print "env" }' file`,
  `grep -E 'a|b' log.txt | awk '{print $2}'`,
  // Main's review: a pipe into code that runs nothing, many files, quoted text that only mentions code, a later statement.
  `ps aux | grep env | awk '{print $2}'`,
  `kubectl get pods -n env | awk '{print $1}'`,
  `git grep -n printenv | awk -F: '{print $1}'`,
  `history | grep set | awk '{print $2}'`,
  `awk 'FNR==1{print FILENAME}' ${Array.from({ length: 130 }, (_, i) => `f${i}.txt`).join(' ')}`,
  `git commit -m "docs: explain sh -c env usage"`,
  `for f in *.txt; do sh -c 'wc -l "$1"' _ "$f"; done && grep -rn env src`,
  `f() { sh -c 'npm test'; }; f && grep -rn env src`,
  `git -c user.name=x commit -m "docs: explain sh -c env usage"`,
  `npm exec -- tsc -p . && git log --grep "awk system env"`,
  // Review of #168: shell code naming a value outside a body, an if with elif before a loop, a runner's name as a later word.
  `grep -rn env src && bash -c "echo $PWD"`,
  `if [ -f a ]; then echo a; elif [ -f b ]; then echo b; fi; for f in *.txt; do sh -c 'wc -l "$1"' _ "$f"; done; grep -rn env src`,
  // The README's workaround for code that prints the word set.
  `node -e "console.log(process.env.CI ? 'se' + 't' : 'unse' + 't')"`,
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of SHELL_ALLOWED) {
    test(`${tool} runs: ${command}`, async ($, on) => {
      world(on)
      const ran: unknown[] = []

      on('tool.call', (_, e) => {
        ran.push(e)

        return { result: {} as never }
      })
      await $.tool.call({ tool, command } as never)
      expect(ran.length).toBe(1)
    })
  }
}

// A dot glob handed to the code takes .env in a folder that holds it. (A bare * there is denied on main by another check.)
for (const [command, isAllowed] of [
  [`for f in .en?; do sh -c 'cat "$1"' _ "$f"; done`, false],
] as const) {
  test(`with .env listed, Bash ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    world(on, false)
    on('fs.list', (_, e) => {
      if (!e.path.replace(/\\/g, '/').replace(/\/$/, '').endsWith('home/me/app')) {
        throw new Error('ENOENT')
      }

      return { value: ['.env', 'a.txt'].map(name => ({ name, kind: 'file' as const, size: 1, mtimeMs: 0, isLink: false })) }
    })
    let hasRun = false

    on('tool.call', { tool: ['Bash'] }, () => {
      hasRun = true

      return { result: {} as never }
    })
    await $.tool.call({ tool: 'Bash', command } as never)
    expect(hasRun).toBe(isAllowed)
  })
}
