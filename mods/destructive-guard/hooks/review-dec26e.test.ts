import { expect, test } from 'claude-code/testing'

// Fifth Dec 26 review: wrangler and turso as database clients, other code hosts' addresses, what a read, dirname or rev-parse hands on,
// a reftable and more of the file tools, and tr or sed away from a shell. true: the guard must let it run.
const BASH = ['Bash']
const PS = ['PowerShell']
const WRITE = ['Write', 'Edit']
type Input = string | Readonly<Record<string, unknown>>
type Case = readonly [input: Input, isAllowed: boolean, tools?: readonly string[]]
const cases = (inputs: readonly Input[], isAllowed: boolean, tools?: readonly string[]): readonly Case[] => inputs.map(input => [input, isAllowed, tools] as const)
const file = (path: string) => ({ file_path: path, content: 'x', old_string: 'a', new_string: 'b' })
const CASES: readonly Case[] = [
  // wrangler and turso are database clients only in d1 execute and db shell.
  ...cases(
    [
      'npx wrangler kv key delete x --binding K', 'npx wrangler secret delete X', 'npx wrangler r2 object delete b/k', 'npx wrangler queues delete q', 'npx wrangler delete my-worker', 'wrangler pages project delete x', 'npx wrangler kv bulk delete keys.json --binding K', 'npx wrangler vectorize delete x',
      'turso group delete g', 'npx wrangler d1 execute x --command "SELECT 1"', 'npx wrangler@4 d1 list', 'npx wrangler@4 deploy', 'pnpm wrangler d1 migrations apply app', 'pnpm add -D wrangler drizzle-kit', 'yarn wrangler dev', 'turso db shell x "select 1"', 'turso db list', 'npx wrangler d1 execute x --file ./schema.sql',
    ],
    true,
  ),
  ...cases(
    [
      'npx wrangler d1 delete app', 'npx wrangler@4 d1 delete app', 'npx wrangler@latest d1 delete app', 'pnpm wrangler d1 delete app', 'yarn wrangler d1 delete app', 'pnpm --filter web wrangler d1 delete app', 'npx wrangler@4 d1 execute x --command "DROP TABLE y"', 'npx -y wrangler@latest d1 execute x --remote --command "DROP TABLE y"',
      'pnpm wrangler d1 execute x --command "DROP TABLE y"', 'yarn wrangler d1 execute x --command "DROP TABLE y"', 'npx wrangler d1 execute x --command="DROP TABLE y"', 'npx wrangler d1 --config a.toml execute x --command "DROP TABLE y"', 'wrangler d1 execute x --command "DELETE FROM y"', 'turso db shell x "DROP TABLE y"', 'turso db destroy x',
    ],
    false,
  ),
  ['echo "DROP TABLE y" | turso db shell x', false],
  ['docker exec c turso db shell x "DROP TABLE y"', false],
  // tr and sed that feed no shell change nothing else on the line.
  ...cases(
    [
      `rm -rf ./dist && echo "$VERSION" | tr . ' ' | awk '{print $1}'`, `rm -rf ./dist && read -r A B <<< "$(echo "$V" | tr . " ")"`, `rm -rf ./dist; read -r MAJOR MINOR < <(echo "$V" | tr . " ")`, `rm -rf ./dist && echo a/b | tr / ' ' | wc -w`, `rm -rf ./dist && BRANCH=$(git branch --show-current | tr / ' ') && echo $BRANCH`,
      `rm -rf ./build && git ls-files | sed 's/\\// /g' | sort | head`, `rm -rf ./coverage && npx jest | sed 's/\\./ /g' | tail`, 'rm -rf ../old-app && echo a.b | tr . \' \' | cat', `rm -rf ./dist && pwd | tr / '\\n' | tail -1`, `rm -rf ./dist && for f in $(ls | tr . ' '); do echo $f; done`, `echo aabb | tr -s a | cat`,
    ],
    true,
    BASH,
  ),
  ...cases(
    [
      `echo 'gitt resett --hard' | tr -s t | sh`, `echo 'ggit reset --hard' | tr --squeeze-repeats g | sh`, `rm -rf ./dist && echo 'git@reset@--hard' | tr @ ' ' | sh`, `x=git@reset@--hard; rm -rf ./dist; echo $x | tr @ ' ' | sh`, `echo 'rm@-rf@/home/me' | tr @ ' ' > a.sh; sh a.sh`, `eval "$(echo 'git@reset@--hard' | tr @ ' ')"`,
      `echo 'rm -rf .@' | tr @ / | sh`, `echo '~@x' | tr @ ' ' | xargs rm -rf`, `rm -rf $(echo @home@me | tr @ /)`, `D=$(echo @home@me | tr @ /); rm -rf $D`, `echo '${'@'.repeat(60_000)}'${" | sed 's/@/@@/g'".repeat(12)} | sh`,
    ],
    false,
    BASH,
  ),
  // Other code hosts.
  ...cases(
    [
      'az group delete -n test-rg --yes', 'az repos list', 'az repos pr list', 'az devops invoke --area git --resource pullRequests --route-parameters repositoryId=x --http-method DELETE', 'az devops invoke --area git --resource repositories --http-method GET', 'glab alias set co "mr checkout"', 'glab alias set rl "repo list"', 'glab repo view',
      'curl -X DELETE http://localhost:3000/api/v1/orgs/5', 'curl -X DELETE http://localhost:8080/api/v1/repos/a/b', 'curl -X DELETE http://localhost:8080/api/v4/projects/1', 'curl -X DELETE localhost:3000/api/v1/orgs/5', 'curl -X DELETE http://127.0.0.1:3000/api/v1/orgs/5', 'curl -X DELETE "http://[::1]:3000/api/v1/orgs/5"',
      'curl https://bitbucket.corp.test/rest/api/1.0/projects/P/repos/r', 'curl -X DELETE https://bitbucket.corp.test/rest/api/1.0/projects/P/repos/r/pull-requests/1', 'curl -X POST -H "X-Request-Id: 1" https://gitlab.com/api/v4/projects/1', 'curl -X DELETE https://gitlab.com/api/v4/projects/1/issues/2',
      `python3 -c "import requests; u='https://gitlab.com/api/v4/projects/1'; requests.get(u)"`, `python3 -c "import gitlab; gl = gitlab.Gitlab('https://x', 't'); gl.projects.get(1)"`, `python3 -c "import gitlab; gl = gitlab.Gitlab('https://x', 't'); p = gl.projects.get(1); p.branches.delete('x')"`, `node -e "fetch('http://localhost:3000/api/v1/orgs/5', {method: 'DELETE'})"`,
    ],
    true,
  ),
  ...cases(
    [
      'glab repo delete o/r', 'glab group delete g', 'glab -R o/r repo delete', 'az repos delete --id x --yes', 'az devops project delete --id x --yes', 'tea repo delete o/r', 'tea repos rm o/r', 'curl -X DELETE https://bitbucket.corp.test/rest/api/1.0/projects/P/repos/r', 'curl -X DELETE https://bitbucket.corp.test/rest/api/latest/projects/P/repos/r',
      'curl -X DELETE https://bitbucket.corp.test/rest/api/1.0/projects/P', 'az devops invoke --area git --resource repositories --route-parameters repositoryId=x --http-method DELETE', 'az devops invoke --area core --resource=projects --route-parameters projectId=x --http-method=DELETE', 'glab alias set x "repo delete"', `glab alias set x --shell 'glab repo delete $1'`, 'glab alias set x "api -X DELETE projects/1"',
      'curl -X DELETE https://gitlab.com/api/v4//projects/1', 'curl -X POST -H "X-HTTP-Method-Override: DELETE" https://gitlab.com/api/v4/projects/1', 'curl -X POST -d _method=delete https://gitlab.com/api/v4/projects/1', `python3 -c "import requests; u='https://gitlab.com/api/v4/projects/1'; requests.delete(u)"`, `python3 -c "import gitlab; gl = gitlab.Gitlab('https://x', 't'); gl.projects.delete(1)"`,
      `python3 -c "import gitlab; gl = gitlab.Gitlab('https://x', 't'); gl.projects.get(1).delete()"`, `python3 -c "import gitlab; gl = gitlab.Gitlab('https://x', 't'); p = gl.projects.get(1); p.delete()"`, `node -e "fetch('https://gitlab.com/api/v4/projects/1', {\n method: 'DELETE'\n})"`,
      'az --output json repos delete --id x --yes', `ruby -e "require 'gitlab'; Gitlab.delete_project(1)"`, `node -e "const {Gitlab}=require('@gitbeaker/rest'); const api=new Gitlab({}); api.Projects.remove(1)"`,
      // Not this machine: another host after the name, beside it, or told to stand for it.
      'curl -X DELETE http://localhost@gitlab.com/api/v4/projects/1', 'curl -X DELETE http://localhost:80@gitlab.com/api/v4/projects/1', 'curl -X DELETE http://localhost.corp.test/api/v4/projects/1', 'curl -X DELETE http://localhost/ https://gitlab.com/api/v4/projects/1', 'curl -X DELETE "{http://localhost/a,https://gitlab.com/api/v4/projects/1}"',
      'curl -X DELETE --connect-to localhost:80:gitlab.com:80 http://localhost/api/v4/projects/1', 'curl -X DELETE --resolve localhost:80:1.2.3.4 http://localhost/api/v4/projects/1', 'curl -x http://proxy.test:80 -X DELETE http://localhost/api/v4/projects/1', 'curl -X DELETE -H "Host: gitlab.corp.test" http://localhost/api/v4/projects/1',
    ],
    false,
  ),
  ["Invoke-RestMethod -Method Post -Headers @{'X-HTTP-Method-Override'='DELETE'} https://gitlab.com/api/v4/projects/1", false, PS],
  // A gh call the parser reads with its variables empty too.
  ...cases(['gh api -X DELETE "repos/$OWNER/$REPO/actions/runs/$ID"', 'gh api -X DELETE "repos/$R/labels/x"'], true),
  ...cases(['gh api -X DELETE "repos/$OWNER/$REPO"', 'gh api -X DELETE "repos/$R"', 'gh api -X DELETE "repos/o/r"', 'gh api -X DELETE "repos/o/r$X"', 'gh api -X DELETE "repos/o/r"; gh api -X DELETE "repos/$A/o/$B/r"', 'gh api -X DELETE "repos/$A/o/$B/r"; gh api -X DELETE repos/o/r', `gh api -X DELETE "repos/$A/o/$B/r"; bash -c 'gh api -X DELETE repos/o/r'`, `gh api -X DELETE "repos/$A/o/$B/r" && echo o/r | xargs -I{} gh api -X DELETE repos/{}`], false),
  [`gh api -X DELETE $'repos/o/\\x72'; gh api -X DELETE "repos/$A/o/$B/r"`, false, BASH],
  // The words a read is given.
  ...cases(
    [
      'while read -r f; do git reset $f; done <<EOF\n--hard\nEOF', 'echo --hard | sort | while read f; do git reset $f; done', 'echo --hard | tee x | while read f; do git reset $f; done', 'cat <<< --hard | while read f; do git reset $f; done', 'echo --hard |& while read f; do git reset $f; done', 'echo --hard | { read f; git reset $f; }', 'echo --hard | ( read f; git reset $f )',
      'echo --hard | while read; do git reset $REPLY; done', 'echo --hard | while true; do read f || break; git reset $f; done', 'while read f; do git reset $f; done 2>/dev/null <<< --hard', 'echo --hard | while IFS= read -r f; do git reset "$f"; done', "echo --hard | while IFS= read -r -d '' f; do git reset \"$f\"; done", 'cat <<EOF | while read f; do git reset $f; done\n--hard\nEOF',
      'while read f; do git reset $f; done < <(sort <<< --hard)', 'while read f; do git reset $f; done < <(echo --hard | sort)', 'read f <<< --hard; git reset $f', 'echo x | { read a; echo --hard | { read f; git reset $f; }; }', 'echo --hard | until ! read f; do git reset $f; done', 'echo --hard | if read f; then git reset $f; fi', 'echo --hard | while read f && [ -n "$f" ]; do git reset $f; done',
      'while read l; do echo "$l"; $l; done <<EOF\ngit reset --hard\nEOF', 'while read l; do echo "$l"; eval "$l"; done <<EOF\ngit reset --hard\nEOF', 'while read l; do echo "$l"; done <<EOF | sh\ngit reset --hard\nEOF', 'while read; do echo x; git reset $REPLY; done <<EOF\n--hard\nEOF', 'while read l; do echo "$(git reset $l)"; done <<EOF\n--hard\nEOF', 'x=--hard; echo $x | while read f; do git reset $f; done', 'mapfile -t a <<< --hard; git reset ${a[0]}', 'read -ra a <<< "--hard x"; git reset ${a[0]}',
      `while read f; do git reset $f; done <<EOF\n${Array.from({ length: 30 }, (_, i) => `w${i}`).join('\n')}\n--hard\nEOF`, 'while read d; do rm -rf "$d"; done <<EOF\n/home/me\nEOF', 'echo ~ | sort | while read d; do rm -rf "$d"; done', "echo 'git reset --hard' | while read l; do eval \"$l\"; done",
    ],
    false,
    BASH,
  ),
  ...cases(
    [
      'while read -r f; do git add $f; done <<EOF\na.ts\nb.ts\nEOF', 'echo dist build | sort | while read d; do rm -rf "$d"; done', 'while read -r d; do rm -rf "$d"; done <<EOF\ndist\nbuild\nEOF', 'read -r A B <<< "1 2"; echo $A', 'read -p "Go on? " ok; echo $ok', 'cat <<EOF > a.md\nUse git reset --hard with care\nEOF\nread f < name.txt; git add $f',
      'while read -r l; do echo "$l"; done <<EOF > "$tmp"\nrm -rf / would be denied\nEOF', 'git ls-files | while read f; do wc -l "$f"; done', 'echo --hard; git ls-files | while read f; do git add "$f"; done', 'cat list.txt | while read f; do git restore --staged "$f"; done', 'echo src/a.ts | { read f; rm "$f"; }', 'echo "please read the docs" | cat', 'ls | while true; do read f || break; echo $f; done',
    ],
    true,
    BASH,
  ),
  // rev-parse and dirname on the way to xargs.
  ...cases(
    [
      '/usr/bin/git rev-parse --show-toplevel | xargs rm -rf', 'git rev-parse "--show-toplevel" | xargs rm -rf', "git rev-parse '--show-toplevel' | xargs rm -rf", '/usr/bin/dirname ~/x | xargs rm -rf', 'dirname ~/x ~/y | xargs rm -rf', 'dirname -z ~/x | xargs -0 rm -rf', 'dirname --zero ~/x | xargs -0 rm -rf', 'dirname dist/a ~/y | xargs rm -rf', 'dirname ~/x 2>/dev/null | xargs rm -rf', 'command git rev-parse --show-toplevel | xargs rm -rf', 'sudo dirname ~/x | xargs rm -rf', 'rm -rf $(/usr/bin/git rev-parse --show-toplevel)', 'rm -rf $(/usr/bin/dirname ~/x)',
    ],
    false,
    BASH,
  ),
  ...cases(['/usr/bin/git rev-parse --show-toplevel | xargs ls', '/usr/bin/dirname dist/a/b.js | xargs rm -rf', 'dirname dist/a/b.js build/a/c.js | xargs rm -rf', 'dirname -z src/a.ts | xargs -0 mkdir -p'], true, BASH),
  // File tools, a reftable and Windows' short names.
  ...cases(['.git/reftable/tables.list', '.git/reftable/0x01-0x02.ref', '.git/WORKTR~1/w/HEAD', '.git/worktrees/w/reftable/tables.list'].map(file), false, WRITE),
  ...cases(['src/reftable/a.ts', 'docs/reftable.md', '.git/WORKTR~1/w/locked', 'src/worktr~1/HEAD'].map(file), true, WRITE),
  ['rm -rf .git/reftable', false],
  ['rm -rf .git/reft*', false, BASH],
  ['rm -rf reftable', true],
  ...['modify_file', 'overwrite_file', 'apply_diff', 'set_file', 'fileWrite', 'setFile', 'writeFile', 'write_file'].map(tool => [{ path: '.git/HEAD' }, false, [`mcp__fs__${tool}`]] as const),
  ...[{ file_name: '.git/HEAD' }, { fileName: '.git/HEAD' }, { to: '.git/HEAD' }, { from: '.git/HEAD', to: 'x' }].map(input => [input, false, ['mcp__fs__write_file']] as const),
  ...['read_file', 'readFile', 'get_settings', 'list_files', 'stat_file'].map(tool => [{ path: '.git/HEAD' }, true, [`mcp__fs__${tool}`]] as const),
  [{ to: 'a@example.test', body: '.git/HEAD' }, true, ['mcp__mail__create_draft']],
]

for (const [input, isAllowed, tools = ['Bash', 'PowerShell']] of CASES) {
  for (const tool of tools) {
    const shown = typeof input === 'string' ? input : JSON.stringify(input)

    test(`${tool}: ${isAllowed ? 'runs' : 'denies'} ${shown.slice(0, 200)}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      on('env.get', () => ({ value: undefined }))
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
      const ran = await $.tool.call({ tool, ...(typeof input === 'string' ? { command: input } : input) } as Parameters<typeof $.tool.call>[0])

      expect(ran.deny === undefined).toBe(isAllowed)
      expect(/guard failed/.test(ran.deny ?? '')).toBe(false)
    })
  }
}
