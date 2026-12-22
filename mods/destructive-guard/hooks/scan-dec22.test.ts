import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan: each confirmed finding's commands (denied) and the ordinary neighbours of each new deny (run).
// The session's folder is /home/me/code/app.
const DENIED: string[] = [
  // F38: find reads its expression left to right, so a test after the action narrows nothing.
  "find . -delete -name '*.tmp'",
  "find ~ -delete -name '*.log'",
  "find . -exec rm -rf {} + -name '*.tmp'",
  "find ~ -type f -print -name '*.log' | xargs rm -f",
  "find . -name '*.pyc' -delete -o -delete -name '*.tmp'",
  // F191: -xtype f is -type f for anything that is no link.
  'find . -xtype f -delete',
  'find ~ -xtype d -exec rm -rf {} +',
  'find ~ -xtype l,f -delete',
  // F39: the project named by its own path, or a parent of it, or after a cd to it.
  'rm -rf /home/me/code/app',
  'rm -rf /home/me/code/app/',
  'rm -rf /home/me/code/app/*',
  'rm -rf ~/code/app',
  'rm -rf "$HOME/code/app"',
  'rm -rf /home/me/code',
  'rm -rf /home/me/code/./app',
  'cd /home/me/code/app && rm -rf *',
  'cd ~/code/app; rm -rf ./*',
  'cd /home/me/code && rm -rf *',
  'cd /tmp/x && cd /home/me/code/app && rm -rf *',
  'find /home/me/code/app -delete',
  'rsync -a --delete empty/ /home/me/code/app/',
  `python3 -c "import shutil; shutil.rmtree('/home/me/code/app')"`,
  'Remove-Item -Recurse -Force /home/me/code/app',
  // F40: xargs options whose value is the next word.
  "ls -A | xargs -d '\\n' rm -rf",
  'ls -d ~/* | xargs -n 1 rm -rf',
  'ls -d ~/* | xargs -n 1 -P 4 rm -rf',
  'ls -A | xargs -L 1 rm -rf',
  'ls -A | xargs -I % rm -rf %',
  'ls -A | xargs --max-args 1 rm -rf',
  "ls -A | xargs --delimiter '\\n' /bin/rm -rf",
  'ls -A | sudo xargs -0n 1 rm -rf',
  // F41: quoted SQL over more than one line.
  'echo "\nDROP TABLE users;\n" | psql',
  'echo "\nDROP TABLE users;\nDROP TABLE orders;\n" | psql "$DATABASE_URL"',
  "echo '\nSELECT 1;\nTRUNCATE logs;\n' | mysql app",
  'printf "\nDELETE FROM users;\n" | sqlite3 app.db',
  'echo "\ndb.dropDatabase()\n" | mongosh app',
  // F42: an & in a quoted URL, a file the command writes and then runs, and <( ).
  `psql "postgresql://u@h/db?sslmode=require&channel_binding=require" <<'EOF'\nDROP TABLE users;\nEOF`,
  `mongosh "mongodb+srv://h/app?retryWrites=true&w=majority" <<'EOF'\ndb.dropDatabase()\nEOF`,
  `psql "postgresql://h/db?a=1&b=2" <<< 'TRUNCATE logs'`,
  "cat > x.sql <<'EOF'\nDROP TABLE users;\nEOF\npsql -f x.sql",
  "cat <<'EOF' > /tmp/x.sql\nDELETE FROM users;\nEOF\npsql app < /tmp/x.sql",
  'echo "DROP TABLE users" > d.sql && psql -f d.sql',
  'echo "DROP TABLE users" | tee d.sql; sqlite3 app.db ".read d.sql"',
  'psql -f <(echo "DROP TABLE users")',
  'psql < <(echo "SELECT 1; TRUNCATE logs")',
  // F43: the refspec : is every matching branch.
  'git push --force origin :',
  'git push origin +:',
  'git push -f origin : feature',
  // F59: Python's triple-quoted strings.
  'python3 - <<\'EOF\'\nimport subprocess\nsubprocess.run("""\nrm -rf ~\n""", shell=True)\nEOF',
  "python3 - <<'EOF'\nimport os\nos.system('''\ncd /tmp\ngit reset --hard\n''')\nEOF",
  'python3 - <<\'EOF\'\nimport subprocess\ncmd = """\ngit push --force origin main\n"""\nsubprocess.run(cmd, shell=True)\nEOF',
  // F178: a cd undone before the delete, or one whose failure is what runs the delete.
  'pushd build && make && popd && rm -rf *',
  '(cd build && make) && rm -rf *',
  '(cd frontend && npm run build); rm -rf ./*',
  'Push-Location build; make; Pop-Location; Remove-Item -Recurse -Force *',
  'cd build || rm -rf *',
  'cd build ||\n  rm -rf *',
  'cd build || { echo no; rm -rf *; }',
  'cd build && make && cd - && rm -rf *',
  'x=$(cd build && pwd); rm -rf *',
  '(cd build && rm -rf *); rm -rf *',
  // F179: a loop over what the guard denies as a delete's target.
  'for d in ~/*; do rm -rf "$d"; done',
  'for d in /*; do rm -rf $d; done',
  'for f in * .*; do rm -rf "$f"; done',
  'for f in *\ndo\n  rm -rf "${f}"\ndone',
  'for d in $(ls -A ~); do rm -rf "$d"; done',
  'for d in $(ls); do rm -rf "./$d"; done',
  'for d in "$HOME"/*; do [ -d "$d" ] && rm -rf "$d"; done',
  'for d in $(find ~ -maxdepth 1); do rm -rf "$d"; done',
  'ls -A | while read d; do rm -rf "$d"; done',
  'ls -d ~/* | while IFS= read -r d; do rm -rf "$d"; done',
  'foreach ($d in Get-ChildItem ~) { Remove-Item $d -Recurse -Force }',
  'foreach ($d in (Get-ChildItem -Force)) { Remove-Item -Recurse -Force $d.FullName }',
  // F180: git takes a one-letter prefix of a long option when it is unique.
  'git push --m origin',
  'git checkout --f',
  'git switch --f main',
  'git worktree remove --f ../wt',
  'git restore --staged --w .',
  'git checkout-index --f -a',
  'git gc --p=now',
  'git remote add --m bk https://github.com/o/r',
  // F181: push options whose value is the next word.
  'git push -fo ci.skip origin',
  'git push --force --recurse-submodules check origin',
  'git push --force --push-opt x origin',
  'git push --force --recei x origin',
  // F182: commands git runs from its environment and from more config keys.
  "GIT_SSH_COMMAND='rm -rf ~;:' git fetch origin",
  "GIT_EDITOR='git push -f origin main;:' git commit",
  'GIT_SEQUENCE_EDITOR="git reset --hard" git rebase -i HEAD~2',
  "export GIT_EXTERNAL_DIFF='rm -rf ~'; git diff",
  "$env:GIT_ASKPASS = 'rm -rf ~'; git fetch",
  "Set-Item Env:GIT_PAGER 'rm -rf ~'; git log",
  'env "GIT_EDITOR=rm -rf ~" git commit',
  "EDITOR='rm -rf ~' git commit",
  "git -c remote.origin.uploadpack='rm -rf ~;:' fetch",
  "git config remote.origin.receivepack 'rm -rf ~;:'",
  "git config submodule.lib.update '!rm -rf ~'",
  // F183: commands handed to git in an option.
  "git fetch --upload-pack='rm -rf ~;:' .",
  "git fetch --upload-pack 'rm -rf ~;:' .",
  "git clone -u 'rm -rf ~;:' . x",
  "git ls-remote --upload-pack='rm -rf ~;:' .",
  "git push --receive-pack='rm -rf ~;:' . feature",
  "git push --exec='rm -rf ~;:' . feature",
  "git difftool -x 'rm -rf ~;:' HEAD",
  "git difftool --extcmd='rm -rf ~;:' HEAD",
  "git grep -O'rm -rf ~;:' x",
  "git grep --open-files-in-pager='rm -rf ~;:' x",
  // F184: macOS and BSD rm's -P, -W and -x in a cluster.
  'rm -rfP ~',
  'rm -rfx /',
  'rm -Prf ~/',
  'rm -rfW /',
  // F185: a WHERE in a subquery is not the statement's.
  `psql -c "UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'free')"`,
  'psql -c "DELETE FROM sessions USING (SELECT id FROM users WHERE banned) b"',
  "psql <<'EOF'\nUPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'free');\nEOF",
  'psql -c "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d WHERE id = 1"',
  // F186: every DELETE and UPDATE is read, not the first alone.
  "sqlcmd -S . <<'EOF'\nDELETE FROM Sessions WHERE Id = 1\nGO\nDELETE FROM Users\nGO\nEOF",
  'psql -c "WITH d AS (DELETE FROM a WHERE id = 1 RETURNING *) DELETE FROM users"',
  'sqlcmd -Q "UPDATE a SET x = 1 WHERE id = 1 UPDATE users SET admin = 1"',
  "sqlcmd <<'EOF'\nDELETE FROM Users\nGO\nDELETE FROM Sessions WHERE Id = 1\nGO\nEOF",
  // F187: /* in a string or a line comment opens no comment.
  `psql -c "SELECT '/*'; DROP TABLE users; SELECT '*/'"`,
  "psql <<'EOF'\n-- /*\nDROP TABLE users;\n-- */\nEOF",
  `echo "SELECT '/*'; TRUNCATE users; SELECT '*/'" | psql`,
  // F188: MySQL's \' does not end a string.
  `mysql app -e "INSERT INTO t VALUES ('it\\'s'); DELETE FROM users; INSERT INTO t VALUES ('b')"`,
  `mysql -e "SELECT 'it\\'s'; DROP TABLE users; SELECT 'x'"`,
  // F189: SQL on stdin as the shell hands it over.
  "psql <<< $'DROP TABLE users;'",
  'psql <<< "SELECT \\"a\\" FROM t; DROP TABLE users"',
  "psql <<'END-SQL'\nDROP TABLE users;\nEND-SQL",
  'echo "TRUNCATE \\"User\\" CASCADE;" | psql "$DATABASE_URL"',
  "printf 'SELECT 1;\\nDROP TABLE users;\\n' | psql",
  // F190: escaped quotes and calls over several lines in inline code.
  'python3 -c "import shutil; shutil.rmtree(\\"/home/me\\")"',
  'python3 -c "import shutil, os; shutil.rmtree(os.path.expanduser(\\"~\\"))"',
  "node - <<'EOF'\nconst fs = require('fs')\nfs.rmSync(\n  '/home/me',\n  { recursive: true, force: true },\n)\nEOF",
  "node - <<'EOF'\nfs.rmSync(os.homedir(), {\n  recursive: true,\n})\nEOF",
  "python3 - <<'EOF'\nimport shutil\nshutil.rmtree(\n    '/home/me',\n    ignore_errors=True,\n)\nEOF",
  // F225: reset --merge resets staged files like --hard.
  'git add -A && git reset --merge',
  'git reset --merge HEAD~1',
  // F229: a glob of wildcards at every level is the whole tree.
  "git restore '**/*'",
  "git checkout -- ':(glob)**/*'",
  "git checkout -- '*/*'",
  // F230: the reflog, which also lists every stash but the newest.
  'rm -rf .git/logs',
  ': > .git/logs/refs/stash',
  'rm .git/logs/HEAD',
  'cd .git && rm -rf logs',
  'rm -rf .git/l*',
  'truncate -s 0 .git/logs/HEAD',
  // The same findings again, in the forms a review of the first fix found.
  // F40
  'ls -A | xargs -n 1 sudo rm -rf',
  'ls -A | xargs -n 1 env rm -rf',
  'ls -A | xargs -n 1 sudo -u me rm -rf',
  'ls -A | xargs -n 1 env A=1 nice -n 5 rm -rf',
  "ls -A | xargs -d ';' -n 1 rm -rf",
  'ls | xargs wc -l; ls -A | xargs -n 1 rm -rf',
  // F178
  'if ! cd build; then rm -rf *; fi',
  '! cd build && rm -rf *',
  'cd build & rm -rf *',
  'cd build && make & rm -rf *',
  'cd build || true; rm -rf *',
  'cd build 2>/dev/null || :\nrm -rf *',
  // F179
  'for d in *; do rm -rf "${d:?}"; done',
  'for d in */; do rm -rf "${d%/}"; done',
  'while read f; do rm -rf "$f"; done < <(ls -A)',
  'while IFS= read -r f; do rm -rf "$f"; done <<< "$(ls -A)"',
  "while IFS= read -r -d '' f; do rm -rf \"$f\"; done < <(find . -print0)",
  'foreach ($d in Get-ChildItem) { Remove-Item -LiteralPath "$($d.FullName)" -Recurse }',
  'for d in *; do echo "$d"; rm -rf "$d"; done; for d in dist; do ls "$d"; done',
  'for d in *; do for x in a; do echo done; done; rm -rf "$d"; done; d=1',
  'for d in *; do for x in a; do :; done; d="./$d"; rm -rf "$d"; done',
  'f() { rm -rf "$d"; }; for d in *; do f; done',
  'for d in */; do [ -d "$d" ] && rm -rf "$d"; done',
  'for d in */; do [ -f "$d/x" ] && echo has; rm -rf "$d"; done',
  'for d in */; do [ -d "$d/.git" ] && rm -rf "$d"; done',
  'for d in */; do if [ -f "$d/x" ]; then echo; else rm -rf "$d"; fi; done',
  'for d in ~/*; do [ -f "$d/.stale" ] && rm -rf "$d"; done',
  'for d in */; do [ -f "$e/.stale" ] && rm -rf "$d"; done',
  // F186
  "sqlcmd <<'SQL'\nDELETE FROM users\nGO 1\nSELECT * FROM a WHERE id = 1\nGO\nSQL",
  'sqlcmd -Q "DELETE FROM b\nGO 5\nSELECT * FROM a WHERE id=1"',
  'sqlcmd -Q "DELETE FROM b SELECT * FROM a WHERE id=1"',
  'sqlcmd -Q "UPDATE b SET x = 1 SELECT * FROM a WHERE id=1"',
  // F187
  "psql <<'SQL'\nSELECT $$/*$$;\nDROP TABLE users;\nSELECT $$*/$$;\nSQL",
  "psql <<'SQL'\nSELECT $q$/*$q$;\nTRUNCATE users;\nSELECT $q$*/$q$;\nSQL",
  "psql <<'SQL'\nDO $$ BEGIN PERFORM '/*'; DROP TABLE users; PERFORM '*/'; END $$;\nSQL",
  `mysql -e "SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '/*\\'; DROP TABLE users; SELECT '*/'"`,
  `psql -c "SELECT '/*\\'; DROP TABLE users; SELECT '*/'"`,
  `psql -c "SELECT E'\\'/*'; DROP TABLE users; SELECT '*/'"`,
  // F190
  "node - <<'JS'\nfs.rmSync('/home/me', {\n  // :)\n  recursive: true,\n})\nJS",
  "node - <<'JS'\nfs.rmSync('/home/me', {\n  /* ) */ note: ')',\n  recursive: true,\n})\nJS",
  "python3 - <<'PY'\nshutil.rmtree(  # the lot :)\n    '/home/me',\n)\nPY",
  // F59
  'python3 - <<\'PY\'\nimport subprocess\ndoc = """\nrm -rf ~\n"""\nopen("x.sh", "w").write(doc)\nsubprocess.run(["sh", "x.sh"])\nPY',
  'python3 - <<\'PY\'\nimport subprocess\ndoc = """\nrm -rf ~\n"""\nopen("a.md", "w").write(doc)\nsubprocess.run(doc, shell=True)\nPY',
  "node - <<'JS'\nconst { execSync } = require('child_process')\nconst text = `\ngit reset --hard HEAD~1\n`\nexecSync(text)\nJS",
  'ls -A | xargs -n 1 echo; ls -A | xargs -n 1 rm -rf',
  'ls -A | xargs -n 1 2>&1 rm -rf',
  'ls -A | xargs \\\n  -n 1 \\\n  rm -rf',
  "# don't\nls -A | xargs -d ';' -n 1 rm -rf\n# it's",
  'for d in *; do\n  # done here\n  echo "$d"; rm -rf "$d"\ndone\nfor d in a; do ls; done',
  'for d in *; do echo x; done; for d in *; do rm -rf "$d"; done',
  'for d in dist; do ls; done; for d in *; do rm -rf "$d"; done',
  'for f in *; do echo "$f"; done; for f in * .*; do rm -rf "${f:?}"; done',
  'ls | while read f; do echo "$f"; done; ls -A | while read f; do rm -rf "$f"; done',
  'for d in *; do { echo; }; rm -rf "$d"; done; for d in x; do :; done',
  'foreach ($d in Get-ChildItem) { if ($d) { 1 }; Remove-Item -Recurse $d }',
  'cd build && ls || true; cd /home/me/code/app; rm -rf *',
  'cd build & cd /tmp/y & rm -rf *',
  'if ! cd build\nthen\n  rm -rf *\nfi',
  `mysql -e "SELECT 'a\\\\'; DROP TABLE users; SELECT 'b'"`,
  `mysql -e "UPDATE t SET name = 'O\\'Brien'"`,
  `mysql -e "UPDATE t SET name = 'O\\'Brien WHERE id = 1'"`,
  `psql -c "UPDATE t SET name = E'O\\'Brien WHERE id = 1'"`,
  `psql -c "UPDATE t SET dir = 'C:\\tmp\\'"`,
  "psql <<'SQL'\nUPDATE t SET name = $$x WHERE id = 1$$;\nSQL",
  "psql <<'SQL'\nDO $a$ BEGIN EXECUTE $b$DROP TABLE users$b$; END $a$;\nSQL",
  `echo "UPDATE t SET name = 'O\\'Brien';" | mysql app`,
  `docker exec mysql psql -c "SELECT '/*\\'; DROP TABLE users; SELECT '*/'"`,
  'python3 - <<\'PY\'\nimport os\ndoc = """\ngit reset --hard\n"""\nopen("a.md", "w").write(doc)\nos.system(doc)\nPY',
  'python3 - <<\'PY\'\nimport subprocess\nopen("a.md", "w").write("x")\nopen("run", "w").write("""\ngit reset --hard\n""")\nsubprocess.run(["sh", "run"])\nPY',
]

const ALLOWED: string[] = [
  "find . -name '*.tmp' -delete",
  "find . -type f -name '*.tmp' -print -delete",
  "find . -name '*.pyc' -delete -o -name '*.tmp' -delete",
  "find . -name '*.log' -print | xargs rm -f",
  'find . -xtype l -delete',
  'find . -xtype l -print -delete',
  'rm -rf /home/me/code/app/build',
  'rm -rf ~/code/app/node_modules',
  'rm -rf /home/me/code/other',
  'rm -rf /home/me/code/app-old',
  'cd /home/me/code/app && rm -rf build dist',
  'cd /home/me/code/app && npm run build',
  'cd /home/me/code/app/build && rm -rf *',
  'cd /home/me/code/app && cd build && rm -rf *',
  'find /home/me/code/app -name "*.pyc" -delete',
  'rsync -a --delete dist/ /home/me/code/site/',
  'rsync -a /home/me/code/app/ /mnt/backup/app/',
  'ls *.log | xargs -n 1 rm',
  "ls build/* | xargs -d '\\n' rm -rf",
  'ls | xargs -r git rm --cached',
  'ls | xargs -n 1 echo',
  'docker volume ls -q | xargs -n 1 docker volume rm',
  'echo "\nSELECT 1;\n" | psql',
  'echo "\nDELETE FROM t\nWHERE id = 3;\n" | psql',
  'git commit -m "schema\n\nLegacy; tables" && echo "SELECT 1" | psql',
  "cat > notes.md <<'EOF'\nDon't\nEOF\necho 'DELETE FROM t WHERE id = 1' | psql",
  `psql "postgresql://u@h/db?sslmode=require&channel_binding=require" <<'EOF'\nSELECT 1;\nEOF`,
  'psql "postgresql://h/db?a=1&b=2" -c "SELECT 1"',
  "cat > up.sql <<'EOF'\nCREATE TABLE a (id int);\nEOF\ncat > down.sql <<'EOF'\nDROP TABLE a;\nEOF\npsql -f up.sql",
  'echo "DROP TABLE a" > down.sql; psql -f up.sql',
  'psql -f <(echo "SELECT 1")',
  'pg_dump app > dump.sql && psql new < dump.sql',
  'diff <(echo "DROP TABLE a") a.sql; psql -c "SELECT 1"',
  'git push origin :',
  'git push origin :feature',
  'git push origin feature:feature',
  'python3 - <<\'EOF\'\nimport subprocess\nsubprocess.run("""\nnpm ci\nnpm test\n""", shell=True)\nEOF',
  'python3 - <<\'EOF\'\nopen("README.md", "w").write("""\nNever run:\ngit reset --hard\nrm -rf ~\n""")\nEOF',
  'cd build && rm -rf *',
  'cd build; rm -rf *',
  'cd build || exit 1; rm -rf *',
  'cd build || exit 1\nrm -rf *',
  'cd build || { echo missing; exit 1; }\nrm -rf *',
  '(cd build && rm -rf *)',
  '(cd build && rm -rf *) && rm -rf dist',
  '(cd build && rm -rf *); find . -name x',
  '(cd frontend && npm run build) && rm -rf dist',
  'pushd build && rm -rf * && popd',
  'Push-Location build; Remove-Item -Recurse -Force *; Pop-Location',
  'cd "my app (old)" && rm -rf *',
  'mkdir -p build && cd build && rm -rf * && cmake ..',
  'for d in build dist; do rm -rf "$d"; done',
  'for d in packages/*; do rm -rf "$d/dist"; done',
  'for d in */; do rm -rf "$d/node_modules"; done',
  'for d in */; do echo "$d"; done; rm -rf build',
  'for f in *.log; do rm -rf "$f"; done',
  'for d in $(find . -name node_modules); do rm -rf "$d"; done',
  'ls -d build/* | while read d; do rm -rf "$d"; done',
  'ls | while read f; do echo "$f"; done',
  'cd build && for d in *; do rm -rf "$d"; done',
  'foreach ($d in Get-ChildItem .\\build) { Remove-Item $d -Recurse -Force }',
  'foreach ($f in Get-ChildItem) { $f.Name }',
  'git push --dry-run origin main',
  'git restore --staged .',
  'git gc --auto',
  'git clean --dry-run',
  'git worktree remove ../wt',
  'git push -o ci.skip origin main',
  'git push -fo ci.skip origin feature',
  'git push --force --recurse-submodules check origin feature',
  'git push --recurse-submodules=on-demand origin main',
  "GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy -o IdentitiesOnly=yes' git fetch origin",
  'GIT_EDITOR=true git rebase --continue',
  "GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash HEAD~3",
  'GIT_SEQUENCE_EDITOR="sed -i s/pick/squash/" git rebase -i HEAD~2',
  'bash -c "GIT_EDITOR=\\"code --wait\\" git commit"',
  'GIT_PAGER=cat git log -3',
  'PAGER= git diff',
  '$env:GIT_EDITOR = "code --wait"; git commit',
  'git config submodule.lib.update rebase',
  'git config remote.origin.uploadpack /usr/local/bin/git-upload-pack',
  'git fetch --upload-pack=/usr/local/bin/git-upload-pack origin',
  'git clone -u /opt/git/bin/git-upload-pack host:app',
  "git grep -O 'rm -rf ~'",
  'git grep -Oless TODO',
  'git difftool -x diff HEAD',
  'rm -rfv build',
  'rm -rfP build',
  'Remove-Item -Force -Path /home/me/x.txt',
  'Remove-Item -Force ~/x.txt',
  `psql -c "UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'free') WHERE id = 7"`,
  'psql -c "DELETE FROM users WHERE id IN (SELECT user_id FROM banned WHERE at > now())"',
  'psql -c "DELETE FROM users WHERE (id = 1)"',
  `psql -c "UPDATE t SET face = ':(' WHERE id = 1"`,
  "psql <<'EOF'\nUPDATE t SET face = ':(' WHERE id = 1;\nEOF",
  `echo "UPDATE t SET face = '(' WHERE id = 1;" | psql`,
  "psql <<'EOF'\nUPDATE logs SET msg = 'delete x now' WHERE id = 1;\nEOF",
  'psql -c "WITH d AS (DELETE FROM a WHERE id < 5 RETURNING *) INSERT INTO b SELECT * FROM d"',
  'psql -c "WITH x AS (UPDATE a SET b = 1 WHERE c = 2 RETURNING id) DELETE FROM d WHERE id IN (SELECT id FROM x)"',
  "sqlcmd <<'EOF'\nDELETE FROM Sessions WHERE Id = 1\nGO\nDELETE FROM Users WHERE Id = 2\nGO\nEOF",
  'mysql -e "INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2"',
  'psql -c "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET a = 2"',
  'psql -c "/* DROP TABLE users */ SELECT 1"',
  `psql -c "SELECT 'it''s'; SELECT 'DROP TABLE x'"`,
  `mysql -e "INSERT INTO t VALUES ('it\\'s'); SELECT 1"`,
  "psql <<< $'SELECT 1;\\nSELECT 2;'",
  "psql <<'END-SQL'\nSELECT 1;\nEND-SQL\ngit commit -m 'DROP TABLE x'",
  'python3 -c "import shutil; shutil.rmtree(\\"build\\")"',
  "node - <<'EOF'\nconst home = os.homedir()\nfs.rmSync(\n  path.join(dir, 'build'),\n  { recursive: true },\n)\nEOF",
  "node - <<'EOF'\nfs.rmSync('dist', {\n  recursive: true,\n})\nEOF",
  'git reset --mixed HEAD~1',
  'git merge --abort',
  'git reset',
  "git restore 'src/**/*'",
  "git checkout -- '*.lock'",
  "git checkout -- '**/*.snap'",
  'cat .git/logs/HEAD',
  'rm -rf logs',
  'rm -f .git/gc.log',
  'cd .git && cat logs/HEAD',
  // Ordinary commands the first fix denied: an escaped quote before the WHERE, a harmless xargs or loop beside one that deletes, a loop
  // that deletes what a test finds, and a document written by code that also runs a program.
  // SQL by client
  `mysql app -e "UPDATE t SET name = 'O\\'Brien' WHERE id = 1"`,
  `mysql app -e "UPDATE posts SET title = 'Don\\'t panic', body = 'x' WHERE id = 1"`,
  `mysql app -e "UPDATE posts SET title = 'Don\\'t select this' WHERE id = 1"`,
  `mysql app -e "DELETE FROM t WHERE name = 'O\\'Brien'"`,
  `echo "UPDATE t SET name = 'O\\'Brien' WHERE id = 1;" | mysql app`,
  `docker exec db mysql app -e "UPDATE t SET name = 'O\\'Brien' WHERE id = 1"`,
  "mysql app <<'SQL'\nUPDATE t SET name = 'O\\'Brien' WHERE id = 1;\nSQL",
  `psql -c "UPDATE t SET name = E'O\\'Brien' WHERE id = 1"`,
  `psql -c "UPDATE t SET dir = 'C:\\tmp\\' WHERE id = 1"`,
  `sqlcmd -Q "UPDATE t SET dir = 'C:\\tmp\\' WHERE id = 1"`,
  "psql <<'SQL'\nUPDATE t SET name = $$O'Brien$$ WHERE id = 1;\nSQL",
  "psql <<'SQL'\nUPDATE t SET note = 'please select one' WHERE id = 1;\nSQL",
  'sqlcmd -Q "DELETE FROM b WHERE id = 2 SELECT * FROM a"',
  "sqlcmd <<'SQL'\nDELETE FROM a WHERE id = 1\nGO 5\nSELECT 1\nGO\nSQL",
  // xargs
  'ls | xargs wc -l; ls dist/* | xargs -n 1 rm -rf',
  'ls | xargs -n 1 echo; find dist -type f | xargs -n 1 rm',
  'ls -A | xargs du -sh; ls -d old | xargs rm -rf',
  'ls | xargs -n 5 echo && ls *.log | xargs rm',
  'ls | xargs -n 1 sudo chown me',
  'ls | xargs -n 1 env git rm --cached',
  // loops
  'for d in *; do echo "$d"; done; for d in dist build; do rm -rf "$d"; done',
  'for d in dist build; do rm -rf "$d"; done; for d in *; do echo "$d"; done',
  'ls | while read f; do echo "$f"; done; for f in dist build; do rm -rf "$f"; done',
  'for f in *; do wc -l "$f"; done; f=build; rm -rf "$f"',
  'for f in *\ndo\n  wc -l "$f"\ndone\nfor f in dist build\ndo\n  rm -rf "$f"\ndone',
  'foreach ($d in Get-ChildItem) { $d.Name }; foreach ($d in "dist","build") { Remove-Item -Recurse $d }',
  'for d in */; do if [ -f "$d/.stale" ]; then rm -rf "$d"; fi; done',
  'for d in */; do [ -f "$d/.stale" ] && rm -rf "$d"; done',
  'for d in */; do [[ -f "${d}.stale" ]] || continue; echo "$d"; rm -rf "$d"; done',
  'while read f; do rm -rf "$f"; done < <(find . -name node_modules)',
  'while read f; do echo "$f"; done < <(ls -A); rm -rf build',
  // cd
  'if ! cd build; then echo no; exit 1; fi\nrm -rf *',
  '! cd build || rm -rf dist',
  'cd build && curl "http://localhost/x?a=1&b=2" && rm -rf *',
  'cd build && make >/dev/null 2>&1 && rm -rf *',
  'cd build && make &>/dev/null && rm -rf *',
  'cd build\nnpm start &\nsleep 1\nrm -rf *',
  'cd build && make clean || true; rm -rf *',
  'cd build; & ./clean.ps1; Remove-Item -Recurse -Force *',
  // documents
  'python3 - <<\'PY\'\nimport subprocess\ndoc = """\n# Undo\nNever run these:\ngit reset --hard\n"""\nopen("docs/undo.md", "w").write(doc)\nsubprocess.run(["git", "status"])\nPY',
  'python3 - <<\'PY\'\nimport subprocess\ntext = """\ngit reset --hard\n"""\nwith open("docs/undo.md", "w") as f:\n    f.write(text)\nsubprocess.run(["git", "status"], text=True)\nPY',
  'python3 - <<\'PY\'\nimport subprocess\nfrom pathlib import Path\nPath("a.md").write_text("""\ngit reset --hard\n""")\nsubprocess.run(["git", "status"])\nPY',
  "node - <<'JS'\nconst { execSync } = require('child_process')\nconst text = `\nTo undo a commit:\ngit reset --hard HEAD~1\n`\nrequire('fs').writeFileSync('docs/undo.md', text)\nexecSync('git add docs/undo.md')\nJS",
  "node - <<'JS'\nfs.rmSync('dist', {\n  // :)\n  recursive: true,\n})\nJS",
  'for d in */; do\n  if [ -f "$d/.stale" ]; then\n    echo "$d"\n    rm -rf "$d"\n  fi\ndone',
  "psql <<'SQL'\nCREATE FUNCTION f() RETURNS trigger AS $$\nBEGIN\n  UPDATE a SET b = 'it''s' WHERE id = NEW.id;\n  RETURN NEW;\nEND $$ LANGUAGE plpgsql;\nSQL",
  'psql -c "WITH x AS (SELECT 1) UPDATE a SET b = 1 WHERE id IN (SELECT 1 FROM x)"',
  'psql -c "UPDATE a SET (b, c) = (SELECT 1, 2) WHERE id = 1"',
  'psql -c "UPDATE a SET b = s.b FROM (SELECT * FROM c) s WHERE a.id = s.id"',
  'mysql -e "UPDATE a JOIN (SELECT id FROM b) s ON a.id = s.id SET a.x = 1 WHERE a.y = 2"',
  'cd build && (npm start &) && rm -rf *',
  'cd build || { echo "no build"; true; }; ls',
  'if [ -d build ]; then cd build; rm -rf *; fi',
]

// F214: a client's shell escape inside another's read the line 16 times per level.
const nested = (levels: number): string => (levels === 0 ? 'ls' : `mysql -ecccccc";system ${nested(levels - 1).replace(/["\\]/g, '\\$&')}"`)

DENIED.push(nested(4).replace(/ls(?=\W*$)/, 'rm -rf ~'))
ALLOWED.push(nested(6))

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

// The same on Windows, where a path may be written with either slash, any case, or as Git Bash's /c.
for (const [command, isAllowed] of [
  ['Remove-Item -Recurse -Force C:\\repos\\app', false],
  ['cd C:\\repos\\app; Remove-Item -Recurse -Force *', false],
  ['rm -rf /c/repos/app', false],
  ['rm -rf c:/Repos/App/*', false],
  ['Remove-Item -Recurse -Force C:\\repos\\app\\build', true],
  ['cd C:\\repos\\app\\build; Remove-Item -Recurse -Force *', true],
  ['Remove-Item -Recurse -Force C:\\repos\\app2', true],
] as const) {
  test(`in C:\\repos\\app ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    let hasRun = false

    on('tool.call', { tool: ['PowerShell'] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.tool.call({ tool: 'PowerShell', command })

    expect(hasRun).toBe(isAllowed)
  })
}

test("run_in_terminal's cwd that is the project is no move", async ($, on) => {
  on('session.cwd', () => ({ value: '/home/me/code/app' }))
  let hasRun = false

  on('tool.call', { tool: ['mcp__terminal__run_in_terminal'] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  await $.tool.call({ tool: 'mcp__terminal__run_in_terminal', command: 'rm -rf *', cwd: '/home/me/code/app' } as never)

  expect(hasRun).toBe(false)
})
