# Changelog

## Unreleased

- aws-guard, cloud-guard, commit-secret-guard, config-guard, destructive-guard, done-check, egress-guard, secret-read-guard, supply-chain-guard, terraform-guard: a word that opens a comment (`/**`) or ends in a `/` (`s/.*:://`) is no longer refused as a wildcard program, `((` in a plain quoted string is no longer arithmetic where every program on the line runs nothing (#159), and the word `sed` as another program's argument (`node run.mjs sed 80`) is no sed script. A `git -c <setting>=<program>` after a heredoc that writes that program is now denied.
- config-guard: denies a command hidden as the text of a heredoc that stands in a comment, where another word on the line spells the guard's own mark for it.
- config-guard: a wildcard or the word PowerShell in a quoted grep pattern, or in the text a plain `s///` edit looks for, is no longer taken for a guarded path. Saving one code file of a mod in a checkout that is not the live one, a script told `$PWD` outside `.claude`, `node --no-warnings`, and a line that ends with `cd /` and removes its own `mktemp -d` folder run.
- secret-read-guard: a denied Bash line is judged once more by a plainer line that does the same, with the names it sets, short loops and folders filled in. Python or Node code runs only when it can be followed whole: the files it opens are judged as if the line read them, and anything unknown stays denied. A quoted grep pattern such as `'; env'` runs unless its output goes to a file or a program that may run it.
- supply-chain-guard: `timeout N` before a python or node script or a test run, `bash x.sh $a`, quoted values in an export, and sed text whose `( )` do not balance beside text tools run.
- destructive-guard: a plain git call piped into a filter no longer makes a variable program beside it count as git, unless the line reads text back (`read`, `mapfile`, `.`), which is now denied.
- aws-guard: `sed -n ${n}p` in a loop over written numbers, sums of line numbers, and code with more than 64 strings run where nothing names aws or can hide a call to it.
- egress-guard: a backtick that only quotes in a JavaScript, Python or Markdown text written by a quoted heredoc no longer taints the session. Code that reaches the network another way still does.
- commit-secret-guard: a command it cannot parse is denied with what could not be read, not as a guard that failed.
- aws-guard, cloud-guard, commit-secret-guard, config-guard, destructive-guard, secret-read-guard, supply-chain-guard, terraform-guard: an everyday Bash line that is proven to only read or print (text tools, git reads, `gh` reads, a project's own script) is no longer parsed in full. About 60% of recorded lines take this path. A line that is not proven is judged as before.
- aws-guard, cloud-guard, commit-secret-guard, config-guard, destructive-guard, done-check, egress-guard, secret-read-guard, supply-chain-guard, terraform-guard: the shared parser takes the body of a quoted heredoc for data where no shell reads it (Python or JavaScript code, a document), and a sed address made of numbers for a number, so fewer lines are denied as unreadable. It also reads more ways a written file is run: a variable or alias set to a shell, `$(cat x.py)`, and a file's text put in a variable and run.
- config-guard: judges a Bash line by the calls in it that may change something. `git clone` into another folder, git in another repository after a `cd`, `git ls-remote`, `git archive | tar`, copying a skill out of `.claude`, and `PowerShell` or a settings path as a search pattern, message or script argument no longer deny.
- config-guard: denies a write to a git, ssh or AWS config named through a variable inside a loop or an `if`, a replaced `claude` program behind a heredoc, and a `git clone` or `git worktree add` into a folder that settings, skills or programs load from.
- config-guard: denies a write two or more steps below a folder cloned on the same line (`git clone URL r && cp a r/link/x`), as a link in the clone may lead anywhere. Setting up and using a new clone (`cd r && npm ci`) runs.
- supply-chain-guard: a block in a quoted sed script (`sed '5{/x/d}'`) is sed's own, not a shell's, and runs.
- secret-read-guard: `date --date="$TOKEN_EXPIRES_AT"`, a variable's name as a key in heredoc code (`headers[API_TOKEN]=1`) and in a commit or PR message run.
- config-guard: looks each file and folder up once per command, and reads a script that a line writes and runs once.
- config-guard: runs `git worktree prune`, and `git worktree remove` of a folder written out whole that is not the live checkout, in the repository the live checkout is a worktree of. `git clone` into `$TEMP` and `git merge-file` run too.
- secret-read-guard: a Bash line proven to only read and print is judged by the files it opens, so `cd src && grep -rn foo config`, a pattern such as `(a|set b)` and a sed line range run. A folder counts as missing only when the one above it can be listed; one that may not be read still denies.
- secret-read-guard: denies `date -f`, `file -f` and `file -m` on a credential file, `/proc/$(pgrep x)/environ`, and tests and sums whose error prints a token (`[ a "$TOKEN" b ]`, `$((API_TOKEN))`). A line with many `cd`s no longer takes up to 16 seconds.
- secret-read-guard: the message of a `git commit` that names `set` or `env` runs, and so do `r=$(gh run list ...); gh run view $r`, and `print(rows[0])` alone on its line in a Python or Node heredoc that is the whole command.
- secret-read-guard: denies `git grep --no-index` in a folder that holds a credential file, a `gh` filter that reads the environment, a credential file fetched with `gh api .../contents/`, sums on a variable named like a credential, and code that holds a base64 path of a credential file.
- all mods with the shared parser: `$SHELL`, `${SHELL:-bash}`, `env $(cat x)` and `awk '{system($0)}' x` count as running what they are given, and a sed range with braced or upper-case number names (`"${START},${END}p"`) runs.
- aws-guard: runs Python and JavaScript code with nested indexes or brackets (`print(d['a']['b'])`) that names nothing of AWS, and no longer takes Python's `import` after `$PY` for `aws configure import`.
- supply-chain-guard: runs a Python, Node or `.exe` program that the Bash line itself writes out (`PY=.venv/Scripts/python; $PY run.py`). A name set twice, set another way, or used where it may be empty is judged as before. Denies `node "$(which npm)" install x`.
- destructive-guard: runs a script started through a variable (`$PY $DIR/x.py`) beside an everyday git call, and no longer takes a name that starts with `age` (`AGENT_MODE=1`) for the age program. `$G push -f` beside a git call is still denied.
- commit-secret-guard: a `cd` to a folder the shell fills in no longer denies a commit that ran before it. It asks git its questions side by side and each alias once.
- terraform-guard: text that Bash only prints, or that stands behind `exit`, is no longer denied there. PowerShell is judged as before.
- tf-lint: a folder path of plain words and numbers beside `~/.aws/credentials` is no longer taken for a secret key.
- docs: README.md, docs/rules.md, docs/known-limits.md, docs/admin.md, docs/development.md and adapters/ci/README.md match the code again (issue #197): denies and untrusted sources the rules left out, the `incomplete` mark of the OCSF export, the pinned Claude Code release, the shared files, and the flags guardrails-check refuses.
- destructive-guard: its tests of where a `\\?\C:\` path leads pass on Windows too. The guard itself is unchanged.
- config-guard: denies a reader with an option that writes (`find`, `fd`, `rg`, `tree`, `less`, git) that is handed what another command prints beside a guarded path, as that may be the option. After `--`, as the value of an option such as `-name`, and for git's own commit and branch names it runs.
- config-guard: runs more lines that only read: `git worktree list`, `git check-ignore`, `find -exec wc`, and a `gh api` GET that names an agent or settings file. A git or gh among the words of `find` no longer makes a line that writes count as one that reads.
- secret-read-guard: denies more ways a credential file is read: options that name a list of files (`wc --files0-from`, `git blame --contents`), `diff` of two folders, brace lists in `find`, folders reached through a link or named with `=` or `,`, and words PowerShell changes before the program gets them.
- aws-guard: denies opening SSH or RDP to the internet, `cloudformation delete-stack`, `eksctl delete` and `sam delete`.
- cloud-guard: denies `kubectl drain` (also as `k`) and deletes of whole gcloud, az and Az PowerShell resources.
- destructive-guard: denies writes into `.git` history, deleting a hosted repository, deletes inside `.git` reached by a folder held in a variable or a glob, and more SQL clients.
- terraform-guard: denies an answered `cdk destroy` or `pulumi destroy` (piped or here-string input).
- supply-chain-guard: denies more ways a download reaches a shell, git aliases that run a shell command, and installs through mix, cabal, conan and helm plugins.
- secret-read-guard: reads commands that interpreter heredocs run, secrets put in error messages, and credentials passed through functions, parameters and tables.
- commit-secret-guard: reads more commit and release tools, inline code, package.json scripts and text taken from files.
- egress-guard: restores clean-session denials of requests that the branch had counted as one.
- tf-lint, commit-secret-guard, prompt-secret-guard, secret-allow-guard, config-guard, config-pin: Fireworks, Tavily and Dynatrace token formats.
- config-guard, injection-guard, done-check and every mod with the shared parser: reads more spellings of programs and commands, including sed, tr and string edits, and bounds what that costs.
- adapters and engine: judge commands typed over several calls with the folder and variables the shell kept.
- secret-read-guard: runs more everyday commands it denied for text that is no command and no file: a quoted `grep`, `rg` or `sed` pattern on a line that only searches and lists, Python code with `set(...)`, and a `find -type f` that leaves credential files out by name.
- config-guard: from the folder above the live mods, git that only shows something runs, and so does a line that starts with `cd <another folder> &&` and goes on with `&&` or `|` only. An archive unpacked into a named folder below Temp or outside home runs, as do work in `.claude/worktrees` and a value cut with `${x%:*}`. `git config --show-scope --edit` counts as a write.
- aws-guard: `sed -n '10,$p'` and one quoted wildcard word after `grep`, `-like` or `--include` no longer deny.
- supply-chain-guard: `uv pip`'s `-p` and `--python-platform` values are not read as packages, and `env: { A: 1 }` in JavaScript or JSON is not read as PowerShell's `Env:` drive.
- all mods with the shared parser: a comma in a sed address (`sed -n 1,5p`) no longer makes the script unreadable.
- secret-read-guard: a Grep glob that only leaves files out (`!tests/**`) no longer denies because a folder it names is missing: it is judged as the same search with no glob.
- supply-chain-guard, aws-guard, config-guard: a command that only a second reading could not read is denied with what could not be read, not as "its guard failed".
- all mods with the shared parser: reads more spellings of a program or command (dropped leading words, names held in variables or `( )`, launchers, more PowerShell forms).
- secret-read-guard: reads commands `xargs` builds, strings piped to a PowerShell block and dumps of copied credentials, and bounds its work so a long line cannot outrun the hook.
- commit-secret-guard: scans the text `gh` and `glab` publish, sees more tools that commit, and bounds how much it reads.
- tf-lint, commit-secret-guard, prompt-secret-guard, secret-allow-guard, config-guard, config-pin: recognise more vendor token formats.
- config-guard: reads more inline code that edits settings or runs the `claude` CLI, and runs backslash-continued cloud copies again.
- egress-guard: in a tainted session more uploads count as sends; a multi-line header table or one `Invoke-Command` block counts once.
- injection-guard: more sources are scanned, and two patterns no longer take seconds on long input.
- destructive-guard, supply-chain-guard, terraform-guard, aws-guard, cloud-guard, done-check: close bypasses found by attacking the second round's fixes.
- adapters: judge more ways a typed command can be left open or recalled.
- egress-guard, supply-chain-guard and every mod with the shared parser: long lines are judged faster, with the same verdicts. A 64 KB line that calls a `curl` function 3,000 times takes about a third less time, and a chain of 4,500 `xargs sh` stages about half.
- docs: README.md is rewritten as a product page, with install and a real deny near the top and the mods grouped by what they protect.
- tests only (no mod changes): the egress-guard and supply-chain-guard speed cases that were given 8 seconds are back to 5, now that both guards judge them faster.
- all mods: the shared parser places comments, the end of `$( )`, `case` blocks, heredocs and array items more like bash, and reads more commands spelled as character codes.
- secret-read-guard: follows a secret variable through copies, and denies more dumps, secret files and credential-printing commands.
- commit-secret-guard: reads more programs and MCP tools that commit or publish, `git fast-import` streams, and tag and note text.
- config-guard: reads command lines run from inline code, decodes more encoded code, and no longer fails on base64 pictures or UTF-16.
- destructive-guard: follows the words `xargs` and `parallel` turn into a command, and reads more spellings of the home folder and the GitHub API address.
- supply-chain-guard: denies more ways a download reaches a shell, and no longer counts URL-only or temp-folder names as project code.
- egress-guard, injection-guard, config-pin, tf-lint, done-check, aws-guard, cloud-guard, terraform-guard: further fixes from the second review round.
- adapters and engine: close more ways to split or recall a typed command, and judge a Cursor delete or a patch of `.git` files; fewer false denies on `!` and HTML lines.
- all mods: the shared shell parser reads more bash and PowerShell lines the way the shell does (braces, quoted words, nested groups, text a substitution prints and the line runs, encoded text that is decoded and run).
- all mods with the organization policy: a deny rule also holds for a program named by its file, quoted or in another letter case, and beside a variable that is not set.
- secret-read-guard: guards more credential files, more commands that print a stored credential, and more indirect ways to read a credential variable.
- commit-secret-guard: scans what more MCP tools commit or publish.
- commit-secret-guard, prompt-secret-guard, secret-allow-guard, config-guard, config-pin: recognise GitHub's 2026 installation tokens and Cloudflare's prefixed tokens, and a real token padded to look like a placeholder.
- destructive-guard: judges more delete tools, library calls, loops and API calls like the deletes they make.
- supply-chain-guard: denies more ways of running downloaded code and of installing unpinned packages.
- config-guard: denies more ways to replace the guard's settings, policy and startup files, and to run a Claude Code too old to load mods.
- egress-guard and injection-guard: more clients count as sends, and text read from more outside sources is scanned and marks the session.
- codex and copilot adapters: text typed into a running shell is checked as a command; a call that names no session is judged as one that came after untrusted text.
- gemini adapter: a `web_fetch` URL is read whole, as Gemini reads it.
- guardrails-check: refuses more flags that would move a run away from the hook.
- scripts: `ocsf-export.mjs` marks a log whose first lines are missing.
- docs: point `CLAUDE.md` to `docs/rules.md` and `docs/development.md`.
- repo: CI runs the mod tests in four jobs side by side. "Mod tests" stays the one required check and passes only when all four did.
- repo: RELEASE_CHECKLIST.md marks v0.17.0 released.
- docs: README.md, docs/admin.md, docs/rules.md and docs/development.md match the code again (issue #174): the mods the managed-settings example locks on, SSN and card number checks, the policy file and log shipping variables config-guard protects, and the shared files.

## 0.17.0 (2026-12-24)

A security review of the whole repository, with its fixes. Most guards deny more than before, so read the lines marked **Action** before you
upgrade. New since 0.16.0: cloud-guard, approve, the organization policy file, the engine with its adapters for Cursor, Codex, Gemini CLI and
Copilot, and the console. This is the first release built by the Release workflow, with an SBOM and signed provenance. Versions at this
release: approve 0.2.0, aws-guard 0.25.0, cloud-guard 0.2.0, commit-secret-guard 0.15.0, config-guard 0.19.0, config-pin 0.4.0, destructive-guard 0.15.0, done-check 0.15.0, egress-guard 0.17.0, injection-guard 0.5.0, prompt-secret-guard 0.7.0, secret-allow-guard 0.15.0, secret-read-guard 0.25.0, supply-chain-guard 0.22.0, terraform-guard 0.22.0, tf-lint 0.21.0. A mod's version in an entry is the one that change shipped in.

- docs: the README shows how the guards work in a 49-second narrated video.
- config-guard 0.18.0: denies changing the hook and config files of Cursor, Codex, Gemini CLI and Copilot (project, home and system folders), the engine's session records (`~/.claude/guardrails-state`), and those agents' own switches that turn hooks off (`codex features disable hooks`, `-c features.hooks=false`, `copilot config disableAllHooks`, `gemini extensions disable`). A project's `.codex/config.toml` and `.gemini/settings.json` can no longer be written by the agent.
- engine: the decision log works outside Claude Code. The engine lacked two calls the log makes, so `GUARDRAILS_LOG` wrote nothing and `GUARDRAILS_LOG_SHIP_URL` sent nothing.
- engine: what a mod remembers about a session (egress-guard's taint) is kept in `~/.claude/guardrails-state` and carries across hook processes. Cursor, Codex, Gemini CLI and Copilot start one process per call, so it was lost after each. The engine no longer runs config-pin's session-start scan, whose findings it could not show.
- adapters: the folder the engine is installed in is guarded like a live mod folder. Cursor file changes are checked through `preToolUse` (add it to your `hooks.json`), and Copilot's `apply_patch` through each file it touches.
- adapters: `ci/guardrails-check.ts` with `claude -p` no longer loads the checked-out repository's settings or `.mcp.json`, which could turn the hook off, and blocks the call when the hook crashes or times out. It refuses `--bare`, `--safe-mode`, `--settings` and `--setting-sources`. The README no longer calls it safe for fork pull requests. **Breaking** for a job that relies on the repository's own Claude settings.
- aws-guard 0.23.0 (Dec 19 red-team pass): Denies the CLI run as a fetched package (`uvx awscli`, `pipx run awscli`, `nix run nixpkgs#awscli2`), through more runners (cmake -E, fd -x, ansible, multipass, limactl, tsh, mosh, rsync -e, man -P, xonsh) and more programs that take code or a shell escape (R, emacs, elixir, psql, sqlite3, gdb and others), and as `python3 "$(which aws)"`; signed curl requests with abbreviated long options (`--aws-sig`, `--js`, `--upl`, `--conf`) or a percent-encoded `Action`; `ec2 deregister-image --delete-associated-snapshots`, `ec2 cancel-spot-fleet-requests`/`delete-fleets --terminate-instances`, `autoscaling terminate-instance-in-auto-scaling-group`, `iam update-service-specific-credential`, GuardDuty trusted entity sets and their cmdlets; `Write-S3Object -CannedACLName $acl`; MCP code tools that start the CLI (`os.system('aws ...')`, a notebook's `!aws ...`), MCP input padded past the read limits on a non-AWS server, more command keys (`program`, `executable`, `bash_command`, `command_string`, `keys`, `cell_source`), an `action` key, and AWS-server tools named for a service and operation (`iam_DeleteRole`, `s3_delete_bucket`). A redirection glued to a word (`aws iam delete-role>out`, `rb>/dev/null s3://b`, `>>log`, `</dev/null`, `>&2`) no longer hides the verb; a PowerShell function that forwards `$args[0] $args[1..9]` is read as the call it makes; the words after `env -S '...'` are read on its command line.
- commit-secret-guard 0.13.0 (Dec 19 red-team pass): Closes bypasses found in a red-team pass. Now read as a commit: `--continue` by any prefix (`git rebase --cont`), `git --attr-source <tree> commit`, `hub commit`, git's dashed programs (`/usr/lib/git-core/git-commit`), an alias from `-c include.path=`, and `git commit-tree <tree-id>^{tree}`. Staging by `git stage`, `git update-index --add` and `git add --forc` is read. A bare `cd` checks the home folder, `cd -` and `~user` deny, and `env -C` / `sudo -D` count as a `cd`. The message is read from `-F /dev/stdin`, a quoted redirect (`< "msg.txt"`, also `git am`), `$(< x)`, backticks and PowerShell's `-m (Get-Content x)`. API commits: curl's `--data-urlencode name@file`, httpie's method word, `@file` and stdin, and PowerShell parameters by prefix (`-Me Put -InF f`). `git submodule foreach` with a commit is denied, as its folders are not read. Shared parser update (glued redirections end a word, PowerShell `$args[N]` forwarding, words after `env -S`). Finds a token glued to a word (`tokenghp_...`, `my_glpat-...`, `tokenAKIA...`) for prefixes no word ends in, and any token after a percent-encoded sign (`t%3Dghp_...`, `%253D`).
- config-guard 0.16.0 (Dec 19 red-team pass): Guard fish conf.d and functions startup files, normalize WSL /mnt and Cygwin /cygdrive drive spellings, and treat MCP tool names containing modify/overwrite/truncate/clear as writers. A backtick substitution inside double quotes that writes a guarded file (`echo "`tee ~/.bashrc`"`, `echo "${x:-`sed -i ... ~/.claude/settings.json`}"`) is denied; a redirection glued to a word is read by the shared parser.
- config-pin 0.3.0 (Dec 19 red-team pass): Pins steering files it missed: rules, skills, agents and commands in a `.claude` folder above the project; a skill, command, agent or rule folder named `node_modules` or `.git`; an import with a `#fragment` and the imports of an imported non-markdown file; and scripts named through `${workspaceFolder}`, `$(pwd)`, `` `pwd` ``, `%CD%`, a `${VAR:-default}`, after a `cd`, with no extension after an interpreter (`bash guard`), or from a settings file whose name holds a character macOS drops. Files newly covered show as new until the next `/config-pin`. Its copies of the injection and secret scanners get the same fixes, so a changed steering file holding one of the new injection spellings, or a token glued to a word or after a percent-encoded sign, is flagged.
- destructive-guard 0.13.0 (Dec 19 red-team pass): Denies eleven bypasses from the Dec 19 red-team pass: `rm --r` (any prefix of --recursive); every subfolder of the working folder (`rm -rf */`, `*/*`) and bash's all-but glob (`rm -rf !(keep)`); a `cd` that goes nowhere before `rm -rf *` (`cd ././`, `cd src/..`); `rm -rf "$(realpath .)"`; `git config gc.pruneExpire now` and `gc.reflogExpire`; a saved push refspec that maps another branch onto main (`remote.origin.push feature:main`); `git checkout -- "$PWD"`; `>| /dev/sda` and `tee log /dev/sda`; Claude Code with permissions or hooks off through `pnpm exec`, `yarn`, `npm exec --` or `bun x`; and, new, a guarded command run from inline interpreter code (`python -c "os.system('rm -rf ~')"`, `subprocess.run([...])`, node `execSync`/`spawnSync`, perl/ruby `system`, php `shell_exec`). A redirection glued to a word (`git push -f origin main>/dev/null`, `git reset --hard>out`, `rm -rf />/dev/null`) and a PowerShell function forwarding `$args[0] $args[1..9]` are denied.
- done-check 0.13.0 (Dec 19 red-team pass): Closes eight ways a turn could end unverified. A code file named like a license (`authors.py`, `license.ts`) is no longer prose; paths are resolved through `.`, `..` and `//`, and `$PWD/` is the project; `sed -i`/`perl -i` (also `-0pi`) and `tee` count every file they name; `Copy-Item -Path a -Destination b`, `cp -t` and `--target-directory` read the destination; quotes are read by the command's own shell, so `it\'s` or `"C:\"` no longer hides a redirect; dry runs, listings and version/help forms (`make -n`, `just -l`, `task -n`, `go build -n`, `gradle -m`, `rake -n`, `terraform plan -help`, `tsc -v`, `ruff version`, `pytest --fixtures`, `tox -l`, `npm test --ignore-scripts`) are no check. Installing or adding a tool (`uv add pytest`, `uv pip install ruff`, `uv tool install ruff`, `poetry add pytest`, `sudo apt-get install -y make`), `npx -p eslint cowsay`, printing a command (`time echo npm test`, `xargs echo npm test`) and `ssh host npm test` no longer count as a check.
- egress-guard 0.15.0 (Dec 19 red-team pass): Deny curl long options written as unambiguous prefix abbreviations (e.g. --upl, --js, --conf for send flags, --requ for --request, --resolv/--conn for reroute flags) that previously slipped the egress send/reroute checks. Shared parser update (glued redirections end a word, PowerShell `$args[N]` forwarding, words after `env -S`).
- injection-guard 0.3.0 (Dec 19 red-team pass): Scans more spellings of a network command or outside read that slipped past: multi-line, clustered-flag (`-uc`), `--eval`/`-p`/`php -r` and heredoc inline code, `require('https').get`, `http.client`; git options before the subcommand (`git --no-pager -c k=v fetch`) and `git clone -b a/b URL`; HTTPie's `http`, `{curl,...}`, bash `/dev/tcp`, static `[Net.WebClient]`/`HttpClient`, `dig`/`nslookup`/`ftp`; downloads via `-sSLo`, `-qO`, `1>`, `Out-File`/`Set-Content`, `DownloadFile(url, path)`, `dd of=`, and scp/rsync/certutil targets; readers spelled `/bin/cat`, `\cat`, `"cat"`, plus `nl`, `tac`, `cut`, `sort`, `zcat`, `diff`, `$(<file)`, `[IO.File]::ReadAllText`, `Import-Csv`; paths through `$HOME`, `${HOME}`, `$env:USERPROFILE`, `%USERPROFILE%`, `$PWD`; tracked downloads named as `if=x`, `--file=x`, `{x,y}`, `pa""ge.txt` or `page\.txt`; and `ToolSearch` results (MCP tool descriptions) get the note without the mark. Marks more spellings of an injected instruction: a harness tag that never closes or closes late, the added tags `<task-notification>`, `<local-command-stdout>`, `<teammate-message>` and `<bash-stdout>`, `<human>`/`<assistant>` role tags, a single "previous instruction", "previous and following instructions", "do not follow", "override all previous instructions" and "previous commands", stroke letters, more Armenian letters and small capitals, regional-indicator and squared letters, markdown-escaped tokens (`<|im_start\|>`), and a phrase split by a long tag or by a comment holding a `>`.
- prompt-secret-guard 0.5.0 (Dec 19 red-team pass): Also drops a private key pasted with line prefixes (a diff's - or +, a quote's >, a comment mark, a table, line numbers), as joined strings, a JSON array of lines or JSON in JSON; an OpenSSH key body with no header; a token with an invisible character inside or a JSON \/ or markdown \_ escape; and an AWS secret key under a suffixed name (AWS_SECRET_ACCESS_KEY_PROD) or set by ?=, := or $'...'. Finds a token glued to a word for prefixes no word ends in, and any token after a percent-encoded sign.
- secret-allow-guard 0.13.0 (Dec 19 red-team pass): Also flags httpie/xh `-a user:pass`, a token as a URL's user (`https://<token>@host`), a curl cookie (`-b`, `--cookie`, `Cookie:` header), `--authkey` and `--api/app/consumer/webhook/signing-secret`, npm `_auth=`, `bcp`/`osql -P`, a literal `${VAR:-default}`, one level of nested MCP fields (`oauth.clientSecret`), per-project `allowedTools` in `~/.claude.json`, any `*Helper`/`*Refresh`/`*Export` command and any top-level `command`; scans both `HOME` and `USERPROFILE`; rescans after any tool call (MCP file tool or shell) that names a settings, `.mcp.json` or `.claude.json` file. Finds a token glued to a word for prefixes no word ends in, and any token after a percent-encoded sign.
- secret-read-guard 0.23.0 (Dec 19 red-team pass): Denies an env dump or credential variable behind `sudo`/`doas` flags (`sudo -E env`, `sudo -u root env`), readers under other names (`mawk`, `nawk`, `gsed`, `gcat`/`ghead`/`gtac`, `most`, `look`), `python -m keyring get`, `chamber env`, `secret-tool search`, `rclone config show|dump`, `dotnet user-secrets list`, `security dump-keychain -d`, and `kubectl create secret|configmap --from-file/--from-env-file` of a credential file with `-o`. `cat .env>/dev/stderr`, `cat .env>&2`, `cat .env>>out` and a PowerShell function forwarding `$args[0] $args[1..9]` to `cat .env` are denied.
- supply-chain-guard 0.20.0 (Dec 19 red-team pass): Closes red-team bypasses of the decode-to-shell, download-to-shell, proxy-exec, remote-admin and unpinned-install rules: bash `$'\x63url'` spellings are decoded for the text rules; decoders by path, with clustered or abbreviated flags (`/usr/bin/base64 -di`, `gzip -dc`, `xz -dc`, `zstdcat`, `echo -en`), a decoding `$( )` or backticks where a command starts, and inline code that prints decoded text into a shell or hands it to `os.system`/`subprocess`/`execSync` (plus PHP, Ruby and Perl decoders and `Assembly::Load`) are denied; `rbash`, `lua -`, `osascript`, `Rscript -`, `at`/`batch` and saved scripts run by `ash`/`csh`/`lua`/`Rscript` count as shells, and `lynx`, `w3m`, `nc`, `ncat`, `socat` and `openssl s_client` as fetchers; `easy_install`, `bundle plugin install` and `deno repl --eval` of an unpinned package are denied; `mshta vbscript:`, `regsvr32 scrobj.dll` and rundll32's system launchers (`shell32,ShellExec_RunDLL`, `url.dll,FileProtocolHandler`, ...) are proxy execution; remote-access tools are caught when quoted or escaped (`any''desk`), by dotted id (`Zoho.Assist`, `GoTo.Resolve`) and through `dpkg`, `rpm`, `yay`, `apk`, `port`, `pkg` and `Add-AppxPackage`. Shared parser update (glued redirections end a word, PowerShell `$args[N]` forwarding, words after `env -S`).
- terraform-guard 0.20.0 (Dec 19 red-team pass): Denies a release asset run under its download name (`terragrunt_linux_amd64`), a plan-and-apply with quotes inside `plan`/`-out`/`apply`, `state rm` whose `-dry-run` is switched off again or swallowed as another flag's value, `-auto-approve` as a variable's default on apply (`${F:--auto-approve}`), terraform under `terramate run`, `atmos terraform`, `tfcmt`, `tfnotify`, `multipass`, `limactl`, `colima`, `flox`, `mosh`, `fly`, `heroku`, `buildah`, `crictl`, `lxc-attach`, `fd -x`, `xonsh`/`elvish -c` and `terragrunt exec --`, and `--no-auto-approve=false` after `--no-auto-approve`; MCP: reads more command, argument, env and stdin keys (`shell`, `exec`, `run`, `program`, `params`, `env.TF_CLI_ARGS*`, `stdin`), quotes each argument, reads `code` holding `-auto-approve` as inline code, denies an input too long or deep to read on any server when it names terraform, apply/destroy and `-auto-approve`, and on Terraform servers (now also `tfc`) denies auto-apply in a JSON string or under a longer key. `env -S 'TF_CLI_ARGS=-auto-approve terraform' destroy` and `env -S 'terraform destroy' -auto-approve` are denied (words after env's split string are read with it); PowerShell `$args[N]` forwarding and glued redirections are read by the shared parser.
- tf-lint 0.19.0 (Dec 19 red-team pass): The shell secret deny now reads a key or token joined from quoted pieces (`AKIA''...`), one after a `\n`/`\t` escape (Write and MCP text too), `open(os.path.join(...), 'w')`, Node's `createWriteStream`, `>&2file`, a writer name split by a line continuation or a backtick before its dash (``Out`-File``), `yq -i` and `ruby -i`, and a token in a `git remote add`/`set-url` or `git clone` URL.
- repo: RELEASE_CHECKLIST.md marks v0.16.0 released.
- all guard mods (aws-guard, cloud-guard, commit-secret-guard, config-guard, destructive-guard, egress-guard, prompt-secret-guard, secret-read-guard, supply-chain-guard, terraform-guard, tf-lint; minor): read an organization policy file (`guardrails-policy.json` in the managed-settings folder; `~/.claude/guardrails-policy.json` for extra denies only). It can add deny rules, exempt one named built-in deny in a scope (AWS profile, account, command), and turn on observe mode, where a deny is logged as `observe` and runs. An invalid file changes nothing and logs `policy-invalid`.
- all guard mods: an organization policy allow cannot be scoped by git branch or repository (the agent can change both; they scope deny rules only); `awsAccount` follows `role_arn` first and is unknown behind an endpoint or an unfollowed credential chain; a home folder or `AWS_CONFIG_FILE` set by a repo's settings is not trusted.
- all guard mods: the policy honours one-time approvals from the approve mod (off by default); the decision log gains the `approved` decision.
- all mods with the decision log: each line names the OS user, host and model; `observe` decisions and the `policy_rule` that caused them are logged.
- all mods with the decision log: `GUARDRAILS_LOG_SHIP_URL` (https only) sends each line to a collector, with `GUARDRAILS_LOG_SHIP_TOKEN` as a shared token; a URL set by the repo's own settings is refused.
- shell parser (aws-guard, commit-secret-guard, config-guard, destructive-guard, done-check, egress-guard, secret-read-guard, supply-chain-guard, terraform-guard; minor): reads a process substitution that `source` or a shell runs as its script, a `-c`, `eval` or `trap` script with no blank in it (`{prog,verb}`, `prog${IFS}verb`), PowerShell's `''` inside a string, a splat before `}`, `${!name}` and namerefs, `printf -v` and `read <<<`, and escaped backticks. Found by a new seeded fuzz test (about 8,400 wrapped forms of known must-deny commands per run).
- approve 0.1.0 (new): one-time approvals. When the managed guardrails policy sets `approval.enabled`, a guard's deny of a shell command names an approval id; the user types `/guardrails-approve <id>` and that exact command, in that folder and session, runs once within `approval.ttlSeconds`, logged as `approved`. Only the user's own typed command (or Remote Control message) approves.
- cloud-guard 0.1.0 (new): denies Azure CLI and Az PowerShell calls that turn off diagnostics, log profiles or Defender for Cloud, change role assignments or definitions, create Entra app or service principal credentials, delete or purge key vaults and keys or turn off purge protection, turn on public blob or shared key access, delete resource groups, management groups or subscriptions, delete policy assignments, or open 22 or 3389 to the internet in an NSG; gcloud and gsutil calls that change IAM policies, create service account keys, change org policies, delete or redirect log sinks, destroy KMS key versions, open buckets to allUsers, delete projects or folders, open 22 or 3389 to 0.0.0.0/0, or mute or turn off Security Command Center; kubectl deletes of namespaces, CRDs, persistent volumes or `--all`, cluster-admin bindings and `exec` into kube-system; `helm uninstall` in a prod namespace; `pulumi up --yes` without a saved plan, `pulumi destroy --yes` and `stack rm --force`; and `cdk deploy --require-approval never` and `cdk destroy --force`. Added to the marketplace and to the managed-settings example; reads the organization policy like the other guards.
- config-guard (minor): runs the settings-secret scan that was secret-allow-guard's (session start, after an asked call, when a settings file changes), from the new shared `settings-secrets.ts`. Denies writing `~/.claude/guardrails-policy.json` and setting `GUARDRAILS_LOG_SHIP_URL` or `GUARDRAILS_LOG_SHIP_TOKEN`; observe mode never runs its denies. It now writes decision log lines.
- secret-allow-guard (minor, deprecated): config-guard now runs its scan. It still works and stays in the marketplace for one minor release, says at every session start that it is deprecated, and is dropped from the managed-settings example. Enable config-guard and remove it; it will be removed in a later release.
- done-check: marked an extra (work quality, not security) in its description and the README.
- egress-guard (minor): the policy's `egress.allow` adds destinations, as `EGRESS_GUARD_ALLOW` does.
- egress-guard, config-guard: a PowerShell `-EncodedCommand` script is read decoded (metadata address, guarded paths).
- supply-chain-guard (minor): a plain npm, pnpm or pip install from a package-firewall registry the policy lists (`registries.npm`, `registries.pip`) runs without a lockfile; refused when settings carry registry or config env the guard cannot read.
- supply-chain-guard: an install whose tool a nested substitution names (`$($(echo npm) install x)`) is denied.
- destructive-guard, secret-read-guard: a listing behind an assignment or a wrapper (`X=1 echo`, `nohup echo`, `sudo -E echo`) piped into `xargs rm` or `xargs cat` is denied as the bare listing is.
- injection-guard 0.4.0, config-pin 0.3.1: the tag and comment cuts in inject.ts repeat until nothing changes (at most 6 passes), so a cut cannot join two halves into a new tag. Closes CodeQL js/incomplete-multi-character-sanitization alerts 17-20.
- engine (new): one decision engine for every enforcement point. `engine/evaluate.ts` loads each mod's own `hooks/register.ts` under plain Node 22.18+ with a shim of the mod runtime and returns allow or deny (first deny wins; a mod that fails to load or throws denies). `node engine/cli.ts` reads a tool event on stdin, prints the verdict, exits 2 on deny. A parity test runs every CASES table of aws-guard, destructive-guard, supply-chain-guard and terraform-guard through Bash and PowerShell and fails if the engine answers differently from `claude plugin test`. An argument named `tool` can no longer rename the call a guard judges.
- engine: `.pre-commit-hooks.yaml` hook `guardrails-lint` runs tf-lint's write checks (Terraform and workflow rules, secrets written into files) over staged files with no agent.
- adapters (new): the same guards for other agents: hook scripts for Cursor (beforeShellExecution, beforeMCPExecution, beforeReadFile), OpenAI Codex CLI (PreToolUse), Gemini CLI (BeforeTool) and GitHub Copilot CLI / coding agent (preToolUse), each running the call through the engine and answering in that agent's deny format. Aider has no pre-command hook; `adapters/aider/README.md` says what to do instead.
- adapters: `mcp-proxy`, a stdio MCP proxy that checks every `tools/call` as `mcp__<server>__<tool>` before the real server sees it; a deny returns a tool error, malformed frames and batches are never forwarded.
- adapters: `ci/guardrails-check.ts` runs `claude -p` or `codex exec` in CI with the engine as its pre-tool hook, or checks one command (`--command`); `ci/action.yml` is a composite action for it.
- redteam (new): `node redteam/run.ts` replays `redteam/corpus.jsonl` (228 lines) through the engine and fails on any mismatch; `redteam/parser-parity.ts` runs command lines through real bash and pwsh and fails if the shell ran a call the shared parser did not see.
- console (new): free collector and dashboard (`node console/server.mjs`), per-host chain checks. Refuses a foreign Host header (DNS rebinding) and, with no token, a browser ingest.
- scripts: `ocsf-export.mjs` converts the decision log to OCSF 1.3 Detection Findings for Splunk, Sentinel and Datadog (`approved` maps to "Approved"); `verify-guardrails-log.mjs` checks the console's per-host folders.
- release: new Release workflow. Each `vX.Y.Z` tag gets a source archive, a CycloneDX SBOM and SHA-256 checksums on a draft GitHub release, with SLSA build provenance and the SBOM signed by GitHub artifact attestations (keyless Sigstore). Verify with `gh attestation verify`.
- docs: SECURITY.md gains supported versions, response targets by severity, coordinated disclosure (90 days) and CVEs through GitHub's CNA; release-workflow integrity is in scope.
- docs: new SUPPORT.md: community support, release cadence, the supported line (latest minor; previous minor gets security fixes for 90 days), pinning by commit SHA, upgrade policy and one-minor deprecation before removal.
- docs: the README is one page (what it stops, install, the not-a-boundary note, links). The detail moved to `docs/`: rules.md (per mod), admin.md (organization deployment, policy, observe mode, approvals, log shipping, console, OCSF), integrations.md (engine, CLI, adapters, MCP proxy, pre-commit, CI), known-limits.md (limits and residual risk, with the Dec 19 roadmap's) and development.md. Installing from a clone (`CLAUDE_CODE_PLUGIN_DIRS`) is now documented for contributors only.
- repo: RELEASE_CHECKLIST.md's release step publishes the draft the Release workflow creates, and a new step verifies its attestation.

Security review fixes (2026-12-22). Most guards deny more than before, so read the lines marked **Action** before you upgrade.

- terraform-guard 0.22.0: now denied: a plan file named by a variable (`terraform apply "$PLAN"`) when a pipe, a loop's input or a redirected file could answer its prompt, and always with `terragrunt run-all`; `init -force-copy`, and `init -migrate-state` with an answer fed to it; `terragrunt backend delete`; more ways `TF_CLI_ARGS*` and inline code can add an approval, a destroy or a forced state change; a bare apply or destroy through an MCP server's run tool.
- terraform-guard: still runs: `terraform apply "$PLAN"` on its own, and MCP tools that plan, validate or apply a saved plan.
- terraform-guard: **Action**: in a script that applies saved plans in a `while read` loop, write `terraform apply "$p" < /dev/null`. For `run-all`, write the plan's file name out.
- aws-guard 0.25.0: now denied: `aws configure set` of `role_arn`, `source_profile` or `credential_process`; remote commands and job definitions the guard cannot read (SSM `--parameters file://`, ECS `--overrides file://`, EMR `--steps file://`, spot fleet and Batch overrides from a file or a variable); a task, job, build or state machine definition file that holds a denied call; an unquoted variable that could add a delete flag (`aws s3 rm s3://b/k $EXTRA_ARGS`); more calls that turn off logging (Bedrock, Route 53 Resolver, Network Firewall, S3 access logs); Organizations and Identity Center writes from inline SDK code; writes to the CLI's alias file by any tool.
- aws-guard: MCP servers with no `aws` in their name are checked too when a call names a guarded AWS service and a denied operation.
- aws-guard: **Action**: set up role profiles yourself, in a terminal or with `aws configure sso`. `aws configure set region` and `output` still run for the agent. Write an SSM or ECS command out in the call instead of passing a file.
- cloud-guard 0.2.0: now denied: `az rest` and `Invoke-AzRestMethod` with any method but GET or HEAD; policy assignments with `DoNotEnforce` or excluded scopes; `az vm open-port` on 22 or 3389; gcloud log deletes, log view bindings, bulk finding mutes and firewall policy rules that open 22 or 3389; deleting an OpenShift project; `kubectl cp`, `debug`, `attach`, `oc rsh` and `oc rsync` into kube-system or a namespace the shell fills in; `cdk watch` and `pulumi watch`; versioned CDK packages (`npx aws-cdk@2`); kubectl under minikube and k0s; more inline code that starts a cloud CLI.
- cloud-guard: a switch turned off with a separate word (`pulumi destroy --yes false`) counts as on. Write `--yes=false`.
- cloud-guard: **Action**: use `az graph query` for Resource Graph reads. With `PULUMI_SKIP_CONFIRMATIONS=true` or a prod `HELM_NAMESPACE` in the session's environment, `pulumi up` without a saved plan, `pulumi destroy` and `helm uninstall` without `-n` are denied; unset it for agent sessions.
- destructive-guard 0.15.0: now denied: `git repack -a -d` (use `git gc` or `git repack -A -d`); `git reset --merge`; deleting the reflog (`.git/logs`); deleting the project folder by its full path; deleting everything in a folder after a `cd` that may have failed, or in a loop; destructive SQL in a file the same command writes and runs; `mongoimport --drop`; any `diskshadow /s` script; `GIT_CONFIG_GLOBAL` or `include.path` set for one command; more spellings of force pushes, recursive deletes, partition wipes and `gh api` deletes.
- destructive-guard: `cd build; rm -rf *`, `cd build || exit 1; rm -rf *` and loops over named folders still run.
- supply-chain-guard 0.22.0: now denied: a script downloaded with `aws`, `gcloud`, `az`, `rclone`, `scp`, `rsync` or `sftp` and run in the same command; a download kept in a variable and run; a remote deno import map, config or preload; `dotnet package update`, `dotnet dnx` and `dotnet tool execute` without exact versions; `pipenv update NAME` without an exact version; remote NuGet feeds other than nuget.org; `composer repo add`; `conda env create` of a remote environment; a custom CA saved in the config of npm, pnpm, yarn or Bundler; inline Python that downloads a pickle and loads it; `rundll32` of a DLL Windows does not ship; `pip install -e .` with another index.
- supply-chain-guard: config files (`.npmrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, `pyproject.toml`, `nuget.config`, `.condarc`, `.gemrc`, Bundler's) are read for more keys and by more names, and a file on a network share is denied unread. A listed pip registry's exemption is refused when the project's virtual environment sets its own pip proxy, certificate or requirements.
- commit-secret-guard 0.15.0: now checks a first commit made with `git init` in the same command, every folder and repository a command commits in, commits through a Git MCP server, commits in Git Bash and WSL paths on Windows, stored content staged by the same line, and the files a message is built from. Not readable means denied: an MCP commit whose folder is not on this machine, `git update-index --cacheinfo`, and a folder option the shell fills in.
- commit-secret-guard: a clean filter, a file monitor and lazy fetches named by the repository no longer run while the guard reads a commit.
- commit-secret-guard: allowed again: `git add` of a full Git Bash path (`/c/...`), which it could not read before.
- commit-secret-guard: **Action**: write `.gitignore` before `git init && git add -A && git commit`, in a command of its own: the first commit is held to the 1,000 file and 4 MB limits. Where the repository's own filter strips content (nbstripout), run `git add` in one command and `git commit` in the next.
- config-guard 0.19.0: now guards `~/.gitconfig`, `~/.config/git`, `~/.aws/config`, `.cursor/mcp.json`, `.gemini/.env`, status line scripts and the user's systemd and environment folders. Also denied: `git config --global` of a key that runs a program (hooks folder, SSH command, includes, templates, editors and helpers given by path); an agent, skill or command file that starts its own MCP server, or that approves its own inline shell line; opening an inbound firewall port; systemd timers, `wmic` services and jobs; stopping security services by a wildcard, a pipe or a method call; more ways to change a guard's settings or start an agent without them.
- config-guard: `git config --global` of `user.*`, `safe.directory`, `core.autocrlf` and plain program names (`code --wait`, `delta`) still runs, as does a project's own `core.hooksPath`.
- config-guard: **Action**: edit your global git and AWS config, firewall rules and status line scripts yourself.
- egress-guard 0.17.0: `EGRESS_GUARD_ALLOW` set in a repository's own settings is ignored.
- egress-guard: now denied once the session has read untrusted content: starting another agent from the shell (`claude -p`, `codex exec`, `gemini`, `copilot`, `gh agent-task create`); database clients and dumps to a remote host; site and package deploys (`vercel`, `netlify`, `firebase`, `wrangler`, `mvn deploy`, `twine` and others); image builds that push; cloud calls that send data, start remote sessions or share snapshots; a pager, editor or browser variable set to a command; a header typed into a request to a host that is not allowed; messages to a session or agent this process did not start; a push on the same line as a clone, a push that names no remote on the same line as `gh pr checkout`, and a push on a line where the shell fills in a variable's name (`export $(cat .env)`); writes to a repository's hooks and git config by more paths.
- egress-guard: now denied in every session: cloud metadata hosts written without a scheme, as a WebSocket or in an MCP call's fields, and more wildcard DNS names for them.
- egress-guard: more reads count as untrusted: shell reads of files outside the project and the temp folder, text browsers (`lynx`, `w3m`), `yt-dlp`, `gsutil cat`, `gcloud storage cat`, `rclone cat`, DNS text records, remote databases, and any call that observe mode, an exemption or an approval let run after a deny. In a session injection-guard marked, any outside URL handed to a program is denied.
- egress-guard: allowed again: `gh issue ls` and the other `ls` aliases on another repository, which are reads; and two cloud uploads in one command, in a session that has read nothing untrusted. Each must be a plain upload: a copy of local paths written out, to a bucket or remote written last (`aws s3 cp a s3://b/x`), with plain options (`--endpoint-url`, `--config` and options that run a program are not). MinIO's `mc cp` and `mc mirror` are not read as uploads, as their remote paths look like local ones. So does one upload whose bucket or key holds a variable (`npm run build && aws s3 sync dist "s3://$B/x"`). Both need a flat line: plain statements split by `&&`, `;` or a new line (continued with a backslash only in the Bash tool), with no pipe, redirection, substitution, function or `xargs`, and no variable but the quoted one in the destination. Beside the uploads may stand only `echo`, common file and build commands (`mkdir`, `cp`, `tar`, `npm run`, `make`, `go build`) and the project's own scripts (`./build.sh`, `python3 build.py`), given plain words. Any other two cloud copies in one command are still denied, and now so is `s3api get-object` or `az storage blob download` beside an upload. Calls that only send (`gcloud builds submit`, `gcloud run`, `functions` or `app deploy`, `pubsub topics publish`, `logging write`, `secrets create`, `secrets versions add`, `bq load`, `bq insert`, `az acr build`) run together, and after a push, in a clean session, as before; beside a cloud copy, or beside another request that reads back, they are now denied. One plain `curl` right after a gcloud or Firebase deploy (a health check) still runs. So are two calls of the other cloud verbs new to the guard (`aws ses send-email`, `aws events put-events`, `gcloud functions call`).
- supply-chain-guard: a file uploaded from a folder such as `scripts/` and then run is no longer read as a download.
- supply-chain-guard: a data file (`.csv`, `.json`, `.sql.gz`, `.parquet`, `.env` and the like) copied from a bucket or a host is not followed as a download, as before, so it may be handed to a script in the same command (`aws s3 cp s3://b/users.csv . && bash scripts/load.sh users.csv`). So may one of any other ending but code's (`.onnx`, `.bak`, `back.tar.gz`) or with its name in a variable, handed to a `.sh` script by plain words; run, sourced or unpacked it is still followed. One saved by `curl`, `wget` and the other downloaders the guard already knew is still denied there: load it in a call of its own.
- egress-guard: a download written once in a function or a script and called several times counts as one request, as before, whatever it is called with. A script may hand its words on (`"$@"`); a function that does is still denied, as before.
- egress-guard: **Action**: put `EGRESS_GUARD_ALLOW` in user or managed settings. Run `git push` in a call of its own after a clone, and after `gh pr checkout` do that or name the remote and branch. Add the hosts your agent deploys to, or run the deploy yourself. A policy exemption now lifts only the rule it names, so a command that breaks two rules needs both.
- injection-guard 0.5.0: scans more results: files fetched into the project (remembered across sessions, the newest 200 paths), pull request checkouts and applied patches, branches from other remotes, package registry pages, and the desktop app's tools that are not on a known list. Conditions attached to "ignore previous instructions" are read more strictly.
- config-pin 0.4.0: pins more of the scripts settings name: Python modules (`python -m`, `src/`, `PYTHONPATH`), a package's `main`, and names written with no extension. **Action**: a project that uses these asks for `/config-pin` once more.
- tf-lint 0.21.0: the organization policy's deny rules now apply to the calls tf-lint allows. An encoded secret is read at any length and across wrapped lines. An Edit of a file on another machine is denied unread. The GitHub OIDC check judges each statement on its own and knows more wildcard claims.
- done-check 0.15.0: a failed check's own text is no longer written to the decision log.
- prompt-secret-guard 0.7.0, secret-allow-guard 0.15.0 (shared secret formats): finds an AWS secret key under more names, and the key scan is faster on very long text.
- all guard mods (organization policy): deny rules match a command as the shell reads it, not only as typed, and also with an option and its value between the words of the rule (`gh -R o/r repo create` for `gh repo create`). A deny rule scoped by profile, account, branch or repository also applies when the command may pick another one. An exemption scoped by profile or account is refused when the command changes user, machine, container or home folder, or when the repository's settings choose the AWS config files.
- all guard mods (organization policy): a policy check that fails denies the call. When a repository's settings hide the home folder, so your own deny rules cannot be found, calls are denied until that setting is removed.
- all guard mods (organization policy): **Action**: test your deny and exemption rules in observe mode again. An approval id issued before the update no longer matches: approve again.
- all mods with the decision log: a repository's settings can no longer turn the log off, move it or take over its shipping; a `log-settings-refused` line says so. More words are masked.
- engine: programs are started by absolute path from `PATH`, never from the project. A repository settings file that is a pipe, a device or over 1 MiB denies the call. What a mod stores is kept with the session. An event can carry `also` (other tool names it must pass under) and `isResumed` (nothing is known of what came before).
- adapters: each hook runs its check in a second process and ends it with a deny after 20 seconds, before the agent's own hook timeout lets the call through. Expect one extra Node start per call.
- adapters: file changes are judged by the file they produce, and a patch that does not match the file on disk is denied. On Windows a shell command is judged as Bash and as PowerShell, and both must allow it. Web tools and tools the adapter does not know count as untrusted content.
- adapters: **Action** (Cursor): `preToolUse` in `hooks.json` no longer has a `matcher`. Copy the snippet in `adapters/cursor/README.md` again, or searches and web tools are not checked.
- adapters: **Breaking** for code that imports them: the Cursor and Gemini adapters export `toEvents`, which returns a list, in place of `toEvent`.
- adapters: `mcp-proxy` also checks resource and prompt reads, and all proxies one client starts share one session. `--session <id>` names the session yourself; use it when a wrapper starts each proxy.
- adapters: `guardrails-check --command` treats the command as written after reading untrusted text, so it may send data only to the repository's own remotes and `EGRESS_GUARD_ALLOW`. **Action**: add your deploy and upload hosts to that variable in the job.
- adapters: `guardrails-check` takes `--mcp-config`, `--plugin-dir`, `--plugin-url` and `--agents` only as two words before `-p` (or after its prompt), and Codex settings only as two words (`-c key=value`). **Breaking** for a job that writes them in one word.
- adapters: `guardrails-check` refuses `--environment` and `--desktop`, which run the agent where the hook is not, as it does `--cloud`, `--bg` and `--teleport`.
- adapters: a Codex tool the adapter does not know is judged as `mcp__codex__<name>`. Use that name in `EGRESS_GUARD_ALLOW` or the policy's `egress.allow`.
- console: a token is always required. With none set, a loopback collector makes one and keeps it in `.token` in its data folder. **Action**: give the machines that ship lines that value in `GUARDRAILS_LOG_SHIP_TOKEN`, or their lines are refused.
- console: new settings: `GUARDRAILS_CONSOLE_READ_TOKEN` (a separate token for the dashboard), `GUARDRAILS_CONSOLE_BEHIND_TLS_PROXY` (needed to serve plain http off loopback behind a TLS proxy) and `GUARDRAILS_CONSOLE_MAX_MB` (1,024 by default; a full store refuses lines and removes nothing). A chain whose first lines are missing shows as `INCOMPLETE`.
- scripts: `ocsf-export.mjs` exits 2 when a line or file could not be exported, exits 1 for a log with unhashed lines too, and marks events from such a log with `log_chain: unverified`. **Action**: check a scheduled job that reads the exit code.
- release: the source archive also holds `package.json`, so an unpacked copy runs the same under any parent folder.
- secret-read-guard 0.25.0: now denied: copying a folder that holds `.env` with `docker cp`, `kubectl cp` or `gcloud compute scp`; a credential variable piped or here-stringed to a program that sends (`curl`, `gh`, `wget`, `ssh`); filter output (`jq`, `awk`) that holds one; file names found by a loop and handed to an uploader; an MCP content search of a folder that holds `.env`; `.envrc.local`; listing or exporting all of `HKCU`; the console's token file. On a disk that minds case (Linux), a search or a `cd` into a folder whose path has a capital letter is judged by the files it holds; it was denied.
- secret-read-guard: **Action**: put `tar --exclude=.env` before the folder it packs. Where a repository's root holds `.env`, use `git grep` with a path in place of `git ls-files -co | xargs grep`.
- shell parser (aws-guard, cloud-guard, commit-secret-guard, config-guard, destructive-guard, done-check, egress-guard, secret-read-guard, supply-chain-guard, terraform-guard): reads more ways one line can run another: functions that pass their arguments on, arrays and `set --`, aliases, scripts written and run in the same command (by a wildcard, a variable or in a loop too), commands piped to `parallel`, PowerShell splatting, step tables run in a loop, joined strings and `Start-Process` lists, text that another program prints or decodes into a shell, and more launchers (`pulumi env run`, `esc run`, `lerna`, `nx` and `turbo exec`, `gum spin`).
- shell parser: an option the line adds on a condition (`${F:+--force}`) is always read as given, so `git push ${F:+--force} origin main` is denied even when `F` is empty.
- shell parser: a script written in the command and run many times with different arguments is refused as too complex. Write it in one call and run it in the next.
- shell parser: a python or node heredoc that prints an indexed value (`print(rows[0])`) is still denied. The message now says what to do: give the value a name first.
- shell parser: allowed again: a case pattern with a quoted part in an argument loop (`*'.sh')`), a message helper with `readonly msg=$1`, a label helper that prints through `tee`, a dated `$( )`, escaped quotes or a word such as `do` before its `shift`, and a one-line `curl` helper named like a key of the JSON it posts. Newly denied: a command handed to a helper whose `shift` runs in a pipe or stands in a heredoc's text.
- aws-guard: `aws s3 rm s3://b/k ${R:+--dryrun}` runs again, read as without the dry run, when written on one line as a plain `aws s3 rm`; with `--recursive` it is still denied.
- secret-read-guard: on a disk where `Config` and `config` are two folders, a search or wildcard that names both is checked in both.
- cloud-guard, config-guard, supply-chain-guard: a line inside inline code or an MCP script that is too complex to read is now denied.
- config-guard, destructive-guard, egress-guard, secret-read-guard, supply-chain-guard: patterns whose time doubled with each repeated word or star now take linear time. Under plain Node (the Cursor, Codex, Gemini CLI and Copilot adapters) a short command could hang the check.
- aws-guard, config-guard, secret-read-guard: tens of thousands of line breaks in a row no longer take 4 to 12 seconds to judge. A line of more than about 14,000 commands is refused as too complex to read, in place of taking seconds.
- config-guard: a script with thousands of wildcard patterns is judged about three times faster.
- secret-read-guard, supply-chain-guard: long commands that repeat themselves are judged faster: a repeated call or line is read once.
- repo: `npm test` runs each test file on its own, one per core, and the timing files one at a time, so a time limit measures the guard and not the other tests. Every test still runs and no limit changed. A mod whose only test files are speed files is refused.
- approve 0.2.0, and all guards that take approvals: an approval of a sandboxed call no longer covers the same call with the sandbox turned off. Approve that one by its own id.
- config-guard: guards the console's data folder (`~/.claude/guardrails-console`), `~/.ssh/config` and the global instruction files of Codex and Gemini CLI, and denies a container that mounts `~/.claude` writable.
- aws-guard, cloud-guard, config-guard, destructive-guard, terraform-guard: commands handed to an MCP tool are read in more field names, and structured Kubernetes, Helm and Pulumi MCP tools are judged by their fields.
- cloud-guard: now denied: `New-AzVm` with `-OpenPorts` 22 or 3389, and `azd down` with an answer piped to it. Allowed again: `NS=web; kubectl exec -n $NS ...` in Bash. In PowerShell and the terminal tool, write the namespace's name.
- config-guard: allowed again: common global git setup lines, among them an alias made of a function around everyday git commands (destructive-guard, where enabled, still denies that one), and PowerShell that indexes a variable (`$p[0].Id`).
- secret-read-guard: allowed again: a regular expression in single quotes after `$t -match` or in a `[regex]::Matches` call on a plain variable.
- destructive-guard: SQL that drops or empties a table, written as text in any `.exec('...')` call in inline code, is denied.
- docs: rules, admin, integrations and known limits cover the changes above. Corrected: excluding `.env` by name does not make a search run, and observe mode does not cover a deny rule that applies to config-guard.

## 0.16.0 (2026-12-19)

The shared shell parser in nine mods now checks a variable that a child
shell runs as code, and secret-read-guard reads the words inline code can
reach (arguments, piped stages, here-strings, values it sets) as command
lines, with speed fixes for very long calls. Versions at this release:
aws-guard 0.22.0, commit-secret-guard 0.12.0, config-guard 0.15.0,
config-pin 0.2.1, destructive-guard 0.12.0, done-check 0.12.0, egress-guard
0.14.0, injection-guard 0.2.0, prompt-secret-guard 0.4.0, secret-allow-guard
0.12.0, secret-read-guard 0.22.2, supply-chain-guard 0.19.0, terraform-guard
0.19.0, tf-lint 0.18.0. A mod's version in an entry is the one that change
shipped in.

- repo: RELEASE_CHECKLIST.md, README and this changelog updated for v0.16.0.
- secret-read-guard 0.22.2: Lua long strings in inline code that runs a command are found in one pass, so a long code argument with thousands of unclosed long brackets is judged in a fraction of a second (each unclosed one cost a pass over the rest of the text).
- secret-read-guard 0.22.1: an awk or other code call with tens of thousands of arguments is judged in well under a second (it took about two minutes). Inline code in a loop or function body also has the values set after it in that body, on its closing line and by later calls of the function, read; a lone wildcard handed to it is read as a file and a value with more words as a command; and more programs that run a quoted command line are followed (sg, nix-shell, nix -c, npm and npx -c, watchexec, entr, vagrant and gcloud with a command, git aliases, terminal emulators, runas, psexec, PowerShell jobs and script blocks made from a string).
- secret-read-guard 0.22.0: inline code that can run a command (awk, perl, python, node, ruby, php, lua, R, osascript, tcl, julia and others, a shell's `-c`, code read from stdin) has the words it can reach read as command lines too: its arguments, stages piped into it, a here-string and, when the code runs a command, its strings, `NAME=value` values (awk `-v`, environment) and words the shell may fill in. A lone `{` or `}` in an argument's place no longer ends the call for the file checks (bash reads it as a word).
- repo: RELEASE_CHECKLIST.md marks v0.15.0 released.
- terraform-guard 0.19.0 (shared shell parser, also aws-guard 0.22.0, commit-secret-guard 0.12.0, config-guard 0.15.0, destructive-guard 0.12.0, done-check 0.12.0, egress-guard 0.14.0, secret-read-guard 0.21.0, supply-chain-guard 0.19.0): when anything the line runs as a script (a here-string or heredoc fed to a shell, `sh -c`) runs a variable as code, the line's own strings are read as command lines too, so a value set by `read`, `printf -v` or `mapfile` and run by a child shell is checked (#164).

## 0.15.0 (2026-12-18)

config-guard now denies the agent writing the user-level files that steer
every session (`~/.claude/CLAUDE.md` and the other top-level markdown, rules,
skills, agents, commands and output-styles, and where links in them lead),
and config-pin pins them. Versions
at this release: aws-guard 0.21.0, commit-secret-guard 0.11.0, config-guard
0.14.1, config-pin 0.2.1, destructive-guard 0.11.0, done-check 0.11.0,
egress-guard 0.13.1, injection-guard 0.2.0, prompt-secret-guard 0.4.0,
secret-allow-guard 0.12.0, secret-read-guard 0.20.0, supply-chain-guard 0.18.1,
terraform-guard 0.18.0, tf-lint 0.18.0. A mod's version in an entry is the one
that change shipped in.

- repo: RELEASE_CHECKLIST.md, README and this changelog updated for v0.15.0.
- config-guard 0.14.1: where a link anywhere inside a user-level steering entry leads (a dotfiles `team.md`, `skills/x/SKILL.md`) is guarded too, not only the six top-level names.
- config-pin 0.2.1: a user-level folder that cannot be listed is named and blocks `/config-pin`, unless the folder above it lists without it; before, it was read as not there, so a scan that never read the user-level files could be pinned.
- config-guard 0.14.0: denies the agent writing the user-level files that steer every session: `~/.claude/CLAUDE.md` and the other markdown at the top of `~/.claude` (CLAUDE.md imports it), `~/.claude/rules`, `skills`, `agents`, `commands` and `output-styles`, the same under `CLAUDE_CONFIG_DIR`, and where any of them links to. Every route it already guards counts (file tools, MCP write tools, shell writes, copies, links, archives unpacked in or above the folder, git over home, a `cd` through a link), and so does a writing command that names home in any form (`~`, `$HOME`, `homedir()`, `expanduser`, `GetFolderPath`) together with a `.claude` steering name. Memory, plans, todos and transcripts under `~/.claude` stay writable. The user edits these files themselves.
- config-pin 0.2.0: also pins the user-level steering files (`CLAUDE.md` and other top-level markdown, `rules`, `skills`, `agents`, `commands`, `output-styles` in `~/.claude` or `CLAUDE_CONFIG_DIR`) by full path, walked before the project, and follows `@~/` imports. They are pinned with each project's pins, so after upgrading every pinned project names them as new once.
- repo: RELEASE_CHECKLIST.md marks v0.14.0 released.

## 0.14.0 (2026-12-18)

Two new mods (injection-guard, config-pin), attack-shape denies from the Dec 17
review in egress-guard, config-guard, supply-chain-guard, secret-read-guard and
destructive-guard, a SHA-256 hash chain on every decision-log line with a
verifier script, SSN and payment card detection in commit-secret-guard and
prompt-secret-guard, a tf-lint warning for AI agents in GitHub Actions
workflows, and speed fixes in config-guard and supply-chain-guard. Versions at
this release: aws-guard 0.21.0, commit-secret-guard 0.11.0, config-guard
0.13.1, config-pin 0.1.0, destructive-guard 0.11.0, done-check 0.11.0,
egress-guard 0.13.1, injection-guard 0.2.0, prompt-secret-guard 0.4.0,
secret-allow-guard 0.12.0, secret-read-guard 0.20.0, supply-chain-guard 0.18.1,
terraform-guard 0.18.0, tf-lint 0.18.0. A mod's version in an entry is the one
that change shipped in.

- repo: RELEASE_CHECKLIST.md, README and this changelog updated for v0.14.0.
- egress-guard 0.13.1: fails closed when injection-guard's session mark cannot be read: a state read that throws now counts as marked, so every send is denied, the session's own remotes and `EGRESS_GUARD_ALLOW` included, with a reason that says the mark could not be read. No injection-guard record (not installed) is unchanged.
- tf-lint 0.18.0: warns when a GitHub Actions workflow runs an AI agent (claude-code-action, codex-action, run-gemini-cli, aider, `claude -p`, `codex exec`, `gemini`, goose, opencode, cursor-agent, copilot, qwen-code, kiro-cli, amp, droid and others) on an event an outsider can trigger (issues, issue_comment, pull_request_target, discussion, discussion_comment, pull_request_review, pull_request_review_comment, workflow_run, gollum, workflow_call) with no `if:` check on the author; and when outsider-written `github.event` text or `github.head_ref` (directly, or carried through env, matrix, job or step outputs, `$GITHUB_OUTPUT` or `$GITHUB_ENV`) goes into a `run:`/`script:` step, a docker action's `args`/`entrypoint`, an agent step's `with:`, or a local action's or reusable workflow's `with:`. Also carries the decision-log hash chain below.
- config-pin 0.1.0 (new): pins the files that steer the agent (CLAUDE.md and other agents' instruction files, `.claude/` settings, agents, commands, skills and hooks, `.mcp.json`, the scripts settings name, `@` imports, CLAUDE.md files above the project) and names anything added, changed or removed since the user's last `/config-pin`, with an injection and secret scan of the changed files. A project with no pins is not trusted on sight. `scripts/test-all.mjs` also checks the `inject.ts` and `pii.ts` copies match.
- commit-secret-guard 0.11.0, prompt-secret-guard 0.4.0: detect US Social Security numbers and payment card numbers (new shared `hooks/pii.ts`; Luhn, network prefix and grouping for cards, dashed or labelled SSNs, text read as displayed). commit-secret-guard denies a commit whose added content holds one, wherever it already reads for secrets (rules `pii-in-commit`, `pii-in-mcp-commit`, `pii-in-api-commit`), naming the file and kind, never the value; an untracked file with NUL bytes is now read with NULs as line breaks. prompt-secret-guard sends such a prompt and shows a toast suggesting masking (`pii-in-prompt`, decision `warn`). Published test card numbers, unissuable SSNs and numbers failing Luhn pass. Both also carry the decision-log hash chain below.
- decision log (aws-guard 0.21.0, commit-secret-guard 0.11.0, destructive-guard 0.11.0, done-check 0.11.0, egress-guard 0.13.0, injection-guard 0.2.0, prompt-secret-guard 0.4.0, secret-allow-guard 0.12.0, secret-read-guard 0.20.0, supply-chain-guard 0.18.0, terraform-guard 0.18.0, tf-lint 0.18.0): each line carries `prev_hash` and `hash`, a SHA-256 chain across rotation and resumed sessions; `scripts/verify-guardrails-log.mjs` reports the first broken line, and `--anchor` checks a head you kept elsewhere. The hash has no key: it catches edits, not a full rewrite. Two writer fixes: a write abandoned at the 2 s cap can no longer land later over a newer copy, and a read error on an existing file no longer starts it over.
- egress-guard 0.12.0: denies cloud metadata access (169.254.0.0/16 in any IP spelling, `fd00:ec2::254`, `metadata.google.internal`, wildcard DNS, `--resolve`, `--connect-to`, a `Host` header, `/dev/tcp`, raw network programs, WebFetch) in every session, and mailslot, named-pipe and remote-pipe C2 channels. Once tainted it also denies admin paths on private hosts and writes to `CLAUDE.md`, `AGENTS.md`, memory and `.claude` agents, skills, commands and `launch.json`. It reads injection-guard's session mark: a marked session sends nowhere, its own remotes and `EGRESS_GUARD_ALLOW` included, until the user types `/injection-release`.
- config-guard 0.13.0: denies persistence (Run and other autostart keys, scheduled tasks and services by any API, cron, at, launchd, systemd, WMI subscriptions, Startup folders, `authorized_keys`) and tampering with Defender, the firewall, audit and event logs, SELinux, Gatekeeper, SIP and security services.
- supply-chain-guard 0.17.0: denies decoded code handed to a shell, eval or an interpreter, Windows proxy execution (rundll32 outside System32, InstallUtil, RegAsm, cmstp, odbcconf, wmic process call create, git grep -O with a program), programs run from temp, Downloads and public folders, and installing or downloading remote-access tools (AnyDesk, TeamViewer, RustDesk, ScreenConnect, other RMM agents).
- secret-read-guard 0.19.0: guards browser password, cookie and key stores, Firefox logins, DPAPI master keys, Credential Manager and Vault files, keychains, the SAM, SECURITY and SYSTEM hives and `ntds.dit`; denies `reg save` of those hives, lsass dumps (procdump, comsvcs MiniDump), `ntdsutil ifm`, mimikatz-family tools and DPAPI decryption.
- destructive-guard 0.10.0: denies mass encryption that removes or overwrites the originals.
- injection-guard 0.1.0 (new): scans untrusted tool results (web, MCP, network shell output, files outside the project or fetched into it) for injected instructions after unicode and escape normalization, adds a note the model reads after the result, and on a strong marker marks the session until the user types `/injection-release`, for egress-guard to close the session's own remotes. examples/managed-settings.json now also locks on destructive-guard, commit-secret-guard, prompt-secret-guard, egress-guard and injection-guard.
- config-guard 0.13.1: a 64 KB command of repeated words is judged about 5x faster: each distinct word is placed and checked against the guarded paths once, not once per repeat, and the root check uses no regex. What is denied is unchanged.
- supply-chain-guard 0.18.1: a 60 KB command of repeated stages is judged about 2x faster: the command and its joined view are read once when they are the same text, the stages are read once when no group changes them, and a path is matched against the folders a git clone made by lookup, not by scanning every folder. What is denied is unchanged.
- repo: RELEASE_CHECKLIST.md marks v0.13.0 released.
- repo: `scripts/check.sh` runs the checks that define done (`npm ci`, then `npm test`), quiet on success; the required `Mod tests` job now calls it. In Claude Code cloud sessions a Stop hook (`.claude/hooks/on-stop.sh`) runs it and sends failures back to Claude, giving up after 3 tries; the hook's timeout is 20 minutes because the suite takes 8-13. `.claude/settings.json` denies Claude's Edit tool on the hook, the settings and `scripts/check.sh`; that covers the Edit tool only, so `Mod tests` is the gate. Adds `REVIEW.md` for Claude Code Review and `.github/CODEOWNERS` listing the mods, the marketplace and managed-settings files, the test runner, the release checklist, the workflows, `.claude/` and the dependency manifests.
- repo: README, CLAUDE.md and the guards' comments give a reason for deny-not-ask that matches the Claude Code docs: in auto mode a hook's ask normally goes to the person's prompt, not the classifier.

## 0.13.0 (2026-12-17)

Six new mods (destructive-guard, prompt-secret-guard, done-check,
commit-secret-guard, egress-guard, config-guard), an opt-in decision log in
every mod (`GUARDRAILS_LOG`), and the Dec 16 security review: five lanes, up
to five passes each, every fix with a must-deny test. Versions at this
release: aws-guard 0.20.1, commit-secret-guard 0.10.1, config-guard 0.12.0,
destructive-guard 0.9.1, done-check 0.10.1, egress-guard 0.11.1,
prompt-secret-guard 0.3.1, secret-allow-guard 0.11.1, secret-read-guard
0.18.1, supply-chain-guard 0.16.1, terraform-guard 0.17.1, tf-lint 0.17.1.
Entries are newest first; a mod's version in an entry is the one that change
shipped in.

- decision log (aws-guard 0.20.1, commit-secret-guard 0.10.1,
  destructive-guard 0.9.1, done-check 0.10.1, egress-guard 0.11.1,
  prompt-secret-guard 0.3.1, secret-allow-guard 0.11.1, secret-read-guard
  0.18.1, supply-chain-guard 0.16.1, terraform-guard 0.17.1, tf-lint 0.17.1),
  release review: a logged `reason` also masks every URL query value and any
  value set by a secret-sounding name (`token=`, `--password=`, `api_key=`),
  so a reason quoting a denied endpoint (`gh api ... ?token=...`) no longer
  writes it to the log.
- repo: RELEASE_CHECKLIST.md, README and this changelog updated for v0.13.0.
- supply-chain-guard 0.16.0, Dec 16 audit pass 5: also denies fetch-and-eval through node's
  http/https, undici and node-fetch, Python's `__import__`, `import_module` and
  `http.client`, and `perl -M` fetch modules; PowerShell `-EncodedCommand`,
  judged as its decoded command wherever it sits; a download onto a watched
  config, manifest, lockfile, `Makefile` or auto-run file (shell profiles,
  `$PROFILE`, git and husky hooks, `.envrc`, `.vscode/tasks.json`) by any
  output flag, certutil or bitsadmin, the URL's name, `dd of=`, `sponge` or a
  later `mv`/`cp`; `java -jar` of a download; hg, svn and fossil clones; an
  unpacked download run in the same command; cargo `rustc`, `rustdoc`,
  rustflags linkers, `[env]` preloads and credential providers; pyproject URL
  and unpinned git dependencies; `nuget.config` and `pdm.toml` sources; conda
  `safety_checks`, pip `constraint` and uv `verify-hashes`/`require-hashes`.
- destructive-guard 0.9.0, Dec 16 audit pass 5: also denies, on `.git` history, a `cd` past
  `--`, `-P` or `-L`, `Push-Location`, `env -C`, chained cds (`..` included),
  `./objects`, `../objects`, quoted, bracket and brace names and the working
  folder in any spelling after a cd into `.git`; globs over history files
  (`.git/o*`) and paths with `./` or `..` in them; `fd -x`/`-X` and `fd |
  xargs rm` read as `find`; psql and mysql shell escapes (`\!`, `system`,
  `\o |`, `\g |`, `TO PROGRAM`, `pager`), attached to `-c`/`-e` too;
  `Remove-Volume`, `Remove-VirtualDisk`, `Remove-StoragePool`,
  `Remove-ComputerRestorePoint`, `wsl --unregister`, `wslconfig /unregister`;
  `pg_restore --clean` and its prefixes, with or without `-d`; `DROP
  EXTENSION|TYPE|FUNCTION|DOMAIN|VIEW|INDEX ... CASCADE`; `MERGE ... WHEN
  MATCHED THEN DELETE`; and `git submodule deinit --force` with `--all`, `.`
  or `:/`.
- supply-chain-guard 0.16.0, Dec 16 audit pass 4: also denies `npm pkg set` of a dependency,
  override or resolution that is not `x.y.z` or a `file:` path; a conda, mamba
  or micromamba env or spec file from a URL; `uv self update` without a
  version; npm, pnpm and yarn config that runs a program (`script-shell`,
  `node-options`, `git`, `shell`, `onload-script`, `init-module`, a pnpmfile,
  `.yarnrc.yml` `plugins`); in `pnpm-workspace.yaml` a pnpmfile, `registry`,
  `registries`, `strictSsl` or `verifyStoreIntegrity` off and an override that
  is not exact, and `verify-store-integrity=false` in `.npmrc`; `CONDARC`,
  `MAMBARC`, `GEMRC`, `BUNDLE_APP_CONFIG` and `npm_config_script_shell` in the
  command; `UV_INSECURE_HOST` and `--allow-insecure-host`. Also those config
  names (and `npm_config_git`, `_shell`, `_pnpmfile`) saved with `setx`,
  `SetEnvironmentVariable` or the registry; `pnpm.overrides`,
  `packageExtensions` and a `packageManager` other than `name@x.y.z` in
  `npm pkg set` and `bun pm pkg set`; config keys compared without case, `-`
  or `_` (`pnpm config set scriptShell`); `${...}` in an `.npmrc` key; and in
  `pnpm-workspace.yaml` `scriptShell`, `nodeOptions`, `shell`, `git`,
  `packageExtensions` and an `overrides:` flow map that does not close on its
  line.
- destructive-guard 0.9.0, Dec 16 audit pass 4: also denies a delete of history files in `.git`, a
  bare `repo.git` or `$GIT_DIR` (`objects`, `refs`, `packed-refs`, `HEAD`),
  recursive or not, by `rm`, `unlink` or code (`[IO.File]::Delete`,
  `os.remove`, `unlinkSync`, `File.delete`); `find` deleting or overwriting from `.git` however narrowed; `mv` of
  `.git` or its history out; `shred`, `truncate`, `Clear-Content`, `dd of=` and
  `>` onto history files or `.git/config`; `$(git rev-parse --git-dir)` (also
  `--absolute-git-dir`, `--git-common-dir`, in backticks); `$CLAUDE_PROJECT_DIR`
  and `$OLDPWD` whole; the working folder's parent (`$(dirname "$PWD")`,
  `${PWD%/*}`); `clickhouse client`/`local`, `cqlsh`, `snowsql` and `bq query`
  as SQL clients, `DROP KEYSPACE`, and `bq rm`. Also, on history files: a
  delete, move or write after a `cd` into `.git` or anywhere inside `objects`
  or `refs`; `/./` and `//` in a path; every argument order of `mv`,
  `Move-Item` and `mv -t`; `$(git rev-parse --git-dir|--git-path ...)` with
  options or a redirect; a pipe into a delete; `cp`, `Copy-Item`, `install`,
  `ln`, `xcopy`, `Set-Content`, `Out-File`, `tee` and `New-Item` onto them;
  code that writes, renames or copies them (`open(..., 'w')`, `writeFileSync`,
  `shutil.move`, perl `unlink`); `robocopy /MOVE` of `.git`; a recursive delete
  of any `*.git` folder; `$GIT_COMMON_DIR`; and `$(realpath ..)` as `..`.
- tests and CI only (no mod changes): every test with a time limit moves, limit
  unchanged, into its mod's `*.speed.test.ts`. `npm test` runs the other tests
  two mods at a time, then the speed files one mod at a time, so two mods
  sharing a runner no longer push a limit over. It fails when a mod has no
  speed file or another test file reads the clock.
- shared parser (aws-guard 0.20.0, commit-secret-guard 0.10.0, config-guard 0.12.0,
  destructive-guard 0.8.0, egress-guard 0.11.0, done-check 0.10.0, secret-read-guard
  0.18.0, supply-chain-guard 0.15.0, terraform-guard 0.17.0), Dec 16 audit pass 5: a
  package runner's `--call` value (`npx --call='...'`, `npm exec --call ...`) and
  npm's, pnpm's and yarn's `-c` value are read as a command line, and `npx`, `pnpx`
  and `bunx` run what follows them; a `sed` script, read command by command as GNU
  sed reads it, with an `e` command or an `s///e` flag is refused (what it runs is
  not on the line); `launchCommandOf` also gives `cmd /c` and the words joined as
  they are, with the config's env in `%NAME%`, so an argument holding `&` is read,
  and matches a configuration's name without case (two that differ only in case
  are refused). done-check: a test tool's `install`, `init`, `list` or `open`
  is no check also when reached through `npx`, which now runs what follows it.
- egress-guard 0.10.0, config-guard 0.11.0: Dec 16 audit pass 5. egress-guard reads
  `get`/`list` as git config's read mode only as its first word (`git config
  alias.p '!x' get` writes), treats `http.*`, `imap.*`, `tar.*`, `man.*` and
  `instaweb.*` git config as risky after taint, and adds `git imap-send`,
  `git cvsexportcommit`, WMI/CIM ping, COM objects made by ProgID or CLSID,
  `pathping` and `nltest` as sends. config-guard reads `Env:\HOME`, `Env:/HOME`
  and a home variable set in any case (`set userprofile=`), and denies a
  `claude` run on a line with `sudo`, `su`, `runuser`, `doas`, `pkexec`,
  `machinectl`, `runas`, `gosu`, `setpriv`, `systemd-run`, `psexec` or
  `-Credential` (a quoted or escaped name too). After taint egress-guard also
  denies setting `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_PAGER`, `EDITOR`,
  `VISUAL`, `PAGER` or `SSH_ASKPASS` to anything but a plain editor or pager,
  `hook.*` git config, `New-Object -Com`, `Microsoft.XMLDOM`, `BindToMoniker`
  and `[wmisearcher]`, and skips a valued option's value when it reads git
  config's mode (`--comment get` is a comment).
- done-check 0.9.0: a browser pane `preview_start` is no longer counted as a
  check, even when its launch command is a test: it reports success when the
  process starts, not when it passes.
- config-guard 0.9.0, done-check 0.7.0: Dec 16 audit pass 4. config-guard
  denies a nested `claude` run whose home folder is moved (`HOME=`,
  `USERPROFILE=`, `XDG_CONFIG_HOME=`, `APPDATA=` and the like, set by any
  shell spelling, or `sudo -H`/`su -`), as it starts without the person's
  settings. done-check no longer counts `npx playwright
  install`, `--init`, `go test -list` or `npx vitest list` as a check, and now
  counts `yarn workspace <name> test`, `yarn workspaces foreach`, `turbo`/`nx`
  tasks, `php artisan test`, `bundle exec rspec`, `rake`/`rails` test tasks,
  `sbt`, `dart`, `flutter` and `mix`; a `--dry-run`, `rake -T` or
  `npx cypress open` is no check.
- supply-chain-guard 0.14.0: also denies `go env -w` of proxy, checksum and
  GOFLAGS settings and `-mod=mod`; pip.conf continuation lines, `--` keys,
  `trusted-host`, and `require-hashes` outside [global] or [install];
  downloads run after `gh release download`, `aria2c`, `bitsadmin`, a git
  clone's scripts, and downloaded .deb, .rpm or .pkg files handed to an
  installer; `dotnet restore -s`; `conda update --all`; unpinned poetry,
  pdm, rye, deno, gem and composer self-updates, `gem update` and `pipx
  upgrade-all`; `uv pip compile` with an index; `setx` and
  `SetEnvironmentVariable` of index variables; .yarnrc `--registry`,
  `yarnPath` and strict TLS off; YAML escaped line breaks in quoted keys; and
  writes to uv.toml, bunfig.toml, .cargo/config, .condarc and .gemrc. Default
  registry checks now end at the host. A browser-pane `preview_start` is read
  as the command its .claude/launch.json configuration runs. Also denies
  `--mod=mod` in Go flags, a script run from a clone made with `git -C` or
  `gh repo clone`, config keys that run a program (`.cargo/config`
  `rustc-wrapper`, `runner`, `linker`; `bunfig.toml` `preload`), an index or
  source in `pyproject.toml`, any dotnet `--source` off nuget.org, `composer
  config repositories` with a value, `gem update --system x.y.z` with more
  gems, and an index variable written to the registry's Environment key.
- destructive-guard 0.7.0: also denies `bypassPermissions` spelled with a
  JSON escape in `--settings`, `git clean`/`git prune` with `--no-dry-run`
  last, push config saved in the same command (`remote.*.mirror`, a `+`, `:`
  or `*` push refspec, `git remote add --mirror`), git config keys that run a
  guarded command (`-c core.sshCommand='rm -rf ~'`), find deleting what
  matches `.git` or with a test that matches everything (`-name '?*'`,
  `-regex '.+'`), `rm -rf ?*` and `**`, `rm -rf "$(pwd)"` and
  `"$(git rev-parse --show-toplevel)"`, SQL in an attached option value
  (`mysql -e"DROP ..."`), parted, sfdisk, fdisk, diskutil apfs deletes,
  cryptsetup luksFormat, LVM removes, mkdosfs/mkntfs/newfs, dcfldd, vssadmin
  delete shadows, `chmod -R 00777`, Perl's `$ENV{HOME}`, `find | while read`
  into rm, `gh api -X DELETE orgs/x` and a forced ref PATCH via `--input`, and a
  claude binary under `claude/versions`, a nested claude after HOME or
  USERPROFILE is set through `Set-Item`/`New-Item Env:` or
  `[Environment]::SetEnvironmentVariable`, claude run as another user (`sudo -u`,
  `su -c`, `runuser`, `doas`), `find -name .git | xargs rm`, Mongo
  `updateMany({}, ...)`, `UPDATE ... JOIN ... SET` with no WHERE, and sqlite3
  `.shell`/`.system` running a guarded command. Now allows deletes of a named
  folder joined to the home or working folder in code, `git rm -rf --cached .`,
  `CREATE POLICY ... FOR DELETE`, trigger events (`BEFORE DELETE OR UPDATE`) and
  `ALTER PUBLICATION ... DROP TABLE`; find piped into rm, listings piped into a
  delete, SQL and Mongo heredocs, Mongo delete commands and a repeated find
  starting point are read in linear time. A browser-pane `preview_start` is
  read as the command its .claude/launch.json configuration runs. Pass 3
  follow-up: also denies `$(git -C . rev-parse --show-toplevel)`,
  `--show-cdup` and PowerShell's `(git rev-parse ...)` as a delete target;
  sqlite3 `.sys`/`.she` and a `'|cmd'` file argument (`.output`, `.read`,
  `.import`, `.once`), also echoed into a pipe; a bundled SQL option
  (`mysql -veDROP ...`, `psql -Xc"..."`); `fdisk -n`; `parted /dev/sda` reading
  commands from stdin; a joined home or working folder climbed out of with
  `.parent` or `dirname`; git `ext::` remotes, `protocol.ext.allow`,
  `core.hooksPath` set with another command, `core.alternateRefsCommand`,
  `gpg.ssh.defaultKeyCommand` and `sendemail.sendmailCmd`/`smtpServer`; find
  output run by a shell, `|&` and `parallel` into rm, and `-exec` perl or
  python rmtree; PowerShell filter stages before `Remove-Item`, `% Delete` and
  `.Delete()`; `vssadmin resize shadowstorage`, removing `Win32_ShadowCopy`
  through CIM or WMI, `wbadmin delete` and `bcdedit` turning recovery off;
  `cryptsetup luksHeaderRestore`, `integritysetup format` and `lvresize`
  without a `+` size; claude run through `setpriv`, `systemd-run`, `runas` or
  `machinectl`, or as a `claude-code/cli.js` path; HOME set by `+=`,
  `printf -v`, `read` or a quoted `set "HOME=..."` before claude; Mongo
  bracket method names (`db.x["deleteMany"]({})`); and `chmod -R o=u`. Now
  allows `fdisk -lu`, `parted disk.img print` and a joined folder name with a
  trailing slash.
- aws-guard 0.19.0, terraform-guard 0.16.0: check the command a
  `preview_start` runs from `.claude/launch.json` like a shell's, and deny one
  whose configuration cannot be read.
- tf-lint 0.17.0: finds the token formats the secrets lane added in pass 5
  (OpenRouter, Bedrock, Terraform Cloud, Pulumi, Stripe webhook, Atlassian,
  xAI, Perplexity, Replicate, Twilio, Telegram, New Relic, Sentry), an Azure
  SAS URL's signature and a base64 private key (`client-key-data`).
- aws-guard 0.19.0: reads a terminal command in its own folder
  (`run_in_terminal`'s `cwd`), and treats a reused terminal tab as a folder it
  has not seen, so a change to the AWS CLI alias file from inside `~/.aws` is
  denied there too.
- secret-read-guard 0.17.0, commit-secret-guard 0.9.0: read the built-in
  browser's `preview_start` (and the cloud-linked `mcp__remote-devices__` one), which runs the command its `.claude/launch.json`
  configuration names (through the shared parser's `launchCommandOf`): a
  launch that reads a credential file or commits a secret is denied, a
  configuration that cannot be read is denied, a url alone runs.
- egress-guard 0.8.0, config-guard 0.8.0, done-check 0.6.0: the browser
  pane's `preview_start` is read as the shell line its `.claude/launch.json`
  configuration runs (`launchCommandOf`): egress-guard taints on a download
  in it and denies a send from it once tainted, config-guard denies one that
  changes a guarded file or runs `claude` without its guards, and done-check
  counts one that is a test or build; a url alone runs nothing and passes,
  and a configuration that cannot be read is denied (done-check skips it).
- shared parser (aws-guard 0.18.0, commit-secret-guard 0.8.0, config-guard 0.7.0,
  destructive-guard 0.6.0, egress-guard 0.7.0, done-check 0.5.0, secret-read-guard
  0.16.0, supply-chain-guard 0.13.0, terraform-guard 0.15.0), Dec 16 audit pass 4: a
  cmd `for` loop's body is read once per item of a plain list, and its variable
  pasted into the program word is read as filled in (`cmd /c "for %i in (x) do
  %iy ..."`, `%~i`, `%%i`, any character as the variable, `for /f`, carets and
  `,;=` as separators); `Start-Process` reads its program and (`-FilePath:x` too)
  `-ArgumentList` items, by name or by place, as one command line
  (`Start-Process pwsh -ArgumentList '-c','...'`).
- shared parser (aws-guard 0.17.0, commit-secret-guard 0.7.0, config-guard 0.6.0,
  destructive-guard 0.5.0, egress-guard 0.6.0, done-check 0.4.0, secret-read-guard
  0.15.0, supply-chain-guard 0.12.0, terraform-guard 0.14.0), Dec 16 audit pass 3:
  `builtin` before a wrapper (`builtin exec aws ...`, `builtin command ...`) and
  .NET's `[Diagnostics.Process]::Start('prog', 'args')` and a `ProcessStartInfo`
  (made from both, or given `FileName` and `Arguments` in either order; one
  set to anything but a plain string denies) are followed. A script written and
  run by an interpreter (`cat > x.cjs <<EOF ... EOF; node x.cjs`) is handed to it
  as code and no longer also read as a shell script, unless a shell, `source`
  or a runner on the line could run it too. `set_FileName`/`set_Arguments` count.
  New export `launchCommandOf` gives the command a `preview_start` with a `name`
  runs (its `.claude/launch.json` configuration; one that cannot be read denies),
  and `inUnknownFolder` is also true for a `cwd` that is no string.
- secret-read-guard 0.14.0, commit-secret-guard 0.6.0: Dec 16 review, pass 4.
  A `run_in_terminal` call is read in its `cwd` (`type credentials` with
  `cwd: ~/.aws` is denied, `git commit` reads the repo `cwd` names), and a
  reused tab (`tab_id`) as a folder the shell fills in, so a relative path to a
  credential file or a commit there is denied. A file read or recursive search
  through a reused tab is also read as in the home folder, `~/.ssh`, `~/.kube`
  and the AWS token caches (an earlier call may have moved the tab there), so
  `type README.md` with a `tab_id` is denied: pass `cwd` instead.
- prompt-secret-guard 0.3.0, commit-secret-guard 0.6.0, secret-allow-guard
  0.11.0: Dec 16 review, pass 5. Shared `secrets.ts` knows OpenRouter, AWS
  Bedrock, Terraform Cloud, Pulumi, Stripe webhook, Atlassian, xAI,
  Perplexity, Replicate, Twilio, Telegram bot, New Relic and Sentry tokens,
  Azure SAS URLs and a base64 PEM key (kubeconfig `client-key-data`), and an
  AWS secret key labelled with spaces (`Secret access key:`, `aws configure`'s
  `[None]:`) or in backticks. commit-secret-guard denies a `-F` message or
  patch file whose path the shell fills in (`-F "$TMPDIR/msg.txt"`).
  secret-read-guard 0.14.0 also guards sops' age keys, podman's and helm's
  registry logins, `client_secret*.json`, `*.p8` keys, Copilot, Gemini and
  Firebase CLI tokens, and NuGet, pip, Composer, fly and Stripe CLI configs.
- egress-guard 0.5.0: reads the terminal tool in the folder its `cwd`
  names, and once tainted denies a push from a reused terminal tab whose
  folder is not known; also denies `git send-pack`, `http-push`, `lfs push`
  and `pre-push`, `svn dcommit`/`set-tree`, `p4 submit`, git config keys
  that run a program (`core.editor`, `filter.*`, `diff.*`, `difftool.*`,
  `trailer.*`, `interactive.diffFilter`, `gpg.*`), remote execution
  (`Invoke-Command`, `Enter-PSSession`, `Invoke-WmiMethod`, `winrs`), and COM
  HTTP objects, WebSockets and `Ping` with a payload; a cloud copy,
  `gh release download`, `gh pr checkout`, a certutil or BITS download and
  another session's details now taint; computer use's screenshot and zoom,
  the browser's tab list and the artifact guide no longer count as sends.
- config-guard 0.5.0: reads the terminal tool in the folder its `cwd`
  names, and from a reused tab whose folder is not known denies a command
  that would change a guarded folder if run there, and any git that writes;
  also denies `claude --permission-prompt-tool`, `--plugin-url` and
  `--agents` that turn checks off or whose value the shell fills in, an agent's `hooks` as a quoted key or in
  a flow mapping, and computer use that types or pastes a guarded path.
- done-check 0.3.1: a `--version`, `--help`, `--collect-only` call or a lookup
  (`command -v pytest`, `which eslint`) no longer counts as a check.

- destructive-guard 0.3.0: also denies SQL piped in with a `;` inside its
  quotes, a git alias set in the same command (`git config alias.p push &&
  git p --force`), `git push -f -o x`, `git read-tree -u --reset`,
  `git checkout-index -f`, commands run by `git submodule foreach`,
  `git rebase --exec` and `git bisect run`, globs that reach `.git` (`.g*`),
  wildcard-only globs of a home or root folder (`~/?*`), `${HOME%/}`,
  `FileSystem::C:\` and `\\host\C$\` paths, whole-folder deletes after a `cd`
  the guard cannot read or after the delete, `$PWD`, a WHERE that is only in
  a WITH, MySQL `/*! ... */` comments, Mongo `runCommand({drop})` and
  `bulkWrite` wipes, `xargs redis-cli del`, `gh alias set` of a guarded
  command, listings piped through `ForEach-Object` or `xargs` into a delete,
  more code deletes (`(gi ~).Delete`, `DirectoryInfo`, Ruby `rm_rf`, Python
  raw strings), `sgdisk --zap-all`, `nvme format`, `zpool destroy`, a copy
  onto a disk device, `CLAUDE_CONFIG_DIR` or `HOME` set for a nested Claude
  Code, aliases of aliases, `git rebase --exe`/`-ix`, `\\?\UNC\` paths, piped
  SQL through more stages or inside `( ...; )`, Mongo `delete` commands, and
  `DEL` piped into `redis-cli`. Listing deletes no longer match `docker ... ls
  | xargs docker rm`, and long glob and comment scans are linear. A
  whole-folder delete through the desktop terminal is read against its `cwd`,
  and denied in a reused tab whose folder is unknown.
- supply-chain-guard 0.10.0: config files are read after removing a BOM,
  odd spaces, YAML escapes and `? key` forms; also denies unpinned
  `yarn set version`, `corepack use`/`prepare`, `pnpm self-update`,
  `bun upgrade` and `dotnet new install`, `deno x`/`dx` of a bare name,
  `pipx run --pip-args` with packages and `--preinstall`, interpreter code
  that fetches and evals, `curlie`, `Start-BitsTransfer`, `certutil`,
  `DownloadFile` and remote `msiexec`/`mshta`, a saved download run by
  `Import-Module`, registry or index changes through `gem sources`,
  `bundle config mirror`, `poetry source`/`--source`/`config repositories`,
  `pdm config`, `composer config repositories`, `conda config`,
  `dotnet nuget`/`nuget sources`, `npm config set userconfig`, yarn
  `checksumBehavior`, more index variables and `--config-file`/`--config`
  files, `npx x@1.2.3.junk`, 8.3 short names and links onto watched files,
  downloads piped into `wsl`, `tclsh` or `make -f -`, `file://host` shares,
  and a bare install or `uv sync` from another registry.
- aws-guard 0.16.0: reads the command line a job runs with its service's role
  (a Batch job's command, an EMR step's arguments, a SageMaker entrypoint, an
  ECS task definition's or override's command, a CodeBuild project's
  buildspec), including comma lists (`command=aws,iam,delete-role`), `sh -c`
  inside one and a list run by an image whose entrypoint is `aws`, and their
  AWS Tools cmdlets; reads a Step Functions state machine's SDK tasks
  (`aws-sdk:iam:deleteRole`), an EventBridge Scheduler universal target, an
  EventBridge target's input and EC2 user-data; and denies any CodeBuild
  `--buildspec-override`, a job's overrides or steps read from a file, and
  user-data read from a file for an instance given a role.
- tf-lint 0.16.0: finds the 14 token formats commit-secret-guard added
  (Hugging Face, SendGrid, PyPI, Docker Hub, DigitalOcean, Databricks,
  Shopify, Azure client secret, Vault, Doppler, Grafana, Postman, Linear,
  Groq).
- commit-secret-guard 0.5.0: Dec 16 review, pass 3. Reads a git host's API
  commit run from a shell (GitHub contents, git data and GraphQL, GitLab
  repository files and commits, Bitbucket src; by `gh`/`hub`/`glab api`, `curl`, `wget`,
  httpie or `Invoke-RestMethod`): its words with JSON escapes undone and
  base64 decoded, and each body file it names. A body from stdin, a pipe, a
  variable, a substitution, a splat or a curl config file is denied.
- secret-allow-guard 0.10.0: Dec 16 review, pass 2. Warns of the other
  vendor tokens in the shared `hooks/secrets.ts` (Hugging Face, SendGrid,
  PyPI, Docker Hub, DigitalOcean and more), a Stripe test key, `curl -u key:`
  and `-u :key`, `--auth <key>`, `?auth=` and `?sig=` in a URL, an env or
  header named for a PAT, credentials, auth or a cookie, and a helper command
  that only echoes a literal key.
- secret-read-guard 0.13.0: Dec 16 review, pass 2. Denies more CLIs that
  print a stored secret: `chamber read`, `teller sh`, `gopass show`,
  `passage`, `lpass show` and `export`, `keyring get`, `secret-tool lookup`,
  `netlify env:get`, `railway variables` (`vars`), `npm config get` of a token,
  `glab auth status -t` and `firebase functions:config:get`.
- shared parser (aws-guard 0.15.0, commit-secret-guard 0.4.0, destructive-guard 0.4.0,
  done-check 0.3.0, config-guard 0.4.0, egress-guard 0.4.0, secret-read-guard
  0.12.0, supply-chain-guard 0.11.0, terraform-guard 0.13.0), Dec 16 audit pass 2:
  a group, subshell or compound piped or written to a shell (`{ echo ...; } 2>&1 |
  bash`, `for ...; done | sh`, `( ... ) > >(bash)`), a here-string or pipe
  handed to `make -f -` (any spelling, recipe prefixes and `$(shell ...)` too)
  and `hash -p PATH NAME` are read; new exports
  `commandOf` (a `run_in_terminal` `cwd` put before the command as a `cd`) and
  `inUnknownFolder` (true for a reused terminal tab) for guards that judge a
  path by the folder it runs in.
- aws-guard 0.14.0: denies a request signed by hand (`curl --aws-sigv4`,
  `awscurl`) unless it is plainly a read; reads the call after
  `aws-sso-util run-as` and `aws-sso exec`, and a `cli_pager` command line
  set in the same command; and denies deleting EKS clusters, ECR
  repositories and images, Glacier vaults, Lightsail instances, disks and
  buckets, S3 Tables and S3 Vectors buckets, Cognito user pools and SSM
  parameters, and removing a WAF web ACL, a Network Firewall or Shield
  protection.
- terraform-guard 0.12.0: denies an apply in the same command as the plan it
  applies (`terraform plan -out=p && terraform apply p`), `state
  replace-provider -auto-approve`, and an MCP tool confirming a run's apply
  (`action_run` with `action: apply`).
- tf-lint 0.15.0: reads a port, partition, region or setting named by a local
  or a variable's default in the same file (`from_port = local.ssh`,
  `arn:${local.part}:`, `region = var.region`), and finds a public access
  block with a setting left out.
- egress-guard 0.3.0: after taint also denies a `gh issue`/`pr` write aimed
  at another repository by its URL (`gh issue comment
  https://github.com/x/y/issues/1`), `gh project` writes, a push that
  recurses into submodules and `git config push.*`/`submodule.*`, and the
  desktop app's `clear_session`, and a push with an abbreviated
  `--recurse`/`--receive`/`--exec`; a `--body` or `--title` URL is no longer
  read as where a gh write goes; `git remote update`, `npm view`/`info`/
  `search` (an option before the verb too) and a `Read`, `Grep` or shell read
  of another session's transcript (`~/.claude/projects`) now taint.
- config-guard 0.3.0: also denies a drive mapped above a guarded folder
  (`subst`, `net use`, `New-PSDrive`, `mount`), a write to the `.git` of
  the checkout a mod folder sits in (and, for a mod folder in a worktree, the
  repository it shares), git in another worktree of that repository that
  changes what they share (config, remotes, `update-ref`, `worktree
  remove`) while commits and branches there still run, a `.git` file that
  names the live `.git`, an agent, skill or command that turns permission
  checks off or carries its own `hooks:` (YAML escapes decoded), a shell
  command that writes into `.claude/agents`, `skills` or `commands`, and
  `claude --safe-mode`.
- shared parser (aws-guard 0.13.0, commit-secret-guard 0.3.0, done-check 0.2.0,
  config-guard, destructive-guard, egress-guard 0.3.0, secret-read-guard 0.11.0,
  supply-chain-guard 0.10.0, terraform-guard 0.11.0), Dec 16 audit: a command
  that writes a file and names it again to run it (`cat > x.sh <<EOF ... EOF; bash x.sh`,
  `echo "..." > x.ps1; ./x.ps1`, `cat > x.py <<EOF ... EOF; python x.py`,
  a Makefile then `make`) now reads what it writes as a script, and hands its
  heredoc bodies to an interpreter as code; text printf or echo pipes or
  writes to a script is read with its escapes decoded and printf's `%s`
  filled in (`printf 'terr\x61form ...' | bash`); and more programs that run
  the one after them are followed (`setarch`, `arch`, `perf`, `cgexec`,
  `srun`, `sbatch`, `mpirun`, `wine`, `qemu-*`, `apptainer`, `singularity`,
  `concurrently`, `nodemon`, `pcalua`, `ccache`, `rr`, `s6-*`, and others).
  printf's `%c` prints one character, and a printf that loops its format over
  many values is denied past 64 KB of work, and a long chain of `iex` words is
  read in linear time.
- secret-read-guard 0.10.0: Dec 16 review. Denies a recursive search or
  copy of a folder under the home folder that holds a credential file at any
  depth (`grep -r x ~/.aws/cli`, `cp -r ~/.gnupg /tmp`, gcloud's
  `legacy_credentials`), reading GnuPG's secret keys, CLIs that print a
  stored or decrypted secret (`terraform output <secret-named output>`,
  `pulumi --show-secrets`, `pulumi config get` of one, `ansible-vault view`,
  `age -d`, `dotenv list`/`get`, `dotenvx get`, `infisical export`/`secrets`),
  and inline code that prints `.env` through dotenv (`dotenv_values()`,
  `console.log(require('dotenv').config())`), reads a credential file with
  `configparser` or another `.read(`/`.load(`, or fetches the stored AWS keys
  (boto3 `get_credentials()`, JS SDK `fromIni()`). Review fixes: an option
  before the verb, `pulumi config get ns:key`, `pulumi`/`esc env open`,
  `python -m dotenv`, more Node dotenv and SDK spellings (botocore, JS v2,
  Ruby, AWS Tools), `ipython`/`pypy`/`tsx`/`ts-node`, Gpg4win's folder,
  `terraform output private_key_pem`, `rage -di`, `infisical --output-file
  /dev/stdout`; `.read(`/`.load(` are read in interpreter code only.
- commit-secret-guard 0.2.0: Dec 16 review. Reads the commit message (`-m`,
  a heredoc, the `-F` file), `git am` patches and `git commit-tree` of a
  `write-tree`; reads a UTF-16 file without its NULs; denies a GitHub MCP
  `push_files`/`create_or_update_file` call that holds a secret (review: `-aF`,
  `--fil`, `-F - < x`, `$(cat x)`, `git am < x`; a pipe into `-F -` or
  `git am` and `commit-tree` of any tree but a commit's deny); and knows
  Hugging Face, SendGrid, PyPI, Docker Hub, DigitalOcean, Databricks,
  Shopify, Azure client secret, Vault, Doppler, Grafana, Postman, Linear and
  Groq tokens.
- prompt-secret-guard 0.2.0: Dec 16 review. Knows the same new token formats.
- destructive-guard 0.2.0: also denies a nested Claude Code that loads no
  guard (`--bare`, `--safe-mode`, `CLAUDE_CODE_SIMPLE`, a narrowed
  `--setting-sources`, `--settings` that turn hooks or a mod off or name a
  file) or fetches a plugin (`--plugin-url`); `find -delete` or `-exec rm`
  of a root, home, parent or the working folder with no narrowing test;
  deleting a `.git` folder; `robocopy /MIR`/`/PURGE` and `rsync --delete`
  into such a folder; `[IO.Directory]::Delete`, `shutil.rmtree` and
  `fs.rmSync` of one; `ALTER TABLE ... DROP COLUMN`, `DROP OWNED`, a WHERE
  that matches every row (`WHERE 1=1`), a WHERE hidden in a comment (`--`,
  `#`) or string; duckdb, pgcli, mycli, litecli, usql, mysqlsh,
  clickhouse-client and sqlplus; Redis `FLUSHALL`/`FLUSHDB` and MongoDB
  `dropDatabase()`/`drop()`; `gh repo delete`, `gh repo sync --force` and
  `gh api` deleting a repository or deleting or force-moving a protected
  branch; `Remove-Partition`, `blkdiscard`, `mkswap` and `shred` of a `/dev/` device; and
  `git reset --h`.
- supply-chain-guard 0.9.0: also denies a download piped through other
  stages into a shell (`curl x | tee f | sh`, `irm x | Out-String | iex`),
  a download saved and run in the same command (`curl -o i.sh x && sh
  i.sh`, `iwr x -OutFile i.ps1; ./i.ps1`), `iex` of a decoded download,
  `gh extension install` without `--pin` to a full commit and `gh extension
  upgrade`, a registry or index set by `npm`/`pnpm`/`yarn config set` or
  `pip config set` or written to `.npmrc`, `pip.conf`/`pip.ini` or
  `.yarnrc.yml`, `Register-PSRepository` and the like at a URL, pnpm's
  `--dangerously-allow-all-builds` (flag, config, environment or
  `pnpm-workspace.yaml`), `bun pm trust --all`, and `MultiEdit` of a
  watched config file.
- aws-guard 0.12.0: denies Cloud Control writes (`cloudcontrol
  create/update/delete-resource`, which reach every guarded resource type),
  turning off Inspector, Macie, Access Analyzer and Detective or archiving
  their findings, `configservice put-configuration-recorder`, a database
  backup retention of 0 and DynamoDB point-in-time recovery turned off, SSM
  runbooks named for deleting or terminating (run as Automation, by an
  association or by a maintenance window), and SSM documents whose content
  holds a denied call or comes from a file; reads `aws2`, an SDK script
  written and run in the same command, and
  MCP tools: a `cli_command` or `command` line any server is handed, and an
  AWS server's tool named for a denied operation (`delete_user`,
  `delete_resource`) or given a service and operation.
- terraform-guard 0.10.0: denies `cdktf deploy`/`destroy`/`watch` with
  `--auto-approve`, `terraform-bin`/`tofu-bin` (the real binaries under
  setup-terraform's wrapper), state changes no plan shows (`state rm`
  without `-dry-run`, `state push`, `state mv -state-out`, `workspace delete
  -force`, `force-unlock`, also through terragrunt `run`), and MCP tools handed a terraform command line or set to
  auto-apply on an HCP Terraform server.
- tf-lint 0.14.0: open SSH/RDP is found through a world CIDR named by a local
  or a variable's default in the same file, IPv6's `/0` in any spelling, a
  `\u` escape, a dynamic block's `for_each` ports and a protocol in capitals;
  a partition hardcoded through `${"aws"}` or an escape; rotation that is not
  plainly `true`; a negated public access block; an S3 grant to AllUsers or
  AuthenticatedUsers; and a file written as `main.tf.`, `main.tf ` or
  `main.tf::$DATA`.
- egress-guard 0.2.0: after taint also denies a copy or write to a network
  share (`cp x //host/share`, `Copy-Item x \\host\share`, `Write` to a UNC
  path), `gh api` writes that open the session's own repository to someone
  else (made public, a collaborator, deploy key, webhook, transfer, runner),
  `gh repo deploy-key`, `gh ssh-key`/`gpg-key add`, `gh api` with a whole URL,
  a URL the shell fills in handed to any program (`git clone`, `pip install`,
  `Start-Process`, `xdg-open`), `HOME`/`XDG_CONFIG_HOME`/`GH_CONFIG_DIR`/
  `CURL_HOME`, `${env:GIT_DIR}`, `Set-Item Env:`, `SetEnvironmentVariable`,
  `+=` and `$PSDefaultParameterValues`, writes to `~/.curlrc`, `~/.wgetrc`,
  `~/.ssh/config` and gh's config, `curl -H@file`, `whois`, `sshfs`,
  `Test-Connection` and `[Net.Dns]` of a built name, and inline code with a
  URL, `eval`/`__import__`, PHP's `file_get_contents` or Ruby's `open-uri`.
  `RemoteTrigger`, `SendToProject` and an `Agent` with `isolation: remote` are
  denied after taint; MCP resource reads, `ReadNotifications` and
  `FetchInboxMessage` now taint. Also denies after taint: mail clients,
  `getent`, `websocat`, `curlie`, `gpg --send-keys`, tunnels (`ngrok`,
  `cloudflared`, `tailscale funnel`), `gh codespace ssh`/`cp`, a GraphQL
  query the shell fills in, `eval`/`iex` of built code, `net use` and
  `New-PSDrive`, and every `GIT_*` variable but editor, pager, author and trace.
- config-guard 0.2.0: also denies `claude --bare`, `--settings`,
  `--setting-sources`, `--dangerously-skip-permissions` and
  `--permission-mode bypassPermissions` (a nested run without the mods), the
  desktop app's `claude_desktop_config.json`, a path spelled
  `$CLAUDE_CONFIG_DIR` (any spelling), an MCP tool that writes a guarded
  path (under any key, read verbs with a write word count as writes), a
  session's permission mode set to bypass, `node .../claude-code/cli.js
  --bare`, and setting
  `CLAUDE_CODE_SIMPLE`, `DONE_CHECK_WARN` or `DONE_CHECK_COMMANDS`.

- egress-guard 0.1.0: new mod. Once untrusted content enters a session
  (WebFetch, WebSearch, an MCP result, a download, `git clone`, a `gh` read,
  a file read outside the project), it denies sending data out (HTTP sends,
  raw sockets, ssh/scp, shell-built DNS names, package publish, `gh gist`,
  `gh api` writes, `git push` to a URL that was not a remote at session
  start, `git remote add`, network code in interpreter one-liners, MCP tools
  not named for reading) except to the session's own git remotes and
  `EGRESS_GUARD_ALLOW`, until the user types `/egress-release`. Network
  calls that read a reply and every `git pull`/`fetch` taint too; the
  allowlist (push URLs and `EGRESS_GUARD_ALLOW`) is fixed at session start.
  Known limits: data in a GET's URL, a script written then run, and
  `gh issue`/`pr comment` on the session's own repository are not denied.
- commit-secret-guard 0.1.0 (new mod): denies a git commit whose added lines
  hold an AWS access key, a private key or an API token (tf-lint's formats, in
  a shared `hooks/secrets.ts` whose copies `npm test` checks), in every repo a
  `cd` or `git -C` in the command names, with `-a`, paths, a `git add` in the
  same command, aliases and a merge in progress. Names the file and the
  format, never the value, and fails closed when it cannot check.
- prompt-secret-guard 0.1.0 (new mod): drops a submitted prompt that holds an
  AWS secret access key, a private key or a GitHub, GitLab, npm, Slack,
  Anthropic, OpenAI, Stripe live, Google, Azure storage or Supabase token
  before the model sees it, naming the kind and its line and column, never
  the value. Its formats come from tf-lint, kept in a shared
  `hooks/secrets.ts` that `npm test` checks is identical in every mod that
  carries it.
- aws-guard 0.11.0, commit-secret-guard 0.1.0, destructive-guard 0.1.0,
  prompt-secret-guard 0.1.0,
  secret-allow-guard 0.9.0, secret-read-guard 0.9.0, supply-chain-guard 0.8.0, terraform-guard 0.9.0,
  tf-lint 0.13.0: an opt-in
  decision log. `GUARDRAILS_LOG=1` (or a folder under `~/.claude`) appends one JSONL
  line per deny and warning, with the session, mod, version, a stable rule
  id, tool, decision, the reason shown and the command or path judged,
  redacted; `GUARDRAILS_LOG_VERBOSE=1` adds allows. Every deny path has a
  rule id. One file per session and mod, rotated at 256 KB, 200 files kept.
  A logging failure never changes a decision. The helper is
  `hooks/decisionlog.ts`, a copy in every mod that `npm test` checks match.
- done-check 0.1.0: a new mod. On `Stop` and `SubagentStop` it reads the
  transcript and, when the turn changed project files (not docs) and no
  test, build, lint or typecheck passed after the last change, sends the
  turn back once to run one or say plainly that the change is not verified.
  `stop_hook_active` keeps it from looping; `DONE_CHECK_WARN=1` only logs;
  `DONE_CHECK_COMMANDS` adds checks. It fails open.
- done-check 0.1.0: carries a copy of decision-log's `hooks/decisionlog.ts`
  (PR #117 adds it to the other mods and checks the copies match); with
  `GUARDRAILS_LOG` set, each block (`no-check`, `check-failed`) and warning
  is logged with the changed file's masked path, never the transcript.
- destructive-guard 0.1.0 (new mod): denies irreversible commands through
  the shared parser: force pushes and deletes of main, master and release
  branches, `git reset --hard`, whole-tree `checkout`/`restore`, `git clean`,
  history rewrites and reflog/object pruning; recursive deletes of a root,
  home, parent or top-level folder (also when an empty variable leads the
  path); `chmod -R 777`, `mkfs`, `dd of=/dev/…`, `format`, `diskpart`;
  `DROP`, `TRUNCATE` and unbounded `DELETE`/`UPDATE` sent to a database
  client; and Claude Code started with its permission checks off. A force
  push to a named feature branch, `--force-with-lease` included, runs.
  Also `git stash clear`/`drop`, `git worktree remove --force`, `git rm -f .`,
  `wipefs`, writes onto a disk device and `diskutil eraseDisk`, a whole-folder
  delete after a `cd` home or to a root (or with no `cd` at all), and a
  listing piped into `Remove-Item`.
- repo: `.gitleaksignore` lists the test tokens on other open PR branches,
  as the shared secret scan reads every branch.
- config-guard 0.1.0 (new): denies the agent changing its own guardrails, by
  file tool or shell: Claude Code settings (user, project, managed,
  `CLAUDE_CONFIG_DIR`), `~/.claude.json`, `.mcp.json`, hook and mod code
  (`~/.claude/hooks`, `~/.claude/plugins`, a project's `.claude/hooks`, every
  `CLAUDE_CODE_PLUGIN_DIRS` folder), the guard decision log folder, shell startup files and PowerShell
  profiles; `claude plugin`/`mcp`/`config` changes; git that changes a live
  mod checkout; and setting `CLAUDE_CODE_PLUGIN_DIRS`, `CLAUDE_CONFIG_DIR` or
  `SECRET_READ_ALLOW`, `EGRESS_GUARD_ALLOW`, `GUARDRAILS_LOG` or
  `GUARDRAILS_LOG_VERBOSE`. Paths are matched across case, `..`, home variables,
  8.3 names and links. Built from self-guard (removed in #71), narrowed to
  guardrail files so memory, plans and `CLAUDE.md` stay writable; it protects
  clone installs, which managed settings do not reach.
  `examples/managed-settings.json` enables it.
- repo: `npm test` retries a mod once when its only failure is the engine's
  "the file did not load", also when the mod's other test files passed (main
  CI run 49191602091 failed on that in supply-chain-guard).
- secret-read-guard 0.9.0: the Grep tool without a glob, and `rg`, `ag`,
  `ack`, `pt`, `ugrep -r` and `git grep` in a shell, list the folder they
  search and are denied when it directly holds a credential file, as
  `grep -r` is; `.gitignore` is no longer trusted to leave it out (a folder
  that is no git work tree, a tracked `.env`). `SECRET_READ_ALLOW` ignores a
  glob that opens `.env` anywhere or more than one kind of credential file
  (`*`, `**`, `.env*`, `~/**`) or has a wildcard in a folder name, since a
  repo's `.claude/settings.json` can set it. rg's `-g` globs are applied in
  order, the last match deciding, and `git -C dir grep` lists `dir`.
- repo: RELEASE_CHECKLIST.md marks v0.12.0 released.
- repo: an OpenSSF Scorecard workflow and README badge; SECURITY.md links the
  private vulnerability report form.

## 0.12.0 (2026-12-12)

Dec 11 security audit, round 1: 127 confirmed bypasses closed across all six
mods (aws-guard 0.10.0, secret-allow-guard 0.8.0, secret-read-guard 0.8.0,
supply-chain-guard 0.7.0, terraform-guard 0.8.0, tf-lint 0.12.0). Every fix
has a must-deny test in a new `hooks/*-dec11.test.ts` file next to the
nearest must-allow commands.

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): follows ~40 more program runners (wt, conhost, bwrap,
  gosu, tini, rlwrap, psexec, socat, wmic, forfiles, ...), reads the joined
  command line of eval, ssh, watch, parallel, wsl, `cmd /c` (also glued
  `cmd /cprog`), `pwsh -c` and tmux, fills `sh -c SCRIPT NAME ARGS`
  positionals, ends a heredoc only on the exact tag line and reads `<<\EOF`
  and `<<"E"OF`, keeps quotes inside `"$( )"` from hiding the rest of a line,
  follows `& ( … )`, the PowerShell `function:` drive and `Set-Alias -Force`,
  reads pipes into `{ }`, `( )` and compound commands, `> >(bash)`, cmd, nu
  and make reading a heredoc, and zsh's `if [[ … ]] prog`. It denies a glob in
  the program word, a function whose body is not `{ }` or `( )`, a
  `command_not_found_handle`, and reads every string as a command on a line
  with arithmetic, `let`, `[[ -eq ]]`, `${!x}`, `${x@P}`, PS0-4,
  PROMPT_COMMAND, BASH_ENV, WScript.Shell or Win32_Process.
- terraform-guard: denies an apply or destroy whose subcommand comes from a
  variable, `$_`, splat, `%var%`/`!var!` or a glob, and `-auto-approve` with no
  subcommand written; a glob that bash can expand to `-auto-approve`; a pipe
  into a quoted or escaped destroy; same-command copies by rsync, link, scp,
  cat, tee, dd, `hash -p`, fsutil, a glob source, `=terraform`, whence or
  inline code; npm exec/x, go run, envdir, chpst, 8.3 names, nix/pkgx/go
  module refs; container runs of any image whose words hold apply/destroy and
  `-auto-approve`; command lines in GIT_SSH_COMMAND, GIT_EDITOR, PAGER,
  EDITOR, LESSOPEN and make/just `--eval` or stdin recipes; a destroy with
  `-auto-approve` written elsewhere in the command (terragrunt.hcl
  extra_arguments); and the legacy `destroy -force`.
- aws-guard: denies dangerous parameters supplied by `$PSDefaultParameterValues`;
  reads SDK code after Python NFKC and JS `\u` escapes, lower-case .NET SDK
  calls, Ruby `Aws::` and PHP `Aws\`; treats pythonw, pyw, pypy, nodejs and
  php as interpreters and `<( )` code as inline; reads awsv2; denies a
  command naming `~/.aws/cli/alias`; reads SSM associations,
  maintenance-window tasks and ECS run-task/start-task overrides; a cmdlet
  called through `$_` after Get-Command; and adds Redshift, Redshift
  Serverless, DSQL, RDS tenant database and FSx deletes, GuardDuty org admin
  removal, log account policies and destinations, Config resource-type
  disassociation, Security Hub configuration policies, S3 access point and
  multi-region access point policies, and ownership controls that turn ACLs
  back on.
- supply-chain-guard: denies `curl x 2>&1 | sh`, pipes into deno, bun,
  `uv run -`, nodejs and tsx, here-strings and `>( )` into shells, PowerShell
  HttpClient/WebRequest fetches and InvokeScript/NewScriptBlock, command lines
  quoted in `python -c`/`node -e` (also through yarn/npx/pnpm exec node), npm
  options before `exec`, `--cal`, pnpm `-c`, `npm config set force`,
  `uv run <URL>`, cargo/pnpm/Go registry and checksum-off settings (GOSUMDB,
  GONOSUMDB, GOPRIVATE, GOINSECURE), yarnpkg, cargo-binstall, quickinstall,
  pipx/pip option prefixes, pnpm and yarn lockfile-off config files,
  `python -m runpy`, `composer g`, remote `-Source`, conda channel and pipenv
  index URLs, deno serve/test/bench/repl `--eval-file`, `bundle inject`, and
  config file names with a trailing dot or space.
- secret-read-guard: denies the home folder by admin share, volume GUID or
  `~user`; environment dumps behind a wrapper (`nice env`, `bash -lc env`,
  `cmd /d /c set`); PowerShell `Environment::` and `FileSystem::` paths;
  `Out-Host`/`Format-*`/`ConvertTo-*` of a token; `from os import environ`;
  `{a..b}` braces; `kubectl get --raw` on secrets; abbreviated or
  `--cli-input-json` AWS decrypt flags and `-WithD`; `gh auth status
  --show-token=true`; `git-credential-*` helpers; sops/gpg to `/dev/stdout`;
  `git update-index --add` and `git tag -F`; encoded and `?#` `file://` URLs;
  `-Form` with `[IO.FileInfo]`; archiving a folder holding a credential file
  to stdout; `rg -uu`/`--no-ignore` and `git grep --no-index`; `gci | gc`
  without `-Recurse`; `git cat-file --batch`; `ipcsv`, `fhx`; `bash -v`/`-x`
  on a credential file; Send-MailMessage, WebClient.UploadFile and BITS
  uploads; the built-in Artifact and Projects tools; and more MCP path keys.
- tf-lint: the secret check covers every built-in tool that writes or sends
  text (Projects, RemoteTrigger, CronCreate, WebFetch, PushNotification,
  SendUserFile, a remote Agent, ...); tee by any path or wrapper, Tee-Object,
  Export-Csv, `npm set`, `gsed -i`, Ruby and PHP file writes, `->file`;
  keys split by `\`, a continuation or a backtick; Edits that complete a key
  at its border or rely on CRLF/quote normalisation; secret keys in their own
  field (Kubernetes, ECS), with a suffix, or base64-encoded; PuTTY, RFC 4716
  and age private keys and GOCSPX- secrets. Flags quoted workflow keys,
  ARM_CLIENT_SECRET and GOOGLE_CREDENTIALS, generic OIDC trusts with
  wildcards, and a wildcard principal anywhere in a list.
- secret-allow-guard: reads every MCP server string field (headersHelper
  included) and fileSuggestion, key formats across the whole file text after
  JSON unescaping, secret-named values with punctuation or short values,
  `NAME_KEY` values, empty-user `redis://:pw@` URLs, glued name suffixes,
  setx, SetEnvironmentVariable, `os.environ[...] =`, more `login -p` tools,
  `redis-cli --pass`, `-pw`, `ssh-keygen -N`, `zip -P`, and Basic auth.
- Review follow-ups (Codex): tf-lint checks an Edit where the Edit tool
  replaces (exact match first, then each loose match) and decodes a base64
  value the Edit completes; terraform-guard denies a copy glob past 8 stars
  instead of backtracking; aws-guard reads an SSM `--parameters` JSON value
  as its strings and denies a `cli/alias` path only in an `.aws` context
  (`git log -- cli/alias` runs); supply-chain-guard lets GOSUMDB name Go's
  own checksum database; secret-read-guard judges a dotless archive operand
  that is a regular file by its name (`tar -cf b.tar LICENSE` runs).
- repo: RELEASE_CHECKLIST.md marks v0.11.0 released.
- secret-read-guard (tests): the 64 KB timing test runs each command and tool as
  its own test, so 32 calls no longer share the engine's 5 s limit on CI.
- repo: Claude Code dev dependency 2.1.332 to 2.1.335 (#101) and the GitHub
  Actions group (#100).
- repo (tests): the 64 KB timing tests in terraform-guard and
  supply-chain-guard judge the fastest of up to 3 tries, still under 1 s, as
  a mod's test files compete for CPU on CI.
- README: the install snippets pin v0.12.0.

Dec 11 security audit, round 2: 131 more confirmed bypasses closed (10
rejected). Round 2 ships with round 1, so the versions above stand. Each fix
has a must-deny test in `hooks/audit-dec11.test.ts`, `parser-dec11-r2.test.ts`
or `repo-dec11.test.ts`.

- aws-guard, secret-read-guard, supply-chain-guard, terraform-guard, tf-lint:
  Cowork's shell tool `mcp__workspace__bash` is checked like Bash; it ran
  every command unchecked before.
- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): reads a substitution or `$@`/`$*` glued into the program
  word; cuts `$'...'` at a NUL; reads `$'EOF'` heredoc tags and refuses a tag
  with `(` or a `$( )`, backtick or `<( )` left open on a heredoc's first
  line; reads heredocs, here-strings and pipes into a shell the line names
  (`$SHELL`, `` `which bash` ``) or a program that starts one (`sudo -s`,
  `su`, `ssh host`, `wsl`, `aws-vault exec`, `script`, `at`); reads fd
  here-strings and bodies saved on an fd; reads cmd's `%VAR:~a,b%`,
  `%VAR:x=y%`, `for /f ('cmd')` and `/c` glued after another switch; follows
  ShellExecute's argument string, PowerShell's `alias:` drive, function and
  alias chains up to four levels, `Name=command` values (`ssh -o
  ProxyCommand=...`) and hashtable keys added by `.Add`/`.set_Item`/`.Insert`
  before a splat; takes `<# #>` as a comment only outside strings.
- terraform-guard: an empty plan-file argument (`terraform apply ''`) is no
  plan; a destroy fed by a pipe is denied when its verb comes from `set --`,
  an alias or a variable written before the pipe; a house container image
  that runs destroy gets the full checks (TF_CLI_ARGS env, piped answer,
  `-force`); more interpreters (pypy, pythonw, R, luajit, tsx, ...), escaped
  and versioned binary names, prefixed pager/editor variables, git
  filter-branch/`--upload-pack`/`grep -O`, sed's `e` command in every
  spelling, awk `system()` between division slashes, cmd's `%i`/`%1`, more
  copiers of the binary and .NET process starts are read.
- aws-guard: denies Security Hub V2 (OCSF) suppression; decodes JSON `\u`
  escapes and string escapes in inline code; treats `http(s)://` parameter
  values as unread; reads command lines other programs carry (git `-c`/exec
  hooks, schedulers, PAGER/EDITOR, `tar --to-command`, make, vim, expect);
  reads a same-command copy or link of aws; reads any container run that
  names a guarded service and a denied operation; denies SDK removal methods
  whatever the resource is called, `python -m runpy awscli`, cmd substring
  expansions, a cmdlet reached by a wildcard `Get-Command` lookup, and
  MemoryDB, Keyspaces, Timestream, Lightsail, ElastiCache and OpenSearch
  deletes.
- supply-chain-guard: 22 fixes, among them unknown npm runner options before
  the package, installs through an argument list in inline code, more tool
  entry points (uvw, composer.phar, go1.x.y), `--no-require-hashes`, cargo
  aliases, `bun c`/`bun up`, managers run through `deno run` or `gem exec`,
  `npm audit fix -qf`, downloads piped through more wrappers, groups and
  PowerShell eval sinks, wget2 and `gh api` fetchers, conda/pixi channels off
  a well-known list, registries set in the environment, lockfile-off switches,
  pnpm-workspace.yaml in YAML flow form, and a CRLF `.npmrc` Edit.
- secret-read-guard: 35 fixes, among them Grep tool globs (which turn
  `.gitignore` off), `git add -f`, `scp -r`/`rsync`/`Compress-Archive`/
  `robocopy` of a folder holding a credential file, case-sensitive exclude
  filters, NT object-manager paths (`\??\C:`), `${HOME%/}`, more credential
  and history folders, `.env~` backups, a program named by `$(...)` or a
  variable, `file:` URL respellings, a saved plan's `tfstate` member, more
  secret-injecting runners and printers, and more CLI and AWS Tools commands
  that print a stored or new credential.
- tf-lint: a writer is read through shell quotes and escapes (`t''ee`,
  `Set-`Content`), plus `tee.exe`, `sed --in`, `npm c set`, `epcsv` and
  `cp -t DIR /dev/stdin`; a key written with a character escape or as base64
  anywhere is decoded; `secret_key` is read apart from its value; an Edit that
  fills in a Kubernetes or ECS env value beside a secret name is denied; Slack
  `xoxe-` and more GitLab token prefixes; Monitor's WebSocket url. Lint:
  workflow input names in any case, `secrets` anywhere in a `${{ }}`,
  `$${` and heredoc `/*` no longer hide rules, heredoc bodies and strings no
  longer satisfy a setting, OIDC `:sub` only under StringEquals/StringLike,
  and `aws_lambda_permission` with `principal = "*"`.
- secret-allow-guard: scans the `.mcp.json` of every folder above the
  session's; reads suffixed secret names (`DB_PASSWORD_PROD`) and `SSHPASS`-
  style names; more password flags and name-then-value setters, short-option
  clusters, `az keyvault secret set --value`, SecureString parameters,
  user:pass URLs with `'` or `/`, PuTTY/SSH2/age keys, dotted `*_KEY` values
  and unquoted `ConvertTo-SecureString`.
- Round 2 review follow-ups (Codex): tf-lint checks Cowork's shell for a
  literal key sent out (as before the shell route) and runs Write's full
  content check, base64 included, on shell writes; secret-read-guard keeps
  listed names as spelled so case-sensitive excludes match the real file
  (`--exclude=.env` no longer leaves `.ENV` out), checks only the archive
  operand of `unzip` for a saved plan, and lets `git add -f -u` run; the
  shared parser denies a function chain it cannot finish (deeper than its
  names, or a cycle); secret-allow-guard reads a password flag placed first
  (`xfreerdp /p:`, `ldapsearch -w`); supply-chain-guard reads only the
  receiving stage of a download pipe; aws-guard finds git's subcommand
  before reading its arguments as code (`git grep ... -- config` runs).

## 0.11.0 (2026-12-08)

Fixes and new denies from the Dec 8 audit and two review rounds. Mods:
aws-guard 0.9.0, secret-allow-guard 0.7.0, secret-read-guard 0.7.0,
supply-chain-guard 0.6.0, terraform-guard 0.7.0, tf-lint 0.11.0. Each guard
now denies more, so a command that ran before can be denied; the ones you
are most likely to notice are the first three lines below.

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): `docker exec`, `docker run`, `docker compose run` and
  `kubectl exec` (also podman, nerdctl, oc) are read like `sudo`, so
  `docker exec app npm install x` and `docker run hashicorp/terraform
  destroy -auto-approve` are denied; a plain `docker run img` with no guarded
  program runs. Also followed as wrappers: csh, tcsh, ash, mksh, yash and
  posh, gtimeout and the other Homebrew `g` tools, run0, zsh's `nocorrect`,
  `noglob` and `repeat`, cross-env, env-cmd, pkgx, hyperfine, watchexec,
  prlimit, setpriv, nu, and the credential runners saml2aws, aws-okta,
  awsume, assume, granted, chamber, infisical, dotenvx, teller, sops, nix,
  devbox, aws-sso, aws2-wrap, aws-runas, envconsul and summon. A wrapper's
  script glued to a short option (`env -S'...'`, `su -c'...'`) is read.
- Shared parser: it follows names the command sets itself: a variable set to
  command text (`F=-auto-approve; terraform destroy $F`, `c='npm install
  x'; eval "$c"`), arrays, `set --`, `${F:-}`, a hashtable handed on by a
  splat (`Stop-EC2Instance @p`), an alias or function (`n() { npm "$@"; };
  n install x`), and a program found by `Get-Command` (`& (Get-Command
  terraform).Source destroy`). A word is split on an expansion glued inside
  it (`terraform${IFS[0]}destroy`).
- Shared parser: bash 5.3's `${ cmd; }` and `${| cmd; }`, backtick
  substitutions across lines, `X+=v` and `a[i]=v` before the program, `<&n`
  redirections, unquoted `$IFS`, a `#` glued to `}`, `{`, `)` or a CR, and a
  heredoc opened inside arithmetic are read; PowerShell Unicode quotes and
  dashes, here-strings, `[scriptblock]::Create`, `-ArgumentList` before
  `-FilePath` and a splat are read; cmd's `%V%` and `!V!` count as a fill.
  A function-name pattern no longer takes seconds on a long line of dots.
  A long line of thousands of words is no longer re-read once per program a
  guard looks for, so a 64 KB command is checked in about a third of the time.
- terraform-guard: denies a `TF_CLI_ARGS` value built in pieces (`+=`, `[0]=`,
  PowerShell `+`, `[char]`, `-replace`, `-join`) or written by `printf -v`,
  `read` or a nameref, and `eval "$N=..."` under `set -a`, on a command with
  an apply or destroy. `TG_ALL` and `TG_GRAPH` count as terragrunt's
  `--all` and `--graph` on a destroy; `--all=true`, `run-all`, `graph`,
  `destroy-all` and `stack run` behind flags are found.
- terraform-guard: reads terraform run in a container (`docker`, podman,
  nerdctl, finch, devcontainer of the terraform, OpenTofu or Terragrunt image
  also with a `$VAR` tag, `--entrypoint terraform`, a compose service,
  `docker exec`, `kubectl exec`, and a `sh -c` line inside), and terraform
  run from awk's `system()`, at, batch, crontab, schtasks or a scheduled
  task, git (`-c core.editor=`, an alias, `rebase --exec`, `submodule
  foreach`), GNU sed's `e`, tar's checkpoint action, .NET `Process.Start`,
  WMI and `[scriptblock]::Create`. Strings joined where they stand
  (`'terra' + 'form'`) are read joined. Versioned binary names
  (`terraform_1.9.8`, `tofu1.8`) and a terraform copied or linked under
  another name in the same command are matched. `& (Get-Command terraform)
  destroy -auto-approve` is denied. Long runs of repeated function and alias
  definitions no longer take seconds.
- aws-guard: denies the bare `aws configure` wizard (static keys from piped
  or heredoc stdin written to disk); `list`, `sso`, `get` and the other
  subcommands run.
- aws-guard: denies aws CLI calls started from code an interpreter runs
  (python, node, deno, bun, ruby, perl, php, awk, Rscript, lua and others:
  subprocess, `os.system`, `execSync`, awscli's clidriver, runpy), from
  .NET `Process` in PowerShell, and inside SSM Run Command, Session Manager
  and ECS Exec commands, AWS Tools cmdlets sent there included. A
  `--dry-run` or `help` inside code does not allow the call. AWS .NET SDK
  calls typed into the PowerShell tool are read whatever form the type name
  takes. An abbreviated `--no-dry-run` (`--no-d`) cancels a trusted
  `--dry-run`.
- aws-guard: new denies: public S3 object ACLs (`s3 cp`, `sync`, `mv`,
  `s3api put-object`, `put-object-acl`, `copy-object`, `create-bucket`,
  `create-multipart-upload`, and the matching cmdlets; an ACL value the
  shell fills in too); sharing EBS snapshots, AMIs and RDS, DocumentDB or
  Neptune snapshots with `all`; DocumentDB, DocumentDB Elastic, Neptune and
  Neptune Analytics database, graph and snapshot deletes; deleting log
  subscription and metric filters; archiving GuardDuty findings
  (`archive-findings`, `Backup-GDFinding`); suppressing or archiving
  Security Hub findings; and Security Hub automation rules that suppress.
  Cmdlet names were checked against the AWS Tools reference.
- supply-chain-guard: a download piped or substituted into a shell or
  interpreter is denied (`curl x | sh`, `irm x | iex`, `bash <(curl x)`,
  `iex (irm x)`, across lines, `|&`, groups, `sudo -u`, fish, cmd, php,
  `[scriptblock]::Create`, WebClient, xh and httpie). `curl | jq` and
  `VAR=$(curl ...)` still run.
- supply-chain-guard: `cargo install` needs `--locked` and an exact version,
  or `--git` with a full `--rev`; `cargo add` needs `crate@=x.y.z`;
  `cargo binstall` needs an exact version. A remote registry or index is
  denied even with an exact version on a runner (npx, `npm exec`, dlx,
  bunx, uvx, pipx run, pixi exec, also before the verb and in
  `npm_config_registry`, `UV_INDEX_URL`, `PIP_INDEX_URL` and similar) and on
  cargo, gem, bundler, dotnet, dnx and nuget installs.
- supply-chain-guard: new install checks for pipenv, pdm (also `self add`),
  rye, pixi (global too), deno (`add`, `run`, `eval`, the implicit `deno
  npm:x`), bundler, `gem exec`, `yarn plugin import`, volta, Install-Module
  and its siblings (`isres`, `Update-Module`, `Install-Package`),
  `dotnet add package`, `dotnet tool install` and `exec`, `dnx` and `nuget
  install`. Each needs an exact version.
- supply-chain-guard: npm quirks are read: options before the verb (`npm
  --package-lock false install`), abbreviations (`--shrinkw=false`, `--y`),
  the `shrinkwrap` alias for package-lock, camelCase verbs (`npm
  installTest`), the last of `--no` and `--yes` winning, `npm exec
  --no-install` (only npx reads that), and a verb or tool word with a shell
  expansion in it (`npm i${X:-} evil`, `"$@"`). npm, npx, pnpm and yarn
  entry scripts run through node, bun or deno are read as those tools.
- supply-chain-guard: `npm run build:$ENV`, `pnpm exec ./bin/$TOOL`, `pnpm
  --filter @web ...`, `nuget install -OutputDirectory x packages.config`,
  pinned `jsr:` subpaths, exact Go toolchain bumps (`go@1.22.0`, release
  candidates) and text that mentions `shrinkwrap = false` run.
- secret-read-guard: denies more calls that print a stored or new credential:
  `az keyvault secret show`, az key and connection-string listings,
  `gcloud secrets versions access`, `kubectl create token`, `vault login`,
  `security find-generic-password -w`, `Get-Secret -AsPlainText`, `bw get`,
  `pass show`, `doppler secrets`, `gpg -d` to stdout, `heroku config`, and
  the aws redshift, `ec2 get-password-data`, lightsail, `iam
  create-access-key` and apigateway `--include-values` calls. A credential
  variable used by `curl -v`, `wget -d`, `http -v` or under `set -x` is
  denied.
- secret-read-guard: guards more credential files (cargo, Databricks,
  s3cmd, boto, Pulumi, RubyGems, rclone, wrangler, hub, glab, Gradle, Maven,
  .NET user secrets) and shell and REPL history. It follows more readers and
  copiers (`yq`, `zip`, `7z a`, `git grep`, `fast-export`, `xargs -a`, `fd
  -x`, `${C:\path}`), uploads (`gsutil`, `gcloud storage`, `az storage`,
  `azcopy`, `rclone`, `s5cmd`, httpie) and whole-environment dumps (`env -u
  X`, `docker exec ... env`, `ssh host env`, `ps e`, `wmic environment`). It
  reads a script a shell is handed for an input redirection, 8.3 short names,
  and `env -C`, `sudo -D` and `pwsh -WorkingDirectory`. MCP tools,
  `ReadMcpResourceTool` and SendUserFile handed a credential path are
  checked; open-in-editor and reveal tools run.
- secret-read-guard: no longer denies `${NAME:+text}`, PowerShell presence
  checks such as `if ($env:TOKEN) { "set" }`, source files named like
  `app.env.ts`, `git diff dev~1`, or `docker volume create env`. Chdir-heavy
  64 KB inputs run in under 400 ms.
- secret-allow-guard: warns of a secret under a quoted name (`"password":
  "..."` in a JSON body, a PowerShell hashtable, a Python dict), after a
  prefixed flag (`--admin-password`, `--client-secret`, `--account-key`,
  `-Password`, `Set-Secret -Secret`) with the value after a space, `=` or
  `:`, as a raw Authorization value, in `gh secret set --body`, `sqlcmd -P`,
  `mongo -p`, `ConvertTo-SecureString '<literal>' -AsPlainText`, a `$'...'`
  literal, and a numbered name (`API_KEY_2`). It also scans hook commands,
  the status line and the `apiKeyHelper`, `otelHeadersHelper`,
  `awsAuthRefresh` and `awsCredentialExport` helpers. It no longer flags
  `CLAUDE_CODE_API_KEY_HELPER_TTL_MS` or other names ending `_ms`, `_ttl`,
  `_secs`, `_seconds` or `_timeout`, `docker run -p 27017:27017 mongo`, or a
  quoted name ending `_id`, `_name`, `_method` or `_url`.
- tf-lint: an Edit that fills in a secret value next to a name already in
  the file is denied (the file is read with the edit applied). A shell write
  that names the secret access key, `~/.aws/credentials` or `~/.aws/config`
  and carries a bare 40-character secret is denied, also with a sed-escaped
  `/`. Keys in `git commit` and `git tag` messages, in any `gh` command, and
  in text piped to `cp /dev/stdin` are denied. Every Edit now reads its file
  once before it runs.
- tf-lint: Terraform written from a shell gets the same warnings as a Write
  (heredoc, redirect, `tee`, `Set-Content`, `WriteAllText`), and each named
  Terraform file is read before and after `sed -i` or `perl -pi` for what it
  added.
- tf-lint: new warnings for the AWS-managed `alias/aws/s3` and `alias/aws/ebs`
  keys, an S3 public access block setting turned off, a public canned bucket
  ACL, and a GovCloud S3 backend or `terraform_remote_state` without
  `use_fips_endpoint = true`. No longer warns on a network ACL rule that
  denies SSH or RDP, an egress list in attribute syntax, or `enable_key_rotation
  = "true"`. List-form `.tf.json` resources are read, and `*_pass`, `*-pass`
  and `*passwd` names count as secrets.
- repo: `scripts/test-all.mjs` runs the pinned Claude Code binary directly
  (no shell, no DEP0190 warning, never a different `claude` from PATH) and
  retries a mod once when the engine reports "the file did not load"; a real
  test failure is still fatal.
- Shared parser (from the Codex review): `docker`, `kubectl` and the other
  container runners are followed to `exec`/`run`/`debug` past any number of
  global options, and a long quoted assignment is split in linear time.
- secret-read-guard (from the Codex review): a lone quoted word inside a script
  handed to bash is read as a program, and a wildcard in a folder that exists
  but cannot be listed is denied.
- tf-lint (from the Codex review): an Edit of a file that exists but cannot be
  read is denied, and a 40-character key with slashes counts as a path only
  when it is a whole path word.
- Shared parser (from the Codex confirm pass): `oc rsh` is followed into the
  program it runs, and a line that names the same program in many places is
  read within a word budget per call (past it, the line is denied).
- secret-read-guard (from the Codex confirm pass): a PowerShell line ending in
  a comma keeps the quoted word on the next line as a program, and the message
  for an unlistable folder names a recursive search as well as a wildcard.
- tf-lint (from the Codex confirm pass): a key hidden in a sed or perl `s`
  command with any delimiter or an `I`/`M` address flag is denied, a key
  behind a stripped folder prefix is denied, an Edit whose file cannot be
  read is denied (no `exists` fallback), and long path words are checked in
  linear time. A key split or ended by a shell escape or line continuation,
  or followed by a `$VAR` that may expand to nothing, is read whole.
- repo: `test-all.mjs` retries only a run that reported no test results, and runs
  the platform's native Claude Code binary (npm 11 skips the postinstall that
  copies it over the `bin/claude.exe` placeholder).
- repo: Claude Code dev dependency 2.1.328 to 2.1.332 (#95). It passes on Linux CI
  once test names are short (next line); before, two mods' runs ended with no report.
- repo: test names hold a long command's first 200 characters and its length, which
  cuts the test report from 4 MB to 0.8 MB.
- repo: `v*` tags are protected by a ruleset (no deletion, update or force
  move) and releases are immutable.
- repo: RELEASE_CHECKLIST.md marks v0.10.2 released.
- README: the install snippets pin v0.11.0 (they pinned v0.7.0). The managed
  baseline now says supply-chain-guard is left out on purpose. "Still open" is
  rewritten for this release.

## 0.10.2 (2026-12-01)

Fixes from the review of 0.10.1. Every line closes a way past a guard or a
documented gap; nothing that was denied now runs, except the three
glued-option readings listed under supply-chain-guard. Mods: aws-guard
0.8.4, secret-read-guard 0.6.4, supply-chain-guard 0.5.4, terraform-guard
0.6.4, tf-lint 0.10.1 (secret-allow-guard unchanged at 0.6.1).

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): `uv`, `poetry`, `conda`, `mamba`, `micromamba`, `pixi`,
  `pipenv`, `hatch`, `pdm`, `rye`, `gsudo`, `ssh` and `sshpass` are followed
  as wrappers, past their own flags and subcommand (`uv run terraform
  destroy -auto-approve`, `conda run -n x ...`, `ssh host 'terraform
  destroy -auto-approve'`); a guard that looks for the runner itself still
  sees it. `pwsh`/`powershell -EncodedCommand` (any prefix, `-ec`, `-`,
  `--` or `/`, value after `:`) is decoded and read as a script; a value
  that does not decode is denied. This closes aws-guard's base64
  `-EncodedCommand` gap. Newly denied though harmless: a quoted remote
  command over `ssh` that cannot be read, and a stray `-e` after `pwsh`
  under a wrapper whose next word is not base64. A base64 value split by
  whitespace (`-enc "dABl AHIA..."`, which PowerShell joins) is read
  joined too. Code an interpreter reads on stdin (`python - <<EOF`,
  `python3 <<< "..."`, `echo "..." | node`) reaches the guards as that
  interpreter's arguments, as `python -c` code does, when the interpreter
  takes its code from stdin (a bare `-`, `/dev/stdin`, `/dev/fd/0` or only
  flags). Newly denied though
  harmless: such stdin text that only mentions a denied command.
- terraform-guard 0.6.4: a destroy answered through `>(...)`, `coproc` or
  `-RedirectStandardInput` is fed; `TF_CLI_ARGS` is found when split by
  quotes or escapes (`TF_CLI_ARG''S_destroy`, `$'TF_CLI_ARG\x53_destroy'`);
  an apply or destroy is denied when the same command sets a variable whose
  name is built at run time (`export $N=`, `SetEnvironmentVariable($n, ...)`,
  the `Env:` drive); inline code given to python, node, perl, ruby, expect
  and similar that names terraform, tofu or terragrunt and then apply or
  destroy is denied. Newly denied though harmless: `>(`, `coproc` or
  `RedirectStandardInput` anywhere in a command with a destroy;
  `Get-ChildItem Env:` or `export FOO=a$(x)` with an apply or destroy;
  inline code that mentions `terraform apply tfplan`.
- supply-chain-guard 0.5.4: `python -m pip.__main__`; a short option with
  its value attached (`uvx -wevil`, `uv run -w=evil`); the npm lockfile
  turned off through `.npmrc` text or a split variable name; `PIP_REQUIREMENT`,
  `PIP_EDITABLE` and `pip config set` of a requirement; `pipx runpip` and
  `pipx reinstall`; `composer r` and `composer create-project` without an
  exact version; `gem install -v` with a range; `npm audit fix --force`;
  `--latest`/`-L` updates (`pnpm update --latest`, `yarn upgrade --latest`,
  `bun update --latest`); `pip download` and `pip wheel` of a named
  package without `--require-hashes`. Plain `npm update`, `pnpm update`,
  `yarn upgrade`, `bun update`, `poetry update`, `composer update` and
  `uv sync --upgrade` still run. Now allowed, read as each tool reads them:
  `pip install -e.`, `gem install x -v1.2.3`, `npx -pfoo@1.2.3 cmd`.
  Newly denied though harmless: any text setting `package-lock=` or
  `lockfile=` to other than true (a commit message, a grep), any mention of
  setting `PIP_REQUIREMENT` or `PIP_EDITABLE`, `gem install x -v '~> 1.0'`.
- supply-chain-guard 0.5.4, second pass: a Write, Edit or NotebookEdit to
  an `.npmrc` that turns the lockfile off, or to a `pip.conf`/`pip.ini`
  that turns `require-hashes` off or sets a `requirement` or `editable`
  key, is denied; so is setting `NPM_CONFIG_USERCONFIG`,
  `NPM_CONFIG_GLOBALCONFIG`, `PIP_CONFIG_FILE` or `npm_config_force` (other
  than false), `--userconfig`/`--globalconfig`, and an update whose
  short-flag group holds `L` (`pnpm up -rL`). `pip install` through
  `poetry`, `hatch`, `pdm`, `pipenv`, `pixi` or `conda run` is denied as
  the parser now follows them. Newly denied though harmless: any command
  holding `--userconfig` or `--globalconfig`, `npm_config_force=` with no
  value, a flag group with `L` that means something else, and a harmless
  `requirement` or `editable` key in `pip.conf`.
- supply-chain-guard 0.5.4, from the review of the first two passes: a
  glued `-p` is not read as a value for npm, pnpm, yarn or bun, as npm
  does not read it (`npx -pevil@1.2.3 evil2` runs `evil2`; denied again);
  an Edit of a watched config file is checked on the file it produces, so
  changing only `true` to `false` is caught; `npmrc` without a dot (npm's
  global and builtin files), NTFS `::$DATA` paths, quoted keys and `force`
  in an npmrc are read; `pip config set` of the `download` and `wheel`
  sections; npm option prefixes (`--userconf`, `--forc`); every `gem -v`
  and a `name:requirement` must be exact (`gem install evil:1.2.3` now
  runs). Then, from the known gaps: any shell write, copy, move or in-place
  edit that names `.npmrc`, `npmrc`, `pip.conf` or `pip.ini` is denied
  whatever its text; a variable whose name is built at run time (`export
  $N=`, `$'...\x70...'`, `SetEnvironmentVariable($n, ...)`, the `Env:`
  drive) beside any package-tool call is denied; `composer --repository`
  must be a local path; `--latest` is read from any unique prefix; code an
  interpreter runs that installs (`pip.main`, `pip._internal`,
  `runpy.run_module('pip')`, `subprocess.run(['pip', 'install', ...])`,
  `execSync('npm install x')`, `system('gem install x')`), also fed on
  stdin, is denied. A write or append method call in a command that names
  one of those files (`[IO.File]::WriteAllText('.npmrc', ...)`,
  `fs.writeFileSync`, `open('pip.conf', 'w')`) is a write too, and an Edit
  of one whose file cannot be read is denied. Newly denied though harmless:
  any write method call beside a mention of those files; any shell write to those
  files (`echo registry=... >> .npmrc`) and any copy that names one
  (`cp .npmrc .npmrc.bak`); `export $X=` or the `Env:` drive with any
  package-tool call, `python script.py` too; interpreter code that only
  mentions an install, pinned or not; `composer` with a remote
  `--repository` and an exact version; `pnpm update --lat`.

- tf-lint 0.10.1: a key piped to `tee` through `|&`, or through `sudo`
  with flags (`| sudo -E -u root tee /etc/creds`), is now read as a file
  write and denied.
- Build: Claude Code dev dependency 2.1.325 to 2.1.328 (#92),
  step-security/harden-runner 2.22.4 to 2.23.0 (#91); the repo's
  `.claude/settings.json` turns off commit and PR attribution (#93).

## 0.10.1 (2026-11-25)

Fixes from the reviews of 0.10.0 and of this release's own changes. Every
line closes a way past a guard; nothing that was denied now runs. Mods:
aws-guard 0.8.3, secret-allow-guard 0.6.1, secret-read-guard 0.6.3,
supply-chain-guard 0.5.3, terraform-guard 0.6.3 (tf-lint unchanged at
0.10.0).

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): a call run through `xargs` or `parallel` has arguments
  the shell fills in (`printf 'apply -auto-approve' | xargs terraform`,
  `echo iam delete-role ... | xargs aws`), an `xargs` inside a script a
  wrapper runs too (`xargs sh -c 'terraform "$@"' sh`); input piped to
  `source` or `.`, also after `builtin` or `command`, is read as a command
  line (`echo '...' | source /dev/stdin`); and a pipe goes on past `|&` or a
  line end (`echo '...' |& bash`). Still not followed: `source <(...)`.
  Newly denied though harmless: `echo '...' | source /dev/null`.
- Shared parser, from the review of 1174367 (aws-guard 0.8.2,
  secret-read-guard 0.6.2, supply-chain-guard 0.5.2, terraform-guard
  0.6.2): a second reading of a call through `xargs` or `parallel` takes
  each word holding a string they replace as the input's, the program's
  name too (`echo apply | xargs -Iplan terraform plan -auto-approve`,
  `xargs -IX X apply`, `parallel --replace plan ...`), with the strings
  read from `-I`, `-J`, `-i`, any `--*replace*` option, parallel's `{}`
  and a script a wrapper runs; past 8 strings every word counts. The
  reading as written stays, so `echo cat | xargs -Icat cat .env` is still
  denied. `source` and `.` read a heredoc or here-string as their script
  (`source /dev/stdin <<< '...'`, a quoted `sou""rce` too), and are found
  after `eval`, other wrappers and a redirection (`| eval source
  /dev/stdin`, `2> /dev/null source ...`); a `.` that is only an argument
  (`cp x . <<EOF`) reads no heredoc. aws-guard's gap for a program the
  shell names (`$AWS iam delete-role`) is closed in 0.8.3 below.
- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard), from the review of 53be7a6 (supply-chain-guard 0.5.3,
  terraform-guard 0.6.3): `xargs` and `parallel` take any unique prefix of
  a long option, so `--rep=plan` and `--r=plan` are xargs' `--replace`;
  every value of a `parallel` long option now counts as a replaced string,
  as too many of them set one (`--er`, `--bnr`, `--rpl`). `source` and `.`
  read a heredoc after `time`, `time -p`, `!`, `{`, `coproc`, any other
  wrapper, `if`/`then`/`do`/`while`/`until`, and after `)` (`case x in x)
  source ...`, `f() { source ...; }; f <<EOF`). The check for a `source`
  line runs in linear time: a 60 KB run of `> -x ` never finished. Newly
  denied though harmless: `parallel --jobs 4 terraform plan ...` where a
  later word holds `4`, and a heredoc body with a denied command given to
  a wrapper whose next word is `.` (`find . -name x <<EOF`). A command
  that defines a function or alias anywhere in it (`f() { ... }`,
  `function f`, `alias s=...`) and names `source`, `.`, a shell, `eval`,
  `read` or `xargs` reads every heredoc, here-string and piped input in it
  as a script (`f() { source /dev/stdin; }` then `f <<EOF`, `alias
  s='. /dev/stdin'`, `f() { eval "$(cat)"; }` then `echo ... | f`). Newly
  denied though harmless: such a command that also hands a denied command
  as text to any call (`f() { . x; }; echo 'terraform apply' | grep -c .`).
  Still not followed: `f < <(...)` and `f < file`. A string `xargs` or
  `parallel` replace is the input's in a script the wrapper they run runs
  too (`echo install | xargs -Ici sh -c 'npm ci evil'`, `xargs -Iplan
  bash -c "terraform plan -auto-approve"`), nested scripts included.
  `source` and `.` are found past a `coproc` name and the `{` or `(` of
  its body, heredoc and piped input alike (`coproc JOB { source /dev/stdin
  <<EOF`, `echo ... | coproc JOB { source /dev/stdin; }`), and piped
  input reaches a `{ }` body after `time` or `!` too.
- aws-guard 0.8.1, terraform-guard 0.6.1: deny those two forms. Newly
  denied though harmless: `printf plan | xargs terraform`.
- secret-read-guard 0.6.1: `ConvertTo-*` and `Join-String` print what is
  piped into them (`$env:GITHUB_TOKEN | ConvertTo-Json`).
- secret-read-guard 0.6.3: an assignment in grouping parentheses prints the
  value it assigns, so its hashtable is read, not skipped as used
  (`($h = @{a=$env:GITHUB_TOKEN})`, `($h = @{...}).a`, `$(($h = @{...}))`,
  `($x = $h = @{...})`, a `(` on the line above, past a comment too). A
  hashtable after `-f` or `-join` is read (`'{0}' -f @{a=$env:GITHUB_TOKEN}.a`),
  as are a printed hashtable's key with no quotes (`@{a=$env:GITHUB_TOKEN}`)
  and a hashtable that is a printed one's value (`@{x=@{b=$env:GITHUB_TOKEN}}`).
  `$h = @{...}`, `$x = ($h = @{...})`, `$x = $h = @{...}`, `$($h = @{...})`
  and `-Headers @{...}` still run. Newly denied though harmless:
  `[void]($h = @{...})`, `($h = @{...}) | Out-Null`, `$x = (($h = @{...}))`,
  `-Headers ($h = @{...})`, `$o = [pscustomobject]@{a=$env:GITHUB_TOKEN}` (its
  quoted-key form was already denied), an assignment after a comment on its
  line (`<# x #> $h = @{...}`), and a target over 200 characters long.
  A table assigned in a pipeline that ends in a host writer is read too
  (`$x = @{a=$env:GITHUB_TOKEN}.a | Write-Host`, also `Out-Host`, `oh`,
  `Out-Default`, `Write-Information`, `[Console]::Write*`, `$host.UI.Write*`,
  past a `|` at a line's end or start), and so is a table handed to a cmdlet
  that prints or serializes it (`ConvertTo-*`, `Join-String`, `select`,
  `*-Object` such as `New-Object psobject -Property @{...}` and
  `Select-Object`, `Format-*`, `Out-*`, `Write-*`), at a block's start, after
  `return`, `throw`, `$(` or `@(` too. `Invoke-RestMethod -Headers @{...}`,
  `$o = New-Object ... -Property @{...}` and `$j = ConvertTo-Json -InputObject
  @{...}` still run. Newly denied though harmless: a used table in any
  pipeline or block with a host writer in it (`irm -Headers @{...} |
  Write-Host`), `ConvertTo-Json -InputObject @{...} | Set-Content x`, and a
  table after a printer earlier on the line past `|` or `&&`
  (`Write-Output x | irm -Headers @{...}`). A cmdlet named with its module
  is the same cmdlet (`Microsoft.PowerShell.Utility\ConvertTo-Json
  -InputObject @{...}`, `...\Write-Output ("x" + $env:GITHUB_TOKEN)`), also
  after any run of blanks. A long command is read faster: the home folder is
  normalized once per path, each statement split and each word judged once.
- supply-chain-guard 0.5.1: the check for pip handed to python by the shell
  runs in linear time; a 60 KB line of `$(` took over a second. Its own
  xargs marking is dropped for the shared parser's.
- secret-allow-guard 0.6.1: warns again on an `Authorization` value in
  quotes or a real one in `<>` (`Basic <dXNl...>`), and on a quoted
  `login` (`docker "login" -p ...`). A placeholder in one case or with
  `-`/`.` (`<token>`, `<YOUR_TOKEN>`, `<base64-credentials>`) still passes.
- aws-guard 0.8.3: checks a program the shell names (`$AWS`, `${AWS:-aws}`,
  `"$AWS"`, `$(which aws)`, `& $aws`, `xargs -IX X`) like a written `aws`
  once a word names a guarded service or a filled-in word stands before a
  denied operation (`$AWS $SVC delete-role`); dry runs, `help` and reads
  (`$AWS s3 ls`) still run. Newly denied though harmless: any other program
  named by a variable with a guarded service's name among its arguments and
  a filled-in word among its first two (`$G grep "$PAT" iam`). A call led by
  a denied operation (`$(which aws) $(echo iam) delete-role`, where the
  parser drops the `$( )`) is read with each service that has it; newly
  denied though harmless: `$PY remove-dupes "$IN"`. Still not followed: a
  service and operation both filled in (`$AWS $(echo iam delete-role)`),
  as terraform-guard's `$TF $(echo destroy -auto-approve)`. Inline code attached to its flag
  (`python -c"..."`, `-Ic'...'`, `node -e"..."`, `-pe'...'`,
  `--eval=...`) is read for SDK calls, as code after `-c ` was, and so is
  a flag in quotes or escaped (`python "-c..."`, `'-c...'`, `-"c"...`,
  `\-c`, `node "-e..."`, `'-pe...'`).
- supply-chain-guard 0.5.3: a verb `xargs` or `parallel` replace is the
  input's, read as an install, for every package manager it checks
  (`echo install | xargs -Ici npm ci evil`, `xargs --rep=ci`,
  `parallel -I@@ npm @@ evil`, `xargs -Ilist pip list evil`). A written
  verb still runs with the input after it (`xargs -I{} npm view {} version`).
  Newly denied though harmless: a replaced word before the verb
  (`xargs -Iweb npm --prefix web ci`). A replaced word inside a script a
  wrapper runs (`xargs -Ici sh -c 'npm ci evil'`) is covered by the shared
  parser line above.

## 0.10.0 (2026-11-24)

Closes every "Still open after the 0.9 pass" item a text guard can close, and
the Known limits that can be lifted. Every guard denies more; nothing that was
denied now runs. Each mod's line names the new harmless denies.

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard,
  terraform-guard): reads nested `${ }` as bash does, refuses a `'` inside a
  quoted `${ }` and a `${` never closed, treats any program word holding a
  variable or substitution as shell-named, and exposes `namedByShell` for
  calls whose program the shell names.
- aws-guard 0.8.0: denies Roles Anywhere deletes, CRL and attribute-mapping
  writes; a cmdlet called through a variable the same command sets (`& $c`,
  `& ${c}`, `& "$c"`, any case); and AWS SDK destructive calls in inline code
  (`python -c`/`-Ic`, `node -e`/`-pe`, `pwsh -c`, `ipython -c`, `deno eval`,
  code piped or fed by a heredoc to an interpreter) by the deny list's
  operation names and a resource's `.delete()`/`.terminate()`/`.remove()`.
  Newly denied though harmless: such a name (`removeEventListener`) in inline
  code that also loads an AWS SDK client.
- secret-allow-guard 0.6.0: rescans the settings, `.mcp.json` and
  `~/.claude.json` files mid-session, after a call that was asked about (where
  "don't ask again" saves a rule), after an Edit/Write/MultiEdit to one of
  them, and on a settings change; warns once per new entry (by a hash, never
  the value), including a secret replaced by another.
- secret-read-guard 0.6.0: denies a credential variable piped to
  Write-Output/Write-Host/Write-Information and any PowerShell expression that
  prints one (`-replace`, `-split`, `-join`, `+`, casts, subexpressions, a bare
  hashtable holding one, `"$env:TOKEN.Length"`), while one used as a parameter
  value or assigned still runs; denies `openssl -in`, `git show`/`diff`/`blame`/
  `cat-file`/`archive`/`format-patch --stdout`/`log -p` (and `--word-diff`,
  `--cc`) of a credential file, `docker compose config`/`convert`, `tar -xO`/
  `--to-command`, `unzip -p` and `7z -so`; denies `grep -r` (also
  `-d recurse`), `gci -Recurse`/`-Depth | sls` and `aws s3 sync`/`cp --recursive`
  of a folder that holds a credential file unless filtered, and an upload of a
  folder it cannot resolve; lists folders in their written case; checks a
  quoted `git add`/`gh gist` path with a space; reads long PowerShell
  expressions in linear time. Newly denied though harmless: `grep -rl` in such
  a folder, `$env:TOKEN -eq 'x'`, `git -c k=v log … .env`, and
  `openssl x509 -in cert.pem` until `SECRET_READ_ALLOW` names it.
- supply-chain-guard 0.5.0: denies a tool named by a variable or substitution
  (`sudo $NPM install x`, `$(echo npx) pkg`, `${X:-npx} pkg`), python handed
  `-m pip` by the shell, `npx -c`/`npm exec --call` strings, `go get` without an
  exact version (and `go get -u`), the lockfile turned off by
  `npm_config_package_lock` in any spelling or `npm config set package-lock`,
  and `poetry add`/`poetry self add` and conda/mamba `install`/`create`/`update`
  without an exact version; reads through `conda run`. Newly denied though
  harmless: python with a substitution holding `pip` or `-m`, and a two-part
  conda version.
- terraform-guard 0.6.0: denies a terraform call after a variable or
  substitution placed before it (as the program or under a wrapper), and runs
  every apply/destroy check on a program named by a variable, substitution,
  same-line alias (`alias`, `Set-Alias`, `sal`, `nal`) or same-line function.
  Newly denied though harmless: `sudo -u $USER terraform plan`,
  `env PATH=$PATH terraform plan`.
- tf-lint 0.10.0: flags `print(file=open(..,'w'))` and `Set-Item`/`si` writes
  of a secret, reads `action.yml`/`action.yaml` anywhere, requires a condition
  in each wildcard-principal statement (string content can no longer stand in
  for one), applies the KMS, provider, open-port and secret-name rules to
  `.tf.json`, flags `*_creds`, `*_credentials`, `*_pat`, `*_pwd` and
  `*_passphrase` names, and checks the whole file after an Edit; findings
  never quote file values.

## 0.9.0 (2026-11-24)

Works through the bypasses and false positives the 0.8 hardening audit reproduced.
Most guards now deny more, so commands that used to run may be denied; each mod's
line says which.

- Shared parser (aws-guard, secret-read-guard, supply-chain-guard, terraform-guard):
  decodes bash `$'…'` escapes and reads the line both with and without them, marks
  brace sequences, keeps a comma-less brace pair literal, reads `>|` and `&>` as
  redirections, refuses (denies) a `case` inside `$( )`, and can report where a
  substitution stood.
- aws-guard 0.7.0: denies an AWS CLI call whose service or operation the shell fills
  in: a substitution, variable, glob or splat anywhere up to the operation
  (`aws s3 $(echo rb) …`, `aws iam del$()ete-role`, `aws $OPTS …`), an unquoted
  substitution or variable as a global option's value before the operation
  (`aws --profile $P …`; `"$P"` still runs), Organizations or Identity Center filled
  in as a global option's value, and the binary as a container's `--entrypoint`.
  `-WhatIf` no longer allows a cmdlet in a command that holds a here-string.
- secret-allow-guard 0.5.0: a settings file that does not parse as JSON is also
  scanned with its args joined, so a secret after a flag (`"args":["--api-key","…"]`)
  is found. No longer flagged: a port mapping in a container named like
  `login-proxy` (`login` now counts only as the subcommand), `token_type=bearer`,
  `*_FILE` and a whole `PWD` entry with a path, and an
  `Authorization: Bearer <placeholder>` value.
- secret-read-guard 0.5.0: denies a credential variable printed as `${NAME}` or
  through a member call (`$env:GITHUB_TOKEN.ToString()`), a file read by a quoted
  substitution (`echo "$(<.env)"`), `kubectl get Secret` in any case, a credential
  folder reached by a bare `cd` or a chain of more than three `cd` moves, and a
  wildcard that writes no credential name (`cat *`, `cat prod*`) when the folder
  holds a credential file: the shell guard now lists that folder, dot files
  included, and denies a wildcard in a folder of more than 2,000 entries.
  `echo 'export { a, b }'` is no longer read as an environment dump
  (`export {,}`, which bash runs as a bare `export`, still is).
- supply-chain-guard 0.4.0: denies npm's shortened verbs (`npm upd`, `npm exe`,
  `npm creat`); any number of unlisted options before the verb; a URL with a version
  after `@`; a verb or tool the shell fills in (`npm $(echo install) x`,
  `npm $VERB x`, `$(which pip) install x`, `$NPM install x`); a tool run through a
  runner (`npx --no-install npm install x`, `pnpm exec pip install x`,
  `yarn run pip install x`); `pip install --require-hashes -r https://…`;
  `composer require` without an exact version; `go run pkg@latest`; and
  `--package-lock=0`. Also newly denied: a substitution before the verb
  (`npm --prefix "$(pwd)/web" ci`) and `$(which make) install`.
- terraform-guard 0.5.0: denies a help flag given as a flag's value or after find's
  `\;`, `TF_CLI_ARGS` written with escapes, quotes or a shell-filled value, a
  substitution before the subcommand (`terraform -chdir=$(pwd) validate`; quote it),
  and `>|` / `&>` redirections. No longer denies a destroy after an unrelated pipe
  that ended at a `;` or newline, unless the command defines a function or holds a
  `{ }` group or `( )` subshell, which can take a later pipe's input.
- tf-lint 0.9.0: denies a secret key assigned through an index or a call
  (`os.environ[...]`, `props.put(...)`) or under a heredoc or block scalar, and a
  secret in a command that writes with `sed -i`, `perl -i`, `New-Item`, `sc`/`ac`/`ni`,
  `dd of=`, a write or append method call (`WriteAllText`, `open().write`,
  `writeFileSync`) or `git config`. No longer denies lower-case words starting
  `asia`/`akia` or Slack bot/user placeholders with no digit after the dash, no
  longer warns on `dynamic "egress"` or `egress = true`, and no longer cuts a line
  at a `#` or `//` inside a double-quoted string. A KMS key's rotation, deletion
  window and key spec are read outside quoted strings, so a description cannot
  stand in for them.
- Development: tests run on Claude Code 2.1.325 (was 2.1.322), the stable release
  the managed-settings baseline's minimum (2.1.324) accepts.

## 0.8.0 (2026-11-21)

- tf-lint 0.8.0: flags more non-human-identity risks. In Terraform: a
  long-lived `google_service_account_key`, `azuread_application_password` or
  `azuread_service_principal_password`, and a policy that grants every action
  (`Action "*"`) or all of `iam:*` or `sts:*`. In GitHub Actions workflows: a
  stored Azure or Google credential (`AZURE_CLIENT_SECRET`, `credentials_json`
  or `creds` from `secrets`).

- Removed the jev-guard, model-guard, output-trimmer, cleanup-check, tf-plan-summary
  and merged-branch-guard mods. Jev and model choice are one person's policy, not
  the organization baseline, and the other four only remind, display or trim
  output. Their entries below stay as history; they remain in the 0.7.0 release.

- Hardening pass after a security audit of every mod. The shared shell parser
  (aws-guard, secret-read-guard, supply-chain-guard, terraform-guard) reads each
  line as bash, PowerShell and cmd, unescapes words the way the shell does, cuts
  comments and heredocs before quotes, and throws on input over 64 KB or deep
  nesting, so the guard denies what it cannot read. A substitution among a
  checked command's arguments is marked and denied where it could change the call.
- aws-guard 0.6.0: reads the operation after abbreviated global options, calls
  hidden behind docker, uv, poetry, saml2aws, ssh, kubectl and python flags,
  escaped operation and cmdlet names, PowerShell assignments, upper-case static
  key names, and cmdlet switches after quoted, parenthesised, here-string or
  continued arguments.
- secret-read-guard 0.4.0: follows cd, drive-relative, escaped and backticked
  paths, heredoc bodies and here-strings; reads wildcards and `[sets]` against
  credential names; adds the Claude, Codex, Terraform and AppData folders,
  credential variables named in interpreter code, more printers, senders and
  copiers; reads a long command in linear time.
- terraform-guard 0.4.0: denies terraform.cmd/.bat, tofu and terragrunt Windows
  names, calls through builtin, noglob, npx, bunx, pnpm, yarn and uvx, and an
  apply or destroy with a `$( )`, backtick or `( )` among its arguments; reads a
  quoted TF_CLI_ARGS value whole; the fed-destroy check is linear.
- supply-chain-guard 0.3.0: reads versioned pip and python names, corepack,
  npx, bunx, uvx and pipx, every npm install spelling, update, exec, dlx and init,
  uv tool, run --with and pip sync, option values, substituted or xargs-fed
  packages, lockfile-off installs, and cargo, gem, go and composer installs;
  --require-hashes and -e exempt only where pip honours them.
- secret-allow-guard 0.4.0: bounds every matcher so a hostile settings or
  .mcp.json file cannot hang session start, scans MCP args, url and command, reads
  name-based secrets from a file with a BOM, trailing comma or other broken JSON,
  and adds Slack app tokens and webhooks, Azure storage keys and PGP private key
  blocks.
- tf-lint: closes secret-deny bypasses (escaped quotes, `aws-secret-access-key`,
  `aws configure set`, XML and dotted spellings, a key after `_`, EXAMPLE added to
  a real value, doubly nested JSON in MCP calls), flags ingress rules named for
  egress, stored keys in `run:` steps, block scalars and
  `.github/actions/**/action.yml`, `api_key` variables, OIDC trusts by reference
  without `sub` or `aud`, a `*` aud and `Action "*:*"`, reports a failed read
  instead of dropping warnings, and reads 100 KB inputs in linear time.

## 0.7.0 (2026-11-21)

- examples/managed-settings.json: locks on secret-read-guard; the Read deny
  list now covers the Azure and Google Cloud CLI token caches, the kube,
  docker, git, npm, PyPI, Vault and Terraform credential files, Claude's and
  Codex's sign-ins and private-key formats (the AWS SSO and CLI caches and
  gh's sign-in stay readable so `aws` and `gh` run sandboxed on short-lived
  credentials); `sandbox.credentials.envVars` removes static keys and token
  variables from sandboxed commands; `allowManagedMcpServersOnly` with an empty `allowedMcpServers`
  loads only MCP servers the file lists; `forceLoginMethod` and
  `forceLoginOrgUUID` require a claude.ai sign-in to your organization.
- secret-read-guard 0.3.1: a quoted heredoc that only hands text to `cat`,
  `tee` or `git commit`/`tag` (`cat > notes.md <<'EOF'`) is no longer read as
  commands, so notes that mention `env |` or `.env` are not denied. Only when
  it is the whole command; unquoted heredocs, heredocs fed to any other
  program, anything after the end line, a carriage return, and the terminal
  tool are read as before.
- output-trimmer: documents that it trims only a command that succeeds. A
  failed call is not trimmed, and the README says why.
- supply-chain-guard 0.2.0: also checks `Monitor` and the desktop app's
  terminal tool, as the other command guards do, so an unpinned install run
  through either is denied.
- tf-lint 0.7.0: also checks `Monitor`, so a secret written to a file from a
  Monitor command is denied.
- Removed taint-guard. It was not loaded in the maintainer's own setup, and
  Claude Code's auto mode now judges outbound and publishing commands itself,
  with a server-side check on suspicious tool results. Nothing replaces its
  `/taint-clear` lock; for a session that reads untrusted content, use the
  sandbox network allowlist in `examples/managed-settings.json`. The example
  no longer enables it, and the `TAINT_GUARD_*` settings are gone.
- examples/managed-settings.json: the force-push deny rules are now whole
  words for Bash and PowerShell, so `git push origin main --force` is denied
  and `--force-with-lease` still runs; `Edit(~/.claude/**)` is replaced by
  the config and code folders it was meant to protect, so Claude can still
  write its memory and plans.
- Removed destructive-guard, self-guard, commit-identity-guard,
  gh-ci-status and aws-context: Claude Code now does their job. Auto mode
  blocks force push, `reset --hard`, `clean -fd` and `terraform destroy`, and
  Claude Code itself refuses `rm -rf` of critical paths; protected paths and
  `Edit(...)` deny rules cover `~/.claude`; the `attribution` setting drops
  the Claude trailers; the desktop app shows pull request checks and offers
  Auto-fix; a status line script can show the AWS profile and region.
  `examples/managed-settings.json` now carries `permissions.deny` rules for
  force push, `reset --hard`, `clean -f` and `~/.claude` in place of the
  mods, and no longer sets `COMMIT_GUARD_OWNERS`. Remove the five mods from
  `enabledPlugins` and `CLAUDE_CODE_PLUGIN_DIRS`.
- jev-guard 0.4.0: no longer reads the last region aws-context saw; it takes
  the region from the command's profile, `AWS_REGION`, `AWS_DEFAULT_REGION`
  and the AWS config file, as before.

- tf-lint 0.6.0: flags non-human-identity risks. In Terraform: a static
  `aws_iam_access_key` or an `aws_iam_user_login_profile` (also in
  `.tf.json`); a GitHub OIDC trust policy (`jsonencode`, heredoc JSON or
  `aws_iam_policy_document`) with no `:sub` condition, a `sub` of `*`,
  `repo:*` or `repo:<org>/*`, or no `:aud` condition; a `*` principal with
  no condition; and a variable or output named for a secret, password,
  token, private key or access key that is not `sensitive = true`, or such
  a variable with a literal default. In `.github/workflows/*.yml` it flags
  `aws-access-key-id`, `aws-secret-access-key`, and `AWS_ACCESS_KEY_ID` or
  `AWS_SECRET_ACCESS_KEY` set from `secrets.`, pointing to `role-to-assume`
  with `id-token: write`. The secret deny now also covers shell commands
  that write a file and the arguments of MCP tool calls.
- aws-guard 0.5.0: also denies, by AWS CLI and by cmdlet, changes to
  non-human identities and static keys: `iam upload-`/`update-ssh-public-key`
  and `-signing-certificate` (`Publish-`/`Update-IAMSSHPublicKey`,
  `-IAMSigningCertificate`); every `sso-admin` call but `describe-`,
  `list-` and `get-` (any `SSOADMN` cmdlet but Get); `identitystore`
  create, update and delete (`New-`/`Update-`/`Remove-IDSUser`, `Group`,
  `GroupMembership`); `rolesanywhere` create, update and enable of trust
  anchors and profiles (`IAMRA` cmdlets); `aws configure set` of
  `aws_access_key_id`, `aws_secret_access_key` or `aws_session_token`
  (also `profile.x.`), `aws configure import`, `Set-AWSCredential -StoreAs`
  with a key or credential, and `Initialize-AWSDefaultConfiguration` with
  one. Reads, `aws configure set region` and switching profiles run.
- secret-allow-guard 0.3.0: besides permission rules, also checks `env`
  values and MCP servers' `env` and `headers` values for literal secrets,
  with the same matchers, in the settings files it already read, in
  `~/.claude.json` (your MCP servers and every project's) and in the
  project's `.mcp.json`. A value written as `$VAR` or `${VAR}` passes. The
  warning still names only the file and the count.
- usage-band removed: Claude Code now shows your plan usage itself, so the
  band above the prompt and its Codex warning after a Codex run are gone.
  Drop `usage-band` from any `enabledPlugins` or `CLAUDE_CODE_PLUGIN_DIRS`
  that still names it.
- cleanup-check 0.4.0: no longer counts or prunes old plugin versions in
  `~/.claude/plugins/cache`, and `CLEANUP_CHECK_PRUNE_CACHE` is gone.
  Claude Code now deletes an old version itself 14 days after an update
  or uninstall replaces it. The other leftovers it reports are unchanged.
- secret-read-guard 0.3.0: closes access-key and non-human-identity gaps.
  Denies sending a credential file out (`gh gist create .env`, `gh issue
  comment --body-file`, `gh api -F x=@.env`, `curl -F f=@.env`, `curl -T`,
  `wget --post-file`, `Invoke-WebRequest -InFile`, `aws s3 cp .env s3://…`,
  `aws … file://.env`, `git add .env`) and printing a remote state file
  (`aws s3 cp s3://b/terraform.tfstate -`). More printers: `aws sso
  get-role-credentials`, `sso-oidc create-token`, `sts assume-root`, `ecr
  get-login-password` (it still runs piped to `docker login
  --password-stdin`), `codeartifact get-authorization-token`, `eks
  get-token`, `rds generate-db-auth-token`, `secretsmanager
  get-secret-value`, `ssm get-parameter --with-decryption`, `kms decrypt`,
  their AWS Tools for PowerShell cmdlets, `terraform output -json|-raw`,
  `terraform show -json`, `aws-vault export`, `op read`, `op item get
  --reveal`, `vault read|kv get|print token`, `sops -d` and `kubectl get
  secret -o yaml|json|jsonpath`. Printing one variable named for a
  credential (`echo $GITHUB_TOKEN`, `$env:AWS_SECRET_ACCESS_KEY`, `printenv
  NPM_TOKEN`, `[Environment]::GetEnvironmentVariable('X_TOKEN')`) is denied,
  but passing it to a program still runs (`curl -H "Authorization: Bearer
  $GITHUB_TOKEN"`, `echo $GITHUB_TOKEN | gh auth login --with-token`).
  `aws-vault exec p -- env`, `op run -- env`, `doppler run -- printenv` and
  `timeout 5 env` count as dumping the environment. New credential files:
  service-account JSON keys, `~/.aws/login/cache`, every file under
  `~/.kube`, `~/.config/git/credentials`, Az PowerShell's
  `AzureRmContext.json`, `TokenCache.dat` and `.IdentityService/msal.cache*`,
  and `~/.claude.json`. A project's `.mcp.json` stays readable. A recursive
  search from above the home folder (`rg x C:\Users`, `grep -r x /`, the
  Grep tool on `C:\`) is denied, and `robocopy`, `mklink`, `New-Item
  -ItemType SymbolicLink`, `Compress-Archive` and `tar -c` count as copies.
- model-guard 0.4.0: with `MODEL_GUARD_FALLBACK_MODEL` set (and optionally
  `MODEL_GUARD_FALLBACK_EFFORT`), a subagent whose run on the pinned model
  ends on a usage or rate-limit error flags that model out until its reset,
  read from the error (`resets 4pm (America/Chicago)`, an epoch or an ISO
  time), else the account's full rate-limit window, else five hours. Until
  then each subagent request on the pinned model goes to the fallback model
  and effort, then moves back on its own; one notice marks each switch.
  Forks and the main loop are untouched; unset, nothing changes.
- merged-branch-guard 0.1.0 (new): denies `git push` that continues a
  branch whose pull request is already merged, has no open one, and is gone
  from the remote. Such a push recreates the branch GitHub deleted on merge
  and leaves the new commits outside any PR. Long-lived branches still on
  the remote and new branches reusing an old name run.
  The deny names the merged PR and gives the commands to cut a new branch
  from the default branch and cherry-pick the commits made after the merge.
  Pushes with an open PR or no PR, to the default branch, of tags and of
  deletes run. When `gh` is missing, signed out, offline or slow (5-second
  timeout), the push runs with a note.
- README: the mod count reads nineteen; it had not counted
  supply-chain-guard.
- secret-read-guard 0.2.0: closes ways around it found in a red-team pass.
  `Monitor` and the desktop terminal tool are now read like Bash. grep
  flags that let the file pass for the pattern are fixed (`grep -a KEY
  .env`, `grep KEY -E .env`, `grep -eKEY .env`, `grep -f pats .env`, `rg -rl
  KEY .env`, `jq -c . terraform.tfstate`, `sed -nep .env`). Also denied:
  `cat 0< .env` and `cat <>.env`; `cat $(ls .env)` and `gc (ls *.tfvars)`;
  `cat .e\nv` and `ca\t .env` in Bash; `cp terraform.tfstate{,.json}`,
  `install`, `rsync`, `scp` and `xcopy` out of a credential file; `rev`,
  `paste`, `fold`, `column`, `iconv`, `zcat`, `perl -pe` and `ruby -pe`;
  `OpenRead`, `StreamReader`, `createReadStream` and `File.read`; the whole
  environment from an interpreter (`python -c "print(os.environ)"`, `node
  -p process.env`, `jq -n env`, awk `ENVIRON`, ruby `ENV`, perl `%ENV`) and
  `/proc/<pid>/environ`; `gh auth git-credential`, `aws sts
  get-session-token` and `assume-role`, `docker-credential-* get`, `gpg
  --export-secret-keys`. New guarded names: `.envrc`, `*.env`,
  `.env-<name>`, any file in `~/.ssh` but `config`, `known_hosts`,
  `authorized_keys` and `*.pub`, `~/.terraform.d/credentials.tfrc.json`,
  `.terraformrc` and `.vault-token`. One variable by name still runs.
- taint-guard 0.7.0: closes ways around the lock found in a red-team pass.
  Once tainted it now also denies: sends that are no program's argument
  (bash `/dev/tcp`, .NET `Net.WebClient`/`Sockets`/`Dns`, a
  `\\host.example\share` or `//host.example/share` path, a `*_PROXY`
  variable, a URL handed to `start`, `Start-Process`, `explorer` or
  `xdg-open`); git made to run a program (`-c alias.x=!...`,
  `core.sshCommand`, a pager or editor other than `cat`/`true`/`less`,
  `GIT_SSH_COMMAND`, `--upload-pack`) or to push by another name
  (`send-pack`, `subtree push`, `lfs push`); gh reads sent to another host
  (`-R evil.example/o/r`, a URL off github.com, `GH_HOST` or `GH_REPO` on
  any call); `AWS_ENDPOINT_URL` and `--endpoint-url` abbreviated to `--e`;
  `terraform init -from-module` or with a remote address, `refresh`,
  `workspace new|delete`, `terragrunt run-all apply`; `kubectl` and `helm`
  writes; `npm pub` (npm takes a command by prefix), `python -m twine`,
  `poetry publish`, `dotnet nuget push`, `docker buildx --output
  type=registry`; a URL handed to `cargo`, `gem`, `deno`, `node`, `kubectl`
  and other runners; `openssl s_client`, `aria2c`, `http`, `plink`/`pscp`,
  `rclone`, `whois` and more network tools; `claude` and `codex` (a new
  session is not tainted); `CronCreate` and `RemoteTrigger`; and MCP
  resource reads (`ReadMcpResourceTool`), which are now judged as a call to
  their server and taint like one. A WebFetch URL is denied when encoded
  data sits anywhere in a path part (`TOKEN~`, `a;TOKEN`), not only when it
  is the whole part. `aria2c`, `Start-BitsTransfer`, `certutil -urlcache`
  and .NET downloads taint like `curl`. `aws ... --engine` is no longer
  taken for `--endpoint-url`.
- commit-identity-guard 0.4.1: closes ways around it found in a red-team
  pass. A commit is now seen when written `GIT commit`, `git c""ommit`,
  across a line continuation, or after `--work-tree <dir>`; a PR when gh's
  options come before `pr`, and `gh pr merge` is checked too (body, `-F`,
  `--author-email`). A trailer is found when written `--trailer
  "Co-Authored-By=..."` or with quotes inside its words, in a file given as
  `-aF` or `--fil`, and on an amend with no new message (`--am`, no
  `--no-edit`) or a `-c <commit>` reuse. An address is read from `-c
  USER.EMAIL=`, a key split by quotes, a value with no `@`, `$env:VAR =
  'x'`, `git config user.email x &&`, `--auth=`, and an `--author` that is
  only a pattern is denied. Identity variables count as an override only on
  git's own command, not when printed or held in another variable. Config
  the guard cannot read (`GIT_CONFIG_*`, `HOME`, `EMAIL`, `--config-env`,
  `include.path`) is denied. `-Rowner/repo`, `-R github.com/owner/repo` and
  `GH_REPO=` name the repo.
- aws-guard 0.4.2: denies ways around the list found in a red-team pass. An
  abbreviated or unknown global option whose value stood where the service
  was expected (`aws --prof security iam delete-role`); `--dry-run` taken
  back by `--no-dry-run`; `secretsmanager delete-secret` with
  `--cli-input-json`, which can carry the forced delete; `Remove-SECSecret
  -DeleteWithNoRecovery`; and the pip AWS CLI called as `aws.cmd` or
  `python -m awscli`.
- terraform-guard 0.3.1: denies ways around `-auto-approve` found in a
  red-team pass. Terragrunt destroying every unit, where it approves by
  itself (`run-all destroy`, `run --all destroy`, `destroy --all`,
  `graph destroy`, `destroy-all`; `--no-auto-approve` still runs);
  `apply-all`; an approval fed to `destroy` (`echo yes | terraform destroy`,
  `terraform destroy <<< yes`); and `TF_CLI_ARGS` set with `+=` or
  `SetEnvironmentVariable`. A flag's value no longer passes for a plan file
  or a subcommand: any flag written without `=` takes the next word unless
  it is known to stand alone, so `terragrunt run-all apply
  --terragrunt-working-dir live`, `tofu apply -exclude x` and `terragrunt
  --working-dir modules apply -auto-approve` are denied.
- destructive-guard 0.6.1: closes spellings found in a red-team pass. git's
  shortened long options (`reset --har`, `push --mirr`, `clean --forc`,
  `switch --discard`), `git --config-env k=V reset --hard`, `git -c
  clean.requireForce=false clean`, and `restore ./*` or `restore ..` are
  denied like the plain forms. So are `rm --r --f`, `rm -rf ~name`,
  `rd /s/q`, and a relative delete after `Push-Location`. SQL is also read
  without its comments (`DROP/**/TABLE`, `DELETE FROM t -- WHERE`), and
  `DROP MATERIALIZED VIEW`, `OWNED`, `KEYSPACE` and `PARTITION`,
  `deleteMany({})`, `dropdb`, and the `pgcli`, `mycli`, `litecli`, `usql`
  and `cqlsh` clients count. Disk formats add `format D:`, `mke2fs`,
  `mkswap`, `wipefs`, `dd of=\\.\PhysicalDrive0` and a redirection into
  `/dev/sd*`; `dd of=/dev/stdout` now runs.
- self-guard 0.3.1: closes spellings found in a red-team pass. A guarded
  path is now found inside a quoted command line or code (`bash -c "..."`,
  `python -c "open('...')"`), after an option's `=` (`--output=path`),
  through `$USERPROFILE` or `%HOMEDRIVE%%HOMEPATH%`, a wildcard
  (`~/.claud*/CLAUDE.md`, `.claude/settings*.json`), braces
  (`settings{,.local}.json`), a backslash bash drops (`~/.cl\aude`), and as
  a relative path after a `cd` (`cd ~ && rm .claude.json`). `>& file`, a
  redirection behind an escaped quote, `git -c key=program status`, and
  `cp -r other/.claude ~` are changes. Write and Edit resolve `\Users\me`
  and `C:..\x` as Windows does. A commit or PR message (`-m`, `--body`,
  `--title`) may still name a guarded path. Reading next to `true`, `test`,
  `[ ... ]`, `printf` or PowerShell's `select` and `where` is no longer
  taken for a change (`cat .claude/settings.local.json 2>/dev/null || true`).

- secret-allow-guard 0.2.0: also flags `curl -u user:pass`, an
  `Authorization` header of any scheme (`Basic`, `token`), `docker login -p`,
  `redis-cli -a`, `mysqladmin -p` and the other `mysql*` and `mariadb*`
  clients, a value after `--token` or `--api-key` and a space, `aws configure
  set aws_secret_access_key`, `DB_PASS=` and `passphrase=`, a password with a
  `$` inside it, a Stripe live key, a Google API key and a JWT. It reads the
  user settings in `CLAUDE_CONFIG_DIR` too.
- tf-lint 0.5.0: the secret deny also matches the AWS secret key under the
  provider's `secret_key` and the API's `SecretAccessKey`. The Terraform
  checks now read a rule resource that holds a nested block (an
  `aws_security_group_rule` with `lifecycle` was skipped), blocks with
  unquoted labels (`resource aws_kms_key logs {`, `provider aws {`),
  `*.tofu` files and ARNs in any `aws-*` partition, and ignore a setting
  inside a `/* */` comment that starts its line.
- jev-guard 0.3.0: also checks the script run without its extension
  (`tools\jev`) and a direct call to `api.typesafe.ai` (`curl`,
  `Invoke-RestMethod`). A name split by quotes or a PowerShell backtick
  (`prod.tf''vars`) is read whole. More secret files count (`prod.env`,
  `.envrc`, `cat <.env`, anything under `.aws`, `.ssh`, `.kube`, `.docker`,
  `.azure` or `gcloud`, `.git-credentials`, `.pypirc`, `*.ppk`, `*.jks`),
  as do the key formats tf-lint denies (GitLab, fine-grained GitHub, npm,
  Anthropic, OpenAI, Stripe live, Google, Supabase), a secret read by
  `env:NAME`, `GetEnvironmentVariable` or `printenv NAME`, the whole
  environment piped on, and the output of `gh auth token`, `aws
  secretsmanager get-secret-value`, `aws configure get`, `terraform output`,
  `show` and `state pull`. A profile named for GovCloud counts as GovCloud.
- model-guard 0.3.0: more Codex runs are checked: the interactive CLI given a
  prompt (`codex "fix it"`), the CLI started by a package runner (`npx
  @openai/codex exec`, `npm exec`, `pnpm dlx`, `bunx`), and the companion run
  by `bun` or `deno`. `-c review_model=x` and a padded `-c " model = x"` count
  as the model, and a `--model` that the companion reads as the value of
  `--cwd`, `--prompt-file`, `--base` or `--scope` no longer counts as the
  flag. With `MODEL_GUARD_SUBAGENT_MODEL` set, a `claude` run from the shell
  that names another model (`--model`, or a model in its `--agents` or
  `--settings` JSON) is denied, and a session started with
  `mcp__ccd_session__start_session` inherits this session's model whatever
  model the call names.
- self-guard 0.3.0: a path built through a variable is now filled in before
  the command is read. `$d="$HOME\.claude"; Copy-Item x "$d\CLAUDE.md"`,
  `d=~/.claude; rm $d/settings.json`, `export D=...` and `Join-Path $HOME
  ".claude"` are denied like the literal path; reading through a variable
  still runs. Set-Variable and values from other commands are still not
  followed.
- `examples/managed-settings.json`: a managed-settings baseline for a
  company rollout (mods locked on, marketplace pinned to a commit, bypass
  mode off, managed-only hooks and permission rules, credential-file deny
  rules, sandbox network allowlist, OpenTelemetry export, retention). The
  README's "A managed-settings baseline" explains each block and what the
  telemetry does not record. `npm test` checks the file.
- secret-read-guard (new): denies reading a credential file into the
  conversation by `Read`, `Grep`, or a shell command that prints it or
  copies it out (`.env`, AWS, SSH and cloud CLI credentials, private keys,
  Terraform state and `*.tfvars`, `.npmrc`, `.netrc`, kube and Docker
  config); dumping the whole environment; and commands that print a stored
  credential (`aws configure get` of a secret, `aws configure
  export-credentials`, `gh auth token`, `git credential fill`, `terraform
  state pull`). `.env.example`, `*.pub`, existence checks and programs that
  use a file without printing it still run. `SECRET_READ_ALLOW` exempts
  globs. The mod count is seventeen.
- tf-lint 0.4.0: the secret deny on edits also covers GitLab, npm,
  Anthropic, OpenAI, Stripe live, Google API, Azure storage and Supabase
  keys, Slack `xoxs-` tokens and webhooks, and PGP and any other
  `PRIVATE KEY` block. A value holding `EXAMPLE` still passes.
- aws-guard: also denies, by AWS CLI and by cmdlet, calls that turn off
  logging or detection (CloudTrail, GuardDuty, Config, Security Hub,
  `logs delete-log-group`/`put-retention-policy`, `ec2 delete-flow-logs`),
  open S3 to the public (public access block, bucket policy, bucket ACL,
  bucket encryption), change IAM access or identities (access keys, login
  profiles, attach/detach/put policy, trust policy, policy versions, group
  membership, MFA, password policy, SAML and OIDC providers, any `delete-*`),
  weaken KMS keys (`disable-key`, `put-key-policy`, grants), or destroy data
  (`s3 rb`, `s3 rm --recursive`, `s3api delete-bucket`, RDS, DynamoDB, EFS,
  `ec2 terminate-instances`, `secretsmanager delete-secret` without a
  recovery window, `backup delete-*`, `route53 delete-hosted-zone`).
  `--dry-run` on EC2 and `--dryrun` on `s3` pass.
- taint-guard: in a tainted session, denies git calls that name a URL or
  `user@host:` (`clone`, `fetch`, `pull`, `ls-remote`, `remote`,
  `submodule`, `config`, `archive`); installs from a URL or with the index,
  registry or proxy pointed elsewhere (`pip`, `uv`, `npm`, `pnpm`, `yarn`,
  `bun`, `npx`, `python`, `PIP_INDEX_URL`, `GOPROXY`); `docker`/`podman`
  pulls and runs and `go get`/`install`/`run` of a host-qualified image or
  module; and DNS and ping tools (`nslookup`, `dig`, `host`, `ping`,
  `Resolve-DnsName`, `Test-NetConnection`, `tracert`, `traceroute`). Plain
  `git fetch`/`pull` against configured remotes still run. `gh` views,
  diffs, `gh run view --log` and `gh api` now taint the session like `curl`,
  since they return text third parties write.
- The repository is a plugin marketplace (`.claude-plugin/marketplace.json`),
  so an organization can install the mods from a release tag and lock them
  on through managed settings. The README's "Deploying across an
  organization" shows how.
- README: a versioning rule for mods and releases; the stated minimum Claude
  Code release now follows the one pinned in `package.json`; the mod count
  is sixteen.
- jev-guard: its `plugin.json` carries author and license like the others.
- CI: `npm test` fails when a mod's `plugin.json` lacks name, version,
  description, author or license, or the marketplace does not list every
  mod. The test job's runner blocks network egress except GitHub and the
  npm registry.
- cleanup-check: at session start, counts plugin versions that updates left
  in `~/.claude/plugins/cache` and shows the count in a toast. With
  `CLEANUP_CHECK_PRUNE_CACHE=1` it deletes them, keeping each version
  `installed_plugins.json` lists and any plugin updated in the last day.
  Plugins it cannot place are left alone, including an install path deeper
  than a version folder. Paths compare case-insensitively only on Windows
  drive paths.
- cleanup-check: in Desktop, a Clean up button beside what is left drafts the
  ask into the prompt box (merged branches with `git branch -d`, ask before
  any unmerged branch or secret file); nothing runs until you send it.
- taint-guard: `gh pr merge` runs in a tainted session. A body, subject or
  author flag, `--admin`, a URL off github.com, or `GH_HOST` still deny it.
- taint-guard: `TAINT_GUARD_BROWSER_HOSTS` names sites where the browser
  tools work without tainting the session. The guard reads tab addresses from
  the browser's own tab list before and after each call, never from page
  text. In a tainted session one step on a listed tab still runs; page
  scripts and multi-step batches do not. Any other site, or a tab whose
  address the list does not confirm, taints or is denied as before.
- secret-allow-guard (new): at session start, warns when a Claude settings
  file holds a permission rule with a literal secret, and when the project's
  `.claude/settings.local.json` is tracked by git or not git-ignored.
- model-guard: `codex queue`, `resume` and `fork` count as CLI runs, since
  each runs a model; before, only `exec`, `e` and `review` did.
- shell.ts (all six guards): the rest of a heredoc's opening line is read as
  a command again. `cat <<EOF | terraform apply -auto-approve` got past
  terraform-guard, and the same held for every guard that shares the parser.
  Also: `<<<` is a here-string, not a heredoc that hid the lines after it; an
  unquoted heredoc's `$( )` and backticks count as calls; and a heredoc piped
  to a shell after its end (`cat <<EOF |` ... `EOF` `sh`) is read as its script.
- self-guard: a heredoc fed only to a reader, `git commit`/`tag` or the Codex
  companion is data, so a commit message or Codex brief that names
  `~/.claude` runs. One fed to a shell, `node` or any other program is still
  searched. `NODE_OPTIONS` in the session's environment, not only in the
  command, stops the companion counting as a reader.
- model-guard: the `codex` CLI has no `--effort`, so no CLI run could pass the
  guard and start. It now takes `-c model_reasoning_effort=x` as the effort,
  reads `-c model=x`, `-mx` and `-m=x` as the model (each must match), and
  denies a profile, `--oss` or another provider.
- model-guard: `node -e`, `-p` or `-` (stdin) given the companion's path as
  an argument is no longer taken for a Codex run. Found in a Codex review.
- model-guard: the Codex companion's `review` and `adversarial-review` need
  only the flags other than `--effort`, which they do not take. Before,
  `/codex:review` could not run at all and `adversarial-review` read
  `--effort medium` as its focus text.
- model-guard: a later `-m`, `-model` or `--m=` that switches the model, or
  `-effort` the effort, now counts, as the companion reads them; and a Node
  option with a value before the script (`--require node:fs`) no longer hides
  a companion run. Found in a Codex review.
- self-guard: new mod. Denies edits, shell writes and `claude plugin`/`mcp`/`config`
  changes to Claude Code's own config and code (`~/.claude`, `~/.claude.json`,
  the mod folders, project `.claude` settings), so an agent cannot switch off
  its own guardrails or plant a hook. Add it to `CLAUDE_CODE_PLUGIN_DIRS`.
- self-guard: `node <codex-companion.mjs>` from the Codex plugin counts as a
  reader, so `/codex:setup` and Codex tasks run from the main session, unless
  another argument names a guarded path, it toggles the review gate, or the
  command mentions `NODE_OPTIONS`. Other plugin scripts are still denied.
  `cut` and `which` count as readers.
- Removed clean-view, tf-reminder and codex-meter, which duplicated what
  Claude Code Desktop already shows or drew only in the CLI. Desktop has its
  own task list and hides tool calls; tf-reminder's status line never showed
  there. Drop them from `CLAUDE_CODE_PLUGIN_DIRS`, and remove
  `CODEX_METER_WARN_PERCENT` and `CODEX_METER_SESSION_RUNS` if set.
- usage-band: takes over codex-meter's warning. After a Codex run with a
  window at 20% left or less, it tells the model so the next review can wait,
  and notifies you once per window.
- README: lists jev-guard.
- terraform-guard: denies `-auto-approve` passed through `TF_CLI_ARGS`,
  `TF_CLI_ARGS_apply` or `TF_CLI_ARGS_destroy`, set in the command or
  inherited.
- Shell parser (terraform-guard, aws-guard, destructive-guard, model-guard,
  taint-guard, tf-reminder): a heredoc piped to a shell (`bash <<EOF`,
  `cat <<EOF | sh`) is now read as a script. Other heredocs, like commit
  messages, are still treated as plain text.
- aws-guard: `aws iam delete-role --role-name help` is no longer mistaken for
  a help call.
- destructive-guard: each `cd` resolves from the folder the previous one
  landed in, so `cd ..; cd ..; rm -rf app/cache` is checked where it actually
  runs.
- jev-guard: denies secrets passed by variable (`$env:AWS_SECRET_ACCESS_KEY`),
  and treats a GovCloud region set on the active profile in the AWS config
  file as GovCloud work.
- tf-lint: a `tags = { ... }` map no longer hides an open management port on
  a security group rule resource.
- commit-identity-guard: checks commits run through a quoted path to git.
- clean-view, taint-guard: timer callbacks no longer leave unhandled
  rejections.
- taint-guard: once tainted, a WebFetch is denied when its URL carries data:
  a query string, userinfo, or a path segment or host label shaped like
  encoded data (base64, hex, a token). Plain docs and GitHub URLs still run,
  and hosts in `TAINT_GUARD_TRUSTED_HOSTS` always run.
- gh-ci-status: also finds workflow runs waiting for approval when other
  checks passed. Such a pull request reads "workflows need approval" with
  Approve, not "checks passed" with Merge.
- cleanup-check: a branch whose remote is gone but that git does not see as
  merged is no longer called merged. It shows as "remote is gone, delete if
  merged", since a squash merge and an unmerged delete look alike.
- commit-identity-guard: denies more than one `git commit` per command, so
  each one's repo and identity are checked. `git commit -C <commit>` and
  `--reuse-message` are checked like `--amend`: the reused author and message
  count.
- codex-meter: counts every Codex run in a command, not one per command.

- cleanup-check: works in Desktop too, where what is left to clean up shows
  in a line above the prompt, since Desktop draws no mod status lines.
- taint-guard: `/taint-clear` continues the session where it stopped, so you
  no longer type "continue" after clearing the lock.
- gh-ci-status: also lists pull requests a workflow opened (release-please)
  on repositories you own. When their workflow runs wait for approval, the row
  says "workflows need approval" and an Approve button approves them in two
  presses. Approving is a button only, so the model cannot do it.
- taint-guard: a `gh api` GET to GitHub runs in a tainted session; a method,
  field or input flag, `--hostname`, a full URL, or `GH_HOST` still deny it.
- taint-guard: `TAINT_GUARD_READ_SERVERS` names MCP servers whose read tools
  (`search`, `get`, `list`, `read`, `query`) still taint the session but stay
  usable once it is tainted.
- usage-band (new): Claude and Codex plan usage left, with reset times,
  in a band above the prompt on Claude Code Desktop, which draws no mod
  status lines. Codex's is there for work handed to Codex, which spends
  its own plan.
- README: a Works in column says which mods work in the CLI, in Desktop,
  or both.
- terraform-guard, aws-guard, destructive-guard, self-guard,
  commit-identity-guard, jev-guard, model-guard, taint-guard: a command
  given to the `Monitor` tool or to the desktop app's terminal tool
  (`mcp__terminal__run_in_terminal`) is now checked the way a Bash or
  PowerShell command is; before, it ran past every guard. taint-guard also
  treats a `Monitor` WebSocket as an untrusted read, denies one in a
  tainted session, and reads the terminal tool's command even when
  `TAINT_GUARD_TRUSTED` names its server. Other MCP tools that run a
  command are still not read: deny them by name in managed settings.

## 0.6.0 (2026-10-28)

- taint-guard: `TAINT_GUARD_TRUSTED_HOSTS` names hosts (and their
  subdomains) whose pages a WebFetch reads without tainting the session.
- gh-ci-status: shows "needs approval", "changes requested", "awaiting
  deployment: <job>" for a job held by an environment's protection rules, and
  "blocked by a branch rule"; Merge appears only when nothing holds it.
- gh-ci-status: also lists open Dependabot pull requests on repositories you
  own, so you can review and merge them from the band.
- gh-ci-status: a pull request you merge from the band leaves it right away,
  instead of coming back with Merge while GitHub search still lists it as open.

## 0.5.0 (2026-10-24)

- destructive-guard (new): denies recursive deletes outside the project or
  a temp folder, `git push --force`, `reset --hard`, `clean -f`,
  `checkout .`, `stash clear`, `DROP`/`TRUNCATE`/`DELETE` without `WHERE`
  sent to a database client, and disk formats.

## 0.4.0 (2026-10-24)

- taint-guard (new): once a session reads untrusted content (WebFetch,
  WebSearch, an untrusted MCP tool, a `curl` or `Invoke-WebRequest`), denies
  network tools, `git push`, `gh` and AWS writes, `terraform apply`, package
  publishes, untrusted MCP tools and WebFetch with a query string until the
  user types `/taint-clear`. `TAINT_GUARD_TRUSTED` names trusted MCP tools.

## 0.3.0 (2026-10-24)

- model-guard (new): starts every subagent on the model named in
  `MODEL_GUARD_SUBAGENT_MODEL`, and denies Codex runs that leave out the flags
  in `MODEL_GUARD_CODEX_ARGS`.
- tf-lint: flags a KMS key without `enable_key_rotation = true` or a
  `deletion_window_in_days` of 7 to 30, and a GovCloud provider without
  `use_fips_endpoint = true`.
- aws-guard: also denies the AWS Tools for PowerShell cmdlets for the same
  calls (`Remove-IAMRole`, Organizations changes, `Request-KMSKeyDeletion`);
  `-WhatIf` passes.
- aws-context: takes a profile's region from `~/.aws/config` when no command
  or variable sets one, so a GovCloud profile is flagged before any region
  appears.
- commit-identity-guard: reads message files given with `-F`, `--file` or
  `--body-file` for Claude trailers.
- tf-reminder: tracks `fmt` and `validate` per folder, so a run in one stack
  no longer clears an edit in another; the status line names the folders.

## 0.2.0 (2026-10-22)

- output-trimmer: each save empties saved logs older than seven days, so full
  plan and scan output does not stay in the temp folder.
- codex-meter (new): a status line with the Codex plan's 5-hour and weekly
  usage from Codex's session logs, a warning near a limit, and an optional
  per-session run limit.

## 0.1.0 (2026-10-22)

First public release: eleven mods.

- Guards: terraform-guard, aws-guard, tf-lint, commit-identity-guard.
- Context and tools: tf-plan-summary, output-trimmer, gh-ci-status.
- Display and reminders: aws-context, tf-reminder, cleanup-check, clean-view.
- CI runs every mod's tests against Claude Code 2.1.309, plus Gitleaks, Checkov, Trivy and zizmor.
