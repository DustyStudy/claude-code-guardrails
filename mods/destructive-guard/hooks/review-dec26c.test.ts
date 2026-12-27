import { expect, test } from 'claude-code/testing'

// Third Dec 26 review: xargs -I with a written-out program that only reads, and the project's top folder piped to a delete.
// true: the guard must let it run.
const BASH = ['Bash']
const CASES: readonly (readonly [command: string, isAllowed: boolean, tools?: readonly string[]])[] = [
  ...[
    'echo src | xargs -I{} git add {}', 'git ls-files | xargs -I{} grep -l foo {}', 'cat l | xargs -I{} git log -1 {}', 'git diff --name-only | xargs -I% grep -n "foo bar" %', 'git ls-files | xargs -n 1 -I{} wc -l {}', 'git ls-files | xargs -I {} cat {} | wc -l',
    'git rev-parse --show-toplevel | xargs ls', 'git rev-parse --show-toplevel | xargs basename', 'git rev-parse --show-toplevel || pwd',
  ].map(command => [command, true] as const),
  // The marker as a program, a subcommand or an option, and a second call beside one that only reads.
  ...[
    'cat l | xargs -I{} {} push -f; git log', 'cat l | xargs -I{} env {} push --force; git log', 'cat l | xargs -I{} git {} --hard', 'cat l | xargs -I{} git reset --hard {}', 'cat l | xargs -I{} git checkout -- {}', 'cat l | xargs -I{} git push origin :{}', 'cat l | xargs -I{} git branch -D main {}', 'cat l | xargs -I{} git submodule foreach {}', 'cat l | xargs -I{} git bisect run {}', 'cat l | xargs -I{} git stash {}',
    'git ls-files | xargs -I{} echo {} && $GIT push -f', 'git ls-files | xargs -I{} grep $(git reset --hard) {}', 'git ls-files | xargs -I{} grep "$(git reset --hard)" {}', 'git log | xargs -I{} cat {} | $X reset --hard', 'git ls-files | xargs -I{} grep foo {} | xargs git checkout --',
  ].map(command => [command, false, BASH] as const),
  ...['git rev-parse --show-toplevel | xargs rm -rf', 'git rev-parse --show-toplevel | xargs -I{} rm -rf {}', 'git rev-parse --show-toplevel | timeout 9 xargs rm -r'].map(command => [command, false] as const),
  // An item of a listing, picked by its place and deleted.
  ...['(gci ~)[0].Delete($true)', '$f = gci ~ -Directory; $f[0].Delete($true)', '$f = Get-Item *; $f[-1].Delete()', '$i = 0; $f = gci ~; $f[$i].Delete()'].map(command => [command, false, ['PowerShell']] as const),
  ...['$f = gci dist; $f[0].Name', '(gci *.log)[0].FullName', '$rows[0].Delete()'].map(command => [command, true, ['PowerShell']] as const),
  ...[
    '$d = (Get-ChildItem ~ -Directory)[0].FullName; $d | Remove-Item -Recurse -Force', '$old = (Get-ChildItem C:\\Users\\me -Directory)[0].FullName; $old | Remove-Item -Recurse -Force', '$d = (gci ~)[0]; $d | Remove-Item -Recurse -Force', '$d = (Get-Item ~)[0]; $d.Delete($true)', "(gci ~)[0].'Delete'($true)",
    '$d = ((gci ~))[0].FullName; $d | ri -r -fo', '$d = @(gci ~)[0]; $d | ri -r -fo', '$d = (gci ~).FullName[0]; $d | ri -r -fo', "$d = (gci ~ | where Name -like 'D*')[0].FullName; $d | ri -r -fo", '$d = (gci ~ | sort LastWriteTime)[0].FullName; $d | ri -r -fo', '$d = (Resolve-Path ~\\*)[0].Path; $d | ri -r -fo',
    '$d = gci ~ -Directory | sort LastWriteTime | select -First 1; $d | ri -r -fo', '$f = gci ~; $g = $f[0]; $g.Delete($true)', '$d = (gci ~)[0].FullName; $e = $d; $e | ri -r -fo', 'cd ~; $d = (gci)[0].Name; $d | ri -r -fo',
  ].map(command => [command, false, ['PowerShell']] as const),
  ...[
    '$old = (Get-ChildItem dist -Directory)[0].FullName; $old | Remove-Item -Recurse -Force', "$old = (gci dist -Directory | where Name -like 'v*')[0].FullName; $old | ri -r -fo", '$logs = gci *.log | sort LastWriteTime -Descending | select -Skip 5; $logs | Remove-Item', '$f = (gci . -Filter *.tmp)[0]; $f | Remove-Item',
    '$log = (gci ~ | sort LastWriteTime)[0].FullName; Get-Content $log; ri dist -r -fo', '$h = (Get-Item ~).FullName; ri "$h/proj/dist" -r', 'Get-ChildItem dist; $table.Rows[0].Delete()',
  ].map(command => [command, true, ['PowerShell']] as const),
  // An indexed .delete() in code or in text is no listing's.
  ...[
    "cat > src/list.ts <<'EOF'\nexport const dir = 'x'\npending[id].delete(name)\nEOF", "ls src && grep -rn 'items\\[0\\].delete()' src", "sed -i 's/store\\[id\\].delete()/store.remove(id)/' src/a.ts && ls src", 'git commit -m "fix: ls uses sessions[id].delete()"', "python3 - <<'EOF'\nimport os\nfor f in os.listdir(dir):\n    rows[0].delete()\nEOF",
  ].map(command => [command, true, BASH] as const),
  // What git rev-parse prints, with an option of git's or its errors silenced.
  ...[
    'git rev-parse --show-toplevel 2>/dev/null | xargs rm -rf', 'git rev-parse --show-toplevel 2> /dev/null | xargs rm -rf', 'git -C . rev-parse --show-toplevel | xargs rm -rf', 'git -c a.b=c rev-parse --show-toplevel | xargs rm -rf', 'cd sub && git rev-parse --show-toplevel | xargs rm -rf',
    'git rev-parse --git-dir | xargs rm -rf', 'git rev-parse --absolute-git-dir | xargs rm -rf', 'git rev-parse --git-common-dir 2>/dev/null | xargs rm -rf', 'git rev-parse --git-dir | xargs -I{} rm -rf {}/objects',
  ].map(command => [command, false] as const),
  ...['git rev-parse --git-dir 2>/dev/null | xargs ls', 'git -C sub rev-parse --show-toplevel | xargs ls', 'git rev-parse --git-dir | xargs -I{} cat {}/HEAD', "git rev-parse --show-toplevel | xargs -I{} find {} -name '*.pyc' -delete"].map(command => [command, true] as const),
  // tr turns one mark into line ends, and a shell runs the lines.
  ...[
    "echo 'ls@git reset --hard' | tr @ '\\n' | sh", "echo 'ls@pwd,git reset --hard' | tr @ '\\n' | tr , '\\n' | bash", "echo 'ls;git push --force origin main' | tr ';' \"\\n\" > s; bash s",
    "r() { bash; }; echo 'a b@rm -rf ~' | tr @ '\\n' | r", "echo 'ls,git reset --hard' | tr , ';' | bash",
  ].map(command => [command, false, BASH] as const),
  ...[
    "echo 'note, git push --force is bad' | tr , '\\n'", "git log --format='%h|%s' | tr '|' '\\n' | head", "echo \"$PATH\" | tr : '\\n' | grep git", "git diff --name-only | tr '\\n' ' '",
  ].map(command => [command, true] as const),
  // The verb or the target reaches the program through xargs, parallel, a heredoc or a loop.
  ...[
    'echo reset | xargs -I{} git {} --hard', 'echo --force | xargs git push origin main', 'parallel git {} --hard ::: reset', 'xargs -I{} git {} --hard <<< reset', 'cat <<EOF | xargs git\nreset --hard\nEOF', 'for v in reset; do git $v --hard; done', 'echo -delete | xargs find ~', 'echo git | xargs -I{} rm -rf .{}', 'rm -rf .git/{objects,refs}/*', 'rm -rf ~/{a,.}/*',
  ].map(command => [command, false, BASH] as const),
  // A \ that ends a line joins it to the next; it is the root folder only where nothing follows, or where it stands on its own.
  ...['rclone sync dist \\\n  r:b/dist', 'rclone sync . \\\n  r:b/dist', 'rclone move dist \\\n  r:b/dist \\\n  --progress', 'rclone delete \\\n  r:b/tmp'].map(command => [command, true] as const),
  ...['rclone sync r:b \\\n  ~', 'rclone sync r:b \\\n  /', 'rclone sync r:b \\', "rclone sync r:b '\\' \\\n  --fast-list", 'rclone sync r:b \\ \\\n  --fast-list', 'rclone purge \\\n  r:'].map(command => [command, false] as const),
  // In Bash these are rclone sync r:b and rclone purge r:b, with no second folder; in PowerShell the \ is one, the root.
  ...['rclone sync r:b \\\n', 'rclone sync r:b \\\n; ls', 'rclone purge \\\n  r:b'].flatMap(command => [[command, true, BASH], [command, false, ['PowerShell']]] as const),
]

for (const [command, isAllowed, tools = ['Bash', 'PowerShell']] of CASES) {
  for (const tool of tools) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
