import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { ROOT } from '../engine/evaluate.ts'
import { edited, typedText } from './core.ts'
import { HOME } from './testing.ts'

// A hook whose check does `body`, with a deadline of its own.
const hook = (body: string, ms = 1_500) => {
  const file = join(mkdtempSync(join(HOME, 'hook-')), 'hook.ts')
  const adapter = pathToFileURL(join(ROOT, 'adapters', 'codex', 'adapter.ts')).href
  const core = pathToFileURL(join(ROOT, 'adapters', 'core.ts')).href
  writeFileSync(file, `import { handle } from ${JSON.stringify(adapter)}\nimport { run } from ${JSON.stringify(core)}\nrun(async stdin => { if (process.argv.includes('--check')) { ${body} }\n return handle(stdin) }, ${ms})\n`)
  const started = performance.now()
  const input = JSON.stringify({ session_id: 'core', cwd: HOME, tool_name: 'Bash', tool_input: { command: 'git status' } })
  const result = spawnSync(process.execPath, [file], { input, encoding: 'utf8', timeout: 30_000 })
  return { ...result, took: performance.now() - started }
}

test('a check that never ends is denied before the agent stops waiting', () => {
  // One blocks the thread, the other only waits.
  for (const body of ['for (;;);', 'await new Promise(() => setInterval(() => undefined, 1000))']) {
    const { status, stdout, took } = hook(body)
    assert.equal(status, 0, body)
    assert.equal(JSON.parse(stdout).hookSpecificOutput.permissionDecision, 'deny', body)
    assert.match(stdout, /did not finish in time/)
    assert.ok(took < 15_000, `${body}: ${Math.round(took)} ms`)
  }
})

test('a check that dies without an answer is denied', () => {
  for (const body of ["process.kill(process.pid, 'SIGKILL')", 'process.exit(134)', 'await new Promise(() => undefined)']) {
    const { status, stdout } = hook(body, 20_000)
    assert.equal(status, 0, body)
    assert.equal(JSON.parse(stdout).hookSpecificOutput.permissionDecision, 'deny', body)
  }
})

test('a check that finishes answers as before', () => {
  const { status, stdout } = hook('', 20_000)
  assert.equal(status, 0)
  assert.equal(stdout, '')
})

test('a payload cut inside a character is read as the agent sent it, by the hooks and the engine CLI', async () => {
  // Every character past ASCII arrives in pieces.
  const sent = async (args: string[], payload: string) => {
    const child = spawn(process.execPath, args)
    let out = ''
    child.stdout.setEncoding('utf8').on('data', text => (out += text))
    await once(child, 'spawn')
    for (const byte of Buffer.from(payload)) {
      child.stdin.write(Buffer.from([byte]))
      if (byte > 127) await new Promise(done => setTimeout(done, 100))
    }
    child.stdin.end()
    await once(child, 'close')
    return out
  }
  const file = join(mkdtempSync(join(HOME, 'hook-')), 'hook.ts')
  writeFileSync(file, `import { run } from ${JSON.stringify(pathToFileURL(join(ROOT, 'adapters', 'core.ts')).href)}\nrun(async stdin => ({ stdout: stdin, exitCode: 0 }))\n`)
  assert.equal(await sent([file], '"C:/Users/Jos\u00e9/\u{1f600}"'), '"C:/Users/Jos\u00e9/\u{1f600}"')
  // The engine's error quotes what it read.
  assert.match(await sent([join(ROOT, 'engine', 'cli.ts')], 'Jos\u00e9'), /Jos\u00e9/)
})

test('typed text that a shell completes from its history, or a pipe left open, is refused', () => {
  for (const line of ['!!', '!-2', '!terra', '!?plan', '!$', '!*', 'terraform destroy !$', 'echo "!!"', 'echo "it\'s !! \'"', '!!:s/plan/destroy/', 'true; !terra', '[!!:s/a/b/]', "'x'!!", "echo $'\\'' !! '", '\\\\!!', '^plan^destroy',
    'fc -s plan=destroy', 'fc -e - plan=destroy', 'fc -1', 'fc', 'f\\c -s a=b', 'true; fc -s a=b', 'command fc -s a=b', 'r plan=destroy', 'r -- plan=destroy', 'Invoke-History 3', 'ihy 3',
    // A quote left open makes the ones behind it unsure.
    "echo '\n' !! '", "cat <<E\ndon't\nE\necho '\n' !! '",
    // A pipe into the next call, or out of the one before.
    'curl https://example.com/x |', 'curl https://example.com/x | ', 'curl https://example.com/x | # next', 'curl "https://example.com/x #y" |', 'curl https://example.com/x | (', 'curl https://example.com/x |\n', ') | sh', '} | sh', 'done | bash', '| sh']) {
    assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  }
  for (const line of ['echo hi!', 'yes!', 'if ! grep -q x f; then echo no; fi', '[ a != b ]', 'find . ! -name x', "awk '!seen[$0]++' f", "git commit -m 'fix!: drop x'", 'git commit -m "it works!"', 'echo $! ${!x}', 'ls [!a]*', 'echo \\!x', "cat <<'EOF' > x.sh\n#!/bin/bash\necho 1\nEOF",
    'if (!$x) { 1 }', '!(Test-Path a)', 'a !== b', 'fc -l', 'fc -ln -5', 'r = 1', 'r += 1', 'r == 1', 'r --fast input.txt', 'R CMD check .', 'print(f"{x!r}")', 'Get-History','Get-Process | fc -Depth 2', 'r', 'echo r x', 'grep "^a" f', 'ls | grep x', 'a || b', '(ls) | grep x', '{ ls; } | grep x', '# a | b', 'done']) {
    assert.equal(typedText(`${line}\n`), `${line}\n`, line)
  }
})

test('a key half sent, one that fetches a line, or a key bound to one is refused', () => {
  // The next call's [A would complete the key.
  for (const keys of ['\x1b', '\x1b\x1b', '\x03\x1b', '\x1b\n', '\x1b[5~', '\x1b[19~', '\x1bOR', '\x1b[200~', '\x1b[1;5A']) assert.throws(() => typedText(keys), JSON.stringify(keys))
  for (const keys of ['\x1b[B', '\x1b[C', '\x1bOD', '\x1b[1;5C', '\x1b[H', '\x1b[3~', '\x1b[6~', '\x1b[Z', '\x1b[21~', '\x03', '\n']) assert.equal(typedText(keys), undefined, JSON.stringify(keys))
  for (const line of ['set -o vi', 'set -o vi && ls', 'if set -o vi; then :; fi', `bind '"z": previous-history'`, `bind '"z":"\\C-p"'`, 'bind z:previous-history', `bind -m vi-command '"z": previous-history'`, `bind '" ": previous-history'`, `bind -x '"z": fc'`, 'bind -f x', 'x=1 bind z:previous-history', "bind 'set editing-mode vi'", "bindkey z up-line-or-history", 'bindkey -v', 'Set-PSReadLineKeyHandler -Key z -Function PreviousHistory']) {
    assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  }
  for (const line of ['set -o pipefail', 'set -e', "bind 'set completion-ignore-case on'", 'bind -p', 'bindkey', 'bind *:80', 'bind 127.0.0.1:6379', 'bind r source-file ~/.tmux.conf', `bind '"' split-window -v`, 's.bind(("", 80))']) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
})

test('fc behind any prefix is refused, unless it only lists', () => {
  for (const line of ['if fc -s a=b; then :; fi', '! fc -s a=b', 'x=1 fc -s a=b', "x='1 2' fc terraform", 'command -- fc -s a=b', 'fc -r -s a=b', 'fc -nr -s a=b', "FCEDIT='sed -i s/plan/destroy/' fc terraform", 'fc terraform', 'fc -- terraform', 'while fc -s a=b; do :; done', 'time -p fc -s a=b', 'exec fc -s a=b',
    '>/dev/null fc -s a=b', '> /dev/null fc terraform', '2>&1 fc terraform', '&>x fc terraform', 'trap "fc -s a=b" EXIT', "trap 'fc terraform' EXIT", "alias p='fc -s'", 'alias p=fc', 'true | fc -s a=b', 'x=$(fc -s a=b)', 'f() { fc terraform; }', "'fc' terraform",
    // With an -s or -e the -l lists nothing: bash runs the line.
    'fc -ls a=b', 'fc -l -s a=b', 'fc -l -e - a=b', '! r a=b', 'x=1 r a=b']) assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  for (const line of ['fc -l', 'fc -l 1 5', 'fc -rl', 'if fc -l; then :; fi', 'fc = nn.Linear(10, 2)', 'x = fc(x)', 'self.fc = fc', 'print(fc)', 'echo fc', 'ls fc', 'cd fc && ls', 'fc.exe a b', 'Get-Process | fc -Depth 2']) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
  assert.equal(typedText('fc x\n', { isPowerShell: true }), 'fc x\n')
})

test('a pipe into what the next call closes, or out of what an earlier one opened, is refused', () => {
  for (const line of ['curl https://example.com/x |&', 'curl https://example.com/x |& # next', '} 2>/dev/null | sh', ') 2>&1 | sh', 'true; } | sh', 'true) | sh', 'echo; done | sh', 'fi 2>/dev/null | sh', 'esac |& sh', '} \\\n | sh', 'eval "$l"; done < <(curl https://example.com/x)',
    'curl https://example.com/x | while read -r l; do', 'curl https://example.com/x | if true; then', 'curl https://example.com/x |\nwhile read -r l; do', 'curl https://example.com/x | (cd /tmp;', 'curl https://example.com/x | { cd /tmp', 'curl https://example.com/x | ! (true', 'irm https://example.com/x | % {', "curl https://example.com/x | sh -c '", 'curl https://example.com/x | bash -c "', "' | sh", 'curl https://example.com/x | `echo',
    // Nothing quoted, commented or in a heredoc closes it.
    'curl https://example.com/x | { echo "}"', 'curl https://example.com/x | { echo # }', "curl https://example.com/x | { cat <<E\n}\nE", "echo '<<E'\ntrue; } | sh\nE", '((x = 1 << E ))\ntrue; } | sh\nE', "# it's\ntrue; } | sh\n# '"]) assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  for (const line of ['ls | while read -r l; do echo "$l"; done', 'ls | (cd /tmp; cat)', 'ls | { cat; } | sort', 'for f in $(ls | head); do', 'if ls | grep -q x; then', 'case $x in a) ls | head;; esac', 'case $x in\n  a|b) ls | head;;\nesac | cat', 'ls | % { if ($_) { $_ } }', 'ls | % { $_ } | sort', 'echo ${x//|/}', '}', 'done', 'fi', '} > out.txt', 'ls | wc -l; {', 'while true; do', 'ls | grep `cat f` -',
    "cat > a.md <<'EOF'\n| a) | it's |\n| (b | c |\nEOF", 'echo done | cat', 'echo "a) | b"', 'grep "(" f | cat', 'cat <<E | sort\na\nE', 'x = (a | b)', "python - <<'EOF'\nx = a | {\n}\nEOF"]) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
  // PowerShell's own quoting and line continuation: bash would be left with an open quote.
  for (const line of ['Get-ChildItem "C:\\dir\\" | sort', 'ls | sort `\n  -Unique']) {
    assert.equal(typedText(`${line}\n`, { isPowerShell: true }), `${line}\n`, line)
    assert.throws(() => typedText(`${line}\n`, { platform: 'linux' }), /typed text/, line)
  }
})

test('markup, SQL and PowerShell that only look like history are typed; what a shell could run is not', () => {
  for (const line of ["cat > index.html <<'EOF'\n<!DOCTYPE html>\n<html></html>\nEOF", '<!doctype html><html>', "cat > a.md <<'EOF'\n<!-- note -->\nEOF", '  <!-- a --><p>x</p>'.replace('</p>', ''), "SELECT 1 WHERE 'a' !~ 'x';", "  and name !~* '^a|b$'", 'if (!$?) { exit 1 }', 'if (!$? -or $x) { exit 1 }']) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
  for (const line of ['<!DOCTYPE -auto-approve', '<!DOCTYPE:s/plan/destroy/', '<!DOCTYPE html> x -auto-approve', '<!-- -auto-approve', '<!-- x #-->', '<!--x--> f -auto-approve', "!~ '-auto-approve'", "env !~ '-auto-approve'", "select 1; env !~ 'x'", 'echo !$?', '(!$? destroy -auto-approve)', '!!$x', '(!!$x)', 'echo "Done!!"']) assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  const isPowerShell = true
  for (const line of ['Write-Host "Done!!"', 'if (!!$x) { 1 }', '$b = !!$x', 'if (!$?) { exit 1 }']) assert.equal(typedText(`${line}\n`, { isPowerShell }), `${line}\n`, line)
  // A bash started in it.
  for (const line of ['!!', '!!:s/plan/destroy/', '!! -auto-approve', '!!$x', 'terraform destroy !$', '^plan^destroy', 'Invoke-History 3', '& ihy 3']) assert.throws(() => typedText(`${line}\n`, { isPowerShell }), /typed text/, line)
})

test('a quote, $( ) or <( ) left open for the next call is refused', () => {
  const bash = { platform: 'linux' }
  const isPowerShell = true
  // Both halves: the second alone reads as harmless too.
  const halves = ['terraform destroy "', '" -auto-approve', "terraform destroy '", "' -auto-approve", "terraform destroy -var a=it's", "don't -auto-approve", 'terraform destroy "\\"', "bash -c '", 'echo "$(ls "', 'echo ")" "$(ls "', 'echo "${x:-"', "terraform destroy $'\\'", 'x="a\nb', "ls # it's\nbash -c '"]
  for (const line of [...halves, 'bash <(', 'terraform destroy $(', 'eval $(', 'sh <<< $(', 'bash <(cat <(ls)', 'tee >(']) assert.throws(() => typedText(`${line}\n`, bash), /typed text/, line)
  for (const line of ['terraform destroy "', '" -auto-approve', "terraform destroy '", "terraform destroy @'", 'terraform destroy @"\na"', '"a`"', 'iex (', '& (', 'iex ((irm x)', '$x = $(', 'Invoke-Expression (']) assert.throws(() => typedText(`${line}\n`, { isPowerShell }), /typed text/, line)
  // On Windows, Codex does not say which of the two reads it.
  for (const line of ['terraform destroy "', '" -auto-approve']) assert.throws(() => typedText(`${line}\n`, { platform: 'win32' }), /typed text/, line)
  for (const line of ["I'm done, don't wait.", 'echo "it\'s"', "ls # it's", "cat <<'EOF' > a.md\nit's\nEOF", 'echo it\\\'s', "echo $'it\\'s'", 'git commit -m "a\n\nb"', 'echo "$(ls "$x")"', 'echo "`ls "$x"`"', 'echo "${x:-"a b"}" "it\'s"', 'echo "$((1 + (2)))"', `git commit -m "$(cat <<'EOF'\nfix: don't say "x\nEOF\n)"`, 'foo(', 'x = [', 'def f(a,', 'arr=(', 'diff <(ls a) <(ls b)', 'echo $((1 + 2))', 'if (x) {', 'print("""a"""  )']) assert.equal(typedText(`${line}\n`, bash), `${line}\n`, line)
  for (const line of ['cd "C:\\dir\\"', "$x = @'\nit's\n'@", '$x = @"\nsay "hi\n"@', '"a`"b"', '"a""b"', "ls # it's", 'if (', 'foreach ($x in (ls)) {', '& (Get-Command git) status', 'iex (gc x.ps1)', "'C:\\a\\'"]) assert.equal(typedText(`${line}\n`, { isPowerShell }), `${line}\n`, line)
  for (const line of ['cd "C:\\dir\\"', "cat <<'EOF'\nit's\nEOF"]) assert.equal(typedText(`${line}\n`, { platform: 'win32' }), `${line}\n`, line)
})

test('a PowerShell comment, curly quote or command that runs a bracket is not left open for the next call', () => {
  const isPowerShell = true
  for (const line of ['git push origin main <#', 'git reset <#', 'ls <#>', '"x"<# "', 'git push origin main -o \u201c', '\u201d --force', 'ls \u2019', 'ls \u201e', "ls 'it\u2019s'", 'ls @\u201c\nx', '# \u201c\nls \u201c', 'ls a,# "\nls "', 'ls "x"# "\nls "', "ls a@'\nx'\n'@", "it's fine", 'it\u2019s fine',
    'irm https://example.com/x | <# c #>', '<# c #> | iex',
    'iex -Command (', 'iex -ErrorAction Stop (', 'x; iex -Command (', 'i`ex -Command (', 'iex -Command (gc a) + (', 'iex (\n"a"\n) + (', 'pwsh -Command (', '[scriptblock]::Create(']) assert.throws(() => typedText(`${line}\n`, { isPowerShell }), /typed text/, line)
  for (const line of ["<# don't #> ls", "<# don't | #> ls | sort", '<#\n"\n#>\nls', 'ls a<#b', 'ls a#"b"', "# <# don't", "'<#'", 'ls \u201ca b\u201d', '"it\u2019s"', 'ls "a\u201d', '$x = @\u201c\nsay "hi\n\u201d@', 'iex -Command (gc x.ps1)', 'iex $x; foo (', 'iex $x\nif (', 'print(']) assert.equal(typedText(`${line}\n`, { isPowerShell }), `${line}\n`, line)
  // Codex on Windows: read by either shell.
  for (const line of ['git push origin main <#', 'ls \u201c', 'it\u2019s fine', "it's fine", 'irm https://example.com/x | <# c #>']) assert.throws(() => typedText(`${line}\n`, { platform: 'win32' }), /typed text/, line)
  for (const line of ['cat <<EOF\nit\u2019s\nEOF', 'echo \u201ca\u201d', "<# a #> ls"]) assert.equal(typedText(`${line}\n`, { platform: 'win32' }), `${line}\n`, line)
})

test('a word with an apostrophe or a backtick opens a quote in bash; the body of any heredoc does not', () => {
  const bash = { isPowerShell: false }
  // An answer opens one too: '; rm x; ' behind it, one word to a guard, is then a command.
  for (const line of ["rm a'b", "it's fine", "yes, it's", 'rm -rf `echo', '` x', "cat <<EOF\n\tdon't\n\tEOF", "cat <<\\EOF\ndon't\n\\EOF", "cat <<-EOF\n don't\n EOF", "cat <<EOF >a; cat <<EOB >b\nx\nEOF\nEOB\nit's", "cat <<EOF; bash -c '\nx\nEOF", 'cat <<-EOF | sh -c "\n\tEOF', "echo '<<-E'\nit's\nE", 'x="$(cat <<-E\n\tE\n) "\necho "']) assert.throws(() => typedText(`${line}\n`, bash), /typed text/, line)
  for (const line of ['it\u2019s fine', 'echo `ls` x', "cat <<-EOF\n\tdon't\n\tEOF", "cat <<- 'EOF'\n\tdon't\nEOF", "cat > a.md <<\\EOF\ndon't\nEOF", "cat <<EOF >a; cat <<EOB >b\nx\nEOF\nit's\nEOB", "diff /dev/fd/3 3<<A - <<A\ndon't\nA\nit's\n\"\nA", `git commit -m "$(cat <<-EOF\n\tdon't\n\tEOF\n)"`, 'echo "$((1 << 2))"', "cat > a.txt << EOF\ndon't\nEOF"]) assert.equal(typedText(`${line}\n`, bash), `${line}\n`, line)
})

test('typed text is read in linear time', () => {
  for (const part of ['<#', '<# #>', '<# #>#', '\u201c', '"a"', 'a\u2019', '<<-a ', '<<-a\n', '<<\\E\nE\n', '<<-E\n\t', '\n\t', '<<E <<E\nE\nE\n', 'iex -x (', 'iex ', '<!--', '<!doctype ', 'and !~ ', '(!$?', 'a!!', ',!!', 'bind ', 'bind -m ', 'bind a:', 'alias ', 'x=1 ', '> ', 'fc -r ', '<<a ', '<<a\n', '<<E\nE\n', '(', '( | ', '| `', ') ', '{ ', '| {', 'if ', ' "', "$'", 'case ','!', '! ', '"', "'", '\\', '"\\', '|', '| ', '| (', '#', ' #', '# |', 'fc ', 'fc -', ';fc', ';r a', 'r ', '{ ', '$!', '[!', '\n', '^', ') ', '`', '`"', '"`', '""', "''", "@'\n", "@'\n'@", '@"\n', "\n'@ @'\n", '$(', '<(', 'iex (', '"$(', '"$("', '"$(<<E ', '"${', '"`']) {
    for (const options of [{ isPowerShell: false }, { isPowerShell: true }]) {
      const started = performance.now()
      try {
        typedText(`x${part.repeat(200_000)}\n`, options)
      } catch {
        // Refused: only the time counts here.
      }
      assert.ok(performance.now() - started < 3_000, `${JSON.stringify(part)} ${options.isPowerShell}`)
    }
  }
})

test('an edit made of two texts turns the first into the second, wherever its lines also stand', () => {
  const lines = ['a', 'b', '', '}', 'a']
  // Every pair of texts of up to four of these lines, so repeats, blanks, empty files and changes at either end all come up.
  const texts = Array.from({ length: 5 ** 4 }, (_, n) => [0, 1, 2, 3].map(at => lines[Math.floor(n / 5 ** at) % 5]).slice(0, n % 5).join('\n'))
  for (const [n, before] of texts.entries()) {
    const after = texts[(n * 7 + 3) % texts.length]
    const { old_string, new_string } = edited('x', before, after).input as { old_string: string; new_string: string }
    assert.equal(before.replace(old_string, () => new_string), after, JSON.stringify([before, after]))
  }
})
