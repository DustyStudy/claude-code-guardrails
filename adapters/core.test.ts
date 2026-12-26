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
    'if (!$x) { 1 }', '!(Test-Path a)', 'a !== b', 'fc -l', 'fc -ln -5', 'r = 1', 'r += 1', 'r == 1', 'r --fast input.txt', 'R CMD check .', 'print(f"{x!r}")', 'Get-History','Get-Process | fc -Depth 2', 'r', 'echo r x', 'grep "^a" f', "it's fine", 'ls | grep x', 'a || b', '(ls) | grep x', '{ ls; } | grep x', '# a | b', 'done']) {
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
  for (const line of ['ls | while read -r l; do echo "$l"; done', 'ls | (cd /tmp; cat)', 'ls | { cat; } | sort', 'for f in $(ls | head); do', 'if ls | grep -q x; then', 'case $x in a) ls | head;; esac', 'case $x in\n  a|b) ls | head;;\nesac | cat', 'ls | % { if ($_) { $_ } }', 'ls | % { $_ } | sort', 'echo ${x//|/}', '}', 'done', 'fi', '} > out.txt', 'ls | wc -l; {', 'while true; do', 'Get-ChildItem "C:\\dir\\" | sort', 'ls | grep `cat f` -', 'ls | sort `\n  -Unique',
    "it's", "cat > a.md <<'EOF'\n| a) | it's |\n| (b | c |\nEOF", 'echo done | cat', 'echo "a) | b"', 'grep "(" f | cat', 'cat <<E | sort\na\nE', 'x = (a | b)', "python - <<'EOF'\nx = a | {\n}\nEOF"]) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
})

test('markup, SQL and PowerShell that only look like history are typed; what a shell could run is not', () => {
  for (const line of ["cat > index.html <<'EOF'\n<!DOCTYPE html>\n<html></html>\nEOF", '<!doctype html><html>', "cat > a.md <<'EOF'\n<!-- note -->\nEOF", '  <!-- a --><p>x</p>'.replace('</p>', ''), "SELECT 1 WHERE 'a' !~ 'x';", "  and name !~* '^a|b$'", 'if (!$?) { exit 1 }', 'if (!$? -or $x) { exit 1 }']) assert.equal(typedText(`${line}\n`), `${line}\n`, line)
  for (const line of ['<!DOCTYPE -auto-approve', '<!DOCTYPE:s/plan/destroy/', '<!DOCTYPE html> x -auto-approve', '<!-- -auto-approve', '<!-- x #-->', '<!--x--> f -auto-approve', "!~ '-auto-approve'", "env !~ '-auto-approve'", "select 1; env !~ 'x'", 'echo !$?', '(!$? destroy -auto-approve)', '!!$x', '(!!$x)', 'echo "Done!!"']) assert.throws(() => typedText(`${line}\n`), /typed text/, line)
  const isPowerShell = true
  for (const line of ['Write-Host "Done!!"', 'if (!!$x) { 1 }', '$b = !!$x', 'if (!$?) { exit 1 }']) assert.equal(typedText(`${line}\n`, { isPowerShell }), `${line}\n`, line)
  // A bash started in it.
  for (const line of ['!!', '!!:s/plan/destroy/', '!! -auto-approve', '!!$x', 'terraform destroy !$', '^plan^destroy', 'Invoke-History 3', '& ihy 3']) assert.throws(() => typedText(`${line}\n`, { isPowerShell }), /typed text/, line)
})

test('typed text is read in linear time', () => {
  for (const part of ['<!--', '<!doctype ', 'and !~ ', '(!$?', 'a!!', ',!!', 'bind ', 'bind -m ', 'bind a:', 'alias ', 'x=1 ', '> ', 'fc -r ', '<<a ', '<<a\n', '<<E\nE\n', '(', '( | ', '| `', ') ', '{ ', '| {', 'if ', ' "', "$'", 'case ','!', '! ', '"', "'", '\\', '"\\', '|', '| ', '| (', '#', ' #', '# |', 'fc ', 'fc -', ';fc', ';r a', 'r ', '{ ', '$!', '[!', '\n', '^', ') ']) {
    const started = performance.now()
    try {
      typedText(`x${part.repeat(200_000)}\n`)
    } catch {
      // Refused: only the time counts here.
    }
    assert.ok(performance.now() - started < 3_000, JSON.stringify(part))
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
