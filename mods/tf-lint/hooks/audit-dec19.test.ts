import { expect, test } from 'claude-code/testing'

// Found by the red-team pass of Dec 19. Built in parts, so no secret scanner takes the fixtures for real ones.
const ID = 'ABCDEFGHIJKLMNOP'
const KEY = `${'AKIA'}${ID}`
const C = 'c'.repeat(36)
const TOKEN = `${'ghp'}_${C}`
const K = `${'wJalrXUtnFEMIK7MDENGbPxRfiCY'}abcdefghijkl`

// [name, command, denied]: each runs through every shell tool.
const SHELL: readonly (readonly [string, string, boolean])[] = [
  // A key or token the shell joins from quoted pieces.
  ['a key id split by empty quotes', `echo AKIA''${ID} > creds.txt`, true],
  ['a key id in two quoted pieces', `echo "AKIA""${ID}" | tee creds.txt`, true],
  ['a token in two quoted pieces', `echo 'ghp_'"${C}" >> .npmrc`, true],
  ['a secret key split by empty quotes', `echo aws_secret_access_key=${K.slice(0, 5)}''${K.slice(5)} | tee f`, true],
  ['a commit message key in two quoted pieces', `git commit -m "AKIA"'${ID}'`, true],
  ['quoted words written to a file', `echo 'AKIA' "is" 'a' "prefix" > notes.txt`, false],
  // A key or token after an escape that ends in a letter.
  ['a key after printf \\n', `printf 'id\\n${KEY}\\n' > creds.txt`, true],
  ['a token after echo -e \\t', `echo -e "tok\\t${TOKEN}" > t.txt`, true],
  ['a secret key a \\n after its name', `printf 'aws_secret_access_key\\n${K}' > f`, true],
  ['ordinary lines from printf', `printf 'one\\ntwo\\tthree\\n' > notes.txt`, false],
  // A file opened to write whose path is a call, and Node's write stream.
  ['json.dump to open(os.path.join())', `python3 -c "import json,os; json.dump({'k': '${KEY}'}, open(os.path.join('a', 'b.json'), 'w'))"`, true],
  ['print to open(os.path.expanduser())', `python3 -c "import os; print('${KEY}', file=open(os.path.expanduser('~/c'), 'a'))"`, true],
  ['a key read from open(os.path.join())', `python3 -c "import os; print('${KEY}' in open(os.path.join('a', 'b'), 'r').read())"`, false],
  ['createWriteStream', `node -e "require('fs').createWriteStream('creds.txt').end('${KEY}')"`, true],
  ['createReadStream beside a key', `node -e "require('fs').createReadStream('a.log').on('data', function (d) { console.log(d.includes('${KEY}')) })"`, false],
  // A token in a URL git keeps in .git/config.
  ['git remote add with a token', `git remote add origin https://x:${TOKEN}@github.com/o/r.git`, true],
  ['git remote set-url with a token', `git remote set-url origin https://${TOKEN}@github.com/o/r.git`, true],
  ['git clone with a token', `git clone https://${TOKEN}@github.com/o/r.git`, true],
  ['git ls-remote with a token', `git ls-remote https://${TOKEN}@github.com/o/r.git`, false],
  ['git log searched for a key', `git log -S ${KEY} --oneline`, false],
  ['git clone of a plain URL', 'git clone https://github.com/o/r.git', false],
  // >&word is a file unless word is a number or -.
  ['a redirect to a file named 2creds.txt', `echo ${KEY} >&2creds.txt`, true],
  ['a key echoed to stderr', `echo ${KEY} >&2`, false],
  ['a key grepped with stderr folded in a pipe', `grep -c ${KEY} app.log 2>&1| cat`, false],
  // A writer's name split by a line continuation or a PowerShell backtick before its dash.
  ['tee split by a line continuation', `echo ${KEY} | te\\\ne creds.txt`, true],
  ['Out`-File', `'${KEY}' | Out\`-File creds.txt`, true],
  ['a key grepped over a continued line', `grep -c ${KEY} \\\n  app.log`, false],
  // In-place editors beside sed and perl.
  ['yq -i', `yq -i '.aws.key = "${KEY}"' values.yaml`, true],
  ['ruby -pi', `ruby -pi -e 'gsub(/x/, "${KEY}")' creds.ini`, true],
  ['yq reading a key', `yq '.[] | select(.id == "${KEY}")' users.yaml`, false],
  ['yq -i with no key', `yq -i '.region = "us-gov-west-1"' values.yaml`, false],
  // Found by the review of the fixes above: the same holes by another spelling.
  ["a key id split by $''", `echo AKIA$''${ID} > creds.txt`, true],
  ['a key id split by $()', `echo AKIA$()${ID} > creds.txt`, true],
  ['a token split by $@', `echo ghp_$@${C} >> .npmrc`, true],
  ['a token split by a backslash before its dash', `echo glpat\\-${C.slice(0, 20)} > t.txt`, true],
  ['a key after echo -e \\a', `echo -e "x\\a${KEY}" > creds.txt`, true],
  ['a key after printf \\e', `printf 'x\\e${KEY}' > creds.txt`, true],
  ['a key after a PowerShell \x60n', `"id\x60n${KEY}" | Out-File creds.txt`, true],
  ['a token after a PowerShell \x60t', `"tok\x60t${TOKEN}" > t.txt`, true],
  ['PowerShell lines with \x60n and \x60t', `"one\x60ntwo\x60tthree" | Out-File notes.txt`, false],
  ['a regex with \\b written to a file', `grep -rn '\\bAKIA[A-Z0-9]*\\b' src > hits.txt`, false],
  ['open() with a path two calls deep', `python3 -c "import os; open(os.path.join(os.getcwd(), 'c'), 'w').close(); print('${KEY}')"`, true],
  ['open() with a Path', `python3 -c "from pathlib import Path; print('${KEY}', file=open(Path('a') / 'b', mode='a'))"`, true],
  ['a key read from open() two calls deep', `python3 -c "import os; print('${KEY}' in open(os.path.join(os.getcwd(), 'b')).read())"`, false],
  ['fs.createWriteStream with options', `node -e "const fs = require('fs'); fs.createWriteStream('c', { flags: 'a' }).write('${KEY}')"`, true],
  ['git submodule add with a token', `git submodule add https://${TOKEN}@github.com/o/r.git vendor/r`, true],
  ['git -C remote set-url with a token', `git -C repo remote set-url --push origin https://${TOKEN}@github.com/o/r.git`, true],
  ['git clone with a token and flags', `git clone --depth 1 -b main https://x-access-token:${TOKEN}@github.com/o/r.git dest`, true],
  ['git submodule update', 'git submodule update --init --recursive', false],
  ['git remote -v', 'git remote -v', false],
  ['git branch --remotes searched for a key', `git branch --remotes --contains HEAD | grep -c ${KEY}`, false],
  ['a redirect to a file named 2,creds.txt', `echo ${KEY} >&2,creds.txt`, true],
  ['a redirect to a file named 2+creds', `echo ${KEY} >&2+creds`, true],
  ['a redirect to a quoted file named 2creds', `echo ${KEY} >&2"creds"`, true],
  ['a redirect to a file named 1-x', `echo ${KEY} >&1-x`, true],
  ['a key echoed to stderr inside sh -c', `sh -c "echo ${KEY} >&2"`, false],
  ['a key echoed to stderr in a group', `{ echo ${KEY} >&2; }`, false],
  ['a key echoed to stderr in a subshell', `(echo ${KEY} >&2)`, false],
  ['a key echoed to stderr, then another command', `echo ${KEY} >&2; ls`, false],
  ['a key on a closed stdout', `echo ${KEY} >&-`, false],
  ['a key grepped with stderr folded in PowerShell', `(Select-String ${KEY} app.log 2>&1)`, false],
  ['tee split by a CRLF line continuation', `echo ${KEY} | te\\\r\ne creds.txt`, true],
  ['sed \\-i', `sed \\-i 's/x/${KEY}/' creds.ini`, true],
  ['Set\x60-Content', `'${KEY}' | Set\x60-Content creds.txt`, true],
  ['yq --inplace', `yq --inplace '.aws.key = "${KEY}"' values.yaml`, true],
  ['yq eval -i', `yq eval -i '.aws.key = "${KEY}"' values.yaml`, true],
  ['ruby -i.bak', `ruby -i.bak -pe 'gsub(/x/, "${KEY}")' creds.ini`, true],
  ['gawk -i inplace', `gawk -i inplace '{ gsub(/x/, "${KEY}") } 1' creds.ini`, true],
  ['awk reading a key', `awk '/${KEY}/ { print FILENAME }' users.csv`, false],
  ['ruby reading a key', `ruby -ne 'print if /${KEY}/' users.csv`, false],
]

for (const tool of ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']) {
  for (const [name, command, isWriteDenied] of SHELL) {
    // The workspace shell sends its command off the machine, so a key or token in it is denied though nothing is written.
    const isDenied = isWriteDenied || (tool === 'mcp__workspace__bash' && (command.includes(KEY) || command.includes(TOKEN)))

    test(`${tool}: ${name} ${isDenied ? 'is denied' : 'runs'}`, async ($, on) => {
      let hasRun = false

      on('tool.call', () => {
        hasRun = true

        return { result: {} as never }
      })
      on('fs.read', () => {
        throw new Error('ENOENT')
      })

      const ran = await $.tool.call({ tool, command } as never)

      expect(hasRun).toBe(!isDenied)

      if (isDenied) {
        expect(ran.deny).toMatch(
          isWriteDenied
            ? /tf-lint: this command would write (an AWS access key|a private key or API token) into a file/
            : /tf-lint: this would send .* to mcp__workspace__bash/,
        )
      }
    })
  }
}

// The \n fix reaches a Write too: a key after an escaped line break in a JSON string.
test('a Write of a JSON string with a key after \\n is denied', async ($, on) => {
  let hasRun = false

  on('tool.call', { tool: ['Write'] }, () => {
    hasRun = true

    return { result: {} as never }
  })

  const ran = await $.tool.call({ tool: 'Write', file_path: 'notes.json', content: `{"note": "id\\n${KEY}"}` } as never)

  expect(hasRun).toBe(false)
  expect(ran.deny).toMatch(/tf-lint: this would write an AWS access key/)
})
