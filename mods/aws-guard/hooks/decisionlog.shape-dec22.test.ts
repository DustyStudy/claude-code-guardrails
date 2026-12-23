import { expect, test } from 'claude-code/testing'

import { shape } from './decisionlog'

test('a password that holds @ or a dot, or stands in a heredoc whose delimiter is escaped, is masked', () => {
  const pw = ['P@ssw', '0rd1'].join('')
  const dotted = ['Sup3r', 'Secret'].join('.')

  for (const text of [
    `net user svc ${pw} /add`,
    `net user svc ${dotted} /add`,
    `net user svc ${pw}/x /add`,
    `cat <<\\EOF > secret.yaml\npassword: ${pw}\nEOF`,
    `cat <<$'EOF' > secret.yaml\npassword: ${pw}\nEOF`,
    `cat << \\EOF\nuser ${dotted}\nEOF`,
  ]) {
    expect([text, shape(text).includes(pw) || shape(text).includes(dotted)]).toEqual([text, false])
  }
  // The whole body goes, words that look plain too.
  expect(shape('cat <<\\EOF\nhunter\nEOF')).not.toContain('hunter')
})

test('text inside quotes is masked whichever way a shell reads the quotes', () => {
  // Plain words, so only the quotes tell them from a subcommand.
  const pw = ['correct', 'horse'].join('')
  const quote = String.raw`'\''`

  for (const text of [
    `mysql -e 'ALTER USER ${quote}app${quote} IDENTIFIED BY ${quote}${pw}${quote}'`,
    `echo 'it${quote}s ${pw} here'`,
    // PowerShell: a backslash is no escape, a backtick is one, quotes double, and typographic ones count.
    String.raw`Copy-Item "C:\dir\" x; Set-Pass "a ${pw} b"`,
    String.raw`net use "\\srv\share\" "a ${pw} b"`,
    `Set-Pass "a \`" ${pw} b"`,
    `Set-Pass "a "" ${pw} b"`,
    `Set-Pass \u201ca ${pw} b\u201d`,
    // bash: ANSI-C quotes, quotes inside a $( ) or backticks inside quotes, an escaped blank, a comment with an apostrophe.
    String.raw`mysql -e $'it\'s ${pw} here'`,
    `mysql -e "$(echo "a ${pw} b")"`,
    `mysql -e "\`echo "a ${pw} b"\`"`,
    `mysql -e "\${x:-"a ${pw} b"}"`,
    String.raw`login my\ ${pw}`,
    `ls # don't\nmysql -e 'a ${pw} b'`,
    // Glued to other text, unclosed, or on the next line of the same command.
    `login x"a"${pw}`,
    `login ${pw}"a"`,
    `login -${pw}"a"`,
    `login "a ${pw}`,
    `mysql --password \\\n ${pw}`,
    `cat \\<<<${pw}`,
    `mysql "--password" ${pw}`,
  ]) {
    expect([text, shape(text).includes(pw)]).toEqual([text, false])
  }
})

test('a command with plain quotes keeps its words, flag names and operators', () => {
  for (const [text, kept] of [
    [`git commit -m "a message" && npm test`, 'git commit -m * && npm test'],
    [`FOO="a b" terraform plan --var='x=y' -no-color`, 'FOO=* terraform plan --var=* -no-color'],
    [`aws logs tail "C:/a b/c" --quiet | tee out.txt`, 'aws logs tail * --quiet | tee out.txt'],
    [String.raw`curl -d "{\"a\":\"b\"}" https://api.example.com/v --fail`, 'curl -d * https://api.example.com/v --fail'],
    ['terraform apply \\\n  -no-color', 'terraform apply \\ -no-color'],
    ['docker run /pass:"x" build', 'docker run /pass:* build'],
    ['find . -name x -exec rm -- {} \\;', 'find . -name * -exec * -- {} \\;'],
  ] as const) {
    expect(shape(text)).toBe(kept)
  }
})

test('file names, versions, addresses and packages stay readable', () => {
  for (const text of [
    'terraform fmt main2.tf',
    'npm install left-pad@1.2.3',
    'npm install @scope/pkg2',
    'npm install @scope/pkg@1.2.3-beta.1',
    'ping 10.0.0.1',
    'nc 10.0.0.1:8080',
    'cat ./bin/x2 C:/Users/me/v2/main.tf',
    'git clone git@github.com:org/repo2.git',
    'cat node_modules/@scope/pkg/index.js',
  ]) {
    expect(shape(text)).toBe(text)
  }
})

test('an apostrophe in a PowerShell block comment does not turn the quotes after it around', () => {
  const pw = ['correct', 'horse'].join('')
  for (const comment of ["It's the setup", 'Runs the setup', "a # b's"]) {
    expect(shape(`<#\n${comment}\n#>\nInvoke-Sqlcmd -Query 'ALTER LOGIN sa WITH PASSWORD ${pw} CHECK_POLICY'`)).not.toContain(pw)
  }
  expect(shape("<#\nit is\n#>\nGet-ChildItem -Path src")).toContain('Get-ChildItem')
})
