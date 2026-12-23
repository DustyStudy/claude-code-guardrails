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
