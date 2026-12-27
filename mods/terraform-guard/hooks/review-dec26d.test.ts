import { expect, test } from 'claude-code/testing'

import { invocations } from './shell'

// Dec 26 review, fifth round: filters fed by a group or with an address, scripts set as one word, aliases made from a lookup, and a
// path in double quotes read where its variable is not set.
const RUN = 'terraform destroy -auto-approve'
const BACKWARDS = [...RUN].reverse().join('')

const DENIED: readonly string[] = [`npm pkg set "scripts.x=${RUN}"; npm run x`]

const DENIED_BASH: readonly string[] = [
  `rev<<<'${BACKWARDS}'|sh`,
  `(echo '${BACKWARDS}') | rev | sh`,
  // An echo beside or in another's words.
  `echo echo; echo '${BACKWARDS}' | rev | sh`,
  `echo a\necho '${BACKWARDS}' | rev | sh`,
  `echo a && echo '${BACKWARDS}' | rev | sh`,
  `echo "$(echo '${BACKWARDS}' | rev)" | sh`,
  `echo a echo | cat; echo '${BACKWARDS}' | rev | sh`,
  `{ echo '${BACKWARDS}'; } | rev | sh`,
  `( echo '${BACKWARDS}' ) | ( rev ) | ( sh )`,
  `echo '${BACKWARDS}' | { rev; } | sh`,
  `bash -c "(echo '${BACKWARDS}') | rev | sh"`,
  `echo 'terra form destroy -auto-approve' | sed 's/ //1' | sh`,
  `echo 'XterraXform destroy -auto-approve' | sed 's/X//2;s/X//' | sh`,
  `printf 'terraXform destroy -auto-approve\\n' | sed '1s/X//' | sh`,
  `printf 'terraXform destroy -auto-approve\\n' | sed '$s/X//' | sh`,
  `printf 'terraXform destroy -auto-approve\\n' | sed '/terra/s/X//' | sh`,
  `printf 'a\\nterraXform destroy -auto-approve\\n' | sed '1,2s/X//' | sh`,
  `echo 'terraformm destroy -auto-approve' | tr -s m | sh`,
  `npm pkg set 'scripts.x=${RUN}'; npm run x`,
  `npm pkg set 'scripts[x]=${RUN}'; npm run x`,
  `npm pkg set "scripts.x"="${RUN}"; npm run x`,
  `npm pkg set "scripts.build=echo a" "scripts.x=${RUN}" && npm run x`,
  `echo '{"scripts":{"x":"${RUN}"}}' > package.json; node --run x`,
  `echo '{"scripts":{"x":"${RUN}"}}' > package.json; node --run=x`,
]

const DENIED_PWSH: readonly string[] = [
  `[string]::Concat('terra','form destroy -auto-approve') | iex`,
  '$alias:t = (gcm terraform).Source; t destroy -auto-approve',
  "${alias:t} = 'terraform'; t destroy -auto-approve",
  `$function:t = '${RUN}'; t`,
]

const ALLOWED: readonly string[] = ['npm pkg set "scripts.x=terraform plan"; npm run x', 'npm pkg set "scripts.build=tsc -p ."; npm run build']

const ALLOWED_BASH: readonly string[] = [
  `echo 'a  b' | tr -s ' ' | cut -d' ' -f2`,
  `echo 'terraXform destroy -auto-approve' | sed '2s/X//' | sh`,
  `terraform output | sed '1s/x//' | (cat)`,
  '(cd src && terraform plan) | tee plan.txt',
  '(echo a; echo b) | sort | uniq',
  `echo '${'some words of text '.repeat(200)}' | sed 's/ *$//;s/^ *//;s/x*y/z/' > out.txt`,
]

const ALLOWED_PWSH: readonly string[] = ['$alias:t = (gcm terraform).Source; t plan']

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('terraform-guard: ')
      expect(answer).not.toContain('guard failed')
      expect(answer).not.toContain('could not load')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_BASH.forEach(command => judged('Bash', command, true))
ALLOWED_BASH.forEach(command => judged('Bash', command, false))
DENIED_PWSH.forEach(command => judged('PowerShell', command, true))
ALLOWED_PWSH.forEach(command => judged('PowerShell', command, false))

// What the program is given: a secret's name glued to the variable, and the folder itself where the variable is empty.
for (const [command, path] of [
  ['cat "home/me/${X}.aws/credentials"', 'home/me/.aws/credentials'],
  ['cat "home/me/${X}id_rsa"', 'home/me/id_rsa'],
  ['cat "etc/$X/"', 'etc/'],
] as const) {
  test(`a quoted path is read with its variable empty: ${command}`, () => {
    expect(invocations(command, /^cat$/).some(args => args.includes(path))).toBe(true)
  })
}

test('a quoted path that climbs is not kept whole', () => {
  expect(invocations('cat "build/$X/.."', /^cat$/).some(args => args.includes('/..'))).toBe(true)
})
