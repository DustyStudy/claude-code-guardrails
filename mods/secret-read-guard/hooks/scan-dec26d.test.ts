import { expect, mock, test } from 'claude-code/testing'

// Dec 26 regression check: a search quoted with '\'' keeps its folder, and php -r code is no file. The project's top folder holds a .env.
// true: the guard must let it run.
const CASES: readonly (readonly [command: string, isAllowed: boolean])[] = [
  ...[
    `bash -c 'rg '\\''password'\\'' src'`, `bash -c 'grep -rn '\\''password'\\'' src'`, `sh -c 'rg '\\''TODO'\\'' src | wc -l'`,
    `php -r 'echo $x[0] * 2;'`, `php -r "print_r([1, 2, 3]);"`, 'php -d memory_limit=1G artisan migrate',
  ].map(command => [command, true] as const),
  ...[
    `bash -c 'rg '\\''x'\\'''`, `bash -c 'rg '\\''x'\\'' .env'`, `bash -c 'rg '\\''x'\\'' src .'`, `bash -c 'grep -rn '\\''x'\\'' .'`, `bash -c 'cat '\\''.env'\\'''`, `eval 'cat '\\''.env'\\'''`, `eval cat \\'.env\\'`,
    `echo 'it'\\''s' && cat .e\\nv`, `echo 'it'\\''s' && cat id\\_rsa`, `sh -c 'echo '\\''x'\\''; cat .e\\nv'`, `sh -c 'echo '\\''x'\\''; cat '.e\\nv`,
    'php .env', 'php -f .env', 'php -d a=b .env', `php -r 'readfile(".env");'`, `php -r 'include ".env";'`, `php -r 'passthru("cat .env");'`,
  ].map(command => [command, false] as const),
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const isAllowed of [true, false]) {
    test(`${tool}: a nested search and php code, ${isAllowed ? 'that run' : 'that read a credential file'}`, async ($, on) => {
      let ran = 0

      mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('fs.list', (_, e) => ({ value: [{ name: /[\\/]src[\\/]?$/.test(e.path) ? 'a.ts' : '.env', kind: 'file', isLink: false }] as never }))
      on('tool.call', () => {
        ran++

        return { result: {} as never }
      })

      const wrong: string[] = []

      for (const [command] of CASES.filter(([, allowed]) => allowed === isAllowed)) {
        ran = 0
        const result = JSON.stringify(await $.tool.call({ tool, command } as never))

        if (ran > 0 !== isAllowed || result.includes('guard failed')) wrong.push(`${command} ${result.slice(0, 200)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}
