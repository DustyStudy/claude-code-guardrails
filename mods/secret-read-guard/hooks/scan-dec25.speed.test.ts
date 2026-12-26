import { expect, mock, test } from 'claude-code/testing'

// The Dec 25 checks on 30 KB lines made to be walked over and over: each must be settled (run or denied) before the hook times out.
const HOSTILE: readonly (readonly [string, string])[] = [
  ['Bash', 'n=GITHUB_TOKEN; echo ${!n} '],
  ['Bash', 'declare -n r=GITHUB_TOKEN;'],
  ['Bash', 'printenv -a -b '],
  ['Bash', 'A_'],
  ['PowerShell', 'switch -a '],
  ['PowerShell', 'for /f in '],
  ['PowerShell', '(gc C:\\a) '],
  ['PowerShell', "'a' | gi "],
  ['PowerShell', 'env:$($a) '],
  ['Bash', 'n=GITHUB_TOKEN; printenv $n $(a) '],
  ['Bash', 'declare -ppppppppp'],
  ['Bash', 'declare -n r=A_TOKEN x '],
  ['Bash', 'read -a -n '],
  ['Bash', 'eval \\$'],
  ['Bash', 'minikube a b '],
  ['Bash', 'GIT_CONFIG= '],
  ['Bash', 'a.kubeconfig/pkg/'],
  ['Bash', 'env | '],
  ['PowerShell', '"env:" + $n '],
  ['PowerShell', '(join-path env: '],
  ['PowerShell', 'if (-not (gi env:$v '],
  ['PowerShell', 'for %f in (a) do '],
]

for (const [tool, piece] of HOSTILE) {
  test(`30 KB of ${piece.trim()} is judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('tool.call', () => ({ result: {} as never }))

    const start = performance.now()

    await $.tool.call({ tool, command: piece.repeat(Math.ceil(30_000 / piece.length)) } as never)
    expect(performance.now() - start).toBeLessThan(4000)
  })
}
