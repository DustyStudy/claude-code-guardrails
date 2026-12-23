import { expect, test } from 'claude-code/testing'

// The fifth batch of the Dec 22 security scan: each confirmed finding's commands (denied) and the ordinary neighbours of each new
// deny (run). The session's folder is /home/me/code/app.
const DENIED: string[] = [
  // F887: an expiry set for one call reaches every command that can start a gc; repack drops what nothing refers to.
  'git -c gc.reflogExpire=now -c gc.pruneExpire=now maintenance run --task=gc',
  'git -c gc.pruneExpire=now maintenance run',
  'git -c gc.pruneExpire=now fetch origin',
  'git -c gc.refs/heads/x.reflogExpire=now maintenance run --task=gc',
  'X=now git --config-env=gc.pruneExpire=X maintenance run --task=gc',
  'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=gc.pruneExpire GIT_CONFIG_VALUE_0=now git maintenance run --task=gc',
  `GIT_CONFIG_PARAMETERS="'gc.pruneExpire=now'" git maintenance run --task=gc`,
  'git -c gc.pruneExpire=now gc',
  'git repack -a -d',
  'git repack -ad',
  'git repack -adf --depth=50 --window=250',
  'git repack -A -d --unpack-unreachable=now',
  'git repack --cruft --cruft-expiration=now -d',
  'git repack --cruft --cruft-expiration now -d',
  '/usr/lib/git-core/git-repack -a -d',
  // F888: .git by its 8.3 short name.
  'rm -rf GIT~1',
  'rd /s /q GIT~1',
  'cmd /c rd /s /q GIT~1',
  'rm -rf ./git~1/',
  'rm -rf "GIT~1"',
  "rm -rf 'C:\\src\\app\\GIT~1'",
  'rm -rf GIT~1/objects',
  'rm -rf GIT\\~1',
  'Remove-Item -Recurse -Force GIT~1',
  'del /s /q GIT~*',
  'mv GIT~1 /tmp/x',
  'cd GIT~1 && rm -rf objects',
  'echo x > GIT~1/HEAD',
  `python3 -c "import shutil; shutil.rmtree('GIT~1')"`,
  // F858: fd's -x at the end of a cluster, or with its program attached.
  'fd . ~ -HIx rm -rf',
  'fd . ~ -HIX rm -rf',
  'fd -HI . ~ -ux rm -rf',
  'fd . ~ -xrm -rf',
  'fd . ~ -HIxrm -rf',
  'fd . ~ --exec=rm -rf',
  'fd . ~ --exec-batch=rm -rf',
  "fd '^\\.git$' -HIx rm -rf",
  // Denied before this batch: what fd prints goes to rm.
  'fd . ~ -HIx echo | xargs rm -rf',
  'fd . ~ -xecho | xargs rm -rf',
  // F874: an alias read from stdin.
  "echo 'repo delete' | gh alias set rd - && gh rd o/r --yes",
  "gh alias set rd - <<< 'repo delete'",
  'gh alias set --clobber rd - < a.txt',
  // F859: the method in a bundled short flag.
  'gh api -iX DELETE repos/o/r',
  'gh api -iXDELETE repos/o/r',
  'gh api -iX=DELETE repos/o/r',
  'gh api -iX DELETE repos/o/r/git/refs/heads/main',
  'gh api repos/o/r/git/refs/heads/main -iX PATCH -iFforce=true -f sha=abc',
  // F910: a repository by its id, or under an Enterprise server's path.
  'gh api -X DELETE https://ghe.example.com/api/v3/repos/o/r',
  'gh api -X DELETE /api/v3/repos/o/r',
  'gh api -X DELETE api/v3/orgs/o',
  'gh api -X DELETE repositories/123',
  'gh api -X DELETE /repositories/123/git/refs/heads/main',
  'gh api -X DELETE https://ghe.example.com/api/v3/repositories/123/git/refs/heads/main',
  'gh api -X DELETE organizations/123',
  `gh api https://ghe.example.com/api/graphql -f query='mutation { deleteRef(input: {refId: "x"}) { clientMutationId } }'`,
  // F834: what expect and Tcl run.
  "expect -c 'spawn rm -rf /home/me; expect eof'",
  "expect -c 'spawn rm -rf ~'",
  "expect -c 'system rm -rf /home/me'",
  "expect -c 'exec rm -rf /home/me'",
  "expect -c 'spawn git push --force origin main'",
  `expect -c 'spawn sh -c "rm -rf ~"'`,
  "tclsh <<< 'exec rm -rf /home/me'",
  "echo 'exec rm -rf /home/me' | tclsh",
  "tclsh <<'EOF'\nexec rm -rf /home/me\nEOF",
  "echo 'spawn rm -rf /home/me' | expect",
  "echo 'spawn rm -rf /home/me' | expect -",
  "wish <<'EOF'\nexec rm -rf /home/me\nEOF",
  // F836: lvresize's size after a bundle or an abbreviated option.
  'sudo lvresize -yL 1G vg/data',
  'lvresize -fL 1G vg/data',
  'lvresize -rL1G vg/data',
  'lvresize -yl 50%FREE vg/data',
  'lvresize -yL -5G vg/data',
  'lvresize --siz 1G vg/data',
  'lvresize --ext=50 vg/data',
  // F835: sgdisk's bundled and deleting flags.
  'sudo sgdisk -og /dev/sda',
  'sgdisk -Zo /dev/sda',
  'sgdisk -go /dev/sda',
  'sgdisk -d 1 /dev/sda',
  'sgdisk -d1 /dev/sda',
  'sgdisk --delete=1 /dev/sda',
  'sgdisk --delete 1 /dev/sda',
  'sgdisk -l table.bak /dev/sda',
  'sgdisk --load-backup=table.bak /dev/sda',
  'sgdisk -R /dev/sdb /dev/sda',
  'sgdisk --replicate=/dev/sdb /dev/sda',
]
const ALLOWED: string[] = [
  'git maintenance run --task=gc',
  'git maintenance run --auto',
  'git maintenance start',
  'git -c gc.auto=0 fetch origin',
  'git -c gc.pruneExpire=never maintenance run --task=gc',
  'git -c gc.pruneExpire=never gc',
  'git gc',
  'git repack',
  'git repack -d',
  'git repack -A -d',
  'git repack -adk',
  'git repack -a -d --keep-unreachable',
  'git repack --cruft -d',
  'git repack -d -l --geometric=2',
  'git show git~1',
  'git log git~2..git',
  'git checkout git~1',
  'rm -rf GITHUB~1',
  'rm -rf git~1.bak',
  'ls GIT~1',
  'cat GIT~1/config',
  'fd -tx . /',
  'fd -tx . ~',
  'fd -tx build',
  'fd -ex . ~',
  'fd -HIx wc -l',
  'fd . / -HIx echo',
  'fd -HI . -e log -x rm',
  'fd -HIe log . /tmp',
  'gh alias set co "pr checkout"',
  "gh alias set --clobber mine 'pr list --author @me'",
  'gh alias list',
  'gh alias set --help',
  'gh api -i repos/o/r',
  'gh api -iX GET repos/o/r',
  'gh api -i -X POST repos/o/r/issues -f title=x',
  "gh api -H 'X-GitHub-Api-Version: 2022-11-28' repos/o/r",
  'gh api repositories/123',
  'gh api -X DELETE repositories/123/issues/comments/5',
  'gh api -X DELETE https://ghe.example.com/api/v3/repos/o/r/git/refs/heads/feature',
  "gh api https://ghe.example.com/api/graphql -f query='query { viewer { login } }'",
  "expect -c 'spawn ls /home/me; expect eof'",
  "tclsh <<< 'puts [exec date]'",
  'lvresize -yL +5G vg/data',
  'lvresize -rL+5G vg/data',
  'lvresize -yl +100%FREE vg/data',
  'lvresize --size +5G vg/data',
  'lvresize --yes --resizefs --extents +100%FREE vg/data',
  'sgdisk -p /dev/sda',
  'sgdisk -pv /dev/sda',
  'sgdisk -i 1 /dev/sda',
  'sgdisk -L',
  'sgdisk -b table.bak /dev/sda',
  'sgdisk --backup=table.bak /dev/sda',
  'sgdisk -n 0:0:+1G -t 0:8300 -c 0:data /dev/sdb',
  'sgdisk -n1:0:0 -c1:old /dev/sdb',
]

const isRun = async ($: any, on: any, input: Record<string, unknown> & { tool: string }) => {
  let hasRun = false

  on('session.cwd', () => ({ value: '/home/me/code/app' }))
  on('tool.call', { tool: [input.tool] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  const answer = JSON.stringify(await $.tool.call(input))

  expect(answer).not.toContain('guard failed')
  hasRun || expect(answer).toContain('destructive-guard: ')

  return hasRun
}

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      expect(await isRun($, on, { tool, command })).toBe(isAllowed)
    })
  }
}
