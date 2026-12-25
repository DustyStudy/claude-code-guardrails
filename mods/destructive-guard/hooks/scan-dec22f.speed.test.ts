import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the review's round backtrack, rescan or read the line again.
const LINES: string[] = [
  // Listings kept in a variable, piped on, grouped, or handed to xargs.
  'D=$(ls -d ~/*); rm -rf $D;'.repeat(2_300),
  'D=$(ls '.repeat(8_500),
  '$d = gci '.repeat(6_600),
  'mapfile -t a < <(ls '.repeat(3_000),
  `rm -rf ${'$(ls | '.repeat(8_500)}`,
  `rm -rf ${'$(ls | sort) '.repeat(4_600)}`,
  `find ~ ${'| ( '.repeat(15_000)}`,
  'find ~ | (sort) | '.repeat(3_300),
  'xargs rm -rf <<< a;'.repeat(3_100),
  'xargs rm -rf <<A\n~\nA\n'.repeat(2_700),
  'xargs '.repeat(10_000),
  '$(cd ~ && pwd) '.repeat(4_000),
  '$(dirname '.repeat(6_000),
  // Text that no shell runs, and loads of the environment.
  `echo ${"git commit -F - <<'A'\nx\nA\n".repeat(2_200)} | xargs rm -rf`,
  `git a; ${'export '.repeat(8_500)}`,
  `git a; ${"echo 'GIT_CONFIG_GLOBAL=a' >> b;".repeat(1_900)}`,
  'for f in $(git ls-files -m); do git checkout $f;'.repeat(1_200),
  'HOME=a git b;'.repeat(4_500),
  // Inline code that names what it deletes, find's overwriters, and a cd from the session's folder.
  `python3 -c "${"p='a';rmtree(p);".repeat(3_700)}"`,
  `python3 -c "rmtree(p);${'p=q;q=p;'.repeat(7_000)}"`,
  `python3 -c "rmtree(p);${"p=os.path.join('a',".repeat(3_000)}"`,
  `python3 -c "rmtree(p);${'for x in '.repeat(6_500)}"`,
  `ruby -e '${'Pathname('.repeat(6_500)}'`,
  `find ~ ${'-exec sh -c "for f;" '.repeat(2_800)}`,
  'cd ../a; rm b;'.repeat(4_200),
  `expect -c '${'spawn {rm} '.repeat(5_400)}'`,
  `expect -c '${'exec -ignore a '.repeat(4_200)}'`,
]

for (const line of LINES) {
  const command = line.slice(0, 64_000)

  test(`a long or nested command is judged quickly: ${command.slice(0, 60)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
