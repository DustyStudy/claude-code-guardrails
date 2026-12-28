import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// A word the shell fills in, handed to a program that only reads: it may be an option that writes, deletes or runs a program.

const world = (on: On, cwd: string) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard' })
  on('session.cwd', () => ({ value: cwd }))
  on('fs.exists', () => ({ value: false }))
  on('fs.stat', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const check = (name: string, commands: readonly string[], isAllowed: boolean, tool = 'Bash') => {
  test(`${name}: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
    world(on, 'C:\\repos\\app')
    let ran = 0

    on('tool.call', () => {
      ran += 1

      return { result: { stdout: '', stderr: '', interrupted: false } } as never
    })

    const wrong: string[] = []

    for (const command of commands) {
      const before = ran
      const answer = JSON.stringify(await $.tool.call({ tool, command } as never))

      if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${command.slice(0, 200)} ${answer.slice(0, 160)}`)
    }

    expect(wrong).toEqual([])
  })
}

check('an option another command prints', [
  `find ~/.claude/skills $(jq -nr '"-delete"')`,
  `find ~/.claude/skills "$(jq -nr '"-delete"')"`,
  `find ~/.claude/skills \`jq -nr '"-delete"'\``,
  `find ~/.claude/skills $(cat n)`,
  `find ~/.claude/skills -$(cat n)`,
  `d=$(jq -nr '"-delete"'); find ~/.claude/skills "$d"`,
  `d=$(cat n); find ~/.claude/skills $d`,
  `cd ~/.claude; git diff $(cat n)`,
  `cd ~/.claude; git log "$(cat n)"`,
  `cd ~/.claude; rg $(cat n) skills`,
  `cd ~/.claude; tree $(cat n)`,
  `cd ~/.claude; fd $(cat n) skills`,
  `cd ~/.claude; less $(cat n)`,
  `find ~/.claude/skills$(cat n)`,
  `find ~/.claude/skills -name $(cat n)`,
  `d=\`cat n\`; find ~/.claude/skills "$d"`,
  `d="$(cat n)"; find ~/.claude/skills "$d"`,
  `d=$(cat n); e=$d; find ~/.claude/skills "$e"`,
  `echo -delete; find ~/.claude/skills "$_"`,
  `cd ~/.claude; git diff $(git rev-parse --output=CLAUDE.md)`,
  `cd ~/.claude; git -C . diff "$(cat n)"`,
  `cd ~/.claude; if git diff "$(cat n)"; then ls; fi`,
], false)
check('an option PowerShell fills in', [
  `find ~/.claude/skills (jq -nr '"-delete"')`,
  `$d = gc n; cd ~/.claude; git diff $d`,
  `cd ~/.claude; git diff $(gc n)`,
  `cd ~/.claude; git diff (gc n)`,
  `cd ~/.claude; $d = (gc n); git diff $d`,
  `cd ~/.claude; $d = '-' + (gc n); git diff $d`,
  `cd ~/.claude; foreach ($d in gc n) { git diff $d }`,
], false, 'PowerShell')
check('a filled word that can be no option, or a program with none that writes', [
  'cat ~/.claude/skills/$(cat n)/SKILL.md',
  'cat ~/.claude/skills/$d/SKILL.md',
  'ls ~/.claude/$d',
  'wc -l ~/.claude/CLAUDE.md $(cat n)',
  'grep -c x ~/.claude/CLAUDE.md "$f"',
  'find ~/.claude/skills -name "$n"',
  'find ~/.claude/skills -name "$(cat n)"',
  'cd ~/.claude; git log -1 -- "$f"',
  'cd ~/.claude; git log -1 -- "$(cat n)"',
  'cd ~/.claude; git diff $(git rev-parse HEAD)',
  'cd ~/.claude; b=$(git rev-parse HEAD); git diff "$b"',
  'cd ~/.claude; git log "$(git rev-parse --abbrev-ref HEAD)"',
  'cd ~/.claude; git show "HEAD:$f"',
  'cd ~/.claude; git diff "origin/$b"',
  'cd ~/.claude; rg -n "$p" skills',
  'echo "$(cat ~/.claude/CLAUDE.md)"',
], true)
