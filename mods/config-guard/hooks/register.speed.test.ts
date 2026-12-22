import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

const ENV = {
  USERPROFILE: 'C:\\Users\\me',
  CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard;C:/repos/guards-live/mods/aws-guard',
}

// Paths that lead elsewhere on disk: a link in the project, a junction, 8.3 names. Every other path is not there.
const LINKS: Record<string, string> = {
  'c:/repos/app/dotfile-link': 'C:\\Users\\me\\.bashrc',
  'c:/repos/app/linked-settings': 'C:\\Users\\me\\.claude',
  'c:/progra~1/claudecode': 'C:\\Program Files\\ClaudeCode',
  'c:/users/me~1': 'C:\\Users\\me',
  'c:/users/me~1/claude~1': 'C:\\Users\\me\\.claude',
  'c:/users/me~1/claude~1/settings.json': 'C:\\Users\\me\\.claude\\settings.json',
  'c:/repos/app': 'C:\\repos\\app',
  'c:/repos/app/src': 'C:\\repos\\app\\src',
}

// The git repositories on disk: the live checkout, the project and a dev checkout of the mods.
const REPOS = ['c:/repos/guards-live', 'c:/repos/app', 'c:/repos/guards-dev', '/opt/guards']

// A path as the mocks key it. On Linux the engine may hand a Windows path over made absolute (/home/x/C:/repos/app), so what is
// before a drive letter goes.
const key = (path: string) => path.replace(/\\/g, '/').toLowerCase().replace(/^.*?(?=[a-z]:\/)/, '')

const world = (on: On, cwd = 'C:\\repos\\app', env: Record<string, string> = ENV) => {
  mock.env(on, env)
  on('session.cwd', () => ({ value: cwd }))
  on('fs.exists', (_, e) => ({ value: REPOS.some(repo => key(e.path) === `${repo}/.git`) }))
  on('fs.stat', (_, e) => {
    const real = LINKS[key(e.path)]

    if (real === undefined) {
      throw new Error(`ENOENT ${e.path}`)
    }

    return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: true, ...(e.resolve ? { realPath: real } : {}) } }
  })
}

// A long line of paths and cds is read in under a second (the fastest of 3 tries, as the mods' tests share the CPU).
const long = (unit: string) => unit.repeat(Math.floor(60_000 / unit.length))

for (const [unit, command] of [
  ...['cd a; cp x ~/notes/y; ', 'echo "~/.claude/settings.json" ', 'git -C b status; ', 'a=1; $b="c"; ', 'echo "$(ls)" ', "cat <<'E' ", 'a\\ b" '].map(one => [one, long(one)] as const),
  // Every file a program is handed is looked up, not the first 32 words.
  ['cp f0 f1 ... f900 src', `cp ${Array.from({ length: 900 }, (_, i) => `f${i}`).join(' ')} src`] as const,
]) {
  test(`60 KB is read in under a second: ${unit}`, async ($, on) => {
    world(on)
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    let fastest = Infinity

    for (let i = 0; i < 3 && fastest >= 1000; i++) {
      const started = Date.now()
      await $.tool.call({ tool: 'Bash', command })
      fastest = Math.min(fastest, Date.now() - started)
    }

    expect(fastest).toBeLessThan(1000)
  })
}
