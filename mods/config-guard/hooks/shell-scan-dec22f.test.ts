import { expect, test } from 'claude-code/testing'

// Dec 22 scan, sixth round: a launch configuration's ${workspaceFolder} is the project's folder. true: the guard must let it run.
const LIVE = 'C:/repos/guards-live'
const WS = '${workspaceFolder}'
const CASES: readonly (readonly [string, object, boolean])[] = [
  ['a folder beside the project, by its relative path', { cwd: '../guards-live', runtimeExecutable: 'rm', runtimeArgs: ['-rf', 'mods'] }, false],
  ['a folder beside the project', { cwd: `${WS}/../guards-live`, runtimeExecutable: 'rm', runtimeArgs: ['-rf', 'mods'] }, false],
  ['a folder beside the project, with \\', { cwd: `${WS}\\..\\guards-live`, runtimeExecutable: 'rm', runtimeArgs: ['-rf', 'mods'] }, false],
  ['the project as the cwd', { cwd: WS, runtimeExecutable: 'rm', runtimeArgs: ['-rf', '../guards-live/mods'] }, false],
  ['an argument beside the project', { runtimeExecutable: 'rm', runtimeArgs: ['-rf', `${WS}/../guards-live/mods`] }, false],
  ['an argument beside the project, from a folder in it', { cwd: 'web', runtimeExecutable: 'rm', runtimeArgs: ['-rf', `${WS}/../guards-live/mods`] }, false],
  ['an argument beside the project, from a folder outside it', { cwd: '../web', runtimeExecutable: 'rm', runtimeArgs: ['-rf', `${WS}/../guards-live/mods`] }, false],
  ['an argument that leaves the project later, from a folder outside it', { cwd: '../web', runtimeExecutable: 'rm', runtimeArgs: ['-rf', `${WS}/src/../../guards-live/mods`] }, false],
  ['a script string', { runtimeExecutable: 'bash', runtimeArgs: ['-c', `cd ${WS}/.. && rm -rf guards-live/mods`] }, false],
  ['a script of it, from a folder outside it', { cwd: '../web', runtimeExecutable: 'node', runtimeArgs: [`${WS}/server.js`] }, true],
  ['a dev server in the project', { cwd: WS, runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] }, true],
  ['a dev server in a folder of it', { cwd: `${WS}/web`, runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] }, true],
  ['a build folder of it', { cwd: `${WS}/web`, runtimeExecutable: 'rm', runtimeArgs: ['-rf', 'dist'] }, true],
  ['a script of it', { runtimeExecutable: 'node', runtimeArgs: [`${WS}/server.js`, '--port', '3000'] }, true],
]

for (const [what, config, isAllowed] of CASES) {
  test(`a launch configuration ${isAllowed ? 'runs' : 'is denied'}: ${what}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', (_, e) => ({ value: { USERPROFILE: 'C:\\Users\\me', CLAUDE_CODE_PLUGIN_DIRS: `${LIVE}/mods/config-guard` }[e.name] }))
    on('fs.exists', () => ({ value: false }))
    on('fs.stat', () => {
      throw new Error('ENOENT')
    })
    on('fs.read', (_, e) => {
      if (e.path.replace(/\\/g, '/').endsWith('/.claude/launch.json')) {
        return { value: JSON.stringify({ configurations: [{ name: 'dev', ...config }] }) }
      }

      throw new Error('ENOENT')
    })
    let hasRun = false

    on('tool.call', { tool: ['mcp__Claude_Browser__preview_start'] }, () => {
      hasRun = true

      return { result: { ok: true } }
    })

    await $.tool.call({ tool: 'mcp__Claude_Browser__preview_start', name: 'dev' } as never)
    expect(hasRun).toBe(isAllowed)
  })
}
