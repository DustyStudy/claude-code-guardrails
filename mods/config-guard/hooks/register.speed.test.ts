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
for (const unit of ['cd a; cp x ~/notes/y; ', 'echo "~/.claude/settings.json" ', 'git -C b status; ', 'a=1; $b="c"; ', 'New-ItemProperty a -Name b; cd HKCU:/c; ', 'env -C a tee b; ', 'tee config LESS=x -ob/c; ', '(gsv x).Stop(); $a = 1; ', 'gsv *a*b?c* | spsv; ', '$a = "b*"; spsv $c; ', 'iptables -A INPUT -s a/1 -m comment; ', 'Get-Item Env:SECRET_READ_ALLOW; ', 'env -u a -u b c; ', 'cp x .claude/$f.x; ', 'Get-Item a | Remove-Item; ', '\n', ' ', 'a#', 'unset ']) {
  test(`60 KB is read in under a second: ${unit}`, async ($, on) => {
    world(on)
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const command = unit.repeat(Math.floor(60_000 / unit.length))
    let fastest = Infinity

    for (let i = 0; i < 3 && fastest >= 1000; i++) {
      const started = Date.now()
      await $.tool.call({ tool: 'Bash', command })
      fastest = Math.min(fastest, Date.now() - started)
    }

    expect(fastest).toBeLessThan(1000)
  })
}

// One word given to git config very many times, and a quote never closed behind as many escaped ones.
for (const [name, command] of [['git config', `git config --global ${'get '.repeat(15_000)}`], ['an open quote', `git commit -m "${'\\"'.repeat(30_000)}`]] as const) {
  test(`a 60 KB line is read in under a second and by no failed guard: ${name}`, async ($, on) => {
    world(on)
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    let fastest = Infinity

    for (let i = 0; i < 3 && fastest >= 1000; i++) {
      const started = Date.now()
      expect(JSON.stringify(await $.tool.call({ tool: 'Bash', command }))).not.toContain('guard failed')
      fastest = Math.min(fastest, Date.now() - started)
    }

    expect(fastest).toBeLessThan(1000)
  })
}

// An agent file's text is checked whole, however long.
for (const unit of ['\\', 'mcpServers: [a]\n', ', !a mcpServers', 'mcpServers:\n  - a\n', '!`git status` ', '!`git log -1', '```!\n', '- a\n\n']) {
  test(`a 1 MB agent file is read in under two seconds: ${JSON.stringify(unit)}`, async ($, on) => {
    world(on)
    on('tool.call', () => ({ result: {} }))
    const content = `---\nallowed-tools: Bash\nmcpServers:\n${unit.repeat(Math.floor(1_000_000 / unit.length))}`
    let fastest = Infinity

    for (let i = 0; i < 3 && fastest >= 2000; i++) {
      const started = Date.now()
      const ran = await $.tool.call({ tool: 'Write', file_path: 'C:/repos/app/.claude/agents/a.md', content })
      fastest = Math.min(fastest, Date.now() - started)
      expect(JSON.stringify(ran)).not.toContain('guard failed')
    }

    expect(fastest).toBeLessThan(2000)
  })
}

// A set-up script that calls its own function, with a shift in it, many times.
test('a script of many calls of its own function is judged quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const step = 'step(){ name=$1; ip=$2; alias=$3; port=$4; shift 4\n  docker rm -f $name >/dev/null 2>&1 || true\n  if [ "$MODE" = aws ]; then net="-p $BIND:$port:8443"; else net="--network back --ip $ip --network-alias $alias"; fi\n  docker run -d --name $name $net --read-only --cap-drop ALL -v "$KIT/helpers:/helpers:ro" -e STUB=$name --entrypoint python "$IMAGE" "$@" >/dev/null; }\n'
  const calls = Array.from({ length: 12 }, (_, n) => `step svc-${n} 172.29.0.${n} svc${n}.internal $PORT_${n} /helpers/stub.py /pki/${n}.crt /pki/${n}.key`)
  const command = `set -euo pipefail\n. "$(dirname "$0")/env.sh"\nif [ "$MODE" = aws ]; then\n  [ -n "$BIND" ] || { echo "set BIND" >&2; exit 1; }\nfi\n${step}${calls.join('\n')}`
  const started = Date.now()

  await $.tool.call({ tool: 'Bash', command })
  expect(Date.now() - started).toBeLessThan(5_000)
})
