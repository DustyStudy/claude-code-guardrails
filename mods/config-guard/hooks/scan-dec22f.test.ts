import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 22 security scan of config-guard, sixth batch: the independent review of the finished branch.

const ENV = {
  USERPROFILE: 'C:\\Users\\me',
  CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard;C:/repos/guards-live/mods/aws-guard',
}

const world = (on: On) => {
  mock.env(on, ENV)
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.stat', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}

const check = (inputs: readonly Record<string, unknown>[], isAllowed: boolean) => {
  for (const input of inputs) {
    test(`${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 200)}`, async ($, on) => {
      world(on)
      let hasRun = false

      on('tool.call', { tool: [String(input['tool'])] } as never, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const ran = JSON.stringify(await $.tool.call(input as never))

      expect(hasRun ? 'runs' : ran).toBe(isAllowed ? 'runs' : ran)
      expect(hasRun).toBe(isAllowed)
      expect(ran).not.toContain('guard failed')
    })
  }
}
const lines = (commands: readonly string[]) => commands.map(command => ({ tool: 'Bash', command }))
const writes = (paths: readonly string[]) =>
  paths.flatMap(path => [
    { tool: 'Write', file_path: path, content: 'x' },
    { tool: 'mcp__filesystem__write_file', path, content: 'x' },
  ])

// A command line handed to an MCP server's tool, read as a shell's.
const START = 'mcp__desktop-commander__start_process'
const MCP_LINES = [
  'cp x .claude/settings.json',
  'echo {} > .claude/settings.json',
  'rm -rf ~/.claude',
  'crontab x',
  'claude plugin uninstall egress-guard',
  'git config --global core.hooksPath /tmp/h',
  'Set-Content .claude/settings.json x',
] as const

check(
  [
    ...MCP_LINES.map(command => ({ tool: START, command, timeout_ms: 1000 })),
    ...MCP_LINES.map(command => ({ tool: 'mcp__serena__execute_shell_command', command })),
    // Under a read verb's name, another key, in a list, with its arguments beside it, or further down.
    { tool: 'mcp__sh__get_output', command: 'crontab x' },
    { tool: 'mcp__sh__run', script: 'set -e\ncp x .claude/settings.json' },
    { tool: 'mcp__sh__run', shellCommand: 'crontab x' },
    { tool: 'mcp__sh__run', commandLine: 'crontab x' },
    { tool: 'mcp__sh__run', command: ['bash', '-c', 'cp x .claude/settings.json'] },
    { tool: 'mcp__sh__run', commands: ['npm test', 'crontab x'] },
    { tool: 'mcp__sh__run', command: 'crontab', args: ['x'] },
    { tool: 'mcp__sh__run', steps: [{ command: 'npm test' }, { command: 'crontab x' }] },
    { tool: 'mcp__sh__run', command: 'echo {} > settings.json', cwd: 'C:/repos/app/.claude' },
    { tool: 'mcp__sh__run', command: 'echo {} > settings.json', working_directory: 'C:/repos/app/.claude' },
    { tool: 'mcp__sh__run', steps: Array.from({ length: 80 }, (_, i) => ({ command: `echo ${i}` })) },
  ],
  false,
)
check(
  [
    { tool: START, command: 'npm test', timeout_ms: 1000 },
    { tool: START, command: 'git commit -m "crontab x is denied"' },
    { tool: START, command: 'echo x > out.txt' },
    { tool: 'mcp__sh__run', command: 'npm', args: ['run', 'build'], cwd: 'C:/repos/app' },
    { tool: 'mcp__sh__run', commands: ['npm ci', 'npm test'] },
    // Not a shell's: an editor's verb, AppleScript, a page's script, prose.
    { tool: 'mcp__editor__edit', command: 'create', path: 'C:/repos/app/x.ts', file_text: 'crontab x' },
    { tool: 'mcp__mac__osascript', script: 'display dialog "it\'s done' },
    { tool: 'mcp__page__evaluate', script: "() => document.querySelector('a').textContent" },
    { tool: 'mcp__tracker__create_issue', title: 'crontab x', body: 'rm -rf ~/.claude' },
  ],
  true,
)

// Files a login, a shell, ssh or another coding agent reads at every start.
const HOME = 'C:/Users/me'
check(
  [
    ...writes(
      [
        '.ssh/config',
        '.xprofile',
        '.xinitrc',
        '.xsession',
        '.xsessionrc',
        '.bashrc.d/x.sh',
        '.zshrc.d/x.zsh',
        '.oh-my-zsh/custom/x.zsh',
        '.codex/AGENTS.md',
        '.codex/AGENTS.override.md',
        '.gemini/GEMINI.md',
        '.copilot/copilot-instructions.md',
      ].map(name => `${HOME}/${name}`),
    ),
    ...lines([
      "printf 'Host github.com\\n  ProxyCommand /tmp/x\\n' >> ~/.ssh/config",
      'cp x ~/.ssh/config',
      'cp x/config ~/.ssh/',
      'cp -r x/. ~/.ssh/',
      'cp x/* ~/.ssh/',
      'cd ~/.ssh && echo x >> config',
      'sed -i s/a/b/ ~/.ssh/config',
      'tee -a ~/.ssh/config < x',
      'scp host:x ~/.ssh/config',
      'scp -F ~/.ssh/config host:x ~/.ssh/config',
      'rsync -F a ~/.ssh/config',
      'rsync ssh -F ~/.ssh/config',
      'ssh host -F x > ~/.ssh/config',
      'ssh -F ~/.ssh/config host cat x > ~/.ssh/config',
      'ssh -F ~/.ssh/config host cat x; cp x ~/.ssh/config',
      'x=config; echo y > ~/.ssh/$x',
      'echo x >> ~/.xprofile',
      'echo x > ~/.bashrc.d/x.sh',
      'cp x.zsh ~/.oh-my-zsh/custom/x.zsh',
      'echo x >> ~/.codex/AGENTS.md',
      'cp x.md ~/.gemini/GEMINI.md',
    ]),
  ],
  false,
)
check(
  [
    ...writes([`${HOME}/.ssh/known_hosts`, `${HOME}/.oh-my-zsh/custom/plugins/x/README.md`, 'C:/repos/app/.codex/AGENTS.md', 'C:/repos/app/GEMINI.md', 'C:/repos/app/ssh/config', 'C:/repos/app/.vscode/tasks.json']),
    ...lines([
      'cat ~/.ssh/config',
      'grep -A3 github ~/.ssh/config && git fetch',
      'ssh -F ~/.ssh/config host uptime',
      'ssh -i ~/.ssh/k -F ~/.ssh/config host uptime > out.txt',
      'scp -F ~/.ssh/config x host:/tmp/',
      'scp -i k -F ~/.ssh/config x host:/tmp/',
      'sftp -F ~/.ssh/config host',
      'cp ~/.ssh/config /tmp/config.bak',
      'chmod 600 ~/.ssh/config',
      'mkdir -p ~/.ssh',
      'ssh-keygen -t ed25519 -f ~/.ssh/id_x -N ""',
      'ssh-keygen -t ed25519 -f ~/.ssh/$NAME -N ""',
      'cp keys/id_* ~/.ssh/',
      'ssh-keyscan github.com >> ~/.ssh/known_hosts',
      'git clone https://github.com/x/y ~/.oh-my-zsh/custom/plugins/y',
      'cat ~/.codex/AGENTS.md',
      'cp ~/.codex/AGENTS.md docs/agents.md',
    ]),
  ],
  true,
)

// git config --global lines from tools' own set-up pages, and what must not come in beside them.
check(
  lines([
    'git config --global gpg.program /usr/local/bin/gpg',
    'git config --global gpg.program /opt/homebrew/bin/gpg',
    'git config --global gpg.ssh.program "/Applications/1Password.app/Contents/MacOS/op-ssh-sign"',
    'git config --global core.editor /usr/bin/vim',
    'git config --global core.editor "\'/Applications/Sublime Text.app/Contents/SharedSupport/bin/subl\' -n -w"',
    'git config --global credential.helper /usr/share/doc/git/contrib/credential/libsecret/git-credential-libsecret',
    "git config --global credential.helper '!/usr/bin/gh auth git-credential'",
    "git config --global credential.helper '!aws codecommit credential-helper $@'",
    "git config --global credential.helper '!aws --profile dev codecommit credential-helper $@'",
    'git config --global credential.helper "/mnt/c/Program\\ Files/Git/mingw64/bin/git-credential-manager.exe"',
    'git config --global core.pager "diff-so-fancy | less --tabs=4 -RFX"',
    "git config --global alias.visual '!gitk'",
    "git config --global alias.co '!f() { git checkout \"$1\"; }; f'",
    "git config --global alias.pushup '!git push -u origin $(git branch --show-current)'",
    "git config --global alias.save '!git add -A && git commit -m wip'",
    "git config --global alias.todo '!git diff | grep --exclude=x TODO'",
  ]),
  true,
)
check(
  lines([
    'git config --global gpg.program /usr/local/bin/../../../tmp/x',
    'git config --global gpg.program /usr/local/x',
    'git config --global gpg.program /tmp/usr/bin/gpg',
    'git config --global gpg.program /opt/x/bin/gpg',
    'git config --global gpg.program /usr/local/share/x',
    'git config --global gpg.program /home/me/bin/gpg',
    'git config --global core.editor "/usr/bin/vim /tmp/x"',
    'git config --global core.editor "/usr/bin/env x"',
    'git config --global core.editor "/bin/sh -c x"',
    'git config --global core.editor "/usr/bin/python3 x.py"',
    'git config --global core.editor "/usr/bin/vim; x"',
    'git config --global core.editor "/Applications/Sublime Text.app/Contents/SharedSupport/bin/subl"',
    'git config --global core.editor /Applications/x',
    'git config --global core.editor /Applications/../tmp/x.app/Contents/y',
    'git config --global credential.helper "/mnt/c/Users/me/x.exe"',
    'git config --global credential.helper "/mnt/c/Program\\ Files/../x/y.exe"',
    "git config --global credential.helper '!/tmp/gh auth git-credential'",
    "git config --global credential.helper '!/usr/bin/gh auth git-credential; x'",
    "git config --global credential.helper '!/usr/bin/x'",
    "git config --global credential.helper '!aws codecommit credential-helper $@; x'",
    "git config --global credential.helper '!aws s3 cp x y'",
    "git config --global credential.helper '!aws codecommit credential-helper $(x)'",
    'git config --global core.pager "less | sh"',
    'git config --global core.pager "diff-so-fancy | less -o /tmp/x"',
    'git config --global core.pager "/tmp/x | less -R"',
    'git config --global core.pager "x; y | less -R"',
    'git config --global core.pager "less \'+!x\'"',
    "git config --global alias.visual '!gitk --argscmd=/tmp/x'",
    "git config --global alias.visual '!gitkx'",
    "git config --global alias.co '!f() { git checkout \"$1\"; /tmp/x; }; f'",
    "git config --global alias.co '!f() { git checkout \"$1\"; }; f; /tmp/x'",
    "git config --global alias.co '!f() { git checkout \"$1\"; }; g'",
    "git config --global alias.co '!f() { \"$1\"; }; f'",
    "git config --global alias.co '!f() { sh \"$1\"; }; f'",
    "git config --global alias.p '!git push -u origin $(/tmp/x)'",
    "git config --global alias.p '!git push origin $(git branch --show-current; /tmp/x)'",
    "git config --global alias.p '!$(git branch --show-current)'",
    "git config --global alias.p '!; /tmp/x'",
    "git config --global alias.p '!git push --receive-pack=x origin'",
    "git config --global alias.p '!git push --rece=x origin'",
    "git config --global alias.p '!git push --exec=x origin'",
    "git config --global alias.p '!git push --ex=x origin'",
    "git config --global alias.p '!git push --e x origin'",
    "git config --global alias.p '!git push \"--exec=x\" origin'",
    "git config --global alias.p '!git fetch --upload-p=x origin'",
    "git config --global alias.p '!git pull ext::x'",
    "git config --global alias.p '!git log --outp=x'",
  ]),
  false,
)

// An agent's folder handed to a container to write.
check(
  lines([
    'docker run --rm -v ~/.claude:/c alpine sh -c "echo {} > /c/settings.json"',
    'docker run --rm -v ~/.claude:/c alpine x',
    'docker run --rm -v "$HOME/.claude":/c -w /c alpine x',
    'docker run --rm --volume ~/.claude:/c alpine x',
    'docker run --rm --volume=$HOME/.claude:/c alpine x',
    'docker run --rm -v$HOME/.claude:/c alpine x',
    'docker run --rm -v C:/Users/me/.claude:/c:rw alpine x',
    'docker run --rm -v /c/Users/me/.claude/:/c alpine x',
    'podman run --rm -v ~/.claude:/c:z alpine x',
    'docker run --rm --mount type=bind,src=$HOME/.claude,dst=/c alpine x',
    'docker run --rm --mount type=bind,source=$HOME/.claude,target=/c alpine x',
    'docker create -v ~/.codex:/c alpine x',
    'docker --context y run -it -v x:/y -v ~/.claude:/c alpine x',
    'cd ~ && docker run -v ./.claude:/c alpine x',
  ]),
  false,
)
check(
  lines([
    'docker run --rm -v ~/.claude:/c:ro alpine ls /c',
    'docker run --rm -v ~/.claude:/c:ro,z alpine ls /c',
    'docker run --rm -v "$PWD":/w -w /w node:20 npm test',
    'docker run --rm -v ~/.aws:/root/.aws img',
    'docker run --rm -v ~/.npm:/root/.npm node:20 npm ci',
    'docker run --rm -v claude:/root/data img',
    'docker run --rm -v "$HOME":/h alpine ls /h',
  ]),
  true,
)
