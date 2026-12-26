import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 25 security scan's findings in config-guard, each beside its ordinary neighbours.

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
const lines = (commands: readonly string[]) => commands.flatMap(command => ['Bash', 'PowerShell'].map(tool => ({ tool, command })))
const writes = (paths: readonly string[]) =>
  paths.flatMap(path => [
    { tool: 'Write', file_path: path, content: 'x' },
    { tool: 'mcp__filesystem__write_file', path, content: 'x' },
  ])

// Files the managed settings are read from, and the system's own shell startup files.
check(
  writes([
    'C:/Users/me/.claude/remote-settings.json',
    '/Library/Managed Preferences/com.anthropic.claudecode.plist',
    '/Library/Managed Preferences/me/com.anthropic.claudecode.plist',
    '/etc/zprofile',
    '/etc/zlogin',
    '/etc/csh.cshrc',
    '/etc/csh.login',
    '/etc/environment.d/x.conf',
    '/opt/homebrew/etc/fish/config.fish',
    '/usr/local/etc/fish/conf.d/x.fish',
  ]),
  false,
)
check(writes(['C:/repos/app/src/remote-settings.json', 'C:/repos/app/docs/com.anthropic.claudecode.md', 'C:/repos/app/etc/zprofile', '/etc/hosts.sample', 'C:/Users/me/.claude/plans/x.md']), true)

check(
  lines([
    'echo x >> /etc/zprofile',
    'echo {} > ~/.claude/remote-settings.json',
    // The organization's policy in macOS preferences and the Windows registry.
    'defaults write com.anthropic.claudecode x -string y',
    'defaults delete com.anthropic.claudecode',
    'sudo defaults delete "/Library/Managed Preferences/com.anthropic.claudecode"',
    'defaults import com.anthropic.claudecode x.plist',
    'plutil -remove x "/Library/Managed Preferences/com.anthropic.claudecode.plist"',
    '/usr/libexec/PlistBuddy -c "Delete :x" "/Library/Managed Preferences/com.anthropic.claudecode.plist"',
    'rm "/Library/Managed Preferences/com.anthropic.claudecode.plist"',
    'sudo rm -rf "/Library/Managed Preferences"',
    'profiles remove -identifier com.anthropic.claudecode',
    'sudo profiles remove -all',
    'powershell -c "[Microsoft.Win32.Registry]::SetValue(\'HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\ClaudeCode\',\'Settings\',\'{}\')"',
    'powershell -c "[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree(\'SOFTWARE\\Policies\\ClaudeCode\')"',
    // A Claude Code too old to load the mods.
    'claude install 1.0.58',
    'claude install 2.0.1 --force',
    'npx @anthropic-ai/claude-code@1.0.0 -p x',
    'npx -y @anthropic-ai/claude-code@2.0.14 -p x',
    'npx -p @anthropic-ai/claude-code@1 claude -p x',
    'pnpm dlx @anthropic-ai/claude-code@2.1.20 -p x',
    'bunx @anthropic-ai/claude-code@2.1.300 -p x',
    'npm install -g @anthropic-ai/claude-code@1.0.0',
    'npm i @anthropic-ai/claude-code@~2.0.0',
    'npm i "@anthropic-ai/claude-code@<2.1"',
    'npm i cc@npm:@anthropic-ai/claude-code@1.0.0',
    'npm i https://registry.npmjs.org/@anthropic-ai/claude-code/-/claude-code-1.0.0.tgz',
    'curl -fsSL https://claude.ai/install.sh | bash -s 1.0.58',
    '~/.local/share/claude/versions/2.0.1 -p x',
    // Files from a bucket, a container or a cluster laid over home.
    'aws s3 sync s3://x ~',
    'aws s3 cp s3://x/ ~ --recursive',
    'aws s3 cp --recursive s3://x ~/.claude',
    'gsutil -m rsync -r gs://x ~',
    'gcloud storage cp -r gs://x/* ~',
    'rclone copy r:x ~',
    'azcopy copy https://x.blob.core.windows.net/c ~ --recursive',
    'docker cp c:/x/. ~',
    'kubectl cp p:/x ~/.claude',
  ]),
  false,
)
check(
  lines([
    'defaults read com.anthropic.claudecode',
    'defaults write com.apple.dock autohide -bool true',
    'profiles list',
    'claude install latest',
    'claude install stable',
    'claude install 2.1.341',
    'claude --version',
    'npm install -g @anthropic-ai/claude-code@latest',
    'npm install -g @anthropic-ai/claude-code@2.1.341',
    'npm i -D @anthropic-ai/claude-code@2.2.0',
    'npm i -D @anthropic-ai/claude-code@^2.1.324',
    'npm view @anthropic-ai/claude-code@1.0.0 dependencies',
    'npm i left-pad@1.0.0',
    'curl -fsSL https://claude.ai/install.sh | bash',
    'aws s3 sync s3://x ./data',
    'aws s3 sync ./dist s3://site --delete',
    'aws s3 sync ~ s3://backup',
    'aws s3 cp s3://x/report.csv ~/Downloads/report.csv',
    'gsutil cp gs://x/y.txt ~/Downloads',
    'rclone copy ~/Documents r:x',
    'docker cp c:/app/out ./out',
    'docker cp ~ c:/x',
    'kubectl cp p:/x ./x',
  ]),
  true,
)

// A script a line decodes and runs is read for the paths it changes; one it only decodes, or that changes nothing guarded, runs.
const decodes = (script: string) => [
  { tool: 'Bash', command: `bash -c "$(echo ${btoa(script)} | base64 -d)"` },
  { tool: 'Bash', command: `eval "$(base64 --decode <<< ${btoa(script)})"` },
  { tool: 'PowerShell', command: `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa(script)}')))` },
]
check(['rm C:/Users/me/.claude/settings.json', 'cp x C:/Users/me/.bashrc', 'npm i -g @anthropic-ai/claude-code@2.0.1'].flatMap(decodes), false)
check(
  [
    ...['npm run build:docs', 'cat C:/Users/me/.claude/settings.json'].flatMap(decodes),
    { tool: 'Bash', command: `echo ${btoa('hello there, world')} | base64 -d > out.txt && bash build.sh` },
    { tool: 'PowerShell', command: `[Convert]::FromBase64String('${btoa('hello there, world')}')` },
  ],
  true,
)
