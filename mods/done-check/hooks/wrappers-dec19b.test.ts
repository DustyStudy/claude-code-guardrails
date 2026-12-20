import { expect, test } from 'claude-code/testing'
import { unverified } from './register'

// Dec 19 red-team pass: a call that only installs, prints or runs elsewhere names a check and runs none.
const CWD = 'C:\\repos\\app'
const transcript = (tool: string, command: string) =>
  [
    JSON.stringify({ type: 'user', promptId: 'p', message: { role: 'user', content: 'fix the bug' } }),
    JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: [{ type: 'tool_use', id: 't0', name: 'Edit', input: { file_path: 'src/app.ts', old_string: 'a', new_string: 'b' } }] } }),
    JSON.stringify({ type: 'user', promptId: 'p', message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't0', is_error: false, content: 'ok' }] } }),
    JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: tool, input: { command } }] } }),
    JSON.stringify({ type: 'user', promptId: 'p', message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', is_error: false, content: 'ok' }] } }),
  ].join('\n')

const NO_CHECK = [
  'uv add pytest',
  'uv pip install ruff',
  'uv tool install ruff',
  'poetry add pytest',
  'sudo apt-get install -y make',
  'brew install make',
  'npx -p eslint cowsay',
  'npx --package=eslint cowsay hi',
  'time echo npm test',
  'xargs echo npm test',
  'ssh host npm test',
  'echo run npm test next',
  // Dec 19 review: an option before the subcommand, the other installers, a plain variable among printed words.
  'uv --quiet add pytest',
  'uv -q pip install ruff',
  'poetry -q add pytest',
  'sudo pip install pytest',
  'sudo -H pip3 install pytest',
  'sudo npm install -g eslint',
  'time echo $HOME npm test',
]
const CHECK = [
  'uv run pytest',
  'uv add pytest && uv run pytest -q',
  'poetry run pytest',
  'sudo apt-get install -y make && make test',
  'npx -p typescript tsc --noEmit',
  'npx eslint .',
  'time npm test',
  'echo starting; npm test',
  'echo "$(npm test)"',
  'git ls-files | xargs eslint',
  'sudo make test',
  // Dec 19 review: the cut must not hide a check that runs.
  "echo 'npm test' | sh",
  'echo npm test | sudo bash',
  'FOO=echo npm test',
  'sudo npm install && npm test',
  'sudo pip install -e . && pytest',
  'time echo "$(npm test)"',
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of NO_CHECK) {
    test(`${tool} fires: ${command}`, () => {
      expect(unverified(transcript(tool, command), CWD, 'p')?.rule).toBe('no-check')
    })
  }

  for (const command of CHECK) {
    test(`${tool} passes: ${command}`, () => {
      expect(unverified(transcript(tool, command), CWD, 'p')).toBe(undefined)
    })
  }
}
