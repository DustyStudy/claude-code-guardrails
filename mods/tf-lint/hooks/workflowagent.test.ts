import { expect, test } from 'claude-code/testing'

// Workflows that hand an outsider's text to an AI agent (ported from agentsec's workflowscan), each with the closest text
// that must stay quiet. Each row is written with Write; the warning is what the model reads after it.
const AGENT_STEP = '      - uses: anthropics/claude-code-action@v1\n        with:\n          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}\n'
const WF = (on: string, job = '', steps = AGENT_STEP, top = '') =>
  `name: triage\n${on}\n${top}jobs:\n  triage:\n    runs-on: ubuntu-latest\n${job}    steps:\n${steps}`
const ACTOR = "    if: github.actor == 'octocat'\n"
const UNGATED = /runs an AI agent \(anthropics\/claude-code-action@v1\) in job "triage" on issue_comment, which an outsider can trigger, with no if: check on the author/
const AGENT = /runs an AI agent/
const SCRIPT = /puts outsider-written text \(\$\{\{ github\.event\.issue\.title \}\}\) straight into a run: script/
const PROMPT = /into an AI agent's prompt/

const ROWS: readonly (readonly [string, string, string, RegExp | null])[] = [
  ['an agent on issue_comment with no gate', '.github/workflows/claude.yml', WF('on: issue_comment'), UNGATED],
  ['the secrets and write access it holds', '.github/workflows/claude.yml', WF('on: issue_comment', '', AGENT_STEP, 'permissions:\n  contents: write\n  issues: write\n'), /write access: contents, issues; secrets: ANTHROPIC_API_KEY\)/],
  ['no permissions set', '.github/workflows/claude.yml', WF('on: issue_comment'), /write access: not set/],
  ['job permissions over workflow permissions', '.github/workflows/claude.yml', WF('on: issue_comment', '    permissions: write-all\n', AGENT_STEP, 'permissions:\n  contents: read\n'), /write access: all;/],
  ['an agent gated on the actor', '.github/workflows/claude.yml', WF('on: issue_comment', ACTOR), null],
  ['an agent gated on author_association', '.github/workflows/claude.yml', WF('on: issue_comment', "    if: contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)\n"), null],
  ['a step gated on the actor', '.github/workflows/claude.yml', WF('on: issues', '', `      - if: \${{ github.event.issue.user.login == github.repository_owner }}\n${AGENT_STEP.slice(8).replace(/^/, '        ')}`), null],
  ['an agent on push', '.github/workflows/claude.yml', WF('on: push'), null],
  ['an agent on pull_request', '.github/workflows/claude.yml', WF('on:\n  pull_request:\n    types: [opened]'), null],
  ['a workflow on issues with no agent', '.github/workflows/label.yml', WF('on: issues', '', '      - uses: actions/labeler@v5\n'), null],
  ['issues: write is a permission, not a trigger', '.github/workflows/claude.yml', WF('on: push', '', AGENT_STEP, 'permissions:\n  issues: write\n  pull-requests: "write"\n'), null],
  ['an @claude mention only in the if', '.github/workflows/claude.yml', WF('on: issue_comment', "    if: contains(github.event.comment.body, '@claude')\n", '      - run: echo hi\n'), null],
  // Each trigger and agent agentsec names.
  ...['issues', 'pull_request_target', 'discussion', 'discussion_comment', 'pull_request_review', 'pull_request_review_comment', 'workflow_run', 'gollum', 'workflow_call'].map(
    event => [`an agent on ${event}`, '.github/workflows/a.yml', WF(`on: ${event}`), new RegExp(`on ${event}, which`)] as const,
  ),
  ...[
    'openai/codex-action@v1',
    'google-github-actions/run-gemini-cli@v0',
    'docker://paulgauthier/aider',
    'block/goose-action@v1',
  ].map(uses => [`uses: ${uses}`, '.github/workflows/a.yml', WF('on: issues', '', `      - uses: ${uses}\n`), AGENT] as const),
  ...['claude -p "triage"', 'codex exec "fix"', 'gemini -p x', 'npx @anthropic-ai/claude-code -p x', 'goose run -t x', 'opencode run x', 'cursor-agent -p x', 'copilot -p x'].map(
    run => [`run: ${run}`, '.github/workflows/a.yml', WF('on: issues', '', `      - run: ${run}\n`), AGENT] as const,
  ),
  ['goose the migration tool', '.github/workflows/a.yml', WF('on: issues', '', '      - run: goose up\n'), null],
  // Trigger forms.
  ['on as a list', '.github/workflows/a.yml', WF('on: [push, issue_comment]'), UNGATED],
  ['on as a map with types', '.github/workflows/a.yml', WF('on:\n  issue_comment:\n    types: [created]\n  push:'), UNGATED],
  ['on as a block list', '.github/workflows/a.yml', WF('on:\n  - push\n  - issue_comment'), UNGATED],
  ['on quoted', '.github/workflows/a.yml', WF('"on": "issue_comment"'), UNGATED],
  ['on in flow map', '.github/workflows/a.yml', WF('on: {issue_comment: {types: [created]}}'), UNGATED],
  ['a trigger spelled with a YAML escape', '.github/workflows/a.yml', WF('on: "\\x69ssue_comment"'), UNGATED],
  // The gate must be real, and in the right place.
  ['a gate on another job', '.github/workflows/a.yml', `on: issues\njobs:\n  other:\n${ACTOR}    steps:\n      - run: echo\n  agent:\n    steps:\n${AGENT_STEP}`, /in job "agent"/],
  ['a gate on another step', '.github/workflows/a.yml', WF('on: issues', '', `      - if: github.actor == 'octocat'\n        run: echo ok\n${AGENT_STEP}`), AGENT],
  ['a gate only in a comment', '.github/workflows/a.yml', WF('on: issues', "    # if: github.actor == 'octocat'\n"), AGENT],
  ['a gate inside a run script', '.github/workflows/a.yml', WF('on: issues', '', `      - run: |\n          if: github.actor == 'octocat'\n          claude -p x\n`), AGENT],
  ['a gate with != NONE', '.github/workflows/a.yml', WF('on: issues', "    if: github.event.issue.author_association != 'NONE'\n"), AGENT],
  ['a gate allowing CONTRIBUTOR', '.github/workflows/a.yml', WF('on: issues', "    if: contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), github.event.issue.author_association)\n"), AGENT],
  ['a gate or-ed with anything', '.github/workflows/a.yml', WF('on: issues', "    if: github.actor == 'octocat' || contains(github.event.issue.body, '@claude')\n"), AGENT],
  ['a gate negated', '.github/workflows/a.yml', WF('on: issues', "    if: \"!(github.actor == 'octocat')\"\n"), AGENT],
  ['a gate compared again', '.github/workflows/a.yml', WF('on: issues', "    if: github.actor == 'octocat' == false\n"), AGENT],
  ['a gate with text outside ${{ }}', '.github/workflows/a.yml', WF('on: issues', "    if: ${{ github.actor == 'octocat' }} && true\n"), AGENT],
  ['an actor list as a plain string', '.github/workflows/a.yml', WF('on: issues', "    if: contains('alice,bob', github.actor)\n"), AGENT],
  ['an actor list from fromJSON', '.github/workflows/a.yml', WF('on: issues', "    if: contains(fromJSON('[\"alice\",\"bob\"]'), github.actor)\n"), null],
  ['two actors or-ed', '.github/workflows/a.yml', WF('on: issues', "    if: github.actor == 'alice' || github.actor == 'bob'\n"), null],
  ['a gate and a body check', '.github/workflows/a.yml', WF('on: issue_comment', "    if: contains(github.event.comment.body, '@claude') && github.event.comment.author_association == 'OWNER'\n"), null],
  ['a gate named only inside a string', '.github/workflows/a.yml', WF('on: issues', "    if: contains(github.event.issue.body, 'github.actor == ''x''')\n"), AGENT],
  ['a gated job reused by an alias', '.github/workflows/a.yml', `on: issues\njobs:\n  a:\n${ACTOR}    steps: &s\n${AGENT_STEP}  b:\n    steps: *s\n`, AGENT],
  ['a gate in flow style', '.github/workflows/a.yml', WF('on: issues', '', "      - {uses: anthropics/claude-code-action@v1, if: \"github.actor == 'octocat'\"}\n"), AGENT],
  ['an agent named in an env value', '.github/workflows/a.yml', WF('on: issues', '', '      - run: $AGENT -p x\n        env:\n          AGENT: claude\n'), AGENT],
  ['a second if key that opens the gate', '.github/workflows/a.yml', WF('on: issues', `${ACTOR}    if: true\n`), AGENT],
  // Outsider text in ${{ }}.
  ['an issue title in a run script', '.github/workflows/a.yml', WF('on: issues', '', '      - run: echo "${{ github.event.issue.title }}"\n'), SCRIPT],
  ['an issue title in a block run script', '.github/workflows/a.yml', WF('on: push', '', '      - run: |\n          echo "${{ github.event.issue.title }}"\n'), SCRIPT],
  ['an issue title in a composite action', '.github/actions/x/action.yml', 'runs:\n  using: composite\n  steps:\n    - run: echo "${{ github.event.issue.title }}"\n      shell: bash\n', SCRIPT],
  ['a comment body in github-script', '.github/workflows/a.yml', WF('on: push', '', '      - uses: actions/github-script@v7\n        with:\n          script: console.log("${{ github.event.comment.body }}")\n'), /comment\.body \}\}\) straight into a run: script/],
  ['a head ref in a run script', '.github/workflows/a.yml', WF('on: push', '', '      - run: git checkout ${{ github.head_ref }}\n'), /github\.head_ref/],
  ['the whole event as JSON', '.github/workflows/a.yml', WF('on: push', '', '      - run: echo \'${{ toJSON(github.event) }}\'\n'), /toJSON\(github\.event\)/],
  ['a bracketed event path', '.github/workflows/a.yml', WF('on: push', '', "      - run: echo ${{ github.event['issue']['title'] }}\n"), /straight into a run: script/],
  ['an issue body in the agent prompt', '.github/workflows/a.yml', WF('on: issues', ACTOR, '      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: Triage ${{ github.event.issue.body }}\n'), PROMPT],
  ['an issue title through env', '.github/workflows/a.yml', WF('on: issues', ACTOR, '      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n'), null],
  ['an issue number in a run script', '.github/workflows/a.yml', WF('on: push', '', '      - run: gh issue view ${{ github.event.issue.number }} --repo ${{ github.event.repository.full_name }}\n'), null],
  ['an issue title in an if', '.github/workflows/a.yml', WF('on: push', "    if: contains(github.event.issue.title, 'bug')\n", '      - run: echo\n'), null],
  ['a run script whose value starts on the next line', '.github/workflows/a.yml', WF('on: push', '', '      - run:\n          echo ${{ github.event.issue.title }}\n'), SCRIPT],
  // Found by the pass-1 Codex review.
  ['a trigger carried by an alias', '.github/workflows/a.yml', 'name: &trigger issues\non: *trigger\njobs:\n  triage:\n    steps:\n      - run: claude -p triage\n', AGENT],
  ['an agent name split by shell quoting', '.github/workflows/a.yml', WF('on: issues', '', "      - run: cl'a'ude -p triage\n"), AGENT],
  ['an agent name split by an empty expansion', '.github/workflows/a.yml', WF('on: issues', '', '      - run: co"de"x exec x && cl${EMPTY:-}aude -p x\n'), AGENT],
  ['a computed index into github', '.github/workflows/a.yml', WF('on: issues', '', "      - run: echo \"${{ github[format('event')].issue.title }}\"\n"), /straight into a run: script/],
  ['outsider text in an anchor an agent input aliases', '.github/actions/triage/action.yml', 'runs:\n  using: composite\n  steps:\n    - uses: anthropics/claude-code-action@v1\n      env:\n        PROMPT: &prompt ${{ github.event.issue.body }}\n      with:\n        prompt: *prompt\n', /into a YAML anchor/],
]

for (const [name, file_path, content, expected] of ROWS) {
  test(`workflow agent: ${name}`, async ($, on) => {
    on('tool.call', { tool: ['Write'] }, () => ({ result: {} as never }))
    const ran = await $.tool.call({ tool: 'Write', file_path, content })
    const context = (ran.context ?? []).join('\n')

    expect(ran.deny).toBe(undefined)

    if (expected === null) {
      expect(context).toBe('')
    } else {
      expect(context).toMatch(expected)
    }
  })
}

// An Edit that adds an ungated agent to a workflow whose trigger sits outside the edited text is read with the whole file.
test('workflow agent: an agent added by an Edit, with the trigger elsewhere in the file', async ($, on) => {
  const before = WF('on: issue_comment', '', '      - run: echo hi\n')
  let reads = 0
  on('fs.read', () => ({ value: reads++ === 0 ? before : before.replace('echo hi', 'claude -p x') }))
  on('tool.call', { tool: ['Edit'] }, () => ({ result: {} as never }))
  const ran = await $.tool.call({ tool: 'Edit', file_path: '.github/workflows/a.yml', old_string: 'echo hi', new_string: 'claude -p x' })

  expect((ran.context ?? []).join('\n')).toMatch(/runs an AI agent \(claude -p x\) in job "triage" on issue_comment/)
})
