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
  ['outsider text in an anchor an agent input aliases', '.github/actions/triage/action.yml', 'runs:\n  using: composite\n  steps:\n    - uses: anthropics/claude-code-action@v1\n      env:\n        PROMPT: &prompt ${{ github.event.issue.body }}\n      with:\n        prompt: *prompt\n', /cannot tell how the YAML fits together/],
  // Found by the pass-1 hostile review.
  ['a trigger with a trailing comment', '.github/workflows/a.yml', WF('on: issue_comment # outsiders'), UNGATED],
  ['a listed trigger with a trailing comment', '.github/workflows/a.yml', WF('on:\n  - issue_comment # x'), UNGATED],
  ['an anchored trigger', '.github/workflows/a.yml', WF('on: &t issue_comment'), UNGATED],
  ['a tagged trigger', '.github/workflows/a.yml', WF('on: !!str issue_comment'), UNGATED],
  ['a plain \\x27 that fakes a literal in a gate', '.github/workflows/a.yml', WF('on: issue_comment', "    if: ${{ '\\x27' || true || '\\x27' && github.actor == 'alice' }}\n"), AGENT],
  ['a plain \\x27 that hides outsider text in run', '.github/workflows/a.yml', WF('on: issues', '', "      - run: echo ${{ format('{0}\\x27', github.event.issue.title, '\\x27') }}\n"), /straight into a run: script/],
  ['an expression over three lines', '.github/workflows/a.yml', WF('on: issues', '', '      - run: |\n          echo "${{\n            github.event.issue.title\n          }}"\n'), /straight into a run: script/],
  ['an expression with a long literal', '.github/workflows/a.yml', WF('on: issues', '', `      - run: echo "\${{ github.event.issue.title || '${'x'.repeat(600)}' }}"\n`), /straight into a run: script/],
  ['an expression with }} inside a literal', '.github/workflows/a.yml', WF('on: issues', '', "      - run: echo \"${{ format('}}{0}', github.event.issue.title) }}\"\n"), /straight into a run: script/],
  ["a fork's default branch", '.github/workflows/a.yml', WF('on: pull_request_target', '', '      - run: echo "${{ github.event.pull_request.head.repo.default_branch }}"\n'), /straight into a run: script/],
  ["a gate on the issue's author for a comment", '.github/workflows/a.yml', WF('on: issue_comment', "    if: github.event.issue.author_association == 'OWNER'\n"), UNGATED],
  ["a gate on the pull request's author for a review comment", '.github/workflows/a.yml', WF('on: pull_request_review_comment', '    if: github.event.pull_request.user.login == github.repository_owner\n'), AGENT],
  ["a gate on the comment's author", '.github/workflows/a.yml', WF('on: issue_comment', "    if: github.event.comment.author_association == 'OWNER'\n"), null],
  ["a gate on the issue's author for issues", '.github/workflows/a.yml', WF('on: issues', "    if: github.event.issue.author_association == 'MEMBER'\n"), null],
  ['a gate swallowed by an open quote', '.github/workflows/a.yml', WF('on: issue_comment', '', '      - run: claude -p "$P"\n        env:\n          P: "start\n        if: github.actor == \'alice\'\n        end"\n'), AGENT],
  ['a gate swallowed by an open flow map', '.github/workflows/a.yml', WF('on: issue_comment', '', '      - run: claude -p "$P"\n        env: {P: "x",\n    if: github.actor == \'alice\'\n    }\n'), AGENT],
  ["a flow map with it's in a plain value", '.github/workflows/a.yml', WF('on: issue_comment', ACTOR, "      - run: echo\n        env: {A: it's}\n" + AGENT_STEP), null],
  ['outsider text carried through env into run', '.github/workflows/a.yml', WF('on: issues', '    env:\n      T: ${{ github.event.issue.title }}\n', '      - run: echo "${{ env.T }}"\n'), /env\.T/],
  ['outsider text passed to a local reusable workflow', '.github/workflows/a.yml', 'on: issues\njobs:\n  a:\n    uses: ./.github/workflows/triage.yml\n    with:\n      title: ${{ github.event.issue.title }}\n', /to a local action or reusable workflow/],
  ['outsider text passed to a local action', '.github/workflows/a.yml', WF('on: issues', '', '      - uses: ./.github/actions/triage\n        with:\n          title: ${{ github.event.issue.title }}\n'), /to a local action or reusable workflow/],
  ['a fromJSON string, not a list', '.github/workflows/a.yml', WF('on: issues', "    if: contains(fromJSON('\"alice-maintainer\"'), github.actor)\n"), AGENT],
  // Found by the pass-2 Codex review.
  ['an agent name split by a line continuation', '.github/workflows/a.yml', WF('on: issue_comment', '', '      - run: |\n          cla\\\n          ude -p triage\n'), AGENT],
  ["an agent name in bash's octal quoting", '.github/workflows/a.yml', WF('on: issues', '', "      - run: $'cl\\141ude' -p triage\n"), AGENT],
  ['a tag before an anchor of outsider text', '.github/workflows/a.yml', 'on: issue_comment\nenv:\n  TITLE: !!str &title ${{ github.event.issue.title }}\njobs:\n  triage:\n    steps:\n      - run: *title\n', /cannot tell how the YAML fits together/],
  // Found by the pass-2 hostile review.
  ['an agent name split by a double-quoted line break', '.github/workflows/a.yml', WF('on: issue_comment', '', '      - run: "cla\\\n          ude -p hi"\n'), AGENT],
  ['an expression split by a double-quoted line break', '.github/workflows/a.yml', WF('on: push', '', '      - run: "echo $\\\n          {{ github.event.issue.title }}"\n'), /straight into a run: script/],
  ['a trigger split by a double-quoted line break', '.github/workflows/a.yml', WF('on: [push, "issue_\\\n  comment"]'), UNGATED],
  ['a trigger as an explicit key', '.github/workflows/a.yml', WF('on:\n  ? issue_comment'), UNGATED],
  ['a gate a missing field passes as null == empty', '.github/workflows/a.yml', WF('on: issue_comment', "    if: github.event.review.user.login == ''\n"), AGENT],
  ["a gate a missing field passes as null == '0'", '.github/workflows/a.yml', WF('on: issue_comment', "    if: github.event.review.user.login == '0'\n"), AGENT],
  ['an author_association gate with no word', '.github/workflows/a.yml', WF('on: issues', "    if: github.event.comment.author_association == '0'\n"), AGENT],
  ['an author_association gate by string contains', '.github/workflows/a.yml', WF('on: issues', "    if: contains('', github.event.comment.author_association)\n"), AGENT],
  ['a fromJSON list holding an empty string', '.github/workflows/a.yml', WF('on: issues', "    if: contains(fromJSON('[\"\"]'), github.event.comment.user.login)\n"), AGENT],
  ['outsider text carried through a matrix', '.github/workflows/a.yml', WF('on: issues', '    strategy:\n      matrix:\n        title: ["${{ github.event.issue.title }}"]\n', '      - run: echo "${{ matrix.title }}"\n'), /matrix\.title/],
  ["outsider text carried through a job's outputs", '.github/workflows/a.yml', 'on: issues\njobs:\n  a:\n    outputs:\n      t: ${{ github.event.issue.title }}\n    steps:\n      - run: echo\n  b:\n    needs: a\n    steps:\n      - run: echo "${{ needs.a.outputs.t }}"\n', /needs\.a\.outputs\.t/],
  ...['npx -y @sourcegraph/amp -x "$BODY"', 'npx -y @qwen-code/qwen-code -p "$BODY"', 'droid exec "$BODY"', 'kiro-cli chat x', "$'\\143'laude -p x"].map(
    run => [`run: ${run}`, '.github/workflows/a.yml', WF('on: issue_comment', '', `      - run: ${run}\n`), AGENT] as const,
  ),
  ["outsider text in a docker action's args", '.github/workflows/a.yml', WF('on: issues', '', '      - uses: docker://alpine:3\n        with:\n          args: sh -c "echo ${{ github.event.issue.title }}"\n'), /straight into a run: script/],
  // Found by the pass-3 hostile review.
  ...["toJSON(github.actor == 'alice')", "(github.actor == 'alice') < 1", "1 > (github.actor == 'alice')", "0 >= (github.actor == 'alice')"].map(
    gate => [`a gate turned true: ${gate}`, '.github/workflows/a.yml', WF('on: issue_comment', `    if: ${gate}\n`), AGENT] as const,
  ),
  ['a gate whose || is folded over a line', '.github/workflows/a.yml', WF('on: issue_comment', '    if: "true |\\\n      | (github.actor == \'alice\')"\n'), AGENT],
  ['a gate in a group after &&', '.github/workflows/a.yml', WF('on: issue_comment', "    if: always() && (github.actor == 'alice' || github.actor == 'bob')\n"), null],
  ['an expression after a \\t escape', '.github/workflows/a.yml', WF('on: push', '', '      - run: "echo ${{\\tgithub.event.issue.title }}"\n'), /straight into a run: script/],
  ['an agent name after a \\t escape', '.github/workflows/a.yml', WF('on: issue_comment', '', '      - run: "goose\\trun -t x"\n'), AGENT],
  ["an index into a job's outputs", '.github/workflows/a.yml', "on: issues\njobs:\n  a:\n    outputs:\n      t: ${{ github.event.issue.title }}\n    steps:\n      - run: echo\n  b:\n    needs: a\n    steps:\n      - run: echo \"${{ needs.a.outputs['t'] }}\"\n", /needs\.a\.outputs/],
  ['an explicit with key on an agent step', '.github/workflows/a.yml', WF('on: issue_comment', "    if: github.event.comment.author_association == 'OWNER'\n", '      - uses: anthropics/claude-code-action@v1\n        ? with\n        : prompt: Triage ${{ github.event.issue.body }}\n'), /cannot tell how the YAML fits together/],
  ['outsider text carried through GITHUB_OUTPUT', '.github/workflows/a.yml', WF('on: issues', '', '      - id: x\n        env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo "o=$TITLE" >> "$GITHUB_OUTPUT"\n      - run: echo "${{ steps.x.outputs.o }}"\n'), /steps\.x\.outputs\.o/],
  ...['cl$()aude -p x', 'cl$@aude -p x'].map(run => [`run: ${run}`, '.github/workflows/a.yml', WF('on: issue_comment', '', `      - run: ${run}\n`), AGENT] as const),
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
