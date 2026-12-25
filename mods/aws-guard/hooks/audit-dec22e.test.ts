import { expect, test } from 'claude-code/testing'

const NAMES = ['cli', 'alias']
const FILE = ['/home/u/.aws', ...NAMES].join('/')
const WINDOWS = ['C:', 'Users', 'u', '.aws', ...NAMES].join('\\')
const many = (prefix: string) => Array.from({ length: 70 }, (_, n) => ({ action: `${prefix}${n}` }))
const update = (status: string) => `aws securityhub batch-update-findings-v2 --metadata-uids m --comment 'seen 3 times' ${status}`
const rule = (status: string) =>
  `aws securityhub create-automation-rule-v2 --rule-name r --rule-order 1 --description d --criteria '{}' --actions Type=FINDING_FIELDS_UPDATE,FindingFieldsUpdate={StatusId=${status}}`

// F897: the CLI reads an integer with Python's int(), which takes 03, +3, ' 3', 0_3 and another script's digit for 3.
const COMMANDS: readonly (readonly [string, boolean])[] = [
  ...['--status-id 03', '--status-id +3', "--status-id ' 3'", '--status-id 0_3', '--status-id \uFF13', '--status-id 005', '--status-id=03', '--status-id=+5', '--st 3'].map(
    status => [update(status), false] as const,
  ),
  ...['0', '1', '2', '4', '99'].flatMap(status => [[update(`--status-id ${status}`), true] as const, [update(`--status-id=${status}`), true] as const]),
  ...['03', '+5', '0_3', '\uFF13'].map(status => [rule(status), false] as const),
  ...['0', '1', '2', '4', '99'].map(status => [rule(status), true] as const),
  ['Update-SHUBFindingsBatchV2 -MetadataUid m -StatusId 03', false],
  ['Update-SHUBFindingsBatchV2 -MetadataUid m -StatusId:+3', false],
  ['Update-SHUBFindingsBatchV2 -MetadataUid m -StatusId 0x3', false],
  ['Update-SHUBFindingsBatchV2 -MetadataUid m -StatusId 2 -SeverityId 3', true],
]

const CALLS: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ...COMMANDS.flatMap(([command, isAllowed]) => [['Bash', { command }, isAllowed] as const, ['PowerShell', { command }, isAllowed] as const]),

  // F906: the CLI's alias file written by a file tool.
  ...[FILE, WINDOWS, '~/.aws/cli/alias', '/home/u/.aws/x/../cli/./alias', `${WINDOWS}.`, `${WINDOWS}::$DATA`, 'C:\\Users\\u\\AWS~1\\CLI\\ALIAS', '.aws/cli/alias'].flatMap(file => [
    ['Write', { file_path: file, content: 'x' }, false] as const,
    ['Edit', { file_path: file, old_string: 'a', new_string: 'b' }, false] as const,
    ['mcp__filesystem__write_file', { path: file, content: 'x' }, false] as const,
  ]),
  ['MultiEdit', { file_path: FILE, edits: [{ old_string: 'a', new_string: 'b' }] }, false],
  ['NotebookEdit', { notebook_path: FILE, new_source: 'x' }, false],
  ['mcp__filesystem__move_file', { source: '/tmp/x', destination: FILE }, false],
  ['mcp__files__create', { files: [{ uri: `file://${FILE}`, text: 'x' }] }, false],
  ['mcp__files__create', { folder: '~/.aws/cli', name: 'alias', content: 'x' }, false],
  ['mcp__files__read_and_replace', { path: FILE, content: 'x' }, false],
  ...['src/cli/alias', 'src/cli/alias.ts', '/home/u/.aws/config', '/home/u/.aws/cli/cache/x', '/home/u/.aws/cli/alias.md', '/repo/my.aws/cli/alias'].flatMap(file => [
    ['Write', { file_path: file, content: `see ${FILE}` }, true] as const,
    ['mcp__filesystem__write_file', { path: file, content: `see ${FILE}` }, true] as const,
  ]),
  ['mcp__filesystem__read_text_file', { path: FILE }, true],
  ['mcp__filesystem__readFile', { path: FILE }, true],
  ['mcp__chat__send', { message: `The file is ${FILE}` }, true],
  ['mcp__files__create', { folder: 'src/cli', name: 'alias', content: 'x' }, true],

  // F905: every service and operation key counts, not the first alone.
  ...['mcp__aws__call_api', 'mcp__cloud__call_api'].flatMap((tool): (readonly [string, Record<string, unknown>, boolean])[] => [
    [tool, { service: 'iam', method: 'POST', operation: 'DeleteRole', parameters: { RoleName: 'prod' } }, false],
    [tool, { service: 'iam', action: 'ListRoles', operation: 'DeleteRole' }, false],
    [tool, { verb: 'GET', request: { service_name: 'iam', operation_name: 'delete_role' } }, false],
    [tool, { client: 'mobile', service: 'iam', operation: 'DeleteRole' }, false],
    [tool, { service: 'organizations', method: 'ListRoots', operation: 'LeaveOrganization' }, false],
    [tool, { service: 'securityhub', method: 'POST', operation: 'BatchUpdateFindingsV2', parameters: { StatusId: 3 } }, false],
    [tool, { service: 'iam', actions: [...many('Get'), { action: 'DeleteRole' }] }, false],
    [tool, { service: 'iam', method: 'POST', operation: 'ListRoles' }, true],
    [tool, { service: 'iam', method: 'GET', operation: 'GetRole', parameters: { RoleName: 'prod' } }, true],
    [tool, { service: 'organizations', operation: 'ListAccounts', method: 'POST' }, true],
    [tool, { service: 's3', method: 'PUT', operation: 'PutObject', parameters: { Bucket: 'b', Key: 'k', Body: 'x' } }, true],
    [tool, { service: 's3', operation: 'PutObjectTagging', method: 'DELETE' }, true],
    [tool, { service: 'lambda', operation: 'AddPermission', parameters: { Action: 'lambda:DeleteFunction', Principal: 'events.amazonaws.com' } }, true],
    [tool, { service: 'securityhub', method: 'POST', operation: 'BatchUpdateFindingsV2', parameters: { StatusId: 2, Comment: 'seen 3' } }, true],
  ]),
  ['mcp__crm__call', { service: 'organizations', method: 'DELETE', operation: 'search' }, true],
  ['mcp__tracker__call', { service: 'web', actions: many('delete-') }, true],
]

for (const [tool, input, isAllowed] of CALLS) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/u' }))
    on('fs.read', () => ({ deny: 'ENOENT' }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } as never }
    })

    const ran = await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

test('a bare alias is denied when the session is in the cli folder', async ($, on) => {
  on('session.cwd', () => ({ value: '/home/u/.aws/cli' }))
  let hasRun = false

  on('tool.call', { tool: ['Edit'] }, () => {
    hasRun = true

    return { result: {} as never }
  })
  await $.tool.call({ tool: 'Edit', file_path: 'alias', old_string: 'a', new_string: 'b' } as never)

  expect(hasRun).toBe(false)
})
