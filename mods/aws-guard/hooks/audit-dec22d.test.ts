import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan, F552: an AWS server under a name without aws or amazon (cloud, a claude.ai connector's id) is handed
// a service and an operation as any AWS server is.
const ID = 'mcp__1a2b3c4d-0000-4000-8000-000000000000__call_api'
const CASES: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['mcp__cloud__call_api', { service: 'iam', operation: 'DeleteRole', parameters: { RoleName: 'prod' } }, false],
  [ID, { service: 'iam', operation: 'DeleteRole', parameters: { RoleName: 'prod' } }, false],
  [ID, { request: { service_name: 'IAM', operation_name: 'delete_role' } }, false],
  [ID, { serviceName: 'IAMClient', operationName: 'DeleteRoleCommand' }, false],
  [ID, { service: 's3', operation: 'DeleteBucket', parameters: { Bucket: 'b' } }, false],
  [ID, { service: 's3', operation: 'PutObjectAcl', parameters: { Bucket: 'b', Key: 'k', ACL: 'public-read' } }, false],
  [ID, { service: 'config', operation: 'StopConfigurationRecorder' }, false],
  [ID, { service: 'cloudtrail', operation: 'StopLogging', parameters: { Name: 't' } }, false],
  [ID, { service: 'kms', operation: 'ScheduleKeyDeletion', parameters: { KeyId: 'k' } }, false],
  [ID, { service: 'organizations', operation: 'LeaveOrganization' }, false],
  [ID, { service: 'organizations', operation: 'CreateAccount' }, false],
  [ID, { service: 'SSO Admin', action: 'CreateAccountAssignment' }, false],
  [ID, { service: 'iam', operation: 'GetRole', parameters: { RoleName: 'prod' } }, true],
  [ID, { service: 'iam', operation: 'CreateRole', parameters: { RoleName: 'prod' } }, true],
  [ID, { service: 's3', operation: 'ListBuckets' }, true],
  [ID, { service: 's3', operation: 'PutObject', parameters: { Bucket: 'b', Key: 'k', Body: 'x' } }, true],
  [ID, { service: 'organizations', operation: 'ListAccounts' }, true],
  [ID, { service: 'sqs', operation: 'DeleteMessage' }, true],
  // Another product's service of the same name, and services that are not AWS's.
  ['mcp__crm__call', { service: 'organizations', operation: 'get_member' }, true],
  ['mcp__crm__call', { service: 'organizations', operation: 'search' }, true],
  ['mcp__crm__call', { service: 'organizations', operation: 'update', id: 1 }, true],
  ['mcp__compose__logs', { service: 'logs', command: 'tail -f app.log' }, true],
  ['mcp__compose__restart', { service: 'web', action: 'delete' }, true],
  ['mcp__compose__exec', { service: '$SVC', operation: '*' }, true],
  ['mcp__http__send', { client: 'mobile', method: 'DELETE' }, true],
  // A tool's name alone says nothing on a server not known to be AWS's, nor does an operation with no service.
  ['mcp__crm__delete_user', { id: 1 }, true],
  ['mcp__notes__delete_group', { service: 'notes' }, true],
  ['mcp__crm__call', { operation: 'delete_user', id: 1 }, true],
  // On a server named for AWS every Organizations word but a read stays denied.
  ['mcp__aws__call_api', { service: 'organizations', operation: 'update' }, false],
  ['mcp__aws__call_api', { service: 'organizations', operation: 'get_member' }, false],
]

// The profile and command keys of the AWS config: plain, under default, and in a nested profile. Ordinary settings still run.
const CONFIGURE: readonly (readonly [string, boolean])[] = [
  ...['role_arn', 'source_profile', 'credential_process'].flatMap(key => [
    [`aws configure set ${key} x`, false] as const,
    [`aws configure set default.${key} x`, false] as const,
    [`aws configure set profile.dev.${key} x`, false] as const,
    [`aws --profile dev configure set ${key} x`, false] as const,
    [`aws configure get ${key}`, true] as const,
  ]),
  ['aws configure set region us-east-1', true],
  ['aws configure set default.region us-east-1', true],
  ['aws configure set profile.dev.output json', true],
]

const expectRun = (tool: string, input: Record<string, unknown>, isAllowed: boolean) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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

for (const [tool, input, isAllowed] of CASES) {
  expectRun(tool, input, isAllowed)
}

for (const [command, isAllowed] of CONFIGURE) {
  expectRun('Bash', { command }, isAllowed)
  expectRun('PowerShell', { command }, isAllowed)
}
