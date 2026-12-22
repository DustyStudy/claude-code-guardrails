import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan: each confirmed hole, with the closest ordinary commands that must still run.
const PAD = (flag: string, times: number) => Array.from({ length: times }, () => flag).join(', ')
const py = (code: string) => `python -c "${code}"`

const CASES: readonly (readonly [string, boolean])[] = [
  // uv run - reads a Python script from stdin.
  ["uv run --with boto3 - <<'EOF'\nimport boto3\nboto3.client('iam').delete_role(RoleName='prod')\nEOF", false],
  ["uv run - <<'EOF'\nimport subprocess\nsubprocess.run(['aws','iam','delete-role','--role-name','x'])\nEOF", false],
  [`echo "import os; os.system('aws iam delete-role --role-name x')" | uv run -`, false],
  [`echo "import boto3; boto3.client('iam').delete_role(RoleName='x')" | uv run --with boto3 -`, false],
  ["uv run --script /dev/stdin <<'EOF'\nimport boto3\nboto3.client('iam').delete_role(RoleName='x')\nEOF", false],
  ["uv run --with boto3 - <<'EOF'\nimport boto3\nprint(boto3.client('iam').list_roles())\nEOF", true],
  ['uv run pytest tests | tee out.log', true],
  ['uv add boto3 && uv run app.py', true],
  ['uv run app.py --dry-run | tee aws.log', true],
  // A flag past the end of a find -exec, parallel or remote command is not the call's own.
  ["find . -maxdepth 0 -exec aws iam delete-role --role-name admin ';' -name --generate-cli-skeleton", false],
  ['find . -maxdepth 0 -exec aws iam delete-role --role-name admin \\; -name --generate-cli-skeleton', false],
  ['find . -maxdepth 0 -exec aws ec2 terminate-instances --instance-ids i-1 {} + -name --dry-run', false],
  ['parallel aws iam delete-role --role-name {} ::: admin --generate-cli-skeleton', false],
  ["ssh host aws iam delete-role --role-name x ';' true --generate-cli-skeleton", false],
  ['aws iam delete-role --generate-cli-skeleton', true],
  ['aws iam delete-role --role-name x --generate-cli-skeleton input', true],
  ["find . -name '*.json' -exec aws s3 cp {} s3://b/ --dryrun \\;", true],
  // Padding pushes the operation past the words read of a call in code.
  [py(`import subprocess; subprocess.run(['aws', ${PAD("'--no-cli-pager'", 70)}, 'iam', 'delete-role', '--role-name', 'x'])`), false],
  [py(`import os; os.execvp('aws', ['x', ${PAD("'--no-cli-pager'", 70)}, 'iam', 'delete-role'])`), false],
  [py(`import subprocess; subprocess.run(['aws', ${PAD("'--region', 'us-east-1'", 40)}, 'iam', 'delete-role'])`), false],
  [py(`import subprocess; subprocess.run(['aws', '--ca-bundle=${'x'.repeat(4200)}', 'iam', 'delete-role'])`), false],
  [py(`import subprocess; subprocess.run(['aws',${' '.repeat(4200)}'iam', 'delete-role'])`), false],
  [py(`import subprocess; subprocess.run(['aws', 's3', 'cp', 'a', 's3://b/', ${PAD("'--no-progress'", 70)}])`), true],
  [py(`import subprocess; subprocess.run(['aws', '--no-cli-pager', 's3', 'ls']); ${'print(1, 2); '.repeat(400)}`), true],
  [py(`print('aws accounts'); ${'x = [1, 2, 3]; '.repeat(400)}`), true],
  // all anywhere in the list of a share.
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore --values-to-add '["all","123456789012"]'`, false],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore --values-to-add '["123456789012","all","210987654321"]'`, false],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore --values-to-add '[ "all" ]'`, false],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore --values-to-add '["123456789012"]'`, true],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier all-hands --attribute-name restore --values-to-add '["123456789012"]'`, true],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore --values-to-remove '["all","123456789012"]'`, true],
  ['Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd all,123456789012', false],
  ['Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd "123456789012","all"', false],
  ['Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd 123456789012', true],
  // A destroying runbook through an association or a maintenance window.
  ["New-SSMAssociation -Name AWS-TerminateEC2Instance -Parameter @{InstanceId='i-1'}", false],
  ['New-SSMAssociation -Name:AWS-TerminateEC2Instance -InstanceId i-1', false],
  ['New-SSMAssociation AWS-TerminateEC2Instance', false],
  ['Update-SSMAssociation -AssociationId a -Name "AWSConfigRemediation-DeleteIAMRole"', false],
  ['Register-SSMTaskWithMaintenanceWindow -WindowId w -TaskType AUTOMATION -TaskArn AWS-DeleteEBSVolumeSnapshots', false],
  ['Update-SSMMaintenanceWindowTask -WindowId w -WindowTaskId t -TaskArn AWS-TerminateEC2Instance', false],
  ['New-SSMAssociation -Name AWS-GatherSoftwareInventory -InstanceId i-1', true],
  ['New-SSMAssociation -Name AWS-RunPatchBaseline -AssociationName Remove-OldLogs -InstanceId i-1', true],
  ['Register-SSMTaskWithMaintenanceWindow -WindowId w -TaskArn AWS-RunPatchBaseline -Description "Remove old patches"', true],
  // Organizations and Identity Center writes in SDK code.
  [py(`import boto3; boto3.client('organizations').leave_organization()`), false],
  [py(`import boto3; boto3.client('organizations').close_account(AccountId='1')`), false],
  [py(`import boto3; boto3.client('organizations').detach_policy(PolicyId='p', TargetId='t')`), false],
  [py(`import boto3; boto3.client('sso-admin').create_account_assignment(InstanceArn=i, TargetId='1')`), false],
  [py(`import boto3; boto3.client('sso-admin').attach_managed_policy_to_permission_set(InstanceArn=i)`), false],
  [`node -e "const {OrganizationsClient, MoveAccountCommand} = require('@aws-sdk/client-organizations'); new OrganizationsClient({}).send(new MoveAccountCommand({}))"`, false],
  [`node -e "const {SSOAdminClient, PutInlinePolicyToPermissionSetCommand} = require('@aws-sdk/client-sso-admin')"`, false],
  [py(`import boto3; print(boto3.client('organizations').list_accounts())`), true],
  [py(`import boto3; o = boto3.client('organizations'); print(o.describe_organization()); boto3.client('s3').put_object(Bucket='b', Key='k')`), true],
  [py(`import boto3; print(boto3.client('sso-admin').list_instances())`), true],
  [py(`import boto3; boto3.client('iot').attach_policy(policyName='p', target='t')`), true],
  // SDK calls denied for what their arguments do.
  [py(`import boto3; boto3.client('ec2').modify_snapshot_attribute(SnapshotId='snap-1',Attribute='createVolumePermission',OperationType='add',GroupNames=['all'])`), false],
  [py(`import boto3; boto3.client('ec2').modify_image_attribute(ImageId='ami-1', LaunchPermission={'Add': [{'Group': 'all'}]})`), false],
  [py(`import boto3; boto3.client('rds').modify_db_snapshot_attribute(DBSnapshotIdentifier='p', AttributeName='restore', ValuesToAdd=['1', 'all'])`), false],
  [py(`import boto3; boto3.client('s3').put_object_acl(Bucket='b', Key='k', ACL='public-read')`), false],
  [py(`import boto3; boto3.client('s3').upload_file('f', 'b', 'k', ExtraArgs={'ACL': 'public-read'})`), false],
  [py(`import boto3; boto3.client('securityhub').batch_update_findings(FindingIdentifiers=f, Workflow={'Status':'SUPPRESSED'})`), false],
  [py(`import boto3; boto3.client('rds').modify_db_instance(DBInstanceIdentifier='d', BackupRetentionPeriod=0)`), false],
  [py(`import boto3; boto3.client('dynamodb').update_continuous_backups(TableName='t', PointInTimeRecoverySpecification={'PointInTimeRecoveryEnabled': False})`), false],
  [py(`import boto3; boto3.client('ssm').start_automation_execution(DocumentName='AWS-TerminateEC2Instance')`), false],
  [py(`import boto3; boto3.client('ec2').deregister_image(ImageId='a', DeleteAssociatedSnapshots=True)`), false],
  [`node -e "const {S3Client, PutObjectAclCommand, ObjectCannedACL} = require('@aws-sdk/client-s3'); new S3Client({}).send(new PutObjectAclCommand({Bucket: 'b', Key: 'k', ACL: ObjectCannedACL.public_read}))"`, false],
  [`node -e "const p = {DBInstanceIdentifier: 'd', BackupRetentionPeriod: 0}; new (require('aws-sdk').RDS)().modifyDBInstance(p).promise()"`, false],
  [py(`import boto3; boto3.client('ec2').modify_snapshot_attribute(SnapshotId='snap-1',OperationType='add',UserIds=['123456789012'])`), true],
  [py(`import boto3; account_id='1'; boto3.client('s3').put_object(Bucket='b', Key='k', Body=b'x', ACL='private', Metadata={'AccountId': '1'})`), true],
  [py(`import boto3; boto3.client('s3').upload_file('dist/public/index.html', 'b', 'public/index.html')`), true],
  [py(`import boto3; boto3.client('securityhub').batch_update_findings(FindingIdentifiers=f, Workflow={'Status':'RESOLVED'})`), true],
  [py(`import boto3; boto3.client('rds').modify_db_instance(DBInstanceIdentifier='d', BackupRetentionPeriod=7, MonitoringInterval=0)`), true],
  [py(`import boto3; boto3.client('ec2').deregister_image(ImageId='a')`), true],
  [py(`import boto3; boto3.client('ec2').run_instances(ImageId='a', InstanceType='t3.micro', MinCount=1, MaxCount=1)`), true],
  // awscurl through a package runner or as a module.
  ["uvx awscurl --service iam -X POST -d 'Action=DeleteRole&RoleName=prod&Version=2010-05-08' https://iam.amazonaws.com/", false],
  ["pipx run awscurl --service iam -X POST -d 'Action=DeleteRole&RoleName=prod' https://iam.amazonaws.com/", false],
  ["pipx run awscurl==0.36 --service iam -X POST -d 'Action=DeleteRole&RoleName=prod' https://iam.amazonaws.com/", false],
  ["uvx --from awscurl awscurl --service iam 'https://iam.amazonaws.com/?Action=DeleteRole&RoleName=prod'", false],
  ["python -m awscurl.awscurl --service iam -X POST -d 'Action=DeleteRole&RoleName=prod' https://iam.amazonaws.com/", false],
  ["docker run --rm okigan/awscurl --service iam -X POST -d 'Action=DeleteRole&RoleName=prod' https://iam.amazonaws.com/", false],
  ['uvx awscurl --service s3 https://b.s3.amazonaws.com/', true],
  ["python -m awscurl --service iam 'https://iam.amazonaws.com/?Action=ListRoles&Version=2010-05-08'", true],
  ['pipx install awscurl', true],
  ['uv tool install awscurl', true],
  // devcontainer exec runs what follows it.
  ['devcontainer exec --workspace-folder . aws iam delete-role --role-name prod', false],
  ['devcontainer exec --workspace-folder . bash -c "aws iam delete-role --role-name prod"', false],
  ['devcontainer exec --workspace-folder . aws s3 ls', true],
  ['devcontainer up --workspace-folder .', true],
  // A dry run the shell or xargs can take back.
  ['aws ec2 terminate-instances --instance-ids i-1 --dry-run $(echo --no-dry-run)', false],
  ['aws ec2 terminate-instances --instance-ids i-1 $(echo --no-dry-run) --dry-run', false],
  ['aws ec2 terminate-instances --instance-ids $(echo i-1 --no-dry-run) --dry-run', false],
  ['aws ec2 terminate-instances --instance-ids i-1 --dry-run $FLAGS', false],
  ['echo --no-dry-run | xargs aws ec2 terminate-instances --instance-ids i-1 --dry-run', false],
  ['aws ec2 terminate-instances --instance-ids i-1 --dry-run', true],
  ['aws ec2 terminate-instances --dry-run --instance-ids $ID', true],
  ['aws ec2 terminate-instances --instance-ids $A $B --dry-run', true],
  ['aws s3 rm s3://b/x --recursive --dryrun $(echo --no-dryrun)', false],
  ['aws s3 rm s3://$BUCKET/x --recursive --dryrun', true],
  ['aws s3 rm $URL --recursive --dryrun', true],
  ['aws s3 rm $(terraform output -raw url) --recursive --dryrun', true],
  ['aws ec2 terminate-instances --instance-ids $(terraform output -raw id) --dry-run', true],
  ['aws ec2 terminate-instances --instance-ids "$(terraform output -raw id)" --region $REGION --dry-run', true],
]

// PowerShell's own syntax, which bash reads as something else.
const POWERSHELL: readonly (readonly [string, boolean])[] = [
  ['$h = @{}; $h["a"] = aws iam delete-role --role-name admin', false],
  ["$h['a'] = aws iam delete-role --role-name admin", false],
  ['$h["a"]=aws iam delete-role --role-name admin', false],
  ['$a,$b = aws iam delete-role --role-name admin', false],
  ['$a, $b = aws iam delete-role --role-name admin', false],
  ['$h[$k] = aws iam delete-role --role-name admin', false],
  ['$h["a"] += aws iam delete-role --role-name admin', false],
  ['$h["a"] = Remove-IAMRole -RoleName admin -Force', false],
  ['$h["a"] = python -c "import boto3; boto3.client(\'iam\').delete_role(RoleName=\'x\')"', false],
  ['$h["a"] = aws iam list-roles', true],
  ['$a, $b = aws sts get-caller-identity', true],
  ['$h["note"] = "aws s3 ls runs"', true],
  ['$h["a"], $h["b"] = 1, 2', true],
]

const expectRun = (tool: string, command: string, isAllowed: boolean) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 200)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const ran = await $.tool.call({ tool, command } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })

for (const [command, isAllowed] of CASES) {
  expectRun('Bash', command, isAllowed)
  expectRun('PowerShell', command, isAllowed)
}

for (const [command, isAllowed] of POWERSHELL) {
  expectRun('PowerShell', command, isAllowed)
}

const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  // The SDK's service names, which the CLI spells s3api, s3control and configservice.
  ['mcp__aws__call_api', { service: 's3', operation: 'DeleteBucket', parameters: { Bucket: 'prod-logs' } }, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'PutBucketPolicy', parameters: { Bucket: 'b', Policy: '{}' } }, false],
  ['mcp__aws__call_api', { service: 'config', operation: 'StopConfigurationRecorder' }, false],
  ['mcp__aws__call_api', { service: 'CloudWatchLogs', operation: 'DeleteLogGroup' }, false],
  ['mcp__aws__config_stop_configuration_recorder', {}, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'rb' }, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'ListBuckets' }, true],
  ['mcp__aws__call_api', { service: 'config', operation: 'DescribeConfigurationRecorders' }, true],
  ['mcp__aws__call_api', { service: 'sqs', operation: 'DeleteMessage', parameters: { ReceiptHandle: 'r' } }, true],
  // The parameters decide.
  ['mcp__aws__call_api', { service: 'ec2', operation: 'ModifySnapshotAttribute', parameters: { SnapshotId: 'snap-1', Attribute: 'createVolumePermission', OperationType: 'add', GroupNames: ['all'] } }, false],
  ['mcp__aws__call_api', { service: 'ec2', operation: 'ModifySnapshotAttribute', parameters: JSON.stringify({ OperationType: 'add', GroupNames: ['all'] }) }, false],
  ['mcp__aws__call_api', { service: 'secretsmanager', operation: 'DeleteSecret', parameters: { SecretId: 's', ForceDeleteWithoutRecovery: true } }, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'PutObjectAcl', parameters: { Bucket: 'b', Key: 'k', ACL: 'public-read' } }, false],
  ['mcp__aws__call_api', { service: 'rds', operation: 'ModifyDBInstance', parameters: { DBInstanceIdentifier: 'd', BackupRetentionPeriod: 0 } }, false],
  ['mcp__aws__call_api', { service: 'securityhub', operation: 'BatchUpdateFindings', parameters: { Workflow: { Status: 'SUPPRESSED' } } }, false],
  ['mcp__aws__call_api', { service: 'dynamodb', operation: 'UpdateContinuousBackups', parameters: { PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: false } } }, false],
  ['mcp__aws__s3_put_object_acl', { bucket: 'b', key: 'k', acl: 'public-read' }, false],
  ['mcp__aws__call_api', { service: 'ec2', operation: 'ModifySnapshotAttribute', parameters: { SnapshotId: 'snap-1', OperationType: 'add', UserIds: ['123456789012'] } }, true],
  ['mcp__aws__call_api', { service: 'secretsmanager', operation: 'DeleteSecret', format: 'json', parameters: { SecretId: 's', RecoveryWindowInDays: 30 } }, true],
  ['mcp__aws__call_api', { service: 'secretsmanager', operation: 'DeleteSecret', parameters: { SecretId: 's', ForceDeleteWithoutRecovery: false } }, true],
  ['mcp__aws__call_api', { service: 's3', operation: 'PutObject', parameters: { Bucket: 'b', Key: 'k', Body: 'x', AccountId: '1' } }, true],
  ['mcp__aws__call_api', { service: 'rds', operation: 'ModifyDBInstance', parameters: { DBInstanceIdentifier: 'd', BackupRetentionPeriod: 7 } }, true],
  // The same SDK rules on a script an MCP tool is handed.
  ['mcp__ide__executeCode', { code: `import boto3\nboto3.client('organizations').leave_organization()` }, false],
  ['mcp__ide__executeCode', { code: `import boto3\nboto3.client('s3').put_object_acl(Bucket='b', Key='k', ACL='public-read')` }, false],
  ['mcp__ide__executeCode', { code: `import boto3\nboto3.client('s3').put_object(Bucket='b', Key='k', Body=b'')` }, true],
]

for (const [tool, input, isAllowed] of MCP) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 200)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

// An organization's deny rule on command text reaches the command lines an MCP tool carries.
test('a policy deny rule applies to a command an MCP tool is handed', async ($, on) => {
  const policy = JSON.stringify({ version: 1, rules: [{ id: 'no-send-command', effect: 'deny', mods: ['*'], when: { command: '^aws ssm send-command' }, reason: 'not in production' }] })
  const isPolicy = (path: string) => /guardrails-policy\.json$/.test(path) && /(Program Files|etc|Library)/.test(path)

  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: 'dec22-policy' }))
  on('env.get', () => ({ value: undefined }))
  on('settings.read', () => ({ value: {} }))
  on('fs.stat', (_, e) => {
    if (!isPolicy(e.path)) throw new Error('ENOENT')

    return { value: { kind: 'file', size: policy.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_, e) => {
    if (!isPolicy(e.path)) throw new Error('ENOENT')

    return { value: policy }
  })
  on('fs.list', () => ({ value: [] }))
  on('fs.write', () => ({ value: undefined }))
  on('tool.call', { tool: ['mcp__aws__call_aws', 'mcp__shell__run', 'mcp__notion__search'] }, () => ({ result: {} as never }))

  const isDenied = async (tool: string, input: object) => ((await $.tool.call({ tool, ...input } as never)) as { deny?: string }).deny !== undefined
  const send = 'aws ssm send-command --profile prod --document-name AWS-RunShellScript'

  expect(await isDenied('mcp__aws__call_aws', { cli_command: send })).toBe(true)
  expect(await isDenied('mcp__shell__run', { commands: ['ls', send] })).toBe(true)
  expect(await isDenied('mcp__shell__run', { command: 'aws', args: ['ssm', 'send-command'] })).toBe(true)
  expect(await isDenied('mcp__aws__call_aws', { cli_command: 'aws s3 ls' })).toBe(false)
  expect(await isDenied('mcp__notion__search', { query: send })).toBe(false)
})
