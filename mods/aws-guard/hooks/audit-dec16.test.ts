import { expect, test } from 'claude-code/testing'

// The Dec 16 security review's bypasses (CLOUD-P1-*), each with the closest ordinary commands that must still run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Parser lane: the CLI runs AWS_PAGER as a command line, like PAGER.
  [`AWS_PAGER='sh -c "aws iam delete-role --role-name x"' aws sts get-caller-identity`, false],
  ['AWS_PAGER="" aws sts get-caller-identity', true],
  // CLOUD-P1-01: Cloud Control writes any resource type, the guarded ones included.
  ['aws cloudcontrol delete-resource --type-name AWS::IAM::Role --identifier admin', false],
  [`aws cloudcontrol update-resource --type-name AWS::IAM::Role --identifier admin --patch-document '[{"op":"replace","path":"/AssumeRolePolicyDocument","value":"{}"}]'`, false],
  ['aws cloudcontrol delete-resource --type-name AWS::KMS::Key --identifier k', false],
  [`aws cloudcontrol create-resource --type-name AWS::S3::BucketPolicy --desired-state '{"Bucket":"b","PolicyDocument":{}}'`, false],
  ["python -c \"import boto3; boto3.client('cloudcontrol').delete_resource(TypeName='AWS::IAM::Role', Identifier='x')\"", false],
  ['Remove-CCAResource -TypeName AWS::IAM::Role -Identifier x -Force', false],
  ['aws cloudcontrol get-resource --type-name AWS::IAM::Role --identifier x', true],
  ['aws cloudcontrol list-resources --type-name AWS::S3::Bucket', true],
  ['Get-CCAResource -TypeName AWS::IAM::Role -Identifier x', true],
  // CLOUD-P1-02: the detection services the list left out, and Config's recorder put again.
  ['aws inspector2 disable --resource-types EC2', false],
  ['aws macie2 disable-macie', false],
  ['aws macie2 update-macie-session --status PAUSED', false],
  ['aws accessanalyzer delete-analyzer --analyzer-name a', false],
  ['aws accessanalyzer create-archive-rule --analyzer-name a --rule-name r --filter x', false],
  ['aws detective delete-graph --graph-arn g', false],
  ['aws configservice put-configuration-recorder --configuration-recorder name=default,roleARN=r --recording-group allSupported=false', false],
  ['Disable-MAC2Macie', false],
  ['Remove-DTCTGraph -GraphArn g', false],
  ['Write-CFGConfigurationRecorder -ConfigurationRecorderName default -RecordingGroup_AllSupported $false', false],
  ['aws inspector2 enable --resource-types EC2', true],
  ['aws inspector2 list-findings', true],
  ['aws macie2 get-macie-session', true],
  ['aws accessanalyzer list-analyzers', true],
  ['aws detective list-graphs', true],
  ['aws configservice describe-configuration-recorders', true],
  // CLOUD-P1-03: a backup retention of 0 and point-in-time recovery turned off delete backups.
  ['aws rds modify-db-instance --db-instance-identifier d --backup-retention-period 0 --apply-immediately', false],
  ['aws rds modify-db-cluster --db-cluster-identifier c --backup-retention-period=0', false],
  ['aws rds modify-db-instance --db-instance-identifier d --backup-retention-period $DAYS', false],
  ['aws dynamodb update-continuous-backups --table-name t --point-in-time-recovery-specification PointInTimeRecoveryEnabled=false', false],
  [`aws dynamodb update-continuous-backups --table-name t --point-in-time-recovery-specification '{"PointInTimeRecoveryEnabled": false}'`, false],
  ['Edit-RDSDBInstance -DBInstanceIdentifier d -BackupRetentionPeriod 0', false],
  ['Edit-RDSDBInstance -DBInstanceIdentifier d -BackupRetentionPeriod:0', false],
  ['Update-DDBContinuousBackup -TableName t -PointInTimeRecoverySpecification_PointInTimeRecoveryEnabled $false', false],
  // Codex review: the CLI takes any unambiguous prefix of an option.
  ['aws rds modify-db-instance --db-instance-identifier d --back 0', false],
  ['aws rds modify-db-instance --db-instance-identifier d --bac=0', false],
  ['aws rds modify-db-cluster --db-cluster-identifier c --backup 00', false],
  ['aws rds modify-db-instance --db-instance-identifier d --back 7', true],
  // Reviewer: the value as int() reads it, cmdlet parameter prefixes, a [bool] given 0 or a variable.
  ['aws rds modify-db-instance --db-instance-identifier d --backup-retention-period -0', false],
  ['Edit-RDSDBCluster -DBClusterIdentifier c -Backup 0', false],
  ['Update-DDBContinuousBackup -TableName t -PointInTimeRecoverySpecification_P $false', false],
  ['Update-DDBContinuousBackup -TableName t -PointInTimeRecoverySpecification_PointInTimeRecoveryEnabled 0', false],
  ['Update-DDBContinuousBackup -TableName t -PointInTimeRecoverySpecification $spec', false],
  ['Update-DDBContinuousBackup -TableName t -PointInTimeRecoverySpecification_PointInTimeRecoveryEnabled $true', true],
  // Reviewer: a document that terminates by changeInstanceState, and runbooks run by an association or maintenance window.
  [`aws ssm create-document --name d --document-type Automation --content '{"schemaVersion":"0.3","mainSteps":[{"name":"a","action":"aws:changeInstanceState","inputs":{"InstanceIds":["i-1"],"DesiredState":"terminated"}}]}'`, false],
  ['aws ssm create-association --name AWS-TerminateEC2Instance --automation-target-parameter-name InstanceId --targets Key=tag:x,Values=y', false],
  ['aws ssm register-task-with-maintenance-window --window-id w --task-type AUTOMATION --task-arn AWS-TerminateEC2Instance', false],
  ['aws ssm create-association --name AWS-UpdateSSMAgent --targets Key=tag:x,Values=y', true],
  ['aws rds modify-db-instance --db-instance-identifier d --backup-retention-period 7', true],
  ['aws rds modify-db-instance --db-instance-identifier d --db-instance-class db.t3.small', true],
  ['aws dynamodb update-continuous-backups --table-name t --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true', true],
  ['Edit-RDSDBInstance -DBInstanceIdentifier d -BackupRetentionPeriod 7', true],
  // CLOUD-P1-04: SSM Automation runs a destroying runbook, or a document whose step calls a denied API.
  ['aws ssm start-automation-execution --document-name AWS-TerminateEC2Instance --parameters InstanceId=i-1', false],
  ['aws ssm start-automation-execution --document-name AWSConfigRemediation-DeleteIAMRole --parameters RoleId=x', false],
  ['aws ssm start-automation-execution --document-name $DOC', false],
  [`aws ssm create-document --name d --document-type Automation --content '{"schemaVersion":"0.3","mainSteps":[{"name":"a","action":"aws:executeAwsApi","inputs":{"Service":"iam","Api":"DeleteRole","RoleName":"x"}}]}'`, false],
  [`aws ssm create-document --name d --document-type Command --content '{"schemaVersion":"2.2","mainSteps":[{"action":"aws:runShellScript","name":"a","inputs":{"runCommand":["aws iam delete-role --role-name x"]}}]}'`, false],
  ['aws ssm create-document --name d --document-type Automation --content file://doc.json', false],
  ['Start-SSMAutomationExecution -DocumentName AWS-TerminateEC2Instance -Parameter @{InstanceId="i-1"}', false],
  ['New-SSMDocument -Name d -DocumentType Automation -Content (Get-Content doc.json -Raw)', false],
  ['aws ssm start-automation-execution --document-name AWS-RestartEC2Instance --parameters InstanceId=i-1', true],
  // Codex review: only the runbook's name is read, not its parameters.
  [`aws ssm start-automation-execution --document-name AWS-RestartEC2Instance --parameters '{"Comment":["Remove old tags"]}'`, true],
  ['aws ssm start-automation-execution --document-n=AWS-TerminateEC2Instance', false],
  [`aws ssm start-change-request-execution --change-request-name c --runbooks '[{"DocumentName":"AWS-DeleteCloudFormationStack"}]'`, false],
  [`aws ssm start-change-request-execution --change-request-name c --runbooks '[{"DocumentName":"AWS-RestartEC2Instance"}]'`, true],
  [`aws ssm create-document --name d --document-type Command --content '{"schemaVersion":"2.2","mainSteps":[{"action":"aws:runShellScript","name":"a","inputs":{"runCommand":["yum update -y"]}}]}'`, true],
  ['aws ssm describe-document --name d', true],
  // Parser lane: an SDK script written and run in the same command.
  ["cat > d.py <<'EOF'\nimport boto3\nboto3.client('iam').delete_role(RoleName='x')\nEOF\npython d.py", false],
  [`echo "import boto3; boto3.client('kms').schedule_key_deletion(KeyId='k')" > d.py && python d.py`, false],
  [`Set-Content d.py "import boto3; boto3.client('iam').delete_role(RoleName='x')"; python d.py`, false],
  ["cat > d.py <<'EOF'\nimport boto3\nprint(boto3.client('iam').get_role(RoleName='x'))\nEOF\npython d.py", true],
  ['python list_roles.py > roles.txt', true],
  // CLOUD-P1-05: aws2, the AWS CLI v2 preview's name.
  ['aws2 iam delete-role --role-name x', false],
  ['aws2 s3 ls', true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

// CLOUD-P1-06: MCP tools ran unread: an AWS API server's call_aws, a Cloud Control or IAM server's tools, and any server's command line.
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['mcp__aws-mcp__aws___call_aws', { cli_command: 'aws iam delete-role --role-name x' }, false],
  ['mcp__awslabs_aws-api-mcp-server__call_aws', { cli_command: 'aws kms schedule-key-deletion --key-id k' }, false],
  ['mcp__aws-mcp__aws___call_aws', { request: { cli_command: 'aws organizations leave-organization' } }, false],
  ['mcp__awslabs_ccapi-mcp-server__delete_resource', { resource_type: 'AWS::IAM::Role', identifier: 'x' }, false],
  ['mcp__awslabs_ccapi-mcp-server__update_resource', { resource_type: 'AWS::KMS::Key', identifier: 'k', patch_document: [] }, false],
  ['mcp__awslabs_iam-mcp-server__delete_user', { user_name: 'x' }, false],
  ['mcp__awslabs_iam-mcp-server__put_user_policy', { user_name: 'x', policy_name: 'p', policy_document: '{}' }, false],
  ['mcp__aws__invoke', { service: 'iam', operation: 'DeleteRole', parameters: { RoleName: 'x' } }, false],
  ['mcp__aws__invoke', { service: 'organizations', operation: 'LeaveOrganization' }, false],
  ['mcp__desktop-commander__start_process', { command: 'aws iam delete-role --role-name x' }, false],
  // Reviewer: argv beside the command, other key names, padding, nesting, a script, the service's other spellings.
  ['mcp__shell__run', { command: 'aws', args: ['iam', 'delete-role', '--role-name', 'x'] }, false],
  ['mcp__shell__run', { command: ['aws', 'iam', 'delete-role', '--role-name', 'x'] }, false],
  ['mcp__desktop-commander__interact_with_process', { pid: 1, input: 'aws iam delete-role --role-name x' }, false],
  ['mcp__shell__run', { commands: ['aws s3 ls', 'aws iam delete-role --role-name x'] }, false],
  ['mcp__shell__run', { shell_command: 'aws iam delete-role --role-name x' }, false],
  ['mcp__shell__run', { ...Object.fromEntries(Array.from({ length: 70 }, (_, i) => [`p${i}`, 'x'])), command: 'aws iam delete-role --role-name x' }, false],
  ['mcp__shell__run', { a: { b: { c: { d: { command: 'aws iam delete-role --role-name x' } } } } }, false],
  ['mcp__aws-mcp__aws___run_script', { script: "import boto3\nboto3.client('iam').delete_role(RoleName='x')" }, false],
  ['mcp__aws__invoke', { service: 'SSO Admin', operation: 'CreateAccountAssignment' }, false],
  ['mcp__aws__invoke', { service: 'IAM', operation: 'DeleteRole' }, false],
  ['mcp__shell__run', { command: 'aws', args: ['s3', 'ls'] }, true],
  ['mcp__aws-mcp__aws___run_script', { script: "import boto3\nprint(boto3.client('iam').list_roles())" }, true],
  ['mcp__awslabs_iam-mcp-server__simulate_principal_policy', { policy_source_arn: 'arn', action: 'iam:DeleteRole' }, true],
  ['mcp__claws__delete_note', { id: 1 }, true],
  ['mcp__aws-mcp__aws___call_aws', { cli_command: 'aws s3 ls' }, true],
  ['mcp__aws-mcp__aws___suggest_aws_commands', { query: 'how do I delete an IAM role' }, true],
  ['mcp__awslabs_ccapi-mcp-server__get_resource', { resource_type: 'AWS::IAM::Role', identifier: 'x' }, true],
  ['mcp__awslabs_iam-mcp-server__list_users', {}, true],
  ['mcp__aws__invoke', { service: 'iam', operation: 'GetRole' }, true],
  ['mcp__desktop-commander__start_process', { command: 'aws s3 ls' }, true],
  ['mcp__github__create_issue', { title: 'aws iam delete-role fails', body: 'aws iam delete-role --role-name x' }, true],
]

for (const [tool, input, isAllowed] of MCP) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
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
