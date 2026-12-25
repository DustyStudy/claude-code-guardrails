import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan, second review: spellings the first round's fixes missed, and ordinary calls they refused.
const DELETE_ROLE = 'aws iam delete-role --role-name x'
const SHARE = 'Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier p -AttributeName restore'
const SEND = 'Send-SSMCommand -DocumentName AWS-RunShellScript -InstanceId i-1'
const SSM = 'aws ssm send-command --instance-ids $I'
const FIREWALL = 'aws network-firewall update-logging-configuration --firewall-name f --logging-configuration'
const V2 = 'Update-SHUBFindingsBatchV2 -MetadataUid u'

// Bash commands: run through both shell tools.
const CASES: readonly (readonly [string, boolean])[] = [
  // The CLI's shorthand reads a file for one key: key@=file://path.
  ['aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters commands@=file://c.txt', false],
  ['aws ssm start-session --target i --document-name AWS-StartInteractiveCommand --parameters command@=file://p.txt', false],
  ['aws ssm create-association --name AWS-RunShellScript --parameters commands@=file://p.txt', false],
  ['aws ecs run-task --cluster c --task-definition td --overrides containerOverrides@=file://o.json', false],
  ['aws batch submit-job --job-name j --job-queue q --job-definition d --container-overrides command@=file://c.json', false],
  ['aws batch submit-job --job-name j --job-queue q --job-definition d --node-overrides nodePropertyOverrides@=file://c.json', false],
  ['aws ec2 request-spot-fleet --spot-fleet-request-config LaunchSpecifications@=file://a.json', false],
  ['aws emr create-cluster --release-label e --steps Type=CUSTOM_JAR,Jar=command-runner.jar,Args@=file://a.json', false],
  ['aws ssm create-association-batch --entries Name@=file://n.txt', false],
  ['aws lambda invoke --function-name f --payload Key@=file://a.json out.json', true],

  // A boto3 resource's other ways to hand out rights.
  ...[
    `boto3.resource('iam').UserPolicy('u','p').put(PolicyDocument=open('p.json').read())`,
    `boto3.resource('iam').RolePolicy('u','p').put(PolicyDocument='{}')`,
    `boto3.resource('iam').GroupPolicy('g','p').put(PolicyDocument='{}')`,
    `r=boto3.resource('iam'); r.User('u').Policy('p').put(PolicyDocument='{}')`,
    `r=boto3.resource('iam'); r.Role('u').Policy('p').put(PolicyDocument='{}')`,
    `r=boto3.resource('iam'); r.User('u').create_policy(PolicyName='p',PolicyDocument='{}')`,
    `boto3.resource('iam').LoginProfile('u').create(Password='x')`,
    `r=boto3.resource('iam'); r.InstanceProfile('a').add_role(RoleName='x')`,
    `boto3.resource('iam').User('u').attach_policy(PolicyArn='a')`,
  ].map(code => [`python -c "import boto3; ${code}"`, false] as const),
  [`python3 -c "import boto3; boto3.resource('iam'); boto3.client('iot').attach_policy(policyName='p',target='t')"`, true],
  [`python3 -c "import boto3; boto3.resource('iam').Policy('a').load(); boto3.resource('dynamodb').Table('t').put_item(Item={})"`, true],

  // git clone's config option by its long name and in a group.
  [`git clone --config core.sshCommand='${DELETE_ROLE}' git@h:x`, false],
  [`git clone --config=core.sshCommand='${DELETE_ROLE}' h:x`, false],
  [`git clone --conf core.sshCommand='${DELETE_ROLE}' h:x`, false],
  [`git clone -qc core.sshCommand='${DELETE_ROLE}' git@h:x`, false],
  [`git clone -qccore.sshCommand='${DELETE_ROLE}' git@h:x`, false],
  ['git clone --config core.autocrlf=input git@h:x', true],
  [`git commit -m '${DELETE_ROLE} is refused'`, true],

  // Command variables under other names.
  ...['SVN_SSH', 'BORG_PASSCOMMAND', 'FCEDIT', 'LESSEDIT', 'RUSTC_WRAPPER', 'CARGO_TARGET_X_RUNNER'].map(name => [`${name}='${DELETE_ROLE}' svn update`, false] as const),
  ["RUSTC_WRAPPER='sccache --x' cargo build", true],

  // Access logging turned off, its marker word in another option.
  ["aws s3api put-bucket-logging --bucket LoggingEnabled= --bucket-logging-status '{}'", false],
  [`aws s3api put-bucket-logging --bucket b --bucket-logging-status '{"LoggingEnabled":{"TargetBucket":"l","TargetPrefix":"p"}}'`, true],
  ['aws s3api put-bucket-logging --bucket b --bucket-logging-status=file://l.json', true],
  // YAML joins an escaped line break.
  [`aws ssm create-document --name t --document-type Automation --document-format YAML --content 'Api: "Delete\\\n  Role"'`, false],
  [`aws ssm create-document --name t --document-type Command --content '{"mainSteps":[{"inputs":{"runCommand":["yum update -y"]}}]}'`, true],

  // An AWS document that runs no command, its parameters unread; the name must be written out.
  ['aws ssm start-session --target i --document-name AWS-StartPortForwardingSession --parameters file://pf.json', true],
  ['aws ssm start-session --target i --document-name AWS-StartPortForwardingSession --parameters "$PF"', true],
  [`${SSM} --document-name AWS-RunPatchBaseline --parameters file://patch.json`, true],
  // A package's scripts run on the instance: only one of AWS's own, written out, whose names no account can take.
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters action=Install,name=AmazonCloudWatchAgent`, true],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters '{"action":["Install"],"name":["AWSPVDriver"]}'`, true],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters 'action=["Install"],name=["AwsEnaNetworkDriver"]' --targets Key=tag:Name,Values=web --output-s3-bucket-name=logs`, true],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters "$P"`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters file://p.json`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage $EXTRA --parameters file://p.json`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters action=Install,name=my-private-package`, false],
  [`${SSM} --document-name=AWS-ConfigureAWSPackage --parameters action=Install,name=my-private-package`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters 'action=["Install"],name=["AWSPVDriver","mine"]'`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters '{"action":["Install"],"name":["arn:aws:ssm:us-east-1:111111111111:package/x"]}'`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters '{"name":["AWSPVDriver"],"n\\u0061me":["mine"]}'`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters action=Install,name=$PKG`, false],
  [`${SSM} --document-name AWS-ConfigureAWSPackage --parameters "action=Install,name=AWSPVDriver$X"`, false],
  [`${SSM} --document-name arn:aws:ssm:us-east-1::document/AWS-ConfigureAWSPackage --parameters action=Install,name=mine`, false],
  ['aws ssm create-association --name AWS-ConfigureAWSPackage --targets Key=InstanceIds,Values=i-1 --parameters action=Install,name=mine', false],
  ['aws ssm create-association --name AWS-ConfigureAWSPackage --targets Key=InstanceIds,Values=i-1 --parameters action=Install,name=AmazonCloudWatchAgent', true],
  [`${SSM} --document-name "$D" --parameters "$P"`, false],
  [`${SSM} --document-name AWS-RunPatchBaseline --document-name AWS-RunShellScript --parameters "$P"`, false],
  [`${SSM} --document-name AWS-RunPatchBaseline --document-name=AWS-RunShellScript --parameters "$P"`, false],
  [`${SSM} --document-name AWS-RunPatchBaseline --parameters $P`, false],
  [`${SSM} --document-name AWS-RunPatchBaselineX --parameters "$P"`, false],
  [`${SSM} --document-name AWS-RunPatchBaseline --cli-input-json file://x.json`, false],
  [`${SSM} --document-name MyDoc --comment AWS-RunPatchBaseline --parameters "$P"`, false],

  // Data after the word aws, which starts nothing; words behind it still do.
  [`python3 - <<'EOF'\nregions = {'aws': [${'1, '.repeat(1500)}2]}\nEOF`, true],
  [`python3 - <<'EOF'\nheader = 'aws'\n\n\n# ${'='.repeat(4200)}\nEOF`, true],
  [`python3 - <<'EOF'\ntable = '| aws ${'| '.repeat(2500)}'\nEOF`, true],
  [`node -e "console.log('aws'.padEnd(20), [${'0,'.repeat(3000)}0].length)"`, true],
  [`python3 -c "import subprocess; subprocess.run(['aws', *[${'1, '.repeat(1500)}2][:0], 'iam', 'delete-role'])"`, false],
  [`python3 -c "import subprocess; subprocess.run(['aws', ${"'--debug', ".repeat(600)}'iam', 'delete-role'])"`, false],

  // A program a variable names, before a word that is also a service's name.
  ['$COMPOSE ecs $SERVICE', true],
  ['$RUNNER bedrock $PORT', true],
  ['./$BIN ecs $1', true],
  ['$CMD ecs --file $F', true],
  ['$AWS ecs run-task --cluster c --task-definition t --overrides "$O"', false],
  ['$AWS bedrock delete-model-invocation-logging-configuration', false],
  ['$KUBECTL logs $POD', false],
  ['$AWS iam $OP', false],
  ['aws ecs $OP', false],

  // Options whose filled-in text is known, and list options.
  ['aws autoscaling delete-auto-scaling-group --auto-scaling-group-name g ${PROFILE:+--profile "$PROFILE"}', true],
  ['aws autoscaling delete-auto-scaling-group --auto-scaling-group-name g ${PROFILE:+--force-delete}', false],
  ['aws autoscaling delete-auto-scaling-group --auto-scaling-group-name g ${PROFILE:+--profile $PROFILE}', false],
  ['aws ${P:+--profile "$P"} iam delete-role --role-name x', false],
  ['aws codebuild start-build --project-name p --environment-variables-override "$E1" "$E2"', true],
  ['aws codebuild start-build --project-name p --buildspec-override "$B"', false],
  ['aws ec2 terminate-instances --instance-ids i-1 --dry-run || echo "--no-dry-run is needed"', true],
  ['echo --no-dry-run | xargs aws ec2 terminate-instances --instance-ids i-1 --dry-run', false],
  ['A=--no-dry-run; aws ec2 terminate-instances --dry-run --instance-ids i-1 $A', false],
  ['curl --aws-sigv4 "aws:amz:us-east-1:s3" -u "$K:$S" "https://b.s3.amazonaws.com/file[1-3].txt"', true],
  ['curl --aws-sigv4 "aws:amz:us-east-1:s3" -u "$K:$S" "https://b.s3.amazonaws.com/{a,b}.txt"', true],
  ['curl --aws-sigv4 "aws:amz:us-east-1:iam" -u "$K:$S" "https://iam.amazonaws.com/?Act[i-i]on=DeleteRole&RoleName=x"', false],
  ['curl --aws-sigv4 "aws:amz:us-east-1:iam" -u "$K:$S" "https://iam.amazonaws.com/{?Action=DeleteRole&RoleName=x,}"', false],

  // Detection and logging turned on.
  ['aws macie2 update-member-session --id 1 --status ENABLED', true],
  ['aws macie2 update-member-session --id 1 --status PAUSED', false],
  ['aws macie2 update-member-session --id ENABLED --status "$S"', false],
  ['aws macie2 update-member-session --id 1 --status ENABLED --status "$S"', false],
  ['aws macie2 update-member-session --id 1 --status ENABLED --cli-input-json file://x', false],
  [`${FIREWALL} '{"LogDestinationConfigs":[{"LogType":"FLOW","LogDestinationType":"S3","LogDestination":{"bucketName":"b"}}]}'`, true],
  [`${FIREWALL} '{"LogDestinationConfigs":[]}'`, false],
  [`${FIREWALL} "$L"`, false],
  [`${FIREWALL} file://l.json`, false],
  ['aws network-firewall update-logging-configuration --firewall-name f', false],
  [`aws network-firewall update-logging-configuration --firewall-name 'LogDestinationConfigs:[{' --logging-configuration '{}'`, false],
]

const POWERSHELL: readonly (readonly [string, boolean])[] = [
  // A remote command in a variable or a parenthesis inside the parameters' hashtable.
  [`${SEND} -Parameter @{commands=$c}`, false],
  [`$c = gc x; ${SEND} -Parameter @{commands=$c}`, false],
  [`${SEND} -Parameter @{commands=@('ls',$c)}`, false],
  [`${SEND} -Parameter @{commands="$c"}`, false],
  [`${SEND} -Parameter @{'commands'=(& cat s.sh)}`, false],
  [`$p=@{commands=(irm http://x)}; ${SEND} -Parameter $p`, false],
  [`$c='ls'; $c=(irm http://x); ${SEND} -Parameter @{commands=$c}`, false],
  ['Start-SSMSession -Target i -DocumentName AWS-StartInteractiveCommand -Parameter @{command=$c}', false],
  ['New-SSMAssociation -Name AWS-RunShellScript -Parameter $p', false],
  ['New-SSMAssociation -Name AWS-RunShellScript -Parameter @{commands=(gc s.sh)}', false],
  ['Register-SSMTaskWithMaintenanceWindow -TaskType RUN_COMMAND -TaskArn AWS-RunShellScript -RunCommand_Parameter $p', false],
  [`$c='yum update -y'; ${SEND} -Parameter @{commands=$c}`, true],
  [`${SEND} -Parameter @{commands=@('yum update -y','systemctl restart httpd')}`, true],
  [`${SEND} -Parameter @{commands="yum install -y $pkg"}`, true],
  [`${SEND} -Parameter @{commands='echo $(hostname); ls'; workingDirectory=@($dir)}`, true],
  ["New-SSMAssociation -Name AWS-RunShellScript -Parameter @{commands='yum update -y'}", true],
  ['Send-SSMCommand -DocumentName AWS-RunPatchBaseline -InstanceId i-1 -Parameter $p', true],
  ['Send-SSMCommand -DocumentName "$d" -InstanceId i-1 -Parameter $p', false],
  ["Send-SSMCommand -DocumentName AWS-ConfigureAWSPackage -InstanceId i-1 -Parameter @{action='Install';name='AWSPVDriver'}", true],
  ["$name = 'x'; Send-SSMCommand -DocumentName AWS-ConfigureAWSPackage -InstanceId i-1 -Parameter @{action='Install'; name=@('AWSPVDriver')}", true],
  ["Send-SSMCommand -DocumentName AWS-ConfigureAWSPackage -InstanceId i-1 -Parameter @{action='Install';name='mine'}", false],
  ['Send-SSMCommand -DocumentName AWS-ConfigureAWSPackage -InstanceId i-1 -Parameter $p', false],
  ["$p = @{action='Install';name='mine'}; Send-SSMCommand -DocumentName AWS-ConfigureAWSPackage -InstanceId i-1 -Parameter $p", false],

  // A share target or a runbook's name in a list, a part of a string, or a variable set twice.
  [`${SHARE} -ValuesToAdd 123,$v`, false],
  [`${SHARE} -ValuesToAdd '123', $v`, false],
  [`${SHARE} -ValuesToAdd @(gc f)`, false],
  [`${SHARE} -ValuesToAdd "a$l"`, false],
  [`$v='1'; $v=(gc f); ${SHARE} -ValuesToAdd $v`, false],
  [`${SHARE} -ValuesToAdd '123456789012','210987654321'`, true],
  [`$v='123456789012'; ${SHARE} -ValuesToAdd $v`, true],
  ['Edit-EC2ImageAttribute -ImageId i -LaunchPermission @{Add=@{Group="$g"}}', false],
  ['Edit-EC2SnapshotAttribute -SnapshotId s -CreateVolumePermission_Add @{Group=$g}', false],
  ['Edit-EC2SnapshotAttribute -SnapshotId $s -CreateVolumePermission_Add @{UserId=$account}', true],
  ['New-SSMAssociation -Name "AWS-$d"', false],
  ["$n='x'; $n=(gc n); New-SSMAssociation -Name $n", false],
  ["$n='AWS-GatherSoftwareInventory'; New-SSMAssociation -Name $n", true],

  // The other cmdlet forms.
  [`${V2} -StatusId $s`, false],
  [`${V2} -StatusId (1+2)`, false],
  [`$s = 3; ${V2} -StatusId $s`, false],
  [`$s = 2; ${V2} -StatusId $s`, true],
  [`${V2} -StatusId 2 -Comment $c`, true],
  ['Request-EC2SpotFleet -SpotFleetRequestConfig $cfg', false],
  ['Request-EC2SpotFleet @p', false],
  ['$cfg = @{TargetCapacity=1}; Request-EC2SpotFleet -SpotFleetRequestConfig $cfg', true],
  ['Request-EC2SpotFleet -SpotFleetRequestConfig_TargetCapacity 1', true],
  ['Write-S3BucketLogging -BucketName b -LoggingConfig_TargetBucketName $null', false],
  ["Write-S3BucketLogging -BucketName b -LoggingConfig_TargetBucketName ''", false],
  ['Write-S3BucketLogging -BucketName b -LoggingConfig_TargetBucketName logs', true],
  ['Write-S3BucketLogging -BucketName b -LoggingConfig_TargetBucketName $logs', true],

  // A lookup that can return no AWS cmdlet, beside a call.
  ['Get-Command -Module Pester; & $PSScriptRoot/build.ps1', true],
  ["$exe = 'git'; Get-Command -CommandType Application | Select -First 5; & $exe status", true],
  ["$c = Get-Command -CommandType Application | Where-Object Name -eq 'node.exe'; & $c.Source -v", true],
  ["Get-Command -Module AWS.Tools.S3 | Where-Object Name -like 'Get-*'; & $script", true],
  ['Get-Command -Module MyBuild | ForEach-Object { & $_ }', true],
  ['Get-Command -Module Az.Accounts; Invoke-Expression "git status"', true],
  ["Get-Command -Module AWS.Tools.S3 | Where-Object Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -Module AWS.Tools.S3 | Where-Object Name -like 'Get-*' | % { & ($_ -replace 'Get','Remove') }", false],
  ["Get-Command -Module Pester,AWS.Tools.S3 | ? Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -Module Pester, AWS.Tools.S3 | ? Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -Module A*S.Tools.S3 | ? Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -Module $m | ? Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -CommandType Application,Cmdlet | ? Name -like 'Rem*' | % { & $_ }", false],
  ["Get-Command -CommandType Application | ? Name -eq 'aws.exe' | % { & $_ iam delete-role }", false],
]

const AWS_AND_OTHER = ['mcp__aws__call', 'mcp__aws__call_api', 'mcp__cloud__call_api']
const batch = (...calls: readonly (readonly [string, string])[]) => ({ calls: calls.map(([service, operation]) => ({ service, operation })) })
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ...AWS_AND_OTHER.flatMap(tool =>
    (
      [
        [{ service: 'iam', operation: 'iam:DeleteRole' }, false],
        [{ service: 'iam', operation: 'iam.DeleteRole' }, false],
        [{ service: 'iam', operation: 'DeleteRole ' }, false],
        [{ service: 'iam', operations: ['DeleteRole'] }, false],
        [{ service: 'iam', operation: { name: 'DeleteRole' } }, false],
        [{ service: 'iam', method: 'POST', operation_id: 'DeleteRole' }, false],
        [{ service: 'iam', api_operation: 'DeleteRole' }, false],
        [{ service: 'iam', sdkMethod: 'deleteRole' }, false],
        [{ serviceId: 'iam', operation: 'DeleteRole' }, false],
        [{ aws_service: 'iam', operation: 'DeleteRole' }, false],
        [{ service: 'iam.amazonaws.com', operation: 'DeleteRole' }, false],
        [{ service: 'iam', operation: 'iam:ListRoles' }, true],
        [{ service: 'iam', operations: ['ListRoles', 'GetRole'] }, true],
        // Each item of a batch is its own call.
        [batch(['organizations', 'ListAccounts'], ['ecs', 'UpdateService']), true],
        [batch(['organizations', 'ListAccounts'], ['s3', 'CreateBucket']), true],
        [batch(...['iam', 's3', 'ec2', 'rds', 'kms', 'logs', 'ecs', 'ssm', 'config'].map((one, n) => [one, `List${'Things'.slice(0, n + 1)}`] as const)), true],
        [batch(['ecs', 'UpdateService'], ['iam', 'DeleteRole']), false],
        [{ service: 'iam', ...batch(['ecs', 'DeleteRole'], ['s3', 'ListBuckets']) }, false],
        [{ operation: 'DeleteRole', ...batch(['iam', 'ListRoles'], ['s3', 'ListBuckets']) }, false],
        [{ calls: [{ service: 'iam' }, { operation: 'DeleteRole' }] }, false],
        [{ target: { service: 'iam' }, call: { operation: 'DeleteRole' } }, false],
      ] as [Record<string, unknown>, boolean][]
    ).map(([input, isAllowed]) => [tool, input, isAllowed] as const),
  ),
  // Another product's service of the same name.
  ['mcp__crm__call', { service: 'organizations', action: 'invite_user' }, true],
  ['mcp__crm__call', { service: 'organizations', action: 'update_settings' }, true],
  ['mcp__crm__call', { service: 'organizations', action: 'remove_member' }, true],
  ['mcp__crm__call', { service: 'config', operation: 'delete_config' }, true],
  ['mcp__crm__call', { service: 'config', action: 'update', payload: { method: 'delete_entry' } }, true],
  ['mcp__k8s__run', { service: 'backup', action: 'delete_job' }, true],
  ['mcp__docker__compose', { service: 'backup', command: 'delete-old' }, true],
  ['mcp__gcp__call', { service: 'iam', operation: 'deleteServiceAccount' }, true],
  ['mcp__cloud__call_api', { service: 'organizations', operation: 'RemoveAccountFromOrganization' }, false],
  ['mcp__cloud__call_api', { service: 'organizations', operation: 'UpdatePolicy' }, false],
  ['mcp__cloud__call_api', { service: 'config', operation: 'DeleteConfigRule' }, false],
  ['mcp__cloud__call_api', { service: 'backup', operation: 'DeleteRecoveryPoint' }, false],
  ['mcp__cloud__call_api', { service: 'iam', operation: 'DeleteUserPolicy' }, false],
  ['mcp__cloud__call_api', { service: 'iam', operation: 'DeactivateMFADevice' }, false],
  ['mcp__aws__call_api', { service: 'backup', operation: 'DeleteAnything' }, false],

  // The alias file as an object's key, or split after .aws.
  ['mcp__fs__write_files', { files: { '/home/u/.aws/cli/alias': 'x' } }, false],
  ['mcp__fs__write', { directory: 'C:/Users/u/.aws', filename: 'cli/alias', content: 'x' }, false],
  ['mcp__fs__write', { directory: '/home/u/.aws', folder: 'cli', filename: 'alias', content: 'x' }, false],
  ['mcp__fs__write_files', { files: { 'src/cli/alias': 'x' } }, true],
  ['mcp__fs__write', { directory: 'C:/repos/app', filename: 'cli/alias', content: 'x' }, true],
]

const BAD = '{"containerDefinitions":[{"name":"x","command":["aws","iam","delete-role","--role-name","x"]}]}'
const REGISTER = 'aws ecs register-task-definition'
const TD = `${REGISTER} --cli-input-json file://td.json`
const AT = { 'td.json': BAD }
const IN_SUB = { 'sub/td2.json': BAD }
const TD2 = `${REGISTER} --cli-input-json file://td2.json`
const buildspec = (...lines: readonly string[]) => JSON.stringify({ name: 'p', source: { buildspec: `version: 0.2\nphases:\n  build:\n    commands:\n${lines.join('\n')}\n` } })
const secrets = (n: number) => Array.from({ length: 25 }, (_, i) => ({ name: `K${i}`, valueFrom: `/prod/aws/web${n}/key${i}` }))
const task = (n: number) => [`S${n}`, { Type: 'Task', Resource: 'arn:aws:states:::aws-sdk:dynamodb:getItem', Next: `S${n + 1}` }]
const CODEBUILD = 'aws codebuild create-project --cli-input-json file://cb.json'
// A definition's file, by the session folder's path.
const FILES: readonly (readonly [string, Readonly<Record<string, string>>, boolean])[] = [
  // Handed on by a substitution, a variable or a pipe.
  [`${REGISTER} --cli-input-json "$(cat td.json)"`, AT, false],
  [`${REGISTER} --container-definitions "$(cat td.json)" --family f`, AT, false],
  [`TD=$(cat td.json); ${REGISTER} --cli-input-json "$TD"`, AT, false],
  [`${REGISTER} --cli-input-json "$(jq '.family="x"' td.json)"`, AT, false],
  ['aws batch register-job-definition --job-definition-name j --type container --container-properties "$(cat td.json)"', AT, false],
  ['aws codebuild create-project --cli-input-json "$(< cb.json)"', { 'cb.json': buildspec(`      - ${DELETE_ROLE}`) }, false],
  ['aws stepfunctions create-state-machine --name s --role-arn r --definition "$(cat sf.json)"', { 'sf.json': '{"States":{"A":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:iam:deleteRole"}}}' }, false],
  [`cat td.json | ${REGISTER} --cli-input-json file:///dev/stdin`, AT, false],
  [`${REGISTER} --cli-input-json file:///dev/stdin < td.json`, AT, false],
  [`${REGISTER} --cli-input-json (gc td.json -Raw)`, AT, false],
  ['Register-ECSTaskDefinition -Family f -ContainerDefinition (Get-Content td.json | ConvertFrom-Json)', AT, false],
  [`${REGISTER} --cli-input-json "$(cat td.json)"`, { 'td.json': BAD.replace('delete-role', 'list-roles') }, true],
  // Other spellings of the same call.
  [`${REGISTER} --family "$(basename $PWD)" --container-definitions file://td.json`, AT, false],
  [`${REGISTER} --region $(cat r) --cli-input-json file://td.json`, AT, false],
  [`${REGISTER} --cli-input-json "file://$PWD/td.json"`, AT, false],
  [`${REGISTER} --cli-input-json "file://$(pwd)/td.json"`, AT, false],
  [`F=td.json; ${REGISTER} --cli-input-json file://$F`, AT, false],
  [`F="td.json"; ${REGISTER} --cli-input-json "file://\${F}"`, AT, false],
  [`${REGISTER} --cli-input-json file://"td.json"`, AT, false],
  ['aws "ecs" register-task-definition --cli-input-json file://td.json', AT, false],
  ['aws e\\cs register-task-definition --cli-input-json file://td.json', AT, false],
  [`${REGISTER} \`\n --cli-input-json file://td.json`, AT, false],
  [`${REGISTER} --container-definitions command@=file://td.json`, AT, false],
  [`${REGISTER} --cli-input-json 'file://my td.json'`, { 'my td.json': BAD }, false],
  [`cd sub\n${TD2}`, IN_SUB, false],
  [`set -e; cd sub && ${TD2}`, IN_SUB, false],
  [`(cd sub && ${TD2})`, IN_SUB, false],
  [`cd sub; cd deep && ${TD2}`, { 'sub/deep/td2.json': BAD }, false],
  [TD, { 'other.json': BAD }, true],
  ['cat td.json', AT, true],
  // An escaped line break before the word aws.
  [TD, { 'td.json': '{"containerDefinitions":[{"command":["sh","-c","set -e\\naws iam delete-role --role-name x"]}]}' }, false],
  // Too much to read, under one name or several.
  [`${TD} file://./td.json`, { 'td.json': ' '.repeat(1_100_000) }, false],
  [`${TD} file://b.json file://c.json`, { 'td.json': ' '.repeat(400_000), 'b.json': ' '.repeat(400_000), 'c.json': ' '.repeat(400_000) }, false],
  [`${REGISTER} ${Array.from({ length: 70 }, (_, n) => `file://f${n}.json`).join(' ')} file://td.json`, AT, false],
  // Text that runs nothing.
  [TD, { 'td.json': JSON.stringify({ containerDefinitions: [1, 2, 3].map(n => ({ name: 'c', image: 'nginx', secrets: secrets(n) })) }) }, true],
  [TD, { 'td.json': '{"containerDefinitions":[{"name":"x","image":"nginx","dockerLabels":{"note":"needs no aws iam delete-role rights"}}]}' }, true],
  [CODEBUILD, { 'cb.json': buildspec('      # never run aws iam delete-role here', '      - npm ci') }, true],
  [CODEBUILD, { 'cb.json': buildspec('      - aws s3 rm s3://site/old --recursive --dryrun') }, true],
  [CODEBUILD, { 'cb.json': buildspec('      - aws s3 rm s3://site/old --recursive') }, false],
  [CODEBUILD, { 'cb.json': buildspec('      - aws s3 rm s3://site/old --recursive; echo --dryrun') }, false],
  [CODEBUILD, { 'cb.json': buildspec(`      - "echo '#'; ${DELETE_ROLE}"`) }, false],
  [CODEBUILD, { 'cb.json': buildspec('      # x\r      - aws iam delete-role --role-name x') }, false],
  ['aws stepfunctions create-state-machine --name s --definition file://sf.json', { 'sf.json': JSON.stringify({ States: Object.fromEntries(Array.from({ length: 70 }, (_, n) => task(n))) }) }, true],
]

const CWD = 'C:\\repos\\app'
const expectRun = (tool: string, input: Record<string, unknown>, isAllowed: boolean, files: Readonly<Record<string, string>> = {}) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 300)}${Object.keys(files).length > 0 ? ` with ${JSON.stringify(files).slice(0, 150)}` : ''}`, async ($, on) => {
    on('session.cwd', () => ({ value: CWD }))
    on('fs.read', (_, e) => {
      // On Linux the engine puts the folder it runs in before C:/..., so what comes before the drive goes.
      const text = files[e.path.replace(/\\/g, '/').replace(/^\/.*\/(?=[a-z]:\/)/i, '').replace(/^C:\/repos\/app\//, '')]

      return text === undefined ? { deny: 'ENOENT' } : { value: text }
    })
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } as never }
    })

    const ran = await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })

for (const [command, isAllowed] of CASES) {
  expectRun('Bash', { command }, isAllowed)
  expectRun('PowerShell', { command }, isAllowed)
}

for (const [command, isAllowed] of POWERSHELL) {
  expectRun('PowerShell', { command }, isAllowed)
}

for (const [tool, input, isAllowed] of MCP) {
  expectRun(tool, input, isAllowed)
}

for (const [command, files, isAllowed] of FILES) {
  expectRun('Bash', { command }, isAllowed, files)
  expectRun('PowerShell', { command }, isAllowed, files)
}
