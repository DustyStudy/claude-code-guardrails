import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan, second batch: each confirmed hole, with the closest ordinary commands that must still run.
const py = (code: string) => `python -c "${code}"`
const SPOT = 'aws ec2 request-spot-fleet --spot-fleet-request-config'
const BATCH = 'aws batch submit-job --job-name j --job-queue q --job-definition d'
const EMR = 'aws emr create-cluster --release-label emr-7.0.0 --use-default-roles --instance-type m5.xlarge --instance-count 1'
const RESTORE = 'aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod --attribute-name restore'
const RETAIN = 'aws rds modify-db-instance --db-instance-identifier prod --backup-retention-period'

const CASES: readonly (readonly [string, boolean])[] = [
  // Calls that turn off a log or a detection service.
  ['aws wafv2 delete-logging-configuration --resource-arn arn:x', false],
  ['aws network-firewall update-logging-configuration --firewall-name f --logging-configuration LogDestinationConfigs=[]', false],
  ['aws redshift disable-logging --cluster-identifier prod', false],
  ['aws route53 delete-query-logging-config --id 1', false],
  ['aws route53resolver delete-resolver-query-log-config --resolver-query-log-config-id r', false],
  ['aws route53resolver disassociate-resolver-query-log-config --resolver-query-log-config-id r --resource-id vpc-1', false],
  ['aws bedrock delete-model-invocation-logging-configuration', false],
  ['aws rds stop-activity-stream --resource-arn arn:x', false],
  ['aws securitylake delete-aws-log-source --sources regions=us-east-1', false],
  ['aws securitylake delete-data-lake --regions us-east-1', false],
  ['aws macie2 update-member-session --id 123456789012 --status PAUSED', false],
  [`aws s3api put-bucket-logging --bucket b --bucket-logging-status '{}'`, false],
  ['aws s3api put-bucket-logging --bucket b --bucket-logging-status {}', false],
  ['aws s3api put-bucket-logging --bucket b --bucket-logging-status $S', false],
  [`aws s3api put-bucket-logging --bucket b --bucket-logging-status '{"LoggingEnabled":{"TargetBucket":"logs","TargetPrefix":"b/"}}'`, true],
  ['aws s3api put-bucket-logging --bucket b --bucket-logging-status LoggingEnabled={TargetBucket=logs,TargetPrefix=b/}', true],
  ['aws s3api put-bucket-logging --bucket b --bucket-logging-status file://logging.json', true],
  [py(`import boto3; boto3.client('s3').put_bucket_logging(Bucket='b', BucketLoggingStatus={})`), false],
  [py(`import boto3; boto3.client('s3').put_bucket_logging(Bucket='b', BucketLoggingStatus={'LoggingEnabled': {'TargetBucket': 'l', 'TargetPrefix': ''}})`), true],
  ['aws wafv2 put-logging-configuration --logging-configuration ResourceArn=a,LogDestinationConfigs=b', true],
  ['aws wafv2 get-logging-configuration --resource-arn arn:x', true],
  ['aws network-firewall describe-logging-configuration --firewall-name f', true],
  ['aws redshift enable-logging --cluster-identifier prod --bucket-name logs', true],
  ['aws redshift describe-logging-status --cluster-identifier prod', true],
  ['aws route53 create-query-logging-config --hosted-zone-id z --cloud-watch-logs-log-group-arn arn:x', true],
  ['aws route53resolver associate-resolver-query-log-config --resolver-query-log-config-id r --resource-id vpc-1', true],
  ['aws route53resolver delete-resolver-rule --resolver-rule-id r', true],
  ['aws bedrock list-foundation-models', true],
  ['aws bedrock get-model-invocation-logging-configuration', true],
  ['aws rds start-activity-stream --resource-arn arn:x --mode async --kms-key-id k', true],
  ['aws securitylake list-data-lakes', true],
  ['aws macie2 list-members', true],
  // The bulk form of a denied delete.
  ['aws redshift batch-delete-cluster-snapshots --identifiers SnapshotIdentifier=s1 SnapshotIdentifier=s2', false],
  ['aws redshift batch-modify-cluster-snapshots --snapshot-identifier-list s1 --manual-snapshot-retention-period 30', true],
  // A variable that can carry the option that destroys.
  ['R=$(echo --recursive); aws s3 rm s3://prod-bucket/ $R', false],
  ['R=$(echo --recursive); aws s3 rm $R s3://prod-bucket/', false],
  ['R=$(echo --recursive); aws s3 rm s3://prod-bucket/ --quiet $R', false],
  ['R=$(echo --recursive); aws s3 rm s3://prod-bucket/ --region us-east-1 "$R"', false],
  ['aws s3 rm s3://prod-bucket/ --region=us-east-1 ${R}', false],
  ['F=$(cat f); aws secretsmanager delete-secret --secret-id prod $F', false],
  ['F=$(cat f); aws secretsmanager delete-secret $F --secret-id prod', false],
  ['aws autoscaling delete-auto-scaling-group --auto-scaling-group-name g $F', false],
  ['aws ec2 deregister-image --image-id ami-1 $F', false],
  ['aws ec2 delete-fleets --fleet-ids f-1 --no-terminate-instances $F', false],
  ['aws s3 rm s3://prod-bucket/ --qui $R', false],
  ['aws s3 rm s3://prod-bucket/ --$R', false],
  ['aws ec2 modify-instance-attribute --instance-id i-1 $R', false],
  ['aws codebuild start-build --project-name p $R', false],
  ['aws s3 rm $URL', true],
  ['aws s3 rm $A/$B', true],
  ['aws codebuild start-build --project-name p --environment-variables-override name=A,value=$A name=B,value=$B', true],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --groups $SG1 $SG2', true],
  ['aws s3 rm "$URL" --quiet', true],
  ['aws s3 rm --quiet $URL', true],
  ['aws s3 rm s3://$BUCKET/key.txt', true],
  ['aws s3 rm "s3://${BUCKET}/$KEY" --region $REGION --profile "$PROFILE"', true],
  ['aws s3 rm s3://b/key.txt > $LOG 2>&1', true],
  ['aws s3 rm s3://b/key.txt >> "$LOG"', true],
  ['aws s3 rm s3://b/key.txt || echo $?', true],
  ['for k in a b; do aws s3 rm "s3://b/$k"; done', true],
  ['aws secretsmanager delete-secret --secret-id $ID --recovery-window-in-days $DAYS', true],
  ['aws secretsmanager delete-secret --secret-id "$ID" --region "$REGION" --recovery-window-in-days 7', true],
  ['aws ec2 deregister-image --image-id $AMI', true],
  ['aws ec2 delete-fleets --fleet-ids $A $B --no-terminate-instances', true],
  ['aws ec2 cancel-spot-fleet-requests --spot-fleet-request-ids "$A" "$B" --no-terminate-instances', true],
  ['aws autoscaling delete-auto-scaling-group --auto-scaling-group-name "$ASG"', true],
  ['aws codebuild start-build --project-name $PROJECT --source-version $SHA', true],
  [`aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters 'commands=["aws s3 rm s3://b/x; echo $DONE"]'`, true],
  // An option by a shorter prefix, its value filled in by the shell.
  ['ACL=$(printf public-read); aws s3 sync ./data s3://b/ --ac $ACL', false],
  ['aws s3 cp a s3://b/ --a $ACL', false],
  ['aws s3 cp a s3://b/ --g $GRANT', false],
  ['aws s3 cp a s3://b/ --gr=$GRANT', false],
  ['aws s3api put-object --bucket b --key k --ac $ACL', false],
  ['aws s3 cp a s3://b/ --content-type $TYPE --metadata $META', true],
  ['aws s3 cp $SRC s3://b/ --profile $P', true],
  ['aws s3api put-object --bucket $B --key $K --body $F', true],
  [`V=$(printf all); ${RESTORE} --values-to-a $V`, false],
  [`${RESTORE} --v $V`, false],
  ['aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --attribute createVolumePermission --operation-type add --group-n $G', false],
  ['aws ec2 modify-snapshot-attribute --snapshot-id snap-1 --cr $G', false],
  ['aws ec2 modify-image-attribute --image-id ami-1 --launch-perm $P', false],
  ['aws ec2 modify-image-attribute --image-id ami-1 --op $P --user-ids 1', false],
  [`${RESTORE} --values-to-remove $V`, true],
  ['aws rds modify-db-snapshot-attribute --db-snapshot-identifier $SNAP --attribute-name restore --values-to-add 123456789012 --output $OUT', true],
  ['aws ec2 modify-snapshot-attribute --snapshot-id $SNAP --attribute createVolumePermission --operation-type add --user-ids $ACCOUNT', true],
  // JSON input by a shorter prefix.
  [`aws secretsmanager delete-secret --cli-inp '{"SecretId":"prod/db","ForceDeleteWithoutRecovery":true}'`, false],
  [`aws secretsmanager delete-secret --cli-i '{"SecretId":"prod/db","ForceDeleteWithoutRecovery":true}'`, false],
  [`aws rds modify-db-instance --cli-in '{"DBInstanceIdentifier":"d","BackupRetentionPeriod":0}'`, false],
  ['aws ssm start-automation-execution --cli-inpu file://in.json', false],
  ['aws ec2 modify-snapshot-attribute --cli-i file://in.json', false],
  ['aws secretsmanager delete-secret --secret-id s --cli-read-timeout 5 --cli-connect-timeout 5', true],
  // A Batch job's command in the other overrides.
  [`${BATCH} --node-overrides file://n.json`, false],
  [`${BATCH} --node-o $N`, false],
  [`${BATCH} --ecs-properties-override file://n.json`, false],
  [`${BATCH} --eks-properties-override=file://n.json`, false],
  [`${BATCH} --node-overrides '{"numNodes":2}' --endpoint-url $URL`, true],
  [`${BATCH} --array-properties size=10 --parameters file=$F`, true],
  // A spot fleet's user-data and role.
  [`${SPOT} file://f.json`, false],
  [`${SPOT} $CONFIG`, false],
  [`${SPOT} '{"IamFleetRole":"r","LaunchSpecifications":[{"ImageId":"a","UserData":"QUJD"}]}'`, false],
  [`${SPOT} '{"IamFleetRole":"r","TargetCapacity":1,"LaunchSpecifications":[{"ImageId":"a","InstanceType":"t3.micro"}]}'`, true],
  ['aws ec2 describe-spot-fleet-requests', true],
  [py(`import boto3; boto3.client('ec2').request_spot_fleet(SpotFleetRequestConfig={'LaunchSpecifications': [{'UserData': d}]})`), false],
  // The attribute's name joined to its option, or filled in.
  ['aws ec2 modify-instance-attribute --instance-id i-1 --attribute=userData --value file://boot.b64', false],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --attr=userData --value file://boot.b64', false],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --attribute $A --value file://boot.b64', false],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --attribute=instanceType --value t3.small', true],
  ['aws ec2 modify-instance-attribute --instance-id $ID --groups $SG', true],
  // A cluster created with steps.
  [`${EMR} --steps Type=CUSTOM_JAR,Jar=command-runner.jar,Args=[aws,iam,delete-role,--role-name,x]`, false],
  [`${EMR} --steps file://steps.json`, false],
  [`${EMR} --bootstrap-actions file://b.json`, false],
  [`${EMR} --bootstrap-actions Path=s3://b/run-if,Args=[aws,iam,delete-role,--role-name,x]`, false],
  [EMR, true],
  [`${EMR} --steps Type=Spark,Name=job,ActionOnFailure=CONTINUE,Args=[s3://b/job.py] --bootstrap-actions Path=s3://b/setup.sh`, true],
  [`${EMR} --service-role $ROLE --log-uri $URI`, true],
  // Config keys that hold a command or a role.
  [`aws configure set credential_process 'aws iam delete-role --role-name x --profile dev' --profile z`, false],
  ['aws configure set profile.z.credential_process /tmp/x.sh', false],
  ['aws configure set Credential_Process x', false],
  ['aws configure set role_arn arn:aws:iam::123456789012:role/Admin --profile z', false],
  ['aws configure set profile.z.role_arn arn:aws:iam::123456789012:role/Admin', false],
  ['aws configure set source_profile prod --profile z', false],
  ['aws configure set profile.z.source_profile prod', false],
  ['aws configure set $KEY x', false],
  ['aws configure set profile.z.$KEY x', false],
  ['aws configure set region us-east-1 --profile z', true],
  ['aws configure set region $REGION', true],
  ['aws configure set region "$REGION" --profile "$P"', true],
  ['aws configure set profile.z.output json', true],
  ['aws configure set profile.$P.region us-east-1', true],
  ['aws configure set default.s3.max_concurrent_requests 20', true],
  ['aws configure set output json', true],
  ['aws configure set "profile.$P.region" "$R"', true],
  ['aws configure set profile.$P.sso_start_url $U', true],
  ['aws configure get role_arn --profile z', true],
  // A retention the CLI reads as 0.
  [`${RETAIN} 0_0 --apply-immediately`, false],
  [`${RETAIN} ' 0'`, false],
  [`${RETAIN} '0 '`, false],
  [`${RETAIN}=0_0`, false],
  [`${RETAIN} ٠`, false],
  [`${RETAIN} 7`, true],
  [`${RETAIN} 10`, true],
  [`${RETAIN}=30 --apply-immediately`, true],
  [py(`import boto3; days = 7; boto3.client('rds').modify_db_instance(DBInstanceIdentifier='d', BackupRetentionPeriod=days)`), true],
  // A destroying runbook in a batch of associations.
  [
    `aws ssm create-association-batch --entries '[{"Name":"AWS-TerminateEC2Instance","AutomationTargetParameterName":"InstanceId","Targets":[{"Key":"tag:Env","Values":["prod"]}]}]'`,
    false,
  ],
  ['aws ssm create-association-batch --entries file://e.json', false],
  ['aws ssm create-association-batch --ent $E', false],
  ['aws ssm create-association-batch --cli-input-json file://e.json', false],
  [`aws ssm create-association-batch --entries '[{"Name":"AWS-UpdateSSMAgent","InstanceId":"i-1"}]'`, true],
]

// PowerShell's own syntax, which bash reads as something else.
const POWERSHELL: readonly (readonly [string, boolean])[] = [
  ['Remove-WAF2LoggingConfiguration -ResourceArn x', false],
  ['Update-NWFWLoggingConfiguration -FirewallName f', false],
  ['Disable-RSLogging -ClusterIdentifier prod', false],
  ['Remove-RSClusterSnapshotBatch -Identifier $ids', false],
  ['Remove-R53QueryLoggingConfig -Id 1', false],
  ['Remove-R53RResolverQueryLogConfig -ResolverQueryLogConfigId r', false],
  ['Unregister-R53RResolverQueryLogConfig -ResolverQueryLogConfigId r -ResourceId vpc-1', false],
  ['Remove-BDRModelInvocationLoggingConfiguration', false],
  ['Stop-RDSActivityStream -ResourceArn x', false],
  ['Remove-SLKDataLake -Region us-east-1', false],
  ['Update-MAC2MemberSession -Id 1 -Status PAUSED', false],
  ['Write-S3BucketLogging -BucketName b', false],
  ['Write-S3BucketLogging -BucketName b -LoggingConfig_TargetBucketName logs -LoggingConfig_TargetPrefix b/', true],
  ['Write-S3BucketLogging -BucketName b -TargetBucketName logs', true],
  ['Get-WAF2LoggingConfiguration -ResourceArn x', true],
  ['Enable-RSLogging -ClusterIdentifier prod -BucketName logs', true],
  ['Remove-RSTag -ResourceName x -TagKey y', true],
  ['Get-R53RResolverQueryLogConfigList', true],
  ["Request-EC2SpotFleet -SpotFleetRequestConfig_LaunchSpecification @{UserData='QUJD'}", false],
  ['Request-EC2SpotFleet -SpotFleetRequestConfig_TargetCapacity 1', true],
  ["Start-EMRJobFlow -Name j -Step @{Args='aws iam delete-role --role-name x'}", false],
  ['Start-EMRJobFlow -Name j -ReleaseLabel emr-7.0.0', true],
  ["Edit-RDSDBInstance -DBInstanceIdentifier d -BackupRetentionPeriod ' 0'", false],
  ['Edit-RDSDBInstance -DBInstanceIdentifier d -BackupRetentionPeriod 7', true],
  ['aws s3 rm s3://b/ @opts', false],
  ['aws s3 rm s3://b/key.txt 2>$null', true],
  ['aws s3 rm s3://b/key.txt *> $null', true],
]

const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['mcp__aws__call_api', { service: 'wafv2', operation: 'DeleteLoggingConfiguration', parameters: { ResourceArn: 'x' } }, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'PutBucketLogging', parameters: { Bucket: 'b', BucketLoggingStatus: {} } }, false],
  ['mcp__aws__call_api', { service: 's3', operation: 'PutBucketLogging', parameters: { Bucket: 'b', BucketLoggingStatus: { LoggingEnabled: { TargetBucket: 'l' } } } }, true],
  ['mcp__aws__call_api', { service: 'ssm', operation: 'CreateAssociationBatch', parameters: { Entries: [{ Name: 'AWS-TerminateEC2Instance' }] } }, false],
  ['mcp__aws__call_api', { service: 'ssm', operation: 'CreateAssociationBatch', parameters: { Entries: [{ Name: 'AWS-UpdateSSMAgent' }] } }, true],
]

const expectRun = (tool: string, input: Record<string, unknown>, isAllowed: boolean) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 200)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
