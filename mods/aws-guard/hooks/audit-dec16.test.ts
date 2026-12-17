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
  // CLOUD-P2-01: a request signed by hand (curl --aws-sigv4, awscurl) reaches any API without the CLI.
  [`curl --aws-sigv4 "aws:amz:us-east-1:iam" --user "$K:$S" -d "Action=DeleteRole&RoleName=x&Version=2010-05-08" https://iam.amazonaws.com/`, false],
  [`curl --aws-sigv4 aws:amz:us-east-1:dynamodb -u "$K:$S" -H "X-Amz-Target: DynamoDB_20120810.DeleteTable" -d '{"TableName":"t"}' https://dynamodb.us-east-1.amazonaws.com/`, false],
  ['awscurl --service iam -X POST -d "Action=DeleteRole&RoleName=x&Version=2010-05-08" https://iam.amazonaws.com/', false],
  ['awscurl --service s3 -X DELETE https://b.s3.amazonaws.com/', false],
  ['curl -sS --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" -XDELETE https://b.s3.amazonaws.com/k', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:iam -u "$K:$S" -d @body.txt https://iam.amazonaws.com/', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:iam -u "$K:$S" -d "Action=ListRoles&Version=2010-05-08" -d "Action=DeleteRole" https://iam.amazonaws.com/', false],
  // Only a plain GET or HEAD runs: a POST of a read is denied too, as its body is not told apart from a write's.
  [`curl --aws-sigv4 "aws:amz:us-east-1:iam" --user "$K:$S" -d "Action=ListRoles&Version=2010-05-08" https://iam.amazonaws.com/`, false],
  [`curl --aws-sigv4 "aws:amz:us-east-1:iam" --user "$K:$S" "https://iam.amazonaws.com/?Action=ListRoles&Version=2010-05-08"`, true],
  // Reviewer and Codex, pass 2: a body or method joined to its flag, a method in a cluster or given twice, a header or body from a
  // file, a variable, --url-query, a percent-encoded action, a config file.
  ['curl --aws-sigv4 aws:amz:us-east-1:iam -u "$K:$S" -G -dAction=DeleteRole -dRoleName=x https://iam.amazonaws.com/', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" -Tpayload https://b.s3.amazonaws.com/key', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" -sXDELETE https://b.s3.amazonaws.com/k', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" -X GET -X DELETE https://b.s3.amazonaws.com/k', false],
  [`curl --aws-sigv4 aws:amz:us-east-1:kms -u "$K:$S" -H @h.txt -d'{"KeyId":"k"}' https://kms.us-east-1.amazonaws.com/`, false],
  ['curl --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" $ARGS https://b.s3.amazonaws.com/k', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:iam -u "$K:$S" --url-query +Action=DeleteRole "https://iam.amazonaws.com/?RoleName=x"', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:iam -u "$K:$S" "https://iam.amazonaws.com/?Action=%44eleteRole&RoleName=x"', false],
  ['curl -K del.cfg https://iam.amazonaws.com/', false],
  ['awscurl --service iam -d@b.txt https://iam.amazonaws.com/', false],
  ['curl --aws-sigv4 aws:amz:us-east-1:s3 -u "$K:$S" -sS https://b.s3.amazonaws.com/k', true],
  ['curl -K my.cfg https://example.com/', true],
  ['awscurl --service execute-api https://abc.execute-api.us-east-1.amazonaws.com/prod/items', true],
  [`curl --aws-sigv4 aws:amz:us-east-1:dynamodb -u "$K:$S" -H "X-Amz-Target: DynamoDB_20120810.Scan" -d '{"TableName":"t"}' https://dynamodb.us-east-1.amazonaws.com/`, false],
  ['curl -X DELETE https://api.example.com/items/1', true],
  ['curl -d "Action=DeleteRole" https://example.com/form', true],
  // CLOUD-P2-02: a credential helper that runs the call after its own words.
  ['aws-sso-util run-as --account-id 1 --role-name r -- aws iam delete-role --role-name x', false],
  ['aws-sso exec -p prod -- aws iam delete-role --role-name x', false],
  ['aws-sso-util run-as --account-id 1 --role-name r -- aws s3 ls', true],
  // CLOUD-P2-03: the config file's cli_pager is a command line the CLI runs.
  [`aws configure set cli_pager "sh -c 'aws iam delete-role --role-name x'"; aws sts get-caller-identity`, false],
  ['aws configure set cli_pager ""', true],
  // CLOUD-P2-04: more stores of data, and web firewalls and DDoS protection, removed.
  ['aws eks delete-cluster --name c', false],
  ['aws ecr delete-repository --repository-name r --force', false],
  ['aws ecr batch-delete-image --repository-name r --image-ids imageTag=v1', false],
  ['aws glacier delete-vault --account-id - --vault-name v', false],
  ['aws lightsail delete-instance --instance-name i', false],
  ['aws s3tables delete-table-bucket --table-bucket-arn a', false],
  ['aws s3vectors delete-vector-bucket --vector-bucket-name b', false],
  ['aws cognito-idp delete-user-pool --user-pool-id p', false],
  ['aws ssm delete-parameter --name p', false],
  ['aws ssm delete-parameters --names p q', false],
  ['aws wafv2 delete-web-acl --name n --scope REGIONAL --id i --lock-token t', false],
  ['aws network-firewall delete-firewall --firewall-name f', false],
  ['aws shield delete-protection --protection-id p', false],
  ['Remove-EKSCluster -Name c -Force', false],
  ['Remove-SSMParameter -Name p -Force', false],
  ['Remove-CGIPUserPool -UserPoolId p -Force', false],
  ['aws eks describe-cluster --name c', true],
  ['aws ecr describe-repositories', true],
  ['aws ssm get-parameter --name p', true],
  ['aws lightsail get-instances', true],
  ['Get-EKSCluster -Name c', true],
  // CLOUD-P3-01: a job that runs a command line with its service's role (CodeBuild, Batch, EMR, SageMaker), and its neighbours.
  [`aws codebuild start-build --project-name p --buildspec-override "version: 0.2\nphases:\n  build:\n    commands:\n      - aws iam delete-role --role-name x"`, false],
  ['aws codebuild start-build --project-name p --buildspec-override file://bs.yml', false],
  [`aws ecs run-task --cluster c --task-definition t --overrides '{"containerOverrides":[{"name":"x","command":["aws","iam","delete-role","--role-name","x"]}]}'`, false],
  [`aws batch submit-job --job-name j --job-queue q --job-definition d --container-overrides 'command=aws,iam,delete-role,--role-name,x'`, false],
  [`aws lambda update-function-code --function-name f --zip-file fileb://f.zip`, true],
  ['aws s3api delete-object --bucket b --key k', true],
  ['aws s3 mv s3://b/ ./local --recursive', true],
  ['aws iam add-role-to-instance-profile --instance-profile-name p --role-name admin', true],
  ['Remove-S3Object -BucketName b -Key k -Force', true],
  ['aws codebuild start-build --project-name p', true],
  ['aws ecs run-task --cluster c --task-definition t', true],
  [`aws ssm start-session --target i-1 --document-name AWS-StartInteractiveCommand --parameters command="aws iam delete-role --role-name x"`, false],
  [`aws cloudformation create-stack --stack-name s --template-body file://t.yml`, true],
  [`aws emr add-steps --cluster-id j --steps Type=CUSTOM_JAR,Jar=command-runner.jar,Args=[aws,iam,delete-role,--role-name,x]`, false],
  [`aws glue start-job-run --job-name j`, true],
  [`aws sagemaker create-processing-job --processing-job-name p --app-specification ContainerEntrypoint=aws,iam,delete-role`, false],
  // Reviewer, pass 3: the cmdlets, an image whose entrypoint is aws, sh -c in a list, unread inputs, stored definitions.
  [`Submit-BATJob -JobName j -JobQueue q -JobDefinition d -ContainerOverrides_Command @('aws','iam','delete-role','--role-name','x')`, false],
  [`Start-CBBuild -ProjectName p -BuildspecOverride 'phases: {build: {commands: [aws iam delete-role --role-name x]}}'`, false],
  [`New-SMProcessingJob -ProcessingJobName p -AppSpecification_ContainerEntrypoint @('aws','iam','delete-role','--role-name','x')`, false],
  [`aws ecs run-task --cluster c --task-definition aws-cli --overrides '{"containerOverrides":[{"name":"c","command":["iam","delete-role","--role-name","x"]}]}'`, false],
  [`aws batch submit-job --job-name j --job-queue q --job-definition d --container-overrides 'command=iam,delete-role,--role-name,x'`, false],
  [`aws batch submit-job --job-name j --job-queue q --job-definition d --container-overrides 'command=sh,-c,a""ws iam delete-role --role-name x'`, false],
  [`aws emr add-steps --cluster-id j --steps 'Type=CUSTOM_JAR,Jar=command-runner.jar,Args=[bash,-c,a""ws iam delete-role --role-name x]'`, false],
  ['aws codebuild start-build --project-name p --cli-input-json file://in.json', false],
  ['aws codebuild start-build --project-name p --buildspec-override arn:aws:s3:::b/evil.yml', false],
  ['aws batch submit-job --job-name j --job-queue q --job-definition d --container-overrides file://o.json', false],
  ['aws emr add-steps --cluster-id j --steps file://steps.json', false],
  [`aws codebuild create-project --name p --service-role r --artifacts type=NO_ARTIFACTS --environment type=LINUX_CONTAINER,image=i,computeType=BUILD_GENERAL1_SMALL --source '{"type":"NO_SOURCE","buildspec":"version: 0.2\\nphases:\\n  build:\\n    commands:\\n      - aws iam delete-role --role-name x"}'`, false],
  [`aws stepfunctions create-state-machine --name s --role-arn r --definition '{"StartAt":"D","States":{"D":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:iam:deleteRole","End":true}}}'`, false],
  ['git commit -m "ci: start-build retry; docs for aws iam delete-role --role-name x"', true],
  ['oc start-build myapp', true],
  ['aws codebuild start-build --project-name p --source-version main', true],
  ['aws batch submit-job --job-name j --job-queue q --job-definition d', true],
  [`aws stepfunctions create-state-machine --name s --role-arn r --definition '{"StartAt":"D","States":{"D":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:s3:listBuckets","End":true}}}'`, true],
  // Codex, pass 3: a command list before an empty list, an escaped SDK operation, and a Pass state's data that is no call.
  [`aws ecs register-task-definition --family f --container-definitions '[{"name":"x","image":"amazon/aws-cli","entryPoint":["aws"],"command":["iam","delete-role","--role-name","x"],"environment":[]}]'`, false],
  [`aws stepfunctions create-state-machine --name x --role-arn r --definition '{"StartAt":"X","States":{"X":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:iam:delete\\u0052ole","Parameters":{"RoleName":"x"},"End":true}}}'`, false],
  [`aws stepfunctions create-state-machine --name x --role-arn r --definition '{"StartAt":"X","States":{"X":{"Type":"Pass","Result":"aws-sdk:iam:deleteRole","End":true}}}'`, true],
  [`aws ecs register-task-definition --family f --container-definitions '[{"name":"x","image":"nginx","command":["nginx","-g","daemon off;"],"environment":[]}]'`, true],
  // Pass 4: Scheduler universal targets, an EventBridge Run Command target, EC2 user-data.
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target '{"Arn":"arn:aws:scheduler:::aws-sdk:iam:deleteRole","RoleArn":"r","Input":"{\\"RoleName\\":\\"x\\"}"}'`, false],
  [`aws scheduler update-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target Arn=arn:aws:scheduler:::aws-sdk:kms:scheduleKeyDeletion,RoleArn=r,Input={}`, false],
  [`aws ec2 run-instances --image-id ami-1 --iam-instance-profile Name=admin --user-data '#!/bin/bash\naws iam delete-role --role-name x'`, false],
  ['aws ec2 run-instances --image-id ami-1 --iam-instance-profile Name=admin --user-data file://boot.sh', false],
  [`aws events put-targets --rule r --targets '[{"Id":"1","Arn":"arn:aws:ssm:us-east-1::document/AWS-RunShellScript","RoleArn":"r","RunCommandParameters":{"RunCommandTargets":[{"Key":"InstanceIds","Values":["i-1"]}]},"Input":"{\\"commands\\":[\\"aws iam delete-role --role-name x\\"]}"}]'`, false],
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 day)' --flexible-time-window Mode=OFF --target '{"Arn":"arn:aws:scheduler:::aws-sdk:s3:listBuckets","RoleArn":"r"}'`, true],
  ['aws ec2 run-instances --image-id ami-1 --instance-type t3.micro', true],
  [`aws ec2 run-instances --image-id ami-1 --user-data '#!/bin/bash\nyum install -y nginx'`, true],
  // Reviewer, pass 4: unread targets, quote-split SDK names, a role from a prefix or a launch template, base64 and stored user-data.
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target file://t.json`, false],
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --cli-input-json file://s.json`, false],
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target Arn=arn:aws:scheduler:::aws-sdk:iam:delete"Role",RoleArn=r`, false],
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target Arn=arn:aws:scheduler:::aws-sdk:"iam":deleteRole,RoleArn=r`, false],
  ['aws events put-targets --rule r --targets file://t.json', false],
  ['aws ec2 run-instances --image-id ami-1 --ia Name=admin --user-data file://boot.sh', false],
  ['aws ec2 run-instances --launch-template LaunchTemplateName=admin-lt --user-data file://boot.sh', false],
  ['New-EC2Instance -ImageId ami-1 -IamInstanceProfile_Name admin -UserData IyEvYmluL2Jhc2gKYXdzIGlhbQ==', false],
  ['New-EC2Instance -ImageId ami-1 -IamInstanceProfile_Name admin -UserData (Get-Content boot.sh -Raw) -EncodeUserData', false],
  [`aws ec2 create-launch-template --launch-template-name t --launch-template-data '{"IamInstanceProfile":{"Name":"admin"},"UserData":"IyEvYmluL2Jhc2gK"}'`, false],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --user-data Value=IyEvYmluL2Jhc2gK', false],
  [`aws autoscaling create-launch-configuration --launch-configuration-name l --image-id ami-1 --instance-type t3.micro --iam-instance-profile admin --user-data 'aws iam delete-role --role-name x'`, false],
  [`aws ec2 run-instances --image-id ami-1 --iam-instance-profile Name=admin --user-data '#include https://example.com/boot.sh'`, false],
  ['aws ec2 run-instances --image-id ami-1 --instance-type t3.micro --user-data file://bootstrap.sh', true],
  [`aws ec2 create-launch-template --launch-template-name t --launch-template-data '{"ImageId":"ami-1","InstanceType":"t3.micro"}'`, true],
  ['aws ec2 modify-instance-attribute --instance-id i-1 --instance-type t3.large', true],
  ['New-EC2Instance -ImageId ami-1 -InstanceType t3.micro -UserData IyEvYmluL2Jhc2gK -EncodeUserData', true],
  [`aws scheduler create-schedule --name s --schedule-expression 'rate(1 day)' --flexible-time-window Mode=OFF --target '{"Arn":"arn:aws:lambda:us-east-1:1:function:f","RoleArn":"r"}'`, true],
  // Codex, pass 4: JSON input, the role after -UserData, a splat, and a template named UserData.
  ['aws ec2 run-instances --cli-input-json file://instance.json', false],
  ['New-EC2Instance -ImageId ami-1 -UserData IyEvYmluL2Jhc2gK -IamInstanceProfile_Name admin', false],
  ["$p = @{ ImageId='ami-1'; IamInstanceProfile_Name='admin'; UserData='IyEvYmluL2Jhc2gK' }; New-EC2Instance @p", false],
  [`aws ec2 create-launch-template --launch-template-name UserDataTest --launch-template-data '{"ImageId":"ami-1"}'`, true],
  // Reviewer, pass 5: the alias file behind a quoted cd -, split quotes, a wildcard, a short name, the folder stack, a copy into cli/.
  ["cd '-' && echo x >> cli/alias", false],
  ['echo x >> ~/.aws/cli/ali""as', false],
  ['echo x >> ~/.a?s/cli/alias', false],
  ['echo x >> ~/AWS~1/cli/alias', false],
  ['cd ~- && echo x >> cli/alias', false],
  ['cp /tmp/alias ~/.aws/cli/', false],
  ["cd 'src' && git log -- cli/alias", true],
  ['git log -- cli/alias', true],
  // Codex, pass 5: a bare alias written from inside the cli folder.
  ['Set-Location ~/.aws/cli; Out-File -FilePath alias -InputObject x', false],
  ['cd ~/.aws/cli && cp /tmp/source alias', false],
  ['rm -rf ~/.aws/cli/cache', true],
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
