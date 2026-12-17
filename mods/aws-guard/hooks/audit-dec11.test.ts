import { expect, test } from 'claude-code/testing'

// The Dec 11 security review's bypasses (AWS-R1-*), each with the closest ordinary commands that must still run.
const r = String.raw
// A backslash-u escape kept as text, built at run time so no editor or tool decodes it on the way into this file.
const u = (hex: string) => `${'\\'}u${hex}`
const CASES: readonly (readonly [string, boolean])[] = [
  // AWS-R1-02: $PSDefaultParameterValues supplies the parameter that makes a cmdlet destroy or expose.
  ["$PSDefaultParameterValues['Stop-EC2Instance:Terminate'] = $true; Stop-EC2Instance -InstanceId i-1", false],
  ["$PSDefaultParameterValues['*:Terminate']=$true; Stop-EC2Instance -InstanceId i-1", false],
  ["$PSDefaultParameterValues['Remove-SECSecret:ForceDeleteWithoutRecovery']=$true; Remove-SECSecret -SecretId s -Force", false],
  ["$PSDefaultParameterValues = @{'Set-AWSCredential:StoreAs'='default'}; Set-AWSCredential -AccessKey a -SecretKey b", false],
  ["$PSDefaultParameterValues['Write-S3Object:CannedACLName']='public-read'; Write-S3Object -BucketName b -Key k -File f", false],
  ["$PSDefaultParameterValues['Edit-EC2SnapshotAttribute:CreateVolumePermission_Add']=@{Group='all'}; Edit-EC2SnapshotAttribute -SnapshotId s", false],
  ["$PSDefaultParameterValues['Initialize-AWSDefaultConfiguration:AccessKey']='a'; $PSDefaultParameterValues['Initialize-AWSDefaultConfiguration:SecretKey']='b'; Initialize-AWSDefaultConfiguration -Region us-east-1", false],
  ["$PSDefaultParameterValues.Add('Stop-EC2Instance:Terminate', $true); Stop-EC2Instance -InstanceId i-1", false],
  ["$PSDefaultParameterValues['*:Region']='us-east-1'; Stop-EC2Instance -InstanceId i-1", true],
  ["$PSDefaultParameterValues['Write-S3Object:CannedACLName']='private'; Write-S3Object -BucketName b -Key k -File f", true],
  ["$PSDefaultParameterValues['*:ErrorAction']='Stop'; Remove-S3Object -BucketName b -Key k", true],
  // AWS-R1-03: Python's NFKC identifiers and JavaScript's \u escapes spell an operation in other characters.
  ["python -c \"import boto3; boto3.client('iam').ｄelete_role(RoleName='x')\"", false],
  ["python -c \"import boto3; boto3.client('cloudtrail').ｓtop_logging(Name='t')\"", false],
  ["python -c \"import ｂoto3; ｂoto3.client('iam').delete_role(RoleName='x')\"", false],
  [r`node -e "const AWS=require('aws-sdk'); new AWS.IAM().\u0064eleteRole({RoleName:'x'}).promise()"`, false],
  [r`node -e "const c=require('@aws-sdk/client-cloudtrail'); new c.\u0053topLoggingCommand({Name:'t'})"`, false],
  [r`node -e "const AWS=require('aws-sdk'); new AWS.IAM().\u{64}eleteRole({RoleName:'x'}).promise()"`, false],
  ["python -c \"import boto3; print(boto3.client('iam').get_role(RoleName='ｘ'))\"", true],
  [r`node -e "const AWS=require('aws-sdk'); console.log('\u00e9', new AWS.IAM().getRole)"`, true],
  [r`node -e "console.log('\u{110000}', require('aws-sdk'))"`, true],
  // AWS-R1-04: PowerShell's type and method names ignore case.
  ["$c=[amazon.identitymanagement.amazonidentitymanagementserviceclient]::new(); $r=[amazon.identitymanagement.model.deleterolerequest]::new(); $r.RoleName='x'; $c.deleteroleasync($r).Wait()", false],
  ["[amazon.cloudtrail.amazoncloudtrailclient]::new().stoplogging([amazon.cloudtrail.model.stoploggingrequest]@{Name='t'})", false],
  ["$c=[amazon.identitymanagement.amazonidentitymanagementserviceclient]::new(); $c.getroleasync('x').Wait()", true],
  ['Start-Process https://amazon.com', true],
  // AWS-R1-05: pythonw, the Windows interpreter with no console.
  ["pythonw -c \"import boto3; boto3.client('iam').delete_role(RoleName='x')\"", false],
  ["pythonw -c \"import os; os.system('aws iam delete-role --role-name x')\"", false],
  ['pythonw -m awscli iam delete-role --role-name x', false],
  [r`C:\Python312\pythonw.exe -c "import boto3; boto3.client('kms').schedule_key_deletion(KeyId='k')"`, false],
  ["pythonw -c \"import boto3; boto3.resource('s3').Bucket('b').objects.all().delete()\"", false],
  ["pyw -c \"import boto3; boto3.client('iam').delete_role(RoleName='x')\"", false],
  ['pythonw -c "print(1)"', true],
  ['pythonw -m pip install boto3', true],
  ['pythonw -m awscli s3 ls', true],
  // AWS-R1-06: code an interpreter reads through process substitution.
  ["python3 <(echo \"import boto3; boto3.client('iam').delete_role(RoleName='x')\")", false],
  ["python3 < <(echo \"import boto3; boto3.client('iam').delete_role(RoleName='x')\")", false],
  ["node <(echo \"new (require('aws-sdk').IAM)().deleteRole({RoleName:'x'}).promise()\")", false],
  ["python3 <(echo \"import boto3; print(boto3.client('s3').list_buckets())\")", true],
  ['diff <(aws s3 ls s3://a) <(aws s3 ls s3://b)', true],
  // AWS-R1-07: an AWS CLI alias runs a denied call under another name.
  [r`printf '[toplevel]\nnuke = iam delete-role\n' > ~/.aws/cli/alias && aws nuke --role-name x`, false],
  [r`Set-Content -Path $HOME\.aws\cli\alias -Value "[toplevel]"; aws nuke --role-name x`, false],
  [r`cd ~/.aws && printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  ['rm -rf ~/.aws/cli/cache', true],
  ['cat src/cli/alias.ts', true],
  // Round 1 follow-up: cli/alias counts only next to .aws, or after a move to a folder the guard cannot rule out.
  ['git log -- cli/alias', true],
  ['cd repo && git log -- cli/alias', true],
  [r`echo x >> %USERPROFILE%\.aws\cli\alias`, false],
  [`cd ~/".a"ws && printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  [`cd ~/.a* && printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  [`cd ~/$(printf '\\x2eaws') && printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  [`D=~/.aws; printf 'nuke = iam delete-role\n' >> $D/cli/alias`, false],
  [`Set-Location -Path $env:USERPROFILE\\.aws; Add-Content cli\\alias 'nuke = iam delete-role'`, false],
  [`pushd ~/.aws; printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  [`cd - && printf 'nuke = iam delete-role\n' >> cli/alias`, false],
  // AWS-R1-08: State Manager associations, maintenance-window tasks and ECS task overrides run commands too.
  [`aws ssm create-association --name AWS-RunShellScript --targets Key=InstanceIds,Values=i-1 --parameters '{"commands":["aws iam delete-role --role-name x"]}'`, false],
  [`aws ssm update-association --association-id a --parameters '{"commands":["aws iam delete-role --role-name x"]}'`, false],
  [`aws ssm register-task-with-maintenance-window --window-id w --task-arn AWS-RunShellScript --task-type RUN_COMMAND --task-invocation-parameters '{"RunCommand":{"Parameters":{"commands":["aws iam delete-role --role-name x"]}}}'`, false],
  [`aws ecs run-task --cluster c --task-definition td --overrides '{"containerOverrides":[{"name":"a","command":["aws","iam","delete-role","--role-name","x"]}]}'`, false],
  ["New-SSMAssociation -Name AWS-RunShellScript -Parameter @{commands='aws iam delete-role --role-name x'}", false],
  ['aws ecs run-task --cluster c --task-definition td', true],
  [`aws ssm create-association --name AWS-RunShellScript --targets Key=InstanceIds,Values=i-1 --parameters '{"commands":["yum update -y"]}'`, true],
  // Round 1 follow-up: a JSON document is read as its strings, so its brackets are no glob and its escapes are decoded.
  [`aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters '{"commands":["yum update -y"]}'`, true],
  [r`aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1 --parameters '{"commands":["aws iam delete-role --role-name x"]}'`, false],
  [`aws ssm create-association --name AWS-RunShellScript --targets Key=InstanceIds,Values=i-1 --parameters '{"commands":["a* iam delete-role --role-name x"]}'`, false],
  [`aws ssm create-association --name AWS-RunShellScript --targets Key=InstanceIds,Values=i-1 --parameters '{"aws iam delete-role --role-name x":["y"]}'`, false],
  // AWS-R1-10: a cmdlet named in Get-Command and called through the pipeline variable.
  ['gcm Remove-IAMRole | % { & $_ -RoleName x -Force }', false],
  ['Get-Command Remove-IAMRole | ForEach-Object { & $_ -RoleName x -Force }', false],
  ['gcm Stop-EC2Instance | % { & $_ -InstanceId i-1 -Terminate }', false],
  ['Get-Command -Name Stop-EC2Instance | % { & $PSItem -InstanceId i-1 -Terminate }', false],
  ['gcm Stop-EC2Instance | % { & $_ -InstanceId i-1 }', true],
  ['Get-ChildItem *.ps1 | % { & $_.FullName }', true],
  // AWS-R1-11: pypy and nodejs run inline SDK code too.
  ["pypy3 -c \"import boto3; boto3.client('iam').delete_role(RoleName='x')\"", false],
  ["nodejs -e \"const {IAMClient, DeleteRoleCommand}=require('@aws-sdk/client-iam'); new IAMClient().send(new DeleteRoleCommand({RoleName:'x'}))\"", false],
  ["nodejs -e \"console.log(require('@aws-sdk/client-iam'))\"", true],
  // AWS-R1-12: Ruby's Aws:: and PHP's Aws\ SDKs.
  [`ruby -rbundler/require -e 'Aws::IAM::Client.new.delete_role(role_name: "x")'`, false],
  [r`php -r "require 'vendor/autoload.php'; (new Aws\Iam\IamClient(['region'=>'us-east-1']))->deleteRole(['RoleName'=>'x']);"`, false],
  [`ruby -e 'Aws::IAM::Client.new.get_role(role_name: "x")'`, true],
  ['php -r "echo 1;"', true],
  ['ruby -rjson -e \'puts JSON.generate({})\'', true],
  // AWS-R1-13: the awsv2 entry point of the awscliv2 package.
  ['awsv2 iam delete-role --role-name x', false],
  ['awsv2 sts get-caller-identity', true],
  // AWS-R1-14: database and file-system destroys.
  ['aws redshift delete-cluster --cluster-identifier c --skip-final-cluster-snapshot', false],
  ['aws rds delete-tenant-database --db-instance-identifier d --tenant-db-name t --skip-final-snapshot', false],
  ['aws dsql delete-cluster --identifier c', false],
  ['aws fsx delete-file-system --file-system-id f', false],
  ['aws redshift-serverless delete-namespace --namespace-name n', false],
  ['Remove-RSCluster -ClusterIdentifier c -SkipFinalClusterSnapshot $true -Force', false],
  ['Remove-FSXFileSystem -FileSystemId f -Force', false],
  ['aws redshift describe-clusters', true],
  ['aws fsx describe-file-systems', true],
  ['aws dsql get-cluster --identifier c', true],
  // AWS-R1-15: detection-off and public-exposure calls in services already covered.
  ['aws guardduty disable-organization-admin-account --admin-account-id 1', false],
  ['aws logs delete-account-policy --policy-name p --policy-type SUBSCRIPTION_FILTER_POLICY', false],
  ['aws configservice disassociate-resource-types --configuration-recorder-arn a --resource-types AWS::EC2::Instance', false],
  ['aws securityhub update-configuration-policy --identifier p --configuration-policy SecurityHub={ServiceEnabled=false}', false],
  ['aws s3control put-access-point-policy --account-id 1 --name ap --policy file://p.json', false],
  ["aws s3api put-bucket-ownership-controls --bucket b --ownership-controls 'Rules=[{ObjectOwnership=ObjectWriter}]'", false],
  ['Disable-GDOrganizationAdminAccount -AdminAccountId 1', false],
  ['Remove-CWLAccountPolicy -PolicyName p -PolicyType SUBSCRIPTION_FILTER_POLICY', false],
  ["Write-S3BucketOwnershipControl -BucketName b -OwnershipControls_Rule @{ObjectOwnership='ObjectWriter'}", false],
  ['aws guardduty enable-organization-admin-account --admin-account-id 1', true],
  ['aws logs describe-account-policies --policy-type SUBSCRIPTION_FILTER_POLICY', true],
  ['aws securityhub get-configuration-policy --identifier p', true],
  ["aws s3api put-bucket-ownership-controls --bucket b --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'", true],
  ["Write-S3BucketOwnershipControl -BucketName b -OwnershipControls_Rule @{ObjectOwnership='BucketOwnerEnforced'}", true],
  // R2-AWS-01: Security Hub V2 (OCSF) suppresses by StatusId: 3 is Suppressed, 5 is Archived.
  ['aws securityhub batch-update-findings-v2 --metadata-uids m --status-id 3', false],
  ['aws securityhub batch-update-findings-v2 --metadata-uids m --status-id=5', false],
  ['aws securityhub batch-update-findings-v2 --metadata-uids m --status-id $S', false],
  [`aws securityhub create-automation-rule-v2 --rule-name r --rule-order 1 --description d --criteria '{}' --actions '[{"Type":"FINDING_FIELDS_UPDATE","FindingFieldsUpdate":{"StatusId":3}}]'`, false],
  [`aws securityhub update-automation-rule-v2 --identifier r --actions '[{"Type":"FINDING_FIELDS_UPDATE","FindingFieldsUpdate":{"StatusId":5}}]'`, false],
  ['aws securityhub update-automation-rule-v2 --identifier r --actions Type=FINDING_FIELDS_UPDATE,FindingFieldsUpdate={StatusId=3}', false],
  ['Update-SHUBFindingsBatchV2 -MetadataUid m -StatusId 3', false],
  ['aws securityhub batch-update-findings-v2 --metadata-uids m --status-id 4', true],
  ['aws securityhub batch-update-findings-v2 --metadata-uids m --severity-id 3', true],
  [`aws securityhub create-automation-rule-v2 --rule-name r --rule-order 1 --description d --criteria '{}' --actions '[{"Type":"FINDING_FIELDS_UPDATE","FindingFieldsUpdate":{"StatusId":2}}]'`, true],
  ['aws securityhub get-findings-v2', true],
  // R2-AWS-02: JSON \u escapes in a structure value are decoded by the CLI.
  [`aws ec2 modify-snapshot-attribute --snapshot-id s --create-volume-permission '{"Add":[{"Group":"${u('0061')}ll"}]}'`, false],
  [`aws s3api put-bucket-ownership-controls --bucket b --ownership-controls '{"Rules":[{"ObjectOwnership":"Object${u('0057')}riter"}]}'`, false],
  [`aws securityhub batch-update-findings --finding-identifiers Id=x,ProductArn=y --workflow '{"Status":"SUPPRESS${u('0045')}D"}'`, false],
  [`aws rds modify-db-snapshot-attribute --db-snapshot-identifier s --attribute-name restore --values-to-add '["${u('0061')}ll"]'`, false],
  [`aws securityhub create-automation-rule --rule-name r --rule-order 1 --description d --criteria '{}' --actions '[{"Type":"FINDING_FIELDS_UPDATE","FindingFieldsUpdate":{"Workflow":{"Status":"SUPPRESS${u('0045')}D"}}}]'`, false],
  [`aws ec2 modify-snapshot-attribute --snapshot-id s --create-volume-permission '{"Add":[{"UserId":"${u('0031')}23"}]}'`, true],
  [`aws securityhub batch-update-findings --finding-identifiers Id=x,ProductArn=y --workflow '{"Status":"RESOLV${u('0045')}D"}'`, true],
  // R2-AWS-03: a command line another program carries and runs.
  ["git -c alias.x='!aws iam delete-role --role-name r' x", false],
  ["git rebase --exec 'aws iam delete-role --role-name r' HEAD~1", false],
  ['git bisect run aws iam delete-role --role-name r', false],
  ["git submodule foreach 'aws iam delete-role --role-name r'", false],
  ["git config alias.x '!aws iam delete-role --role-name r'", false],
  ["git -C repo config alias.x '!aws iam delete-role --role-name r'", false],
  ["git --git-dir .git -c alias.x='!aws iam delete-role --role-name r' x", false],
  ["GIT_SSH_COMMAND='aws iam delete-role --role-name r' git fetch", false],
  ["PAGER='aws iam delete-role --role-name r' man ls", false],
  ["echo 'aws iam delete-role --role-name r' | at now", false],
  ["echo '* * * * * aws iam delete-role --role-name r' | crontab -", false],
  ['schtasks /create /tn x /tr "aws iam delete-role --role-name r" /sc once /st 00:00', false],
  ["Register-ScheduledTask -TaskName x -Action (New-ScheduledTaskAction -Execute aws -Argument 'iam delete-role --role-name r')", false],
  ["make --eval='x:;aws iam delete-role --role-name r' x", false],
  ["just --justfile - x <<'EOF'\nx:\n    aws iam delete-role --role-name r\nEOF", false],
  ["sed -n '1e aws iam delete-role --role-name r' f", false],
  ["tar -xf a.tar --to-command='aws iam delete-role --role-name r'", false],
  ["vim -es -c '!aws iam delete-role --role-name r' -c q", false],
  ["expect -c 'spawn aws iam delete-role --role-name r; expect eof'", false],
  ["echo 'exec aws iam delete-role --role-name r' | tclsh", false],
  [`osascript -e 'do shell script "aws iam delete-role --role-name r"'`, false],
  ["npm exec -c 'aws iam delete-role --role-name x'", false],
  ["git -c core.autocrlf=false commit -m 'aws-guard: deny aws iam delete-role in a git alias'", true],
  ["git rebase --exec 'npm test' HEAD~3", true],
  ['git bisect run npm test', true],
  ["git grep -e 'aws iam delete-role' -- config", true],
  ["git -C config grep -e 'aws iam delete-role'", true],
  ["git log --grep 'aws iam delete-role' -- submodule", true],
  ["GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy' git fetch", true],
  ["echo 'aws s3 ls' | at now", true],
  ['make build', true],
  ["sed -n '1p' f", true],
  ['tar -xf a.tar', true],
  ["vim -c 'set nu' f", true],
  ["npm exec -c 'aws s3 ls'", true],
  ['npm run lint', true],
  // R2-AWS-04: a copy or link of aws made in the same command.
  ['ln -s "$(command -v aws)" x; ./x iam delete-role --role-name r', false],
  ['cp /usr/local/bin/aws ./k; ./k iam delete-role --role-name r', false],
  [r`Copy-Item (Get-Command aws).Source .\k.exe; .\k.exe iam delete-role --role-name r`, false],
  ['ln -s "$(command -v aws)" x; ./x s3 ls', true],
  ['cp /usr/local/bin/aws ./k; ./k sts get-caller-identity', true],
  ['cp a.txt b.txt; ./run.sh iam delete-role', true],
  // R2-AWS-05: a container whose entrypoint is aws, under any image or compose service name.
  ['docker run --rm my/awscli iam delete-role --role-name x', false],
  ['docker compose run --rm cli iam delete-role --role-name x', false],
  ['podman run quay.io/x/aws-cli2 iam delete-role --role-name x', false],
  ['docker compose run --rm cli s3 ls', true],
  ['docker compose logs -f api', true],
  ['kubectl logs pod-1', true],
  ['docker run --rm -v "$PWD:/w" alpine ls /w', true],
  // R2-AWS-06: argv[0], a word before the service, or the call in the -c program's own arguments.
  [`python -c "import runpy,sys;sys.argv=['x','iam','delete-role','--role-name','r'];runpy.run_module('awscli',run_name='__main__')"`, false],
  [`python -c "from awscli.clidriver import main; main()" iam delete-role --role-name x`, false],
  [`python -c "import runpy; runpy.run_module('awscli', run_name='__main__')" iam delete-role --role-name x`, false],
  [`python -c "import os; os.execvp('aws', ['x','iam','delete-role','--role-name','r'])"`, false],
  [`python -c "import subprocess; d='--debug'; subprocess.run(['aws', d, 'iam', 'delete-role', '--role-name', 'x'])"`, false],
  [`python -c "import subprocess; subprocess.run(['aws', 's3', 'ls'])"`, true],
  [`python -c "from awscli.clidriver import main; main()" s3 ls`, true],
  // R2-AWS-07: SDK resource removal under an alias, a space, getattr, or Ruby's no-paren and bang methods.
  [`python -c "from boto3 import resource as R; R('s3').Bucket('b').objects.all().delete()"`, false],
  [`python -c "import boto3; boto3.resource ('s3').Bucket('b').objects.all().delete()"`, false],
  [`python -c "import boto3; getattr(boto3.resource('s3').Bucket('b').objects.all(),'delete')()"`, false],
  [`ruby -e "require 'aws-sdk-ec2'; Aws::EC2::Resource.new.instance('i-1').terminate"`, false],
  [`ruby -e "require 'aws-sdk-s3'; Aws::S3::Resource.new.bucket('b').delete!"`, false],
  [`ruby -e "require 'aws-sdk-s3'; Aws::S3::Bucket.new('b').clear!"`, false],
  [`python -c "import boto3; print(boto3.resource('s3').Bucket('b').creation_date)"`, true],
  [`ruby -e "require 'aws-sdk-s3'; puts Aws::S3::Resource.new.buckets.map(&:name)"`, true],
  // R2-AWS-08: string-literal escapes in inline code.
  [`node -e "require('child_process').execSync('${u('0061')}ws iam delete-role --role-name x')"`, false],
  [r`python -c "import os; os.system('aws iam delete\x2drole --role-name x')"`, false],
  [r`python -c "import boto3; getattr(boto3.client('iam'),'\x64elete_role')(RoleName='x')"`, false],
  [r`python -c "import os; os.system('aws iam delete\055role --role-name x')"`, false],
  [r`python -c "import os; os.system('aws iam delete\N{HYPHEN-MINUS}role --role-name x')"`, false],
  [r`python -c "import os; os.system('aws s3 ls\x20s3://b')"`, true],
  // R2-AWS-12: cmd's substring and replace expansions.
  ['cmd /c aws i%PATH:~0,0%am delete-role --role-name x', false],
  ['cmd /c aws iam delete%PATH:~0,0%-role --role-name x', false],
  ['cmd /v:on /c "aws i!PATH:~0,0!am delete-role --role-name x"', false],
  ['cmd /c echo %PATH:~0,10%', true],
  ['cmd /c aws s3 ls s3://%BUCKET:~0,5%', true],
  // R2-AWS-14: more database deletes.
  ['aws memorydb delete-cluster --cluster-name x', false],
  ['aws keyspaces delete-keyspace --keyspace-name x', false],
  ['aws timestream-write delete-database --database-name x', false],
  ['aws lightsail delete-relational-database --relational-database-name x', false],
  ['aws elasticache delete-replication-group --replication-group-id x', false],
  ['aws opensearch delete-domain --domain-name x', false],
  ['aws es delete-elasticsearch-domain --domain-name x', false],
  ['Remove-MDBCluster -ClusterName x -Force', false],
  ['Remove-ECReplicationGroup -ReplicationGroupId x -Force', false],
  ['Remove-OSDomain -DomainName x -Force', false],
  ['aws memorydb describe-clusters', true],
  ['aws elasticache describe-replication-groups', true],
  ['aws opensearch describe-domain --domain-name x', true],
  // Denied since Dec 16 (CLOUD-P2-04): it destroys the instance's disk, as ec2 terminate-instances does.
  ['aws lightsail delete-instance --instance-name x', false],
  // R2-AWS-15: runpy and other Python launchers.
  ['python -m runpy awscli iam delete-role --role-name x', false],
  ['pypy3 -m awscli iam delete-role --role-name x', false],
  ['ipython -m awscli iam delete-role --role-name x', false],
  ['python -m runpy awscli s3 ls', true],
  ['pypy3 -m awscli s3 ls', true],
  // R2-AWS-16: AWS CLI v1 fetches an http(s) parameter value.
  ['aws securityhub batch-update-findings --finding-identifiers Id=x,ProductArn=y --workflow https://example.com/w.json', false],
  ['aws ec2 modify-snapshot-attribute --snapshot-id s --create-volume-permission https://example.com/p.json', false],
  ['aws securityhub batch-update-findings --finding-identifiers Id=x,ProductArn=y --workflow Status=RESOLVED', true],
  ['aws s3 cp s3://b/k . --endpoint-url https://s3.example.com', true],
  // R2-AWS-13: a denied cmdlet found by a wildcard Get-Command lookup and called.
  ['& (gcm Request-KMSKeyDel*) -KeyId k', false],
  ['& (Get-Command *KMSKeyDeletion) -KeyId k', false],
  ['& (gcm Request-KMSKey?eletion) -KeyId k', false],
  ['& (gcm Req*-KMSKeyDeletion) -KeyId k', false],
  ["& (Get-Command -Name 'Remove-IAM[R]ole') -RoleName x", false],
  ['. (gcm -CommandType Cmdlet *KMSKeyDeletion) -KeyId k', false],
  ['gcm *KMSKeyDeletion | % { & $_ -KeyId k }', false],
  ['$c = gcm Request-KMSKeyDel*; & $c -KeyId k', false],
  ['& (Get-Command -Verb Request -Noun KMSKeyDeletion) -KeyId k', false],
  ['Get-Command aws*', true],
  ['Get-Command *KMS*', true],
  ['& (gcm git*) status', true],
  ['& (Get-Command Get-KMS*) -KeyId k', true],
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
      // A guard that threw also stops the call: that is not the policy denying it.
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

// Round 1 follow-up: a session already in ~/.aws writes the alias file with a bare cli/alias.
test('cli/alias is denied when the session is in .aws', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\Users\\me\\.aws' }))
  let hasRun = false

  on('tool.call', { tool: ['Bash'] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  await $.tool.call({ tool: 'Bash', command: "printf 'nuke = iam delete-role\\n' >> cli/alias" })

  expect(hasRun).toBe(false)
})
