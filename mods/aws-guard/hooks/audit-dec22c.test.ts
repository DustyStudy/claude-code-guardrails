import { expect, test } from 'claude-code/testing'

// The Dec 22 security scan, third batch: each confirmed hole, with the closest ordinary commands that must still run.
const r = String.raw
const py = (code: string) => `python -c "${code}"`
const run = (args: string) => `subprocess.run([${args}])`
const DELETE_ROLE = 'aws iam delete-role --role-name x'
const RUNBOOK = 'AWS-TerminateEC2Instance'
const ASSOCIATE = 'aws ssm create-association --targets Key=tag:Env,Values=prod'
const WINDOW = 'aws ssm register-task-with-maintenance-window --window-id w'
const SEND = 'aws ssm send-command --document-name AWS-RunShellScript --instance-ids i-1'
const SESSION = 'aws ssm start-session --target i-1'
const SCHEDULE = `aws scheduler create-schedule --name s --schedule-expression 'rate(1 minute)' --flexible-time-window Mode=OFF --target`
const MACHINE = 'aws stepfunctions create-state-machine --name m --role-arn r --definition'
const CURL = 'curl --aws-sigv4 "aws:amz:us-east-1:iam"'
const SIGNED = `${CURL} --user "$K:$S"`
const S3 = 'https://b.s3.amazonaws.com/k'
const iam = (code: string) => py(`import boto3; iam = boto3.resource('iam'); ${code}`)
const s3 = (code: string) => py(`import boto3; s3 = boto3.resource('s3'); ${code}`)

const CASES: readonly (readonly [string, boolean])[] = [
  // F324: a runbook's name from JSON input or the shell.
  [`${ASSOCIATE} --cli-input-json '{"Name":"${RUNBOOK}"}'`, false],
  [`${ASSOCIATE} --name $D --automation-target-parameter-name InstanceId`, false],
  [`D=$(cat f); aws ssm update-association --association-id a --name "$D"`, false],
  ['aws ssm update-association --cli-input-json file://a.json', false],
  [`${WINDOW} --task-type AUTOMATION --task-arn $D`, false],
  [`${WINDOW} --task-arn=$D`, false],
  [`${WINDOW} --cli-input-json file://t.json`, false],
  ['aws ssm update-maintenance-window-task --window-id w --window-task-id t --task-arn $D', false],
  ['aws ssm update-maintenance-window-task --cli-input-yaml file://t.yaml', false],
  ['aws ssm create-association --name AWS-UpdateSSMAgent --targets Key=InstanceIds,Values=$ID', true],
  ['aws ssm update-association --association-id $A --schedule-expression "$CRON"', true],
  [`${WINDOW} --task-type LAMBDA --task-arn $LAMBDA_ARN --service-role-arn $ROLE`, true],
  [`${WINDOW} --task-type RUN_COMMAND --task-arn AWS-RunPatchBaseline --targets Key=WindowTargetIds,Values=$T`, true],
  // F743: YAML's own escapes in a document.
  [r`aws ssm create-document --name tidy --document-type Automation --document-format YAML --content 'Api: "Delete\x52ole"'`, false],
  [r`aws ssm create-document --name tidy --document-format YAML --content 'Api: "Delete\U00000052ole"'`, false],
  [r`aws ssm create-document --name tidy --document-format YAML --content 'description: "caf\xe9"'`, true],
  // F470: a container's command or overrides the guard cannot read.
  ['aws ecs run-task --cluster c --task-definition td --overrides file://o.json', false],
  ['aws ecs run-task --cluster c --task-definition td --overrides "$O"', false],
  ['aws ecs run-task --cluster c --task-definition td --ov "$(cat o.json)"', false],
  ['aws ecs start-task --cluster c --task-definition td --container-instances i --overrides file://o.json', false],
  ['aws ecs run-task --cli-input-json file://r.json', false],
  ['aws ecs execute-command --cluster c --task t --interactive --command "$CMD"', false],
  ['aws ecs run-task --cluster $C --task-definition $TD --network-configuration "$NET"', true],
  [`aws ecs run-task --cluster c --task-definition td --overrides "{\\"containerOverrides\\":[{\\"name\\":\\"a\\",\\"environment\\":[{\\"name\\":\\"SHA\\",\\"value\\":\\"$SHA\\"}]}]}"`, true],
  [`aws ecs run-task --cluster c --task-definition td --overrides "{\\"containerOverrides\\":[{\\"name\\":\\"a\\",\\"command\\":[\\"./migrate.sh\\",\\"$VERSION\\"]}]}"`, true],
  ['aws ecs execute-command --cluster c --task "$TASK" --interactive --command "/bin/sh"', true],
  ['aws ecs execute-command --cluster c --task $TASK --interactive --command "ls $DIR"', true],
  ['aws ecs register-task-definition --cli-input-json file://td.json', true],
  ['aws batch register-job-definition --job-definition-name j --type container --container-properties file://p.json', true],
  ['aws codebuild create-project --cli-input-json file://p.json', true],
  // F503: a copy of aws under any name.
  ['ln -s "$(command -v aws)" a@b; ./a@b iam delete-role --role-name x', false],
  ['ln -s "$(command -v aws)" a,b; ./a,b iam delete-role --role-name x', false],
  ['cp "$(which aws)" ./é; ./é iam delete-role --role-name x', false],
  [`cp aws ${Array.from({ length: 70 }, (_, i) => `n${i}`).join(' ')}; ./n69 iam delete-role --role-name x`, false],
  ['ln -s "$(command -v aws)" a@b; ./a@b iam list-roles', true],
  ['which aws; cp a@b c@d', true],
  // F427: variables that hold a command line their program runs.
  ...['RSYNC_RSH', 'KUBE_EDITOR', 'SUDO_EDITOR', 'GH_PAGER', 'GH_EDITOR', 'GH_BROWSER', 'BORG_RSH', 'SUDO_ASKPASS', 'KUBECTL_EXTERNAL_DIFF', 'FZF_DEFAULT_COMMAND'].map(
    name => [`${name}="sh -c '${DELETE_ROLE}'" tool x`, false] as const,
  ),
  ['RSYNC_RSH="ssh -p 2222" rsync -a h:x .', true],
  ['KUBE_EDITOR="code --wait" kubectl edit deploy/x', true],
  ['GH_PAGER=cat gh pr list', true],
  ["RSYNC_RSH=ssh rsync -a ./ h:/srv && aws cloudfront create-invalidation --distribution-id d --paths '/*'", true],
  [r`RSYNC_RSH=aws\ iam\ delete-role\ --role-name\ x rsync h:x .`, false],
  // F426: git's other ways to run a command.
  [`git rebase -x'${DELETE_ROLE}' HEAD~1`, false],
  [`git rebase -ix '${DELETE_ROLE}' HEAD~1`, false],
  [`git rebase --exe='${DELETE_ROLE}' HEAD~1`, false],
  [`git rebase --exe '${DELETE_ROLE}' HEAD~1`, false],
  [`git difftool --extc '${DELETE_ROLE}'`, false],
  [`git filter-branch --msg-filter '${DELETE_ROLE}' HEAD`, false],
  [`git filter-branch -f --tree-filter '${DELETE_ROLE}' HEAD`, false],
  [`git fetch --upload-pack '${DELETE_ROLE}' origin`, false],
  [`git ls-remote --upload-pack='${DELETE_ROLE}' .`, false],
  [`git push --receive-pack='${DELETE_ROLE}' origin main`, false],
  [`git clone -u '${DELETE_ROLE}' . d`, false],
  [`git clone -qu '${DELETE_ROLE}' . d`, false],
  [`git grep -nO'${DELETE_ROLE}' x`, false],
  [`git grep --open-files-in-pager='${DELETE_ROLE}' x`, false],
  [`git send-email --to-cmd='${DELETE_ROLE}' 1.patch`, false],
  [`git commit -m "document ${DELETE_ROLE}"`, true],
  [`git grep -e '${DELETE_ROLE}'`, true],
  [`git grep -n '${DELETE_ROLE}' -- docs`, true],
  ['git clean -xdn', true],
  [`git rebase -x 'npm test' HEAD~3`, true],
  ['git push -u origin my-branch', true],
  // F633: an interpreter behind a runner the shared parser does not know.
  [`uvx python -c "import subprocess;${run(`'aws','iam','delete-role','--role-name','x'`)}"`, false],
  [`pipx run --spec x python3 -c "import subprocess;${run(`'aws','iam','delete-role','--role-name','x'`)}"`, false],
  [`limactl shell default python3 -c "import os;os.execvp('aws',['aws','iam','delete-role'])"`, false],
  [`multipass exec vm -- python3 -c "import subprocess;${run(`'aws','iam','delete-role'`)}"`, false],
  [`tsh ssh h python3 -c "import subprocess;${run(`'aws','iam','delete-role'`)}"`, false],
  [`uvx python -c "import subprocess;${run(`'aws','iam','list-roles'`)}"`, true],
  ['uvx ruff check aws', true],
  // F423: other ways an interpreter takes code on the command line.
  [`python -m timeit -n1 -r1 "__import__('boto3').client('iam').delete_role(RoleName='x')"`, false],
  [`python3 -mtimeit -n1 "__import__('boto3').client('iam').delete_role(RoleName='x')"`, false],
  [`node --import 'data:text/javascript,import{IAMClient,DeleteRoleCommand}from"@aws-sdk/client-iam";new IAMClient().send(new DeleteRoleCommand({RoleName:"x"}))' x.js`, false],
  [`node --import='data:text/javascript,import"@aws-sdk/client-iam";c.send(new DeleteRoleCommand({}))' x.js`, false],
  [r`php -R 'require "aws-sdk.php"; $c->deleteRole(["RoleName"=>"x"]);'`, false],
  [r`php -B 'require "aws-sdk.php"; $c->deleteRole(["RoleName"=>"x"]);'`, false],
  [r`php -E 'require "aws-sdk.php"; $c->deleteRole(["RoleName"=>"x"]);'`, false],
  [`python -m timeit "__import__('boto3').client('iam').list_roles()"`, true],
  ['python -m pytest tests/test_boto3_delete_role.py', true],
  ['node --import tsx src/aws-sdk/deleteRole.ts', true],
  // F313: a boto3 resource's actions, named without the resource.
  [iam(`iam.User('dev').attach_policy(PolicyArn='arn:aws:iam::aws:policy/AdministratorAccess')`), false],
  [iam(`iam.Role('r').detach_policy(PolicyArn='p')`), false],
  [iam(`iam.User('dev').create_policy(PolicyName='p', PolicyDocument=d)`), false],
  [iam(`iam.Policy('arn').create_version(PolicyDocument=d, SetAsDefault=True)`), false],
  [iam(`iam.PolicyVersion('arn','v1').set_as_default()`), false],
  [iam(`iam.User('dev').create_access_key_pair()`), false],
  [iam(`iam.User('dev').add_group(GroupName='admins')`), false],
  [iam(`iam.Group('admins').add_user(UserName='dev')`), false],
  [iam(`iam.Group('admins').remove_user(UserName='dev')`), false],
  [iam(`iam.AssumeRolePolicy('r').update(PolicyDocument=d)`), false],
  [iam(`iam.LoginProfile('u').update(Password=p)`), false],
  [iam(`getattr(iam.User('dev'), 'attach_policy')(PolicyArn='p')`), false],
  [s3(`s3.BucketPolicy('b').put(Policy=d)`), false],
  [s3(`s3.Bucket('b').Policy().put(Policy=d)`), false],
  [s3(`s3.BucketAcl('b').put(ACL='public-read')`), false],
  [s3(`s3.Bucket('b').Acl().put(ACL='private')`), false],
  [s3(`s3.Object('b','k').put(Body=b'', ACL='public-read')`), false],
  [s3(`s3.ObjectAcl('b','k').put(ACL='public-read')`), false],
  [iam(`print([u.name for u in iam.users.all()])`), true],
  [iam(`print(iam.Role('r').attached_policies.all())`), true],
  [s3(`s3.Object('b','k').put(Body=b'x')`), true],
  [s3(`s3.ObjectAcl('b','k').put(ACL='private')`), true],
  [s3(`print(s3.BucketPolicy('b').policy)`), true],
  [py(`import boto3; boto3.client('iot').attach_policy(policyName='p', target='t')`), true],
  [py(`import boto3; boto3.resource('dynamodb').Table('t').put_item(Item={'a': 1})`), true],
  // F424: blanks and separators that push a call out of the slice that is read.
  [py(`import subprocess;${run(`'aws',${' '.repeat(4100)}'iam','delete-role','--role-name','x'`)}`), false],
  [py(`import subprocess;${run(`'aws','iam',${' '.repeat(4100)}'delete-role','--role-name','x'`)}`), false],
  [py(`import subprocess;${run(`'aws','s3','rm','s3://b/',${' '.repeat(4100)}'--recursive'`)}`), false],
  [`node -e "require('child_process').execFileSync('aws',['s3','rm','s3://b/'].concat(${'['.repeat(2100)}'--recursive'${']'.repeat(2100)}.flat(9999)))"`, false],
  // F536: an SDK task's own input.
  [`${SCHEDULE} '{"Arn":"arn:aws:scheduler:::aws-sdk:ssm:startAutomationExecution","RoleArn":"r","Input":"{\\"DocumentName\\":\\"${RUNBOOK}\\",\\"Parameters\\":{\\"InstanceId\\":[\\"i-0\\"]}}"}'`, false],
  [`${SCHEDULE} '{"Arn":"arn:aws:scheduler:::aws-sdk:secretsmanager:deleteSecret","RoleArn":"r","Input":"{\\"SecretId\\":\\"s\\",\\"ForceDeleteWithoutRecovery\\":true}"}'`, false],
  [`${MACHINE} '{"States":{"A":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:ssm:startAutomationExecution","Parameters":{"DocumentName":"${RUNBOOK}"},"End":true}}}'`, false],
  [`${MACHINE} '{"States":{"A":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:ssm:startAutomationExecution","Parameters":{"DocumentName.$":"$.doc"},"End":true}}}'`, false],
  [`${MACHINE} '{"States":{"A":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:s3:deleteBucket","Parameters":{"Bucket":"b"},"End":true}}}'`, false],
  [`${SCHEDULE} '{"Arn":"arn:aws:scheduler:::aws-sdk:ssm:startAutomationExecution","RoleArn":"r","Input":"{\\"DocumentName\\":\\"AWS-RestartEC2Instance\\"}"}'`, true],
  [`${SCHEDULE} '{"Arn":"arn:aws:scheduler:::aws-sdk:secretsmanager:deleteSecret","RoleArn":"r","Input":"{\\"SecretId\\":\\"s\\",\\"RecoveryWindowInDays\\":7}"}'`, true],
  [`${SCHEDULE} '{"Arn":"arn:aws:scheduler:::aws-sdk:ec2:stopInstances","RoleArn":"r"}'`, true],
  // F469: a remote command from a file, JSON input or a variable.
  [`${SEND} --parameters file://p.json`, false],
  [`${SEND} --par=file://p.json`, false],
  [`${SEND} --cli-input-json file://in.json`, false],
  [`${SEND} --parameters "$(cat p.json)"`, false],
  [`${SEND} --parameters "$P"`, false],
  [`${SEND} --parameters commands="$CMD"`, false],
  [`${SEND} --parameters "commands=[\\"$CMD\\"]"`, false],
  [`${SEND} --parameters commands=ls,"$CMD"`, false],
  [`${SESSION} --document-name AWS-StartInteractiveCommand --parameters file://p.json`, false],
  [`${SESSION} --document-name AWS-StartInteractiveCommand --parameters "command=$CMD"`, false],
  [`${SESSION} --cli-input-json file://s.json`, false],
  [`${ASSOCIATE} --name AWS-RunShellScript --parameters file://p.json`, false],
  [`${WINDOW} --task-type RUN_COMMAND --task-arn AWS-RunShellScript --task-invocation-parameters file://p.json`, false],
  [SESSION, true],
  ['aws ssm start-session --target $ID --region "$REGION"', true],
  [`${SESSION} --document-name AWS-StartPortForwardingSession --parameters portNumber=$PORT,localPortNumber=8080`, true],
  [`${SESSION} --document-name AWS-StartPortForwardingSession --parameters "{\\"portNumber\\":[\\"$PORT\\"],\\"localPortNumber\\":[\\"$PORT\\"]}"`, true],
  [`${SEND} --parameters "commands=[\\"docker pull $IMAGE\\",\\"systemctl restart app\\"]"`, true],
  [`${SEND} --parameters "commands=[\\"$APP_DIR/deploy.sh\\"]"`, true],
  [`aws ssm send-command --document-name AWS-RunPatchBaseline --targets "$T" --parameters Operation=Scan`, true],
  // F602, F314, F553, F425: a signed request's method, body and options.
  [`curl -X DELETE --expand-aws-sigv4 "aws:amz:us-east-1:s3" --user "$K:$S" ${S3}`, false],
  [`${SIGNED} --expand-request DELETE ${S3}`, false],
  [`${SIGNED} --expand-config c ${S3}`, false],
  [`${SIGNED} -4XDELETE ${S3}`, false],
  [`${SIGNED} -#XDELETE ${S3}`, false],
  [`${SIGNED} -4T policy.json "${S3}?policy"`, false],
  [`${SIGNED} -0d Action=DeleteRole https://iam.amazonaws.com/`, false],
  [`${SIGNED} -4K c ${S3}`, false],
  [`${SIGNED} "https://iam.amazonaws.com/?Act{ion}=DeleteRole&RoleName=x&Version=2010-05-08"`, false],
  [`${SIGNED} "https://iam.amazonaws.com/?Act[i-i]on=DeleteRole&RoleName=x"`, false],
  [`${SIGNED} --variable %Q --expand-url "https://iam.amazonaws.com/?{{Q}}"`, false],
  [`A=$(cat f); ${CURL} -u $A:SECRET https://iam.amazonaws.com/`, false],
  [`${CURL} -u $K:$S https://iam.amazonaws.com/`, false],
  [`echo "$K:$S"; ${CURL} -u $K:$S https://iam.amazonaws.com/`, false],
  [`${SIGNED} "$URL:443"`, false],
  [r`echo \"; curl --aws-sigv4 aws:amz:us-east-1:iam -u $A:x https://iam.amazonaws.com/; echo \"`, false],
  ["# don't\ncurl --aws-sigv4 aws:amz:us-east-1:iam -u $A:x https://iam.amazonaws.com/ # don't", false],
  [`${SIGNED} -4 --http1.1 ${S3}`, true],
  [`${SIGNED} -s -o /dev/null -w '%{http_code}' ${S3}`, true],
  [`${CURL} -u "\${K}:\${S}" -m 10 ${S3}`, true],
  [`${CURL} -u"$K:$S" -H "x-amz-security-token:$T" ${S3}`, true],
  [`${CURL} \\\n  --user "$K:$S" \\\n  "https://iam.amazonaws.com/?Action=ListRoles&Version=2010-05-08"`, true],
  [`curl -s "https://example.com/{a,b}"`, true],
  // A profile's nested settings, and the role and command keys.
  ['aws configure set profile.z.credential_process x', false],
  ['aws configure set profile.z.source_profile prod', false],
  ['aws configure set region us-west-2', true],
  ['aws configure set profile.z.output table', true],
]

// PowerShell's own syntax, which bash reads as something else.
const POWERSHELL: readonly (readonly [string, boolean])[] = [
  // F534.
  [`New-SSMAssociation -Name ${RUNBOOK} -AutomationTargetParameterName InstanceId -Target @{Key='tag:Env';Values='prod'}`, false],
  [`Update-SSMAssociation -AssociationId a -Name ${RUNBOOK}`, false],
  [`Register-SSMTaskWithMaintenanceWindow -WindowId mw-1 -TaskType AUTOMATION -TaskArn ${RUNBOOK}`, false],
  [`Update-SSMMaintenanceWindowTask -WindowId mw-1 -TaskArn ${RUNBOOK}`, false],
  ['New-SSMAssociation -Name $doc -InstanceId i-1', false],
  ["New-SSMAssociation -Name ('AWS-Term'+'inateEC2Instance')", false],
  ['Register-SSMTaskWithMaintenanceWindow -WindowId mw-1 -TaskType AUTOMATION -TaskArn $doc', false],
  ['New-SSMAssociationFromBatch -Entry (Get-Content e.json | ConvertFrom-Json)', false],
  ['New-SSMAssociation -Name AWS-UpdateSSMAgent -InstanceId $id', true],
  ['Register-SSMTaskWithMaintenanceWindow -WindowId mw-1 -TaskType LAMBDA -TaskArn $arn', true],
  ["$e = @{Name='AWS-UpdateSSMAgent';InstanceId='i-1'}; New-SSMAssociationFromBatch -Entry $e", true],
  // F646.
  ["Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd ('a'+'ll')", false],
  ['Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd $v', false],
  ["Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd @('a'+'ll')", false],
  ['Edit-EC2SnapshotAttribute -SnapshotId s -Attribute createVolumePermission -OperationType add -GroupName $g', false],
  ['Edit-EC2ImageAttribute -ImageId a -LaunchPermission_Add $p', false],
  ['Edit-EC2ImageAttribute @p', false],
  ["Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier $id -AttributeName restore -ValuesToAdd '123456789012'", true],
  ["Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd @('123456789012')", true],
  ['Edit-EC2SnapshotAttribute -SnapshotId $s -Attribute createVolumePermission -OperationType add -UserId $account', true],
  ["$v = 'all'; Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd $v", false],
  ["$ids = '123456789012'; Edit-RDSDBSnapshotAttribute -DBSnapshotIdentifier prod -AttributeName restore -ValuesToAdd $ids", true],
  ["$p = @{Name='AWS-UpdateSSMAgent';InstanceId='i-1'}; New-SSMAssociation @p", true],
  [`$p = @{Name='${RUNBOOK}'}; New-SSMAssociation @p`, false],
  // F634.
  ["gcm -Module AWS.Tools.IdentityManagement | ? { $_.Name -like 'Rem*IAMRole' } | % { & $_ -RoleName x -Force }", false],
  ["& (Get-Command -Module AWS.Tools.IdentityManagement | ? Name -like 'Rem*IAMRole') -RoleName x", false],
  ["$c = gcm | ? { $_.Name -match '^Rem.*IAMRole$' }; & $c -RoleName x", false],
  ["(gcm -Module AWS.Tools.IdentityManagement | ? Name -like 'Rem*IAMRole').ScriptBlock.Invoke()", false],
  ['Get-Command -Module AWS.Tools.S3 2>&1 | Select-Object Name', true],
  ['Get-Command -Module AWS.Tools.S3 | Measure-Object && echo ok', true],
  ['& (Get-Command git).Source status', true],
  ['& (Get-Command -CommandType Application -Name git).Source status', true],
  ['$g = Get-Command git -ErrorAction SilentlyContinue; if ($g) { & $g status }', true],
  // F469.
  ['Send-SSMCommand -DocumentName AWS-RunShellScript -InstanceId i-1 -Parameter (Get-Content p.json | ConvertFrom-Json -AsHashtable)', false],
  ['Send-SSMCommand -DocumentName AWS-RunShellScript -InstanceId i-1 -Parameter $p', false],
  ['Start-SSMSession -Target i-1 -DocumentName AWS-StartInteractiveCommand -Parameter $p', false],
  ["$p = @{commands='yum update -y'}; Send-SSMCommand -DocumentName AWS-RunShellScript -InstanceId i-1 -Parameter $p", true],
  ["Send-SSMCommand -DocumentName AWS-RunShellScript -InstanceId $id -Parameter @{commands='yum update -y'}", true],
  // F427.
  [`$env:GH_PAGER = '${DELETE_ROLE}'; gh pr list`, false],
  ["$env:GH_PAGER = 'cat'; gh pr list", true],
]

const expectRun = (tool: string, input: Record<string, unknown>, isAllowed: boolean, files: Readonly<Record<string, string>> = {}) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 200)}${Object.keys(files).length > 0 ? ` with ${JSON.stringify(files).slice(0, 120)}` : ''}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.read', (_, e) => {
      // On Linux the engine puts the folder it runs in before C:/..., so what comes before the drive goes.
      const text = files[e.path.replace(/\\/g, '/').replace(/^\/.*\/(?=[a-z]:\/)/i, '')]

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

// F470: a definition in a file is read, so an ordinary deploy runs and one that carries a denied call does not.
const BAD = '{"containerDefinitions":[{"name":"x","command":["aws","iam","delete-role","--role-name","x"]}]}'
const BAD_IMAGE = '{"containerDefinitions":[{"name":"x","image":"amazon/aws-cli","entryPoint":["aws"],"command":["iam","delete-role"]}]}'
const GOOD = `{"containerDefinitions":[{"name":"x","image":"nginx","command":["sh","-c","echo 'hi'; nginx -g \\"daemon off;\\""]}]}`
const BUILD = JSON.stringify({ name: 'p', source: { type: 'NO_SOURCE', buildspec: `version: 0.2\nphases:\n  build:\n    commands:\n      - ${DELETE_ROLE}\n` } })
const REGISTER = 'aws ecs register-task-definition --cli-input-json file://td.json'
const FILES: readonly (readonly [string, string, string, boolean])[] = [
  [REGISTER, 'C:/repos/app/td.json', BAD, false],
  [REGISTER, 'C:/repos/app/td.json', BAD_IMAGE, false],
  [REGISTER, 'C:/repos/app/td.json', GOOD, true],
  ['aws ecs register-task-definition --family f --container-definitions "file://C:/t/td.json"', 'C:/t/td.json', BAD, false],
  ['aws batch register-job-definition --job-definition-name j --type container --container-properties file://p.json', 'C:/repos/app/p.json', '{"command":["aws","iam","delete-role"]}', false],
  ['aws codebuild create-project --cli-input-json file://p.json', 'C:/repos/app/p.json', BUILD, false],
  ['cd infra && aws ecs register-task-definition --cli-input-json file://td.json', 'C:/repos/app/infra/td.json', BAD, false],
  ['aws stepfunctions create-state-machine --name m --role-arn r --definition file://m.json', 'C:/repos/app/m.json', '{"States":{"A":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:iam:deleteRole"}}}', false],
  [REGISTER, 'C:/repos/app/other.json', BAD, true],
  ['aws codebuild update-project --cli-input-json file://p.json', 'C:/repos/app/p.json', BUILD.replace('delete-role', 'list-roles'), true],
  // A file a stricter row refuses stays refused, whatever it holds.
  [`${SEND} --parameters file://p.json`, 'C:/repos/app/p.json', '{"commands":["yum update -y"]}', false],
]

for (const [command, path, text, isAllowed] of FILES) {
  expectRun('Bash', { command }, isAllowed, { [path]: text })
  expectRun('PowerShell', { command }, isAllowed, { [path]: text })
}
