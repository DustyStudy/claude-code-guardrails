import { expect, test } from 'claude-code/testing'

// Dec 26 review, fifth round: a variable set a second time, security group rules told apart by their brackets, and eksctl and sam
// deletes in code or behind an option.
const CALL = 'aws iam delete-role --role-name x'
const INGRESS = 'aws ec2 authorize-security-group-ingress --group-id sg-1'
const boto = (args: string) => `python3 -c "import boto3; boto3.client('ec2').authorize_security_group_ingress(GroupId='sg-1', ${args})"`
const node = (rule: string) =>
  `node -e "const {EC2Client,AuthorizeSecurityGroupIngressCommand}=require('@aws-sdk/client-ec2'); new EC2Client({}).send(new AuthorizeSecurityGroupIngressCommand({GroupId:'a',IpPermissions:[${rule}]}))"`
const again = (set: string) => `$P='dev'; ${set}; aws --profile $P --role-name r`

const DENIED: readonly string[] = [
  // Two rules in one call: only one of them opens SSH.
  boto(`IpPermissions=[{'IpProtocol':'tcp','FromPort':443,'ToPort':443,'IpRanges':[{'CidrIp':'0.0.0.0/0'}]},{'IpProtocol':'tcp','FromPort':22,'ToPort':22,'IpRanges':[{'CidrIp':'0.0.0.0/0'}]}]`),
  boto(`IpPermissions=[{'IpProtocol':'tcp','FromPort':22,'ToPort':22,'IpRanges':[{'CidrIp':'0.0.0.0/0','Description':'IpProtocol: icmp'}]}]`),
  node(`{IpProtocol:'tcp',FromPort:22,ToPort:22,IpRanges:[{CidrIp:'0.0.0.0/0'}]}`),
  `python3 -c "import boto3; c='0.0.0.0/0'; boto3.client('ec2').authorize_security_group_ingress(GroupId='sg-1', IpPermissions=[{'IpProtocol':'tcp','FromPort':22,'ToPort':22,'IpRanges':[{'CidrIp':c}]}])"`,
  `python3 -c "import boto3; boto3.resource('ec2').SecurityGroup('sg-1').authorize_ingress(IpProtocol='tcp', FromPort=22, ToPort=22, CidrIp='0.0.0.0/0')"`,
  `python3 -c "import subprocess; subprocess.run(['aws','ec2','authorize-security-group-ingress','--group-id','sg-1','--protocol','tcp','--port','22','--cidr','0.0.0.0/0'])"`,
  `${INGRESS} --ip-permissions '[{IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0}]},{IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]}]'`,
  `${INGRESS} --ip-permissions '[{IpRanges=[{CidrIp=0.0.0.0/0}],FromPort=443,ToPort=443,IpProtocol=tcp},{IpRanges=[{CidrIp=0.0.0.0/0}],FromPort=22,ToPort=22,IpProtocol=tcp}]'`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"icmp","FromPort":-1,"ToPort":-1,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"Protocol: icmp too"}]}]'`,
  `${INGRESS} --ip-permissions '[{"IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"FromPort=443"}],"IpProtocol":"tcp","FromPort":22,"ToPort":22}]'`,
  `${INGRESS} --ip-permissions '[{"\\u0046romPort":22,"ToPort":22,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'`,
  `${INGRESS} --protocol tcp --port 443 --cidr 10.0.0.0/8 --ip-permissions IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges='[{CidrIp=0.0.0.0/0}]'`,
  `aws ec2 authorize-security-group-ingress --cli-input-json '{"GroupId":"sg-1","IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}'`,
  // The name or a tag is no protocol.
  'aws ec2 authorize-security-group-ingress --group-name icmp-rules --protocol tcp --port 22 --cidr 0.0.0.0/0',
  `${INGRESS} --protocol tcp --port 22 --cidr 0.0.0.0/0 --tag-specifications 'ResourceType=security-group-rule,Tags=[{Key=IpProtocol,Value=tcp}]'`,
  // The internet written otherwise, or most of it.
  `${INGRESS} --protocol tcp --port 22 --cidr 0:0:0:0:0:0:0:0/0`,
  `${INGRESS} --protocol tcp --port 22 --cidr 0.0.0.0/2`,
  `${INGRESS} --protocol tcp --port 22 --cidr 2000::/3`,
  `node -e "require('child_process').execSync('eksctl delete cluster --name x')"`,
  `node -e "require('child_process').execFileSync('eksctl',['delete','cluster','--name','x'])"`,
  `python3 -c "import subprocess; subprocess.run(['eksctl','delete','cluster','--name','x'])"`,
  `python3 -c "import subprocess; subprocess.run(['sam','delete','--no-prompts'])"`,
  'python -m samcli delete --stack-name x --no-prompts',
  'python -msamcli delete --no-prompts',
  'eksctl anywhere delete cluster prod',
  'eksctl --kubeconfig local delete cluster x',
  'eksctl delete cluster --name prod -- --help',
  `python3 -c "print(['${CALL}'][0], file=open('x.sh','wt'))"; at -f x.sh now`,
  `python3 -c "print(['${CALL}'][0])" | python3`,
]

const DENIED_BASH: readonly string[] = [
  // Code piped to an interpreter from inside a construct, or with its output sent elsewhere.
  `(echo "import boto3; boto3.client('iam').delete_role(RoleName='x')" | python3)`,
  `if true; then echo "import boto3; boto3.client('iam').delete_role(RoleName='x')" | python3; fi`,
  `echo "import boto3; boto3.client('iam').delete_role(RoleName='x')" | python3 2>&1 | tail -5`,
  'P=dev; P="x iam delete-role"; aws --profile $P --role-name r',
  'P=dev; P+=" iam delete-role"; aws --profile $P --role-name r',
  'P=dev; for P in "x iam delete-role"; do aws --profile $P --role-name r; done',
  'P=dev; ((P=1)); aws --profile $P sts x',
  'P=dev R=x; P=$Q; aws --profile $P --region $R --role-name r',
  'P=dev; echo "x iam delete-role" | read P; aws --profile $P --role-name r',
  '1=dev; f() { aws --profile $1 --role-name r; }; f "x iam delete-role"',
]

const DENIED_PWSH: readonly string[] = [
  `if ($true) { "import os; os.system('aws iam delete-role --role-name x')" | python }`,
  `"import os; os.system('aws iam delete-role --role-name x')" | python 2>&1`,
  ...[
    `$P='x','iam','delete-role'`,
    `$P += 'iam','delete-role'`,
    `$P=$P,'iam','delete-role'`,
    `$P=-split 'x iam delete-role'`,
    '$P=(gc args.txt)',
    '$P=$list',
    `$p='x','iam','delete-role'`,
    `\${P}='x','iam','delete-role'`,
    `$global:P='x','iam','delete-role'`,
    `$a,$P='x','iam','delete-role'`,
    `$P,$b='x','iam','delete-role'`,
    `[array]$P='x','iam','delete-role'`,
    `[ref]$q = $P; $q.Value = 'x','iam'`,
    `$P??='x','iam','delete-role'`,
    `($P)='x','iam','delete-role'`,
    `$P <# x #> = 'x','iam','delete-role'`,
    `$P\`\n = 'x','iam','delete-role'`,
    `echo a b | % { $P = 'x','iam','delete-role' }`,
    'gc x -OutVariable P',
    'gc x -OutV P',
    'echo a -OutV P',
    `si variable:P ('x','iam','delete-role')`,
    `(gv P).Value = 'x','iam','delete-role'`,
    `echo "$($P='x','iam','delete-role')"`,
  ].map(again),
  `$P='dev'; function f { param($P) aws --profile $P --role-name r }; f 'x','iam','delete-role'`,
  `$_='dev'; ,('x','iam','delete-role') | % { aws --profile $_ --role-name r }`,
  `$R='us-east-1'; foreach ($R in @('x','iam')) { aws --region $R sts x }`,
  `Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission @(@{IpProtocol='tcp';FromPort=443;ToPort=443;IpRanges='0.0.0.0/0'},@{IpProtocol='tcp';FromPort=22;ToPort=22;IpRanges='0.0.0.0/0'})`,
  `Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission @(@{IpRanges='0.0.0.0/0';IpProtocol='tcp';FromPort=443;ToPort=443},@{IpRanges='0.0.0.0/0';IpProtocol='tcp';FromPort=22;ToPort=22})`,
  `$a = New-Object Amazon.EC2.Model.IpPermission; $a.IpProtocol='tcp'; $a.FromPort=22; $a.ToPort=22; $a.IpRanges.Add('0.0.0.0/0'); Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission $a`,
]

const ALLOWED: readonly string[] = [
  boto(`IpPermissions=[{'IpProtocol':'tcp','FromPort':443,'ToPort':443,'IpRanges':[{'CidrIp':'0.0.0.0/0'}]},{'IpProtocol':'tcp','FromPort':22,'ToPort':22,'IpRanges':[{'CidrIp':'10.0.0.0/8'}]}]`),
  boto(`IpPermissions=[{'IpProtocol':'tcp','FromPort':443,'ToPort':443,'IpRanges':[{'CidrIp':'0.0.0.0/0'}]},{'IpProtocol':'tcp','FromPort':22,'ToPort':22,'IpRanges':[{'CidrIp':f'{ip}/32'}]}]`),
  node(`{IpProtocol:'tcp',FromPort:443,ToPort:443,IpRanges:[{CidrIp:'0.0.0.0/0'}]}`),
  `${INGRESS} --ip-permissions IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges='[{CidrIp=0.0.0.0/0}]' IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges='[{CidrIp=10.0.0.0/8}]'`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"UserIdGroupPairs":[{"GroupId":"sg-2"}]}]'`,
  `${INGRESS} --protocol tcp --port 443 --cidr 0.0.0.0/0 --tag-specifications 'ResourceType=security-group-rule,Tags=[{Key=Name,Value=ssh-22}]'`,
  `${INGRESS} --protocol tcp --port 22 --cidr fc00::/7`,
  `${INGRESS} --protocol tcp --port 22 --cidr 172.16.0.0/12`,
  `python3 -c "import subprocess; subprocess.run(['eksctl','get','cluster','--name','delete'])"`,
  `python3 -c "import subprocess; subprocess.run(['sam','build'])"`,
  'python -m samcli deploy --stack-name x',
  'eksctl anywhere get cluster prod',
  'eksctl anywhere delete cluster --help',
  'sam local invoke delete',
  'sam --debug deploy --stack-name delete',
]

const ALLOWED_BASH: readonly string[] = [
  `(echo "import boto3; print(boto3.client('iam').list_roles())" | python3 2>&1 | tail -5)`,
  'if true; then aws iam list-roles 2>&1 | python3 -m json.tool > roles.json; fi',
  'for R in us-east-1 us-west-2; do echo "R: $R"; aws ec2 --region $R describe-vpcs; done',
  'for R in us-east-1 us-west-2; do echo $R; aws ec2 --region $R describe-vpcs; done',
  'P=dev R=us-east-1; aws --profile $P --region $R sts get-caller-identity',
  'P=dev R="us-east-1"; aws --profile $P --region $R sts get-caller-identity',
  'R=us-east-1; aws s3 ls s3://b-$R/x --region $R',
]

const ALLOWED_PWSH: readonly string[] = [
  `$R='us-east-1'; aws ec2 --region $R describe-instances; Write-Host "R: $R"`,
  `$P='dev'; aws --profile $p sts get-caller-identity`,
  `Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission @(@{IpProtocol='tcp';FromPort=443;ToPort=443;IpRanges='0.0.0.0/0'},@{IpProtocol='tcp';FromPort=22;ToPort=22;IpRanges='10.0.0.0/8'})`,
]

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('aws-guard: ')
      expect(answer).not.toContain('guard failed')
      expect(answer).not.toContain('could not load')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_BASH.forEach(command => judged('Bash', command, true))
ALLOWED_BASH.forEach(command => judged('Bash', command, false))
DENIED_PWSH.forEach(command => judged('PowerShell', command, true))
ALLOWED_PWSH.forEach(command => judged('PowerShell', command, false))
