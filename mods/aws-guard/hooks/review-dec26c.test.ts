import { expect, test } from 'claude-code/testing'

// Dec 26 review, fourth round: a management port opened to the world, stacks and clusters deleted, words xargs puts in place, and
// everyday reads that were refused (a profile or region from a variable, an indexed value printed by inline code).
const CALL = 'aws iam delete-role --role-name x'
const INGRESS = 'aws ec2 authorize-security-group-ingress --group-id sg-1'
const PRINTS = `print(['${CALL}'][0])`

const DENIED: readonly string[] = [
  `${INGRESS} --protocol tcp --port 22 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port 3389 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port 0-65535 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port=20-30 --cidr=0.0.0.0/0`,
  `${INGRESS} --protocol all --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol -1 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port "$P" --cidr 0.0.0.0/0`,
  `${INGRESS} --ip-permissions 'IpProtocol=tcp,FromPort=3389,ToPort=3389,Ipv6Ranges=[{CidrIpv6=::/0}]'`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"tcp","FromPort":3000,"ToPort":4000,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'`,
  `aws ec2 modify-security-group-rules --group-id sg-1 --security-group-rules 'SecurityGroupRuleId=sgr-1,SecurityGroupRule={IpProtocol=tcp,FromPort=22,ToPort=22,CidrIpv4=0.0.0.0/0}'`,
  `python3 -c "import boto3; boto3.client('ec2').authorize_security_group_ingress(GroupId='sg-1', IpProtocol='tcp', FromPort=22, ToPort=22, CidrIp='0.0.0.0/0')"`,
  'aws cloudformation delete-stack --stack-name x',
  'aws cloudformation delete-stack-set --stack-set-name x',
  'aws cloudformation delete-stack-instances --stack-set-name x --regions us-east-1 --no-retain-stacks',
  `python3 -c "import boto3; boto3.client('cloudformation').delete_stack(StackName='x')"`,
  'eksctl delete cluster --name prod',
  'eksctl --verbose 4 delete nodegroup --cluster c --name n',
  'sudo eksctl delete cluster -f c.yaml',
  'eksctl "$OP" cluster --name prod',
  'sam delete --stack-name x --no-prompts',
  // What a loosening must not let through: the variable's value decides which word is the service.
  'P=dev; aws --profile $P iam delete-role --role-name x',
  'R=us-east-1; aws --region $R ec2 iam delete-role --role-name x',
  'aws --profile $P sts get-caller-identity',
  'IFS=-; R=x-iam; aws --region $R ec2 describe-instances',
  `cat r | xargs -I{} sh -c 'aws --region {} ec2 describe-instances'`,
  'cat r | xargs -I{} aws {} --region {} describe-instances',
  'for O in delete-role x; do aws iam $O --role-name x; done',
  // Printed text that something runs, and code that runs what the index names.
  `python3 -c "${PRINTS}" | sh`,
  `python3 -c "${PRINTS}" | ssh host`,
  `python3 -c "${PRINTS}" | at now`,
  `python3 -c "print(['${CALL}'][0], file=open('x','w'))"; . x`,
  `python3 -c "import os; os.system(['${CALL}'][0])"`,
  `python3 -c "import subprocess; subprocess.run([c[0], 'iam', 'delete-role'])"`,
  `python3 -c "import sys; print(open(sys.argv[1]).read())" x; ${CALL}`,
  `python3 -c "print(d['a'])"; aws[2] iam delete-role --role-name x`,
]

const DENIED_BASH: readonly string[] = [
  `echo rb | xargs -I{} aws s3 {} s3://b --force`,
  `echo rb | xa''rgs -I{} aws s3 {} s3://b --force`,
  'echo delete-role | xargs -I{} aws iam {} --role-name x',
  'echo iam | xargs -I{} aws {} delete-role --role-name x',
  'echo x | xargs -I{} aws iam delete-role --role-name {}',
  `echo 'ls@${CALL}' | tr @ '\\n' | sh`,
  `echo 'x eman-elor-- elor-eteled mai swa' | rev | sh`,
  `aws iam \\\n  delete-role \\\n  --role-name x`,
  'aws[2] iam delete-role --role-name x',
  '$AWS $(echo iam delete-role) --role-name x',
  '$(which aws) $(echo iam) $(echo delete-role) --role-name x',
  `awk 'BEGIN{c="aws"; system(c " iam delete-role --role-name x")}'`,
]

const DENIED_PWSH: readonly string[] = [
  'Remove-CFNStack -StackName x -Force',
  `Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission @{IpProtocol='tcp';FromPort=22;ToPort=22;IpRanges='0.0.0.0/0'}`,
  `$p = @{IpProtocol='tcp';FromPort=3389;ToPort=3389;IpRanges='0.0.0.0/0'}; Grant-EC2SecurityGroupIngress -GroupId sg-1 -IpPermission $p`,
  `$i = (echo delete-role); aws iam $i --role-name x`,
  `$i = (${CALL})`,
]

const ALLOWED: readonly string[] = [
  `${INGRESS} --protocol tcp --port 443 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port 80-443 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port 22 --cidr 10.0.0.0/8`,
  `${INGRESS} --protocol tcp --port 22 --cidr "$MYIP/32"`,
  `${INGRESS} --protocol icmp --port -1 --cidr 0.0.0.0/0`,
  `${INGRESS} --protocol tcp --port 22 --source-group sg-2`,
  `${INGRESS} --ip-permissions '[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]'`,
  `${INGRESS} --protocol tcp --port 22 --cidr 0.0.0.0/0 --dry-run`,
  'aws ec2 revoke-security-group-ingress --group-id sg-1 --protocol tcp --port 22 --cidr 0.0.0.0/0',
  'aws ec2 authorize-security-group-egress --group-id sg-1 --protocol all --cidr 0.0.0.0/0',
  'aws cloudformation deploy --stack-name x --template-file t.yml',
  'aws cloudformation delete-change-set --change-set-name c',
  'aws cloudformation describe-stacks',
  'eksctl create cluster --name delete',
  'eksctl get cluster --name x',
  'eksctl delete cluster --help',
  'sam deploy --stack-name x',
  'sam logs -n delete',
  'P=dev; aws --profile $P sts get-caller-identity',
  'R=us-east-1; aws ec2 --region $R describe-instances',
  'aws --profile "$P" sts get-caller-identity',
  'cat r.txt | xargs -I{} aws --region {} ec2 describe-instances',
  'cat r.txt | xargs -n 1 -I {} aws --region {} --profile {} ec2 describe-instances',
  `python3 -c "import sys; print(open(sys.argv[1]).read())" x`,
  `python3 -c "import json,sys; d=json.load(sys.stdin); print(d['Stacks'][0]['Outputs'])"`,
  `aws sts get-caller-identity | python3 -c "import json,sys; print(json.load(sys.stdin)['Account'])" | head -1`,
  `node -e "console.log(process.argv[1])" x`,
]

const ALLOWED_BASH: readonly string[] = [
  'for R in us-east-1 us-west-2; do aws ec2 --region $R describe-instances; done',
  'export AWS_R=us-east-1 && aws --region ${AWS_R} sts get-caller-identity',
  'aws ec2 describe-instances \\\n  --region us-east-1',
  '$AWS $(echo iam list-roles)',
]

const ALLOWED_PWSH: readonly string[] = [
  '$i = (aws ec2 describe-vpcs | ConvertFrom-Json).VpcId; aws ec2 describe-vpcs --vpc-ids $i',
  '(aws ec2 describe-vpcs | ConvertFrom-Json).VpcId',
  `$R='us-east-1'; aws ec2 --region $R describe-instances`,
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
