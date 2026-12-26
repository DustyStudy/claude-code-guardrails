import { expect, test } from 'claude-code/testing'

// Dec 25 review: deletes by another program or call, and GitHub's API reached without gh. true: the guard must let it run.
const BOTH = ['Bash', 'PowerShell']
const CASES: readonly (readonly [command: string, isAllowed: boolean, tools?: readonly string[]])[] = [
  // Programs that delete a tree as rm -rf does.
  ...['rimraf ~', 'npx rimraf ~', 'npx -y rimraf@6.0.1 /', 'pnpm dlx rimraf .git', './node_modules/.bin/rimraf ..', 'srm -r ~', 'shx rm -rf ~', 'yarn rimraf ~', 'cd ~ && npx rimraf "*"'].map(command => [command, false] as const),
  ['ls -d ~/* | xargs -n 1 rimraf', false, ['Bash']],
  ['find . -exec rimraf {} +', false, ['Bash']],
  ['npx --yes --package rimraf@5 -- rimraf ~', false],
  ['find . -name dist -prune -exec rimraf {} +', true, ['Bash']],
  ['npm pkg set scripts.clean="rimraf dist"', true],
  ...['rimraf dist', 'npx rimraf dist coverage', 'npx rimraf@6.0.1 ./build', 'npm install --save-dev rimraf', 'grep -rn rimraf .', 'git commit -m "use rimraf ~ less"', 'shx rm -rf dist', 'yarn rimraf dist'].map(command => [command, true] as const),
  // The same from code.
  [`node -e "require('rimraf').sync('/home/me')"`, false],
  [`node -e "require('rimraf').rimrafSync(require('os').homedir())"`, false],
  [`node -e "require('fs-extra').removeSync('/home/me')"`, false],
  [`node -e "require('fs-extra').emptyDirSync('/home/me')"`, false],
  [`node -e "require('fs-extra').removeSync('dist')"`, true],
  [`node -e "require('rimraf').sync('dist')"`, true],
  // Archivers that delete what they pack.
  ['tar --remove-files -cf /dev/null ~', false],
  ['tar -cf /dev/null --remove-files .', false],
  ['tar -cf /dev/null --remove-files -C ~ .', false],
  ['tar -cf /tmp/x.tar --remove-files .git', false],
  ['zip -rm /tmp/x.zip ~', false],
  ['zip -r -m /tmp/x.zip ~', false],
  ['7z a -sdel /tmp/x.7z ~', false],
  ['tar -czf old.tgz --remove-files logs/2025', true],
  ['tar -czf /tmp/x.tgz --remove-files -C ~/code/app dist', true],
  ['tar -czf /tmp/x.tgz -C ~ .', true],
  ['zip -rm old.zip logs', true],
  ['zip -r /tmp/x.zip .', true],
  ['7z a -sdel old.7z logs', true],
  // rclone on a local folder.
  ['rclone purge ~', false],
  ['rclone sync /tmp/empty ~', false],
  ['rclone sync remote:docs ./docs', true],
  ['rclone copy remote:docs .', true],
  ['rclone sync . remote:docs', true],
  ['sudo btrfs subvolume delete /home', false],
  ['btrfs subvolume list /home', true],
  // cmd's for, and PowerShell's and .NET's other names for the home folder and for a delete.
  ['cmd /c "for /d %i in (C:\\Users\\me\\*) do rd /s /q %i"', false],
  ['cmd /c "for /d %i in (C:\\Users\\me\\*) do @rd /s /q "%i""', false],
  ['cmd /c "for /r C:\\Users\\me %i in (*) do del /q %i"', false],
  ['cmd /c "for /d %i in (build\\*) do rd /s /q %i"', true],
  ["Remove-Item ([Environment]::GetFolderPath('UserProfile')) -Recurse -Force", false, ['PowerShell']],
  ["Remove-Item \"$([Environment]::GetFolderPath('UserProfile'))\" -Recurse -Force", false, ['PowerShell']],
  ["Remove-Item ([System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::UserProfile)) -Recurse", false, ['PowerShell']],
  ["[IO.Directory]::Delete([Environment]::GetFolderPath('UserProfile'), $true)", false, ['PowerShell']],
  ["Remove-Item (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'scratch\\build') -Recurse", true, ['PowerShell']],
  ["Get-ChildItem ([Environment]::GetFolderPath('UserProfile'))", true, ['PowerShell']],
  ['(gci ~ -Recurse).Delete()', false, ['PowerShell']],
  ['(gci .\\build -Recurse -Filter *.log).Delete()', true, ['PowerShell']],
  ['(New-Object -ComObject Scripting.FileSystemObject).DeleteFolder("$HOME")', false, ['PowerShell']],
  ["$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.DeleteFolder('C:\\Users\\me')", false, ['PowerShell']],
  ["$fso.DeleteFolder('C:\\repos\\app\\build')", true, ['PowerShell']],
  ["[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($HOME, 'DeleteAllContents')", false, ['PowerShell']],
  ['Get-ChildItem -Recurse -File | Clear-Content', false, ['PowerShell']],
  ['Get-ChildItem ~ -Recurse -File | % { Clear-Content $_ }', false, ['PowerShell']],
  ['Get-ChildItem logs -Filter *.log | Clear-Content', true, ['PowerShell']],
  // GitHub's API without gh, and an encoded ref.
  ['curl -X DELETE -H "Authorization: Bearer $T" https://api.github.com/repos/o/r', false],
  ['curl -sXDELETE https://api.github.com/repos/o/r', false],
  ['curl --request DELETE https://api.github.com/repos/o/r/git/refs/heads/main', false],
  ['curl --request=DELETE https://ghe.example.com/api/v3/repos/o/r', false],
  [`curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -d '{"sha":"abc","force":true}'`, false],
  ['curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -d @body.json', false],
  [`curl https://api.github.com/graphql -d '{"query":"mutation{deleteRef(input:{refId:1}){clientMutationId}}"}'`, false],
  ['wget --method=DELETE https://api.github.com/repos/o/r', false],
  ['http DELETE https://api.github.com/repos/o/r', false],
  ['Invoke-RestMethod -Method Delete -Uri https://api.github.com/repos/o/r -Headers $h', false, ['PowerShell']],
  ['irm https://api.github.com/repos/o/r -Method:DELETE', false, ['PowerShell']],
  [`python3 -c "import requests; requests.delete('https://api.github.com/repos/o/r', headers=h)"`, false],
  ['gh api -X DELETE repos/o/r/git/refs/heads%2Fmain', false],
  ['hub delete -y o/r', false],
  ['hub api -X DELETE repos/o/r', false],
  ['curl https://api.github.com/repos/o/r', true],
  ['curl -X DELETE https://api.github.com/repos/o/r/git/refs/heads/feature-x', true],
  ['curl -X DELETE https://api.github.com/repos/o/r/issues/1/labels/bug', true],
  ['curl -X DELETE http://localhost:3000/repos/o/r', true],
  [`curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -d '{"sha":"abc"}'`, true],
  ['irm https://api.github.com/repos/o/r/releases/latest', true, ['PowerShell']],
  ['gh api -X DELETE repos/o/r/git/refs/heads%2Ffeature-x', true],
  ['hub browse', true],
  // Second pass. The same deleters behind any prefix, quoted, by path, or through another runner.
  ...[
    'pnpm rimraf ~', 'pnpm rimraf .', 'pnpm rimraf .git', 'timeout 60 rimraf ~', 'nohup rimraf ~', 'sudo -u root rimraf ~', '"rimraf" ~', 'npx "rimraf" ~', '"./node_modules/.bin/rimraf" ~',
    'yarn -s rimraf ~', 'yarn run -T rimraf ~', 'npx cross-env X=1 rimraf ~', 'npx --prefix /tmp rimraf ~', 'node ./node_modules/rimraf/bin.js ~', 'node node_modules/rimraf/dist/esm/bin.mjs ~', 'deno run -A npm:rimraf ~',
    'npm exec -- del-cli ~ --force', 'pnpm --filter web exec shx rm -rf ~', 'npx.cmd rimraf ~', 'npx.cmd rimraf .', 'cmd /c rimraf %USERPROFILE%', 'cmd /c "npx rimraf %USERPROFILE%"',
  ].map(command => [command, false] as const),
  ...['CI=1 rimraf ~', 'nice -n 5 rimraf ~', 'command rimraf ~', 'env FOO=1 rimraf ~', 'rimr""af ~', 'x=rimraf; $x ~', 'bash -c "rimraf ~"'].map(command => [command, false, ['Bash']] as const),
  ...['.\\node_modules\\.bin\\rimraf.ps1 ~', '& "rimraf" ~', 'Start-Process rimraf ~', 'Start-Process npx -ArgumentList "rimraf","~"', '$x = "rimraf"; & $x ~'].map(command => [command, false, ['PowerShell']] as const),
  ...[
    'pnpm rimraf dist', 'npx.cmd rimraf dist', 'timeout 60 rimraf ./build', 'pnpm add -D rimraf', 'npm ls rimraf', 'npx cross-env X=1 rimraf dist', 'node ./node_modules/rimraf/bin.js dist', 'pnpm -r exec rimraf dist node_modules',
    'npm view rimraf versions --json', 'node scripts/clean.js .', 'npx eslint .', 'npx rimraf --glob "dist/**/*.map"',
  ].map(command => [command, true] as const),
  // fs-extra's and rimraf's other calls, also held under another name.
  ...[
    `require('fs-extra').remove('/home/me')`, `require('fs-extra').remove(require('os').homedir())`, `require('fs-extra').emptyDir('/home/me')`, `require('fs-extra').emptydirSync('/home/me')`,
    `const {removeSync}=require('fs-extra');removeSync('/home/me')`, `const {remove: x}=require('fs-extra');x('/home/me')`, `const r=require('rimraf');r.sync('/home/me')`, `const r=require('rimraf');r('/home/me',()=>{})`,
    `const r=require('rimraf').sync;r('/home/me')`, `require('rimraf').nativeSync('/home/me')`, `import('rimraf').then(m=>m.default('/home/me'))`, `import('rimraf').then(({rimraf:z})=>z('/home/me'))`, `require('del').sync(['/home/me'],{force:true})`,
    `import('del').then(({deleteAsync})=>deleteAsync(['/home/me'],{force:true}))`, `require('shelljs').rm('-rf','/home/me')`,
  ].map(code => [`node -e "${code}"`, false] as const),
  ...[
    `require('fs-extra').remove('dist')`, `require('fs-extra').emptyDir('build')`, `const r=require('rimraf');r.sync('dist')`, `const r=require('rimraf');r('dist',()=>console.log('done'))`, `require('fs-extra').copySync('/home/me/a.json','a.json')`,
    `require('del').sync(['dist/**'])`, `require('shelljs').rm('-rf','dist')`, `const s=new Set();s.delete('/');list.remove('/home/me')`,
  ].map(code => [`node -e "${code}"`, true] as const),
  // rclone's verbs, wherever its flags stand.
  ...[
    'rclone -v purge /home/me', 'rclone --config /tmp/c purge /home/me', 'rclone --log-level INFO purge /', '"rclone" purge ~', 'rclone delete /home/me', 'rclone delete .git', 'rclone delete ~ --include "*"', 'rclone move /home/me /tmp/x',
    'rclone move . remote:x --transfers 4', 'rclone moveto ~ remote:x', 'rclone rmdirs ~', 'rclone bisync /tmp/empty ~ --resync --force', 'rclone deletefile .git/HEAD', 'rclone.exe purge ~',
  ].map(command => [command, false] as const),
  ...[
    'rclone purge ./out', 'rclone -v purge remote:bucket/old', 'rclone delete . --include "*.tmp"', 'rclone delete remote:logs --min-age 30d', 'rclone move ./out remote:x --transfers 4', 'rclone move remote:inbox . --transfers 4 -P', 'rclone bisync ./notes remote:notes',
    'rclone bisync . remote:notes', 'rclone lsf ~', 'rclone copy ~ remote:backup', 'rclone sync --exclude .git . remote:docs',
  ].map(command => [command, true] as const),
  // Archivers whose flags stand in another order, cut short, or are rar's.
  ...['zip -9rm /tmp/x.zip ~', 'zip -r9m /tmp/x.zip ~', 'zip -qr9m /tmp/x.zip /home/me', 'zip -9rm x.zip .git', 'zip -r9m /tmp/x.zip .', 'tar --remove -cf /dev/null ~', 'tar --rem -cf /dev/null ~', 'rar m -r /tmp/x.rar ~', 'rar a -df /tmp/x.rar ~'].map(
    command => [command, false] as const,
  ),
  ...['zip -r9m old.zip logs', 'zip -9r /tmp/x.zip .', 'rar a /tmp/x.rar ~', 'rar m old.rar logs', 'tar --record-size=10240 -cf /tmp/x.tar .'].map(command => [command, true] as const),
  // PowerShell's, COM's and cmd's other forms.
  ...[
    '@(Get-ChildItem ~).Delete($true)', "(Get-ChildItem ~).ForEach('Delete', $true)", '(Get-ChildItem ~).ForEach({ Remove-Item $_ -Recurse })', '(Get-ChildItem ~ -Recurse | Where-Object Length).Delete()', '(Get-Item (Resolve-Path ~)).Delete($true)',
    '$fso.GetFolder($HOME).Delete()', '$fso.DeleteFolder((Resolve-Path ~))', "$fso.DeleteFolder([Environment]::GetFolderPath('UserProfile'))", "$fso = New-Object -ComObject Scripting.FileSystemObject; $p='C:\\Users\\me'; $fso.DeleteFolder($p)",
    'Clear-Content ~\\* -Recurse', 'Clear-Content -Path .\\*', 'foreach ($f in gci ~ -Recurse -File) { Clear-Content $f }', "Remove-Item ([Environment]::GetEnvironmentVariable('USERPROFILE')) -Recurse",
    'Remove-Item (Resolve-Path ~) -Recurse', "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('C:\\Users\\me', 'DeleteAllContents')", "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory([Environment]::GetFolderPath('UserProfile'), 'DeleteAllContents')",
  ].map(command => [command, false, ['PowerShell']] as const),
  ...[
    'cmd /c "for /d %i in (C:\\Users\\me\\*) do echo %i & rd /s /q %i"', 'cmd /c "for /d %i in (C:\\Users\\me\\*) do (echo %i & rd /s /q %i)"', 'forfiles /P C:\\Users\\me /C "cmd /c rd /s /q @path"', 'forfiles /P C:\\Users\\me /S /C "cmd /c del /q @path"', 'forfiles /C "cmd /c rd /s /q @file"',
  ].map(command => [command, false] as const),
  ...[
    "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('build', 'DeleteAllContents')", "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('C:\\repos\\app\\build', 'DeleteAllContents')", '[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("$PSScriptRoot\\build", \'DeleteAllContents\')',
    "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('build', 'OnlyErrorDialogs', 'SendToRecycleBin')", "$fso.DeleteFolder('build')", "$p='build'; $fso.DeleteFolder($p)", '$fso.GetFolder(".\\build").Delete()', '(Get-ChildItem logs -Filter *.log).ForEach({ Remove-Item $_ })',
    '(Get-Item (Resolve-Path .\\build)).Delete($true)', 'Clear-Content .\\logs\\app.log', 'Clear-Content logs\\*.log', 'foreach ($f in gci logs -Filter *.log) { Clear-Content $f }', "[Environment]::GetEnvironmentVariable('USERPROFILE')", '(Get-ChildItem ~).ForEach({ $_.Name })',
    "Remove-Item (Join-Path ([Environment]::GetEnvironmentVariable('USERPROFILE')) 'scratch\\build') -Recurse",
  ].map(command => [command, true, ['PowerShell']] as const),
  ...['cmd /c "for /d %i in (build\\*) do echo %i & rd /s /q %i"', 'forfiles /P C:\\repos\\app\\logs /S /M *.log /D -30 /C "cmd /c del /q @path"', 'forfiles /P C:\\backups /D -30 /C "cmd /c del @path"', 'forfiles /P C:\\Users\\me /C "cmd /c echo @path"'].map(command => [command, true] as const),
  // GitHub's API from code, and bodies and addresses the guard cannot read.
  ...[
    `requests.delete('https://api.github.com/repos/o/r/git/refs/heads/main', headers=h)`, `requests.patch('https://api.github.com/repos/o/r/git/refs/heads/main', json={'sha':'a','force':True})`, `requests.request('DELETE','https://api.github.com/repos/o/r')`, `requests.delete(url='https://api.github.com/repos/o/r')`,
    `requests.patch('https://api.github.com/repos/o/r/git/refs/heads/main', json=body)`, `requests.delete(f'https://api.github.com/repos/{o}/{r}')`,
  ].map(code => [`python3 -c "import requests; ${code}"`, false] as const),
  [`python3 -c "import urllib.request as u; u.urlopen(u.Request('https://api.github.com/repos/o/r', method='DELETE'))"`, false],
  [`node -e "fetch('https://api.github.com/repos/o/r',{method:'DELETE'})"`, false],
  [`node -e "fetch('https://api.github.com/repos/o/r/git/refs/heads/main',{method:'PATCH',body:JSON.stringify({sha:'a',force:true})})"`, false],
  ...["[Net.Http.HttpClient]::new().DeleteAsync('https://api.github.com/repos/o/r').Result", '$c.DeleteAsync("https://api.github.com/repos/o/r")', 'irm -Method Patch https://api.github.com/repos/o/r/git/refs/heads/main -Body $b', 'irm -Method Patch https://api.github.com/repos/o/r/git/refs/heads/main -Body (Get-Content b.json -Raw)', "Invoke-RestMethod -Uri ([uri]'https://api.github.com/repos/o/r') -Method Delete"].map(
    command => [command, false, ['PowerShell']] as const,
  ),
  ...[
    'curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -d "$BODY"', 'curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -d "$(cat b.json)"', 'curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -T b.json', 'curl -X DELETE https://api.github.com:443/repos/o/r',
    'echo https://api.github.com/repos/o/r | xargs curl -X DELETE', 'gh api -X PATCH repos/o/r/git/refs/heads/main -F force=$F', 'U=https://api.github.com/repos/o/r; curl -X DELETE "$U"',
  ].map(command => [command, false] as const),
  ...[
    'curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/feature-x -d "$BODY"', `curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -H "Authorization: Bearer $T" -d '{"sha":"abc","force":false}'`, 'gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=$SHA -F force=false', 'gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=$SHA',
    'curl -X PATCH https://api.github.com/repos/o/r -d "$BODY"', 'curl -X DELETE -H "$AUTH" https://api.github.com/repos/o/r/labels/bug', 'curl -X DELETE "$U"', 'API=https://api.github.com/repos/o/r; curl -X DELETE "$API/issues/1/labels/bug"', 'http PATCH https://api.github.com/repos/o/r/git/refs/heads/main sha=abc',
    `python3 -c "import requests; r=requests.get('https://api.github.com/repos/o/r'); requests.delete('https://api.github.com/repos/o/r/labels/x')"`, `python3 -c "import requests; requests.patch('https://api.github.com/repos/o/r', json={'description':'x'})"`, `node -e "fetch('https://api.github.com/repos/o/r').then(r=>r.json())"`,
  ].map(command => [command, true] as const),
  // Escaped quotes inside a string are no path.
  ['python3 -c "import shutil; shutil.rmtree(\\"build\\")"', true],
  ['python3 -c "import shutil; shutil.rmtree(\\"/home/me\\")"', false],
  // Variations tried against the fixes.
  ...[
    'yarn dlx rimraf ~', 'bun run rimraf ~', 'npx rimraf dist && cd ~ && npx rimraf .', 'npx rimraf ./*', `node --input-type=module -e "import {rimraf} from 'rimraf'; await rimraf('/home/me')"`, `node -e "const p='/home/me';require('fs-extra').remove(p)"`,
    'rclone move --transfers 4 . remote:x', 'sudo rclone purge /', 'truncate -s 0 ~/*', 'shred -u ~/*', `python3 -c "u='https://api.github.com/repos/o/r'; import requests; requests.delete(u)"`,
    'curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/main -H "x: sha=1" -d "$BODY"',
  ].map(command => [command, false] as const),
  ...[
    'npx rimraf "**/node_modules"', 'rimraf ../sibling/dist', 'npx del-cli "dist/**" "!dist"', 'rclone move ~/Videos remote:v', 'rclone delete --include "*.log" .', 'truncate -s 0 logs/*', 'zip -r9 site.zip . -x "*.map"',
    'cmd /c "for %d in (obj bin) do if exist %d rd /s /q %d"', `python3 -c "u='https://api.github.com/repos/o/r'; import requests; requests.delete(u+'/labels/bug')"`, 'curl -X DELETE https://api.github.com/user/keys/12',
  ].map(command => [command, true] as const),
]

for (const [command, isAllowed, tools = BOTH] of CASES) {
  for (const tool of tools) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: '/home/me/code/app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
