import { expect, test } from 'claude-code/testing'

// The Dec 22 fixes' patterns on long lines built to make one backtrack: each is judged well inside the hook's time.
for (const big of [
  `cat ${'a('.repeat(8_000)}`,
  `cat ${'a(((b'.repeat(12_000)}`,
  `cat a${'#'.repeat(60_000)}`,
  `cat ${'a#b^c '.repeat(10_000)}`,
  `cat ${'[[:a'.repeat(15_000)}`,
  `cat ${'[a,'.repeat(20_000)}`,
  `rg x -g "${'{a,'.repeat(5_000)}"`,
  `rg x -g "${'{a,b}'.repeat(12_000)}"`,
  `cat ${'-1'.repeat(30_000)}`,
  `sed '${'p;/a/p;'.repeat(8_000)}' x`,
  `jq '{${'env,'.repeat(15_000)}' x`,
  `jq '${'"\\\\(a'.repeat(15_000)}' x`,
  `python3 -c "${'os.environ['.repeat(6_000)}"`,
  `python3 -c "${"os.rename('a',".repeat(5_000)}"`,
  `node -e "${'print env.db_ur '.repeat(4_000)}"`,
  `cp ${'-S a -T '.repeat(7_000)} b`,
  `tar -cC a ${'-Cb c '.repeat(10_000)} x`,
  'cat <<A | x\n'.repeat(5_000),
  'startinfo $a.b.c.d.'.repeat(3_000),
  '$env:A_TOKEN | gh x\n'.repeat(3_000),
  `set ${'-o a '.repeat(12_000)}`,
  'set -o '.repeat(9_000),
  `set -${'o'.repeat(60_000)}`,
  `curl ${'-sT a '.repeat(10_000)}`,
  `curl -${'T'.repeat(60_000)}`,
  `gh api -${'F'.repeat(60_000)}`,
  `curl -F ${'a[]'.repeat(20_000)}`,
  `sftp x <<< '${'put a '.repeat(10_000)}'`,
  `aws s3 ${'--profile p '.repeat(5_000)} cp a s3://b`,
  'aws s3 cp s3://b/a c;'.repeat(2_500),
  `aws ecr ${'--region a '.repeat(6_000)}`,
  `rclone sync a r:b ${"--exclude '*.a' ".repeat(4_000)}`,
  `gsutil rsync -r -x '${'a.*|'.repeat(12_000)}' a gs://b`,
  `docker inspect -f '${'json . '.repeat(8_000)}' a`,
  // Second batch, F85's redirections first.
  `cat < ${'"a'.repeat(30_001)}`,
  `cat < ${'\\\\"'.repeat(20_000)}`,
  `cat ${"<'a\"".repeat(15_000)}`,
  `cat $f; ${'a= "b '.repeat(10_000)}`,
  `cat <${' '.repeat(60_000)}x`,
  `mapfile a ${'< <('.repeat(12_000)}`,
  `vault write ${'auth/'.repeat(12_000)}`,
  `aws ecr get-login-password${' 2>'.repeat(15_000)}`,
  `aws ecr get-login-password ${'aws ecr get-login-password 2>x '.repeat(1_500)}`,
  `python3 -c "${'kms get_parameter '.repeat(3_500)}"`,
  `python3 -c "${'assume_role'.repeat(5_000)}"`,
  `terraform output ${'aB-c.'.repeat(12_000)}`,
  `terraform output ${'dbPass- '.repeat(6_000)}`,
  `sed -i.a s/a/b/ ${'a.b '.repeat(12_000)}`,
  `tar -cf x ${'a.b '.repeat(12_000)}`,
  `fd ${'-H '.repeat(15_000)} -x`,
  `EDITOR=a sops ${'EDITOR '.repeat(8_000)}`,
  `printf ${'a\\\\n'.repeat(15_000)} | xargs cat`,
  // Third batch.
  `find ${'a '.repeat(20_000)} | xargs cat`,
  `find . ${'! -name a -o '.repeat(4_000)} | xargs cat`,
  `find . ${'\\( '.repeat(15_000)} | xargs cat`,
  `find . ${'( -a '.repeat(12_000)} | xargs cat`,
  `rg --files ${'-g !a '.repeat(9_000)} | xargs cat`,
  `fd ${'-E a '.repeat(12_000)} -x cat`,
  `env ${'>"a'.repeat(20_000)} | wc`,
  `env ${'> '.repeat(30_000)} | wc`,
  `docker run ${'-v ~/a:/b '.repeat(6_000)} cat /b/c`,
  `docker run -${'v'.repeat(60_000)} cat`,
  `docker run -v ~/.a:/b x ${'-w/'.repeat(18_000)} cat /b`,
  `docker run${[...'abcdefghijklmnop'].map((name, i, all) => ` -v "~/${` /${all[i + 1]}x`.repeat(12)}:/${name}x"`).join('')} x cat /ax`,
  'subst k: /a;'.repeat(5_000),
  `git ${"-c alias.x='!a b' ".repeat(3_500)}`,
  'import-clixml networkcredential) '.repeat(1_800),
  'convertto-securestring '.repeat(2_800),
  // The review of the third batch.
  'find . -type f | xargs wc -l; '.repeat(2_000),
  Array.from({ length: 1_500 }, (_, i) => `find . -type f | xargs a${i} x; `).join(''),
  `${'find|'.repeat(12_000)}xargs wc`,
  `find . ${"| grep '.*a.*b' ".repeat(3_700)} | xargs cat`,
  `find . | grep -E '${'(a|b)?'.repeat(33)}' | xargs cat`,
  "grep 'a".repeat(7_500),
  `find . ${'-exec wc {} \\; '.repeat(3_700)}`,
  `find ${'$(pwd '.repeat(10_000)}`,
  'cat $(find . -type f) '.repeat(2_500),
  `Import-Clixml x; ${'$a='.repeat(20_000)}`,
  `Import-Clixml x; $a = getnetworkcredential(); ${'fl $b '.repeat(9_000)}`,
  `echo ${'\\"a'.repeat(20_000)} > .env`,
  `export BW_SESSION=$(bw unlock ${'--raw '.repeat(9_000)})`,
  `git rebase -${'x'.repeat(60_000)}`,
]) {
  test(`a long line is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
