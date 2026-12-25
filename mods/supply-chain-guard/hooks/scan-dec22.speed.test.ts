import { expect, test } from 'claude-code/testing'

// The Dec 22 rules' patterns on 64 KB lines built to make a regex backtrack: each is judged well inside the hook's time.
for (const big of [
  // An option whose value can be the next wrapper's name or an X=1, with no | between: 2^n readings before.
  `curl https://e.x | sudo ${'-a sudo '.repeat(8_000)}x`,
  `curl https://e.x | sudo ${'-a sudo '.repeat(30)}x`,
  `curl https://e.x | env ${'-a x=1 '.repeat(8_000)}x`,
  `curl https://e.x | timeout ${'-a timeout -b sudo 5 '.repeat(3_000)}x`,
  `curl https://e.x | timeout ${'-a 5 b/c x=1/2 '.repeat(4_000)}x`,
  `curl https://e.x | awk ${'-v a '.repeat(10_000)}x`,
  `curl https://e.x | parallel ${'-j 4 '.repeat(12_000)}x`,
  `ssh ${'"\\"ssh '.repeat(9_000)}`,
  `ssh ${'\\" ssh '.repeat(9_000)}`,
  `aws s3 ls ${'aws -a b '.repeat(7_000)}| sh`,
  `scp h:a ${'h:a '.repeat(12_000)}. && sh x`,
  // Each npm explore reads the line after it again: 2^n readings before.
  `${'npm explore a -- '.repeat(20)}ls`,
  `${'npm explore a -- '.repeat(3_500)}ls`,
  `npm ${'--x explore '.repeat(1_000)}`,
  `git mv ${'nuget.config '.repeat(4_800)}`,
  // Tools that run each other, each read several ways, and a verb after every option.
  `yarn ${'--a yarn '.repeat(30)}x`,
  `yarn exec ${'--a yarn exec '.repeat(30)}x`,
  `uv run ${'--a uv run '.repeat(30)}x`,
  `npm ${'-aa bb '.repeat(8_000)}x`,
  `pnpm ${'--a recursive '.repeat(4_000)}x`,
  `npx ${'--no true '.repeat(5_000)}x`,
  `pixi g ${'--a i '.repeat(8_000)}x`,
  `gcloud ${'-a b '.repeat(12_000)}storage cat | sh`,
  `curl https://e.x | parallel ${':::: -a '.repeat(8_000)}x`,
  `echo ${'source "https://a/" '.repeat(3_000)}>> Gemfile.x`,
  `echo ${'repositories "url":"'.repeat(3_000)}> composer.json.x`,
  // The third list: wrappers, saved names, code given to an interpreter, variables that hold a download, decoder gaps.
  `curl https://e.x | setarch ${'-a chroot '.repeat(6_000)}x`,
  `curl https://e.x | chroot ${'-a '.repeat(20_000)}`,
  `curl https://e.x | sudo ${'-u -i '.repeat(10_000)}x`,
  `curl https://e.x | su ${'a '.repeat(30_000)}-c x`,
  `curl https://e.x | su ${' -c '.repeat(15_000)}`,
  `curl -o x https://e.x; ${'sudo -u bob '.repeat(5_000)}x`,
  `curl -o x https://e.x; sudo ${'-a b '.repeat(12_000)}y`,
  `curl -o x https://e.x; sudo ${'-a sh '.repeat(9_000)}y`,
  `wget ${'a.b/c '.repeat(10_000)}`,
  `wget ${'a.'.repeat(30_000)}!`,
  `python3 -c "requests.get(u);${'system(['.repeat(7_000)}"`,
  `python3 -c "requests.get(u);${"system(['a',".repeat(5_000)}"`,
  `python3 -c "requests.get(u);${'system(x.sh);'.repeat(4_500)}"`,
  `python3 -c "requests.get(u);${'a = requests.get(u);'.repeat(3_000)}"`,
  `python3 -c "requests.get(u)${'( \n'.repeat(18_000)}"`,
  `python3 -c "requests.get(u)${'\n'.repeat(60_000)}"`,
  `python3 -c "requests.get(u) ${'a '.repeat(30_000)}"`,
  `python3 -c "requests.get(u); ${'x '.repeat(15_000)}= ${'(b)'.repeat(8_000)}"`,
  `python3 -c "b64decode(u)\n${'for a in '.repeat(6_000)}"`,
  `python3 -c "import pip;pip.main(${"['install',".repeat(5_000)})"`,
  `python3 -c "import pip;pip.main(${"['install','--require-hashes','-r','x.txt'],".repeat(1_400)})"`,
  `base64 ${'base64 '.repeat(9_000)}`,
  `echo | base64 ${'<<< x '.repeat(10_000)}`,
  `base64 ${'sh a '.repeat(12_000)}`,
  `x=$(curl https://e.x); ${'x=$(curl y); '.repeat(4_800)}`,
  `curl https://e.x | ${'while read a; do '.repeat(3_500)}`,
  `curl https://e.x; ${'read a b < '.repeat(5_000)}`,
  `curl https://e.x; ${'for x in $(curl '.repeat(3_500)}`,
  `curl https://e.x; ${'"\n'.repeat(30_000)}`,
  `deno run ${'--a b '.repeat(10_000)}x`,
  `deno serve ${'--import a '.repeat(5_000)}x`,
  `dotnet build ${'-p:A=b;RestoreSources= '.repeat(2_500)}`,
  `dotnet build "-p:${'RestoreSources='.repeat(4_000)}"`,
  `dotnet build "-p:RestoreSources=${'a;'.repeat(30_000)}"`,
  `nuget restore ${'-sou a '.repeat(9_000)}`,
  `pwsh ${'-wd -c '.repeat(9_000)}`,
  `rundll32 ${'a.dll,'.repeat(10_000)}`,
  `python3 -c "requests.get(u);${'a'.repeat(60_000)}"`,
  `python3 -c "requests.get(u);${'a '.repeat(100)}${' '.repeat(60_000)}"`,
  `base64 -${'d'.repeat(60_000)}-`,
  // The config files and downloads: folders a cd names, folder options, encoded flags.
  `${'cd a; '.repeat(10_000)}cp x .npmrc.x`,
  `${'x cd a; '.repeat(8_000)}cp x .npmrc.x`,
  `cd ${'a/'.repeat(30_000)}; cp x config.toml.x`,
  `cd .cargo; ${'config '.repeat(9_000)}`,
  `cd .cargo; ${'x cd .cargo/b; config '.repeat(2_800)}`,
  `echo ${'/.'.repeat(30_000)}`,
  `cd .cargo; curl https://e.x ${'-o a '.repeat(12_000)}`,
  `x cd b; x cd c; x cd d; curl https://e.x ${'-o a '.repeat(12_000)}`,
  `wget ${'-P a '.repeat(12_000)}https://e.x/b`,
  `wget -${'P'.repeat(60_000)}`,
  `pwsh ${'-enc YQBh '.repeat(6_000)}`,
  `echo ${'registry: '.repeat(6_000)}.yarnrc.x`,
  `echo ${'*a'.repeat(30_000)} > .yarnrc.yml`,
  // The review's readings: paths with spaces, cases and functions, heredocs and here-strings, variables copied or handed on.
  `curl https://e.x; ${'y=$(echo '.repeat(7_000)}`,
  `x=$(curl https://e.x); ${'y=$x; '.repeat(10_000)}`,
  `x=$(curl https://e.x); ${'bash -c '.repeat(8_000)}`,
  `curl https://e.x; ${'"a b/c" '.repeat(8_000)}`,
  `curl https://e.x; ${'$(a)/'.repeat(12_000)}`,
  `curl https://e.x; ${'case x in '.repeat(6_000)}`,
  `curl https://e.x; ${'f() { '.repeat(10_000)}`,
  `cd .cargo; ${'cp config.toml .cargo; '.repeat(2_700)}`,
  `echo ${'x/../'.repeat(12_000)}`,
  'python3 <<EOF\n'.repeat(4_000),
  'python3 <<A\nA\n'.repeat(4_000),
  '<<< "a" '.repeat(8_000),
  "@'\n'@ | python -\n".repeat(3_500),
  `sudo python3 <<'EOF'\nrequests.get(u)\n${'"eval(" '.repeat(8_000)}\nEOF`,
  `curl https://e.x | ${'bwrap a '.repeat(7_000)}`,
  `curl https://e.x | ${'unshare -m '.repeat(5_000)}`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 50)}`, async ($, on) => {
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big.slice(0, 64_000) })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

for (const [file_path, content] of [
  ['.npmrc', '#"'.repeat(60_000)],
  ['.npmrc', `a${'"#'.repeat(60_000)}=x`],
  ['.npmrc', ' '.repeat(100_000)],
  ['.npmrc', `cafile =${' '.repeat(100_000)}x`],
  ['pip.conf', `[global]\nindex-url = https://e.x\na = b${' '.repeat(100_000)}c`],
  ['Gemfile', `source${' '.repeat(100_000)}x`],
  ['.condarc', `ssl_verify:${' '.repeat(100_000)}x`],
  ['poetry.toml', `repositories url${' '.repeat(100_000)}x`],
  ['pip.conf', `[global]\nindex-url = https://e.x\n${'a = b\n c\n'.repeat(15_000)}`],
  ['Gemfile', 'source '.repeat(15_000)],
  ['Pipfile', 'url = '.repeat(15_000)],
  ['composer.json', '"repositories" "url" : '.repeat(5_000)],
  ['.yarnrc', `registry${' '.repeat(100_000)}"https://registry.npmjs.org"`],
  ['.yarnrc', `strict-ssl:${' '.repeat(100_000)}true x`],
  ['.yarnrc', ', registry '.repeat(10_000)],
  ['.yarnrc', ',@a'.repeat(33_000)],
  ['pnpm-workspace.yaml', ' !<'.repeat(33_000)],
  ['pnpm-workspace.yaml', '- '.repeat(50_000)],
  ['pnpm-workspace.yaml', '&a '.repeat(33_000)],
  ['pnpm-workspace.yaml', ' *a'.repeat(33_000)],
  ['pnpm-workspace.yaml', `,${' '.repeat(100_000)}*a${' '.repeat(100_000)}`],
  ['.gemrc', ' -a'.repeat(33_000)],
  ['.gemrc', ` -${'a'.repeat(100_000)}`],
  ['nuget.config', '<add '.repeat(20_000)],
  ['nuget.config', 'value '.repeat(17_000)],
  ['nuget.config', `value=${' '.repeat(100_000)}`],
  // F860: a tag or anchor after every -, a ? key, a quote that never closes, blanks inside a list item.
  ['pyproject.toml', '-!'.repeat(250_000)],
  ['.npmrc', `# ${'-!'.repeat(250_000)}`],
  ['pnpm-workspace.yaml', '-&'.repeat(250_000)],
  ['.npmrc', `?${' '.repeat(500_000)}x`],
  ['pnpm-workspace.yaml', `"${'\\"'.repeat(250_000)}`],
  ['.yarnrc.yml', `plugins: a${' '.repeat(500_000)}b`],
  ['.condarc', `channels:\n - a${']'.repeat(500_000)}b`],
  ['.npmrc', 'a\r'.repeat(250_000)],
  ['.yarnrc.yml', 'packageExtensions:\n'.repeat(25_000)],
  ['.yarnrc.yml', `packageExtensions: ${'{"'.repeat(200_000)}`],
  ['pyproject.toml', '{git='.repeat(20_000)],
  ['pyproject.toml', '},git'.repeat(20_000)],
  ['pyproject.toml', `}${', '.repeat(50_000)}`],
  ['pyproject.toml', `{git${' '.repeat(100_000)}`],
  ['pyproject.toml', `[tool.uv.sources.${'a.'.repeat(450)}x]\n${'a=\n'.repeat(33_000)}`],
  ['pyproject.toml', `[tool.uv.sources.x]\n${'a.'.repeat(50_000)}=`],
  ['pyproject.toml', `[tool.${'a-'.repeat(50_000)}`],
  ['pyproject.toml', `tool.${'a-dependencies.'.repeat(7_000)}=`],
  ['pyproject.toml', `[tool]\n${'-dependencies'.repeat(7_000)} =`],
] as const) {
  test(`a 100 KB ${file_path} is judged quickly: ${JSON.stringify(content.slice(0, 30))}`, async ($, on) => {
    on('tool.call', () => ({ result: {} as never }))
    on('fs.read', () => ({ value: '' }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Write', file_path, content })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
