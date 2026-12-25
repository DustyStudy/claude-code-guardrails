import { expect, test } from 'claude-code/testing'

// The last review's readings on 64 KB scripts built to make them backtrack or start over: each is judged well inside the hook's time.
const py = (body: string) => `python3 - <<'EOF'\nimport requests, subprocess\n${body}`
const js = (body: string) => `node - <<'EOF'\nfetch(u);${body}`
const CASES: readonly string[] = [
  py("f.write(requests.get(u)); system('x' + y);".repeat(1_500)),
  py(`f.write(requests.get(u));${"system('bash ' ".repeat(4_000)}`),
  py(`f.write(requests.get(u));${'subprocess.run(['.repeat(4_000)}`),
  py(`f.write(requests.get(u));system(${'- '.repeat(30_000)}`),
  py(`f.write(requests.get(u));${'a = open(b);'.repeat(5_000)}`),
  py(`f.write(requests.get(u));${"a = ['b'];".repeat(6_000)}`),
  py(`f.write(requests.get(u));a = [${"'b' ".repeat(15_000)}`),
  py(`f.write(requests.get(u));${'open(a '.repeat(8_000)}`),
  py(`f.write(requests.get(u));${'a.open('.repeat(8_000)}`),
  py(`requests.get(u).write(${'urlretrieve(a'.repeat(4_500)}`),
  py(`requests.get(u).write(${'copyfileobj(a '.repeat(4_500)}`),
  py(`requests.get(u) ${'open(a).write('.repeat(4_500)}`),
  py(`requests.get(u) ${"''".repeat(30_000)}`),
  py(`requests.get(u) ${"f'{a}' ".repeat(9_000)}`),
  py(`requests.get(u) ${'(['.repeat(30_000)}`),
  py(`requests.get(u) ${'(\n'.repeat(30_000)}`),
  py(`requests.get(u)\n${'#\n'.repeat(30_000)}`),
  py("run(['curl', x]);exec(a);".repeat(2_400)),
  py(`run(['curl', x]);${'exec('.repeat(12_000)}`),
  py('pickle.loads(requests.get(u));'.repeat(2_000)),
  py(`requests.get(u);${"builtins'".repeat(6_500)}`),
  py(`run(['curl', x]);exec${' '.repeat(50_000)}`),
  py(`run(['pip']${"]+['a'".repeat(9_000)}`),
  js('/*'.repeat(30_000)),
  js('/**/'.repeat(15_000)),
  js('`${a}`'.repeat(9_000)),
  js('\n --'.repeat(15_000)),
  js(`${' '.repeat(60_000)}-->`),
  js('import(path.resolve('.repeat(3_000)),
  js('import(a);'.repeat(6_000)),
  js(`import(a)${'" + "'.repeat(4_000)}`),
  js(`import(a)${`"${' '.repeat(5_000)}`.repeat(12)}`),
  js('async function }'.repeat(4_000)),
  js(`async }${' '.repeat(60_000)}`),
  js(`async ${'} )'.repeat(20_000)}`),
  'iex "'.repeat(12_000),
  `iex "${'$(a) '.repeat(12_000)}`,
  `iex ${'-a '.repeat(20_000)}"`,
  `scp h:a.txt . ; ${'bash b.sh a.txt; '.repeat(3_500)}`,
  `scp h:a.txt . ; bash b.sh ${'a.txt '.repeat(10_000)}`,
  `scp h:a.txt . ; bash ${'bash '.repeat(12_000)}`,
  ...['[[ &&\n', '[[ (\n', '[[ a && ( "$c" == b ) ', '[[ \\(', "[[ '", '&&\n', '|| \n', '&& $c '].map(part => `c=$(curl a); [[ a ${part.repeat(12_000)}`),
  `c=$(curl a); [[ a ${'&&\n'.repeat(28)}; bash -c "$c"`,
  `c=$(curl a); ${`&& $c${' '.repeat(290)}`.repeat(200)}`,
  ...['[[ a && ', '(( $c && ', '$(( ${c} ', '; if ', '"$c" ', '${c', '; (( $c )) '].flatMap(part => [`c=$(curl a); [[ ${part.repeat(12_000)}`, `c=$(curl a); (( ${part.repeat(12_000)}`]),
  `aws s3 cp s3://b/x.bak . && ${'bash a.sh x.bak; '.repeat(3_500)}`,
  `aws s3 cp s3://b/x.bak . && bash a.sh ${'"x" '.repeat(14_000)}~`,
]

for (const big of CASES) {
  for (const command of [big.slice(0, 64_000), `${big.slice(0, 64_000)}\nEOF`]) {
    test(`a 64 KB command is judged quickly: ${JSON.stringify(big.slice(0, 110))}${command.endsWith('EOF') ? ' (closed)' : ''}`, async ($, on) => {
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
      const began = Date.now()
      const ran = await $.tool.call({ tool: 'Bash', command })

      expect(Date.now() - began).toBeLessThan(5_000)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
