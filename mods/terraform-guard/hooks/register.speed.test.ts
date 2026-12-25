import { expect, test } from 'claude-code/testing'

import { unreadable } from './shell'

// Dec 8 audit: each took seconds where the rest of the guard takes milliseconds (a long a.a.a. run was read from every boundary).
for (const big of [
  `terraform plan ${'a.'.repeat(30_000)}`,
  `terraform plan ${'a-'.repeat(30_000)}`,
  'a(){'.repeat(16_000),
  'function a {'.repeat(5_000),
  `docker run ${'terraform '.repeat(6_500)}`,
  `docker run ${'x/terraform -h '.repeat(4_000)}hashicorp/terraform destroy -auto-approve`,
  'alias tf=terraform; '.repeat(3_000),
  `TF_CLI_ARGS=${'+'.repeat(60_000)} terraform apply tfplan`,
  `set -a; ${'eval $x; '.repeat(6_000)}terraform destroy`,
  // Found in the Dec 8 hostile review: each function definition was read over the whole command.
  'tf(){ terraform; }; '.repeat(3_000),
  'a(){ terraform; }; b(){ terraform; }; '.repeat(1_500),
  'function tf { terraform }; '.repeat(2_300),
  Array.from({ length: 3_000 }, (_, i) => `f${i}(){ terraform; }; `).join(''),
  `docker run img ${'sh -c "a;b" '.repeat(5_000)}`,
  `docker run ${'$X '.repeat(20_000)}destroy`,
  `awk '${'/a|b/ '.repeat(10_000)}'`,
  `sed '${'1e '.repeat(20_000)}'`,
  // Codex confirm pass: every place a wrapper's call names terraform is read, up to the most that are.
  `sudo ${'terraform '.repeat(16)}${'x '.repeat(31_000)}`,
  `ssh -l ${'terraform '.repeat(16)}${'destroy '.repeat(7_000)}`,
  // Dec 22 scan: values and flags followed through the line, and a verb looked for after each =.
  `awk 'system(terraform ${'=x'.repeat(30_000)}'`,
  `${'V+=$V; '.repeat(8_000)}terraform destroy $V`,
  `terragrunt ${'--a state '.repeat(6_000)}`,
  `${'TF_CLI_ARGS=destroy; '.repeat(1_400)}${'terraform apply p; '.repeat(1_500)}`,
  'yes | (terraform apply $P '.repeat(2_300),
  '{ terraform apply $P; }; '.repeat(2_600),
  `V=a; V=b; V=c; ${'V+=$V$V$V; '.repeat(5_500)}terraform destroy $V`,
  `V=a; V=b; V=c; terraform destroy ${'$V'.repeat(30_000)}`,
  `terragrunt ${'--a apply '.repeat(6_500)}`,
  `psql -c '${'\\aa'.repeat(20_000)}'`,
  // Dec 22 scan, second list: every apply read the whole line again, and a line's words read as a command of their own.
  `terraform destroy -auto-approve; exit; x(){ terraform; }; ${Array.from({ length: 2_500 }, (_, i) => `tofu apply a${i}; `).join('')}`,
  Array.from({ length: 1_200 }, (_, i) => `ansible a -a 'cd x${i};terraform destroy'; `).join(''),
  `terragrunt run --all destroy ${'--a --no-auto-approve '.repeat(2_500)}`,
  `terraform apply p; terraform plan -out=q; ${'( '.repeat(20_000)}`,
  `mcp ${'subprocess system '.repeat(3_500)}`,
  // The hostile review of that list: each of an init's words read the whole call again, and a pipeline looked for from each apply.
  `terraform init ${Array.from({ length: 6_000 }, (_, i) => `-x${i} y `).join('')}`,
  `terraform plan -out=p ${'| terraform apply q '.repeat(3_000)}`,
  `terraform apply p; terraform plan -out=q; ${'(a) | '.repeat(9_000)}`,
  `tf ${'$X[-] '.repeat(9_000)}-auto-approve`,
  `pssh ${'terraform apply p '.repeat(1_700)}`,
  `bundle exec ${'bundle exec '.repeat(4_000)}terraform destroy`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    // One run against a bound far above a busy machine (1.2 s seen) and far below a blowup (7 s and more): no retries.
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

test('a line of many sed words is read in linear time', () => {
  const start = performance.now()
  expect(unreadable('echo ' + 'sed -e p '.repeat(7000))).toBeUndefined()
  expect(performance.now() - start).toBeLessThan(1500)
})

// Read before any length check: the search for an import started again at every blank line.
for (const code of ['\n'.repeat(200_000), ' \n'.repeat(100_000), 'exec '.repeat(40_000), `terraform','apply','${'x'.repeat(200_000)}`]) {
  test(`a long code value is judged quickly: ${JSON.stringify(code.slice(0, 20))}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: ['mcp__shell__run'] }, () => ({ result: {} as never }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'mcp__shell__run', code: `${code}terraform destroy` } as never)

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
