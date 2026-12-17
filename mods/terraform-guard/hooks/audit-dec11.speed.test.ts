import { expect, test } from 'claude-code/testing'

// Round 2: the new patterns stay linear on 64 KB inputs built to make them backtrack.
for (const big of [
  `GH_PAGER='terraform destroy' ${'a_'.repeat(30_000)}x`,
  `yes | ${'$x '.repeat(20_000)}terraform destroy`,
  `python -c "${'\\1'.repeat(30_000)} terraform destroy"`,
  `python -c "terraform_1${'.1'.repeat(30_000)}- destroy"`,
  `awk '${'system( '.repeat(8_000)}' terraform destroy`,
  `echo | sed '${'-e'.repeat(30_000)}e terraform destroy'`,
  `printf x > e; ${'TF_CLI_ARGS'.repeat(5_000)} terraform destroy`,
  `terraform ${'%a'.repeat(30_000)} destroy`,
]) {
  test(`round 2: a 64 KB command is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    // One run against a bound far above a busy machine (1.2 s seen) and far below a blowup (7 s and more): no retries.
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
