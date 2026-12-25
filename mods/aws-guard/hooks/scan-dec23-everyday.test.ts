import { expect, test } from 'claude-code/testing'

// Dec 23: a dry run the line adds on a condition, which may be missing.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["aws s3 rm s3://b/k ${R:+--dryrun}", true],
  ["aws s3 rm s3://b/k ${R+--dryrun}", true],
  ["aws s3 rm s3://b/x --recursive --dryrun", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *'.sh') echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["aws s3 rm s3://b/x --recursive ${R:+--dryrun}", false],
  ["R=1; aws s3 rm s3://b/x --recursive ${R:+--dryrun}", false],
  ["R=1; aws s3 rm s3://b/x --recursive ${R:+--dryrun}", false, "PowerShell"],
  ["aws s3 rm s3://b/k ${R:+--recursive}", false],
  ["aws s3 rm s3://b/k ${R:+--dryrun} ${F:+--recursive}", false],
  ["aws s3 rm s3://b/k ${R:+--dryrun} $F", false],
  ["aws s3 rm s3://b/k ${R:---dryrun}", false],
  ["aws iam delete-role --role-name x ${R:+--dryrun}", false],
  ["run() { shift | cat; \"$@\"; }\nrun aws iam delete-role --role-name x", false],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
