import { expect, test } from 'claude-code/testing'

// Dec 23, the last independent review: ordinary scripts written and run with arguments, and a loop that writes files.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [[ $# -gt 0 ]]; do\n  case \"$1\" in\n    --env) E=\"$2\"; shift 2 ;;\n    --tag) T=\"$2\"; shift 2 ;;\n    *) echo \"unknown $1\"; exit 1 ;;\n  esac\ndone\necho \"$E $T\"\nEOF\nchmod +x x.sh; ./x.sh --env dev --tag v1", true],
  ["cat > scripts/check.sh <<'EOF'\n#!/usr/bin/env bash\nset -euo pipefail\nROOT=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")/..\" && pwd)\"\nusage() { echo \"usage: $0 [--fix] [files...]\"; exit 2; }\nFIX=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --fix) FIX=--fix; shift ;;\n    -h|--help) usage ;;\n    *) break ;;\n  esac\ndone\ncd \"$ROOT\"\nnpx --no-install eslint ${FIX:+--fix} \"${@:-.}\"\nEOF\nchmod +x scripts/check.sh && ./scripts/check.sh --fix src", true],
  ["for dir in $(grep -rl --include='*.tf' source modules | xargs -n1 dirname | sort -u); do\n  {\n    echo \"    aws = { source = \\\"hashicorp/aws\\\", version = \\\"${V}\\\" }\"\n    if grep -qs hashicorp/archive \"$dir\"/*.tf; then\n      echo \"    archive = { source = \\\"x\\\" }\"\n    fi\n  } > \"$dir/o.tf\"\ndone", true],
  // The closest neighbours of the above, with what an everyday script has around them.
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    ?*) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *.sh) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *.txt|*.sh) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\nset -euo pipefail\nf=$(mktemp)\ntrap 'rm -f \"$f\"' EXIT\njq . \"$1\" > \"$f\" && mv \"$f\" \"$1\"\nEOF\nbash x.sh a.txt", true],
  ["$(which aws) $(echo configure) set aws_access_key_id x", false],
  ["$(which aws) $(echo iam) delete-role --role-name x", false],
  ["cat > x.sh <<'EOF'\nset -e\naws iam delete-role --role-name \"$1\"\nEOF\nbash x.sh r", false],
  ["cat > x.sh <<'EOF'\nset -e\n$AWS iam delete-role --role-name \"$1\"\nEOF\nbash x.sh r", false],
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
