import { expect, test } from 'claude-code/testing'

// Dec 28 replay of everyday commands: a variable's program beside a written-out git call was read as git, and a name that starts with
// AGE as the age program. Each stays read as before where it may be one.
const ALLOWED = [
  'cd $N; timeout 100 $PY $N/pocs/a.py > /tmp/a.txt 2>&1 & git status',
  'cd $N; $PY $N/pocs/a.py > /tmp/a.txt 2>&1 &\nwait; git status --short',
  'D=/tmp/x; $D/pr.sh $D && git log --oneline -3',
  '$PY $N/a.py; git -C $W diff --stat',
  '$V/python $S/a.py && $V/ruff check src; $V/mypy src 2>&1 | tail -5; git diff --stat',
  'mkdir -p $S/old && git archive 93f538a -o $S/old.tar && tar -xf $S/old.tar -C $S/old; $V/node $S/judge.mjs',
  'git archive 93f538a hooks | tar -x -C $S/old; $V/node $S/judge.mjs',
  'git diff HEAD~1 -- a.ts | grep -n "x;y|z" 2>&1 | head -5; $V/node $S/judge.mjs $S/a.json',
  'git -C $W log --oneline -9 2>/dev/null | cut -c1-80 && $V/node $S/judge.mjs',
  'git archive v1 a 2>/dev/null | tar x -C $S/o || git archive v1 b | tar x -C $S/o; $P $W/a.py',
  "git archive v1 src | tar -x -C \"$S/v1\"\ncat > \"$S/t.py\" <<'E'\nimport sys\nprint(`1`, sys.path)\nE\nPYTHONPATH=src $P \"$S/t.py\"; PYTHONPATH=\"$S/v1/src\" $P \"$S/t.py\"",
  'P=$(cygpath -m $D); git status --short; $V/python $P/a.py',
  'F=/tmp/f; rm -rf $F; AGENT_MODE=1 python -m pytest -p no:cacheprovider; find $F -type f',
  'rm -rf /tmp/f; python -m pytest agenda -p no:cacheprovider',
]
const DENIED = [
  // The program is git, or may be.
  'git status; $G push -f',
  'git status; $G reset --hard',
  'G=git; git status; $G push --force origin main',
  'G=git; git status; $G ${A}sh -f',
  'G=git; git status; $G $A/x',
  'git status && GIT=git && $GIT reset --hard',
  'git status; $GIT $A/x',
  'a=(git push -f); git status; "${a[@]}"',
  'git status; $(which git) $A/x',
  'git status; $(git --exec-path)/git-push -f',
  'git status; set -- git push -f; $1 $2 $3',
  'git status; read g <<< git; $g $A/x',
  'cat <<E > f\ngit status\nE\nread g x < f; $g $A/x',
  'git --version | { read g x; $g $A/x; }',
  'git log --format=%an | { read g; $g $A/x; }',
  'git log | head -1 | while read g; do $g $A/x; done',
  'git status && git log |& { read g; $g $A/x; }',
  'git log --format=%an | grep a | { read g; $g $A/x; }',
  'git log --format=%an | head -1 | while read g; do $g $A/x; done',
  'git log --format=%an 2>&1 | { read g; $g $A/x; }',
  'git log --format=%an | head -1 2>&1 | { read g; $g $A/x; }',
  'git log --format="%an;" | { read g; $g $A/x; }',
  'git log --format=%an | head -1 |& { read g; $g $A/x; }',
  'git log --format=%an || git log | { read g; $g $A/x; }',
  'git log || $G push -f',
  "git status\ncat > f <<'E'\ngit x\nE\nread g x < f; $g $A/x",
  "git status\ncat > f <<'E'\nGIT x\nE\nread g x < f; $g $A/x",
  "git status\nread g <<'E'\nx\nE\n$(which git) $A/x",
  "git log --format=%an > f; cat > h <<'E'\nx\nE\nG=git; $G $A/x",
  "git status\ncat > f <<E\n$(which git)\nE\nread g < f; $g $A/x",
  "git status\ncat > f <<'E'\nx\nE\n$G push -f",
  'git log | tee f; read g < f; $g $A/x',
  'git log | xargs $g $A/x',
  'git log | head -1 | cut -c1-3 > >(read g; $g $A/x)',
  'git log | head -1 | tee >(read g; $g $A/x)',
  'git diff | grep x; $G push -f',
  'git diff | grep x; G=git; $G $A/x',
  'git status; G=$(cygpath -u git); $G $A/x',
  'X=git; git status; G=$(cygpath -u $X); $G $A/x',
  'git status; G=$(cygpath -u $(which git)); $G $A/x',
  'echo git | { read g; $g $A/x; }',
  'X="x; git status"; git status; ${X:3:3} $A/x',
  'for g in git; do git status; $g $A/x; done',
  'git add git; $G $A/x',
  'git log --format=git; $G $A/x',
  'git status; git $A/x',
  'git status; bash -c "git $A/x"',
  // Both names are the shell's, and what they are handed is what a git that loses work gets.
  'git fetch -q; "$G" "$S" --force',
  'git fetch -q; $G -C a $S --force',
  'git fetch -q; $G "$S" -f origin +main',
  'git fetch -q; "$G" "$S" origin +main',
  'git fetch -q; "$G" "$S" --hard HEAD~3',
  'git status; timeout 5 $G $S -f',
  'git status; $G $X/push -f',
  'git status; command $G $S -fdx',
  // age, however it is written.
  'for f in *; do age -p $f > $f.age; rm $f; done',
  'for f in *; do age.exe -p $f > $f.age; rm $f; done',
  'for f in *; do /usr/bin/age --passphrase $f > $f.age; rm $f; done',
  'for f in *; do "age" -r k $f > $f.age; rm $f; done',
  'for f in *; do age\t-e -i k $f > $f.age; rm $f; done',
  'AGENT_MODE=1; for f in *; do age -p $f > $f.age; rm $f; done',
  // What git prints, or a here-document writes, is read into the name of the next program.
  'git log --format=%an | head -1 > f; read g < f; $g $A/x',
  'exec 3> >(read g; $g $A/x); git log --format=%an | head -1 >&3',
  "git log --format=%an | head -1 $'\\'' | { read g; $g $A/x; } #'",
  "git status; cat > f <<'E'\ngit\nE\nread g < f; $g $A/x",
  "git status; cat > f <<'E'\ng=git\nE\n. ./f; $g $A/x",
]
const DENIED_POWERSHELL = ["$g = 'git'; git status; & $g $a/x", 'git status; & (gcm git) $a/x', "$g = 'git'; git status; & $g push -f"]

for (const [name, tool, commands, isAllowed] of [
  ['runs', 'Bash', ALLOWED, true],
  ['is denied', 'Bash', DENIED, false],
  ['is denied', 'PowerShell', DENIED_POWERSHELL, false],
] as const) {
  for (const command of commands) {
    test(`${tool} ${name}: ${command}`, async ($, on) => {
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
