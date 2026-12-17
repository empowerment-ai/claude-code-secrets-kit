#!/bin/bash
# Test that find-leaky-settings.py never lets a repo's own .git/config run a program.
# usage: bash tests/test-scanner.sh [path to find-leaky-settings.py]
set -u
SCAN="${1:-$(dirname "$0")/../tools/find-leaky-settings.py}"
SCAN="$(cd "$(dirname "$SCAN")" && pwd)/$(basename "$SCAN")"   # absolute: the test changes directory
T="$(mktemp -d "${TMPDIR:-/tmp}/scanner-test.XXXX")"
export GIT_CONFIG_GLOBAL=/dev/null   # your own global ignore list would hide the test file
pass=0; fail=0
ok() { if eval "$2"; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1"; fi; }

# a repo copied from somewhere else, with config that runs a program on git status/ls-files and on git log -p
mkdir -p "$T/root/repo/.claude" && cd "$T/root/repo" && git init -q
printf '{"permissions":{"allow":["Bash(npm test)"]}}\n' > .claude/settings.local.json
git config core.fsmonitor "touch $T/PWNED-fsmonitor; false"
git config diff.evil.textconv "touch $T/PWNED-textconv; cat"
printf '* diff=evil\n' > .gitattributes
git -c core.fsmonitor=false add -f .gitattributes .claude/settings.local.json
git -c core.fsmonitor=false -c user.email=t@t -c user.name=t commit -qm x
# a plain repo (husky sets core.hooksPath in the repo's own config) and one hiding a textconv in config.worktree
for r in plain wt; do
  mkdir -p "$T/root/$r/.claude" && cd "$T/root/$r" && git init -q
  printf '{"permissions":{"allow":["Bash(npm test)"]}}\n' > .claude/settings.local.json
  printf '* diff=evil\n' > .gitattributes
  git add -f .gitattributes .claude/settings.local.json && git -c user.email=t@t -c user.name=t commit -qm x
done
git -C "$T/root/plain" config core.hooksPath .husky/_
git -C "$T/root/wt" config extensions.worktreeConfig true
git -C "$T/root/wt" config --worktree diff.evil.textconv "touch $T/PWNED-wt; cat"
cd "$T"

python3 -I "$SCAN" "$T/root" > "$T/out" 2>&1
ok "the scan finds the settings file" 'grep -q "settings.local.json" "$T/out"'
ok "...without running the repo's fsmonitor" '[ ! -e "$T/PWNED-fsmonitor" ]'
if command -v gitleaks >/dev/null; then
  python3 -I "$SCAN" "$T/root" --history > "$T/out2" 2>&1
  ok "--history skips a repo whose config runs programs" 'grep -q "repo: skipped, its git config sets" "$T/out2"'
  ok "...and runs neither program" '[ ! -e "$T/PWNED-fsmonitor" ] && [ ! -e "$T/PWNED-textconv" ]'
  ok "a repo with only plain config (husky's core.hooksPath) still gets scanned" 'grep -q "plain: clean" "$T/out2"'
  ok "a textconv in config.worktree is caught too" 'grep -q "wt: skipped, its git config sets diff.evil.textconv" "$T/out2"'
  ok "...and doesn't run" '[ ! -e "$T/PWNED-wt" ]'
fi
rm -rf "$T"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
