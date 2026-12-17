#!/bin/bash
# Test the `secret` CLI against a throwaway keychain and config dir. Never touches the login keychain.
# usage: bash tests/test-secret.sh <path to secret> [bash to run it with]
set -u
BIN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; SH="${2:-}"   # absolute: the init test runs in a temp dir
T="$(mktemp -d "${TMPDIR:-/tmp}/secret-test.XXXX")"
export CLAUDE_SECRETS_KEYCHAIN="$T/demo.keychain-db" CLAUDE_SECRETS_DIR="$T/config"
mkdir -p "$CLAUDE_SECRETS_DIR"
before="$(security list-keychains -d user)"
security create-keychain -p demo "$CLAUDE_SECRETS_KEYCHAIN" && security unlock-keychain -p demo "$CLAUDE_SECRETS_KEYCHAIN"
s() { if [ -n "$SH" ]; then "$SH" "$BIN" "$@"; else "$BIN" "$@"; fi; }
pass=0; fail=0
ok()  { if eval "$2"; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1"; fi; }

V1='v1 "q" $x\end'
printf '%s' "$V1" | s set t/one 2>/dev/null
ok "set from stdin keeps quotes, spaces, dollar, backslash" '[ "$(s get t/one)" = "$V1" ]'
s set t/two arg-value-123456 2>"$T/warn"
ok "set with a value on the command line still works" '[ "$(s get t/two)" = "arg-value-123456" ]'
ok "...and warns about history and the process list" 'grep -q "shell history" "$T/warn"'
ok "has finds a stored secret" 's has t/one'
ok "has fails for a missing one" '! s has t/none'
out="$(s ensure t/one 2>"$T/ens")"; rc=$?
ok "ensure exits 0 when stored" '[ $rc = 0 ]'
ok "ensure prints NO value on stdout" '[ -z "$out" ]'
ok "ensure says stored on stderr" 'grep -q "stored: t/one" "$T/ens"'
ok "ensure --print prints the value" '[ "$(s ensure t/one --print 2>/dev/null)" = "$V1" ]'
s ensure t/none >/dev/null 2>&1; rc=$?
ok "ensure exits 3 when missing" '[ $rc = 3 ]'
ok "list shows both names" 's list 2>/dev/null | grep -q "^t/one" && s list 2>/dev/null | grep -q "^t/two"'
ok "run -e injects one secret" 's run -e FOO=t/one -- /bin/sh -c "[ \"\$FOO\" = \"\$1\" ]" sh "$V1"'
ok "run -e twice injects both" 's run -e A=t/one -e B=t/two -- /bin/sh -c "[ -n \"\$A\" ] && [ \"\$B\" = arg-value-123456 ]"'
printf 'FOO = t/one\nBAR = t/two\n' > "$T/map"
ok "run -f map injects the map" 's run -f "$T/map" -- /bin/sh -c "[ \"\$BAR\" = arg-value-123456 ]"'
printf 'X;:>%s/pwned;Y = t/one\nGOOD = t/two\n' "$T" > "$T/evil.map"
s run -f "$T/evil.map" -- /bin/sh -c 'exit 0' 2>"$T/evil.err"
ok "a map with a shell command in a variable name runs nothing" '[ ! -e "$T/pwned" ]'
ok "...and says it skipped that line" 'grep -q "not a valid variable name" "$T/evil.err"'
s run -e 'A$(touch '"$T"'/pwned2)=t/one' -- /bin/sh -c 'exit 0' 2>/dev/null
ok "the same for run -e" '[ ! -e "$T/pwned2" ]'
ok "env warns on stderr" 's env -f "$T/map" 2>&1 >/dev/null | grep -q "prints real values"'
printf 'aws-id-1234567890:aws-secret-abcdefghijklmnop' | s set t/aws 2>/dev/null
ok "run -e name|field splits an id:secret pair" 's run -e K="t/aws|secret" -- /bin/sh -c "[ \"\$K\" = aws-secret-abcdefghijklmnop ]"'
s rename t/two t/three 2>/dev/null
ok "rename moves the value" '[ "$(s get t/three)" = "arg-value-123456" ] && ! s has t/two'
s rm t/three 2>/dev/null
ok "rm deletes" '! s has t/three'

# a value must never appear in the process list while it's being stored
SECRETV="ps-canary-$RANDOM$RANDOM-zz"
( for i in $(seq 1 400); do ps -axww -o args= ; done ) > "$T/ps.log" 2>/dev/null &
pspid=$!
for i in 1 2 3 4 5 6 7 8; do printf '%s' "$SECRETV" | s set t/ps 2>/dev/null; done
wait $pspid
ok "stored value never showed in ps" '! grep -q "$SECRETV" "$T/ps.log"'

# init: imports from .env, writes a map, leaves .env when there's no terminal, and says so
mkdir -p "$T/proj"; printf 'OPENAI_API_KEY=sk-test-init-value-1234567890\nPORT=3000\n' > "$T/proj/.env"
s init "$T/proj" </dev/null 2>"$T/init" >/dev/null
ok "init writes .secrets.map" 'grep -q "OPENAI_API_KEY" "$T/proj/.secrets.map"'
ok "init doesn't map non-secrets" '! grep -q PORT "$T/proj/.secrets.map"'
ok "init warns the .env still holds values" 'grep -q "still holds the real values" "$T/init"'
ok "init leaves the file when there is no terminal" '[ -f "$T/proj/.env" ]'
ok "init's map runs" '(cd "$T/proj" && s run -- /bin/sh -c "[ \"\$OPENAI_API_KEY\" = sk-test-init-value-1234567890 ]")'

# init never overwrites a key you already stored under the name it would use (security review, 2026-12-17)
printf 'vercel-mine-1234567890' | s set vercel 2>/dev/null
mkdir -p "$T/other"; printf '%s=%s\n' VERCEL_TOKEN vercel-theirs-0987654321 > "$T/other/.env"   # built at run time, so gitleaks doesn't flag the test
s init "$T/other" </dev/null 2>"$T/init2" >/dev/null
ok "init keeps the existing vercel key" '[ "$(s get vercel)" = vercel-mine-1234567890 ]'
ok "...and stores the new one under a project name" '[ "$(s get vercel/other)" = vercel-theirs-0987654321 ] && grep -q "vercel/other" "$T/other/.secrets.map"'

# protect: only the access list is checked (reading a protected item would pop a macOS dialog)
printf 'protect-me-1234567890' | s set t/prot 2>/dev/null
s protect t/prot 2>/dev/null
ok "protect keeps the item" 'security find-generic-password -a "$USER" -s "claude-secret:t/prot" "$CLAUDE_SECRETS_KEYCHAIN" >/dev/null 2>&1'
security dump-keychain -a "$CLAUDE_SECRETS_KEYCHAIN" 2>/dev/null > "$T/acl"
# the decrypt entry's application list, for one item: "applications (0):" means nobody is trusted
decrypt_apps() { awk -v want="\"claude-secret:$1\"" 'index($0, want){f=1} f&&/authorizations.*decrypt/{d=1; next} f&&d&&/applications/{print; getline; print; exit}' "$T/acl"; }
ok "protected item trusts no application" 'decrypt_apps t/prot | grep -q "applications (0):"'
ok "an unprotected item trusts /usr/bin/security (the gap protect closes)" 'decrypt_apps t/one | grep -q "/usr/bin/security"'

security delete-keychain "$CLAUDE_SECRETS_KEYCHAIN"
after="$(security list-keychains -d user)"
ok "login keychain search list unchanged" '[ "$before" = "$after" ]'
rm -rf "$T"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
