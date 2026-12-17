#!/usr/bin/env python3
"""Pipe-test block-secret-print.py: each command goes in as the JSON Claude Code sends; checks block / allow."""
import json
import subprocess
import sys

HOOK = sys.argv[1]
BLOCK = [
    'git commit --no-verify -m "add deploy script"',
    'git commit -n -m "wip"',
    'git commit -nm "wip"',
    'git add . && git commit -am "x" --no-verify',
    'git -c core.hooksPath=/dev/null commit -m "x"',
    'git -C ~/proj commit --no-verify -m "x"',
    "secret get openai",
    "secret env",
    "secret env -f .secrets.map",
    "cd ~/proj && secret get elevenlabs",
    "secret get openai | head -c 8",
    "secret ensure openai --print",
    "security find-generic-password -s claude-secret:openai -a me -w",
    "security find-generic-password -gs foo",
    "security dump-keychain -d login.keychain",
    "cat .env",
    "cat ./app/.env.local",
    "grep API .env",
    "tail -5 .env.production",
    "secret run -- env",
    "secret run -f map -- printenv",
    "secret run -- env | sort",
    'echo "$OPENAI_API_KEY"',
    "printf '%s' $GITHUB_TOKEN",
    "echo ${STRIPE_SECRET}",
    "gh auth token",
    "aws secretsmanager get-secret-value --secret-id prod/db",
    "ls; secret get x",
]
ALLOW = [
    'git commit -m "fix the -n flag parsing"',
    'git commit -am "update README"',
    'git commit --amend --no-edit',
    'git config core.hooksPath .githooks',
    'git push --no-verify',
    "ls -la",
    "secret ensure openai",
    "secret list",
    "secret has openai",
    "secret run -e OPENAI_API_KEY=openai -- npm run dev",
    "secret run -- npm test",
    'KEY="$(secret get openai)" node app.js',
    "export OPENAI_API_KEY=$(secret get openai)",
    "secret get openai | pbcopy",
    "secret env > .env",
    "secret get openai > /dev/null",
    "cp .env.example .env",
    "cat .env.example",
    "node --env-file=.env app.js",
    "cut -d= -f1 .env",
    "echo '.env' >> .gitignore",
    "git status",
    "gh auth status",
    "aws secretsmanager describe-secret --secret-id prod/db",
    'echo ${#OPENAI_API_KEY}',
    "git commit -F - <<'EOF'\nStop printing keys with secret get openai\nEOF",
    "grep -n 'secret get' README.md",
    "security find-generic-password -s claude-secret:x -a me",
    'X="$(security find-generic-password -s s -a a -w)"; run "$X"',
    "gitleaks dir .env",
    "",
]


def decision(cmd):
    out = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}}),
                         capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        return "error:" + out.stderr.strip()[:200]
    if not out.stdout.strip():
        return "allow"
    return json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"]


bad = 0
for cmd in BLOCK:
    d = decision(cmd)
    if d != "deny":
        bad += 1
        print(f"SHOULD BLOCK ({d}): {cmd!r}")
for cmd in ALLOW:
    d = decision(cmd)
    if d != "allow":
        bad += 1
        print(f"SHOULD ALLOW ({d}): {cmd!r}")
# a broken payload must fail open
out = subprocess.run([sys.executable, HOOK], input="not json", capture_output=True, text=True)
if out.returncode != 0 or out.stdout.strip():
    bad += 1
    print("broken input didn't fail open")
print(f"{len(BLOCK)} block cases, {len(ALLOW)} allow cases, {bad} wrong")
sys.exit(1 if bad else 0)
