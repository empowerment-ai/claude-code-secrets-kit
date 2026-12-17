#!/bin/bash
# Install the kit: the `secret` CLI, the Claude Code hook and deny rules, and a global git ignore line.
# Asks before each step. Backs up anything it changes. Run from the kit folder: ./install.sh
set -euo pipefail
cd "$(dirname "$0")"
ask() { local a; read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }
stamp="$(date +%Y%m%d-%H%M%S)"

[ "$(uname)" = Darwin ] || echo "Note: the secret CLI uses the macOS Keychain. The hook, deny rules and git hook work anywhere."

if [ "$(uname)" = Darwin ] && ask "1. Install the secret CLI to ~/.local/bin/secret?"; then
  mkdir -p ~/.local/bin
  [ -f ~/.local/bin/secret ] && cp ~/.local/bin/secret ~/.local/bin/secret.bak-"$stamp"
  install -m 755 bin/secret ~/.local/bin/secret
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "   Add ~/.local/bin to your PATH.";; esac
fi

if ask "2. Add the Claude Code hook and deny rules to ~/.claude/settings.json (merged, with a backup)?"; then
  mkdir -p ~/.claude/hooks
  install -m 755 claude/block-secret-print.py ~/.claude/hooks/block-secret-print.py
  [ -f ~/.claude/settings.json ] && cp ~/.claude/settings.json ~/.claude/settings.json.bak-"$stamp"
  python3 - <<'EOF'
import json, os
p = os.path.expanduser("~/.claude/settings.json")
cur = json.load(open(p)) if os.path.exists(p) else {}
add = json.load(open("claude/settings.example.json"))
deny = cur.setdefault("permissions", {}).setdefault("deny", [])
deny += [r for r in add["permissions"]["deny"] if r not in deny]
pre = cur.setdefault("hooks", {}).setdefault("PreToolUse", [])
if not any("block-secret-print" in h.get("command", "") for m in pre for h in m.get("hooks", [])):
    pre += add["hooks"]["PreToolUse"]
json.dump(cur, open(p, "w"), indent=2)
print(f"   {len(deny)} deny rules, hook added. Restart Claude Code or open /hooks once to load it.")
EOF
fi

if ask "3. Make git ignore .claude/settings.local.json in every repo (global excludes file)?"; then
  ex="$(git config --global core.excludesfile || true)"
  [ -n "$ex" ] || { ex=~/.config/git/ignore; mkdir -p ~/.config/git; }
  ex="${ex/#\~/$HOME}"
  grep -qxF '**/.claude/settings.local.json' "$ex" 2>/dev/null || echo '**/.claude/settings.local.json' >> "$ex"
  echo "   $ex has it. This doesn't untrack a file that's already committed: run tools/find-leaky-settings.py."
fi

echo
echo "Next: brew install gitleaks, then copy git/pre-commit into your repos (see README)."
