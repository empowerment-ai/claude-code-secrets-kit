#!/usr/bin/env python3
"""Find Claude Code and MCP config files that hold secrets or are about to be committed.

When you click "Yes, and don't ask again" in Claude Code, it saves the whole approved command into
.claude/settings.local.json. If that command had an API key in it, the key is now in that file. This script walks a
folder, finds those files (and MCP configs, which often hold keys too), and tells you for each one:
  - whether git tracks it (already committed), ignores it, or would pick it up on the next `git add .`
  - whether the repo has a remote (pushed somewhere)
  - how many secret-looking strings it holds, by type
It never prints a secret value.

It also checks ~/.claude.json, where Claude Code keeps the MCP servers you add (often with their keys), and with
--transcripts it counts secret-looking strings in Claude Code's session transcripts (~/.claude/projects), which are
plain text and kept 30 days by default.

usage: python3 tools/find-leaky-settings.py [folder]        (default: your home folder)
       python3 tools/find-leaky-settings.py ~/code --history  (also run gitleaks on the history of each risky repo)
       python3 tools/find-leaky-settings.py --transcripts     (also count key-like strings in your session transcripts)
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

NAMES = {("settings.local.json", ".claude"), ("settings.json", ".claude"), ("mcp.json", ".claude"), (".mcp.json", None),
         (".claude.json", None)}
SKIP_DIRS = {"node_modules", ".git", "Library", ".Trash", ".cache", "venv", ".venv", "__pycache__"}
PATTERNS = {
    "Anthropic key": r"sk-ant-[A-Za-z0-9_-]{20,}",
    "OpenAI / OpenRouter key": r"sk-(?:proj-|or-v1-)?[A-Za-z0-9_-]{20,}",
    "GitHub token": r"(?:ghp_|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{20,}",
    "AWS access key ID": r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    "Stripe key": r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}",
    "Slack token": r"xox[abpr]-[A-Za-z0-9-]{10,}",
    "Bearer header": r"Bearer [A-Za-z0-9._~+/-]{20,}",
    "KEY=value": r"[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)=[^\s\"'$)]{12,}",
}


def walk(root: pathlib.Path):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except (PermissionError, OSError):
            continue
        for e in entries:
            if e.is_dir() and not e.is_symlink():
                if e.name not in SKIP_DIRS:
                    stack.append(e)
            elif any(e.name == n and (p is None or e.parent.name == p) for n, p in NAMES):
                yield e


# A repo's own .git/config can make git run a program: core.fsmonitor on almost any command, a textconv or external
# diff during `git log -p`, a filter on checkout. A cloned repo's config is written by your git, but a repo copied or
# unzipped from somewhere else brings its own. So every git call here overrides the ones that matter, and --history
# skips a repo whose config sets the ones that can't be overridden (security review, 2026-12-17).
GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "--no-optional-locks"]
GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
           "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
           "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null"}
RUNS_PROGRAMS = re.compile(r"^(?:core\.(?:fsmonitor|sshcommand|hookspath|pager)|diff\.external|diff\..+\.(?:textconv|command)"
                           r"|filter\..+|include\.path|includeif\..+)$", re.I)


def git(repo, *args):
    return subprocess.run(["git", *GIT_SAFE, "-C", str(repo), *args], capture_output=True, text=True, env=GIT_ENV)


def config_runs_programs(repo):
    """The keys in a repo's own config that can make git run a program (read as a file: nothing is executed)."""
    gitdir = git(repo, "rev-parse", "--absolute-git-dir").stdout.strip()
    cfg = pathlib.Path(gitdir) / "config" if gitdir else None
    if not cfg or not cfg.is_file():
        return []
    names = subprocess.run(["git", "config", "--file", str(cfg), "--name-only", "--list"],
                           capture_output=True, text=True, env=GIT_ENV).stdout.split()
    return sorted({n for n in names if RUNS_PROGRAMS.match(n)})


def scan_transcripts(folder: pathlib.Path):
    files = sorted(folder.rglob("*.jsonl")) if folder.is_dir() else []
    totals, hit_files = {}, 0
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        found = False
        for k, v in PATTERNS.items():
            n = len(set(re.findall(v, text)))      # distinct strings per file
            if n:
                totals[k] = totals.get(k, 0) + n
                found = True
        hit_files += found
    print(f"\nSession transcripts in {tilde(folder)}: {len(files)} files, {hit_files} with secret-looking strings")
    for k, n in sorted(totals.items(), key=lambda x: -x[1]):
        print(f"  {n} {k}")
    if hit_files:
        print("  Anything real in there: rotate it. To keep transcripts for less time, set cleanupPeriodDays.")


def tilde(p):
    """A path under your home folder as ~/..., so a screen recording or a pasted output doesn't show your username."""
    s, h = str(p), str(pathlib.Path.home())
    return "~" + s[len(h):] if s == h or s.startswith(h + "/") else s


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    history = "--history" in sys.argv
    transcripts = "--transcripts" in sys.argv
    root = pathlib.Path(args[0]).expanduser() if args else pathlib.Path.home()
    risky_repos = set()
    shown = 0
    files = list(walk(root))
    home_cfg = pathlib.Path.home() / ".claude.json"     # MCP servers you add with `claude mcp add` live here
    if home_cfg.is_file() and home_cfg.resolve() not in {f.resolve() for f in files}:
        files.append(home_cfg)
    for f in files:
        text = f.read_text(errors="replace")
        counts = {k: len(re.findall(v, text)) for k, v in PATTERNS.items()}
        counts = {k: n for k, n in counts.items() if n}
        top = git(f.parent, "rev-parse", "--show-toplevel").stdout.strip()
        if top:
            tracked = git(top, "ls-files", "--error-unmatch", str(f)).returncode == 0
            ignored = git(top, "check-ignore", "-q", str(f)).returncode == 0
            remote = bool(git(top, "remote").stdout.strip())
            state = ("COMMITTED" if tracked else "ignored" if ignored else "NOT IGNORED (next `git add .` takes it)")
            state += ", has a remote" if remote else ", no remote"
        else:
            tracked = ignored = False
            state = "not in a git repo"
        risky = counts and (tracked or (top and not ignored))
        if counts or tracked:
            shown += 1
            flag = "!!" if risky else "  "
            found = ", ".join(f"{n} {k}" for k, n in counts.items()) or "no secret-looking strings"
            print(f"{flag} {tilde(f)}\n     {state}; {found}")
        if top and (tracked or risky):
            risky_repos.add(top)
    if not shown:
        print(f"Nothing found under {tilde(root)}.")
    if history and risky_repos:
        if not shutil.which("gitleaks"):
            print("\n--history needs gitleaks (brew install gitleaks).")
            return
        print("\nHistory scan (gitleaks, counts only):")
        for repo in sorted(risky_repos):
            keys = config_runs_programs(repo)
            if keys:
                print(f"  {tilde(repo)}: skipped, its .git/config sets {', '.join(keys)}, which can make git run a "
                      "program. Look at that config before you run git log in it.")
                continue
            with tempfile.TemporaryDirectory() as tmp:
                report = pathlib.Path(tmp) / "report.json"  # gitleaks can't write its report to /dev/stdout
                subprocess.run(["gitleaks", "git", "--no-banner", "--redact", "--report-format", "json",
                                "--report-path", str(report), repo], capture_output=True, env=GIT_ENV)
                findings = json.loads(report.read_text() or "[]") if report.exists() else []
            rules = {}
            for x in findings:
                rules[x["RuleID"]] = rules.get(x["RuleID"], 0) + 1
            print(f"  {tilde(repo)}: " + (", ".join(f"{n} {r}" for r, n in sorted(rules.items())) or "clean"))
    if transcripts:
        scan_transcripts(pathlib.Path.home() / ".claude" / "projects")
    print("\n!! = holds secrets and is committed or not ignored. Fix: revoke those keys first, then"
          "\n   git rm --cached <file>, and add **/.claude/settings.local.json to your global git ignore.")


if __name__ == "__main__":
    main()
