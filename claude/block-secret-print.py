#!/usr/bin/env python3
"""PreToolUse hook (Bash): stop commands that would print a secret into Claude Code's transcript.

The transcript is kept on disk (~/.claude/projects/...) and sent to the model, so a key printed there has left the
vault. This blocks the common ways that happens:
  - bare `secret get NAME`, `secret env`, `secret ensure NAME --print` (fine inside $(...) or piped into a program)
  - `security find-generic-password ... -w|-g` and `security dump-keychain -d` outside $(...)
  - reading a .env file with cat/head/grep/... (.env.example, .env.sample, .env.template are allowed)
  - `secret run -- env|printenv|set` and echo/printf of a $..._KEY/_TOKEN/_SECRET/_PASSWORD variable
  - `git commit --no-verify` / `-n` / `git -c core.hooksPath=... commit`, which skip the gitleaks pre-commit scan
It's a guardrail for honest mistakes, not a sandbox: a determined command can get around a pattern list.
Added 2026-12-17 (emp27). Fails open: any error lets the command run.
"""
import json
import re
import sys

PRINTERS = r"(?:cat|head|tail|less|more|bat|nl|strings|xxd|od|hexdump|tee|echo|printf|base64)"


def strip_heredocs(cmd: str) -> str:
    # drop heredoc bodies (commit messages and file contents often mention these commands)
    out, lines, i = [], cmd.split("\n"), 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m:
            end = m.group(1)
            i += 1
            while i < len(lines) and lines[i].strip() != end:
                i += 1
        i += 1
    return "\n".join(out)


def strip_single_quotes(cmd: str) -> str:
    return re.sub(r"'[^']*'", "''", cmd)


def strip_substitutions(cmd: str) -> str:
    # a value captured by $(...) or `...` goes into a variable, not the transcript
    prev = None
    while prev != cmd:
        prev = cmd
        cmd = re.sub(r"\$\([^()]*\)", "$SUB", cmd)
    return re.sub(r"`[^`]*`", "$SUB", cmd)


def segments(cmd: str):
    # split on ; && || and newlines, keeping pipelines together
    return [s for s in re.split(r";|&&|\|\||\n", cmd) if s.strip()]


def piped_into_printer(seg: str, start: int) -> bool:
    rest = seg[start:]
    if "|" not in rest:
        return False
    nxt = rest.split("|", 1)[1].strip()
    return bool(re.match(PRINTERS + r"\b", nxt)) or nxt == ""


# commands whose output IS a secret: fine captured in $(...), redirected to a file or piped into a program,
# blocked when the value would land on the screen (and so in the transcript)
VALUE_PRINTERS = [
    (r"\bsecret\s+(?:get|env)\b", "`secret get` / `secret env` would print a key into the transcript. Use it through "
     "`secret run -e VAR=name -- <cmd>` (or `secret run -- <cmd>` with a .secrets.map), or capture it in $(...) for a "
     "program that reads it itself."),
    (r"\bgh\s+auth\s+token\b", "`gh auth token` prints your GitHub token. gh and git already use it without printing it."),
    (r"\baws\s+secretsmanager\s+get-secret-value\b", "That prints the secret's value. Pipe it into the program that "
     "needs it, or check it exists with `aws secretsmanager describe-secret`."),
]
ENV_READERS = r"\b(?:cat|head|tail|less|more|bat|nl|strings|xxd|od|hexdump|grep|rg|ag|awk|sed|sort|uniq|diff|base64)\b"
ENV_FILE = r"(?:^|[\s/=<])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[A-Za-z0-9_.-]+)?(?=$|[\s;|&)\"])"


def check(cmd: str):
    text = strip_substitutions(strip_single_quotes(strip_heredocs(cmd)))
    for seg in segments(text):
        for pattern, why in VALUE_PRINTERS:
            m = re.search(pattern, seg)
            if m:
                rest = seg[m.end():]
                redirected = re.search(r"(?<![0-9&])>\s*\S", rest) and not re.search(r">\s*&?\s*/dev/(stdout|tty)", rest)
                piped = "|" in rest and not piped_into_printer(seg, m.end())
                if not (redirected or piped):
                    return why
        if re.search(r"\bsecret\s+ensure\b.*--print\b", seg):
            return "`secret ensure --print` prints the key. Plain `secret ensure NAME` says whether it's stored."
        if re.search(r"\bsecurity\s+find-(?:generic|internet)-password\b.*\s-[a-zA-Z]*[wg][a-zA-Z]*\b", seg):
            return "`security find-...-password -w/-g` prints a Keychain secret. Use `secret run` instead."
        if re.search(r"\bsecurity\s+dump-keychain\b.*\s-[a-zA-Z]*d\b", seg):
            return "`security dump-keychain -d` prints decrypted Keychain values."
        if re.search(ENV_FILE, seg) and re.search(ENV_READERS, seg) \
                and not re.search(r"\bcut\s+-d\s*=?\s*\"?=\"?\s+-f\s*1\b", seg):
            return ("This reads a .env file, which puts its keys in the transcript. Move the keys into the vault "
                    "(`secret init`), or list only the variable names: cut -d= -f1 .env")
        if re.search(r"\bsecret\s+run\b.*\s--\s+(?:env|printenv|set|export\s+-p)\s*(?:$|\|)", seg.strip()):
            return "That prints every injected key. Check one with: secret run -e X=name -- sh -c '[ -n \"$X\" ] && echo set'"
        bare = re.sub(r'"[^"]*"', '""', seg)            # a commit message in double quotes can say anything
        if re.search(r"\bgit\b(?:\s+-[cC]\s+\S+|\s+--?[a-z][\w-]*(?:=\S+)?)*\s+commit\b", bare) and (
                re.search(r"\s--no-verify\b|\s-[a-zA-Z]*n[a-zA-Z]*(?=\s|$)", bare.split("commit", 1)[1])
                or re.search(r"\s-c\s*core\.hooksPath\b", bare, re.I)):
            return ("That skips the pre-commit hook, which is what scans the commit for keys. If gitleaks flagged a real "
                    "key, take it out of the file and use the vault; if it's a false alarm, add its Fingerprint line to "
                    ".gitleaksignore. Then commit normally.")
        if re.search(r"\b(?:echo|printf)\b[^|]*\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\b", seg, re.I):
            return "That prints a key from an environment variable. Check it's set without printing it: [ -n \"$VAR\" ] && echo set"
    return None


def main():
    try:
        data = json.load(sys.stdin)
        cmd = (data.get("tool_input") or {}).get("command") or ""
        reason = check(cmd)
    except Exception:
        return 0
    if reason:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "block-secret-print: " + reason,
        }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
