#!/usr/bin/env python3
"""PreToolUse hook (Bash): stop commands that would print a secret into Claude Code's transcript.

The transcript is kept on disk (~/.claude/projects/...) and sent to the model, so a key printed there has left the
vault. This blocks the common ways that happens:
  - bare `secret get NAME`, `secret env`, `secret ensure NAME --print` (fine inside $(...) or piped into a program)
  - `security find-generic-password ... -w|-g` and `security dump-keychain -d` outside $(...)
  - reading a .env file with cat/head/grep/... (.env.example, .env.sample, .env.template are allowed)
  - `secret run -- env|printenv|set` and echo/printf of a $..._KEY/_TOKEN/_SECRET/_PASSWORD variable
  - `git commit --no-verify` / `-n` / `git -c core.hooksPath=... commit`, which skip the gitleaks pre-commit scan
  - any of those inside $(...) or `...` unless the value goes into a variable, the next program's environment, or a
    credential flag (curl -H, gh secret set --body, docker login -p...), and the quoted body of sh -c '...' / eval '...'
It's a guardrail for honest mistakes, not a sandbox: a determined command can get around a pattern list.
Added 2026-12-17 (emp27). Fails open: any error lets the command run.
"""
import json
import re
import shlex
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


# A key captured in $(...) may go into a variable (X=$(...), export X=$(...)), into the environment of the program
# that runs next (KEY=$(...) node app.js), or be the value of one of these credential flags, which send it without
# printing it. Anything else (echo, printf, eval, sh, node -e, docker run, a tool we don't know) counts as printing it:
# a key in an argument also shows up in `ps` and in error messages. (Security reviews of 2026-12-17.)
# program: (subcommand words that must follow it, flags whose value may be the key)
CREDENTIAL_FLAGS = {
    "curl": ((), {"-H", "--header", "-u", "--user", "--oauth2-bearer"}),
    "wget": ((), {"--header", "--password", "--http-password"}),
    "gh": (("secret", "set"), {"-b", "--body"}),
    "docker": (("login",), {"-p", "--password"}),
    "podman": (("login",), {"-p", "--password"}),
}
# flags that make those tools print what they send
VERBOSE = {"curl": re.compile(r"^(?:-[a-zA-Z]*v[a-zA-Z]*|--verbose|--trace.*|--libcurl.*)$"),
           "wget": re.compile(r"^(?:-(?!n)[a-zA-Z]*d[a-zA-Z]*|--debug)$")}   # -qd too; -nd is "no directories"
# options that take no value, so a credential flag right after one is really a flag (curl -d -H "$(...)" would make
# -H the data and the key a URL, printed in curl's error). Anything else starting with - right before the flag: refused.
NO_VALUE = {"curl": re.compile(r"^(?:-[sSLfiIkgGjJlnNOpqRZ0-9#]+|--(?:silent|show-error|location|fail|fail-with-body|"
                               r"include|insecure|compressed|globoff|get|http1\.1|http2|no-progress-meter|remote-name|"
                               r"remote-header-name|netrc|ipv4|ipv6|no-buffer|create-dirs|tlsv1\.[23]))$"),
            "wget": re.compile(r"^(?:-[qcNS]+|-n[vc]|--quiet|--no-verbose|--continue|--no-check-certificate)$")}
# programs that, given a key in their environment, run whatever text follows: KEY=$(...) bash -c '...' can print it
RUNS_TEXT = {"sh", "bash", "zsh", "dash", "ksh", "fish", "eval", "source", "."}
INLINE_CODE = {"python", "python3", "node", "ruby", "perl", "php", "deno", "bun", "osascript"}
DUMPS_ENV = {"env", "printenv", "set", "export", "declare", "typeset", "compgen"}
# words that run the command after them; the value is each one's options that take an argument
WRAPPERS = {"command": set(), "builtin": set(), "nohup": set(), "time": {"-o", "-f"}, "exec": {"-a"},
            "sudo": {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D"}, "doas": {"-u", "-C"},
            "env": {"-u", "-C", "-S", "-P"}, "nice": {"-n"}, "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k"},
            "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"}, "caffeinate": {"-t", "-w"}, "unbuffer": set()}
DECLARE = {"export", "local", "readonly", "declare", "typeset"}
ASSIGN = re.compile(r"[A-Za-z_]\w*\+?=")
SUB = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
QUOTED_SHELL = re.compile(r"\b(?:(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*c[a-zA-Z]*|eval)\s+'([^']*)'")
# where a simple command starts and stops; a lone & (background) counts, the & in 2>&1 or &>file doesn't
SEP_BEFORE = re.compile(r"&&|\|\||\|&|;|\n|\||\$\(|`|(?<![<>&0-9])&(?![>&])")
SEP_AFTER = re.compile(r"&&|\|\||;|\n|\||\)|`|(?<![<>&0-9])&(?![>&])")
MARK = "\x00SUB\x00"


def program_of(words):
    """Index of the word that names the program, after VAR=value words, wrappers (sudo, env, nohup...) and their
    options; None when there is no program. Also says whether `env` was one of the wrappers."""
    i, ran_env = 0, False
    while i < len(words):
        w = words[i].rsplit("/", 1)[-1]           # /usr/bin/env is env
        if ASSIGN.match(words[i]):
            i += 1
        elif w in WRAPPERS:
            takes, ran_env, i = WRAPPERS[w], ran_env or w == "env", i + 1
            while i < len(words) and (words[i].startswith("-") or (w in ("env", "sudo") and ASSIGN.match(words[i]))):
                i += 2 if words[i] in takes else 1
            if w == "timeout" and i < len(words):
                i += 1                                    # its duration
        else:
            return i, ran_env
    return None, ran_env


def simple_command(text: str, pos: int, end: int):
    """The words of the simple command holding the substitution text[pos:end], with the substitution as MARK.
    None when the quoting can't be read (then the caller treats the key as printed)."""
    start = max((m.end() for m in SEP_BEFORE.finditer(text, 0, pos)), default=0)
    after = SEP_AFTER.search(text, end)
    try:
        words = shlex.split(text[start:pos] + MARK + text[end:after.start() if after else len(text)])
    except ValueError:
        return None
    return [w.lstrip("({") for w in words if w.lstrip("({")]


def safe_capture(text: str, pos: int, end: int) -> bool:
    """True when the substitution at text[pos:end] stores its value or hands it to a credential flag."""
    words = simple_command(text, pos, end)
    if not words or not any(MARK in w for w in words):
        return False
    sub = next(i for i, w in enumerate(words) if MARK in w)
    prog, ran_env = program_of(words)
    if prog is None:
        return not ran_env                 # X=$(...) is fine; `KEY=$(...) env` prints every variable
    name = words[prog].rsplit("/", 1)[-1]
    if name in DECLARE:                    # export X=$(...)
        return sub > prog and bool(ASSIGN.match(words[sub]))
    if sub < prog:
        # KEY=$(...) cmd hands cmd the key, the same as `secret run -e KEY=name -- cmd`: cmd is trusted with it, and the
        # hook can't see what a program does inside. It only refuses the cases that are plainly about showing it.
        tokens = {t.rsplit("/", 1)[-1] for w in words[prog:] for t in w.split()}
        inline = name in INLINE_CODE and any(re.match(r"^(?:-[A-Za-z]*[cepE][A-Za-z]*|--eval|--print)$", t) for t in tokens)
        return name not in RUNS_TEXT and not inline and not (tokens & DUMPS_ENV)
    if sub == prog or "--debug" in words or (name in VERBOSE and any(VERBOSE[name].match(w) for w in words[prog:])):
        return False
    subcommand, flags = CREDENTIAL_FLAGS.get(name, (None, set()))
    if subcommand is None or tuple(words[prog + 1:prog + 1 + len(subcommand)]) != subcommand or "--" in words[prog:sub]:
        return False
    if words[sub - 1] in flags:
        flag_at = sub - 1                  # -H "...$(...)"
    elif any(words[sub].startswith(f + "=") for f in flags if f.startswith("--")):
        flag_at = sub                      # --header="...$(...)"
    else:
        return False
    before = words[flag_at - 1]            # the flag must stand where a flag goes, not as another option's value
    return (flag_at - 1 <= prog + len(subcommand) or not before.startswith("-")
            or bool(name in NO_VALUE and NO_VALUE[name].match(before)))   # (curl -H -H "$(...)": the first eats the second)


def printed_substitution(cmd: str):
    """A $(...) or `...` whose output is a key and whose value ends up printed. Innermost first, so nesting works."""
    while True:
        m = SUB.search(cmd)
        if not m:
            return None, cmd
        inner = m.group(1) if m.group(1) is not None else m.group(2)
        if check(inner) and not safe_capture(cmd, m.start(), m.end()):
            return ("That hands a key from $(...) to a command that prints it, runs it, or that the hook doesn't know. "
                    "Store it in a variable for the program that reads it (KEY=$(...) my-tool), or use "
                    "`secret run -e VAR=name -- <cmd>`."), cmd
        cmd = cmd[:m.start()] + "$SUB" + cmd[m.end():]

def strip_substitutions(cmd: str) -> str:
    # a value captured by $(...) or `...` goes into a variable, not the transcript (printed_substitution checks first)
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
    text = strip_heredocs(cmd)
    for body in QUOTED_SHELL.findall(text):          # sh -c '...' and eval '...' run their quoted text: check it too
        why = check(body)
        if why:
            return why
    why, _ = printed_substitution(strip_single_quotes(text))
    if why:
        return why
    text = strip_substitutions(strip_single_quotes(text))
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
