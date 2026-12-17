# Claude Code secrets kit

Keep API keys out of your repos, and out of Claude Code's own files, when you build with Claude Code.

This is the setup we use at Empowerment AI, cleaned up so you can use it too. It goes with our video on keeping secrets out of GitHub when you work with Claude Code: https://youtu.be/QZuEJpPLzOA

Everything here is small enough to read in a few minutes, and you should read it before you run it. That's a good habit for any security script you find on GitHub, this one included.

## The checklist

1. Keep keys out of files. Put them in your OS keychain or a secrets manager, and load them into the one command that needs them. On a Mac, `bin/secret` does that for you.
2. Ignore Claude Code's local settings in every repo. When you click "Yes, and don't ask again", Claude Code saves the whole approved command in `.claude/settings.local.json`, and if that command had a key in it, so does the file. GitGuardian found 31,088 secrets in those files on public GitHub, 5,343 of them still working ([source](https://blog.gitguardian.com/claude-code-settings-local-json-secrets-docker-hub/)).
3. Check that file isn't already committed. A `.gitignore` line doesn't untrack a file git already has. Run `tools/find-leaky-settings.py`.
4. Scan every commit before it happens. `git/pre-commit` runs [gitleaks](https://github.com/gitleaks/gitleaks) on what you're about to commit. Gitleaks calls itself feature complete, with future releases limited to security patches, so it's stable rather than growing.
5. Tell Claude Code what it may not read or print. `claude/settings.example.json` has deny rules for `.env` files and key files, plus a hook that blocks commands that would print a key into the session.
6. Turn on GitHub push protection and secret scanning for your repos, as a second net after your own hook.
7. If a key leaks, revoke it first. Deleting the commit isn't enough: GitHub's own guide says to "first revoke or rotate the secret" ([source](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)). Bots scan public commits within minutes, so assume a pushed key has been copied.

## What's in here

| Path | What it does |
|---|---|
| `bin/secret` | Command-line vault on the macOS Keychain. Store a key once, run any command with it injected. |
| `claude/block-secret-print.py` | Claude Code hook. Blocks Bash commands that would print a key into the session, or commit around the gitleaks check. |
| `claude/settings.example.json` | Deny rules and the hook entry to merge into `~/.claude/settings.json`. |
| `git/pre-commit` | Git hook. Refuses `.env`, key files and `settings.local.json`, then runs gitleaks on the staged changes. |
| `tools/find-leaky-settings.py` | Finds Claude Code settings and MCP config files that hold keys (including `~/.claude.json`), says whether git tracks them, and with `--transcripts` counts key-like strings in your session transcripts. Never prints a value. |
| `install.sh` | Installs the first three. Asks before each step and backs up what it changes. |
| `tests/` | Tests for `secret` (on a throwaway keychain) and the hook. |

## Install

```bash
git clone https://github.com/empowerment-ai/claude-code-secrets-kit
cd claude-code-secrets-kit
brew install gitleaks
./install.sh
```

Restart Claude Code afterward (or open `/hooks` once) so it loads the new hook.

The `secret` CLI needs macOS. The hook, the deny rules, the git hook and the leak finder work on Linux too.

## How `secret` works

Each key is a Keychain item named `claude-secret:<name>`. Your project commits a `.secrets.map` that holds names only:

```
# .secrets.map
OPENAI_API_KEY = openai
STRIPE_SECRET_KEY = stripe/myapp
```

Then:

```bash
secret set openai                          # paste the key at a hidden prompt
secret run -- npm run dev                  # every key in .secrets.map, for this one command
secret run -e OPENAI_API_KEY=openai -- python app.py   # one key, no map
secret ensure openai                       # "stored", without printing it
secret init                                # turn an existing .env into a .secrets.map
secret protect openai                      # macOS asks you before any program reads this key
```

The key never touches a file in your project, and it never shows up in a command line where `ps` or your shell history could see it.

Two things to know:

- Any program running as you can read an unprotected item. That's how the Keychain's access list works for items created by the `security` tool. `secret protect` takes the access list away, so macOS asks you every time. Use it for the keys that can spend money or delete things.
- `secret get` and `secret env` print the key. They exist for programs that read it themselves (`KEY="$(secret get openai)" my-tool`). Don't run them bare in an AI session: anything printed there goes into the session transcript. The hook blocks that.

## The Claude Code part

Deny rules stop Claude's file tools from reading the files that hold keys. Paths in your user settings need `//` to mean "anywhere on disk", so the rules look like `Read(//**/.env)`. Anthropic's docs say these rules also cover simple Bash reads like `cat .env`, but not a script that opens a file itself or a command like `grep -r pattern .` ([source](https://code.claude.com/docs/en/settings-reference)). For a hard block, turn on Claude Code's [sandbox](https://code.claude.com/docs/en/sandboxing).

The hook (`block-secret-print.py`) catches the cases the deny rules don't know about: `secret get`, `security find-generic-password -w`, `gh auth token`, `aws secretsmanager get-secret-value`, `echo $SOME_API_KEY` and reading a `.env` with `grep` or `awk`. It allows the same commands when the value goes into a variable, a file, or the environment of the program that runs next (`KEY="$(secret get openai)" my-tool`). A key inside `$(...)` used as an argument only passes as the value of a credential flag that sends it without printing it: `curl -H` or `-u` (not with `-v`), `wget --header`, `gh secret set --body`, `docker login --password`. So `echo "$(secret get openai)"`, `sudo echo ...`, `docker run ... echo ...` and `bash -c '...'` are all blocked. It also stops `git commit --no-verify` (and `-n`, and `git -c core.hooksPath=...`), because an agent that hits the gitleaks block may try to commit around it. A program you hand a key to, with `secret run` or `KEY="$(...)" program`, has the key: the hook can't see what that program does with it, so it only stops commands that are plainly about showing the key (echo, printenv, an env dump, a `bash -c` or `python -c` given the key). It's a guardrail for honest mistakes. Someone determined can write a command it doesn't recognize.

Claude Code keeps session transcripts as plain text in `~/.claude/projects`, 30 days by default ([source](https://code.claude.com/docs/en/data-usage)). A key you printed in a session two weeks ago is still sitting in one of them. To keep them for less time, set `cleanupPeriodDays` in your settings. To check yours: `python3 tools/find-leaky-settings.py --transcripts` (counts only).

## Every repo at once

To run the git hook in every repo on your machine without copying it around:

```bash
mkdir -p ~/.config/git/hooks
cp git/pre-commit ~/.config/git/hooks/pre-commit
git config --global core.hooksPath ~/.config/git/hooks
```

With a global `core.hooksPath`, git stops running the hooks in each repo's `.git/hooks` folder, and a repo that sets its own `core.hooksPath` (Husky does) skips this one. If you use either, call this script from your existing hook instead.

## If you already leaked a key

1. Revoke or rotate it at the provider. Do this first.
2. Check the provider's logs for use you don't recognize.
3. Then clean up: `git rm --cached .claude/settings.local.json`, commit, and add the ignore line. Rewriting history (`git filter-repo`) is optional once the key is dead, and it doesn't reach forks or clones anyone already made.

## Tests

```bash
bash tests/test-secret.sh bin/secret            # 31 checks on a throwaway keychain, never your login keychain
python3 tests/test-hook.py claude/block-secret-print.py
bash tests/test-scanner.sh                      # a repo's own git config never runs a program during a scan
```

## License

MIT. See `LICENSE`.
