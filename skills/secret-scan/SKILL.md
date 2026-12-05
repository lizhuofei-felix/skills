---
name: secret-scan
description: Scan a git repository for leaked secrets with gitleaks over history, uncommitted changes, and new files, plus an optional comparison against a local values file the user supplies. Use before a commit or push, before making a repository public, or when the user asks for a secret scan.
---

# Secret scan

Scan a git repository for leaked secrets. The scan is read-only. It does not edit, commit, or push. It never prints a secret value.

Scan only a repository the user named. With no path, the script uses the current directory.

`${CLAUDE_SKILL_DIR}` is this folder.

## What it runs

```bash
bash "${CLAUDE_SKILL_DIR}/scripts/scan.sh" --quick [repo ...]
bash "${CLAUDE_SKILL_DIR}/scripts/scan.sh" --secrets /path/to/values [repo ...]
```

- `git`, to read history, the index, the work tree, and the ignore rules
- `gitleaks`, which must already be on `PATH`
- `uv` and Python from this folder, only for the optional value comparison

`--quick` runs gitleaks and skips the value comparison. Add `--allow 'GLOB:KEY'` to mark a public value. That flag is passed through to `scripts/check.py`.

Exit `0` means no finding. Exit `1` means a finding: do not commit or push until it is resolved. Exit `2` means the command line or the environment stopped the scan (for example `gitleaks` is missing, or the values file is unsafe to use).

## Network

The scan makes no network call. It does not open SSH and it does not call a cloud API. The first `uv sync` for this folder may download packages from the Python package index (pypi.org). A later `--frozen` run does so only when the local environment has to be recreated.

## Files

Reads:

- the git repository you pass: every blob reachable from any ref, commit messages, `git diff HEAD`, the index (through `gitleaks`), and untracked files that are not ignored
- the values file, only when `--secrets` is set

Writes a temporary directory, mode `700`, and deletes it on exit. It does not write into the repository.

Never read credential stores, keychains, SSH configuration, or remote hosts to build the values file. The user creates that file and passes its path.

## gitleaks

If `gitleaks` is not on `PATH`, stop and say so. The script exits `2`. Do not install it unless the user asks.

As of gitleaks 8.30, the four passes cover different trees:

- `gitleaks git` reads commits. It does not see untracked files.
- `gitleaks git --pre-commit` reads unstaged changes (`git diff`). It does not see the index.
- `gitleaks git --staged` reads the index. It does not see unstaged changes.
- `gitleaks dir` reads each untracked file that is not ignored.

A finding report uses `--redact=100` and keeps only `RuleID`, `File`, `Line`, `Commit`, and `Finding` lines. Do not drop `--redact=100`. Do not write a report file that contains raw values. In this version `--redact` takes a percentage, so the flag is `--redact=100`. A bare `--redact` can swallow the next flag.

## Value comparison (opt-in)

This pass is off unless the user supplies a file with `--secrets`. The file lists secret values they want the scan to look for. The script refuses the file when git tracks it, and when it sits inside a repository and is not ignored. Keep it outside the repository, for example `~/.config/secret-scan/values`, or as an ignored local file.

The agent does not create this file, does not copy values into it, and does not ask the user to paste secrets into chat.

`scripts/check.py` reads the file and prints `file`, `key`, and `count` for each match. It does not print the value.

Formats, chosen from the file contents:

- `KEY=value` lines, with an optional `export` and optional quotes, when every non-comment line has that shape
- a JSON object or array: every string value, reported by its path
- a PEM private key, detected when the text contains `PRIVATE KEY`: each body line is a value
- otherwise one value per non-empty, non-comment line

Values shorter than 6 characters, and values made only of digits, are skipped. A match is a substring count, so a short or common value can match unrelated text. Use distinct values. A file that contains `PRIVATE KEY` is parsed as a PEM block even if it also has `KEY=value` lines.

`--allow 'name-glob:key'` reports a match as allowed and does not fail the run. The glob is applied to the file name.

`--quick` skips this pass even when `--secrets` is present.

## When something is found

- Uncommitted or untracked: remove the value from the file, run the scan again, then commit.
- Committed on this machine and not pushed: ask the user before rewriting history. Rewriting more than the latest commit needs an explicit yes. Run the scan again before any push.
- Already pushed: stop. Tell the user to rotate the secret first. Rewriting published history needs their explicit consent, and the rewrite does not undo the leak.

Report the repository, the file, and the key. Do not report the value.
