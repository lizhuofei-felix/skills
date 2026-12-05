# secret-scan

A read-only scan for leaked secrets in a git repository. `gitleaks` covers commit history, unstaged changes, staged changes, and new files. An optional second pass compares the repository text with a values file you supply and prints only the file, the key, and the hit count.

The folder is the skill. See [SKILL.md](SKILL.md).

- **License:** MIT, see [LICENSE](LICENSE).
- **Network:** the scan makes none. The first `uv sync` may download packages from the Python package index (pypi.org).
- **Files:** the scan reads the git repository you pass and, only with `--secrets`, the values file you pass. It writes a temporary directory and deletes it on exit. It does not read credential stores.
- **Python:** 3.12 or newer, managed with [uv](https://docs.astral.sh/uv/). `gitleaks` is a separate program. This skill does not install it.

## Install

From this folder:

```bash
uv sync --managed-python --frozen
```

`gitleaks` must be on `PATH` before a scan. If it is missing, `scripts/scan.sh` exits `2` and does not install it.

## Scan

```bash
bash scripts/scan.sh --quick
bash scripts/scan.sh --secrets ~/.config/secret-scan/values /path/to/repo
```

`--quick` is the gitleaks pass only. The values file is opt-in, is never committed, and is refused when git would track it. Build that file yourself. Do not put real values in this repository.

Exit `0` means no finding. Exit `1` means a finding. Exit `2` means the scan did not run to completion.

## Tests

```bash
uv sync --managed-python --frozen
uv run --frozen pytest
```

The tests build temporary git repositories and use synthetic values. They do not scan any other repository.
