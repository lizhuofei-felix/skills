# tencent-dnspod

Instructions for an agent that manages DNS records on Tencent Cloud DNSPod with `tccli`. The folder is the skill. See [SKILL.md](SKILL.md) for the rules and the commands.

- **License:** MIT, see [LICENSE](LICENSE).
- **Network:** a `dnspod` subcommand calls the Tencent Cloud DNSPod API over HTTPS. `tccli` chooses that endpoint. `dig` queries only the name servers or resolver named in the command. The first `uv sync` may download packages from the Python package index (pypi.org). Reading this skill makes no network call.
- **Files:** the skill reads no project files. `tccli` reads its own credential store when a command runs; do not open or print that store. `uv sync` writes a git-ignored `.venv/` in this folder.
- **Python:** 3.12 or newer, managed with [uv](https://docs.astral.sh/uv/).

## Install

From this folder:

```bash
uv sync --managed-python --frozen
```

`uv sync` creates `.venv/` from `uv.lock`. Packages are downloaded from the Python package index the first time only (and again if a later `uv run` has to recreate the environment). Nothing is installed globally.

`uv run --frozen tccli --help` stays on this machine. Any `tccli dnspod` subcommand calls the API. Follow [SKILL.md](SKILL.md): list first, and ask the user before a create, change, or delete.
