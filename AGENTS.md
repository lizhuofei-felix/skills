# Repository rules

This repo holds open-source agent skills. `AGENTS.md` is the source of truth; `CLAUDE.md` is a symlink to it. Edit `AGENTS.md` only.

## Language

- Everything in the repo is English: README, docs, skill text, comments, commit messages, PR titles and descriptions.

## Git

- Commit messages are English and imperative (for example "Add prompt-guard skill").
- Do not change git config or use another identity.

## Skills

- Skills live under the top-level `skills/` folder: one folder per skill, `skills/<skill-name>/`, named in lowercase kebab-case, with a `SKILL.md` (front matter `name` and `description`). Optional `scripts/` and `references/`.
- `skills/.gitkeep` only keeps the folder in git while it is empty; delete it when the first skill is added.
- Every skill documents, in its `SKILL.md`:
  - which commands it runs,
  - whether it touches the network (and which hosts),
  - which files it reads and writes.
- No secrets, tokens, personal paths (such as `/Users/<name>/...`) or personal data in any file. Use `${CLAUDE_SKILL_DIR}`, relative paths or `~`.
- Do not copy third-party skill text or code without its license permitting it; keep the license and credit the source.

## Naming

- Use two or three words in lowercase kebab-case for skill names, with ASCII letters, digits, and hyphens only. Use `[thing]-[function]` (e.g. `prompt-guard`) or `[service]-[function]` (e.g. `cloudflare-dns`). Omit vendor or tool prefixes such as `claude-` and `agent-`, and omit version numbers.
- Use the same skill name for the folder, the `name` in `SKILL.md` front matter, the `README.md` H1, the `pyproject.toml` project `name` if present, and the marketplace plugin `name`.
- Write the `SKILL.md` H1 as a human-readable title in sentence case. Preserve the official casing of product names.
- Never rename a published skill. Add a new skill and deprecate the old one in its `README.md`.
- Use `snake_case.py` for Python files, lowercase hyphen-separated names for shell scripts, and `test_<topic>.py` for tests.
- Use the fixed file names `README.md`, `SKILL.md`, `LICENSE`, `SECURITY.md`, and `AGENTS.md`.
- Use imperative kebab-case phrases for branches (e.g. `add-infra-skills`) and `v<major>.<minor>.<patch>` for release tags.

## Python

- `uv` only. No conda, no system Python, no `pip install`, no `requirements.txt`.
- A skill's Python tool is a self-contained uv project inside the skill folder: `pyproject.toml`, `uv.lock`, `.python-version` (committed), `.venv/` (git-ignored). Run it with `uv run --project <dir> --frozen python ...`.
- Use a uv-managed interpreter (`--managed-python`).
