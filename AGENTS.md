# Repository rules

This repo holds open-source agent skills. `AGENTS.md` is the source of truth; `CLAUDE.md` is a symlink to it. Edit `AGENTS.md` only.

## Language

- Everything in the repo is English: README, docs, skill text, comments, commit messages, PR titles and descriptions.

## Git

- Commit messages are English and imperative (for example "Add prompt-guard skill").
- Commits are authored solely by the repo owner. No `Co-Authored-By`, `Signed-off-by`, "Generated with" or any other tool or AI attribution in commits, PRs, issues or files.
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

## Python

- `uv` only. No conda, no system Python, no `pip install`, no `requirements.txt`.
- A skill's Python tool is a self-contained uv project inside the skill folder: `pyproject.toml`, `uv.lock`, `.python-version` (committed), `.venv/` (git-ignored). Run it with `uv run --project <dir> --frozen python ...`.
- Use a uv-managed interpreter (`--managed-python`).
