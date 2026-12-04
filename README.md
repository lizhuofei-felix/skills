# agent-skills

A collection of open-source agent skills for coding agents such as Claude Code, Codex, Cursor and Antigravity. Each skill is a self-contained folder with a `SKILL.md` that tells the agent when and how to use it.

**Status:** private, work in progress.

## Layout

One folder per skill:

```
<skill-name>/
├── SKILL.md        # required: front matter (name, description) and instructions
├── scripts/        # optional: helper scripts the skill runs
└── references/     # optional: extra documents the skill loads on demand
```

Python helpers use `uv` and live inside the skill's own folder as a self-contained project (`pyproject.toml`, `uv.lock`, `.python-version`).

## Install a skill

Copy the skill's folder into the skills directory of your tool. For example, for Claude Code:

```sh
# User-level (available in every project)
cp -R <skill-name> ~/.claude/skills/

# Project-level (committed with that project)
cp -R <skill-name> <your-project>/.claude/skills/
```

Other tools (Codex, Cursor, Antigravity) use their own skills directory; check that tool's documentation for the path, then copy the folder there in the same way.

## Skills

| Skill | Description | Status |
| --- | --- | --- |
| `prompt-guard` | Pre-ingestion prompt-injection scans for untrusted files | Coming soon |

## Safety

A skill is a set of instructions plus, often, scripts that your agent will run. Read a skill's `SKILL.md` and its `scripts/` before installing it. Each skill in this repo documents the commands it runs, whether it uses the network, and which files it reads.

## License

[MIT](LICENSE) © 2026 Li Zhuofei Felix
