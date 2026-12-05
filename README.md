# skills

[![CI](https://github.com/lizhuofei-felix/skills/actions/workflows/ci.yml/badge.svg)](https://github.com/lizhuofei-felix/skills/actions/workflows/ci.yml)

A collection of open-source agent skills for coding agents such as Claude Code, Codex, Cursor and Antigravity. Each skill is a self-contained folder with a `SKILL.md` that tells the agent when and how to use it.

**Status:** early. Four skills so far (`prompt-guard`, `tencent-dnspod`, `cloudflare-dns`, `secret-scan`); more will follow.

## Layout

Skills live under `skills/`, one folder per skill:

```
skills/
└── <skill-name>/
    ├── SKILL.md        # required: front matter (name, description) and instructions
    ├── scripts/        # optional: helper scripts the skill runs
    └── references/     # optional: extra documents the skill loads on demand
```

Python helpers use `uv` and live inside the skill's own folder as a self-contained project (`pyproject.toml`, `uv.lock`, `.python-version`).

## Install

With the open [skills CLI](https://github.com/vercel-labs/skills):

```sh
# Choose skills and agents interactively
npx skills add lizhuofei-felix/skills

# List the skills in this repo without installing
npx skills add lizhuofei-felix/skills --list

# Install one skill for one agent, user-wide
npx skills add lizhuofei-felix/skills --skill <skill-name> -a claude-code -g
```

Or copy a skill's folder into the skills directory of your tool. For Claude Code:

```sh
# User-level (available in every project)
cp -R skills/<skill-name> ~/.claude/skills/

# Project-level (committed with that project)
cp -R skills/<skill-name> <your-project>/.claude/skills/
```

Other tools (Codex, Cursor, Antigravity) use their own skills directory; check that tool's documentation for the path, then copy the folder there in the same way.

As a Claude Code plugin marketplace:

```
/plugin marketplace add lizhuofei-felix/skills
/plugin install prompt-guard@skills
```

## Skills

| Skill | Description | Status |
| --- | --- | --- |
| [`prompt-guard`](skills/prompt-guard) | Pre-ingestion prompt-injection scans for untrusted PDF, HTML, DOCX, PPTX, XLSX, SVG, Markdown and image files, with an optional pre-tool-use hook | Available |
| [`tencent-dnspod`](skills/tencent-dnspod) | Manage DNS records on Tencent Cloud DNSPod with tccli. List before writing, and ask before a create, change, or delete | Available |
| [`cloudflare-dns`](skills/cloudflare-dns) | Manage DNS records on Cloudflare with flarectl. List before writing, and ask before a create, change, or delete | Available |
| [`secret-scan`](skills/secret-scan) | Scan a git repository with gitleaks (history, uncommitted changes, and new files) and an optional local values file | Available |

DNS changes go to the provider only after you agree to the exact record. `secret-scan` stays on this machine unless you pass a values file you created yourself.

The `prompt-guard` hook skips text files under the directories listed in the `PROMPT_GUARD_TRUSTED_DIRS` environment variable (paths separated by `os.pathsep`, empty by default). See [its README](skills/prompt-guard/README.md).

## Safety

A skill is a set of instructions plus, often, scripts that your agent will run. Read a skill's `SKILL.md` and its `scripts/` before installing it. Each skill in this repo documents the commands it runs, whether it uses the network, and which files it reads.

## Security

To report a way around a scanner or a parser crash, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Li Zhuofei Felix
