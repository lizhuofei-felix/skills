# cloudflare-dns

Instructions for an agent that manages DNS records on Cloudflare with `flarectl`. The folder is the skill. See [SKILL.md](SKILL.md) for the rules and the commands.

- **License:** MIT, see [LICENSE](LICENSE).
- **Network:** a DNS subcommand calls the Cloudflare API over HTTPS, at the default host `flarectl` uses. `dig` queries only the name servers or resolver named in the command. Reading this skill makes no network call. This skill does not download Python packages.
- **Files:** the skill reads and writes no project files. The API token stays in the environment, or in a secret store the user names. It is never written into a repository.

## Install

Install `flarectl` with the method you use for command-line tools. This folder does not vendor it and does not ship a Python environment.

The token is an API token scoped to one zone, with DNS edit and zone read. Create and store it yourself. The agent must not ask you to paste it into chat. The commands and the confirmation rules are in [SKILL.md](SKILL.md).
