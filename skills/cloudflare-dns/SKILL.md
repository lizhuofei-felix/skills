---
name: cloudflare-dns
description: Manage DNS records on Cloudflare with flarectl. Use when the user asks to list, create, change, or delete records in a Cloudflare zone.
---

# Cloudflare DNS

Manage DNS records in a zone hosted on Cloudflare, using `flarectl`. If the zone is hosted on Tencent Cloud DNSPod, use the `tencent-dnspod` skill. If the user has not said which provider hosts the zone, ask before calling either one.

`${CLAUDE_SKILL_DIR}` is this folder. It has no scripts and no Python project.

`flarectl` is a separate program. This skill does not install it. If `flarectl` is missing, say so and stop. Do not install software unless the user asks.

## What it runs

- `flarectl` DNS subcommands listed below
- `dig`, when verifying a change
- optionally, the macOS `security` command, and only when the user has given the keychain item name to use

## Network

- `flarectl` DNS subcommands call the Cloudflare API over HTTPS, at the default host built into `flarectl`. Do not point them at another host unless the user asks.
- `dig` queries the name servers or the recursive resolver the user names.
- Reading this skill makes no network call.

## Files

- Reads no project files. Do not search the disk, the shell history, or a keychain for a token.
- The token is the `CF_API_TOKEN` environment variable, or a secret store the user names.
- Writes a DNS record only after the user agrees to that exact change. Writes no repository file. Never write the token into a repository, a log, or a command argument.

## Credentials

The token should be limited to one zone and to DNS edit plus zone read. A broader token is the wrong credential for this skill.

Never ask the user to paste the token into chat. Never print `CF_API_TOKEN`. Never run a command whose output is the token.

If `CF_API_TOKEN` is unset, stop and ask the user to load it in their own terminal. Do not invent a store location.

When the user says the token is in the macOS keychain and gives the item name, load it into the environment inside the same command. The item name below is a placeholder. Use the name they give. If they have not given one, do not guess, and do not list keychain items.

```bash
export CF_API_TOKEN="$(security find-generic-password -s example-cloudflare-dns-token -w)"
```

They can store a token themselves, without echoing it, with:

```bash
security add-generic-password -U -a "$USER" -s example-cloudflare-dns-token -w
```

If the API rejects the token, stop. Ask the user to issue a replacement in the Cloudflare dashboard and store it themselves. The dashboard path is API tokens, the template that edits zone DNS, plus zone read, limited to that one zone.

`flarectl dns create --help` lists options. Do not put a real token on a command line to read help.

## Rules

1. List before writing, and show the user the records that already exist.
2. Ask the user before creating, changing, or deleting a real record. State the exact name, type, value, TTL, and whether the record is proxied. Reads need no confirmation.
3. Create address and alias records as DNS-only. `flarectl dns create` without `--proxy` does that. Turn the proxy on only when the user asks. An HTTP certificate challenge may need to reach the origin directly, some networks block the provider's proxy addresses, and a proxy can time out a long connection.
4. Leave alone any record the user has marked as protected. Do not change the proxy state of an existing record unless they ask.
5. Add only the record they asked for. Do not create a wildcard (`*`) record unless they explicitly ask. Do not change MX, TXT, or CAA records they did not request.
6. To change or delete, take the record id from a fresh list. Check that the name and value on that id are the ones the user named.
7. When the user keeps an operations log, append what changed, the previous value, how to revert it, and how it was verified.

## Commands

Each shell starts empty. Load `CF_API_TOKEN` the way the Credentials section describes before these commands. `example.com`, `app`, `RECORD_ID`, `203.0.113.10`, and `203.0.113.20` are placeholders. Use the user's zone and the record they agreed to. The addresses are documentation addresses. `--ttl 1` means automatic TTL.

```bash
flarectl dns list --zone example.com

flarectl dns create --zone example.com --name app --type A --content 203.0.113.10 --ttl 1

flarectl dns update --zone example.com --id RECORD_ID --name app --type A --content 203.0.113.20 --ttl 1

flarectl dns delete --zone example.com --id RECORD_ID
```

## Verify

Ask the zone's authoritative name servers first, then a public recursive resolver the user names. Replace the placeholders with the zone's NS names.

```bash
dig +short app.example.com @ns1.example.com
dig +short app.example.com @ns2.example.com
```

Both authoritative servers should show the new value within a few seconds. A recursive resolver can lag. On macOS, join the lines from `dig` with `tr '\n' ' '`. The form `paste -sd ' '` waits for another argument on macOS.

Wait until the authoritative servers return the new value before any certificate request. Repeated failed issuances can hit the certificate authority's rate limit. A name that receives a publicly trusted certificate is published in a certificate transparency log. Confirm the label with the user when that publication matters.
