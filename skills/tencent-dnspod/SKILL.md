---
name: tencent-dnspod
description: Manage DNS records on Tencent Cloud DNSPod with tccli. Use when the user asks to list, create, change, pause, or delete records in a DNSPod zone.
---

# Tencent Cloud DNSPod

Manage DNS records in a zone hosted on Tencent Cloud DNSPod. If the zone is hosted on Cloudflare, use the `cloudflare-dns` skill. If the user has not said which provider hosts the zone, ask before calling either one.

`${CLAUDE_SKILL_DIR}` is this folder. If it is empty, set it to this folder. Do not substitute a machine-specific path.

## What it runs

- `uv`, to run `tccli` and Python from this folder
- the `tccli dnspod` subcommands listed below
- `dig`, when verifying a change

## Network

- `tccli dnspod` calls the Tencent Cloud DNSPod API over HTTPS. `tccli` chooses the endpoint. Do not send the call to a different host unless the user asks.
- `dig` queries the name servers or the recursive resolver the user names.
- The first `uv sync` may download packages from the Python package index (pypi.org). A later `--frozen` run does so only when the local environment has to be recreated.
- Reading this skill makes no network call.

## Files

- Reads no project files. `tccli` reads its own credential store when it runs. Never open, print, copy, or quote that store, including `~/.tccli`.
- Writes a DNS record only after the user agrees to that exact change.
- `uv sync` creates a git-ignored `.venv/` in this folder. The skill writes no other local files.

## Credentials

Never ask the user to paste an access key id or a secret key into the chat. Never put either value in a command line, a repository file, or a log.

If a call is rejected for authentication, stop. Ask the user to run `tccli configure` in their own terminal. Ask them to use a sub-account key limited to DNSPod. Do not use a root-account key.

## Setup

Run this once when `.venv/` is missing:

```bash
uv sync --managed-python --frozen --project "${CLAUDE_SKILL_DIR}"
```

If `uv run` fails with `Failed to spawn: tccli`, the environment is missing or stale:

```bash
uv sync --managed-python --frozen --reinstall --project "${CLAUDE_SKILL_DIR}"
```

Upgrade with `uv add -U tccli --project "${CLAUDE_SKILL_DIR}"` and commit `uv.lock`. Do not use conda, and do not install `tccli` into another Python.

Each shell starts empty. Define the helpers in every command block. Use functions. A string variable is not word-split by zsh, so storing the command in a variable and expanding it does not run `tccli`.

```bash
T() { uv run --project "${CLAUDE_SKILL_DIR}" --frozen --managed-python tccli "$@"; }
P() { uv run --project "${CLAUDE_SKILL_DIR}" --frozen --managed-python python "$@"; }
T dnspod DescribeDomainList
```

`DescribeDomainList` is a read. It lists the zones these credentials can see. Show that list to the user before changing anything.

## Rules

1. List before writing. Run `DescribeRecordList` and show the user the records that already exist.
2. Ask the user before creating, changing, pausing, or deleting a real record. State the exact name, type, value, line, and TTL. Reads need no confirmation.
3. Leave alone any record the user has marked as protected. When they have not named protected records, change only the record they named in this request. Leave apex address records, `www`, name-server records, and mail records unchanged unless they explicitly include that record.
4. Add only the record they asked for. Do not create a wildcard (`*`) record unless they explicitly ask. Do not change MX, TXT, or CAA records they did not request.
5. To change or delete, take `RecordId` from a fresh list. Check that the name and value on that id are the ones the user named.
6. `ModifyRecord` sends the record fields again. Repeat the current name, type, and line from the fresh list. Change only the value or TTL the user asked for.
7. If the list looks truncated, stop and ask the user. Do not write from a partial list.
8. When the user keeps an operations log, append what changed, the previous value, how to revert it, and how it was verified.

## Commands

The API name of the default split line is the Chinese word for default, `默认`. Pass that exact string unless the user names another line.

`example.com`, `app`, `RECORD_ID`, `203.0.113.10`, and `203.0.113.20` below are placeholders. Use the user's zone and the record they agreed to. The two addresses are documentation addresses.

```bash
T dnspod DescribeRecordList --Domain example.com | P -c '
import sys, json
for r in json.load(sys.stdin)["RecordList"]:
    print(r["RecordId"], r["Name"], r["Type"], r["Value"], r["Line"], r["TTL"], r["Status"])
'

T dnspod CreateRecord --Domain example.com --SubDomain app --RecordType A \
    --RecordLine 默认 --Value 203.0.113.10 --TTL 600

T dnspod ModifyRecord --Domain example.com --RecordId RECORD_ID --SubDomain app \
    --RecordType A --RecordLine 默认 --Value 203.0.113.20 --TTL 600

T dnspod ModifyRecordStatus --Domain example.com --RecordId RECORD_ID --Status DISABLE
# Status ENABLE resumes a paused record.

T dnspod DeleteRecord --Domain example.com --RecordId RECORD_ID
```

The list command prints JSON. Format it with `P`, as above. Do not print the credential store.

## Verify

Ask the zone's authoritative name servers first, then a public recursive resolver the user names. Replace the two name-server placeholders with the zone's NS names.

```bash
dig +short app.example.com @ns1.example.com
dig +short app.example.com @ns2.example.com
```

The authoritative servers should show the new value on the first query. A recursive resolver can lag for up to the TTL. On macOS, join the lines from `dig` with `tr '\n' ' '`. The form `paste -sd ' '` waits for another argument on macOS.

Wait until the authoritative servers return the new value before any certificate request. Repeated failed issuances can hit the certificate authority's rate limit. A name that receives a publicly trusted certificate is published in a certificate transparency log. Confirm the label with the user when that publication matters.
