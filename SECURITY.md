# Security policy

## Supported versions

Only the latest commit on `main` is supported. Fixes land there; there are no maintained older releases.

## Reporting a vulnerability

This repository holds security tooling, so the interesting reports are:

- a file that the scanner reports as clean although it hides text or an injection from the reader (a bypass),
- a file that crashes or stalls a scanner or the hook, or makes it read far more than its resource limits allow,
- a script that does more than its `SKILL.md` says (network access, files written outside what is documented).

Please report these **privately** with GitHub's "Report a vulnerability" button on the repository's Security tab (private vulnerability reporting). Do not open a public issue or pull request that contains a working bypass or a crashing file.

Include the skill and commit, the command you ran, and a minimal file that shows the problem. You can expect a reply on a best-effort basis; this is a personal open-source project.

There is no bug bounty.

## Scope

A scanner is a boundary check, not a guarantee. Limitations that `skills/prompt-guard/SKILL.md` already lists (for example text drawn inside image pixels) are known and are not vulnerabilities.
