"""Compare a text corpus with values from local files.

Prints the file, the key, and the hit count. Never prints a value.

Usage:
  python check.py CORPUS [--allow GLOB:KEY ...] SECRET_FILE ...

Exit 0 when every compared value is absent.
Exit 1 when a value is present and is not allowed.
Exit 2 when the corpus or a secrets file cannot be used, or when no value
is long enough to compare.
"""

from __future__ import annotations

import fnmatch
import glob
import json
import os
import re
import sys

ENV_LINE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$"
)


def _strip_quote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def values_in(text: str) -> list[tuple[str, str]]:
    """Return (key, value) pairs from one secrets-file body."""
    if "PRIVATE KEY" in text:
        found = []
        for index, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped and "PRIVATE KEY" not in stripped:
                found.append((f"pem-line-{index}", stripped))
        return found

    body = text.lstrip("\ufeff").strip()
    if body:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        else:
            if data is not None and not isinstance(data, (str, int, float, bool)):
                found: list[tuple[str, str]] = []

                def walk(node: object, key: str = "") -> None:
                    if isinstance(node, dict):
                        for child_key, child in node.items():
                            path = f"{key}.{child_key}" if key else str(child_key)
                            walk(child, path)
                    elif isinstance(node, list):
                        for index, child in enumerate(node):
                            walk(child, f"{key}[{index}]")
                    elif isinstance(node, str) and node:
                        found.append((key or "(value)", node))

                walk(data)
                return found

    lines: list[tuple[int, str]] = []
    for index, line in enumerate(text.splitlines(), start=1):
        raw = line.strip()
        if raw and not raw.startswith("#"):
            lines.append((index, raw))

    pairs: list[tuple[str, str]] = []
    for index, raw in lines:
        match = ENV_LINE.match(raw)
        if not match:
            pairs = []
            break
        pairs.append((match.group(1), _strip_quote(match.group(2))))
    if pairs:
        return pairs
    return [(f"line-{index}", raw) for index, raw in lines]


def values_of(path: str) -> list[tuple[str, str]]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return values_in(handle.read())


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(
            "usage: check.py CORPUS [--allow GLOB:KEY ...] SECRET_FILE ...",
            file=sys.stderr,
        )
        return 2

    corpus_path = args.pop(0)
    try:
        with open(corpus_path, encoding="utf-8", errors="replace") as handle:
            corpus = handle.read()
    except OSError as exc:
        print(f"  unreadable: {corpus_path}: {exc}")
        return 2

    allow: list[tuple[str, str]] = []
    files: list[str] = []
    while args:
        item = args.pop(0)
        if item == "--allow":
            if not args or ":" not in args[0]:
                print("usage: --allow needs GLOB:KEY", file=sys.stderr)
                return 2
            pattern, key = args.pop(0).split(":", 1)
            allow.append((pattern, key))
        else:
            files.append(item)
    if not files:
        print("usage: at least one secrets file is required", file=sys.stderr)
        return 2

    checked = hits = allowed_hits = 0
    problems = 0
    for pattern in files:
        paths = sorted(glob.glob(pattern))
        if not paths and os.path.isfile(pattern):
            paths = [pattern]
        if not paths:
            print(f"  missing: no file matched {pattern}")
            problems += 1
            continue
        for path in paths:
            try:
                extracted = values_of(path)
            except OSError as exc:
                print(f"  unreadable: {path}: {exc}")
                problems += 1
                continue
            for key, value in extracted:
                if len(value) < 6 or value.isdigit():
                    continue
                checked += 1
                count = corpus.count(value)
                if not count:
                    continue
                name = os.path.basename(path)
                permitted = any(
                    fnmatch.fnmatch(name, glob_pat) and key == allowed_key
                    for glob_pat, allowed_key in allow
                )
                if permitted:
                    allowed_hits += 1
                    print(f"  allowed: {path} key {key} count {count}")
                else:
                    hits += 1
                    print(f"  finding: {path} key {key} count {count}")

    extra = f", allowed {allowed_hits}" if allowed_hits else ""
    print(f"  compared {checked} values: findings {hits}{extra}")
    if hits:
        return 1
    if problems or checked == 0:
        if checked == 0 and not problems:
            print("  warning: no values to compare")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
