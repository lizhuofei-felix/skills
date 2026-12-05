#!/usr/bin/env bash
# Scan git repositories for leaked secrets. Read-only: it does not edit, commit, or push.
# It never prints a secret value.
#
# Usage: bash scripts/scan.sh [--quick] [--secrets PATH] [--allow GLOB:KEY ...] [repo ...]
# Exit 0: no finding. Exit 1: a finding. Exit 2: usage or environment.
# --quick skips the optional value comparison. With no --secrets file, that comparison is skipped.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SKILL_DIR="$(cd "$HERE/.." && pwd)"

QUICK=0
SECRETS=""
REPOS=()
ALLOWS=()

usage() {
  sed -n '2,7p' "$0"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --quick)
      QUICK=1
      shift
      ;;
    --secrets)
      shift
      if [ $# -eq 0 ]; then
        echo "error: --secrets needs a path" >&2
        exit 2
      fi
      SECRETS="$1"
      shift
      ;;
    --allow)
      shift
      if [ $# -eq 0 ] || ! printf '%s' "$1" | grep -q ':'; then
        echo "error: --allow needs GLOB:KEY" >&2
        exit 2
      fi
      ALLOWS+=("--allow" "$1")
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [ $# -gt 0 ]; do
        REPOS+=("$1")
        shift
      done
      ;;
    -*)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
    *)
      REPOS+=("$1")
      shift
      ;;
  esac
done

if [ "${#REPOS[@]}" -eq 0 ]; then
  REPOS+=("$(pwd)")
fi

NORM=()
for r in "${REPOS[@]}"; do
  if [ ! -d "$r" ]; then
    echo "error: not a directory: $r" >&2
    exit 2
  fi
  abs="$(cd "$r" && pwd)"
  if ! git -C "$abs" rev-parse --git-dir >/dev/null 2>&1; then
    echo "error: not a git repository: $abs" >&2
    exit 2
  fi
  NORM+=("$abs")
done
REPOS=("${NORM[@]}")

if [ -n "$SECRETS" ]; then
  if [ ! -f "$SECRETS" ]; then
    echo "error: secrets file not found: $SECRETS" >&2
    exit 2
  fi
  sec_dir="$(cd "$(dirname "$SECRETS")" && pwd)"
  sec_abs="$sec_dir/$(basename "$SECRETS")"
  if git -C "$sec_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    repo_top="$(git -C "$sec_dir" rev-parse --show-toplevel)"
    rel="${sec_abs#"$repo_top"/}"
    if git -C "$repo_top" ls-files --error-unmatch -- "$rel" >/dev/null 2>&1; then
      echo "error: secrets file is tracked by git: $sec_abs" >&2
      exit 2
    fi
    if ! git -C "$repo_top" check-ignore -q -- "$rel"; then
      echo "error: secrets file is inside a git repository and is not ignored: $sec_abs" >&2
      exit 2
    fi
  fi
fi

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "error: gitleaks is not installed. Install it, then re-run. This script does not install software." >&2
  exit 2
fi

GL=(--redact=100 --no-banner --no-color --log-level error)
FAIL=0

echo "== gitleaks (history, unstaged changes, staged changes, new files)"

show_filtered() {
  gitleaks "$@" "${GL[@]}" -v 2>&1 | grep -E '^(RuleID|File|Line|Commit|Finding):' || true
}

for r in "${REPOS[@]}"; do
  bad=0
  if ! gitleaks git "$r" "${GL[@]}" >/dev/null 2>&1; then
    bad=1
    echo "  finding: $r history"
    show_filtered git "$r" | sed 's/^/    /'
  fi
  if ! gitleaks git "$r" --pre-commit "${GL[@]}" >/dev/null 2>&1; then
    bad=1
    echo "  finding: $r unstaged"
    show_filtered git "$r" --pre-commit | sed 's/^/    /'
  fi
  if ! gitleaks git "$r" --staged "${GL[@]}" >/dev/null 2>&1; then
    bad=1
    echo "  finding: $r staged"
    show_filtered git "$r" --staged | sed 's/^/    /'
  fi
  while IFS= read -r -d '' f; do
    [ -n "$f" ] || continue
    [ -f "$r/$f" ] || continue
    if ! gitleaks dir "$r/$f" "${GL[@]}" >/dev/null 2>&1; then
      bad=1
      echo "  finding: $r new file $f"
      show_filtered dir "$r/$f" | sed 's/^/    /'
    fi
  done < <(git -C "$r" ls-files -z --others --exclude-standard)
  if [ "$bad" -eq 0 ]; then
    echo "  clean: $r"
  else
    FAIL=1
  fi
done

if [ "$QUICK" -eq 1 ] || [ -z "$SECRETS" ]; then
  if [ "$QUICK" -eq 1 ]; then
    echo "Value comparison skipped (--quick)."
  else
    echo "Value comparison skipped (no --secrets file)."
  fi
  echo
  if [ "$FAIL" -eq 0 ]; then
    echo "Scan finished: no findings."
    exit 0
  fi
  echo "Scan finished: findings above. Do not commit or push until they are resolved."
  exit 1
fi

echo "== value comparison (counts only; values are not printed)"
W="$(mktemp -d)"
chmod 700 "$W"
trap 'rm -rf "$W"' EXIT
: > "$W/corpus.txt"

for r in "${REPOS[@]}"; do
  {
    if git -C "$r" rev-parse --verify HEAD >/dev/null 2>&1; then
      git -C "$r" rev-list --all --objects | cut -d' ' -f1 \
        | git -C "$r" cat-file --batch-check='%(objecttype) %(objectname)' \
        | awk '$1=="blob"{print $2}' \
        | git -C "$r" cat-file --batch
      git -C "$r" log --all --format='%B'
      git -C "$r" diff HEAD || true
    fi
    while IFS= read -r -d '' f; do
      printf '\n'
      cat "$r/$f" || true
    done < <(git -C "$r" ls-files -z --others --exclude-standard)
  } >> "$W/corpus.txt"
done

bytes="$(wc -c < "$W/corpus.txt" | tr -d ' ')"
echo "  corpus: ${bytes} bytes"

set +e
# shellcheck disable=SC2086
uv run --project "$SKILL_DIR" --frozen --managed-python python "$HERE/check.py" \
  "$W/corpus.txt" "$SECRETS" ${ALLOWS[@]+"${ALLOWS[@]}"}
VALUE_RC=$?
set -e

echo
if [ "$FAIL" -ne 0 ] || [ "$VALUE_RC" -eq 1 ]; then
  echo "Scan finished: findings above. Do not commit or push until they are resolved."
  exit 1
fi
if [ "$VALUE_RC" -ne 0 ]; then
  echo "Scan finished: the value comparison could not be completed."
  exit "$VALUE_RC"
fi
echo "Scan finished: no findings."
exit 0
