#!/usr/bin/env bash
# check-doc-paths.sh - lint the paths named in Markdown docs.
#
# What: for every given Markdown file (default: docs/usability/*.md)
#   1. every backticked repo-relative path (docs/ tools/ kernel/ wiki/
#      userland/ tests/ boot/) must exist in the tree - tracked, or new and
#      not ignored (so a doc may cite a file added in the same slice);
#   2. no host-specific checkout path may appear (a developer's home checkout,
#      a WSL drive mount, wsl.exe invocations) - docs describe the repo-root
#      Linux route from wiki/tooling/Dev-Host-Setup.md.
# Why: the 2026-06 usability campaign docs cited spec/plan files that no
#   longer exist on main and one developer's WSL checkout, and nothing caught
#   the drift.
# Skips: ':<line>' suffixes are stripped; placeholder/glob tokens containing
#   '<', '*', '{' or '$' are ignored; a trailing '/' is dropped.
# Usage: tools/test/check-doc-paths.sh [doc.md ...]
# Exit:  0 = clean; 1 = at least one problem (each printed as "<doc>: <reason>").
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

if [ "$#" -eq 0 ]; then
    set -- docs/usability/*.md
fi

problems=0
for doc in "$@"; do
    if [ ! -f "$doc" ]; then
        echo "$doc: no such file"
        problems=$((problems + 1))
        continue
    fi

    tokens="$(grep -oE '`(docs|tools|kernel|wiki|userland|tests|boot)/[^` ]+`' "$doc" | tr -d '`' | sort -u || true)"
    while IFS= read -r path; do
        if [ -z "$path" ]; then
            continue
        fi
        case "$path" in
            *'<'* | *'*'* | *'{'* | *'$'*) continue ;;
        esac
        path="${path%%:*}"
        path="${path%/}"
        if [ -z "$(git ls-files --cached --others --exclude-standard -- "$path" 2>/dev/null)" ]; then
            echo "$doc: missing repo path: $path"
            problems=$((problems + 1))
        fi
    done <<< "$tokens"

    if grep -nE '/root/source|/mnt/c|wsl\.exe|inside WSL' "$doc"; then
        echo "$doc: host-specific checkout path (use the repo-root Linux route)"
        problems=$((problems + 1))
    fi
done

if [ "$problems" -ne 0 ]; then
    echo "check-doc-paths: $problems problem(s)"
    exit 1
fi
echo "check-doc-paths: OK"
