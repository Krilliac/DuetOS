#!/bin/bash

# DuetOS Wiki Navigation Validator
# Verifies all wiki .md files are listed in _Sidebar.md and vice versa.
#
# Adapted from Krilliac/SparkEngine tools/check-wiki-nav.sh.
#
# Usage:
#   ./check-wiki-nav.sh          # Check (default)
#   ./check-wiki-nav.sh check    # Same as above

set -e
# sort and comm must use the same collation on every host; pin the C locale
# so the result does not depend on the build host's LANG/LC_COLLATE.
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
WIKI_DIR="$PROJECT_ROOT/wiki"
SIDEBAR="$WIKI_DIR/_Sidebar.md"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()    { echo -e "${BLUE}[WIKI-NAV]${NC} $1"; }
log_success() { echo -e "${GREEN}[WIKI-NAV]${NC} $1"; }
log_warning() { echo -e "${YELLOW}[WIKI-NAV]${NC} $1"; }

ISSUES=0

if [ ! -f "$SIDEBAR" ]; then
    log_warning "_Sidebar.md not found at $SIDEBAR"
    exit 1
fi

log_info "Checking wiki navigation consistency..."

# Extract page slugs from markdown links in the sidebar. Links point at
# subfolder paths like `kernel/Memory-Management.md` — keep only the basename
# (slug) so we can compare against file slugs regardless of which category
# folder a page lives in. External links (http://, ../docs/...) are skipped.
#
# Use -oE, not -oP: the pattern needs no PCRE features, and GNU grep's -P
# aborts with "supports only unibyte and UTF-8 locales" under the non-UTF-8
# locales Git Bash on Windows commonly runs with. That abort produced an
# EMPTY sidebar list, which made every page look orphaned — the checker
# reported all 130 pages as navigation issues on a wiki that was fine.
sidebar_pages=$(grep -oE '\]\([^)]+\)' "$SIDEBAR" \
    | sed 's/\](//;s/)$//' \
    | grep -vE '^(https?:|\.\./|#)' \
    | sed -E 's|.*/||; s/\.md$//' \
    | sort -u)

# Fail loudly rather than reporting a false wiki-wide orphan list if the
# extraction ever comes back empty again (broken grep, renamed sidebar
# format, etc.). A populated _Sidebar.md can never yield zero links.
if [ -z "$sidebar_pages" ]; then
    log_warning "Extracted 0 links from $SIDEBAR — the checker is broken, not the wiki."
    exit 2
fi

# List actual wiki .md files (recursive into category subfolders), excluding
# internal helper docs prefixed with "_" at the wiki root.
actual_pages=$(find "$WIKI_DIR" -name '*.md' ! -path "$WIKI_DIR/_*.md" -printf '%f\n' \
    | sed 's/\.md$//' | sort -u)

orphaned=$(comm -23 <(echo "$actual_pages") <(echo "$sidebar_pages"))
if [ -n "$orphaned" ]; then
    log_warning "Pages in wiki/ but NOT in _Sidebar.md:"
    while IFS= read -r page; do
        echo -e "  ${YELLOW}->${NC} $page.md"
        ISSUES=$((ISSUES + 1))
    done <<< "$orphaned"
fi

missing=$(comm -13 <(echo "$actual_pages") <(echo "$sidebar_pages"))
if [ -n "$missing" ]; then
    log_warning "Pages in _Sidebar.md but NOT in wiki/:"
    while IFS= read -r page; do
        echo -e "  ${RED}x${NC} $page (linked in sidebar but file missing)"
        ISSUES=$((ISSUES + 1))
    done <<< "$missing"
fi

if [ "$ISSUES" -eq 0 ]; then
    page_total=$(echo "$actual_pages" | wc -l)
    log_success "Wiki navigation is consistent (${page_total} pages, all in sidebar)"
    exit 0
else
    log_warning "$ISSUES navigation issue(s) found"
    exit 1
fi
