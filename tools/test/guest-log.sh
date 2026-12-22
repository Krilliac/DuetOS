# tools/test/guest-log.sh -- reading a serial log while the guest still writes it.
#
# The kernel writes one log line in many pieces, and COM1 passes them on slowly:
# a script that finds the start of a line can read it before its end is there
# (CI, usb-msc-smoke.sh: "online" seen, the lba0-crc32 of the same line not yet).
# Whoever takes a value out of a line, or decides by what a line lacks, reads it
# through these functions: a line exists for them once its newline is written.
# Waiting for a fixed string without looking at the rest needs neither.
#
# Usage: source "${REPO_ROOT}/tools/test/guest-log.sh"
# Contract test: tools/test/test-guest-log-reading-contract.py

# finished_lines FILE: every line of FILE that is complete; nothing without FILE.
finished_lines()
{
    [[ -f "$1" ]] || return 0
    head -n "$(wc -l < "$1")" -- "$1"
}

# finished_line FILE TEXT: the first complete line that contains TEXT; status 1
# when there is none. Not a pipe: under pipefail, grep leaving at the first match
# would make the writer's SIGPIPE look like "not found".
finished_line()
{
    grep -a -m1 -F -- "$2" < <(finished_lines "$1")
}
