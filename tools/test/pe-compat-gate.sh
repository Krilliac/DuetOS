# tools/test/pe-compat-gate.sh - sourced by ctest-boot-smoke.sh.
#
# Grades the PE-compat battery summary the kernel prints once every row has
# a verdict (PeCompatReportTask in kernel/proc/ring3_smoke.cpp):
#
#   [pe-compat-smoke] passed=N failed=M skipped=K
#
# The summary is REQUIRED by the boot gate, not just the per-row
# "[pe-compat-smoke] fail name=" lines: a row that hangs without a verdict
# holds the summary (and every fail line) back for up to 10 minutes, which is
# longer than the QEMU observation window, so without the summary signature
# the gate would pass on silence.

# pe_compat_summary_failed <serial-log>
# Prints the failed= count of the LAST summary line, or nothing when the log
# carries no summary. Always returns 0.
pe_compat_summary_failed()
{
    local log="$1"
    grep -aE '\[pe-compat-smoke\] passed=[0-9]+ failed=[0-9]+' "${log}" \
        | tail -1 \
        | sed -E 's/.*failed=([0-9]+).*/\1/' || true
}

# pe_compat_summary_verdict <serial-log>
# Prints one of: missing | failed=<N> | ok. Always returns 0.
pe_compat_summary_verdict()
{
    local failed
    failed="$(pe_compat_summary_failed "$1")"
    if [[ -z "${failed}" ]]; then
        echo "missing"
    elif [[ "${failed}" -gt 0 ]]; then
        echo "failed=${failed}"
    else
        echo "ok"
    fi
}
