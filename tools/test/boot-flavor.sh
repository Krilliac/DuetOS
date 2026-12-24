#!/usr/bin/env bash
# tools/test/boot-flavor.sh - what a serial log says about the build it came
# from. Sourced by profile-boot-smoke.sh, ctest-boot-smoke.sh, bochs-smoke.sh.
#
#   source tools/test/boot-flavor.sh
#   read_boot_flavor LOG    # sets FLAVOR_BANNER (may be empty) and SELFTESTS
#
# Only the flavor banner says whether the boot self-tests were built in, and
# that decides what the log must hold. SELFTESTS is on or off when one whole
# banner line is there (name, then +knob words, to the end of the line) and
# unknown otherwise. A banner that lost its end can still look whole, so one
# without +selftests is believed only if the klog self-test, which such a
# kernel runs right before the banner, left no line either.
#
# Unknown is never read as off: the caller must fail such a run, and until
# then keep every requirement that self-tests bring.

# shellcheck disable=SC2034  # both are read by the sourcing script
read_boot_flavor() {
    local log="$1"
    # [[:cntrl:]] is the carriage return that the serial line ends with.
    FLAVOR_BANNER="$(grep -aoE -m1 '\[boot\] DuetOS build flavor: [A-Za-z0-9._-]+( \+[A-Za-z0-9=._-]+)*[[:cntrl:]]?$' "${log}" || true)"
    FLAVOR_BANNER="${FLAVOR_BANNER%[[:cntrl:]]}"
    if [[ -z "${FLAVOR_BANNER}" ]]; then
        SELFTESTS=unknown
    elif [[ " ${FLAVOR_BANNER#*flavor: } " == *" +selftests "* ]]; then
        SELFTESTS=on
    elif grep -aqF 'core/klog : critical-level sanity line' "${log}"; then
        SELFTESTS=unknown
    else
        SELFTESTS=off
    fi
}
