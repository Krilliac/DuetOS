#!/usr/bin/env python3
"""Fail when a release boot writes too much to serial before it is up.

A release boot logs at Warn, but raw serial writes bypass the log level, and
on a 115200 baud UART every 11.5 KB is one second of boot. This counts the
bytes from the kernel's first line to "All subsystems online" in a captured
serial log and compares them with a budget.

Usage:  boot-serial-budget.py <serial.log> [--max BYTES]
Exit:   0 within budget, 1 over budget, 2 the log lacks either marker
        (a truncated or wrong log never passes).
"""
import argparse
import sys

FIRST_KERNEL_LINE = b"[boot] DuetOS kernel reached long mode."
ONLINE = b"All subsystems online"
# Raw trace that loglevel=d brings back is off on a release boot. The CI release
# boot writes about 36 KB; the margin covers a few new drivers, not the trace
# coming back.
DEFAULT_BUDGET = 40 * 1024


def bytes_to_online(data: bytes):
    """Bytes from the kernel's first line through the online line, or None."""
    start = data.find(FIRST_KERNEL_LINE)
    if start < 0:
        return None
    online = data.find(ONLINE, start)
    if online < 0:
        return None
    end = data.find(b"\n", online)
    return (len(data) if end < 0 else end + 1) - start


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log")
    parser.add_argument("--max", type=int, default=DEFAULT_BUDGET, help="byte budget (default %(default)s)")
    args = parser.parse_args(argv)
    with open(args.log, "rb") as handle:
        used = bytes_to_online(handle.read())
    if used is None:
        print(f"boot-serial-budget: ERROR: {args.log} has no complete boot (first kernel line .. online)")
        return 2
    verdict = "PASS" if used <= args.max else "FAIL"
    print(f"boot-serial-budget: {verdict}: {used} bytes to online, budget {args.max}")
    return 0 if used <= args.max else 1


if __name__ == "__main__":
    sys.exit(main())
