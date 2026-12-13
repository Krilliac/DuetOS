#!/usr/bin/env python3
#
# Host-side NVMe command latency from QEMU trace logs.
#
# Why this exists:
#   The guest can only say "completion timed out"; it cannot tell a lost
#   completion from a slow host. QEMU's NVMe trace events can: this script
#   pairs each pci_nvme_io_cmd with its pci_nvme_enqueue_req_completion
#   (matched by CID and queue id) and reports per-opcode latency, so a
#   storage timeout is attributed to the host (long latency, eventually
#   completed) or the guest/device (never completed: "unmatched").
#
# Input:
#   QEMU -D logs written with `-msg timestamp=on -trace pci_nvme_io_cmd
#   -trace pci_nvme_enqueue_req_completion` (run-series.sh adds these via a
#   PATH shim). Admin-queue commands are not traced by pci_nvme_io_cmd and
#   are ignored.
#
# Output (one line per log):
#   <file>: opc0x0 n=<count> max=<ms> p50=<ms>; opc0x1 ...; unmatched=<n>
#   opc 0x0 = Flush, 0x1 = Write, 0x2 = Read, 0x9 = Dataset Management.
#
# Usage:
#   python3 tools/qemu/nvme-flush-latency/nvme_lat.py <qemu.log>...

import os
import re
import sys

CMD_RE = re.compile(r"@([\d.]+):pci_nvme_io_cmd cid (\d+) nsid \S+ sqid (\d+) opc 0x([0-9a-f]+)")
CPL_RE = re.compile(r"@([\d.]+):pci_nvme_enqueue_req_completion cid (\d+) cqid (\d+) ")


def summarize(path):
    pending = {}
    latencies = {}
    with open(path, errors="replace") as log:
        for line in log:
            m = CMD_RE.search(line)
            if m:
                pending[(int(m[2]), int(m[3]))] = (float(m[1]), int(m[4], 16))
                continue
            m = CPL_RE.search(line)
            if m:
                key = (int(m[2]), int(m[3]))
                if key in pending:
                    start, opc = pending.pop(key)
                    latencies.setdefault(opc, []).append(float(m[1]) - start)
    parts = []
    for opc, values in sorted(latencies.items()):
        values.sort()
        parts.append("opc%#x n=%d max=%.0fms p50=%.1fms" % (opc, len(values), values[-1] * 1000,
                                                             values[len(values) // 2] * 1000))
    tail = ""
    if pending:
        tail = " pending_opcs=%s" % sorted(set(opc for _, opc in pending.values()))
    return "%s: %s; unmatched=%d%s" % (os.path.basename(path), "; ".join(parts), len(pending), tail)


def main(argv):
    if len(argv) < 2:
        print("usage: %s <qemu.log>..." % argv[0], file=sys.stderr)
        return 2
    for path in argv[1:]:
        print(summarize(path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
