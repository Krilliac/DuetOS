#pragma once

/*
 * DuetOS -- ring-3 latency benchmark driver (`lat-bench=1`).
 *
 * Runs userland/native-apps/lat_bench (int 0x80) and its Linux twin
 * (SYSCALL) one after the other, then launches one GUI program several times
 * so the `[launch]` lines of proc/spawn.cpp can be compared between builds.
 * tools/qemu/lat-bench.sh boots a VM with the option and parses the output.
 */

namespace duetos::core
{

/// Start the benchmark task when `cmdline` holds `lat-bench=1`. The caller
/// must already have passed the boot-runner gate (debug kernel, emulator).
void LatBenchStartIfRequested(const char* cmdline);

} // namespace duetos::core
