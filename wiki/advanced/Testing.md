# Testing

> **Audience:** All contributors
>
> **Execution context:** Host (hosted unit tests) + on-target (boot-time self-tests)
>
> **Maturity:** v0 — hosted unit tests + boot smoke profile matrix

## Overview

DuetOS testing has two halves:

1. **Hosted unit tests** under `tests/host/`, a standalone CMake
   project. Run with `ctest --test-dir build/host-tests` against the
   host toolchain. Don't require QEMU.
2. **On-target self-tests**. Compiled into the kernel; run during
   the boot smoke. Each subsystem ships its own self-test (`mm`
   self-test, paging self-test, scheduler self-test, vfs self-test,
   etc.). A failure either panics or prints a `selftest] FAIL` line and
   fires the `kBootSelftestFail` probe. Run `tools/test/boot-log-analyze.sh`
   on the log; a boot that did not panic is not a pass.

## Hosted Unit Tests

```bash
cmake -S tests/host -B build/host-tests -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18
cmake --build build/host-tests && ctest --test-dir build/host-tests --output-on-failure
python3 tools/test/run-contract-tests.py
```

`ctest` in a preset tree (`build/<preset>`) runs the QEMU smokes, not
these tests. Tests live in `tests/host/`. Each test file builds into a small executable
that links against the units under test as object libraries.

The Python contract runner reports `PASS`, `FAIL`, `TIMEOUT`, and `SKIP`
separately in its summary and JSONL output. An exit-zero test whose entire
nonempty output consists of `SKIP:` lines is skipped, with the reason retained
in the output. Tests that report a skipped subcase alongside other output
retain their normal exit-code verdict. A selection containing only skipped
tests exits zero and reports `PASS=0`. A skipped retry cannot erase an earlier
failure or timeout.

## Boot Smoke

The QEMU smoke gate is the canonical "did it run?" test. See
[QEMU Smoke Tests](../tooling/QEMU-Smoke.md).

### What counts as a crash in a log

`tools/test/lib-fault-lines.sh` holds the one crash pattern the shell tools use
(`boot-log-analyze.sh`, `duetos-baremetal-recon.sh`, `uefi-smoke.sh`,
`guard-exploit-selftest-smoke.sh`). A matching line is let through only when the
complete line is in `tools/test/known-selftest-lines.txt`, which
`live-os-ux-and-security-suite.py` reads too. Do not skip by a word: "expected"
also matches "unexpectedly". `test-boot-log-crash-filter-contract.py` runs all of
them on a real clean boot log with and without a crash.

### Launch time and ring-3 latency

- `tools/qemu/lat-bench.sh` boots with `lat-bench=1` and prints JSON: syscall,
  copy, pipe, futex and map costs for the native and Linux ABIs, and the phases
  of a GUI program launch. It fails on a missing metric, on a launch that writes
  1 KiB or more to the serial port, and with `--runs 2` when two boots disagree by
  more than 40%. `--delay <phase>` adds 1 ms to one phase to prove the split.
- `tools/test/streamed-exe-hash-check.sh` starts a 50 MiB EXE from disk and checks
  that exactly that many bytes were hashed and that a hash rule still blocks it.

## On-Target Self-Tests

Each subsystem owns its own self-test. The pattern is:

- Self-test runs once during init.
- Output is `[<subsys>] self-test ...` lines on the serial console.
- A pass ends with `[<subsys>] self-test OK`.
- A fail either ends in a `[panic] <subsys>: <invariant>` line or prints a
  `selftest] FAIL` line and keeps booting.

Examples seen on every healthy boot:

```
[mm] frame allocator self-test OK
[mm] kernel heap self-test OK
[mm] paging self-test OK
[sched] online; ...
[reg-fopen-test] all checks passed
```

## Pentest Suite

Adversarial ring-3 probes that try to break sandbox invariants. They run
on every bare-metal boot and are skipped under a hypervisor, so QEMU and
CI do not exercise them. See [Attack Simulation](../security/Attack-Simulation.md).

## Contract & Fuzz Suites

- **Static / structural contract checkers (`tools/test/check-*.py`, `test-*-contract.py`):**
  run as hosted CTest targets alongside the C++ unit suites, including
  `tools/test/check-handle-bands.py` (every declared `kWin32*Base` /
  `kJobHandleBase` band covered in both `DoFileClose` and `ProcessRelease`),
  `tools/test/check-syscall-arg-contracts.py` (`win32_syscall_arg_contracts`,
  validating inline-asm syscall register argument contracts), `win32_syscall_numbers`,
  `iphlpapi_socket_abi`, and `vulkan_vk_abi`.
- **Fuzzing (`tests/fuzz/`, `tools/test/fuzz-all.sh`):** libFuzzer harnesses
  with deterministic seed generators (`tests/fuzz/seeds/gen_*_seeds.py`) covering
  ACPI/AML, ASN.1/X.509, TLS, image codecs (BMP/TGA/JPEG/PNG), USB class/HID/
  CDC-ECM/RNDIS, filesystems, IPP/NFS/RDP/touchpad/kpatch, and the disassembler.
  `.github/workflows/build.yml` runs a `fuzz` job (`FUZZ_SECONDS=90`) on every
  push/PR.
  The L14 harnesses (`fuzz_http`, `fuzz_mdns`, `fuzz_uefi_elf`) assert more than
  memory safety: HTTP stored header names are RFC 9110 tokens and the body never
  exceeds the caller cap; mDNS decode counts are bounded and every responder reply
  re-decodes; the UEFI loader accepts only PT_LOAD sets whose segment placement
  `p_paddr - min_paddr` stays inside the span. Shared helpers: `host_shim/fuzz_input.h`
  (`FUZZ_ASSERT`, `Cursor`, `SliceStream`) and `seeds/_seeds.py`; the crypto TU list
  for harnesses is `CRYPTO_SRCS` in `tests/fuzz/Makefile`. These harnesses drive
  the SMB2, QUIC and mDNS codecs, not the socket glue on top of them (`smb2_tcp.cpp`,
  `doq.cpp`, `mdns_service.cpp`), so they are no evidence that the glue is safe.
  `fuzz_quic` (long/short headers, frames, transport params, H3/QPACK, and packet
  protection of Initial, Handshake and 1-RTT packets on raw and on correctly sealed input), `fuzz_smb2` (response decoders, dir-entry walker, NTLM/SPNEGO, and a
  transport drive through `RecvSmb2Packet`) and `fuzz_drsh_wire` (desktop-channel
  key/open/resize decoders; the ResizeAck negotiator is `desktop_wire::NegotiateResizeAck`)
  follow the same pattern. `fuzz_pe` also walks import/delay-import tables and, on a
  flat fake address space (`host_shim/pe_fake_as.h`), the relocation and TLS walkers;
  it `#include`s `pe_loader.cpp` instead of linking it. The fake image is an exact-size
  heap buffer. Out-of-window user-memory reads/writes just fail, so ASan alone does not
  catch a dropped `ImageRangeInBounds` guard; instead `AddressSpaceLookupUserFrame`
  (called only by the `ImageDirect*` patchers, whose contract is that the caller already
  proved the target is in the image) traps on any page outside the image, and a patch
  that overruns the image end inside its last page hits ASan's redzone.
  `fuzz_http` also asserts that a successful framed response never carries both
  `Content-Length` and `Transfer-Encoding`, that no stored trailer is forbidden, and
  feeds `ParseKeepAliveHeader` / `ParseCacheControl` (`http_pool.cpp` is linked). Flag
  bit 4 turns on `stop_at_cap`, and buffered bodies go through `DecompressHttpBody`.
  Seeds must sit one step past each bound, not on it: `fuzz_mdns` carries `chain16`
  (exactly `kMdnsMaxCompressionJumps`, accepted) and `chain17` (one more, refused), and
  only `chain17` reaches the code past the jump cap, so only it kills a mutant that drops
  the cap (UBSan out-of-bounds on the 16-entry `visited_pos`). The DoH name walker has the
  same cap and no fuzz harness; `test_net_doh_jump_cap_l14` pins it. `fuzz_http` does NOT
  guard `kMaxChunkSize`: the body is bounded by the caller's cap/sink and nothing allocates
  per chunk, so removing the guard gives neither a crash nor an OOM (60 s, 3.34M execs clean),
  and the existing HTTP host tests (including `HttpSelfTest`'s `FFFFFFFF` case, which still
  ends in `BadChunk` at EOF) also stay green without it. `test_http_chunk_cap_l14` pins it:
  an over-cap size delivers no bytes, and a size above 4 GiB is not truncated to u32 and
  framed as a small chunk (the mutant accepts that response).
  The Rust crates are built with libFuzzer's coverage instrumentation, so seeds for a
  Rust-backed harness show up in the edge count like any other.
  Before that they mutated blind (`fuzz_usbhid`: 9 edges after 92 million runs).
  `fuzz_net_flow`, `fuzz_wlan`, `fuzz_bt_host` and `fuzz_tls_client` hold whole conversations: they fill in
  the checksum, transaction id or key a real peer would have, on request of the input, so
  the parsers behind that gate are reached. `tools/test/fuzz-campaign.sh` runs targets for
  longer on a kept corpus, and its `cov` mode names the kernel functions they never enter.
  Each of these harnesses, and `fuzz_x509_verify`, first runs an exchange that has to succeed
  (a handshake, a pairing, a signed OCSP response, a SACK recovery) and stops when it does not: seeds that
  no longer get through would otherwise pass without testing anything. Where the kernel
  checks several signatures in a row the harness decides about each one apart: with one
  verdict for all, nothing behind the first check ever meets a wrong one.
  A harness that keeps the stack between inputs has to put it back: a crash that needs what
  earlier inputs left does not reproduce from its artifact. `fuzz_net_flow` does (`ForgetInput`),
  and the host test `fuzz_net_flow_order` proves it on the seeds: every seed after every other
  one must send the same bytes and take the same edges as in a process of its own.
  `tools/test/test-fuzz-seed-generators-contract.py` fails when a `HARNESSES` entry has
  no `gen_<name>_seeds.py` or a generator writes nothing, and `fuzz-all.sh` fails a
  harness whose generator exits non-zero or leaves an empty corpus. The same contract
  runs two `fuzz-all.sh` side by side: each run keeps its logs and exit codes in its own
  temporary directory, so one cannot vouch for a harness that failed in the other.

  A harness must get past the gates a mutated file never passes. The disk targets
  (`fuzz_fat32`, `fuzz_exfat`, `fuzz_ntfs`, `fuzz_ext4`) take an image plus a short
  operation script (`host_shim/fuzz_disk.h`) and run it through the write API on a
  private copy; short `fuzz_ntfs` inputs are a script on a volume the kernel's own
  formatter made. Mutators repair CRCs, additive checksums and the firmware digest
  (`host_shim/fuzz_fixup.h`); one input in 16 stays unrepaired so the refusals are
  tested too. A parser with a registry has to be reset after every input: exFAT and
  GPT hold eight volumes, and the old harnesses stopped testing after the eighth.
  The same goes for state that only colours the next input, as the values
  `fuzz_aml_eval` stored in Names: with it a finding does not replay from its file.
  `fuzz_webimg` covers the browser's own PNG / APNG / JPEG / ICO decoders,
  `fuzz_fwtables` the DMAR, IVRS, SMBIOS and Multiboot2 crates, and `fuzz_aml_eval`
  runs the methods of a mutated DSDT in the AML interpreter. `fuzz_duetfs` takes a
  script instead of an image: every DuetFS block carries a CRC, so the harness damages
  fields of a volume it formatted, repairs the checksums, and calls the C ABI with
  power cuts and allocation failures in between.

## Host-test sanitizers

The ASan+UBSan lane (`DUETOS_HOST_TESTS_SANITIZERS`, on by default) builds with
`-fno-sanitize-recover=undefined`, so any UBSan report ends the test.
`ubsan_reports_are_fatal` fails if that flag is lost. Turn a check off only for
the code that breaks it by design, with a comment saying why: the D3D11 harnesses
mark just their type-erased IUnknown helpers `no_sanitize("function")`.

## Coverage

There is no coverage report yet. KASAN-equivalent in the kernel and
ASan/UBSan/LSan for hosted tests are the primary correctness
sanitizers; line coverage is a follow-up item.

## Adding a Test

- **Hosted unit test**: add `tests/host/test_<name>.cpp` and an
  `add_host_test(<name>)` entry in `tests/host/CMakeLists.txt`.
- **On-target self-test**: add a `<subsys>SelfTest()` function
  called from the subsystem's `Init()`. Keep output terse — every
  line costs serial bandwidth on every boot.
- **Pentest probe**: add the probe to `kernel/proc/ring3_smoke.cpp` following
  the existing probe pattern — `jail`, `nx`, `priv`, `badint`,
  `kread`, and `crosspid` are the templates. Each probe runs in
  ring 3 with `CapSetEmpty`. `crosspid` ends in a sandbox-denial kill,
  the others in a `[task-kill]` line. No test checks that they appear.

## Related Pages

- [QEMU Smoke Tests](../tooling/QEMU-Smoke.md)
- [Build System](../tooling/Build-System.md)
- [Debugging](../tooling/Debugging.md)
- [Attack Simulation](../security/Attack-Simulation.md)
- [Contributing](Contributing.md)
