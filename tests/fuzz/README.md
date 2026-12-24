# DuetOS — untrusted-input parser fuzz harness

Compile and run libFuzzer-driven fuzzers against the DuetOS code paths
that consume attacker-controlled bytes: the wireless data-decode parsers
(EAPOL key parser, vendor firmware envelope parsers), the PE/COFF and
ELF64 executable loaders' parse/validate surface, the on-disk
parsers for untrusted disk/USB bytes (GPT partition table; FAT32,
exFAT, NTFS, ext4 volumes), and the network L2/L3/L4 RX ingest
path (Ethernet/ARP/IPv4/ICMP/UDP/TCP). The fuzzers run on the
host (Linux/macOS clang), not on the target — they exercise the same
source files the kernel builds, with a small `host_shim/` providing stub
implementations of the kernel-only headers (serial output, klog macros,
KASSERT, spinlock, and the PeLoad-only mm/proc/win32 surface). The shim's
klog macros are variadic no-ops covering every `KLOG_*` the real
`kernel/log/klog.h` defines, so a kernel-side arity change cannot
silently drop a parser from coverage.

## What's covered

| Fuzzer | Target parser |
|--------|---------------|
| `fuzz_eapol` | `EapolKeyParse(frame, len, &out)` — 802.1X key descriptor frame parser |
| `fuzz_iwl_fw` | `IwlFirmwareParse(blob, size, &out)` — Intel iwlwifi TLV envelope walker |
| `fuzz_rtl_fw` | `RtlFirmwareParse(blob, size, &out)` — Realtek rtlwifi/rtw88/rtw89 32-byte header |
| `fuzz_bcm_fw` | `BcmFirmwareParse(blob, size, &out)` — Broadcom b43 record stream |
| `fuzz_nvidia_gsp_fw` | Every parser of `drivers/gpu/nvidia_gsp_fw.cpp`: the GSP container (`duetos_nvidia_gsp_fw` Rust crate), the ELF64 RISC-V image in it with its `.fwimage` / `.fwsignature_*` sections, and the high-security header v2. Reads every span handed back. |
| `fuzz_amd_gfx_fw` | Every parser of `drivers/gpu/amd_gfx_fw.cpp`: gfx v1 (`duetos_amd_gfx_fw` Rust crate) and v2, PSP table of contents, PSP firmware header, DMCUB, SDMA v1-v3. Reads every span handed back. |
| `fuzz_pe` | `PeValidate` / `PeReport` / `PeIsPe32` / `PeIsDynamicBase` / `PePreferredBaseOf` / `PeImageSizeOf` / `PeQuickSummaryTo` — the PE/COFF loader's pure parse/validate/diagnostic walkers (`pe_loader.cpp` + `pe_exports.cpp`), plus the `duetos_exec_meta` Rust prefix/image validator it delegates to |
| `fuzz_elf` | `ElfValidate` / `ElfEntry` / `ElfProgramHeaderInfo` / `ElfForEachPtLoad` — the ELF64 loader's pure header + PT_LOAD walkers (`elf_loader.cpp`), plus the `duetos_exec_meta` Rust ELF validator. Reuses the PE harness's Rust staticlib + stub TU (ElfLoad's mm deps overlap PeLoad's). |
| `fuzz_gpt` | `GptProbe` (`fs/gpt.cpp`): protective MBR, primary and backup header, CRC32 of header and entry array, entry / LBA-range loop. The input is served as a disk by `host_shim/drivers/storage/block.h`; the mutator repairs both CRCs and the disk registry is emptied after every input (`gpt.cpp` is `#include`d for that). Asserts that every published partition lies inside the disk. |
| `fuzz_fat32` | The FAT32 driver (`fs/fat32*.cpp`): probe or foreign read-only mount, list, look up, read, then an operation script (create / append / truncate / write / mkdir / rmdir / rename / delete) on a private writable copy of the image. Input = whole-sector image + script in the last 0..511 bytes (`host_shim/fuzz_disk.h`). |
| `fuzz_exfat` | The exFAT driver (`fs/exfat.cpp` + the `duetos_exfat` Rust crate), same shape as `fuzz_fat32`. The mutator repairs the boot-region checksum and the directory-set checksums. |
| `fuzz_ntfs` | The NTFS driver (`fs/ntfs.cpp`, `fs/ntfs_write.cpp` + the `duetos_ntfs` Rust crate). Inputs of 4096 bytes and more are an image + script; shorter ones are a script on a fresh volume from `NtfsFormatOwnedForTest`, with a `poke` operation that damages it between operations and remounts. |
| `fuzz_ext4` | The ext4 driver (`fs/ext4.cpp` + the `duetos_ext4` Rust crate): probe, list, find, read files and symlinks, then a write script (write / create / mkdir / truncate / poke / remount). Seeds come from `mke2fs -d`, one volume with the DuetOS UUID so that writes are allowed. |
| `fuzz_net` | `NetStackInjectRx` — the L2/L3/L4 ingest chokepoint every NIC driver funnels RX frames through (`net/stack.cpp` + `firewall`/`socket`/`tcp`/`tcp_segment`/`tcp_timer` + the no_std `duetos_net_parsers` Rust DHCP/DNS option walkers): Ethernet → ARP / IPv4 → ICMP / UDP / TCP state machine, **and** the IPv6 peer (ethertype 0x86DD → `Ipv6HeaderParse` → ICMPv6 / UDP / TCP, `net/ipv6.cpp`). The libFuzzer input is the raw frame; seeded with valid ARP / IPv4+ICMP / +UDP / +TCP-SYN **and** IPv6+ICMPv6 / IPv6+UDP / IPv6+TCP-SYN frames (correct IPv4/ICMP + IPv6 upper-layer pseudo-header checksums). The IPv6 RX branch was wired into `NetStackInjectRx` but unseeded — effectively dark under fuzzing — until the IPv6 seeds landed. The harness runs `NetStackInit()` once at startup, exactly as kernel boot does, so the ARP/TCP hash buckets carry their empty sentinels (a never-initialised table makes the lookup walkers loop forever — that is a boot-order invariant, not a parser bug). |
| `fuzz_deflate` | `DeflateInflate(src, src_len, dst, dst_cap)` — the RFC 1951 inflater (`util/deflate.cpp`): stored / fixed-Huffman / dynamic-Huffman bit-stream, Huffman-table build, LZ77 back-reference window. Input is a raw DEFLATE stream (from a PNG IDAT / gzip / ZIP entry). Fixed output ceiling so a decompression bomb can't wedge the run. |
| `fuzz_gzip` | `GzipInflate` / `ZlibInflate` (`util/gzip.cpp` + `deflate`/`crc32`/`adler32`) — the RFC 1952 / RFC 1950 variable-length header walkers + CRC-32 / Adler-32 tail gates around the inflater. First input byte selects the wrapper so one corpus covers both. |
| `fuzz_zip` | `ZipOpen` / `ZipReadEntry` / `ZipExtractEntry` (`util/zip.cpp` + `deflate`) — EOCD scan, central-directory walk, local-file-header chase, stored/deflate extraction. Input is a whole in-memory ZIP archive. |
| `fuzz_msi` | `MsiPlanBuild` / `MsiCabOpen` + `MsiCabExtract` (`userland/libs/msi/`): the Windows Installer package reader, that is the compound file, string pool and tables, embedded cabinet (stored and MSZIP) and the install plan. The first input byte selects a whole package or a bare cabinet. Seeds come from `seeds/gen_msi_seeds.py`, which uses the generator of the host-test packages (`tools/build/make-msi-fixture.py`); most cabinets carry no checksums, so mutations reach the decoder. |
| `fuzz_bmp` | `BmpParseHeader` (`util/bmp.cpp` + the no_std `duetos_img_meta` Rust crate) — BITMAPFILEHEADER + DIB header (signature, DIB size, dimension cap, top-down flag). Rust linked via the same rlib + panic=abort staticlib recipe as `duetos_exec_meta`. |
| `fuzz_tga` | `TgaParseHeader` + `TgaDecodeUncompressed` (`util/tga.cpp` + `duetos_img_meta`) — 18-byte Truevision header walk then bounded uncompressed 24/32-bpp pixel copy + bottom-up row flip. |
| `fuzz_jpeg` | `JpegParseHeader` + `JpegDecode` (`util/jpeg.cpp` + `duetos_img_meta`) — SOI/segment hop to first SOF (Rust), then C++ DHT/DQT/SOS walk + baseline-DCT MCU reconstruction into bounded scratch + pixel buffers. |
| `fuzz_win_image` | `duet_image_decode` (`userland/libs/common/duet_image_decode.h`) — the BMP and PNG decoder inside `gdiplus.dll`: header limits, chunk walk, DEFLATE, filters, Adam7, palettes, bit fields. Plain C, no Rust. |
| `fuzz_win_version` | `duet_ver_find` / `duet_ver_load` / `duet_ver_query` (`userland/libs/common/duet_version_info.h`) — the PE resource walk and the version block lookup inside `version.dll`. The first two bytes choose the size of the buffer the program passes. |
| `fuzz_png` | `PngParseHeader` + `PngDecode` (`util/png.cpp` + `duetos_img_meta` + the real `gzip`/`deflate`/`crc32`/`adler32`) — signature + IHDR + IHDR-CRC (Rust), then IDAT chunk walk, zlib inflate, per-scanline filter unwind. Re-exercises the DEFLATE inflater on PNG-shaped input. |
| `fuzz_asn1` | `asn1::Read` / `ForEachInSequence` / `IntegerToBytesBE` / `OidEquals` (`crypto/asn1.cpp`) — DER TLV walker: tag + short/long-form length decode, child-overruns-parent check, one level of constructed recursion. Input is DER from a cert / RSA blob. |
| `fuzz_x509` | `x509::Parse` (`crypto/x509.cpp` + `asn1`/`bigint`/`rsa`) — DER X.509 v3: TBSCertificate, validity, subject CN, RSA SubjectPublicKeyInfo. Sits on the ASN.1 reader along the cert-shaped path. |
| `fuzz_fw_pkg` | `FwPackageLooksLike` + `FwPackageParse` (`loader/firmware_package.cpp` + the real `crypto/sha256`) — the 160-byte DuetOS firmware envelope (magic/version/family/flags/length + SHA-256 payload digest) wrapping a vendor blob. The digest gate is exercised, not stubbed. |
| `fuzz_pe_exports` | `PeParseExports` + `PeExportAt` / `PeExportLookupOrdinal` (`loader/pe_exports.cpp` + `util/string`) — IMAGE_EXPORT_DIRECTORY + EAT/ENT/EOT array walk, forwarder classification, name-table binary search. A distinct entry point from the PE loader (`fuzz_pe`). |
| `fuzz_vt` | `ParserFeed` (`util/vt_parser.cpp` + `util/unicode`) — the DEC ANSI state machine over a PTY byte stream: C0 controls, UTF-8 multi-byte join, bounded CSI param array, bounded OSC string with truncation flag. Non-null no-op callbacks installed so the CSI/OSC dispatch arms are reached. |
| `fuzz_acpi` | The seven `duetos_acpi` (Rust) firmware-table walkers (`acpi/acpi_rust/`): `duetos_acpi_parse_{rsdp,table_header,madt_entry_header,fadt,mcfg_entry,hpet,srat_memory_affinity}` — RSDP v1/v2 + 8-bit-additive checksum, the 36-byte generic table header, and the MADT / FADT / MCFG / HPET / SRAT bodies. One input drives every parser plus the chained MADT-subtable and SRAT-memory-affinity length walks. These bytes are firmware-supplied — fully attacker-controlled on a malicious VM host. Same rlib + panic=abort staticlib recipe as `fuzz_exfat`; links no kernel C++ TU. |
| `fuzz_ec` | `ParsePublicKey` (`net/ec.cpp` + `crypto/bigint`) — decodes an uncompressed SEC1 EC point (`0x04 \|\| X \|\| Y`) into two field-width big-integers, range-checks each against the field prime, and runs the on-curve test. Reached from `x509_verify.cpp` when a TLS peer presents an ECDSA/ECDH certificate, so the point bytes are attacker-chosen. Drives both P-256 and P-384 on every input; seeded with the on-curve NIST generator points so the fuzzer reaches the heavy on-curve bigint arithmetic past the prefix/length/range gates. |
| `fuzz_aml` | `AmlNamespaceBuild` + the post-walk byte consumers `AmlMethodBody` / `AmlNameValue` / `AmlReadS5` (`acpi/aml.cpp` + the no_std `duetos_aml` Rust crate) — the recursive AML bytecode walker over the DSDT/SSDT (PkgLength, NameString, Scope/Device/Method push, Buffer/Package, OperationRegion + Field lists) now lives in the memory-safe Rust crate; `aml.cpp` is a thin FFI caller. The harness serves the fuzz input as the DSDT by defining the `AcpiMapTable`/`DsdtAddress` accessors itself and drives the real public API, resetting global namespace state with `AmlNamespaceShutdown` between iterations — so it fuzzes the real integrated C++ orchestration + Rust walker path. **The original C++ walker had a 1-byte heap-OOB read in `ReadNameString` (a malformed `PkgLength` shorter than its own encoding underflowed `pkg_end - name_off`), found by this harness; the Rust port carries the same fix at all four package-length sites, and the namespace it builds from QEMU's DSDT is byte-for-byte identical to the C++ walker's (275 entries / 81 methods / 42 devices).** |
| `fuzz_cdcecm` | `CdcEcmProbe` → `ParseConfigDescriptor` + `ReadMacFromString` (`drivers/usb/cdc_ecm.cpp`) — the USB CDC-ECM config / interface / endpoint + CDC Ethernet Functional Descriptor walker and the 12-char ASCII-hex `iMACAddress` string-descriptor parser. The harness drives the real public `CdcEcmProbe()`; `host_shim/usbnet_stubs.cpp` serves the fuzz input as the stream of device control-IN replies the bring-up consumes (the `fuzz_aml` model) and resolves the mm/net/sched symbols the TU drags in. A deliberately one-frame DMA pool fails the rx/tx allocation pair just after the parsers run, so `BringUp` returns before it latches the file-local `online` flag — every input re-exercises the parsers. The rx bulk-poll loop (a `for(;;)` task) is not reached; CDC-ECM injects the RX transfer verbatim with no per-frame length arithmetic. |
| `fuzz_rndis` | `RndisProbe` → `RndisParseConfig` + `RndisInitialize` / `RndisSetU32Oid` / `RndisQueryMac` (`drivers/usb/rndis.cpp`) — the RNDIS config-descriptor walker plus the control-channel reply parsers (INITIALIZE_CMPLT / SET_CMPLT / QUERY_CMPLT). `RndisQueryMac` is the classic length/offset spot: it reads the MAC at `8 + InformationBufferOffset` behind an InfoBufferLength / Offset containment check. Same `usbnet_stubs.cpp` stream-fed control surface + one-frame pool as `fuzz_cdcecm`. The rndis-rx bulk deframer (the OTHER length/offset site — `MessageLength` vs `DataOffset + DataLength`) runs in a `for(;;)` task the probe only starts, so the harness calls the record walker that task uses, `RndisWalkRxRecords` (`drivers/usb/rndis_rx.h`), itself on an exact-size copy of every input; **a u32-wrap heap-OOB read found there while writing this harness was fixed in `rndis.cpp` `RxPollEntry` (a device could wrap `8 + DataOffset` / `abs + DataLength` past the containment check and steer a multi-gigabyte `NetStackInjectRx` read off `rx_buf`).** |
| `fuzz_bt_hci` | Bluetooth HCI + HID parsers (`net/bluetooth/hci.cpp` + `kernel/net/hci_rust` + `net/bluetooth/hid.cpp` + `drivers/input/hid_keyboard.cpp`) — 1-byte selector dispatches across C++ HCI event/command parsing & builders, all seven `duetos_hci` Rust H4 event FFI entry points (`-C panic=abort` shim `hci_rust_fuzz_shim.rs`), `BtHidParseAclHeader` / `BtHidParseL2cap` / `BtHidExtractBootReport` (`LeHogp` and `Classic`), single/fragmented L2CAP START+CONT `BtHidDeliverAcl`, and register/unregister churn (`bt_hci_stubs.cpp` provides `rust_eh_personality` and PS/2 keymap/inject stubs). |
| `fuzz_spirv` | `spirv::Parse` + `ExecuteEntryPointReportKill` / `ExecuteComputeWorkgroup` / `ExecuteFragmentQuad` (`subsystems/graphics/graphics_vk_spirv_parse.cpp` + `graphics_vk_spirv_exec.cpp` + `util/soft_float.cpp`) — the kernel SPIR-V module parser (id table, type graph, constants, variables, decorations, basic blocks) and interpreter, fed the word stream `VkCreateShaderModule` receives from ring 3. The magic word is forced so every input reaches the passes; seeded with valid fragment / vertex / compute modules (`seeds/gen_spirv_seeds.py`). Real kernel headers (no `host_shim/`); the harness defines the KMalloc/texel/counter symbols the two TUs reach. **On the pre-fix code a 60 s run hits a stack overflow: a self-referential type sent `ComputeByteSize` into unbounded recursion. That and the u32 `n * 4u` composite-size wrap (vector/array counts) that overran the SSA heap are fixed in the parser/interpreter; `tests/host/test_spirv_type_bounds.cpp` pins both.** |
| `fuzz_aml_eval` | The AML interpreter (`acpi/aml_eval.cpp`): `fuzz_aml.cpp` built with `DUETOS_FUZZ_AML_EVAL` builds the namespace from a DSDT (+ SSDT) and then runs 16 of its objects (byte 9 of the input says which) with `AmlEvaluate` / `AmlEvaluatePackageInts`, and asks the first eight Devices for their `_HID`, `_CID` and `_CRS` (the seeds hold names, packages, methods and a computed region that need themselves); region handlers and an MMIO page answer the field accesses. |
| `fuzz_webimg` | The browser's own image decoders: `web::PngDecode` and APNG frames (`web/png.cpp`), `web::JpegDecode` baseline and progressive (`web/jpeg.cpp`), and the ICO / BMP / PNG favicon decoder (`apps/browser/favicon.cpp`). Separate code from `util/png` and `util/jpeg`, and the bytes come from any page. The mutator repairs chunk CRCs and the Adler-32 of stored-block streams. |
| `fuzz_duetfs` | DuetFS, the native filesystem, through the C ABI the kernel uses (`fs/duetfs/include/duetfs.h`). Every block carries a CRC, so an input is a script on a volume the crate formatted itself: damage a field and repair the checksums, call the read / write / name / xattr / snapshot / fsck functions, cut the power after N writes, or run the heap dry. On volumes the script never damaged it also checks that fsck stays clean, files read back what was written, and an interrupted call leaves no shared block and no block in use marked free. Built by cargo (`Cargo.lock` versions), so the first build needs the crates.io packages. |
| `fuzz_fwtables` | Boot-time firmware tables: ACPI DMAR (`duetos_dmar`) and IVRS (`duetos_ivrs`), SMBIOS entry points and table walk (`duetos_smbios`), Multiboot2 boot information (`duetos_multiboot2`). Byte 0 selects the parser; the mutator repairs lengths and checksums. |
| `fuzz_net_flow` | The same stack as `fuzz_net`, as a conversation: the harness reads what the stack transmits and a record can ask for the transaction id, sequence number or checksum a real peer would send. Reaches the DHCP / DNS / NTP / ping reply parsers, TCP past the SYN on IPv4 and IPv6 (options, SACK, reassembly, close, timers), ND and router advertisements. A record can acknowledge the last acknowledged byte again, so fast recovery runs, with a SACK scoreboard and without; the harness stops at startup when a hole reported three times is not sent again. Every input starts from the state after `NetStackInit`: `ForgetInput` puts back what unbinding the interface leaves (firewall tables, TCP port cursor, the counters and caches of `stack.cpp` through `host_shim/netflow/stack_forget.cpp`, random numbers, clock), and the host test `fuzz_net_flow_order` runs every seed after every other one and fails when one sends other bytes or takes other edges than alone. |
| `fuzz_wlan` | The 802.11 station: `net/wireless/{beacon,wdev,mlme,eapol,fourway,wpa3_sae,ccmp,gcmp,wnetif}.cpp` + the `duetos_wifi80211` Rust crate. Beacons, management frames, SAE, the 4-way handshake and encrypted data against eight start states built by a real exchange. For every data frame it sealed itself (pairwise or group key, next, repeated or highest packet number, or the last frame again) the harness knows whether it has to arrive, count as a replay or fail, and compares the counters and the delivered bytes. |
| `fuzz_bt_host` | The Bluetooth protocols above HCI: L2CAP (basic, LE credit, ERTM), SDP, RFCOMM, GATT client and server, SMP, AVDTP / RTP / SBC, the LE and SSP managers, HID report descriptors (`net/bluetooth/*.cpp`). A Secure Connections and a legacy pairing have to complete at startup, or the harness stops. |
| `fuzz_x509_verify` | `net/x509_verify.cpp` — certificate extensions, chain building, OCSP responses (fetched and stapled) and CRLs, fed by any TLS server. The signature primitives return a verdict taken from the input, one for each place a signature can stand (the response itself, a certificate inside it, the other certificates), and write down what was checked. An answer other than "invalid" needs a right signature at every step from the anchor's key to the input. A real response and a real CRL have to pass at startup, or the harness stops. |
| `fuzz_tls_client` | A whole TLS client connection (`net/tls_socket.cpp`, `net/tls13.cpp`, `net/tls.cpp`): TLS 1.3 with retry, resumption, tickets and key updates, TLS 1.2 with every key exchange, and the QUIC CRYPTO form. The harness is the server and holds the right keys, so the code behind the record encryption and the Finished check runs. A connection whose chain or signature was refused must never come up. A good TLS 1.3, TLS 1.2 and QUIC handshake has to succeed at startup, and the same with a wrong signature to fail, or the harness stops. |
| `fuzz_http`, `fuzz_tls`, `fuzz_quic`, `fuzz_mdns`, `fuzz_smb2`, `fuzz_nfs`, `fuzz_ipp`, `fuzz_rdp`, `fuzz_drsh_wire` | Network services and clients; each harness header lists its entry points. |
| `fuzz_usbclass`, `fuzz_usbhid`, `fuzz_usb4`, `fuzz_touchpad`, `fuzz_sdhci`, `fuzz_edid`, `fuzz_cea861` | Descriptors and reports from attached devices and displays. |

`fuzz_pe` links the real no_std `duetos_exec_meta` Rust crate (built as
an rlib + a panic=abort staticlib wrapper, so a Rust-side overflow/index
bug also aborts as a libFuzzer crash) and `host_shim/pe_stubs.cpp`, which
resolves the PeLoad-only kernel symbols — each stub aborts, so if a
"pure" validator ever reaches a kernel sink that divergence is itself a
recorded crash. `make run-pe` seeds the corpus from
`seeds/gen_pe_seeds.py` (minimal valid PE32+/PE32 images + the shipped
`windows-kill.exe`) so the fuzzer starts past the DOS/COFF prefix gate
and actually exercises the deep import/reloc/TLS/load-config/EAT walkers.

The Rust crates are compiled with the kernel's `overflow-checks = true`, with
libFuzzer's coverage instrumentation and with AddressSanitizer
(`RUST_FUZZ_FLAGS` in the Makefile). Without them an arithmetic wrap that
panics the kernel passes silently here, and libFuzzer sees no new coverage
inside a Rust parser, so it stops growing the corpus after the seeds.

The 802.11 element walk is the `duetos_wifi80211` Rust crate
(`kernel/net/wifi80211_rust/`). It has four cargo-fuzz targets of its own at
[`kernel/net/wifi80211_rust/fuzz/`](../../kernel/net/wifi80211_rust/fuzz/)
(frame header, beacon body, IE walker, Country IE); `fuzz_wlan` runs the same
crate behind the C++ state machines that use its results.

## Why these parsers

These are the DuetOS code paths that consume bytes from external,
attacker-controlled sources: vendor firmware blobs from `/lib/firmware/`,
on-air management frames from a wireless driver, arbitrary Windows
`.exe`/`.dll` and ELF images a guest hands the loaders (pillar #1), and
the partition table + filesystem on any disk/USB stick plugged in. The
loader/FS diagnostic + probe paths run on *rejected* inputs too — e.g.
`PeReport` walks a truncated PE before `PeValidate` gates the heavyweight
`PeLoad`, and `GptProbe`/`Fat32Probe` parse a hostile sector before any
mount. Fuzzing these catches OOB reads / pointer-arithmetic mistakes /
length-overflow bugs exactly where a malicious blob, rogue AP, crafted
executable, or doctored disk could deliver an attack surface. Several of
the byte-level walkers (PE/ELF prefix, exFAT, 802.11) are memory-safe
Rust crates; the harnesses link the real crates so a Rust panic
(overflow/index) also surfaces as a libFuzzer crash.

## Build and run

```bash
sudo apt-get install -y clang libclang-rt-dev   # clang ≥ 14 + libFuzzer/ASan rt
# fuzz_pe additionally needs `rustc` (the PE prefix/image gate is the
# no_std duetos_exec_meta Rust crate); the workspace's pinned nightly
# is fine. fuzz_duetfs needs `cargo` as well.
make -C tests/fuzz                # build every C++ harness (incl. fuzz_pe)
make -C tests/fuzz run-eapol      # fuzz one for 60 s
make -C tests/fuzz run-iwl_fw
make -C tests/fuzz run-rtl_fw
make -C tests/fuzz run-bcm_fw
make -C tests/fuzz run-pe          # seeds the corpus first, then 60 s
make -C tests/fuzz run-elf         # seeds the corpus first, then 60 s
make -C tests/fuzz run-gpt         # seeds the corpus first, then 60 s
make -C tests/fuzz run-fat32       # seeds the corpus first, then 60 s
make -C tests/fuzz run-exfat       # seeds the corpus first, then 60 s
make -C tests/fuzz run-ntfs        # seeds the corpus first, then 60 s
make -C tests/fuzz run-ext4        # seeds the corpus first, then 60 s
make -C tests/fuzz run-net         # seeds the corpus first, then 60 s
make -C tests/fuzz run-deflate     # 60 s (no seed gate — raw bitstream)
make -C tests/fuzz run-gzip        # 60 s (no seed gate)
make -C tests/fuzz run-zip         # seeds the corpus first, then 60 s
make -C tests/fuzz run-bmp         # seeds the corpus first, then 60 s
make -C tests/fuzz run-tga         # seeds the corpus first, then 60 s
make -C tests/fuzz run-jpeg        # seeds the corpus first, then 60 s
make -C tests/fuzz run-png         # seeds the corpus first, then 60 s
make -C tests/fuzz run-asn1        # 60 s (no seed gate)
make -C tests/fuzz run-x509        # 60 s (no seed gate)
make -C tests/fuzz run-fw_pkg      # seeds the corpus first, then 60 s
make -C tests/fuzz run-pe_exports  # 60 s
make -C tests/fuzz run-vt          # 60 s (no seed gate)
make -C tests/fuzz run-acpi        # seeds the corpus first, then 60 s
make -C tests/fuzz run-aml         # seeds the corpus first, then 60 s
```

Each `run-*` target creates `corpus/<name>/` and lets libFuzzer
populate it with interesting inputs. Re-running picks up where the
previous run left off (corpus persistence). The single command that
builds **every** harness and runs them all in parallel — the CI
gate — is `make -C tests/fuzz fuzz-all` (or
`tools/test/fuzz-all.sh` directly; `FUZZ_SECONDS` / `FUZZ_JOBS`
tune the budget). Harnesses with a `seeds/gen_<name>_seeds.py`
get their corpus pre-seeded; the rest start cold. A harness fails
the gate if it leaves a crash/timeout/oom/leak artifact or exits
non-zero; harnesses build with `-fno-sanitize-recover=undefined`, so
a UBSan finding aborts with an artifact instead of a log line. On a
failure the
script prints each failing harness's sanitizer report (from the
first error banner, `FUZZ_REPORT_LINES` lines, default 150) and
copies its full log to `build/art/<name>/fuzz.log` beside the
crash/timeout/oom/leak input; CI uploads `build/art/**` as the
`fuzz-crashes` artifact. A crash the gate found belongs in the
harness's seed generator as a regression seed (e.g.
`shuffle_oob_frag` in `gen_spirv_seeds.py`) so every run replays it.

For longer runs against a corpus you keep, `tools/test/fuzz-campaign.sh`:

```bash
export FUZZ_CORPUS_DIR=~/fuzz-corpus
tools/test/fuzz-campaign.sh run 1200 net_flow wlan   # 20 min each, a table at the end
tools/test/fuzz-campaign.sh cov net_flow             # kernel functions never entered
tools/test/fuzz-campaign.sh min net_flow             # merge the corpus
```

`min` keeps the corpus as it is and exits 1 when an input crashes the harness:
libFuzzer's merge would drop that input and report success. The crash file is in
`.campaign/art/<name>/`, as it is for `run` and `cov`.

A target whose coverage stands still from the first second is not testing its
parser. `cov` names what it misses; usually a checksum or an echoed value is in
the way, and the harness has to fill it in (see `fuzz_net_flow.cpp`,
`fuzz_tls_client.cpp`).

When running a harness binary directly (not through `make` or
`fuzz-all.sh`, which both drop it), unset `DEBUGINFOD_URLS` first:

```bash
env -u DEBUGINFOD_URLS ./build/fuzz_touchpad -max_total_time=60
```

libFuzzer symbolizes each newly covered function through
`llvm-symbolizer`, which queries debuginfod when that variable is
set (Ubuntu login shells point it at debuginfod.ubuntu.com). The
lookup blocks the fuzz loop outside any input, so neither
`-timeout` nor `-max_total_time` fires and the run appears hung
right after a `NEW_FUNC[...]` line.

## What the fuzzers will and won't catch

**Will catch:**
- Out-of-bounds reads on the input buffer.
- Length fields whose declared size overflows the buffer.
- Integer overflows in offset arithmetic.
- Infinite loops on malformed inputs.
- AddressSanitizer / UBSAN findings.

**Won't catch:**
- Wrong but memory-safe protocol decisions (the host tests and the in-kernel
  loopback test `kernel/net/wireless/test/wireless_e2e_test.cpp` check those).
- DMA-path bugs (no real DMA in fuzz harness).
- Per-vendor microcode upload errors (those need real silicon).
- Crypto correctness (covered by the in-kernel KAT self-tests).

## Reproducing a crash

When libFuzzer finds an interesting input, it writes
`crash-<sha1>` next to the binary:

```bash
./build/fuzz_eapol crash-deadbeef     # replay the failing input
```

Inspect the file with `xxd` to understand what the malformed frame
looked like, then fix the parser. Re-run the fuzzer to confirm the
crash is gone.
