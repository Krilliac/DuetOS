# tests/fuzz/Makefile
#
# Builds the libFuzzer-driven harnesses for the DuetOS external-input
# parsers. Host clang only (libFuzzer + ASan + UBSan); the kernel-only
# headers are stubbed by host_shim/.
#
#   make                 # build every C++ harness
#   make run-eapol        # fuzz one for 60 s (corpus/<name>/ persists)
#   make run-iwl_fw
#   make run-rtl_fw
#   make run-bcm_fw
#   make clean
#
# The 802.11 management-frame walker (BeaconParse) is NOT here: its
# parsing logic now lives in the memory-safe `duetos_wifi80211` Rust
# crate (kernel/net/wifi80211_rust/), which is fuzzed with cargo-fuzz,
# not this C++ host harness. The C++ beacon shim is a thin FFI caller
# with no byte-level parsing left to fuzz. CI runs those cargo-fuzz targets
# through tools/test/fuzz-rust-wifi80211.sh (build.yml job `fuzz`).

# libFuzzer is clang-only; pin clang++ and ignore a g++ in the
# environment. Override on the command line if needed: make CXX=clang++-18
CXX      := clang++

# libFuzzer symbolizes every newly covered function ("NEW_FUNC[...]")
# through llvm-symbolizer, which honours DEBUGINFOD_URLS (Ubuntu login
# shells set it to debuginfod.ubuntu.com) and blocks on a network
# lookup: measured 23 s per symbolization vs 0.03 s without it, and
# sometimes unbounded. That stall sits outside any input, so neither
# -timeout nor -max_total_time can fire and a run-* target hangs.
# Keep it out of every recipe's environment.
unexport DEBUGINFOD_URLS

KERNEL   := $(abspath ../../kernel)
CRYPTO   := $(KERNEL)/crypto
WIRELESS := $(KERNEL)/net/wireless
NETDRV   := $(KERNEL)/drivers/net

# -fno-sanitize-recover=undefined: a UBSan finding aborts the run and
# leaves a crash artifact instead of printing a line the gate never reads.
CXXFLAGS := -std=c++23 -g -O1 -fno-omit-frame-pointer -DDUETOS_HOST_TEST \
            -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
            -I host_shim -I $(KERNEL)
CXXFLAGS_NO_SHIM := -std=c++23 -g -O1 -fno-omit-frame-pointer -DDUETOS_HOST_TEST \
            -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
            -I $(KERNEL)

LOADER   := $(KERNEL)/loader
EXEC_META := $(LOADER)/exec_meta_rust

# rustc is only needed for fuzz_pe (the PE validator delegates its
# prefix/image gate to the no_std duetos_exec_meta Rust crate).
#
# RUST_FUZZ_FLAGS go on every rustc call. Without the sancov pass libFuzzer
# sees no edge of a Rust crate, so a harness whose parser is Rust (usbclass,
# usbhid, tls, vt, hci, DNS/DHCP, exFAT, ...) mutates blind: usbhid stood at
# 9 edges for 92 million executions. These are the flags cargo-fuzz uses.
# overflow-checks matches the shipped kernel (workspace profiles in
# /Cargo.toml set overflow-checks = true, panic = "abort"): an overflow there
# halts the machine, so it has to abort here as well.
RUST_FUZZ_FLAGS := -C overflow-checks=on -C codegen-units=1 -C passes=sancov-module \
	-C llvm-args=-sanitizer-coverage-level=4 \
	-C llvm-args=-sanitizer-coverage-inline-8bit-counters \
	-C llvm-args=-sanitizer-coverage-pc-table \
	-C llvm-args=-sanitizer-coverage-trace-compares
RUSTC    := rustc $(RUST_FUZZ_FLAGS)
RUST_EDITION := 2021

BIN := build

# On top of RUST_FUZZ_FLAGS: slice and pointer precondition checks, and ASan on
# raw-pointer reads behind the C ABI (-Z: the nightly in rust-toolchain.toml).
RUSTC += -C debug-assertions=on -Z sanitizer=address
FS       := $(KERNEL)/fs
UTIL     := $(KERNEL)/util

EXFAT_RUST := $(FS)/exfat_rust
NTFS_RUST := $(FS)/ntfs_rust
EXT4_RUST := $(FS)/ext4_rust
NET := $(KERNEL)/net

# One shared crypto TU list for the harnesses that need AES/HMAC/SHA
# (fuzz_tls and the SMB2/QUIC harnesses), so none silently links a
# stale subset.
CRYPTO_SRCS := $(CRYPTO)/aes.cpp $(CRYPTO)/aes_gcm.cpp $(CRYPTO)/aes_cmac.cpp \
               $(CRYPTO)/hkdf.cpp $(CRYPTO)/hmac.cpp $(CRYPTO)/sha256.cpp \
               $(CRYPTO)/sha512.cpp
NET_PARSERS_RUST := $(NET)/parsers_rust
IMG_META_RUST := $(UTIL)/img_meta_rust

HARNESSES := $(BIN)/fuzz_iwl_fw $(BIN)/fuzz_rtl_fw $(BIN)/fuzz_bcm_fw $(BIN)/fuzz_eapol \
             $(BIN)/fuzz_pe $(BIN)/fuzz_elf $(BIN)/fuzz_gpt $(BIN)/fuzz_fat32 \
             $(BIN)/fuzz_exfat $(BIN)/fuzz_ntfs $(BIN)/fuzz_ext4 $(BIN)/fuzz_net \
             $(BIN)/fuzz_deflate $(BIN)/fuzz_gzip $(BIN)/fuzz_zip $(BIN)/fuzz_msi \
             $(BIN)/fuzz_bmp $(BIN)/fuzz_tga $(BIN)/fuzz_jpeg $(BIN)/fuzz_png \
             $(BIN)/fuzz_webimg $(BIN)/fuzz_fwtables $(BIN)/fuzz_aml_eval \
             $(BIN)/fuzz_duetfs \
             $(BIN)/fuzz_asn1 $(BIN)/fuzz_x509 $(BIN)/fuzz_fw_pkg \
             $(BIN)/fuzz_pe_exports $(BIN)/fuzz_vt $(BIN)/fuzz_disasm \
             $(BIN)/fuzz_edid $(BIN)/fuzz_cea861 \
             $(BIN)/fuzz_usbclass $(BIN)/fuzz_usbhid \
             $(BIN)/fuzz_cdcecm $(BIN)/fuzz_rndis \
             $(BIN)/fuzz_tls \
             $(BIN)/fuzz_nvidia_gsp_fw $(BIN)/fuzz_amd_gfx_fw \
             $(BIN)/fuzz_acpi $(BIN)/fuzz_aml $(BIN)/fuzz_ec \
             $(BIN)/fuzz_bt_hci $(BIN)/fuzz_nfs $(BIN)/fuzz_touchpad \
             $(BIN)/fuzz_ipp $(BIN)/fuzz_rdp \
             $(BIN)/fuzz_kpatch $(BIN)/fuzz_vmm \
             $(BIN)/fuzz_sdhci $(BIN)/fuzz_usb4 \
             $(BIN)/fuzz_spirv \
             $(BIN)/fuzz_uefi_elf $(BIN)/fuzz_mdns \
             $(BIN)/fuzz_http $(BIN)/fuzz_quic $(BIN)/fuzz_smb2 \
             $(BIN)/fuzz_drsh_wire \
             $(BIN)/fuzz_wlan $(BIN)/fuzz_bt_host $(BIN)/fuzz_net_flow \
             $(BIN)/fuzz_x509_verify $(BIN)/fuzz_tls_client \
             $(BIN)/fuzz_win_image $(BIN)/fuzz_win_version

.PHONY: all clean
all: $(HARNESSES)

$(BIN):
	mkdir -p $(BIN)

# Wireless firmware harnesses — now delegate the byte parse to
# the per-vendor Rust crates (kernel/drivers/net/*_fw_rust/).
# Same rlib + panic=abort staticlib recipe as fuzz_tls / fuzz_vt.
# host_shim/wireless_fw_stubs.cpp carries the rust_eh_personality
# stub for the panic-aborting Rust runtime.
IWLWIFI_FW_RUST := $(KERNEL)/drivers/net/iwlwifi_fw_rust
RTL88XX_FW_RUST := $(KERNEL)/drivers/net/rtl88xx_fw_rust
BCM43XX_FW_RUST := $(KERNEL)/drivers/net/bcm43xx_fw_rust

$(BIN)/libduetos_iwlwifi_fw.rlib: $(IWLWIFI_FW_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_iwlwifi_fw -O $< -o $@

$(BIN)/libduetos_iwlwifi_fw_fuzz.a: host_shim/iwlwifi_fw_fuzz_shim.rs \
		$(BIN)/libduetos_iwlwifi_fw.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_iwlwifi_fw=$(BIN)/libduetos_iwlwifi_fw.rlib $< -o $@

$(BIN)/fuzz_iwl_fw: fuzz_iwl_fw.cpp $(NETDRV)/iwlwifi_fw.cpp \
		host_shim/wireless_fw_stubs.cpp $(BIN)/libduetos_iwlwifi_fw_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(IWLWIFI_FW_RUST)/include $^ -o $@

$(BIN)/libduetos_rtl88xx_fw.rlib: $(RTL88XX_FW_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_rtl88xx_fw -O $< -o $@

$(BIN)/libduetos_rtl88xx_fw_fuzz.a: host_shim/rtl88xx_fw_fuzz_shim.rs \
		$(BIN)/libduetos_rtl88xx_fw.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_rtl88xx_fw=$(BIN)/libduetos_rtl88xx_fw.rlib $< -o $@

$(BIN)/fuzz_rtl_fw: fuzz_rtl_fw.cpp $(NETDRV)/rtl88xx_fw.cpp \
		host_shim/wireless_fw_stubs.cpp $(BIN)/libduetos_rtl88xx_fw_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(RTL88XX_FW_RUST)/include $^ -o $@

$(BIN)/libduetos_bcm43xx_fw.rlib: $(BCM43XX_FW_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_bcm43xx_fw -O $< -o $@

$(BIN)/libduetos_bcm43xx_fw_fuzz.a: host_shim/bcm43xx_fw_fuzz_shim.rs \
		$(BIN)/libduetos_bcm43xx_fw.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_bcm43xx_fw=$(BIN)/libduetos_bcm43xx_fw.rlib $< -o $@

$(BIN)/fuzz_bcm_fw: fuzz_bcm_fw.cpp $(NETDRV)/bcm43xx_fw.cpp \
		host_shim/wireless_fw_stubs.cpp $(BIN)/libduetos_bcm43xx_fw_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(BCM43XX_FW_RUST)/include $^ -o $@

# EapolKeyParse pulls HMAC-SHA1/SHA256 (MIC verify) transitively.
$(BIN)/fuzz_eapol: fuzz_eapol.cpp $(WIRELESS)/eapol.cpp \
		$(CRYPTO)/hmac.cpp $(CRYPTO)/sha1.cpp $(CRYPTO)/sha256.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- PE/COFF loader fuzzer ---------------------------------------
#
# pe_loader.cpp is one TU pulling the whole mm/proc/win32 surface;
# host_shim/pe_stubs.cpp resolves the PeLoad-only symbols (they
# abort if the pure validate/report path ever reaches them). The
# DOS/COFF prefix + opt-header gate lives in the no_std
# duetos_exec_meta Rust crate — built here as an rlib + a
# panic=abort staticlib wrapper so a Rust-side overflow/index bug
# also aborts as a libFuzzer crash.
$(BIN)/libduetos_exec_meta.rlib: $(EXEC_META)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_exec_meta -O $< -o $@

$(BIN)/libduetos_exec_meta_fuzz.a: host_shim/exec_meta_fuzz_shim.rs \
		$(BIN)/libduetos_exec_meta.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_exec_meta=$(BIN)/libduetos_exec_meta.rlib $< -o $@

# fuzz_pe.cpp #includes pe_loader.cpp (phase B drives its anonymous-namespace
# relocation/TLS walkers), so pe_loader.cpp is a dependency, filtered out of the link.
$(BIN)/fuzz_pe: fuzz_pe.cpp $(LOADER)/pe_loader.cpp $(LOADER)/pe_exports.cpp \
		host_shim/pe_stubs.cpp host_shim/pe_fake_as.h $(CRYPTO)/sha256.cpp $(BIN)/libduetos_exec_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(EXEC_META)/include \
		$(filter-out %pe_loader.cpp %.h,$^) -o $@

# ELF64 loader: native peer of the PE loader. Shares the Rust
# exec_meta validator and the kernel-symbol stub TU (ElfLoad's
# mm/security deps overlap PeLoad's).
$(BIN)/fuzz_elf: fuzz_elf.cpp $(LOADER)/elf_loader.cpp \
		host_shim/pe_stubs.cpp $(CRYPTO)/sha256.cpp $(BIN)/libduetos_exec_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(EXEC_META)/include $^ -o $@

# GPT partition-table parser. Serves the fuzz input as a read-only
# disk via host_shim/drivers/storage/block.h; links the real
# CRC32 the parser validates headers + entry array against.
# fuzz_gpt.cpp #includes gpt.cpp to empty its disk registry between inputs.
$(BIN)/fuzz_gpt: fuzz_gpt.cpp $(FS)/gpt.cpp $(UTIL)/crc32.cpp host_shim/fuzz_fixup.h | $(BIN)
	$(CXX) $(CXXFLAGS) $(filter-out %gpt.cpp %.h,$^) fuzz_gpt.cpp -o $@

# FAT32 volume: probe / foreign mount, directory and file reads, and the
# write side on a private copy of the image (host_shim/fuzz_disk.h).
$(BIN)/fuzz_fat32: fuzz_fat32.cpp $(FS)/fat32.cpp $(FS)/fat32_lookup.cpp \
		$(FS)/fat32_dir.cpp $(FS)/fat32_read.cpp $(FS)/fat32_reserved.cpp \
		$(FS)/fat32_write.cpp $(FS)/fat32_create.cpp \
		host_shim/fs_stubs.cpp host_shim/fuzz_disk.h | $(BIN)
	$(CXX) $(CXXFLAGS) $(filter-out %.h,$^) -o $@

# exFAT volume parser. Byte parsing is the no_std duetos_exfat
# Rust crate (rlib + panic=abort staticlib wrapper, same recipe
# as duetos_exec_meta) so a Rust-side bounds/overflow bug also
# aborts as a libFuzzer crash.
$(BIN)/libduetos_exfat.rlib: $(EXFAT_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_exfat -O $< -o $@

$(BIN)/libduetos_exfat_fuzz.a: host_shim/exfat_fuzz_shim.rs \
		$(BIN)/libduetos_exfat.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_exfat=$(BIN)/libduetos_exfat.rlib $< -o $@

$(BIN)/fuzz_exfat: fuzz_exfat.cpp $(FS)/exfat.cpp host_shim/fs_stubs.cpp \
		$(BIN)/libduetos_exfat_fuzz.a host_shim/fuzz_disk.h host_shim/fuzz_fixup.h | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(EXFAT_RUST)/include $(filter-out %.h,$^) -o $@

# NTFS volume parser. Same recipe as fuzz_exfat — byte parsing is
# the no_std duetos_ntfs Rust crate.
$(BIN)/libduetos_ntfs.rlib: $(NTFS_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_ntfs -O $< -o $@

$(BIN)/libduetos_ntfs_fuzz.a: host_shim/ntfs_fuzz_shim.rs \
		$(BIN)/libduetos_ntfs.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_ntfs=$(BIN)/libduetos_ntfs.rlib $< -o $@

$(BIN)/fuzz_ntfs: fuzz_ntfs.cpp $(FS)/ntfs.cpp $(FS)/ntfs_write.cpp host_shim/fs_stubs.cpp \
		$(BIN)/libduetos_ntfs_fuzz.a host_shim/fuzz_disk.h | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(NTFS_RUST)/include $(filter-out %.h,$^) -o $@

# ext4 volume parser (read-only Linux-interop tier). Same recipe.
$(BIN)/libduetos_ext4.rlib: $(EXT4_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_ext4 -O $< -o $@

$(BIN)/libduetos_ext4_fuzz.a: host_shim/ext4_fuzz_shim.rs \
		$(BIN)/libduetos_ext4.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_ext4=$(BIN)/libduetos_ext4.rlib $< -o $@

$(BIN)/fuzz_ext4: fuzz_ext4.cpp $(FS)/ext4.cpp host_shim/fs_stubs.cpp \
		$(BIN)/libduetos_ext4_fuzz.a host_shim/fuzz_disk.h | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(EXT4_RUST)/include $(filter-out %.h,$^) -o $@

# Network L2/L3 ingest: NetStackInjectRx -> ARP / IPv4 / ICMP /
# UDP / TCP byte walkers. The DHCP-option / DNS-name parsing is
# the no_std duetos_net_parsers Rust crate (same rlib +
# panic=abort staticlib recipe). net_stubs.cpp resolves the
# NIC/Wi-Fi/scheduler/pipe symbols the socket TU drags in but the
# RX parse path never reaches.
$(BIN)/libduetos_net_parsers.rlib: $(NET_PARSERS_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_net_parsers -O $< -o $@

$(BIN)/libduetos_net_parsers_fuzz.a: host_shim/net_parsers_fuzz_shim.rs \
		$(BIN)/libduetos_net_parsers.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_net_parsers=$(BIN)/libduetos_net_parsers.rlib $< -o $@

$(BIN)/fuzz_net: fuzz_net.cpp $(NET)/stack.cpp $(NET)/dns_cache.cpp $(NET)/firewall.cpp \
		$(NET)/socket.cpp $(NET)/tcp.cpp $(NET)/tcp_segment.cpp $(NET)/tcp_timer.cpp \
		$(NET)/tcp_cubic.cpp $(NET)/tcp_bbr.cpp $(NET)/tcp_sack.cpp $(NET)/ipv6.cpp \
		host_shim/net_stubs.cpp host_shim/fs_stubs.cpp \
		$(BIN)/libduetos_net_parsers_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(NET_PARSERS_RUST)/include $^ -o $@

# Conversations with the same stack: clients waiting for an answer, TCP past
# the SYN, timers. host_shim/netflow has a clock the harness can move, and
# stack.cpp with a way to forget the inputs before (it includes the shipped
# file, which is therefore a dependency but not compiled again). Host
# builds leave the neighbour cache and SLAAC out unless the hook asks for them.
$(BIN)/fuzz_net_flow: fuzz_net_flow.cpp host_shim/netflow/stack_forget.cpp $(NET)/stack.cpp \
		$(NET)/dns_cache.cpp $(NET)/firewall.cpp \
		$(NET)/socket.cpp $(NET)/tcp.cpp $(NET)/tcp_segment.cpp $(NET)/tcp_timer.cpp \
		$(NET)/tcp_cubic.cpp $(NET)/tcp_bbr.cpp $(NET)/tcp_sack.cpp $(NET)/ipv6.cpp \
		$(NET)/ipv6_wire.cpp host_shim/net_stubs.cpp host_shim/fs_stubs.cpp \
		$(BIN)/libduetos_net_parsers_fuzz.a | $(BIN)
	$(CXX) -I host_shim/netflow $(CXXFLAGS) -DDUETOS_NET_STUBS_EXTERNAL_SCHED \
		-DDUETOS_ENABLE_IPV6_WIRE_HOOK \
		-I $(NET_PARSERS_RUST)/include $(filter-out $(NET)/stack.cpp,$^) -o $@

# --- util decompression / container parsers ----------------------
#
# Pure functions over a (ptr,len) buffer that consume bytes from
# inside a PNG IDAT / gzip-initramfs / ZIP on a USB stick. No Rust
# side; host_shim/core/panic.h + serial.h resolve the only kernel
# deps. The static output ceilings live in the harness sources.
$(BIN)/fuzz_deflate: fuzz_deflate.cpp $(UTIL)/deflate.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_gzip: fuzz_gzip.cpp $(UTIL)/gzip.cpp $(UTIL)/deflate.cpp \
		$(UTIL)/adler32.cpp $(UTIL)/crc32.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# Parsers that run inside a Win32 program (userland DLL headers, plain C).
$(BIN)/fuzz_win_image: fuzz_win_image.cpp ../../userland/libs/common/duet_image_decode.h | $(BIN)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BIN)/fuzz_win_version: fuzz_win_version.cpp ../../userland/libs/common/duet_version_info.h | $(BIN)
	$(CXX) $(CXXFLAGS) $< -o $@

$(BIN)/fuzz_zip: fuzz_zip.cpp $(UTIL)/zip.cpp $(UTIL)/deflate.cpp $(UTIL)/crc32.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# msi.dll's parsers are userland headers: no kernel shim.
$(BIN)/fuzz_msi: fuzz_msi.cpp ../../userland/libs/msi/msi_util.h \
		../../userland/libs/msi/msi_cfb.h ../../userland/libs/msi/msi_db.h \
		../../userland/libs/msi/msi_cab.h ../../userland/libs/msi/msi_plan.h \
		../../userland/libs/msi/msi_install.h | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) fuzz_msi.cpp -o $@

# --- image decoders ----------------------------------------------
#
# bmp/tga/jpeg/png delegate header validation to the no_std
# duetos_img_meta Rust crate (rlib + panic=abort staticlib
# wrapper, same recipe as duetos_exec_meta) so a Rust-side
# bounds/overflow bug in the header walker also aborts as a
# libFuzzer crash. The C++ side keeps the heavy decode (zlib /
# scanline filter / pixel copy).
$(BIN)/libduetos_img_meta.rlib: $(IMG_META_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_img_meta -O $< -o $@

$(BIN)/libduetos_img_meta_fuzz.a: host_shim/img_meta_fuzz_shim.rs \
		$(BIN)/libduetos_img_meta.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_img_meta=$(BIN)/libduetos_img_meta.rlib $< -o $@

$(BIN)/fuzz_bmp: fuzz_bmp.cpp $(UTIL)/bmp.cpp \
		host_shim/rust_eh_stub.cpp $(BIN)/libduetos_img_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(IMG_META_RUST)/include $^ -o $@

$(BIN)/fuzz_tga: fuzz_tga.cpp $(UTIL)/tga.cpp \
		host_shim/rust_eh_stub.cpp $(BIN)/libduetos_img_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(IMG_META_RUST)/include $^ -o $@

$(BIN)/fuzz_jpeg: fuzz_jpeg.cpp $(UTIL)/jpeg.cpp \
		host_shim/rust_eh_stub.cpp $(BIN)/libduetos_img_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(IMG_META_RUST)/include $^ -o $@

# PNG pulls the real util/gzip + util/deflate + util/crc32 +
# util/adler32 — the IDAT zlib stream is exercised for free.
$(BIN)/fuzz_png: fuzz_png.cpp $(UTIL)/png.cpp $(UTIL)/gzip.cpp \
		$(UTIL)/deflate.cpp $(UTIL)/adler32.cpp $(UTIL)/crc32.cpp \
		host_shim/rust_eh_stub.cpp $(BIN)/libduetos_img_meta_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(IMG_META_RUST)/include $^ -o $@

# --- crypto DER / X.509 ------------------------------------------
#
# asn1::Read is a pure TLV walker; x509::Parse sits on top of it.
# The bytes are DER from a TLS handshake / on-disk cert.
$(BIN)/fuzz_asn1: fuzz_asn1.cpp $(CRYPTO)/asn1.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# x509.cpp pulls bigint/rsa (RsaPublicKeyFromBE on the parse path,
# BigIntToBytesBE in the in-TU self-test) — link both. rsa.cpp now also
# pulls sha256/sha384/sha512 (PKCS#1 v1.5 SHA-512 + RSA-PSS SHA-256/384/512).
$(BIN)/fuzz_x509: fuzz_x509.cpp $(CRYPTO)/x509.cpp $(CRYPTO)/asn1.cpp \
		$(CRYPTO)/bigint.cpp $(CRYPTO)/rsa.cpp $(CRYPTO)/sha256.cpp \
		$(CRYPTO)/sha384.cpp $(CRYPTO)/sha512.cpp host_shim/probe_fire_stub.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# Certificate extensions, chains, OCSP and CRLs. x509_verify.cpp is compiled
# on its own so that only its calls to the signature primitives are replaced.
$(BIN)/x509_verify_fuzz.o: $(NET)/x509_verify.cpp host_shim/x509_sig_verdict.h | $(BIN)
	$(CXX) $(CXXFLAGS) -include host_shim/x509_sig_verdict.h -c $< -o $@

# datetime.cpp needs the real util/result.h (the shim's has no location()).
$(BIN)/datetime_fuzz.o: $(UTIL)/datetime.cpp | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) -c $< -o $@
$(BIN)/panic_stub.o: ../host/tls_revocation_kernel_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) -c $< -o $@

$(BIN)/fuzz_x509_verify: fuzz_x509_verify.cpp $(BIN)/x509_verify_fuzz.o \
		$(BIN)/datetime_fuzz.o $(BIN)/panic_stub.o $(NET)/ec.cpp \
		$(addprefix $(CRYPTO)/,x509.cpp asn1.cpp bigint.cpp rsa.cpp sha1.cpp \
			sha256.cpp sha384.cpp sha512.cpp ed25519.cpp) \
		host_shim/probe_fire_stub.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- firmware-package envelope -----------------------------------
#
# FwPackageParse validates a 160-byte header + SHA-256 payload
# digest AND (when a trailing FWSG signature is present) verifies
# an RSA-PKCS1-v1.5 signature against the kernel's baked-in trust
# root. The real crypto/sha256 + crypto/rsa + crypto/bigint +
# crypto/asn1 are linked so both gates run on the harness.
# host_shim/util/result.h supplies Result.
$(BIN)/fuzz_fw_pkg: fuzz_fw_pkg.cpp $(LOADER)/firmware_package.cpp \
		$(CRYPTO)/sha256.cpp $(CRYPTO)/sha384.cpp $(CRYPTO)/sha512.cpp \
		$(CRYPTO)/rsa.cpp $(CRYPTO)/bigint.cpp $(CRYPTO)/asn1.cpp \
		host_shim/probe_fire_stub.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- PE export-directory walker ----------------------------------
#
# Distinct entry point from the PE loader (fuzz_pe): PeParseExports
# walks the EAT/ENT/EOT arrays directly on raw file bytes.
$(BIN)/fuzz_pe_exports: fuzz_pe_exports.cpp $(LOADER)/pe_exports.cpp \
		$(UTIL)/string.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- VT/ANSI terminal escape parser ------------------------------
#
# ParserFeed runs the DEC ANSI state machine over a PTY byte
# stream; util/unicode does the UTF-8 join.
# vt_parser.cpp delegates the DEC ANSI state machine to the
# `duetos_vt` Rust crate (kernel/util/vt_parser_rust/). Link the
# rlib + panic=abort staticlib pattern; a Rust-side panic in the
# state machine aborts as a libFuzzer crash.
VT_RUST := $(KERNEL)/util/vt_parser_rust

$(BIN)/libduetos_vt.rlib: $(VT_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_vt -O $< -o $@

$(BIN)/libduetos_vt_fuzz.a: host_shim/vt_fuzz_shim.rs \
		$(BIN)/libduetos_vt.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_vt=$(BIN)/libduetos_vt.rlib $< -o $@

$(BIN)/fuzz_vt: fuzz_vt.cpp $(UTIL)/vt_parser.cpp $(UTIL)/unicode.cpp \
		host_shim/vt_stubs.cpp $(BIN)/libduetos_vt_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(VT_RUST)/include $^ -o $@

# --- TLS 1.2 record + handshake parsers (Rust-backed) ------------
#
# net/tls.cpp delegates the five parser entry points
# (TlsPeekRecord, TlsPeekHandshake, TlsParseServerHello,
# TlsParseCertificateLeaf, TlsParseServerHelloDone) to the
# `duetos_tls` Rust crate. The fuzz harness must link the
# Rust staticlib via the same rlib + panic=abort staticlib
# recipe as the USB harnesses so the Rust crate's parser
# bodies are exercised on the fuzzed bytes. The state-machine
# half of tls.cpp still pulls in RSA + AES + x509 (TlsSelfTest
# body), so those object files stay on the link line.
NET           := $(KERNEL)/net
TLS_RUST      := $(KERNEL)/net/tls_rust

$(BIN)/libduetos_tls.rlib: $(TLS_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_tls -O $< -o $@

$(BIN)/libduetos_tls_fuzz.a: host_shim/tls_fuzz_shim.rs \
		$(BIN)/libduetos_tls.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_tls=$(BIN)/libduetos_tls.rlib $< -o $@

$(BIN)/fuzz_tls: fuzz_tls.cpp $(NET)/tls.cpp $(NET)/ec.cpp $(CRYPTO_SRCS) \
		$(CRYPTO)/sha384.cpp \
		$(CRYPTO)/sha1.cpp $(CRYPTO)/bigint.cpp $(CRYPTO)/rsa.cpp \
		$(CRYPTO)/x509.cpp $(CRYPTO)/asn1.cpp \
		$(CRYPTO)/x25519.cpp $(CRYPTO)/p256.cpp host_shim/rust_eh_stub.cpp $(BIN)/libduetos_tls_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(TLS_RUST)/include $^ -o $@

# Whole client connections, 1.2 and 1.3, against a server that has the keys.
# As in fuzz_x509_verify, only the signature checks are replaced; the curve
# math is built without instrumentation (fuzz_tls runs it with).
$(BIN)/tls_%_verdict.o: $(NET)/%.cpp host_shim/x509_sig_verdict.h | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(TLS_RUST)/include -include host_shim/x509_sig_verdict.h -c $< -o $@

$(BIN)/fuzz_tls_client: fuzz_tls_client.cpp $(BIN)/tls_tls_verdict.o $(BIN)/tls_tls13_verdict.o \
		$(NET)/tls_socket.cpp $(CRYPTO_SRCS) $(CRYPTO)/sha384.cpp \
		$(CRYPTO)/sha1.cpp $(CRYPTO)/rsa.cpp $(CRYPTO)/x509.cpp $(CRYPTO)/asn1.cpp \
		$(BIN)/ec_fast.o $(BIN)/bigint_fast.o $(BIN)/x25519_fast.o $(BIN)/p256_fast.o \
		host_shim/probe_fire_stub.cpp host_shim/rust_eh_stub.cpp $(BIN)/libduetos_tls_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(TLS_RUST)/include $^ -o $@

# --- USB descriptors (Rust-backed) -------------------------------
#
# usb_class_desc.cpp + hid_descriptor.cpp delegate byte parsing
# to the `usbclass` + `usbhid` Rust crates. Same rlib +
# panic=abort staticlib recipe as duetos_exfat / duetos_ntfs:
# a Rust-side bounds/overflow bug in either walker aborts as a
# libFuzzer crash. host_shim/edid_stubs.cpp's ConsoleWrite
# no-ops are NOT pulled in here — the USB TUs use SerialWrite,
# which the host_shim/arch/x86_64/serial.h already inlines as
# a no-op.
USBCLASS_RUST := $(KERNEL)/drivers/usb/class_rust
USBHID_RUST   := $(KERNEL)/drivers/usb/hid_rust
USB           := $(KERNEL)/drivers/usb

$(BIN)/libusbclass.rlib: $(USBCLASS_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name usbclass -O $< -o $@

$(BIN)/libusbclass_fuzz.a: host_shim/usbclass_fuzz_shim.rs \
		$(BIN)/libusbclass.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern usbclass=$(BIN)/libusbclass.rlib $< -o $@

$(BIN)/fuzz_usbclass: fuzz_usbclass.cpp $(USB)/usb_class_desc.cpp $(USB)/usb_audio.cpp \
		$(BIN)/libusbclass_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(USBCLASS_RUST)/include $^ -o $@

$(BIN)/libusbhid.rlib: $(USBHID_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name usbhid -O $< -o $@

$(BIN)/libusbhid_fuzz.a: host_shim/usbhid_fuzz_shim.rs \
		$(BIN)/libusbhid.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern usbhid=$(BIN)/libusbhid.rlib $< -o $@

$(BIN)/fuzz_usbhid: fuzz_usbhid.cpp $(USB)/hid_descriptor.cpp \
		host_shim/usbhid_stubs.cpp $(BIN)/libusbhid_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(USBHID_RUST)/include $^ -o $@

# --- USB-net class drivers (CDC-ECM + RNDIS) ---------------------
#
# cdc_ecm.cpp / rndis.cpp parse device-supplied bytes the kernel
# reaches only through the xHCI control-transfer surface. The harness
# drives the real public CdcEcmProbe() / RndisProbe() entry points;
# host_shim/usbnet_stubs.cpp serves the fuzz input as the stream of
# control-IN replies the bring-up consumes (the fuzz_aml model) and
# resolves the mm/net/sched symbols the TUs drag in. No Rust side —
# these walkers are plain C++. ASan/UBSan catch any OOB / overflow in
# the descriptor + RNDIS control-reply length/offset math.
$(BIN)/fuzz_cdcecm: fuzz_cdcecm.cpp $(USB)/cdc_ecm.cpp \
		host_shim/usbnet_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_rndis: fuzz_rndis.cpp $(USB)/rndis.cpp \
		host_shim/usbnet_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- EDID + CEA-861 EDID extension block -------------------------
#
# Both walkers are "pure compute, allocation-free, no IRQ" per
# their headers, so no shim TU is needed beyond host_shim/log/klog.
# CEA-861 includes edid.h transitively (shares the DTD struct),
# but only the structs — no kernel-side functions cross the
# boundary. The util/result.cpp dependency is shared with several
# other harnesses; the Makefile linker pulls it in via the kernel
# include path.
GPU := $(KERNEL)/drivers/gpu
# host_shim/edid_stubs.cpp resolves the kernel ConsoleWrite /
# ConsoleWriteln functions referenced by EdidDumpToConsole and
# Cea861DumpToConsole (shell-command path; never reached from
# the fuzz parser drive but pulled in by linking the full TU).
$(BIN)/fuzz_edid: fuzz_edid.cpp $(GPU)/edid.cpp host_shim/edid_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_cea861: fuzz_cea861.cpp $(GPU)/cea861.cpp $(GPU)/edid.cpp host_shim/edid_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- x86_64 disassembler (crash-dump path) -----------------------
#
# DecodeStream runs on the crash-dump path so a decode bug there
# faults the post-mortem itself. The decoder is "allocation-free,
# IRQ-safe, panic-safe" per the header; host_shim/disasm_stubs.cpp
# resolves the two non-decode symbols disasm.cpp pulls in
# (FixJournalRecord — defensive self-healing observer; and the
# symbol-table resolver used by the operands formatter — always
# misses on host).
DEBUG := $(KERNEL)/debug
$(BIN)/fuzz_disasm: fuzz_disasm.cpp $(DEBUG)/disasm.cpp host_shim/disasm_stubs.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- Nvidia GSP + AMD GFX firmware parsers -----------------------
#
# Both parsers are "pure compute, no allocation, no IRQ" per their
# headers (kernel/drivers/gpu/{nvidia_gsp_fw,amd_gfx_fw}.h). Same
# shape as the existing iwl_fw / rtl_fw / bcm_fw harnesses — no
# shim TU needed beyond the existing host_shim/log/klog no-ops.
GPUDRV := $(KERNEL)/drivers/gpu
NVIDIA_GSP_FW_RUST := $(KERNEL)/drivers/gpu/nvidia_gsp_fw_rust
AMD_GFX_FW_RUST   := $(KERNEL)/drivers/gpu/amd_gfx_fw_rust

# Both parsers now delegate to a no_std Rust crate. Same rlib +
# panic=abort staticlib recipe as fuzz_tls / fuzz_vt. Rust-side
# panic (bounds/overflow that the parser failed to guard) aborts
# as a libFuzzer crash. host_shim/gpu_fw_stubs.cpp keeps the
# ProbeFire stub for the self-test path that links into the C++
# TU but is never reached from the harness.
$(BIN)/libduetos_nvidia_gsp_fw.rlib: $(NVIDIA_GSP_FW_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_nvidia_gsp_fw -O $< -o $@

$(BIN)/libduetos_nvidia_gsp_fw_fuzz.a: host_shim/nvidia_gsp_fw_fuzz_shim.rs \
		$(BIN)/libduetos_nvidia_gsp_fw.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_nvidia_gsp_fw=$(BIN)/libduetos_nvidia_gsp_fw.rlib $< -o $@

$(BIN)/fuzz_nvidia_gsp_fw: fuzz_nvidia_gsp_fw.cpp $(GPUDRV)/nvidia_gsp_fw.cpp \
		host_shim/gpu_fw_stubs.cpp $(BIN)/libduetos_nvidia_gsp_fw_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(NVIDIA_GSP_FW_RUST)/include $^ -o $@

$(BIN)/libduetos_amd_gfx_fw.rlib: $(AMD_GFX_FW_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_amd_gfx_fw -O $< -o $@

$(BIN)/libduetos_amd_gfx_fw_fuzz.a: host_shim/amd_gfx_fw_fuzz_shim.rs \
		$(BIN)/libduetos_amd_gfx_fw.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_amd_gfx_fw=$(BIN)/libduetos_amd_gfx_fw.rlib $< -o $@

$(BIN)/fuzz_amd_gfx_fw: fuzz_amd_gfx_fw.cpp $(GPUDRV)/amd_gfx_fw.cpp \
		host_shim/gpu_fw_stubs.cpp $(BIN)/libduetos_amd_gfx_fw_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(AMD_GFX_FW_RUST)/include $^ -o $@

# --- ACPI firmware-table parsers (Rust-backed) ------------------
#
# The RSDP / table-header / MADT / FADT / MCFG / HPET / SRAT byte
# walkers are the no_std `duetos_acpi` crate (kernel/acpi/acpi_rust/);
# the C++ acpi.cpp wrapper is a thin FFI caller. Same rlib +
# panic=abort staticlib recipe as fuzz_exfat / fuzz_ntfs — a
# Rust-side bounds/overflow bug in any table walker aborts as a
# libFuzzer crash. No kernel C++ TU is linked: the harness drives
# the crate's C ABI directly through acpi_rust.h.
ACPI_RUST := $(KERNEL)/acpi/acpi_rust

$(BIN)/libduetos_acpi.rlib: $(ACPI_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_acpi -O $< -o $@

$(BIN)/libduetos_acpi_fuzz.a: host_shim/acpi_rust_fuzz_shim.rs \
		$(BIN)/libduetos_acpi.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_acpi=$(BIN)/libduetos_acpi.rlib $< -o $@

$(BIN)/fuzz_acpi: fuzz_acpi.cpp $(BIN)/libduetos_acpi_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- AML bytecode interpreter (DSDT/SSDT namespace walker) -------
#
# The C++ AML walker in kernel/acpi/aml.cpp consumes the AML
# bytecode of the DSDT + every SSDT — firmware-supplied, fully
# attacker-controlled on a malicious VM host. The harness serves
# the fuzz input as the DSDT by defining the AcpiMapTable /
# DsdtAddress / DsdtLength / Ssdt* accessors itself (see
# fuzz_aml.cpp), then drives the real public AmlNamespaceBuild()
# entry point and resets global state with AmlNamespaceShutdown()
# between iterations. No kernel-source change: the walker is
# exercised exactly as boot reaches it.
#
# The recursive TermList walker itself now lives in the no_std
# `duetos_aml` Rust crate (kernel/acpi/aml_rust/) — aml.cpp is a thin
# FFI caller — so the harness links the crate via the same rlib +
# panic=abort staticlib recipe as fuzz_acpi. fuzz_aml therefore
# fuzzes the real integrated C++ orchestration + Rust walker path; a
# Rust-side bounds/overflow aborts as a libFuzzer crash. Compiled
# with -DDUETOS_FIX_JOURNAL_OFF so the FIX_NOTE_GAP markers no-op
# (no fix-journal sink to link).
AML_RUST := $(KERNEL)/acpi/aml_rust

$(BIN)/libduetos_aml.rlib: $(AML_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_aml -O $< -o $@

$(BIN)/libduetos_aml_fuzz.a: host_shim/aml_fuzz_shim.rs \
		$(BIN)/libduetos_aml.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_aml=$(BIN)/libduetos_aml.rlib $< -o $@

$(BIN)/fuzz_aml: fuzz_aml.cpp $(KERNEL)/acpi/aml.cpp \
		$(BIN)/libduetos_aml_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -DDUETOS_FIX_JOURNAL_OFF $^ -o $@

# The same tables, then 16 of their objects run by the AML interpreter, with an
# eighth of the step limit: a table of endless loops takes 10 s otherwise.
$(BIN)/fuzz_aml_eval: fuzz_aml.cpp $(KERNEL)/acpi/aml.cpp $(KERNEL)/acpi/aml_eval.cpp \
		$(BIN)/libduetos_aml_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -DDUETOS_FIX_JOURNAL_OFF -DDUETOS_FUZZ_AML_EVAL \
		-DDUETOS_AML_MAX_EVAL_STEPS=250000u $^ -o $@

# --- EC public-key (SEC1 point) parser ---------------------------
#
# ParsePublicKey decodes the uncompressed EC point out of an X.509
# cert's SubjectPublicKeyInfo (attacker-chosen TLS cert). Pure
# (const u8*, len) -> Point over the kernel bigint; links ec.cpp +
# crypto/bigint.cpp (host-clean, also linked by fuzz_x509). The
# ProbeFire stub for ec.cpp's self-test path lives in the harness.
$(BIN)/fuzz_ec: fuzz_ec.cpp $(NET)/ec.cpp $(CRYPTO)/bigint.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- Bluetooth HCI + HID (Rust-backed HCI + C++ ACL/L2CAP/HIDP) --
#
# HCI events (`hci.cpp`) delegate H4 parsing to `kernel/net/hci_rust`
# (`duetos_hci` crate). HID (`hid.cpp`) parses ACL, L2CAP, ATT, and
# Classic HIDP frames and calls `HidKeyboardDiffAndInject` from
# `hid_keyboard.cpp`. Link the real Rust crate (`panic=abort` shim) +
# real `hid_keyboard.cpp` + PS/2 keymap/inject stubs so every byte
# path from radio controller frame to keyboard report diff is fuzzed.
HCI_RUST := $(KERNEL)/net/hci_rust

$(BIN)/libduetos_hci.rlib: $(HCI_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_hci -O $< -o $@

$(BIN)/libduetos_hci_fuzz.a: host_shim/hci_rust_fuzz_shim.rs \
		$(BIN)/libduetos_hci.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_hci=$(BIN)/libduetos_hci.rlib $< -o $@

$(BIN)/fuzz_bt_hci: fuzz_bt_hci.cpp \
		$(NET)/bluetooth/hci.cpp $(NET)/bluetooth/hid.cpp \
		$(NET)/bluetooth/hid_report_desc.cpp \
		$(KERNEL)/drivers/input/hid_keyboard.cpp \
		host_shim/bt_hci_stubs.cpp \
		$(BIN)/libduetos_hci_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -I $(HCI_RUST)/include $^ -o $@

# The curve and bigint math for harnesses that run a key exchange per input:
# instrumented it is 99 % of the time (one SAE commit took 0.4 s). fuzz_ec and
# fuzz_x509 cover these two files with every sanitizer.
EC_FAST := $(BIN)/ec_fast.o $(BIN)/bigint_fast.o
$(BIN)/ec_fast.o: $(NET)/ec.cpp | $(BIN)
$(BIN)/bigint_fast.o: $(CRYPTO)/bigint.cpp | $(BIN)
$(BIN)/x25519_fast.o: $(CRYPTO)/x25519.cpp | $(BIN)
$(BIN)/p256_fast.o: $(CRYPTO)/p256.cpp | $(BIN)
$(EC_FAST) $(BIN)/x25519_fast.o $(BIN)/p256_fast.o:
	$(CXX) -std=c++23 -g -O2 -DDUETOS_HOST_TEST -I host_shim -I $(KERNEL) -c $< -o $@

# --- Bluetooth host protocols above HCI --------------------------
#
# L2CAP (basic, LE credit, ERTM), SDP, RFCOMM, GATT, SMP, A2DP, the LE
# manager, SSP and the HID report descriptor: every one parses radio
# bytes, most of them before the peer is authenticated.
$(BIN)/fuzz_bt_host: fuzz_bt_host.cpp \
		$(addprefix $(NET)/bluetooth/,l2cap.cpp sdp.cpp rfcomm.cpp gatt.cpp \
			smp.cpp smp_crypto.cpp a2dp.cpp ssp.cpp le_conn.cpp hid.cpp \
			hid_report_desc.cpp) \
		$(KERNEL)/drivers/input/hid_keyboard.cpp \
		$(EC_FAST) $(CRYPTO)/aes.cpp \
		host_shim/bt_hci_stubs.cpp host_shim/probe_fire_stub.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- 802.11 station: management frames, EAPOL, protected data -----
#
# Drives the shipped wdev/MLME/4-way/SAE state machines, so a frame is
# parsed in the state in which the kernel would receive it. The element
# walk itself is the duetos_wifi80211 Rust crate; cargo-fuzz covers it on
# its own (fuzz-rust-wifi80211.sh), here it runs behind its C++ callers.
WIFI80211_RUST := $(NET)/wifi80211_rust

$(BIN)/libduetos_wifi80211.rlib: $(WIFI80211_RUST)/src/lib.rs | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name duetos_wifi80211 -O $< -o $@

$(BIN)/libduetos_wifi80211_fuzz.a: host_shim/wifi80211_fuzz_shim.rs \
		$(BIN)/libduetos_wifi80211.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		--extern duetos_wifi80211=$(BIN)/libduetos_wifi80211.rlib $< -o $@

$(BIN)/fuzz_wlan: fuzz_wlan.cpp \
		$(addprefix $(WIRELESS)/,beacon.cpp wdev.cpp mlme.cpp eapol.cpp \
			fourway.cpp wpa3_sae.cpp ccmp.cpp gcmp.cpp wnetif.cpp) \
		$(EC_FAST) \
		$(addprefix $(CRYPTO)/,aes.cpp aes_ccm.cpp aes_cmac.cpp aes_gcm.cpp \
			aes_keywrap.cpp hkdf.cpp hmac.cpp prf.cpp sha1.cpp \
			sha256.cpp sha512.cpp) \
		host_shim/rust_eh_stub.cpp $(BIN)/libduetos_wifi80211_fuzz.a | $(BIN)
	$(CXX) $(CXXFLAGS) -DDUETOS_FIX_JOURNAL_OFF=1 $^ -o $@

# --- ONC-RPC v2 / XDR + NFSv3 + MOUNT v3 + Portmapper v2 + TCP RM ---
$(BIN)/fuzz_nfs: fuzz_nfs.cpp $(NET)/nfs.cpp $(NET)/nfs_transport.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- HID Precision Touchpad Descriptor/Report + Gesture Translator ---
$(BIN)/fuzz_touchpad: fuzz_touchpad.cpp $(KERNEL)/drivers/input/touchpad.cpp \
		$(KERNEL)/drivers/input/touchpad_hid.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- IPP / Print Spooler / UVC / USB Printer parsers ----------------
$(BIN)/fuzz_ipp: fuzz_ipp.cpp $(NET)/ipp.cpp $(NET)/print_spooler.cpp \
		$(KERNEL)/drivers/usb/uvc.cpp \
		$(KERNEL)/drivers/usb/usb_printer.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- RDP X.224 / MCS / Fast-Path Input Server + Codec ---------------
$(BIN)/fuzz_rdp: fuzz_rdp.cpp $(NET)/rdp_proto.cpp $(NET)/rdp_server.cpp \
		$(KERNEL)/security/session_switch.cpp $(FS)/pkg_index.cpp \
		$(CRYPTO)/hmac.cpp $(CRYPTO)/sha256.cpp $(CRYPTO)/sha1.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- Signed ELF64 .kpatch Bundle + LivePatch + KCFI -----------------
$(BIN)/fuzz_kpatch: fuzz_kpatch.cpp $(KERNEL)/core/livepatch_elf.cpp \
		$(KERNEL)/core/livepatch.cpp $(KERNEL)/security/kcfi.cpp \
		$(CRYPTO)/ed25519.cpp $(CRYPTO)/sha256.cpp $(CRYPTO)/sha512.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- /dev/kvm-Style VMM + VMX/SVM + EPT/NPT -------------------------
$(BIN)/fuzz_vmm: fuzz_vmm.cpp $(KERNEL)/virt/vmm_device.cpp \
		$(KERNEL)/virt/vmx_svm.cpp $(KERNEL)/virt/ept_npt.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# --- SDHCI v3/v4 ADMA2 / CSD / Block Adapter ------------------------
$(BIN)/fuzz_sdhci: fuzz_sdhci.cpp $(KERNEL)/drivers/storage/sdhci.cpp \
		$(KERNEL)/drivers/storage/sdhci_blk.cpp | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) $^ -o $@

# --- USB4/Thunderbolt Connection Mgr + DROM + PCIe NHI ---------------
$(BIN)/fuzz_usb4: fuzz_usb4.cpp $(KERNEL)/drivers/usb/usb4.cpp \
		$(KERNEL)/drivers/usb/usb4_pci.cpp \
		$(KERNEL)/drivers/storage/sdhci.cpp \
		$(KERNEL)/drivers/storage/sdhci_blk.cpp | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) $^ -o $@

# Kernel SPIR-V module parser + interpreter (VkCreateShaderModule input).
# Real kernel headers (no host_shim/); fuzz_spirv.cpp defines the few
# kernel symbols the two TUs reach. Seeds: seeds/gen_spirv_seeds.py.
SPIRV_SRC := $(KERNEL)/subsystems/graphics
$(BIN)/fuzz_spirv: fuzz_spirv.cpp $(SPIRV_SRC)/graphics_vk_spirv_parse.cpp \
		$(SPIRV_SRC)/graphics_vk_spirv_exec.cpp $(UTIL)/soft_float.cpp | $(BIN)
	$(CXX) $(CXXFLAGS_NO_SHIM) $^ -o $@

# L14 harnesses (shared helpers: host_shim/fuzz_input.h, seeds/_seeds.py).
$(BIN)/fuzz_uefi_elf: fuzz_uefi_elf.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_mdns: fuzz_mdns.cpp $(NET)/mdns.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_http: fuzz_http.cpp $(NET)/http.cpp $(NET)/http_pool.cpp $(NET)/http_content.cpp \
		$(UTIL)/deflate.cpp $(UTIL)/adler32.cpp $(UTIL)/crc32.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_quic: fuzz_quic.cpp $(NET)/quic.cpp $(CRYPTO_SRCS) \
		$(CRYPTO)/sha1.cpp $(CRYPTO)/sha384.cpp host_shim/probe_fire_stub.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BIN)/fuzz_smb2: fuzz_smb2.cpp $(NET)/smb2.cpp $(NET)/smb2_auth.cpp \
		$(NET)/smb2_sign.cpp $(CRYPTO_SRCS) $(CRYPTO)/sha1.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) $^ -o $@

# DRSH desktop-channel wire decoders (header-only, remote-peer input).
$(BIN)/fuzz_drsh_wire: fuzz_drsh_wire.cpp $(NET)/drsh/drsh_desktop_wire.h | $(BIN)
	$(CXX) $(CXXFLAGS) $< -o $@

# Browser image decoders (web/png, web/jpeg, favicon ICO/BMP): the bytes come
# from any page the browser opens. Separate code from util/png and util/jpeg.
$(BIN)/fuzz_webimg: fuzz_webimg.cpp $(KERNEL)/web/png.cpp $(KERNEL)/web/jpeg.cpp \
		$(KERNEL)/apps/browser/favicon.cpp $(UTIL)/deflate.cpp $(UTIL)/crc32.cpp \
		host_shim/fuzz_fixup.h | $(BIN)
	$(CXX) $(CXXFLAGS) $(filter-out %.h,$^) -o $@

# Boot-time firmware tables: ACPI DMAR + IVRS, SMBIOS, Multiboot2 boot info.
# Each crate is an rlib; one staticlib carries all four (one panic handler).
$(BIN)/libduetos_dmar.rlib: $(KERNEL)/drivers/iommu/dmar_rust/src/lib.rs
$(BIN)/libduetos_ivrs.rlib: $(KERNEL)/drivers/iommu/ivrs_rust/src/lib.rs
$(BIN)/libduetos_smbios.rlib: $(KERNEL)/arch/x86_64/smbios_rust/src/lib.rs
$(BIN)/libduetos_multiboot2.rlib: $(KERNEL)/mm/multiboot2_rust/src/lib.rs
FWTABLE_RLIBS := $(foreach c,dmar ivrs smbios multiboot2,$(BIN)/libduetos_$(c).rlib)
$(FWTABLE_RLIBS): $(BIN)/lib%.rlib: | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type rlib \
		--crate-name $* -O $< -o $@

$(BIN)/libduetos_fwtables_fuzz.a: host_shim/fwtables_fuzz_shim.rs $(FWTABLE_RLIBS) | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		$(foreach c,dmar ivrs smbios multiboot2,--extern duetos_$(c)=$(BIN)/libduetos_$(c).rlib) $< -o $@

$(BIN)/fuzz_fwtables: fuzz_fwtables.cpp $(BIN)/libduetos_fwtables_fuzz.a host_shim/fuzz_fixup.h | $(BIN)
	$(CXX) $(CXXFLAGS) $(filter-out %.h,$^) -o $@

# DuetFS, the native filesystem. The only crate here with crates.io
# dependencies, so cargo builds it, with the versions of the repository's
# Cargo.lock. cargo runs from / because the build-std setting in the
# repository's .cargo/config.toml applies to every directory below it and
# cannot be switched off from the command line. -Z sanitizer needs the pinned
# nightly, which rustup no longer finds from there, hence RUSTUP_TOOLCHAIN.
DUETFS := $(FS)/duetfs
DUETFS_TARGET := $(abspath $(BIN))/duetfs-target
RUST_HOST := x86_64-unknown-linux-gnu
DUETFS_DEPS := $(DUETFS_TARGET)/$(RUST_HOST)/release

$(DUETFS_DEPS)/libduetfs.rlib: $(wildcard $(DUETFS)/src/*.rs) $(DUETFS)/Cargo.toml ../../Cargo.lock | $(BIN)
	channel=$$(sed -n 's/^channel *= *"\(.*\)"/\1/p' ../../rust-toolchain.toml) && cd / && \
		RUSTUP_TOOLCHAIN=$$channel CARGO_TARGET_DIR=$(DUETFS_TARGET) \
		RUSTFLAGS="$(RUST_FUZZ_FLAGS) -C debug-assertions=on -Z sanitizer=address" \
		CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_OPT_LEVEL=2 \
		cargo build --locked --release --lib --target $(RUST_HOST) --manifest-path $(DUETFS)/Cargo.toml
	touch $@

$(BIN)/libduetfs_fuzz.a: host_shim/duetfs_fuzz_shim.rs $(DUETFS_DEPS)/libduetfs.rlib | $(BIN)
	$(RUSTC) --edition $(RUST_EDITION) -C panic=abort --crate-type staticlib \
		-L dependency=$(DUETFS_DEPS)/deps --extern duetfs=$(DUETFS_DEPS)/libduetfs.rlib $< -o $@

$(BIN)/fuzz_duetfs: fuzz_duetfs.cpp $(BIN)/libduetfs_fuzz.a host_shim/fuzz_fixup.h host_shim/fuzz_input.h | $(BIN)
	$(CXX) $(CXXFLAGS) $(filter-out %.h,$^) -o $@

# Each run-* keeps a persistent corpus and stops after 60 s.
# run-pe seeds the corpus first (see seeds/gen_pe_seeds.py) so the
# fuzzer starts past the DOS/COFF prefix gate.
run-pe: $(BIN)/fuzz_pe
	@mkdir -p corpus/pe
	@python3 seeds/gen_pe_seeds.py corpus/pe
	$(BIN)/fuzz_pe -max_len=131072 -max_total_time=60 -print_final_stats=1 corpus/pe

run-elf: $(BIN)/fuzz_elf
	@mkdir -p corpus/elf
	@python3 seeds/gen_elf_seeds.py corpus/elf
	$(BIN)/fuzz_elf -max_total_time=60 -print_final_stats=1 corpus/elf

run-gpt: $(BIN)/fuzz_gpt
	@mkdir -p corpus/gpt
	@python3 seeds/gen_gpt_seeds.py corpus/gpt
	$(BIN)/fuzz_gpt -max_len=262144 -max_total_time=60 -print_final_stats=1 corpus/gpt

run-fat32: $(BIN)/fuzz_fat32
	@mkdir -p corpus/fat32
	@python3 seeds/gen_fat32_seeds.py corpus/fat32
	$(BIN)/fuzz_fat32 -max_len=262144 -max_total_time=60 -print_final_stats=1 corpus/fat32

run-exfat: $(BIN)/fuzz_exfat
	@mkdir -p corpus/exfat
	@python3 seeds/gen_exfat_seeds.py corpus/exfat
	$(BIN)/fuzz_exfat -max_len=262144 -max_total_time=60 -print_final_stats=1 corpus/exfat

run-ntfs: $(BIN)/fuzz_ntfs
	@mkdir -p corpus/ntfs
	@python3 seeds/gen_ntfs_seeds.py corpus/ntfs
	$(BIN)/fuzz_ntfs -max_len=262144 -max_total_time=60 -print_final_stats=1 corpus/ntfs

run-ext4: $(BIN)/fuzz_ext4
	@mkdir -p corpus/ext4
	@python3 seeds/gen_ext4_seeds.py corpus/ext4
	$(BIN)/fuzz_ext4 -max_len=1048576 -max_total_time=60 -print_final_stats=1 corpus/ext4

run-net: $(BIN)/fuzz_net
	@mkdir -p corpus/net
	@python3 seeds/gen_net_seeds.py corpus/net
	$(BIN)/fuzz_net -max_len=2048 -max_total_time=60 -print_final_stats=1 corpus/net

# Generic runner for the harnesses without a bespoke run-* above.
# Auto-seeds from seeds/gen_<name>_seeds.py when one exists (same
# rule fuzz-all.sh applies) so `make run-png` etc. starts past the
# format gate exactly like the explicit fs/exec targets do.
run-%: $(BIN)/fuzz_%
	@mkdir -p corpus/$*
	@[ -f seeds/gen_$*_seeds.py ] && python3 seeds/gen_$*_seeds.py corpus/$* || true
	$< -max_total_time=60 -print_final_stats=1 corpus/$*

# Throw everything at the OS at once: build every harness and run
# them all in parallel, aggregating crashes into one exit code.
# FUZZ_SECONDS / FUZZ_JOBS env vars tune the budget (see the
# script header). Non-zero exit iff any harness crashed — usable
# as a CI gate unmodified.
.PHONY: fuzz-all
fuzz-all:
	../../tools/test/fuzz-all.sh

clean:
	rm -rf $(BIN)
