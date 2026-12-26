# DuetOS kernel.
#
# Produces a single bare-metal x86_64 ELF that a Multiboot2-compliant loader
# (GRUB, Limine, or QEMU's built-in `-kernel` with a Multiboot2-aware fork)
# can load at physical 1 MiB and hand control to `_start` in boot.S.
#
# The embedded symbol table (used by the panic dump path to resolve RIPs to
# function/file/line) needs a two-stage build:
#
#   1. Link `duetos-kernel-stage1.elf` with a stub symbol table. Every
#      function / data symbol in this image already sits at its final VA
#      because the generated TU is pinned to the end of the kernel source
#      list — rodata growth in stage 2 happens strictly AFTER every other
#      symbol.
#
#   2. Run `tools/build/gen-symbols.sh` against stage 1 to produce
#      `symbols_generated.cpp`, a sorted `{addr, size, line, name, file}`
#      table, and relink the final `duetos-kernel.elf` with it in place
#      of the stub.
#
# The final image is what the ISO target packages. Stage 1 is a throwaway.

# ----------------------------------------------------------------------------
# Kernel source discovery — globbed dynamically.
#
# Every .cpp / .c / .S under kernel/ is part of the kernel image with two
# exceptions, both removed below:
#
#   - util/symbols_stub.cpp — stage-1 only. Stage 2 swaps in the generated
#     symbols table TU in this slot.
#   - tests/  — once present, hosted unit tests live here and are NOT linked
#     into the bare-metal kernel.
#
# CONFIGURE_DEPENDS reruns the glob when a file appears or disappears, so
# adding a new source file just needs the file itself; no CMakeLists edit.
# ----------------------------------------------------------------------------
# Build-info header. The _duetos_git_* vars are
# computed (and sanitised to valid C string literals) by the top-level
# CMakeLists.txt before add_subdirectory(kernel), so they are in scope
# here. configure_file writes them into a FILE on the kernel include
# path — they never reach the compiler command line / a shell, so a
# commit subject with shell metacharacters (`;` etc.) can't break the
# build. Only util/build_info.cpp includes the result.
configure_file(
    "${CMAKE_SOURCE_DIR}/cmake/duetos_build_info.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/duetos_build_info.h"
    @ONLY)

# Release trust anchors for `update apply` (fs/updater.cpp) and signed package
# indexes (fs/pkg_vfs_store.cpp), consumed by security/release_keys.cpp.
# Owner-provisioned PUBLIC keys only (private seeds come from
# tools/release/gen-signing-key.sh and never enter the repo); empty = no
# release key, every signed artefact fails closed. Lab builds
# (DUETOS_LAB_BUILD=ON) additionally trust the clearly marked DEV key.
set(DUETOS_RELEASE_KEYS_FILE "" CACHE FILEPATH
    "Release keys: '<update|package> <16-hex key id> <64-hex Ed25519 pubkey>' per line (empty = none)")
set(DUETOS_RELEASE_KEYS_OUT "${CMAKE_CURRENT_BINARY_DIR}/release_keys_generated.inc")
set(DUETOS_DEV_KEYS_FILE "${CMAKE_SOURCE_DIR}/tools/release/dev-release-keys.txt")
include("${CMAKE_SOURCE_DIR}/cmake/gen-release-keys.cmake")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${DUETOS_DEV_KEYS_FILE}")
if(DUETOS_RELEASE_KEYS_FILE)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${DUETOS_RELEASE_KEYS_FILE}")
endif()

# ----------------------------------------------------------------------------
file(GLOB_RECURSE DUETOS_KERNEL_SHARED_SOURCES
    CONFIGURE_DEPENDS
    RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
    "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/*.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/*.S"
)

# Stage 1 owns this file exclusively; stage 2 substitutes the generated TU.
list(REMOVE_ITEM DUETOS_KERNEL_SHARED_SOURCES util/symbols_stub.cpp)

# Future-proofing: keep tests/ out of the kernel image if/when it appears.
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^tests/")

# Rust crates are handled by the kernel/rust aggregate CMake target below.
# Filter out anything that may have leaked into the C++ glob from crate build dirs
# (CMake's binary dir can sit under a crate on some setups).
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^fs/duetfs/(target|cargo-target|duetfs-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/usb/class_rust/(target|cargo-target|usbclass-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/usb/hid_rust/(target|cargo-target|usbhid-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/usb/msc_scsi_rust/(target|cargo-target|msc-scsi-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^net/parsers_rust/(target|cargo-target|net-parsers-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^util/img_meta_rust/(target|cargo-target|img-meta-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^loader/exec_meta_rust/(target|cargo-target|exec-meta-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^fs/ntfs_rust/(target|cargo-target|ntfs-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^fs/exfat_rust/(target|cargo-target|exfat-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^fs/ext4_rust/(target|cargo-target|ext4-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^acpi/acpi_rust/(target|cargo-target|acpi-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^arch/x86_64/smbios_rust/(target|cargo-target|smbios-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/pci/caps_rust/(target|cargo-target|pci-caps-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^mm/multiboot2_rust/(target|cargo-target|multiboot2-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^net/wifi80211_rust/(target|cargo-target|wifi80211-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^net/hci_rust/(target|cargo-target|hci-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^net/tls_rust/(target|cargo-target|tls-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^util/vt_parser_rust/(target|cargo-target|vt-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/gpu/nvidia_gsp_fw_rust/(target|cargo-target|nvidia-gsp-fw-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/gpu/amd_gfx_fw_rust/(target|cargo-target|amd-gfx-fw-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/net/bcm43xx_fw_rust/(target|cargo-target|bcm-fw-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/net/rtl88xx_fw_rust/(target|cargo-target|rtl-fw-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/net/iwlwifi_fw_rust/(target|cargo-target|iwl-fw-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/iommu/dmar_rust/(target|cargo-target|dmar-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^drivers/iommu/ivrs_rust/(target|cargo-target|ivrs-cargo-target)/")
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^rust/(target|cargo-target|duetos-kernel-rust-cargo-target)/")
# AArch64 assembly (kernel/arch/aarch64/*.S and hw/*.S) is built and
# linked only by the aarch64 kernel target (kernel/arch/aarch64/
# CMakeLists.txt, aarch64-* presets). Exclude it from the x86_64 image;
# the duetos-aarch64-asm-verify rule at the end of this file still
# assembles the top-level files so an x86_64-only build catches aarch64
# asm syntax rot.
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^arch/aarch64/.*\\.S$")
# AArch64 hardware layer (kernel/arch/aarch64/hw/): inline-asm / MMIO TUs
# that only the aarch64 kernel target (kernel/arch/aarch64/CMakeLists.txt)
# builds. The portable-contract TUs one level up (gicv3.cpp, mmu_arm64.cpp,
# ...) stay in this glob as before.
list(FILTER DUETOS_KERNEL_SHARED_SOURCES EXCLUDE REGEX "^arch/aarch64/hw/")

# security/stack_canary.cpp provides __stack_chk_fail and the
# RandomizeStackCanary helper. The latter updates the cookie at
# runtime; if ANY function in this file gets compiled with stack
# protection, the prologue/epilogue would sample __stack_chk_guard
# before/after the update and mismatch. The source uses
# __attribute__((no_stack_protector)) on the two functions that
# care; -fno-stack-protector on the whole TU is belt + braces.
set_source_files_properties(
    security/stack_canary.cpp
    PROPERTIES COMPILE_OPTIONS "-fno-stack-protector"
)

# Optimize pure RFC 9106 Argon2id/Blake2b and PBKDF2-HMAC-SHA256 compute TUs in
# Debug kernel builds (matching tests/host/CMakeLists.txt). Keeps KASAN, UBSan,
# -fstack-protector-all, KASSERT, and real OD #7 64 MiB / 16 MiB KDF costs active
# while cutting single-vCPU TCG boot-selftest time back inside CI smoke budgets.
# acpi/aml_eval.cpp: at -O0 one operand level takes a 12.5 KiB frame (0.8 KiB
# optimised), so firmware methods a few calls deep would not fit the stack.
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set_property(SOURCE
        security/argon2id.cpp
        security/blake2b.cpp
        crypto/pbkdf2.cpp
        crypto/hmac.cpp
        crypto/sha256.cpp
        util/soft_double.cpp
        util/soft_double_text.cpp
        acpi/aml_eval.cpp
        APPEND PROPERTY COMPILE_OPTIONS -O2
    )
    # Web pages recurse through these on a 128 KiB kernel stack. At -O0 the
    # interpreter loop, the builtin dispatcher and the flex layout take 22, 16
    # and 13 KiB of stack each, more than the headroom the stack checks leave
    # (kJsStackGuardMargin, kWebStackGuardMargin).
    # tools/debug/native-recursion-report.py measures it.
    set_property(SOURCE
        web/css.cpp
        web/css_apply.cpp
        web/css_parse.cpp
        web/css_ua.cpp
        web/css_values.cpp
        web/js/builtins.cpp
        web/js/collections.cpp
        web/js/convert.cpp
        web/js/coroutine.cpp
        web/js/date_text.cpp
        web/js/engine.cpp
        web/js/interp.cpp
        web/js/lexer.cpp
        web/js/number.cpp
        web/js/object.cpp
        web/js/parser.cpp
        web/js/promise.cpp
        web/js/regexp.cpp
        web/js/regexp_exec.cpp
        web/js/value.cpp
        web/layout.cpp
        web/layout_flex.cpp
        web/layout_inline.cpp
        APPEND PROPERTY COMPILE_OPTIONS -O2
    )
endif()

# The browser fetch call chain (DoFetch -> FetchUrl -> HttpCachedPooledRequest ->
# HttpPooledRequest -> HttpRequest -> DoOne) runs on a 128 KiB worker stack
# (mm/kstack.h) and HttpResult is 37 KiB, so one by-value temporary per level
# overflows it in Debug. Refuse any frame over 16 KiB in these files.
set_property(SOURCE
    apps/browser.cpp
    net/http.cpp
    net/http_pool.cpp
    net/tls_revocation_net.cpp
    APPEND PROPERTY COMPILE_OPTIONS -Wframe-larger-than=16384
)

# ----------------------------------------------------------------------------
# Embedded-blob plumbing.
#
# The kernel image bakes in a handful of generated headers built from
# userland sources (PE fixtures + DLL stubs). Every entry shares the
# same shape: run a build script, write a generated header into the
# build dir, register the header as a kernel source so both stages
# pick it up.
#
# tools/build/embed-blob.py is the underlying byte-array emitter the
# build scripts call into. The duetos_embed_blob() helper wraps the
# add_custom_command + list-append pattern.
# ----------------------------------------------------------------------------
set(DUETOS_EMBED_BLOB_SCRIPT "${CMAKE_SOURCE_DIR}/tools/build/embed-blob.py")

# Optional firmware staging tree. The installer (or a developer doing a
# hardware bring-up image) can point this at a directory whose contents
# should appear under /lib/firmware in the trusted ramfs. This keeps
# redistributable/vendor firmware out of git while still letting the
# Wi-Fi drivers use the normal VFS firmware-loader path on first boot.
set(DUETOS_FIRMWARE_STAGING_DIR "" CACHE PATH
    "Directory to embed under /lib/firmware for installer-staged Wi-Fi/GPU firmware")
set(DUETOS_FIRMWARE_RAMFS_SCRIPT "${CMAKE_SOURCE_DIR}/tools/build/gen-firmware-ramfs.py")
set(DUETOS_FIRMWARE_RAMFS_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_firmware_ramfs.h")
set(_duetos_firmware_deps "")
if(DUETOS_FIRMWARE_STAGING_DIR)
    if(NOT IS_DIRECTORY "${DUETOS_FIRMWARE_STAGING_DIR}")
        message(FATAL_ERROR
            "DUETOS_FIRMWARE_STAGING_DIR is set but is not a directory: ${DUETOS_FIRMWARE_STAGING_DIR}")
    endif()
    file(GLOB_RECURSE _duetos_firmware_deps CONFIGURE_DEPENDS
        "${DUETOS_FIRMWARE_STAGING_DIR}/*")
    message(STATUS "Installer firmware staging : ${DUETOS_FIRMWARE_STAGING_DIR}")
else()
    message(STATUS "Installer firmware staging : <empty>")
endif()
add_custom_command(
    OUTPUT "${DUETOS_FIRMWARE_RAMFS_HEADER}"
    COMMAND python3 "${DUETOS_FIRMWARE_RAMFS_SCRIPT}"
            "${DUETOS_FIRMWARE_STAGING_DIR}" "${DUETOS_FIRMWARE_RAMFS_HEADER}"
    DEPENDS "${DUETOS_FIRMWARE_RAMFS_SCRIPT}" ${_duetos_firmware_deps}
    COMMENT "Generating installer-staged /lib/firmware ramfs tree"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_FIRMWARE_RAMFS_HEADER}")

# Helper: register a generated header that the kernel image embeds.
#
#   duetos_embed_blob(header
#       SCRIPT  <path>            # build script invoked as: <script> SRCROOT <header>
#       SRC     <path>            # primary source the script reads
#       COMMENT <text>            # CMake progress message
#       [DEFS_DIR <path>]         # if set, glob *.def in this dir as deps
#       [EXTRA_DEPS dep1 ...])    # additional deps appended verbatim
#
# The output header lives at ${CMAKE_CURRENT_BINARY_DIR}/<header>.
#
# No DLL rule writes a depfile. Any header under userland/libs therefore
# rebuilds every DLL: a rule that names its headers one by one goes stale with
# the next #include, and the kernel then embeds the old DLL without a word
# (tools/test/test-dll-header-deps-contract.py).
file(GLOB DUETOS_DLL_HEADERS CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/userland/libs/*.h"
    "${CMAKE_SOURCE_DIR}/userland/libs/*/*.h")
function(duetos_embed_blob header_name)
    cmake_parse_arguments(EB
        ""                              # no boolean opts
        "SCRIPT;SRC;COMMENT;DEFS_DIR"   # single-value
        "EXTRA_DEPS"                    # multi-value
        ${ARGN})

    set(_header "${CMAKE_CURRENT_BINARY_DIR}/${header_name}")
    set(_defs "")
    if(EB_DEFS_DIR)
        file(GLOB _defs CONFIGURE_DEPENDS "${EB_DEFS_DIR}/*.def")
    endif()
    set(_dll_headers "")
    if(EB_SRC MATCHES "/userland/libs/")
        set(_dll_headers ${DUETOS_DLL_HEADERS})
    endif()

    add_custom_command(
        OUTPUT  "${_header}"
        COMMAND "${EB_SCRIPT}" "${CMAKE_SOURCE_DIR}" "${_header}"
        DEPENDS "${EB_SRC}" "${EB_SCRIPT}" "${DUETOS_EMBED_BLOB_SCRIPT}"
                ${_defs} ${_dll_headers} ${EB_EXTRA_DEPS}
        COMMENT "${EB_COMMENT}"
        VERBATIM
    )

    set(DUETOS_KERNEL_SHARED_SOURCES
        ${DUETOS_KERNEL_SHARED_SOURCES} "${_header}"
        PARENT_SCOPE)
endfunction()

# ----------------------------------------------------------------------------
# PE fixtures embedded into ramfs as /bin/*.exe.
# ----------------------------------------------------------------------------
duetos_embed_blob(generated_hello_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-hello-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/hello_pe/hello.c"
    COMMENT "Compiling + embedding /bin/hello.exe (freestanding PE)")

# /bin/usershell.elf — real userland shell binary built from
# userland/shell/shell.c against userland/libc/. Replaces the
# previous hand-coded 181-byte ELF stub. The build script
# compiles crt0.S + syscall.c + shell.c, links static via lld,
# and embeds the resulting bytes for ramfs.
duetos_embed_blob(generated_usershell_elf.h
    SCRIPT      "${CMAKE_SOURCE_DIR}/tools/build/build-usershell-elf.sh"
    SRC         "${CMAKE_SOURCE_DIR}/userland/shell/shell.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libc/src/crt0.S"
        "${CMAKE_SOURCE_DIR}/userland/libc/src/syscall.c"
        "${CMAKE_SOURCE_DIR}/userland/libc/src/string.S"
        "${CMAKE_SOURCE_DIR}/userland/libc/src/setjmp.S"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/syscall.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/socket.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/pty.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/string.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/setjmp.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/include/unistd.h"
        "${CMAKE_SOURCE_DIR}/userland/libc/usershell.lds"
    COMMENT     "Compiling + embedding /bin/usershell.elf (real userland shell)")

# Helper: register a portable native ELF app from
# `userland/native-apps/<name>/<name>.c`. Compiles via
# tools/build/build-native-app.sh, links against the userland
# libc, embeds the bytes via embed-blob.py. Output header lives
# at ${CMAKE_CURRENT_BINARY_DIR}/generated_<name>_native.h and
# exposes `kBin<Name>NativeBytes` in `duetos::fs::generated`.
#
# Used for every new portable native app — see
# `wiki/tooling/Native-Apps.md` for the migration plan that
# moves the in-kernel apps under `kernel/apps/` out via the
# same helper.
set(DUETOS_NATIVE_APP_LIBC_DEPS
    "${CMAKE_SOURCE_DIR}/userland/libc/src/crt0.S"
    "${CMAKE_SOURCE_DIR}/userland/libc/src/syscall.c"
    "${CMAKE_SOURCE_DIR}/userland/libc/src/string.S"
    "${CMAKE_SOURCE_DIR}/userland/libc/src/setjmp.S"
    "${CMAKE_SOURCE_DIR}/userland/libc/src/stdio.c"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/syscall.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/socket.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/duet/pty.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/string.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/setjmp.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/stdio.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/include/unistd.h"
    "${CMAKE_SOURCE_DIR}/userland/libc/usershell.lds")

function(duetos_native_app app_name)
    set(_header "${CMAKE_CURRENT_BINARY_DIR}/generated_${app_name}_native.h")
    set(_script "${CMAKE_SOURCE_DIR}/tools/build/build-native-app.sh")
    set(_app_src "${CMAKE_SOURCE_DIR}/userland/native-apps/${app_name}/${app_name}.c")
    file(GLOB _app_hdrs CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/userland/native-apps/${app_name}/*.h")
    set(_extra_deps ${ARGN})
    add_custom_command(
        OUTPUT  "${_header}"
        COMMAND "${_script}" "${CMAKE_SOURCE_DIR}" "${_header}" "${app_name}"
        DEPENDS "${_app_src}" ${_app_hdrs} ${_extra_deps} "${_script}" "${DUETOS_EMBED_BLOB_SCRIPT}"
                ${DUETOS_NATIVE_APP_LIBC_DEPS}
        COMMENT "Building + embedding portable native app /bin/${app_name}"
        VERBATIM)
    set(DUETOS_KERNEL_SHARED_SOURCES
        ${DUETOS_KERNEL_SHARED_SOURCES} "${_header}"
        PARENT_SCOPE)
endfunction()

# Embed tools/pkg/tests/fixtures/package_basic.toml at /bin/duet-pkg-fixture.toml
# and generate its configure-time SHA-256 pin header in duet-pkg's build dir so
# duet-pkg's boot selftest exercises live file verify, tamper rejection, and
# atomic local install on every boot.
set(_duet_pkg_fixture_src "${CMAKE_SOURCE_DIR}/tools/pkg/tests/fixtures/package_basic.toml")
set(_duet_pkg_fixture_hdr "${CMAKE_CURRENT_BINARY_DIR}/generated_duet_pkg_fixture.h")
add_custom_command(
    OUTPUT  "${_duet_pkg_fixture_hdr}"
    COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" "${_duet_pkg_fixture_src}"
            "${_duet_pkg_fixture_hdr}" "kBinDuetPkgFixtureBytes"
            --namespace "duetos::fs::generated"
    DEPENDS "${_duet_pkg_fixture_src}" "${DUETOS_EMBED_BLOB_SCRIPT}"
    COMMENT "Embedding /bin/duet-pkg-fixture.toml (duet-pkg selftest fixture)"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_duet_pkg_fixture_hdr}")

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_duet_pkg_fixture_src}")
file(SHA256 "${_duet_pkg_fixture_src}" _duet_pkg_fixture_sha256)
set(_duet_pkg_pin_dir "${CMAKE_CURRENT_BINARY_DIR}/native-duet-pkg")
set(_duet_pkg_pin_hdr "${_duet_pkg_pin_dir}/duet_pkg_fixture_pin.h")
set(_duet_pkg_pin_content
    "/* AUTO-GENERATED by kernel/CMakeLists.txt — do not edit. */\n#ifndef DUET_PKG_FIXTURE_PIN_H\n#define DUET_PKG_FIXTURE_PIN_H\n#define DUETPKG_FIXTURE_PATH \"/bin/duet-pkg-fixture.toml\"\n#define DUETPKG_FIXTURE_PIN \"${_duet_pkg_fixture_sha256}\"\n#endif\n")
set(_duet_pkg_pin_need_write TRUE)
if(EXISTS "${_duet_pkg_pin_hdr}")
    file(READ "${_duet_pkg_pin_hdr}" _duet_pkg_pin_existing)
    if("${_duet_pkg_pin_existing}" STREQUAL "${_duet_pkg_pin_content}")
        set(_duet_pkg_pin_need_write FALSE)
    endif()
endif()
if(_duet_pkg_pin_need_write)
    file(MAKE_DIRECTORY "${_duet_pkg_pin_dir}")
    file(WRITE "${_duet_pkg_pin_hdr}" "${_duet_pkg_pin_content}")
endif()

duetos_native_app(hello_native)
duetos_native_app(nat_calc)
duetos_native_app(nat_sysinfo)
duetos_native_app(duet-pkg "${_duet_pkg_pin_hdr}")
duetos_native_app(netd)
duetos_native_app(netd_probe)
duetos_native_app(pty_probe)
duetos_native_app(duet-term)
duetos_native_app(lat_bench)
duetos_embed_blob(generated_lat_bench_linux_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/userland/apps/lat_bench_linux/build.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/lat_bench_linux/lat_bench_linux.c"
    EXTRA_DEPS "${CMAKE_SOURCE_DIR}/userland/native-apps/lat_bench/lat_bench.h"
    COMMENT "Compiling + embedding lat_bench_linux (ring-3 latency benchmark, Linux ABI)")

# Build-tree-only service package artifacts.  These binaries are not added to
# ramfs and this target does not publish or activate a service.  It gives the
# manifest/package generator exact reproducible ELF extents and separately
# authenticated kernel-image policy to bind into an immutable package
# definition.  serviced, execd, and displayd link their completed policy
# engines but remain dormant: SYS_SERVICE_ENDPOINT_OP (243) exists, while
# the kernel surfaces they require (DisplayMaster lease + surface/input
# KObjects, typed SourceImage/LoadPlan KObjects, and authenticated
# LifecycleBroker snapshot/event ingress) do not yet exist.  The remaining
# staged artifacts keep their existing fail-closed behavior; netd reuses
# the existing resident daemon source unchanged.
set(DUETOS_SERVICE_ARTIFACT_ROOT "${CMAKE_CURRENT_BINARY_DIR}/service-package/artifacts")
set(DUETOS_SERVICE_ARTIFACTS "")
set(DUETOS_SERVICE_ARTIFACT_MAP_ARGS "")

function(duetos_service_artifact app_name)
    cmake_parse_arguments(SERVICE_ARTIFACT
        ""
        ""
        "SOURCES;HEADERS"
        ${ARGN})
    set(_script "${CMAKE_SOURCE_DIR}/tools/build/build-native-app.sh")
    set(_app_dir "${CMAKE_SOURCE_DIR}/userland/native-apps/${app_name}")
    set(_app_src "${_app_dir}/${app_name}.c")
    set(_extra_sources "")
    set(_extra_headers "")
    foreach(_source IN LISTS SERVICE_ARTIFACT_SOURCES)
        list(APPEND _extra_sources "${_app_dir}/${_source}")
    endforeach()
    foreach(_header IN LISTS SERVICE_ARTIFACT_HEADERS)
        list(APPEND _extra_headers "${_app_dir}/${_header}")
    endforeach()
    set(_header "${DUETOS_SERVICE_ARTIFACT_ROOT}/generated_${app_name}.h")
    set(_artifact "${DUETOS_SERVICE_ARTIFACT_ROOT}/native-${app_name}/${app_name}.elf")
    add_custom_command(
        OUTPUT "${_header}" "${_artifact}"
        COMMAND "${_script}" "${CMAKE_SOURCE_DIR}" "${_header}" "${app_name}"
                ${_extra_sources}
        DEPENDS "${_app_src}" "${_script}" "${DUETOS_EMBED_BLOB_SCRIPT}"
                ${_extra_sources} ${_extra_headers}
                ${DUETOS_NATIVE_APP_LIBC_DEPS}
        COMMENT "Building deterministic service artifact /system/${app_name}"
        VERBATIM)
    list(APPEND DUETOS_SERVICE_ARTIFACTS "${_artifact}")
    list(APPEND DUETOS_SERVICE_ARTIFACT_MAP_ARGS
        "--artifact-map" "${app_name}=native-${app_name}/${app_name}.elf")
    set(DUETOS_SERVICE_ARTIFACTS "${DUETOS_SERVICE_ARTIFACTS}" PARENT_SCOPE)
    set(DUETOS_SERVICE_ARTIFACT_MAP_ARGS
        "${DUETOS_SERVICE_ARTIFACT_MAP_ARGS}" PARENT_SCOPE)
endfunction()

duetos_service_artifact(serviced
    SOURCES
        supervisor.c
        supervisor_policy.c
        supervisor_reconcile.c
        supervisor_event.c
        supervisor_command.c
    HEADERS
        supervisor.h
        supervisor_internal.h)
duetos_service_artifact(execd
    SOURCES
        worker.c
        worker_request.c
    HEADERS
        worker.h
        worker_internal.h)
duetos_service_artifact(displayd
    SOURCES
        display_engine.c
        display_engine_validate.c
        display_engine_request.c
        display_engine_event.c
    HEADERS
        display_engine.h
        display_engine_internal.h)
duetos_service_artifact(registryd)
duetos_service_artifact(netd)

set(DUETOS_SERVICE_PACKAGE_ROOT "${CMAKE_CURRENT_BINARY_DIR}/service-package")
set(DUETOS_SERVICE_MANIFEST_HEADER
    "${DUETOS_SERVICE_PACKAGE_ROOT}/generated_boot_service_manifest_data.h")
set(DUETOS_SERVICE_MANIFEST_BINARY
    "${DUETOS_SERVICE_PACKAGE_ROOT}/boot_service_manifest.bin")
set(DUETOS_SERVICE_MANIFEST_NORMALIZED
    "${DUETOS_SERVICE_PACKAGE_ROOT}/boot_service_manifest.json")
set(DUETOS_SERVICE_PACKAGE_HEADER
    "${DUETOS_SERVICE_PACKAGE_ROOT}/generated_boot_service_package_data.h")
set(DUETOS_SERVICE_MANIFEST_GENERATOR
    "${CMAKE_SOURCE_DIR}/tools/build/gen-service-manifest.py")
set(DUETOS_SERVICE_MANIFEST_CONFIG "${CMAKE_SOURCE_DIR}/config/services.toml")
set(DUETOS_SERVICE_AUTHORITY_CONFIG "${CMAKE_SOURCE_DIR}/config/service-authority.toml")
set(DUETOS_SERVICE_PACKAGE_COMMAND
    python3 "${DUETOS_SERVICE_MANIFEST_GENERATOR}"
    --input "${DUETOS_SERVICE_MANIFEST_CONFIG}"
    --authority "${DUETOS_SERVICE_AUTHORITY_CONFIG}"
    --artifact-root "${DUETOS_SERVICE_ARTIFACT_ROOT}"
    ${DUETOS_SERVICE_ARTIFACT_MAP_ARGS}
    --bootstrap-plans
    --header "${DUETOS_SERVICE_MANIFEST_HEADER}"
    --binary "${DUETOS_SERVICE_MANIFEST_BINARY}"
    --normalized "${DUETOS_SERVICE_MANIFEST_NORMALIZED}"
    --package-header "${DUETOS_SERVICE_PACKAGE_HEADER}")

add_custom_command(
    OUTPUT
        "${DUETOS_SERVICE_MANIFEST_HEADER}"
        "${DUETOS_SERVICE_MANIFEST_BINARY}"
        "${DUETOS_SERVICE_MANIFEST_NORMALIZED}"
        "${DUETOS_SERVICE_PACKAGE_HEADER}"
    COMMAND ${DUETOS_SERVICE_PACKAGE_COMMAND}
    DEPENDS
        "${DUETOS_SERVICE_MANIFEST_GENERATOR}"
        "${DUETOS_SERVICE_MANIFEST_CONFIG}"
        "${DUETOS_SERVICE_AUTHORITY_CONFIG}"
        ${DUETOS_SERVICE_ARTIFACTS}
    COMMENT "Binding exact service ELF bytes to the embedded build authority"
    VERBATIM)

add_custom_target(duetos-service-package-data ALL
    DEPENDS
        "${DUETOS_SERVICE_MANIFEST_HEADER}"
        "${DUETOS_SERVICE_MANIFEST_BINARY}"
        "${DUETOS_SERVICE_MANIFEST_NORMALIZED}"
        "${DUETOS_SERVICE_PACKAGE_HEADER}")

add_custom_target(duetos-service-package-verify
    COMMAND ${DUETOS_SERVICE_PACKAGE_COMMAND} --check
    COMMENT "Verifying deterministic service manifest/package outputs"
    VERBATIM)
add_dependencies(duetos-service-package-verify duetos-service-package-data)

# Compile the generated typed binding independently of the kernel-target
# staging seam. All service-activation contracts (process publication,
# endpoint readiness) are integrated — the guards now assert readiness.
set(DUETOS_SERVICE_PACKAGE_COMPILE_CHECK
    "${CMAKE_CURRENT_BINARY_DIR}/service_package_compile_check.cpp")
file(GENERATE OUTPUT "${DUETOS_SERVICE_PACKAGE_COMPILE_CHECK}" CONTENT [=[
#include "generated_boot_service_package_data.h"

static_assert(duetos::core::generated::kBootServicePackageActivationReady);
static_assert(duetos::core::generated::kBootServicePackageAuthorityBound);
static_assert(duetos::core::generated::kBootServicePackageBootstrapPlansBound);
static_assert(duetos::core::generated::kBootServicePackageProcessPublicationBound);
static_assert(duetos::core::generated::kBootServicePackageEndpointReadinessBound);
]=])
set_source_files_properties("${DUETOS_SERVICE_PACKAGE_COMPILE_CHECK}"
    PROPERTIES GENERATED TRUE)
add_library(duetos-service-package-data-compile-check OBJECT EXCLUDE_FROM_ALL
    "${DUETOS_SERVICE_PACKAGE_COMPILE_CHECK}")
target_include_directories(duetos-service-package-data-compile-check PRIVATE
    "${DUETOS_SERVICE_PACKAGE_ROOT}"
    "${CMAKE_SOURCE_DIR}/kernel")
add_dependencies(duetos-service-package-data-compile-check duetos-service-package-data)
add_dependencies(duetos-service-package-verify duetos-service-package-data-compile-check)

duetos_embed_blob(generated_hello_winapi.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-hello-winapi.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/hello_winapi/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/hello_winapi"
    COMMENT  "Compiling + embedding /bin/hello_winapi.exe (Win32 import path)")

duetos_embed_blob(generated_thunk_alias_smoke.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-thunk-alias-smoke.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/thunk_alias_smoke/thunk_alias_smoke.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/thunk_alias_smoke"
    COMMENT  "Compiling + embedding /bin/thunk_alias_smoke.exe (mixed Win32 provider routing)")

duetos_embed_blob(generated_thread_stress.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-thread-stress.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/thread_stress/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/thread_stress"
    COMMENT  "Compiling + embedding /bin/thread_stress.exe (CreateThread path)")

duetos_embed_blob(generated_syscall_stress.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-syscall-stress.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/syscall_stress/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/syscall_stress"
    COMMENT  "Compiling + embedding /bin/syscall_stress.exe (batch 51 API coverage)")

# /bin/synxtest.elf — freestanding Linux-ABI exerciser. No libc, no
# crt — synxtest.c defines _start and inline syscall asm. The kernel
# spawns it via SpawnSynxTestElf to print pass/fail tags per Linux
# syscall, surfacing live coverage of the ABI on every boot.
duetos_embed_blob(generated_synxtest_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-synxtest.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/synxtest/synxtest.c"
    COMMENT "Compiling + embedding /bin/synxtest.elf (Linux-ABI exerciser)")

# top_page_probe.elf — Linux-ABI runtime probe of the user VA ceiling.
# Spawned only with the boot cmdline `va_probe=top-page`
# (arch/x86_64/va_ceiling_probe.cpp); graded by
# tools/test/top-page-syscall-smoke.sh.
duetos_embed_blob(generated_top_page_probe_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-top-page-probe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/top_page_probe/top_page_probe.c"
    COMMENT "Compiling + embedding top_page_probe.elf (user VA ceiling probe)")

# /bin/synfs.elf — sister of synxtest. Targets FS-mutation
# syscalls (mkdir/rmdir/rename/chmod/truncate/unlink/copy_file_range/...)
# and runs with kCapFsRead + kCapFsWrite so each call actually
# reaches the filesystem instead of bouncing off the cap gate.
duetos_embed_blob(generated_synfs_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-synfs.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/synfs/synfs.c"
    COMMENT "Compiling + embedding /bin/synfs.elf (Linux-ABI FS-mut exerciser)")

# /bin/synet.elf — sister of synfs. Targets socket-family syscalls
# (socket/bind/listen/accept/connect/sendto/recvfrom/setsockopt/
# getsockopt/...) and runs with kCapNet so each call actually
# reaches the kernel handler.
duetos_embed_blob(generated_synet_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-synet.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/synet/synet.c"
    COMMENT "Compiling + embedding /bin/synet.elf (Linux-ABI socket exerciser)")

# /bin/synfull.elf — exhaustive Linux-ABI exerciser. Issues every
# spec syscall (0..462) with zero-args, prints rc per call. Spawned
# with all caps so cap-gated calls reach their real handler.
duetos_embed_blob(generated_synfull_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-synfull.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/synfull/synfull.c"
    COMMENT "Compiling + embedding /bin/synfull.elf (Linux-ABI exhaustive exerciser)")

# /bin/synproc.elf - process, signal and memory behaviour checked from ring 3
# (shared memory, brk, handlers that do not return, thread end, SIGCHLD).
duetos_embed_blob(generated_synproc_elf.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-synproc.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/synproc/synproc.c"
    COMMENT "Compiling + embedding /bin/synproc.elf (Linux-ABI process probes)")

# PE <-> ELF kernel-pipe interop fixtures (Tier 7 differentiator):
#   - elf_producer + pe_consumer: Linux ELF64 stdout -> KPipe -> Windows PE64 stdin
#   - pe_producer + elf_consumer: Windows PE64 stdout -> KPipe -> Linux ELF64 stdin
# Built strictly with the kernel's host LLVM tools (clang + ld.lld / lld-link +
# llvm-dlltool) so Debug, Release, and CI runners embed them uniformly with no
# mingw dependency.
function(duetos_interop_fixture kind name symbol)
    set(_header "${CMAKE_CURRENT_BINARY_DIR}/generated_interop_${name}.h")
    set(_script "${CMAKE_SOURCE_DIR}/userland/apps/interop_elf_pe/build.sh")
    set(_dir    "${CMAKE_SOURCE_DIR}/userland/apps/interop_elf_pe")
    set(_deps
        "${_dir}/${name}.c"
        "${_dir}/interop_protocol.h"
        "${_script}"
        "${DUETOS_EMBED_BLOB_SCRIPT}")
    if(kind STREQUAL "pe")
        list(APPEND _deps "${_dir}/kernel32.def")
    endif()
    add_custom_command(
        OUTPUT  "${_header}"
        COMMAND "${CMAKE_COMMAND}" -E env
                "CLANG=${CMAKE_C_COMPILER}"
                bash "${_script}" "${CMAKE_SOURCE_DIR}" "${_header}" "${kind}" "${name}" "${symbol}"
        DEPENDS ${_deps}
        COMMENT "Compiling + embedding PE<->ELF interop fixture ${name} (${kind})"
        VERBATIM)
    set(DUETOS_KERNEL_SHARED_SOURCES
        ${DUETOS_KERNEL_SHARED_SOURCES} "${_header}"
        PARENT_SCOPE)
endfunction()

duetos_interop_fixture(elf elf_producer kBinInteropElfProducerBytes)
duetos_interop_fixture(pe  pe_consumer  kBinInteropPeConsumerBytes)
duetos_interop_fixture(pe  pe_producer  kBinInteropPeProducerBytes)
duetos_interop_fixture(elf elf_consumer kBinInteropElfConsumerBytes)

duetos_embed_blob(generated_windowed_hello.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-windowed-hello.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/windowed_hello/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/windowed_hello"
    COMMENT  "Compiling + embedding /bin/windowed_hello.exe (user32 window bridge)")

duetos_embed_blob(generated_accel_test.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-accel-test.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/accel_test/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/accel_test"
    COMMENT  "Compiling + embedding /bin/accel_test.exe (accelerator table fixture)")

duetos_embed_blob(generated_customdll_test.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-customdll-test.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/customdll_test/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/customdll_test"
    COMMENT  "Compiling + embedding /bin/customdll_test.exe (stage-2 slice 6 fixture)")

duetos_embed_blob(generated_reg_fopen_test.h
    SCRIPT   "${CMAKE_SOURCE_DIR}/tools/build/build-reg-fopen-test.sh"
    SRC      "${CMAKE_SOURCE_DIR}/userland/apps/reg_fopen_test/hello.c"
    DEFS_DIR "${CMAKE_SOURCE_DIR}/userland/apps/reg_fopen_test"
    COMMENT  "Compiling + embedding reg_fopen_test.exe (registry + fopen fixture)")

# ----------------------------------------------------------------------------
# Real Windows PE — windows-kill.exe (~80 KiB binary, 12 DLL deps).
# This one isn't compiled from source; it's a prebuilt MSVC PE we
# embed verbatim for the loader's diagnostic path. Custom command
# (not duetos_embed_blob) because it calls embed-blob.py directly
# with a custom symbol name + namespace.
# ----------------------------------------------------------------------------
set(DUETOS_WINKILL_SRC    "${CMAKE_SOURCE_DIR}/userland/apps/windows_kill/windows-kill.exe")
set(DUETOS_WINKILL_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_winkill_pe.h")
add_custom_command(
    OUTPUT "${DUETOS_WINKILL_HEADER}"
    COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
            "${DUETOS_WINKILL_SRC}" "${DUETOS_WINKILL_HEADER}"
            kBinWinKillBytes --namespace "duetos::fs::generated"
    DEPENDS "${DUETOS_WINKILL_SRC}" "${DUETOS_EMBED_BLOB_SCRIPT}"
    COMMENT "Embedding real Windows PE /bin/windows-kill.exe"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_WINKILL_HEADER}")

# ----------------------------------------------------------------------------
# UEFI boot loader bytes for the disk installer: a GRUB x86_64-efi image
# that the installer copies to the ESP's removable-media path
# /EFI/BOOT/BOOTX64.EFI. The release boot contract is GRUB + Multiboot2
# (boot/grub/grub.cfg); the installed disk follows it, and GRUB reads the
# installer-generated /boot/grub/grub.cfg + grubenv from the ESP it was
# loaded from (prefix /boot/grub, no device: GRUB's own boot partition).
# Every module the generated grub.cfg uses is built in, so the image needs
# no module directory on the ESP; all_video lets GRUB satisfy the kernel's
# Multiboot2 framebuffer request.
#
# boot/uefi's BOOTX64.EFI (DUETOS_UEFI_EFI) is the EXPERIMENTAL direct
# loader: it loads the kernel ELF straight from the ESP and hands off to
# entry_uefi, bypassing GRUB, grub.cfg and the grubenv slot selection, and
# its smoke is not a required CI gate. So it must never be the firmware's
# boot file on an installed disk. It keeps its own experimental smoke target.
#
# Without grub-mkimage / the x86_64-efi modules the blob is empty and the
# installer stages no boot loader (it WARNs), the same graceful degrade as
# the duetos-iso target.
# ----------------------------------------------------------------------------
# Debian/Ubuntu ship grub-mkimage + /usr/lib/grub; Fedora/openSUSE ship
# grub2-mkimage + /usr/lib/grub2.
find_program(GRUB_MKIMAGE NAMES grub-mkimage grub2-mkimage)
set(_duetos_grub_efi_module_dir_default "/usr/lib/grub/x86_64-efi")
if(NOT EXISTS "${_duetos_grub_efi_module_dir_default}/moddep.lst" AND EXISTS "/usr/lib/grub2/x86_64-efi/moddep.lst")
    set(_duetos_grub_efi_module_dir_default "/usr/lib/grub2/x86_64-efi")
endif()
set(DUETOS_GRUB_EFI_MODULE_DIR "${_duetos_grub_efi_module_dir_default}" CACHE PATH
    "GRUB x86_64-efi module directory used to build the installer's BOOTX64.EFI")
set(DUETOS_GRUB_EFI_MODULES
    part_gpt fat normal configfile loadenv test echo search search_fs_file search_fs_uuid
    multiboot2 boot all_video gfxterm)
set(DUETOS_GRUB_EFI "${CMAKE_CURRENT_BINARY_DIR}/grub-efi/BOOTX64.EFI")
set(DUETOS_BOOTX64_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_bootx64_efi.h")
if(GRUB_MKIMAGE AND EXISTS "${DUETOS_GRUB_EFI_MODULE_DIR}/moddep.lst")
    add_custom_command(
        OUTPUT "${DUETOS_GRUB_EFI}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/grub-efi"
        COMMAND "${GRUB_MKIMAGE}" -O x86_64-efi -d "${DUETOS_GRUB_EFI_MODULE_DIR}" -p /boot/grub
                -o "${DUETOS_GRUB_EFI}" ${DUETOS_GRUB_EFI_MODULES}
        DEPENDS "${DUETOS_GRUB_EFI_MODULE_DIR}/moddep.lst"
        COMMENT "Building GRUB x86_64-efi BOOTX64.EFI for the disk installer"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_BOOTX64_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_GRUB_EFI}" "${DUETOS_BOOTX64_HEADER}"
                kBinBootX64EfiBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_GRUB_EFI}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding GRUB BOOTX64.EFI for the disk installer"
        VERBATIM)
else()
    message(STATUS "installer GRUB EFI image disabled (grub-mkimage or ${DUETOS_GRUB_EFI_MODULE_DIR} not found).")
    add_custom_command(
        OUTPUT "${DUETOS_BOOTX64_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_BOOTX64_HEADER}" kBinBootX64EfiBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding empty BOOTX64.EFI stub (no GRUB x86_64-efi tooling)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_BOOTX64_HEADER}")

# Source-built Win32 smoke PE fixtures. These used to be checked-in
# .exe files; keep them generated in the build tree so PRs do not carry
# rebuilt executable artifacts. The helper script still supports manual
# in-tree rebuilds, but CMake always drives it with --out-dir.
#
# Toolchain dependency: build-smokes.sh requires `x86_64-w64-mingw32-gcc`
# (the Win32 cross-compiler). If it's not on the host we degrade
# gracefully — the build still succeeds, each smoke PE header is
# emitted as a `_len = 0` stub via embed-blob.py's `--empty` mode,
# and the kernel's `SpawnPeFile` skips zero-length blobs at boot.
# This mirrors the duetos-iso pattern: missing optional tooling
# disables a feature with a clear status message rather than
# breaking the kernel build.
find_program(MINGW_W64_GCC x86_64-w64-mingw32-gcc)
include("${CMAKE_SOURCE_DIR}/cmake/DuetOSSmokePes.cmake")
duetos_add_smoke_pes(
    SCRIPT   "${CMAKE_SOURCE_DIR}/userland/apps/build-smokes.sh"
    OUT_DIR  "${CMAKE_CURRENT_BINARY_DIR}/smoke-pes"
    COMPILER "${MINGW_W64_GCC}")
if(NOT MINGW_W64_GCC)
    # Each `duetos_embed_smoke_pe` call routes through embed-blob.py `--empty` (see below).
    message(STATUS "Win32 smoke PE fixtures disabled (x86_64-w64-mingw32-gcc not found).")
    message(STATUS "  Install with: sudo apt-get install -y gcc-mingw-w64-x86-64")
    message(STATUS "  The kernel will still build; smoke PE blobs are emitted as _len=0 stubs.")
    message(STATUS "  After installing, re-run cmake configure (or rebuild with --fresh) to pick it up.")
endif()

# pe32_wait.exe - the WaitForMultipleObjects checks of wait_smoke, built as
# i386 so the PE32 kernel32 path is graded by the same assertions. Built with
# clang + lld, so it needs only the mingw-w64 headers, not the i686 compiler.
if(MINGW_W64_GCC)
    duetos_embed_blob(generated_pe32_wait_pe.h
        SCRIPT     "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-wait.sh"
        SRC        "${CMAKE_SOURCE_DIR}/userland/apps/pe32_wait/pe32_wait.c"
        EXTRA_DEPS
            "${CMAKE_SOURCE_DIR}/userland/apps/pe32_wait/kernel32_x86.def"
            "${CMAKE_SOURCE_DIR}/userland/apps/smoke_common.h"
            "${CMAKE_SOURCE_DIR}/userland/apps/wait_smoke/wait_tests.h"
            "${CMAKE_SOURCE_DIR}/userland/apps/thread3_smoke/thread_create_tests.h"
        COMMENT    "Compiling + embedding pe32_wait.exe (i386 WaitForMultipleObjects)")
    # /bin/pe32_exit.exe - exits with a waveOut stream open; proc3_smoke starts
    # it and waits for the process to end.
    duetos_embed_blob(generated_pe32_exit_pe.h
        SCRIPT     "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-exit.sh"
        SRC        "${CMAKE_SOURCE_DIR}/userland/apps/pe32_exit/pe32_exit.c"
        DEFS_DIR   "${CMAKE_SOURCE_DIR}/userland/apps/pe32_exit"
        EXTRA_DEPS "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-wait.sh"
        COMMENT    "Compiling + embedding /bin/pe32_exit.exe (i386 exit with sound playing)")
    # pe32_gl_thread.exe - the checks of gl_thread_smoke as an i386 program.
    duetos_embed_blob(generated_pe32_gl_thread_pe.h
        SCRIPT     "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-gl-thread.sh"
        SRC        "${CMAKE_SOURCE_DIR}/userland/apps/pe32_gl_thread/pe32_gl_thread.c"
        DEFS_DIR   "${CMAKE_SOURCE_DIR}/userland/apps/pe32_gl_thread"
        EXTRA_DEPS
            "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-wait.sh"
            "${CMAKE_SOURCE_DIR}/userland/apps/smoke_common.h"
            "${CMAKE_SOURCE_DIR}/userland/apps/gl_thread_smoke/gl_thread_tests.h"
        COMMENT    "Compiling + embedding pe32_gl_thread.exe (i386 OpenGL contexts and threads)")
else()
    foreach(_pe32_stub "pe32_wait;kBinPe32WaitBytes" "pe32_exit;kBinPe32ExitBytes"
                       "pe32_gl_thread;kBinPe32GlThreadBytes")
        list(GET _pe32_stub 0 _pe32_app)
        list(GET _pe32_stub 1 _pe32_symbol)
        set(_pe32_header "${CMAKE_CURRENT_BINARY_DIR}/generated_${_pe32_app}_pe.h")
        add_custom_command(
            OUTPUT "${_pe32_header}"
            COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                    "${_pe32_header}" ${_pe32_symbol} --namespace "duetos::fs::generated"
            DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
            COMMENT "Emitting ${_pe32_app} PE stub (mingw-w64 headers absent)"
            VERBATIM)
        list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_pe32_header}")
    endforeach()
endif()

# Side-by-side DLL fixture (SXSTEST.EXE + SXSLIB.DLL). Unlike every
# other PE fixture here these are deliberately NOT embedded into the
# kernel image: tools/qemu/run.sh stages both onto the FAT32 volume
# root, and the .exe can only run if the loader found the DLL sitting
# beside it on disk. Embedding either half would make the fixture
# prove nothing. Output lands at the TOP of the build tree because
# run.sh looks for it relative to build/<preset>, not build/<preset>/kernel.
set(DUETOS_SXS_FIXTURE_SCRIPT "${CMAKE_SOURCE_DIR}/tools/build/build-sxs-fixture.sh")
set(DUETOS_SXS_FIXTURE_DIR    "${CMAKE_BINARY_DIR}/sxs-fixture")
set(DUETOS_SXS_FIXTURE_STAMP  "${DUETOS_SXS_FIXTURE_DIR}/.stamp")
add_custom_command(
    OUTPUT "${DUETOS_SXS_FIXTURE_STAMP}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${DUETOS_SXS_FIXTURE_DIR}"
    COMMAND "${DUETOS_SXS_FIXTURE_SCRIPT}" --out-dir "${DUETOS_SXS_FIXTURE_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E touch "${DUETOS_SXS_FIXTURE_STAMP}"
    DEPENDS "${DUETOS_SXS_FIXTURE_SCRIPT}"
            "${CMAKE_SOURCE_DIR}/userland/libs/sxslib/sxslib.c"
            "${CMAKE_SOURCE_DIR}/userland/apps/sxs_test/sxs_test.c"
            "${CMAKE_SOURCE_DIR}/userland/libs/sxsplug/sxsplug.c"
            "${CMAKE_SOURCE_DIR}/userland/libs/sxsplug/oleaut32_decoy.c"
            "${CMAKE_SOURCE_DIR}/userland/apps/sxs_plugin/sxs_plugin.c"
            "${CMAKE_SOURCE_DIR}/kernel/loader/sxs_dll.cpp" # kCacheSlots
            ${DUETOS_DLL_HEADERS}
    COMMENT "Compiling side-by-side DLL fixtures (SXSTEST.EXE + SXSLIB.DLL, SXSHOST.EXE + SXSPLUG.DLL)"
    VERBATIM)
add_custom_target(duetos-sxs-fixture ALL DEPENDS "${DUETOS_SXS_FIXTURE_STAMP}")

# mini_browser.exe — minimal WinSock 2 PE that does an HTTP/1.0 GET to
# www.google.com. Source is userland/apps/mini_browser/browser.c and
# CMake now embeds the build-tree PE produced by build-smokes.sh.
# (Stubbed to a zero-length blob when MINGW_W64_GCC is missing — see
# the smoke-PE gate above.)
duetos_smoke_pe_path(DUETOS_MINIBROWSER_SRC mini_browser)
set(DUETOS_MINIBROWSER_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_minibrowser_pe.h")
if(MINGW_W64_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_MINIBROWSER_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_MINIBROWSER_SRC}" "${DUETOS_MINIBROWSER_HEADER}"
                kBinMiniBrowserBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_MINIBROWSER_SRC}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding mini_browser PE /bin/mini_browser.exe"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_MINIBROWSER_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_MINIBROWSER_HEADER}"
                kBinMiniBrowserBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting mini_browser PE stub (mingw absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_MINIBROWSER_HEADER}")

# pe32_smoke.exe — minimal PE32 (i386) test image. Built with the
# i686 mingw cross compiler so the PE has Machine=0x014C +
# OptHdrMagic=0x10B. Today the loader's MapAndRun rejects it with
# `PeStatus::Pe32ExecutionNotReady`; once 32-bit DLL preload + IAT-32
# walker land, it'll run end-to-end via EnterUserMode32.
find_program(MINGW_W64_I686_GCC i686-w64-mingw32-gcc)
set(DUETOS_PE32_SMOKE_SRC "${CMAKE_SOURCE_DIR}/userland/apps/pe32_smoke/pe32_smoke.c")
set(DUETOS_PE32_SMOKE_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe32_smoke.exe")
set(DUETOS_PE32_SMOKE_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_pe32_smoke_pe.h")
if(MINGW_W64_I686_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SMOKE_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_PE32_SMOKE_EXE}" "${DUETOS_PE32_SMOKE_SRC}" -lkernel32
        DEPENDS "${DUETOS_PE32_SMOKE_SRC}"
        COMMENT "Cross-compiling pe32_smoke.exe (i386 PE32)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_PE32_SMOKE_EXE}" "${DUETOS_PE32_SMOKE_HEADER}"
                kBinPe32SmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_PE32_SMOKE_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding pe32_smoke PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_PE32_SMOKE_HEADER}"
                kBinPe32SmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting pe32_smoke PE stub (i686 mingw absent)"
        VERBATIM)
    message(STATUS "PE32 smoke fixture disabled (i686-w64-mingw32-gcc not found).")
    message(STATUS "  Install with: sudo apt-get install -y gcc-mingw-w64-i686")
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_PE32_SMOKE_HEADER}")

# pe32_rich.exe — PE32 test that imports one or two functions from
# each of the 13 preloaded i386 DLLs. Verifies the full via-DLL IAT
# resolution chain end-to-end. Built the same way as pe32_smoke.
set(DUETOS_PE32_RICH_SRC "${CMAKE_SOURCE_DIR}/userland/apps/pe32_rich/pe32_rich.c")
set(DUETOS_PE32_RICH_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe32_rich.exe")
set(DUETOS_PE32_RICH_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_pe32_rich_pe.h")
if(MINGW_W64_I686_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_RICH_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_PE32_RICH_EXE}" "${DUETOS_PE32_RICH_SRC}"
                -lkernel32 -lmsvcrt -luser32 -lgdi32 -ladvapi32
                -lcomctl32 -lcomdlg32 -lcrypt32 -liphlpapi
                -lshell32 -lshlwapi -lws2_32 -lbcrypt
        DEPENDS "${DUETOS_PE32_RICH_SRC}"
        COMMENT "Cross-compiling pe32_rich.exe (i386 PE32 with 13-DLL imports)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_RICH_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_PE32_RICH_EXE}" "${DUETOS_PE32_RICH_HEADER}"
                kBinPe32RichBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_PE32_RICH_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding pe32_rich PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_PE32_RICH_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_PE32_RICH_HEADER}"
                kBinPe32RichBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting pe32_rich PE stub (i686 mingw absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_PE32_RICH_HEADER}")

# pe32_window.exe — PE32 GUI test for the USER32 rung: registers a
# window class, creates a window, and drives post → peek → dispatch →
# WndProc → paint → quit against the kernel window manager. Guards the
# 28-byte-MSG repack with a canary the kernel's 32-byte wire write
# would clobber. Built the same way as pe32_rich.
set(DUETOS_PE32_WINDOW_SRC "${CMAKE_SOURCE_DIR}/userland/apps/pe32_window/pe32_window.c")
set(DUETOS_PE32_WINDOW_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe32_window.exe")
set(DUETOS_PE32_WINDOW_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_pe32_window_pe.h")
if(MINGW_W64_I686_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_WINDOW_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_PE32_WINDOW_EXE}" "${DUETOS_PE32_WINDOW_SRC}"
                -lkernel32 -luser32 -lgdi32
        DEPENDS "${DUETOS_PE32_WINDOW_SRC}"
        COMMENT "Cross-compiling pe32_window.exe (i386 PE32 GUI message loop)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_WINDOW_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_PE32_WINDOW_EXE}" "${DUETOS_PE32_WINDOW_HEADER}"
                kBinPe32WindowBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_PE32_WINDOW_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding pe32_window PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_PE32_WINDOW_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_PE32_WINDOW_HEADER}"
                kBinPe32WindowBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting pe32_window PE stub (i686 mingw absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_PE32_WINDOW_HEADER}")

# pe32_seh.exe — freestanding i386 (PE32) end-to-end SEH3 + SEH4 + HW-fault test.
# Imports from ntdll.dll (KiUserExceptionDispatcher, RtlRaiseException,
# NtRaiseException, NtContinue, ZwContinue, RtlUnwind, RtlCaptureContext) and
# kernel32.dll (RaiseException, RtlUnwind, GetProcAddress), and validates both
# vcruntime140_32.dll and msvcrt_32.dll _except_handler3 / _except_handler4_common
# plus real kernel #PF / #DE delivery via Win32DeliverException.
set(DUETOS_PE32_SEH_SRC "${CMAKE_SOURCE_DIR}/userland/apps/pe32_seh/pe32_seh.c")
set(DUETOS_PE32_SEH_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe32_seh.exe")
set(DUETOS_PE32_SEH_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_pe32_seh_pe.h")
if(MINGW_W64_I686_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SEH_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_PE32_SEH_EXE}" "${DUETOS_PE32_SEH_SRC}"
                -lntdll -lkernel32
        DEPENDS "${DUETOS_PE32_SEH_SRC}"
        COMMENT "Cross-compiling pe32_seh.exe (i386 PE32 SEH3/SEH4/fault dispatch test)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SEH_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_PE32_SEH_EXE}" "${DUETOS_PE32_SEH_HEADER}"
                kBinPe32SehBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_PE32_SEH_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding pe32_seh PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_PE32_SEH_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_PE32_SEH_HEADER}"
                kBinPe32SehBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting pe32_seh PE stub (i686 mingw absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_PE32_SEH_HEADER}")

# rsrc_pe.exe — PE32 test for the `.rsrc` rung: loads strings and binary
# resources out of its OWN embedded resource section. windres compiles
# rsrc_pe.rc into a genuine Windows-toolchain resource tree, which is the
# whole point — tests/host/test_pe_resources.cpp pins the walker against
# synthetic blobs, this pins it against real windres output reached
# through the kernel's live image mapping from ring 3.
#
# Needs windres in addition to the compiler, so it carries its own
# find_program: a host with gcc but no windres emits the empty stub
# rather than failing the configure.
find_program(MINGW_W64_I686_WINDRES i686-w64-mingw32-windres)
set(DUETOS_RSRC_PE_SRC "${CMAKE_SOURCE_DIR}/userland/apps/rsrc_pe/rsrc_pe.c")
set(DUETOS_RSRC_PE_RC "${CMAKE_SOURCE_DIR}/userland/apps/rsrc_pe/rsrc_pe.rc")
set(DUETOS_RSRC_PE_RES "${CMAKE_CURRENT_BINARY_DIR}/rsrc_pe.res.o")
set(DUETOS_RSRC_PE_EXE "${CMAKE_CURRENT_BINARY_DIR}/rsrc_pe.exe")
set(DUETOS_RSRC_PE_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_rsrc_pe_pe.h")
if(MINGW_W64_I686_GCC AND MINGW_W64_I686_WINDRES)
    add_custom_command(
        OUTPUT "${DUETOS_RSRC_PE_RES}"
        COMMAND "${MINGW_W64_I686_WINDRES}" -O coff
                -o "${DUETOS_RSRC_PE_RES}" "${DUETOS_RSRC_PE_RC}"
        DEPENDS "${DUETOS_RSRC_PE_RC}"
        COMMENT "Compiling rsrc_pe.rc (windres -> COFF .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_RSRC_PE_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_RSRC_PE_EXE}" "${DUETOS_RSRC_PE_SRC}" "${DUETOS_RSRC_PE_RES}"
                -lkernel32 -luser32
        DEPENDS "${DUETOS_RSRC_PE_SRC}" "${DUETOS_RSRC_PE_RES}"
        COMMENT "Cross-compiling rsrc_pe.exe (i386 PE32 with a real .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_RSRC_PE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_RSRC_PE_EXE}" "${DUETOS_RSRC_PE_HEADER}"
                kBinRsrcPeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_RSRC_PE_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding rsrc_pe PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_RSRC_PE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_RSRC_PE_HEADER}"
                kBinRsrcPeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting rsrc_pe PE stub (i686 mingw or windres absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_RSRC_PE_HEADER}")

# icon_smoke.exe — PE32 test for the icon resource loading path.
# gen_icon.py produces a minimal 16x16 .ico at build time, windres
# compiles icon_smoke.rc (which references the .ico) into a COFF
# resource object, and mingw-gcc links the final PE with a genuine
# RT_GROUP_ICON + RT_ICON .rsrc section.
set(DUETOS_ICON_SMOKE_SRC "${CMAKE_SOURCE_DIR}/userland/apps/icon_smoke/icon_smoke.c")
set(DUETOS_ICON_SMOKE_RC "${CMAKE_SOURCE_DIR}/userland/apps/icon_smoke/icon_smoke.rc")
set(DUETOS_ICON_SMOKE_ICO "${CMAKE_CURRENT_BINARY_DIR}/icon_smoke.ico")
set(DUETOS_ICON_SMOKE_RES "${CMAKE_CURRENT_BINARY_DIR}/icon_smoke.res.o")
set(DUETOS_ICON_SMOKE_EXE "${CMAKE_CURRENT_BINARY_DIR}/icon_smoke.exe")
set(DUETOS_ICON_SMOKE_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_icon_smoke_pe.h")
if(MINGW_W64_I686_GCC AND MINGW_W64_I686_WINDRES)
    add_custom_command(
        OUTPUT "${DUETOS_ICON_SMOKE_ICO}"
        COMMAND python3 "${CMAKE_SOURCE_DIR}/userland/apps/icon_smoke/gen_icon.py"
                "${DUETOS_ICON_SMOKE_ICO}"
        DEPENDS "${CMAKE_SOURCE_DIR}/userland/apps/icon_smoke/gen_icon.py"
        COMMENT "Generating 16x16 icon_smoke.ico"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_ICON_SMOKE_RES}"
        COMMAND "${MINGW_W64_I686_WINDRES}" -O coff
                -I "${CMAKE_CURRENT_BINARY_DIR}"
                -o "${DUETOS_ICON_SMOKE_RES}" "${DUETOS_ICON_SMOKE_RC}"
        DEPENDS "${DUETOS_ICON_SMOKE_RC}" "${DUETOS_ICON_SMOKE_ICO}"
        COMMENT "Compiling icon_smoke.rc (windres -> COFF .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_ICON_SMOKE_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_ICON_SMOKE_EXE}" "${DUETOS_ICON_SMOKE_SRC}" "${DUETOS_ICON_SMOKE_RES}"
                -lkernel32 -luser32
        DEPENDS "${DUETOS_ICON_SMOKE_SRC}" "${DUETOS_ICON_SMOKE_RES}"
        COMMENT "Cross-compiling icon_smoke.exe (i386 PE32 with icon .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_ICON_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_ICON_SMOKE_EXE}" "${DUETOS_ICON_SMOKE_HEADER}"
                kBinIconSmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_ICON_SMOKE_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding icon_smoke PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_ICON_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_ICON_SMOKE_HEADER}"
                kBinIconSmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting icon_smoke PE stub (i686 mingw or windres absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_ICON_SMOKE_HEADER}")

# bitmap_smoke.exe — PE32 test for the RT_BITMAP resource loading path.
# gen_bitmap.py produces a minimal 8x8 24bpp .bmp at build time, windres
# compiles bitmap_smoke.rc (which references the .bmp) into a COFF
# resource object (stripping the BITMAPFILEHEADER, so the stored
# resource is the packed BITMAPINFOHEADER-first DIB LoadBitmap decodes),
# and mingw-gcc links the final PE with a genuine RT_BITMAP .rsrc section.
set(DUETOS_BITMAP_SMOKE_SRC "${CMAKE_SOURCE_DIR}/userland/apps/bitmap_smoke/bitmap_smoke.c")
set(DUETOS_BITMAP_SMOKE_RC "${CMAKE_SOURCE_DIR}/userland/apps/bitmap_smoke/bitmap_smoke.rc")
set(DUETOS_BITMAP_SMOKE_BMP "${CMAKE_CURRENT_BINARY_DIR}/bitmap_smoke.bmp")
set(DUETOS_BITMAP_SMOKE_RES "${CMAKE_CURRENT_BINARY_DIR}/bitmap_smoke.res.o")
set(DUETOS_BITMAP_SMOKE_EXE "${CMAKE_CURRENT_BINARY_DIR}/bitmap_smoke.exe")
set(DUETOS_BITMAP_SMOKE_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_bitmap_smoke_pe.h")
if(MINGW_W64_I686_GCC AND MINGW_W64_I686_WINDRES)
    add_custom_command(
        OUTPUT "${DUETOS_BITMAP_SMOKE_BMP}"
        COMMAND python3 "${CMAKE_SOURCE_DIR}/userland/apps/bitmap_smoke/gen_bitmap.py"
                "${DUETOS_BITMAP_SMOKE_BMP}"
        DEPENDS "${CMAKE_SOURCE_DIR}/userland/apps/bitmap_smoke/gen_bitmap.py"
        COMMENT "Generating 8x8 bitmap_smoke.bmp"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_BITMAP_SMOKE_RES}"
        COMMAND "${MINGW_W64_I686_WINDRES}" -O coff
                -I "${CMAKE_CURRENT_BINARY_DIR}"
                -o "${DUETOS_BITMAP_SMOKE_RES}" "${DUETOS_BITMAP_SMOKE_RC}"
        DEPENDS "${DUETOS_BITMAP_SMOKE_RC}" "${DUETOS_BITMAP_SMOKE_BMP}"
        COMMENT "Compiling bitmap_smoke.rc (windres -> COFF .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_BITMAP_SMOKE_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_BITMAP_SMOKE_EXE}" "${DUETOS_BITMAP_SMOKE_SRC}" "${DUETOS_BITMAP_SMOKE_RES}"
                -lkernel32 -luser32
        DEPENDS "${DUETOS_BITMAP_SMOKE_SRC}" "${DUETOS_BITMAP_SMOKE_RES}"
        COMMENT "Cross-compiling bitmap_smoke.exe (i386 PE32 with bitmap .rsrc)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_BITMAP_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_BITMAP_SMOKE_EXE}" "${DUETOS_BITMAP_SMOKE_HEADER}"
                kBinBitmapSmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_BITMAP_SMOKE_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding bitmap_smoke PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_BITMAP_SMOKE_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_BITMAP_SMOKE_HEADER}"
                kBinBitmapSmokeBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting bitmap_smoke PE stub (i686 mingw or windres absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_BITMAP_SMOKE_HEADER}")

# pe32_miss.exe — PE32 that calls an unresolved Win32 import to
# validate the 32-bit Win32 thunks page. The import (user32!
# SetWindowsHookExA) is NOT in our v0 user32_32 stubs, so the
# ResolveImports catch-all routes the IAT slot to
# kWin32Thunks32UnresolvedVa. The stub ends the process with 0xDEAD0042
# and the process destroys cleanly.
set(DUETOS_PE32_MISS_SRC "${CMAKE_SOURCE_DIR}/userland/apps/pe32_miss/pe32_miss.c")
set(DUETOS_PE32_MISS_EXE "${CMAKE_CURRENT_BINARY_DIR}/pe32_miss.exe")
set(DUETOS_PE32_MISS_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_pe32_miss_pe.h")
if(MINGW_W64_I686_GCC)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_MISS_EXE}"
        COMMAND "${MINGW_W64_I686_GCC}"
                -nostdlib -ffreestanding -fno-stack-protector -mno-stack-arg-probe
                -e _mainCRTStartup -Wl,--subsystem,console -Wl,--entry,_mainCRTStartup
                -o "${DUETOS_PE32_MISS_EXE}" "${DUETOS_PE32_MISS_SRC}"
                -lkernel32 -luser32
        DEPENDS "${DUETOS_PE32_MISS_SRC}"
        COMMENT "Cross-compiling pe32_miss.exe (PE32 calling unresolved import)"
        VERBATIM)
    add_custom_command(
        OUTPUT "${DUETOS_PE32_MISS_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${DUETOS_PE32_MISS_EXE}" "${DUETOS_PE32_MISS_HEADER}"
                kBinPe32MissBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_PE32_MISS_EXE}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding pe32_miss PE"
        VERBATIM)
else()
    add_custom_command(
        OUTPUT "${DUETOS_PE32_MISS_HEADER}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                "${DUETOS_PE32_MISS_HEADER}"
                kBinPe32MissBytes --namespace "duetos::fs::generated"
        DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Emitting pe32_miss PE stub (i686 mingw absent)"
        VERBATIM)
endif()
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_PE32_MISS_HEADER}")

# Surface-coverage PE smoke apps. Each one is a self-contained
# console PE (~10 KB) targeting a single Win32 API surface. Source
# lives in userland/apps/<name>/<name>.c; CMake embeds build-tree
# outputs so generated .exe files stay out of git.
#
# Branch on MINGW_W64_GCC: with mingw present, embed the real .exe;
# without, route through embed-blob.py `--empty` so the kernel builds
# without the cross-compiler. The kernel's SpawnPeFile checks
# `pe_len == 0` and skips, so missing fixtures don't break boot.
function(duetos_embed_smoke_pe app_name symbol)
    duetos_smoke_pe_path(_src ${app_name})
    set(_hdr "${CMAKE_CURRENT_BINARY_DIR}/generated_${app_name}_pe.h")
    if(MINGW_W64_GCC)
        add_custom_command(
            OUTPUT "${_hdr}"
            COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                    "${_src}" "${_hdr}"
                    "${symbol}" --namespace "duetos::fs::generated"
            DEPENDS "${_src}" "${DUETOS_EMBED_BLOB_SCRIPT}"
            COMMENT "Embedding ${app_name} PE"
            VERBATIM)
    else()
        add_custom_command(
            OUTPUT "${_hdr}"
            COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}" --empty
                    "${_hdr}"
                    "${symbol}" --namespace "duetos::fs::generated"
            DEPENDS "${DUETOS_EMBED_BLOB_SCRIPT}"
            COMMENT "Emitting ${app_name} PE stub (mingw absent)"
            VERBATIM)
    endif()
    set(DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_KERNEL_SHARED_SOURCES}" "${_hdr}" PARENT_SCOPE)
endfunction()

duetos_embed_smoke_pe(crypto_smoke   kBinCryptoSmokeBytes)
duetos_embed_smoke_pe(paths_smoke    kBinPathsSmokeBytes)
duetos_embed_smoke_pe(time_smoke     kBinTimeSmokeBytes)
duetos_embed_smoke_pe(wininet_smoke  kBinWininetSmokeBytes)
duetos_embed_smoke_pe(browser_pe     kBinBrowserPeBytes)
duetos_embed_smoke_pe(tls_pe         kBinTlsPeBytes)
duetos_embed_smoke_pe(seh_pe         kBinSehPeBytes)
duetos_embed_smoke_pe(sync_smoke     kBinSyncSmokeBytes)
duetos_embed_smoke_pe(iphlpapi_smoke kBinIphlpapiSmokeBytes)
duetos_embed_smoke_pe(string_smoke   kBinStringSmokeBytes)
duetos_embed_smoke_pe(mem_smoke      kBinMemSmokeBytes)
duetos_embed_smoke_pe(fs_smoke       kBinFsSmokeBytes)
duetos_embed_smoke_pe(registry_smoke kBinRegistrySmokeBytes)
duetos_embed_smoke_pe(handle_smoke   kBinHandleSmokeBytes)
duetos_embed_smoke_pe(process_smoke  kBinProcessSmokeBytes)
duetos_embed_smoke_pe(module_smoke   kBinModuleSmokeBytes)
duetos_embed_smoke_pe(dll_trim_smoke kBinDllTrimSmokeBytes)
duetos_embed_smoke_pe(env_smoke      kBinEnvSmokeBytes)
duetos_embed_smoke_pe(debug_smoke    kBinDebugSmokeBytes)
duetos_embed_smoke_pe(codepage_smoke kBinCodepageSmokeBytes)
duetos_embed_smoke_pe(rng_smoke      kBinRngSmokeBytes)
duetos_embed_smoke_pe(version_smoke  kBinVersionSmokeBytes)
duetos_embed_smoke_pe(com_smoke      kBinComSmokeBytes)
duetos_embed_smoke_pe(dbghelp_smoke  kBinDbghelpSmokeBytes)
duetos_embed_smoke_pe(winhttp_smoke  kBinWinhttpSmokeBytes)
duetos_embed_smoke_pe(crt_smoke      kBinCrtSmokeBytes)
duetos_embed_smoke_pe(critsec_smoke  kBinCritsecSmokeBytes)
duetos_embed_smoke_pe(tls_smoke      kBinTlsSmokeBytes)
duetos_embed_smoke_pe(atom_smoke     kBinAtomSmokeBytes)
duetos_embed_smoke_pe(stackgrow_smoke kBinStackgrowSmokeBytes)
duetos_embed_smoke_pe(stackguard_smoke kBinStackguardSmokeBytes)
duetos_embed_smoke_pe(console_smoke  kBinConsoleSmokeBytes)
duetos_embed_smoke_pe(datetime_smoke kBinDatetimeSmokeBytes)
duetos_embed_smoke_pe(locale_smoke   kBinLocaleSmokeBytes)
duetos_embed_smoke_pe(gdi_smoke      kBinGdiSmokeBytes)
duetos_embed_smoke_pe(surface_smoke  kBinSurfaceSmokeBytes)
duetos_embed_smoke_pe(msg_smoke      kBinMsgSmokeBytes)
duetos_embed_smoke_pe(pipe_smoke     kBinPipeSmokeBytes)
duetos_embed_smoke_pe(resource_smoke kBinResourceSmokeBytes)
duetos_embed_smoke_pe(ntdll_smoke    kBinNtdllSmokeBytes)
duetos_embed_smoke_pe(shell_smoke    kBinShellSmokeBytes)
duetos_embed_smoke_pe(userenv_smoke  kBinUserenvSmokeBytes)
duetos_embed_smoke_pe(interlock_smoke kBinInterlockSmokeBytes)
duetos_embed_smoke_pe(fiber_smoke    kBinFiberSmokeBytes)
duetos_embed_smoke_pe(profile_smoke  kBinProfileSmokeBytes)
duetos_embed_smoke_pe(clipboard_smoke kBinClipboardSmokeBytes)
duetos_embed_smoke_pe(windowclass_smoke kBinWindowclassSmokeBytes)
duetos_embed_smoke_pe(wow64_smoke    kBinWow64SmokeBytes)
duetos_embed_smoke_pe(mathlib_smoke  kBinMathlibSmokeBytes)
duetos_embed_smoke_pe(stdio_smoke    kBinStdioSmokeBytes)
duetos_embed_smoke_pe(nls_smoke      kBinNlsSmokeBytes)
duetos_embed_smoke_pe(services_smoke kBinServicesSmokeBytes)
duetos_embed_smoke_pe(eventlog_smoke kBinEventlogSmokeBytes)
duetos_embed_smoke_pe(sound_smoke    kBinSoundSmokeBytes)
duetos_embed_smoke_pe(multimon_smoke kBinMultimonSmokeBytes)
duetos_embed_smoke_pe(power_smoke    kBinPowerSmokeBytes)
duetos_embed_smoke_pe(heap_smoke     kBinHeapSmokeBytes)
duetos_embed_smoke_pe(thread2_smoke  kBinThread2SmokeBytes)
duetos_embed_smoke_pe(ipc_smoke      kBinIpcSmokeBytes)
duetos_embed_smoke_pe(answers_smoke  kBinAnswersSmokeBytes)
duetos_embed_smoke_pe(jobobj_smoke   kBinJobobjSmokeBytes)
duetos_embed_smoke_pe(console2_smoke kBinConsole2SmokeBytes)
duetos_embed_smoke_pe(dns_smoke      kBinDnsSmokeBytes)
duetos_embed_smoke_pe(network2_smoke kBinNetwork2SmokeBytes)
duetos_embed_smoke_pe(dxgi_smoke     kBinDxgiSmokeBytes)
duetos_embed_smoke_pe(dwm_smoke      kBinDwmSmokeBytes)
duetos_embed_smoke_pe(uxtheme_smoke  kBinUxthemeSmokeBytes)
duetos_embed_smoke_pe(token_smoke    kBinTokenSmokeBytes)
duetos_embed_smoke_pe(security_smoke kBinSecuritySmokeBytes)
duetos_embed_smoke_pe(perf_smoke     kBinPerfSmokeBytes)
duetos_embed_smoke_pe(accel_smoke    kBinAccelSmokeBytes)
duetos_embed_smoke_pe(wts_smoke      kBinWtsSmokeBytes)
duetos_embed_smoke_pe(winerr_smoke   kBinWinerrSmokeBytes)
duetos_embed_smoke_pe(sleep_smoke    kBinSleepSmokeBytes)
duetos_embed_smoke_pe(nt_smoke       kBinNtSmokeBytes)
duetos_embed_smoke_pe(vol_smoke      kBinVolSmokeBytes)
duetos_embed_smoke_pe(drive_smoke    kBinDriveSmokeBytes)
duetos_embed_smoke_pe(conio_smoke    kBinConioSmokeBytes)
duetos_embed_smoke_pe(mbcs_smoke     kBinMbcsSmokeBytes)
duetos_embed_smoke_pe(fpcontrol_smoke kBinFpcontrolSmokeBytes)
duetos_embed_smoke_pe(locale2_smoke  kBinLocale2SmokeBytes)
duetos_embed_smoke_pe(gdiplus_smoke  kBinGdiplusSmokeBytes)
duetos_embed_smoke_pe(dde_smoke      kBinDdeSmokeBytes)
duetos_embed_smoke_pe(stream_smoke   kBinStreamSmokeBytes)
duetos_embed_smoke_pe(setupapi_smoke kBinSetupapiSmokeBytes)
duetos_embed_smoke_pe(asyn_smoke     kBinAsynSmokeBytes)
duetos_embed_smoke_pe(wndmsg_smoke   kBinWndmsgSmokeBytes)
duetos_embed_smoke_pe(dialog_smoke   kBinDialogSmokeBytes)
duetos_embed_smoke_pe(scrap_smoke    kBinScrapSmokeBytes)
duetos_embed_smoke_pe(trace_smoke    kBinTraceSmokeBytes)
duetos_embed_smoke_pe(wmi_smoke      kBinWmiSmokeBytes)
duetos_embed_smoke_pe(enviro_smoke   kBinEnviroSmokeBytes)
duetos_embed_smoke_pe(select_smoke   kBinSelectSmokeBytes)
duetos_embed_smoke_pe(proc2_smoke    kBinProc2SmokeBytes)
duetos_embed_smoke_pe(find_smoke     kBinFindSmokeBytes)
duetos_embed_smoke_pe(iocp2_smoke    kBinIocp2SmokeBytes)
duetos_embed_smoke_pe(iocp_overlapped_smoke kBinIocpOverlappedSmokeBytes)
duetos_embed_smoke_pe(signal_smoke   kBinSignalSmokeBytes)
duetos_embed_smoke_pe(timer_smoke    kBinTimerSmokeBytes)
duetos_embed_smoke_pe(pe_stress      kBinPeStressBytes)
duetos_embed_smoke_pe(net_loopback_smoke kBinNetLoopbackSmokeBytes)
duetos_embed_smoke_pe(winsock_ext_smoke kBinWinsockExtSmokeBytes)
duetos_embed_smoke_pe(key_smoke      kBinKeySmokeBytes)
duetos_embed_smoke_pe(reg2_smoke     kBinReg2SmokeBytes)
duetos_embed_smoke_pe(paths2_smoke   kBinPaths2SmokeBytes)
duetos_embed_smoke_pe(advapi_smoke   kBinAdvapiSmokeBytes)
duetos_embed_smoke_pe(heap3_smoke    kBinHeap3SmokeBytes)
duetos_embed_smoke_pe(thread3_smoke  kBinThread3SmokeBytes)
duetos_embed_smoke_pe(wait_smoke     kBinWaitSmokeBytes)
duetos_embed_smoke_pe(wstr_smoke     kBinWstrSmokeBytes)
duetos_embed_smoke_pe(intl_smoke     kBinIntlSmokeBytes)
duetos_embed_smoke_pe(disp_smoke     kBinDispSmokeBytes)
duetos_embed_smoke_pe(svc_ctrl_smoke kBinSvcCtrlSmokeBytes)
duetos_embed_smoke_pe(sysinfo_smoke  kBinSysinfoSmokeBytes)
duetos_embed_smoke_pe(mem2_smoke     kBinMem2SmokeBytes)
duetos_embed_smoke_pe(fs2_smoke      kBinFs2SmokeBytes)
duetos_embed_smoke_pe(console3_smoke kBinConsole3SmokeBytes)
duetos_embed_smoke_pe(console4_smoke kBinConsole4SmokeBytes)
duetos_embed_smoke_pe(xml_smoke      kBinXmlSmokeBytes)
duetos_embed_smoke_pe(reg3_smoke     kBinReg3SmokeBytes)
duetos_embed_smoke_pe(msi_smoke      kBinMsiSmokeBytes)
duetos_embed_smoke_pe(proc3_smoke    kBinProc3SmokeBytes)
duetos_embed_smoke_pe(com2_smoke     kBinCom2SmokeBytes)
duetos_embed_smoke_pe(com3_smoke     kBinCom3SmokeBytes)
duetos_embed_smoke_pe(advmem_smoke   kBinAdvmemSmokeBytes)
duetos_embed_smoke_pe(wstr2_smoke    kBinWstr2SmokeBytes)
duetos_embed_smoke_pe(fs3_smoke      kBinFs3SmokeBytes)
duetos_embed_smoke_pe(cap_smoke      kBinCapSmokeBytes)
duetos_embed_smoke_pe(utf16_smoke    kBinUtf16SmokeBytes)
duetos_embed_smoke_pe(handle2_smoke  kBinHandle2SmokeBytes)
duetos_embed_smoke_pe(sock_opt_smoke kBinSockOptSmokeBytes)
duetos_embed_smoke_pe(prio_smoke     kBinPrioSmokeBytes)
duetos_embed_smoke_pe(debug2_smoke   kBinDebug2SmokeBytes)
duetos_embed_smoke_pe(guard_smoke    kBinGuardSmokeBytes)
duetos_embed_smoke_pe(gl_thread_smoke kBinGlThreadSmokeBytes)
duetos_embed_smoke_pe(dpi_smoke      kBinDpiSmokeBytes)
# DirectX v0 smoke suite — covers d3d{9,11,12} Clear+Present pipelines
# plus the new dinput8/xinput/xaudio2/dsound/ddraw/d2d1/dwrite peripheral
# DLLs through real COM vtable calls.
duetos_embed_smoke_pe(d3d11_smoke    kBinD3d11SmokeBytes)
duetos_embed_smoke_pe(d3d12_smoke    kBinD3d12SmokeBytes)
duetos_embed_smoke_pe(d3d9_smoke     kBinD3d9SmokeBytes)
duetos_embed_smoke_pe(dinput8_smoke  kBinDinput8SmokeBytes)
duetos_embed_smoke_pe(xinput_smoke   kBinXinputSmokeBytes)
duetos_embed_smoke_pe(xaudio2_smoke  kBinXaudio2SmokeBytes)
duetos_embed_smoke_pe(dsound_smoke   kBinDsoundSmokeBytes)
duetos_embed_smoke_pe(ddraw_smoke    kBinDdrawSmokeBytes)
duetos_embed_smoke_pe(d2d1_smoke     kBinD2d1SmokeBytes)
duetos_embed_smoke_pe(dwrite_smoke   kBinDwriteSmokeBytes)
# dx_demo: comprehensive DX exercise that pre-transforms a 24-vertex
# unit cube and rasterizes it through D3D9 (FF transforms), D3D11 and
# D3D12 (CPU-pretransformed verts), then reads back the back-buffer
# pixels and asserts at least one cube face is visible per backend.
duetos_embed_smoke_pe(dx_demo        kBinDxDemoBytes)
# dx_demo_window: visible 3D cube — renders the same cube as dx_demo
# into a real CreateWindowExA-spawned compositor window via a
# D3D11 swap chain bound to that HWND. Sleep(17s) keeps it on screen
# for the screenshot harness. Skipped under -enable-kvm (boot smoke).
duetos_embed_smoke_pe(dx_demo_window kBinDxDemoWindowBytes)

# Chrome font — Liberation Sans Regular (SIL OFL 1.1). Embedded as
# bytes for the TTF rasterizer; the boot path hands these to
# TtfLoad + TtfChromeFontSet so the 5 Duet-family themes start
# rendering window titles via the slice-4 rasterizer instead of
# the fallback 8x8 bitmap font.
set(DUETOS_CHROME_FONT_SRC    "${CMAKE_SOURCE_DIR}/userland/assets/fonts/duet-chrome.ttf")
set(DUETOS_CHROME_FONT_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_chrome_font.h")
add_custom_command(
    OUTPUT "${DUETOS_CHROME_FONT_HEADER}"
    COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
            "${DUETOS_CHROME_FONT_SRC}" "${DUETOS_CHROME_FONT_HEADER}"
            kBinChromeFontBytes --namespace "duetos::drivers::video::generated"
    DEPENDS "${DUETOS_CHROME_FONT_SRC}" "${DUETOS_EMBED_BLOB_SCRIPT}"
    COMMENT "Embedding chrome font Liberation Sans Regular (SIL OFL 1.1)"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_CHROME_FONT_HEADER}")

# Chrome font Bold — Liberation Sans Bold (SIL OFL 1.1). Pass C
# typography hierarchy needs a bold weight for Display / Title roles
# and for Bold-flagged Body / Caption draws. Embedded as bytes via
# the same embed-blob.py path as the Regular variant; boot wires it
# through TtfLoad + TtfChromeBoldSet so ChromeTextDraw can pick the
# matching face when ChromeTextWeight::Bold is requested.
set(DUETOS_CHROME_FONT_BOLD_SRC    "${CMAKE_SOURCE_DIR}/userland/assets/fonts/duet-chrome-bold.ttf")
set(DUETOS_CHROME_FONT_BOLD_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated_chrome_font_bold.h")
add_custom_command(
    OUTPUT "${DUETOS_CHROME_FONT_BOLD_HEADER}"
    COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
            "${DUETOS_CHROME_FONT_BOLD_SRC}" "${DUETOS_CHROME_FONT_BOLD_HEADER}"
            kBinChromeFontBoldBytes --namespace "duetos::drivers::video::generated"
    DEPENDS "${DUETOS_CHROME_FONT_BOLD_SRC}" "${DUETOS_EMBED_BLOB_SCRIPT}"
    COMMENT "Embedding chrome font Liberation Sans Bold (SIL OFL 1.1)"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${DUETOS_CHROME_FONT_BOLD_HEADER}")

# Chrome fallback fonts - Noto Sans / Noto Sans JP subsets (SIL OFL 1.1),
# built by tools/build/subset-fallback-fonts.py and checked in. The boot
# path registers them with TtfChromeFallbackAdd, so a code point the
# chrome font cannot draw (its accented letters are composite glyphs; it
# has no kana or kanji) comes from one of these instead of a blank or box.
foreach(_fb_font latin cjk)
    set(_fb_src    "${CMAKE_SOURCE_DIR}/userland/assets/fonts/duet-fallback-${_fb_font}.ttf")
    set(_fb_header "${CMAKE_CURRENT_BINARY_DIR}/generated_fallback_font_${_fb_font}.h")
    if(_fb_font STREQUAL "latin")
        set(_fb_symbol kBinFallbackFontLatinBytes)
    else()
        set(_fb_symbol kBinFallbackFontCjkBytes)
    endif()
    add_custom_command(
        OUTPUT "${_fb_header}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${_fb_src}" "${_fb_header}"
                ${_fb_symbol} --namespace "duetos::drivers::video::generated"
        DEPENDS "${_fb_src}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding chrome fallback font ${_fb_font} (Noto subset, SIL OFL 1.1)"
        VERBATIM)
    list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_fb_header}")
endforeach()

# Wallpaper SVG assets — DuetMark, topo backdrop, syscalls grid.
# Hand-authored under userland/assets/wallpapers/. Each gets its
# own embed entry so the wallpaper paint dispatch can walk them
# independently per theme.
foreach(_svg_name duet-mark topo syscalls-grid)
    set(_svg_src    "${CMAKE_SOURCE_DIR}/userland/assets/wallpapers/${_svg_name}.svg")
    set(_svg_header "${CMAKE_CURRENT_BINARY_DIR}/generated_svg_${_svg_name}.h")
    string(REPLACE "-" "_" _svg_underscore "${_svg_name}")
    add_custom_command(
        OUTPUT "${_svg_header}"
        COMMAND python3 "${DUETOS_EMBED_BLOB_SCRIPT}"
                "${_svg_src}" "${_svg_header}"
                kBinSvg_${_svg_underscore}_Bytes
                --namespace "duetos::drivers::video::generated"
        DEPENDS "${_svg_src}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Embedding wallpaper SVG ${_svg_name}.svg"
        VERBATIM)
    list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_svg_header}")
endforeach()

# Shadow corner atlas — 32x32 quadratic falloff baked at configure time.
# Consumed by kernel/drivers/video/shadow.cpp (RenderSoftShadow 9-slice).
set(_shadow_atlas_header "${CMAKE_CURRENT_BINARY_DIR}/generated_shadow_atlas.h")
add_custom_command(
    OUTPUT "${_shadow_atlas_header}"
    COMMAND python3 "${CMAKE_SOURCE_DIR}/tools/build/gen_shadow_atlas.py" "${_shadow_atlas_header}"
    DEPENDS "${CMAKE_SOURCE_DIR}/tools/build/gen_shadow_atlas.py"
    COMMENT "Baking shadow atlas (32x32 quadratic falloff)"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_shadow_atlas_header}")

# ----------------------------------------------------------------------------
# Userland DLLs embedded into the kernel image. Each entry retires
# a slice of the legacy flat-stub-page entries by providing real
# code in a real loaded DLL.
# ----------------------------------------------------------------------------
duetos_embed_blob(generated_customdll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-customdll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/customdll/customdll.c"
    COMMENT "Compiling + embedding customdll.dll (EAT parser fixture)")

duetos_embed_blob(generated_customdll2.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-customdll2.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/customdll2/customdll2.c"
    EXTRA_DEPS "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
    COMMENT "Compiling + embedding customdll2.dll (runtime IAT-binding fixture; links kernel32.lib)")

duetos_embed_blob(generated_kernel32_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-kernel32-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_internal.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/createprocess_cmdline.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_interlocked.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_strmem.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_env.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/pe_module_name.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_view_sync.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_ansi.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_locale.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_io.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_dir_notify.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_console.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_console_vt.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_console_input.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_sync.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_timer.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_handle_bands.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_srwlock.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_thread_create.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_fs.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_path.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_fattr.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/wtimer_apc.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_psapi.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_seh.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/seh_capture.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/raise_exception.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/pe_unwind_bounds.h"
        "${CMAKE_SOURCE_DIR}/kernel/subsystems/win32/thunk_retirement_wave1.inc"
        "${CMAKE_SOURCE_DIR}/tools/build/verify-pe-exports.py"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
    COMMENT "Compiling + embedding kernel32.dll (RaiseException + per-domain TUs; links ntdll.lib)")

# 32-bit kernel32 companion — PE32 (i386) DLL, preloaded into PE32
# processes' address spaces so their IAT entries to KERNEL32.dll
# resolve. Layer 4 of 32-bit PE support.
#
# Both builders below glob every .c in their DLL's directory, so the
# dependency lists are globbed too (CONFIGURE_DEPENDS re-runs the glob
# when a file appears). An enumerated list here would leave a newly
# added TU out of the DEPENDS while the builder still compiled it —
# the DLL would silently keep its previous contents on an incremental
# build, which is a far worse failure than a link error.
file(GLOB _kernel32_32_srcs CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/*.c"
    "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/*.h")
duetos_embed_blob(generated_kernel32_32_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-kernel32-32-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/kernel32_32.c"
    EXTRA_DEPS
        ${_kernel32_32_srcs}
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/kernel32_32.def"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_handle_bands.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_process_exit.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_syscall.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_seh32.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_view_sync.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/pe_module_name.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/user32_32/user32_32_mui_paths.h"
    COMMENT "Compiling + embedding kernel32_32.dll (i386 PE32 companion)")

# 32-bit msvcrt companion — string / memory / CRT-startup intrinsics
# every MSVC-built PE32 calls during boot.
file(GLOB _msvcrt_32_srcs CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt_32/*.c"
    "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt_32/*.h")
duetos_embed_blob(generated_msvcrt_32_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msvcrt-32-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt_32/msvcrt_32.c"
    EXTRA_DEPS
        ${_msvcrt_32_srcs}
        "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt_32/msvcrt_32.def"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_process_exit.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_syscall.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/crt_strftime.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_strtod.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_seh32.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt_32/chkstk.S"
    COMMENT "Compiling + embedding msvcrt_32.dll (i386 PE32 companion)")

# Linux vDSO blob — one executable page mapped into every Linux
# ELF process. Currently exports __kernel_rt_sigreturn at offset
# 0 so the signal-delivery path has a fallback restorer when the
# caller's sigaction omits SA_RESTORER. See
# kernel/subsystems/linux/vdso/vdso.S for the full layout.
duetos_embed_blob(generated_linux_vdso.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-linux-vdso.sh"
    SRC     "${CMAKE_SOURCE_DIR}/kernel/subsystems/linux/vdso/vdso.S"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/kernel/subsystems/linux/vdso/vdso.lds"
    COMMENT "Assembling + embedding Linux vDSO blob (rt_sigreturn trampoline)")

# 32-bit companion DLLs. Each takes (dll_name, base_va, symbol_name)
# and produces a PE32 (i386) DLL whose Export Name field matches the
# i386 importer's descriptor. user32 and gdi32 are real surfaces on
# the kernel's SYS_WIN_* / SYS_GDI_* handlers; the rest are still
# safe-ignore stubs, and real implementations land slice-by-slice as
# Layer 4 grows.
macro(duetos_embed_32bit_stub_dll name base_va symbol)
    # The builder globs every .c in the DLL's directory, so a DLL that
    # outgrows one TU needs no edit here — CONFIGURE_DEPENDS makes the
    # dependency list follow it.
    file(GLOB _srcs CONFIGURE_DEPENDS
        "${CMAKE_SOURCE_DIR}/userland/libs/${name}_32/*.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/${name}_32/*.h")
    set(_def "${CMAKE_SOURCE_DIR}/userland/libs/${name}_32/${name}_32.def")
    set(_hdr "${CMAKE_CURRENT_BINARY_DIR}/generated_${name}_32_dll.h")
    set(_extra_32_deps "")
    if("${name}" STREQUAL "user32")
        # user32_32 compiles in the 64-bit user32 pure cores (wsprintf, case
        # map, SPI store), the kernel32_32 path helpers and the PE resource
        # walker.
        file(GLOB _user32_core_hdrs CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/userland/libs/user32/*.h")
        list(APPEND _extra_32_deps ${_user32_core_hdrs}
            "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/kernel32_32_paths.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_gui_send.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_gdi_abi.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/pe_resources.h")
    elseif("${name}" STREQUAL "gdi32")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_gdi_abi.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_gdi32_32_helpers.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/gdi32/gdi_ext_abi.h")
    elseif("${name}" STREQUAL "ucrtbase")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/kernel32_32/kernel32_32_paths.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_math_ieee754.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_strtod.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/crt_strftime.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_checked_mul.h")
    elseif("${name}" STREQUAL "winmm")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_mix.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_engine.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_waveout.h")
    elseif("${name}" STREQUAL "steam_api")
        list(APPEND _extra_32_deps "${CMAKE_SOURCE_DIR}/userland/libs/steam_api/steam_appid_parse.h")
    elseif("${name}" STREQUAL "opengl32")
        list(APPEND _extra_32_deps "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_gl_pixels.h")
    elseif("${name}" STREQUAL "ntdll")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_handle_bands.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_nt_object_name.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_thread_create.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_seh32.h")
    elseif("${name}" STREQUAL "version")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_version_file.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_version_info.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_file_read.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h")
    elseif("${name}" STREQUAL "vcruntime140")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_seh32.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_cxx_throw32.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_cxx_frame32.h")
    elseif("${name}" STREQUAL "advapi32")
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_security_acl.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_capi_hash.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_aes.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_hash.h")
    elseif("${name}" STREQUAL "ole32")
        # ole32_32's DCOM client compiles the rpcrt4_32 NDR / connection /
        # socket headers into its own TU.
        list(APPEND _extra_32_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/rpcrt4_32/rpcrt4_32_ndr.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/rpcrt4_32/rpcrt4_32_conn.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/rpcrt4_32/rpcrt4_32_sock.h")
    endif()
    add_custom_command(
        OUTPUT "${_hdr}"
        COMMAND "${CMAKE_SOURCE_DIR}/tools/build/build-stub-32-dll.sh"
                "${CMAKE_SOURCE_DIR}" "${_hdr}" "${name}" "${base_va}" "${symbol}"
        DEPENDS ${_srcs} "${_def}" ${_extra_32_deps} ${DUETOS_DLL_HEADERS}
                "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_process_exit.h"
                "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_syscall.h"
                "${CMAKE_SOURCE_DIR}/userland/libs/common/duet32_random.h"
                "${CMAKE_SOURCE_DIR}/tools/build/build-stub-32-dll.sh"
                "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Compiling + embedding ${name}_32.dll (i386 PE32 stub DLL)"
        VERBATIM)
    list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_hdr}")
endmacro()

duetos_embed_32bit_stub_dll(user32   0x10060000 kBinUser32_32DllBytes)
duetos_embed_32bit_stub_dll(gdi32    0x10080000 kBinGdi32_32DllBytes)
duetos_embed_32bit_stub_dll(advapi32 0x100A0000 kBinAdvapi32_32DllBytes)
duetos_embed_32bit_stub_dll(comctl32 0x100C0000 kBinComctl32_32DllBytes)
duetos_embed_32bit_stub_dll(comdlg32 0x100D0000 kBinComdlg32_32DllBytes)
duetos_embed_32bit_stub_dll(crypt32  0x100E0000 kBinCrypt32_32DllBytes)
duetos_embed_32bit_stub_dll(iphlpapi 0x100F0000 kBinIphlpapi_32DllBytes)
duetos_embed_32bit_stub_dll(shell32  0x10110000 kBinShell32_32DllBytes)
duetos_embed_32bit_stub_dll(shlwapi  0x10130000 kBinShlwapi_32DllBytes)
duetos_embed_32bit_stub_dll(ws2_32   0x10150000 kBinWs2_32_32DllBytes)
duetos_embed_32bit_stub_dll(bcrypt   0x10170000 kBinBcrypt_32DllBytes)
duetos_embed_32bit_stub_dll(ntdll        0x10190000 kBinNtdll_32DllBytes)
duetos_embed_32bit_stub_dll(vcruntime140 0x101B0000 kBinVcruntime140_32DllBytes)
duetos_embed_32bit_stub_dll(ole32        0x101D0000 kBinOle32_32DllBytes)
duetos_embed_32bit_stub_dll(winmm        0x101F0000 kBinWinmm_32DllBytes)
duetos_embed_32bit_stub_dll(version      0x10210000 kBinVersion_32DllBytes)
duetos_embed_32bit_stub_dll(opengl32     0x10230000 kBinOpengl32_32DllBytes)
duetos_embed_32bit_stub_dll(ucrtbase     0x10260000 kBinUcrtbase_32DllBytes)
duetos_embed_32bit_stub_dll(steam_api    0x102A0000 kBinSteamApi_32DllBytes)
duetos_embed_32bit_stub_dll(imm32        0x102C0000 kBinImm32_32DllBytes)
duetos_embed_32bit_stub_dll(wininet      0x102E0000 kBinWininet_32DllBytes)
duetos_embed_32bit_stub_dll(rpcrt4       0x10300000 kBinRpcrt4_32DllBytes)

duetos_embed_blob(generated_vcruntime140_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-vcruntime140-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/vcruntime140.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/cxx_rethrow.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/chkstk.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/guard_icall.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/cxx_throw.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/vcruntime140/cxx_funclet.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_process_exit.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
    COMMENT "Compiling + embedding vcruntime140.dll (C++ EH personality + memops; links ntdll.lib)")

duetos_embed_blob(generated_msvcrt_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msvcrt-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt/msvcrt.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt/msvcrt_exc.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_thread_create.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msvcrt/msvcrt_names.c"
    COMMENT "Compiling + embedding msvcrt.dll (string intrinsics, CRT locks, std::exception)")

duetos_embed_blob(generated_ntdll_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-ntdll-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_internal.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_rtl.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_seh.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_dispatch.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_reg.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_info.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_facades.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_token.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ntdll_bulk.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_nt_object_name.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_handle_bands.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_process_exit.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/pe_unwind_bounds.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/chkstk.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/seh_trampolines.S"
        "${CMAKE_SOURCE_DIR}/userland/libs/ntdll/ki_user_dispatchers.S"
    COMMENT "Compiling + embedding ntdll.dll (split into per-domain TUs)")

# seh_try_pe.exe — real MSVC __try/__except/__finally over CPU
# faults, built with clang-windows-msvc -fasync-exceptions and
# linked against our own kernel32.lib / ntdll.lib import libs (the
# mingw smoke toolchain can't express MSVC __try in C). Depends on
# the kernel32 + ntdll embed outputs so their .lib files exist.
duetos_embed_blob(generated_seh_try_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-seh-try-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/seh_try_pe/seh_try_pe.c"
    EXTRA_DEPS
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
    COMMENT "Compiling + embedding seh_try_pe.exe (clang-windows __try/__except)")

# seh_try_ucrt_pe.exe — the same source with __C_specific_handler bound
# from ucrtbase.dll (a PE forwarder to ntdll's walker) instead of ntdll.
# Without the forwarder the import falls to the ContinueSearch thunk
# fallback and every __except is skipped. Needs ucrtbase.lib.
duetos_embed_blob(generated_seh_try_ucrt_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-seh-try-ucrt-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/seh_try_pe/seh_try_pe.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/tools/build/build-seh-try-pe.sh"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ucrtbase_dll.h"
    COMMENT "Compiling + embedding seh_try_ucrt_pe.exe (__C_specific_handler via ucrtbase)")

# cxxeh_pe.exe — real MSVC C++ throw/catch (clang-windows-msvc,
# exceptions on). Exercises vcruntime140's __CxxFrameHandler3 +
# _CxxThrowException over the ntdll two-pass engine. Depends on the
# kernel32 + ntdll + vcruntime140 embeds so their .lib import libs
# exist (the C++ EH personality/throw resolve to vcruntime140).
duetos_embed_blob(generated_cxxeh_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-cxxeh-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/cxxeh_pe/cxxeh_pe.cpp"
    EXTRA_DEPS
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_vcruntime140_dll.h"
    COMMENT "Compiling + embedding cxxeh_pe.exe (clang-windows C++ throw/catch)")

# pe32_cxxeh.exe - the same for 32-bit programs: i386 __CxxFrameHandler3 over
# the fs:[0] chain. Built with clang + lld against the import libraries of
# our own i386 DLLs, so it needs no i686 mingw.
duetos_embed_blob(generated_pe32_cxxeh_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-pe32-cxxeh.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/pe32_cxxeh/pe32_cxxeh.cpp"
    EXTRA_DEPS
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_vcruntime140_32_dll.h"
        "${CMAKE_SOURCE_DIR}/userland/apps/pe32_cxxeh/msvcrt_x86.def"
    COMMENT "Compiling + embedding pe32_cxxeh.exe (i386 C++ throw/catch)")

duetos_embed_blob(generated_dbghelp_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-dbghelp-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/dbghelp/dbghelp.c"
    COMMENT "Compiling + embedding dbghelp.dll (Sym* no-ops)")

# The builder compiles every .c in the DLL directory, so the glob (re-checked at
# build time via CONFIGURE_DEPENDS) keeps every TU and the shared internal header
# in the dependency list: an edit to msvcp140_throw.c or msvcp140_internal.h alone
# must rebuild the DLL. The builder generates its own vcruntime140 / ntdll import
# libraries, so no build-order edge on those embeds is needed.
file(GLOB _msvcp140_srcs CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/userland/libs/msvcp140/*.c"
    "${CMAKE_SOURCE_DIR}/userland/libs/msvcp140/*.h")
duetos_embed_blob(generated_msvcp140_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msvcp140-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/msvcp140/msvcp140.c"
    EXTRA_DEPS
        ${_msvcp140_srcs}
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_process_exit.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msvcp140/msvcp140.def"
    COMMENT "Compiling + embedding msvcp140.dll (C++ throw helpers, exception_ptr, _Lockit, iostream, C threads)")

# msvcp_pe.exe - msvcp140.dll runtime smoke (C threads layer, _X* throwers caught in the PE,
# exception_ptr, _Lockit, std::cout). Links our own import libs, so it depends on the
# kernel32 / ntdll / vcruntime140 / msvcp140 embeds having produced their .lib files.
duetos_embed_blob(generated_msvcp_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msvcp-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/msvcp_pe/msvcp_pe.cpp"
    EXTRA_DEPS
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_vcruntime140_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_msvcp140_dll.h"
    COMMENT "Compiling + embedding msvcp_pe.exe (msvcp140 runtime smoke)")

duetos_embed_blob(generated_kernelbase_dll.h
    SCRIPT     "${CMAKE_SOURCE_DIR}/tools/build/build-kernelbase-dll.sh"
    SRC        "${CMAKE_SOURCE_DIR}/userland/libs/kernelbase/kernelbase.c"
    EXTRA_DEPS "${CMAKE_SOURCE_DIR}/userland/libs/kernelbase/kernelbase.def"
    COMMENT    "Compiling + embedding kernelbase.dll (forwarders -> kernel32)")

duetos_embed_blob(generated_advapi32_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-advapi32-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/advapi32/advapi32.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/advapi32/advapi32_answers.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_security_acl.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_capi_hash.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_aes.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_hash.h"
    COMMENT "Compiling + embedding advapi32.dll (Reg* / token / ACL-SDDL / ETW / GetUserName / RtlGenRandom)")

duetos_embed_blob(generated_ucrtbase_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-ucrtbase-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/ucrtbase/ucrtbase.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/common/crt_fpcontrol.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/crt_strftime.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_strtod.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_math_ieee754.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_process_exit.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_thread_create.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h"
    COMMENT "Compiling + embedding ucrtbase.dll (heap + exit + CRT startup + IEEE-754 math)")

# ----------------------------------------------------------------------------
# Generic stub DLLs — small, hand-written .c source + an export list
# passed on the build-script command line. tools/build/build-stub-dll.sh
# is the shared compiler invocation for all of these.
# ----------------------------------------------------------------------------
set(DUETOS_STUB_DLL_SCRIPT "${CMAKE_SOURCE_DIR}/tools/build/build-stub-dll.sh")

macro(duetos_stub_dll name base_va exports)
    set(_src "${CMAKE_SOURCE_DIR}/userland/libs/${name}/${name}.c")
    set(_header "${CMAKE_CURRENT_BINARY_DIR}/generated_${name}_dll.h")
    # Optional 4th positional arg: a different basename for the
    # embedded DLL file (overrides the default "${name}.dll").
    # Lets a directory like vulkan_1/ produce vulkan-1.dll
    # so the PE loader sees the canonical Windows import name.
    set(_extra_args "")
    if(${ARGC} GREATER 3)
        set(_extra_args "${ARGV3}")
    endif()
    set(_extra_stub_deps "")
    if("${name}" STREQUAL "xinput1_4" OR "${name}" STREQUAL "xinput1_3")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_xinput.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_shared.h")
    elseif("${name}" STREQUAL "d3dcompiler_47")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/d3dcompiler/d3dcompiler.c"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_shared.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_dxbc_vm.h")
    elseif("${name}" MATCHES "^(d3d9|d3d11|d3d12|d2d1)$")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_shared.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_sdk_layout.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_raster.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_dxbc_vm.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_vertex_input.h" # d3d11 only, like the next; harmless for the rest
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_vk.h")
    elseif("${name}" STREQUAL "d3dcompiler")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_shared.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_dxbc_vm.h")
    elseif("${name}" MATCHES "^(dxgi|ddraw|dinput8|dsound|dwrite|mmdevapi|xaudio2_8)$")
        list(APPEND _extra_stub_deps "${CMAKE_SOURCE_DIR}/userland/libs/dx_shared.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/dx_sdk_layout.h")
        if("${name}" MATCHES "^(dsound|mmdevapi|xaudio2_8)$")
            list(APPEND _extra_stub_deps
                "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_mix.h"
                "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_engine.h")
        endif()
    elseif("${name}" STREQUAL "winmm")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_mix.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_audio_engine.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_waveout.h")
    elseif("${name}" STREQUAL "user32")
        # user32.c includes its pure cores (dialog focus/font, case map, SPI,
        # keyboard layout, scroll, wsprintf) from the same directory.
        file(GLOB _user32_hdrs CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/userland/libs/user32/*.h")
        list(APPEND _extra_stub_deps ${_user32_hdrs}
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_gui_send.h")
    elseif("${name}" STREQUAL "opengl32")
        list(APPEND _extra_stub_deps "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_gl_pixels.h")
    elseif("${name}" STREQUAL "gdi32")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/gdi32/gdi32_fill.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/gdi32/gdi32_path_geom.h")
    elseif("${name}" STREQUAL "version")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_version_file.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_version_info.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_file_read.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h")
    elseif("${name}" STREQUAL "gdiplus")
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/gdiplus/gdiplus_draw.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/gdi32/gdi_ext_abi.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_file_read.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_image_decode.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h")
    elseif("${name}" STREQUAL "crypt32")
        # CryptoAPI hash objects shared with advapi32.dll.
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_capi_hash.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_aes.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_hash.h")
    elseif("${name}" STREQUAL "rpcrt4")
        list(APPEND _extra_stub_deps "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_process_exit.h")
    elseif("${name}" MATCHES "^(shlwapi|ole32)$")
        list(APPEND _extra_stub_deps "${CMAKE_SOURCE_DIR}/userland/libs/kernel32/kernel32_wpath.h")
    elseif("${name}" MATCHES "^(winhttp|wininet)$")
        # HTTP response framing shared by the two clients.
        list(APPEND _extra_stub_deps "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_http_framing.h")
    elseif("${name}" STREQUAL "bcrypt")
        # MD5 / SHA-1 / SHA-256 cores shared with advapi32.dll; AES shared with the CryptoAPI core.
        list(APPEND _extra_stub_deps
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_aes.h"
            "${CMAKE_SOURCE_DIR}/userland/libs/common/duet_hash.h")
    endif()
    add_custom_command(
        OUTPUT "${_header}"
        COMMAND "${DUETOS_STUB_DLL_SCRIPT}"
                "${CMAKE_SOURCE_DIR}" "${_header}" "${name}" "${base_va}" "${exports}" ${_extra_args}
        DEPENDS "${_src}" ${_extra_stub_deps} ${DUETOS_DLL_HEADERS} "${DUETOS_STUB_DLL_SCRIPT}" "${DUETOS_EMBED_BLOB_SCRIPT}"
        COMMENT "Compiling + embedding ${name}.dll"
        VERBATIM
    )
    list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${_header}")
endmacro()

duetos_stub_dll(shlwapi 0x100B0000 "PathAddBackslashA,PathAddBackslashW,PathAppendW,PathCombineW,PathFileExistsA,PathFileExistsW,PathFindExtensionA,PathFindExtensionW,PathFindFileNameA,PathFindFileNameW,PathIsDirectoryW,PathRemoveFileSpecW,PathStripPathW,PathRemoveBackslashA,PathRemoveBackslashW,PathRemoveExtensionA,PathRemoveExtensionW,StrCmpA,StrCmpNA,StrCmpW,StrCmpNW,StrCmpIA,StrCmpIW,StrCmpNIA,StrCmpNIW,StrChrA,StrChrW,StrRChrA,StrRChrW,StrStrA,StrStrW,StrStrIA,StrStrIW,PathCanonicalizeW,PathRenameExtensionW,PathIsRelativeA,PathIsRelativeW,PathQuoteSpacesW,PathUnquoteSpacesW,PathMatchSpecW,SHDeleteKeyW,StrCmpLogicalW,AssocQueryStringW,SHAutoComplete")
duetos_stub_dll(shell32 0x100C0000 "CommandLineToArgvW,ExtractIconW,ExtractIconExW,SHCreateDirectoryW,SHCreateDirectoryExW,SHFileOperationW,SHGetFolderPathA,SHGetFolderPathW,SHGetKnownFolderPath,SHGetPathFromIDListW,SHGetSpecialFolderPathW,SHBrowseForFolderW,ShellExecuteW,ShellExecuteExW,ShellAboutW,ShellAboutA,SHGetMalloc,SHGetSpecialFolderLocation,SHChangeNotify,DragAcceptFiles,DragFinish,DragQueryFileA,DragQueryFileW,DragQueryPoint,SetCurrentProcessExplicitAppUserModelID")
duetos_stub_dll(ole32 0x100D0000 "CoInitialize,CoInitializeEx,CoUninitialize,CoInitializeSecurity,CoSetProxyBlanket,OleInitialize,OleUninitialize,CoCreateInstance,CoCreateInstanceEx,CoGetClassObject,CoGetMalloc,CLSIDFromString,CLSIDFromProgID,IIDFromString,StringFromCLSID,StringFromGUID2,CoTaskMemAlloc,CoTaskMemFree,CoTaskMemRealloc,CoRegisterClassObject,CoRevokeClassObject,CoResumeClassObjects,CoSuspendClassObjects,CoAddRefServerProcess,CoReleaseServerProcess,CreateStreamOnHGlobal,GetHGlobalFromStream,GetRunningObjectTable,RegisterDragDrop,RevokeDragDrop,ReleaseStgMedium,DoDragDrop,CoCreateGuid,CoCreateFreeThreadedMarshaler,PropVariantClear,PropVariantCopy,OleSetClipboard,CreateBindCtx,CreateFileMoniker,CreateGenericComposite,CreateILockBytesOnHGlobal,CreateItemMoniker,GetHGlobalFromILockBytes,StgCreateDocfile,StgCreateDocfileOnILockBytes,StgCreateStorageEx,StgIsStorageILockBytes,StgOpenStorage,StgOpenStorageOnILockBytes")
duetos_stub_dll(oleaut32 0x100E0000 "SysAllocString@2,SysReAllocString@3,SysAllocStringLen@4,SysFreeString@6,SysStringLen@7,VariantInit@8,VariantClear@9,VariantCopy@10,VariantChangeType@12,SysStringByteLen@149,SysAllocStringByteLen@150")
duetos_stub_dll(winmm 0x100F0000 "timeGetTime,timeBeginPeriod,timeEndPeriod,timeGetDevCaps,timeSetEvent,timeKillEvent,PlaySoundW,mciSendStringW,waveOutGetDevCapsA,waveOutGetDevCapsW,waveOutGetPosition,waveInGetNumDevs,waveInGetDevCapsA,waveInGetDevCapsW,waveInOpen,waveInClose,waveInPrepareHeader,waveInUnprepareHeader,waveInAddBuffer,waveInStart,waveInReset")
duetos_stub_dll(bcrypt 0x10100000 "BCryptOpenAlgorithmProvider,BCryptCloseAlgorithmProvider,BCryptCreateHash,BCryptHashData,BCryptFinishHash,BCryptDestroyHash,BCryptGetProperty,BCryptSetProperty,BCryptGenRandom,BCryptGenerateSymmetricKey,BCryptDestroyKey,BCryptEncrypt,BCryptDecrypt")
duetos_stub_dll(bcryptprimitives 0x10310000 "ProcessPrng")
duetos_stub_dll(psapi 0x10110000 "EnumProcesses,EnumProcessModules,GetMappedFileNameW,GetModuleBaseNameW,GetModuleFileNameExW,GetProcessImageFileNameW,GetProcessImageFileNameA,GetProcessMemoryInfo,QueryWorkingSet,K32EnumProcesses,K32EnumProcessModules,K32EnumProcessModulesEx,K32GetMappedFileNameW,K32GetModuleBaseNameW,K32GetModuleFileNameExW,K32GetProcessImageFileNameW,K32GetProcessImageFileNameA,K32GetProcessMemoryInfo,K32QueryWorkingSet,GetPerformanceInfo,K32GetPerformanceInfo,EmptyWorkingSet,K32EmptyWorkingSet,GetWsChanges,K32GetWsChanges,InitializeProcessForWsWatch,K32InitializeProcessForWsWatch,GetModuleInformation,K32GetModuleInformation,EnumDeviceDrivers,K32EnumDeviceDrivers,GetDeviceDriverBaseNameA,GetDeviceDriverBaseNameW,K32GetDeviceDriverBaseNameA,K32GetDeviceDriverBaseNameW,GetDeviceDriverFileNameA,GetDeviceDriverFileNameW,QueryFullProcessImageNameA,QueryFullProcessImageNameW,GetMappedFileNameA,K32GetMappedFileNameA,GetModuleBaseNameA,K32GetModuleBaseNameA,GetModuleFileNameExA,K32GetModuleFileNameExA")

# DirectX v0 — real COM-vtable d3d9/d3d11/d3d12/dxgi DLLs that produce working
# Clear-and-Present pipelines via SYS_GDI_BITBLT.
duetos_stub_dll(d3d9 0x10120000 "Direct3DCreate9,Direct3DCreate9Ex,DuetOS_D3D9_PeekBackBuffer")
duetos_stub_dll(d3d11 0x10130000 "D3D11CreateDevice,D3D11CreateDeviceAndSwapChain,D3D11On12CreateDevice,DuetOS_D3D11_PeekBufferMapType,DuetOS_D3D11_PeekBackendKind")
duetos_stub_dll(d3d12 0x10140000 "D3D12CreateDevice,D3D12GetDebugInterface,D3D12SerializeRootSignature,DuetOS_D3D12_PeekResourceState,DuetOS_D3D12_PeekBarrierMismatchCount")
duetos_stub_dll(dxgi 0x10150000 "CreateDXGIFactory,CreateDXGIFactory1,CreateDXGIFactory2,DXGIGetDebugInterface,DXGIGetDebugInterface1,DXGIDeclareAdapterRemovalSupport")
duetos_stub_dll(user32 0x10160000 "BeginPaint,Beep,CallWindowProcA,CallWindowProcW,CharLowerA,CharLowerW,CharUpperA,CharUpperW,IsCharAlphaA,IsCharAlphaNumericA,IsCharAlphaW,IsCharAlphaNumericW,ClientToScreen,ClipCursor,CloseClipboard,CreateCaret,CreateWindowExA,CreateWindowExW,DefWindowProcA,DefWindowProcW,DestroyCaret,DestroyIcon,DestroyWindow,DispatchMessageA,DispatchMessageW,EmptyClipboard,EndPaint,EnumWindows,FindWindowA,FindWindowExA,FindWindowExW,FindWindowW,GetActiveWindow,GetAsyncKeyState,GetCapture,GetCaretBlinkTime,GetClientRect,GetClipboardData,GetCursorPos,GetDesktopWindow,GetFocus,GetForegroundWindow,GetKeyState,GetMessageA,GetMessageW,GetParent,GetProcessWindowStation,GetSysColor,GetSystemMetrics,GetWindow,GetWindowLongA,GetWindowLongPtrA,GetWindowLongPtrW,GetWindowLongW,GetWindowRect,GetWindowTextA,GetWindowTextW,GetWindowTextLengthA,GetWindowTextLengthW,HideCaret,InvalidateRect,IsWindow,KillTimer,LoadAcceleratorsA,LoadAcceleratorsW,LoadBitmapA,LoadBitmapW,LoadCursorA,LoadCursorW,LoadIconA,LoadIconW,LoadImageA,LoadImageW,LoadMenuA,LoadMenuW,LoadStringA,LoadStringW,MapDialogRect,MessageBeep,MessageBoxA,MessageBoxExA,MessageBoxExW,MessageBoxW,MoveWindow,OpenClipboard,PeekMessageA,PeekMessageW,PostMessageA,PostMessageW,PostQuitMessage,PostThreadMessageA,PostThreadMessageW,RegisterClassA,RegisterClassExA,RegisterClassExW,RegisterClassW,ReleaseCapture,ScreenToClient,SendMessageA,SendMessageW,SendNotifyMessageA,SendNotifyMessageW,SetActiveWindow,SetCapture,SetCaretBlinkTime,SetCaretPos,SetClipboardData,SetCursor,SetCursorPos,SetFocus,SetForegroundWindow,SetParent,SetTimer,SetWindowLongA,SetWindowLongPtrA,SetWindowLongPtrW,SetWindowLongW,SetWindowPos,SetWindowTextA,SetWindowTextW,ShowCaret,ShowCursor,ShowWindow,SystemParametersInfoA,SystemParametersInfoW,TranslateAcceleratorA,TranslateAcceleratorW,TranslateMessage,UnregisterClassA,UnregisterClassW,UpdateWindow,ValidateRect,EnumDisplayMonitors,MonitorFromPoint,MonitorFromWindow,GetMonitorInfoA,GetMonitorInfoW,EnumDisplayDevicesW,EnumDisplaySettingsW,DdeInitializeA,DdeInitializeW,DdeUninitialize,DdeCreateStringHandleA,DdeCreateStringHandleW,DdeFreeStringHandle,GetClassInfoW,GetClassInfoExW,CreateAcceleratorTableW,CopyAcceleratorTableW,DestroyAcceleratorTable,GetDpiForSystem,GetDpiForWindow,DialogBoxParamA,DialogBoxParamW,DialogBoxA,DialogBoxW,DialogBoxIndirectParamA,DialogBoxIndirectParamW,CreateDialogParamA,CreateDialogParamW,CreateDialogA,CreateDialogW,CreateDialogIndirectParamA,CreateDialogIndirectParamW,EndDialog,IsDialogMessageA,IsDialogMessageW,GetDlgItem,GetDlgCtrlID,SetDlgItemTextA,SetDlgItemTextW,GetDlgItemTextA,GetDlgItemTextW,SetDlgItemInt,GetDlgItemInt,CheckDlgButton,IsDlgButtonChecked,CheckRadioButton,SendDlgItemMessageA,SendDlgItemMessageW,DefDlgProcA,DefDlgProcW,RedrawWindow,WaitMessage,InsertMenuItemW,GetMenuItemInfoW,SetMenuItemInfoW,CheckMenuRadioItem,WindowFromPoint,ChildWindowFromPoint,ChildWindowFromPointEx,GetWindowPlacement,SetWindowPlacement,GetDialogBaseUnits,RegisterClipboardFormatW,RegisterWindowMessageW,DrawEdge,DrawFrameControl,DrawFocusRect,InflateRect,IntersectRect,OffsetRect,UnionRect,PtInRect,GetScrollInfo,SetScrollInfo,GetClassLongW,GetClassLongPtrW,ScrollWindowEx,GetUpdateRgn,InvalidateRgn,GetAncestor,GetClassNameW,EnumChildWindows,MapWindowPoints,BeginDeferWindowPos,DeferWindowPos,EndDeferWindowPos,GetPropW,SetPropW,OemToCharA,OemToCharBuffA,OemToCharBuffW,CharToOemA,CharToOemBuffA,CharToOemBuffW,ExitWindowsEx,CharPrevExA,AllowSetForegroundWindow,BringWindowToTop,CopyRect,DestroyCursor,GetDoubleClickTime,GetMessageExtraInfo,DragDetect,TrackMouseEvent,GetThreadDesktop,GetUserObjectInformationA,GetUserObjectInformationW,MonitorFromRect,MsgWaitForMultipleObjects,RegisterWindowMessageA,SendMessageTimeoutA,RegisterDeviceNotificationW,UnregisterDeviceNotification,GetKeyNameTextW,GetKeyboardLayoutNameW,ToUnicode,EnumDisplayDevicesA,EnumDisplaySettingsA,GetDisplayConfigBufferSizes,QueryDisplayConfig,DisplayConfigGetDeviceInfo,GetRawInputDeviceList,GetRawInputDeviceInfoW,RegisterRawInputDevices,GetRawInputData,SetWindowsHookExW,UnhookWindowsHookEx,CallNextHookEx,GetClipCursor,GetCursorInfo,GetTopWindow,RegisterHotKey,UnregisterHotKey,SendInput,DrawStateW,WaitForInputIdle,RemovePropW,SetScrollPos,SetScrollRange,GetScrollBarInfo,SetProcessDpiAwarenessContext,SetProcessDPIAware,IsProcessDPIAware,ChangeWindowMessageFilterEx,EnableNonClientDpiScaling,GetSystemMetricsForDpi,EnumDisplaySettingsExW,ChangeDisplaySettingsExW,CreateIconIndirect,FlashWindow,FlashWindowEx,GetLayeredWindowAttributes,SetLayeredWindowAttributes,GetMessageTime,GetRawInputDeviceInfoA,GetRawInputBuffer,IsWindowVisible,IsWindowUnicode,SetRect,IsClipboardFormatAvailable,GetPropA,SetPropA,RemovePropA,CharLowerBuffW,FillRect,EnableMouseInPointer,IsMouseInPointerEnabled,GetPointerDevices,GetPointerType,GetPointerInfo,GetPointerTouchInfo,GetPointerTouchInfoHistory,GetPointerPenInfo,GetPointerPenInfoHistory,WindowFromDC,SetWindowsHookExA,ActivateKeyboardLayout,GetKeyboardLayoutNameA,GetNextDlgTabItem,GetNextDlgGroupItem,EnableWindow,IsWindowEnabled,SetDoubleClickTime,CharUpperBuffW,CharUpperBuffA,CharLowerBuffA,IsCharUpperA,IsCharUpperW,IsCharLowerA,IsCharLowerW")
duetos_stub_dll(gdi32 0x10180000 "BitBlt,ChoosePixelFormat,CombineRgn,CreateBitmap,CreateBrushIndirect,CreateCompatibleBitmap,CreateCompatibleDC,CreateDCA,CreateDCW,CreateDIBSection,CreateDIBitmap,CreateFontA,CreateFontIndirectA,CreateFontIndirectW,CreateFontW,CreatePen,CreatePolygonRgn,CreateRectRgn,CreateSolidBrush,DPtoLP,DeleteDC,DeleteObject,DescribePixelFormat,DrawTextA,DrawTextW,Ellipse,ExcludeClipRect,ExtTextOutA,ExtTextOutW,FillRect,FrameRect,GetDC,GetDIBits,GetDeviceCaps,GetDeviceGammaRamp,GetMapMode,GetObjectA,GetObjectW,GetPixel,GetPixelFormat,GetStockObject,GetTextExtentPoint32W,GetTextFaceA,GetTextFaceW,GetTextMetricsW,GetWindowDC,LPtoDP,LineTo,MoveToEx,Polygon,Polyline,Rectangle,ReleaseDC,RestoreDC,SaveDC,SelectObject,SetBkColor,SetBkMode,SetDIBitsToDevice,SetDeviceGammaRamp,SetMapMode,SetPixel,SetPixelFormat,SetPixelV,SetTextAlign,SetTextColor,StretchBlt,StretchDIBits,SwapBuffers,TextOutA,TextOutW,StartDocW,EndDoc,StartPage,EndPage")

# Stage-2 slice 31 — networking / crypto / common UI / version / setup.
# ws2_32 — the socket functions carry their CANONICAL Windows
# ordinals (name@ordinal) because real PEs (ftp.exe, telnet.exe, …)
# import them BY ORDINAL, not by name. Without the ordinal pin, an
# ordinal-import of "@23" (socket) would bind to whatever our export
# list happened to place 23rd, calling the wrong function with the
# wrong ABI shape and faulting. The fixed ordinals below match
# %SystemRoot%\System32\ws2_32.dll (stable since Win2000). Functions
# without a numeric Windows ordinal keep lld's sequential assignment.
# The pinned ordinals (1-23, 55, 90, 101, 111-116, 151) cover the
# ones ftp.exe imports by ordinal plus the WSAAsync*/WSARecv slots;
# the legacy names ftp imports by
# name (the wide GetAddrInfoW/GetNameInfoW/FreeAddrInfoW/GetHostNameW
# + WSARecv) are added below and resolve by name, so their ordinals
# are left to lld's sequential assignment (no collision with the
# pinned set).
duetos_stub_dll(ws2_32 0x10190000 "accept@1,bind@2,closesocket@3,connect@4,getpeername@5,getsockname@6,getsockopt@7,htonl@8,htons@9,inet_addr@10,inet_ntoa@11,ioctlsocket@12,listen@13,ntohl@14,ntohs@15,recv@16,recvfrom@17,select@18,send@19,sendto@20,setsockopt@21,shutdown@22,socket@23,gethostbyaddr@51,gethostbyname@52,getprotobyname@53,getprotobynumber@54,getservbyname@55,getservbyport@56,gethostname@57,WSARecv@90,WSASend@93,WSAAsyncSelect@101,WSAAsyncGetHostByName@103,WSACancelAsyncRequest@108,WSAGetLastError@111,WSASetLastError@112,WSAStartup@115,WSACleanup@116,__WSAFDIsSet@151,GetAddrInfoW,GetNameInfoW,FreeAddrInfoW,GetHostNameW,getnameinfo,inet_pton,inet_ntop,getaddrinfo,freeaddrinfo,htonll,ntohll,WSAEnumProtocolsA,WSAEnumProtocolsW,WSAIoctl,WSACreateEvent,WSACloseEvent,WSASetEvent,WSAResetEvent,WSAEventSelect,WSAEnumNetworkEvents,WSAWaitForMultipleEvents,WSAPoll,WSASocketA,WSASocketW,WSARecvFrom,WSASendDisconnect,WSAConnect,GetAddrInfoExW,FreeAddrInfoExW,GetAddrInfoExCancel")
duetos_stub_dll(wininet 0x101A0000 "InternetOpenA,InternetOpenW,InternetConnectA,InternetConnectW,HttpOpenRequestA,HttpOpenRequestW,HttpSendRequestA,HttpSendRequestW,InternetReadFile,InternetCloseHandle,InternetOpenUrlA,InternetOpenUrlW,InternetWriteFile,InternetQueryDataAvailable,InternetSetOptionA,InternetSetOptionW,InternetQueryOptionA,InternetQueryOptionW,HttpQueryInfoA,HttpQueryInfoW,InternetGetConnectedState,InternetCheckConnectionA,InternetCheckConnectionW,HttpAddRequestHeadersA,HttpAddRequestHeadersW,HttpEndRequestA,HttpEndRequestW,HttpSendRequestExA,HttpSendRequestExW,InternetReadFileExA,InternetReadFileExW,InternetGetCookieA,InternetGetCookieW,InternetSetCookieA,InternetSetCookieW,InternetGetCookieExA,InternetGetCookieExW,InternetCrackUrlA,InternetCrackUrlW,InternetCanonicalizeUrlA,InternetCanonicalizeUrlW,FtpFindFirstFileA,FtpFindFirstFileW,FtpGetFileA,FtpGetFileW,FtpPutFileA,FtpPutFileW,DeleteUrlCacheEntryA,DeleteUrlCacheEntryW,InternetTimeFromSystemTimeA,InternetTimeFromSystemTimeW,InternetTimeToSystemTimeA,InternetTimeToSystemTimeW,InternetGetLastResponseInfoA,InternetGetLastResponseInfoW")
duetos_stub_dll(winhttp 0x101B0000 "WinHttpOpen,WinHttpConnect,WinHttpOpenRequest,WinHttpSendRequest,WinHttpReceiveResponse,WinHttpReadData,WinHttpCloseHandle,WinHttpQueryDataAvailable,WinHttpQueryHeaders,WinHttpAddRequestHeaders,WinHttpSetOption,WinHttpQueryOption,WinHttpSetTimeouts,WinHttpSetStatusCallback,WinHttpCheckPlatform,WinHttpCrackUrl,WinHttpQueryAuthSchemes,WinHttpSetCredentials,WinHttpDetectAutoProxyConfigUrl,WinHttpGetIEProxyConfigForCurrentUser,WinHttpGetProxyForUrl,WinHttpGetDefaultProxyConfiguration,WinHttpSetDefaultProxyConfiguration,WinHttpResetAutoProxy,WinHttpCreateUrl,WinHttpTimeFromSystemTime,WinHttpTimeToSystemTime,WinHttpReadDataEx,WinHttpWriteData,WinHttpQueryDataAvailable2,WinHttpWebSocketCompleteUpgrade,WinHttpWebSocketSend,WinHttpWebSocketReceive,WinHttpWebSocketClose,WinHttpWebSocketShutdown")
duetos_stub_dll(crypt32 0x101C0000 "CertOpenStore,CertCloseStore,CertFindCertificateInStore,CertFreeCertificateContext,CryptAcquireContextA,CryptAcquireContextW,CryptReleaseContext,CryptGenRandom,CryptProtectData,CryptUnprotectData,CryptStringToBinaryA,CryptBinaryToStringA,CryptCreateHash,CryptHashData,CryptDestroyHash,CryptGetHashParam,CertEnumCertificatesInStore,CertGetNameStringW,CertGetNameStringA,CertVerifyCertificateChainPolicy,CertGetCertificateContextProperty,CertSetCertificateContextProperty,CertControlStore,CertNameToStrA,CertNameToStrW,PFXImportCertStore,PFXExportCertStore,PFXIsPFXBlob,CryptStringToBinaryW,CryptBinaryToStringW,CryptDecodeObject,CryptDecodeObjectEx,CryptEncodeObject,CryptEncodeObjectEx,CertAddCertificateContextToStore,CertDeleteCertificateFromStore,CertCreateCertificateContext,CertDuplicateCertificateContext,CryptVerifyCertificateSignature,CryptVerifyCertificateSignatureEx,CertGetIssuerCertificateFromStore,CertGetCertificateChain,CertFreeCertificateChain,CryptMsgOpenToDecode,CryptMsgUpdate,CryptMsgGetParam,CryptMsgClose,CryptSignAndEncryptMessage,CertAddEncodedCertificateToStore")
duetos_stub_dll(comctl32 0x101D0000 "InitCommonControls@17,InitCommonControlsEx,CreateStatusWindowA,CreateStatusWindowW,PropertySheetA,PropertySheetW,ImageList_Create,ImageList_Destroy,ImageList_AddIcon,ImageList_ReplaceIcon,ImageList_Draw,ImageList_GetImageCount,ImageList_GetIconSize,ImageList_SetImageCount,ImageList_LoadImageA,ImageList_LoadImageW,ImageList_BeginDrag,ImageList_EndDrag,ImageList_DragEnter,ImageList_DragLeave,ImageList_DragMove,LoadIconMetric@380,LoadIconWithScaleDown@381,SetWindowSubclass@410,RemoveWindowSubclass@412,DefSubclassProc@413,GetWindowSubclass,TaskDialog,TaskDialogIndirect,_TrackMouseEvent,DrawStatusTextA,DrawStatusTextW,CreateToolbarEx,CreateUpDownControl,CreateMappedBitmap,DPA_Create,DPA_Destroy,DPA_GetPtrCount,DPA_GetPtr,DSA_Create,DSA_Destroy,DSA_GetItemCount,GetMUILanguage,SetMUILanguage,InitMUILanguage,FlatSB_GetScrollInfo,FlatSB_SetScrollInfo,FlatSB_SetScrollPos,FlatSB_SetScrollRange,InitializeFlatSB,UninitializeFlatSB,MakeDragList,DrawInsert,LBItemFromPt,ImageList_Add,ImageList_AddMasked,ImageList_DrawEx,ImageList_SetBkColor")
duetos_stub_dll(comdlg32 0x101E0000 "GetOpenFileNameA,GetOpenFileNameW,GetSaveFileNameA,GetSaveFileNameW,ChooseColorA,ChooseColorW,ChooseFontA,ChooseFontW,PrintDlgA,PrintDlgW,CommDlgExtendedError,PageSetupDlgA,PageSetupDlgW,FindTextA,FindTextW,ReplaceTextA,ReplaceTextW,GetFileTitleA,GetFileTitleW")
duetos_stub_dll(version 0x101F0000 "GetFileVersionInfoSizeA,GetFileVersionInfoSizeW,GetFileVersionInfoA,GetFileVersionInfoW,VerQueryValueA,VerQueryValueW,GetFileVersionInfoExA,GetFileVersionInfoExW,VerLanguageNameA,VerLanguageNameW,GetFileVersionInfoSizeExA,GetFileVersionInfoSizeExW,VerFindFileA,VerFindFileW,VerInstallFileA,VerInstallFileW")
duetos_stub_dll(setupapi 0x10200000 "SetupDiGetClassDevsA,SetupDiGetClassDevsW,SetupDiDestroyDeviceInfoList,SetupDiEnumDeviceInfo,SetupOpenInfFileA,SetupOpenInfFileW,SetupCloseInfFile,SetupDiGetDeviceRegistryPropertyA,SetupDiGetDeviceRegistryPropertyW,SetupDiGetDeviceInterfaceDetailA,SetupDiGetDeviceInterfaceDetailW,SetupDiEnumDeviceInterfaces,SetupGetLineByIndexA,SetupFindFirstLineA,SetupFindNextLine,SetupDiCreateDeviceInfoList,SetupDiCreateDeviceInfoListExW,SetupDiOpenDeviceInfoA,SetupDiOpenDeviceInfoW,SetupDiBuildClassInfoList,SetupDiClassGuidsFromNameA,SetupDiClassGuidsFromNameW,SetupDiClassNameFromGuidA,SetupDiClassNameFromGuidW,SetupDiOpenDevRegKey,SetupDiOpenClassRegKey,SetupDiOpenClassRegKeyExA,SetupDiOpenClassRegKeyExW,SetupDiCreateDeviceInfoA,SetupDiCreateDeviceInfoW,SetupDiSetDeviceRegistryPropertyA,SetupDiSetDeviceRegistryPropertyW,SetupDiCallClassInstaller,SetupDiInstallDevice,SetupDiInstallClassA,SetupDiInstallClassW,SetupCopyOEMInfA,SetupCopyOEMInfW,SetupUninstallOEMInfA,SetupUninstallOEMInfW,CM_Get_Device_ID_Size,CM_Get_Device_IDA,CM_Get_Device_IDW,CM_Locate_DevNodeA,CM_Locate_DevNodeW")

# Stage-2 slice 33 — six more support DLLs.
duetos_stub_dll(iphlpapi 0x10210000 "GetAdaptersInfo,GetAdaptersAddresses,GetIfTable,GetNumberOfInterfaces,IcmpSendEcho,IcmpCreateFile,IcmpCloseHandle,GetIpForwardTable,GetIpForwardTable2,GetIpAddrTable,GetTcpTable,GetUdpTable,GetExtendedTcpTable,GetExtendedUdpTable,GetNetworkParams,GetBestRoute,IcmpSendEcho2,Icmp6CreateFile,GetIfEntry,GetIfEntry2,GetIfTable2,GetIfStackTable,FreeMibTable,GetInterfaceInfo,GetBestInterface,GetBestInterfaceEx,NotifyAddrChange,NotifyRouteChange,CancelIPChangeNotify,GetUnicastIpAddressTable,GetUnicastIpAddressEntry,GetIpInterfaceTable,GetIpInterfaceEntry,SetIpInterfaceEntry,SetUnicastIpAddressEntry,CreateUnicastIpAddressEntry,DeleteUnicastIpAddressEntry,GetTcpTable2,GetTcp6Table,GetTcp6Table2,GetUdp6Table,SetTcpEntry,SetIpForwardEntry,CreateIpForwardEntry,DeleteIpForwardEntry,AddIPAddress,DeleteIPAddress,SendARP,GetIpStatistics,GetIpStatisticsEx,GetTcpStatistics,GetUdpStatistics,GetIcmpStatistics,ConvertInterfaceIndexToLuid,ConvertInterfaceLuidToIndex,ConvertInterfaceLuidToNameW,ConvertInterfaceNameToLuidW")
duetos_stub_dll(userenv 0x10220000 "GetUserProfileDirectoryA,GetUserProfileDirectoryW,GetAllUsersProfileDirectoryA,GetAllUsersProfileDirectoryW,GetDefaultUserProfileDirectoryW,GetDefaultUserProfileDirectoryA,GetProfilesDirectoryW,GetProfilesDirectoryA,CreateEnvironmentBlock,DestroyEnvironmentBlock,LoadUserProfileW,UnloadUserProfile,ExpandEnvironmentStringsForUserA,ExpandEnvironmentStringsForUserW,RefreshPolicy,RefreshPolicyEx,EnterCriticalPolicySection,LeaveCriticalPolicySection,GetGPOListW,FreeGPOListW,GetAppliedGPOListW,RegisterGPNotification,UnregisterGPNotification,CreateProfile,DeleteProfileW,GetProfileType")
duetos_stub_dll(wtsapi32 0x10230000 "WTSQuerySessionInformationA,WTSQuerySessionInformationW,WTSFreeMemory,WTSEnumerateSessionsA,WTSEnumerateSessionsW,WTSRegisterSessionNotification,WTSUnRegisterSessionNotification,WTSGetActiveConsoleSessionId,WTSQueryUserToken,WTSEnumerateProcessesA,WTSEnumerateProcessesW,WTSWaitSystemEvent,WTSOpenServerA,WTSOpenServerW,WTSCloseServer,WTSDisconnectSession,WTSLogoffSession,WTSSendMessageA,WTSSendMessageW,ProcessIdToSessionId")
duetos_stub_dll(dwmapi 0x10240000 "DwmIsCompositionEnabled,DwmEnableComposition,DwmExtendFrameIntoClientArea,DwmGetWindowAttribute,DwmSetWindowAttribute,DwmFlush,DwmGetColorizationColor,DwmEnableBlurBehindWindow,DwmRegisterThumbnail,DwmUnregisterThumbnail,DwmInvalidateIconicBitmaps,DwmSetIconicThumbnail,DwmSetIconicLivePreviewBitmap,DwmEnableMMCSS,DwmDefWindowProc,DwmGetTransportAttributes,DwmUpdateThumbnailProperties,DwmShowContact,DwmAttachMilContent,DwmDetachMilContent,DwmGetCompositionTimingInfo,DwmModifyPreviousFrame,DwmTransitionOwnedWindow,DwmGetUnmetTabRequirements,DwmpActivateLivePreview")
duetos_stub_dll(uxtheme 0x10250000 "OpenThemeData,CloseThemeData,IsThemeActive,IsAppThemed,SetWindowTheme,GetThemeSysFont,DrawThemeBackground,DrawThemeText,GetThemeColor,GetThemeMargins,GetThemeFont,GetThemeMetric,GetThemePartSize,GetCurrentThemeName,IsThemePartDefined,EnableThemeDialogTexture,IsThemeDialogTextureEnabled,SetWindowThemeAttribute,GetThemeBitmap,DrawThemeParentBackground,DrawThemeParentBackgroundEx,BufferedPaintInit,BufferedPaintUnInit,BeginBufferedPaint,EndBufferedPaint,BufferedPaintClear,BufferedPaintSetAlpha,GetThemeInt,GetThemeBool,GetThemeRect,GetThemeBackgroundContentRect,GetThemeTextExtent,GetThemeTextMetrics,HitTestThemeBackground,DrawThemeEdge,DrawThemeIcon,GetThemeFilename,GetThemeStream,BeginPanningFeedback,EndPanningFeedback,UpdatePanningFeedback")
duetos_stub_dll(secur32 0x10260000 "AcquireCredentialsHandleA,AcquireCredentialsHandleW,FreeCredentialsHandle,InitializeSecurityContextA,InitializeSecurityContextW,DeleteSecurityContext,GetUserNameExA,GetUserNameExW,AcceptSecurityContext,EnumerateSecurityPackagesA,EnumerateSecurityPackagesW,FreeContextBuffer,QueryContextAttributesA,QueryContextAttributesW,QuerySecurityPackageInfoA,QuerySecurityPackageInfoW,LsaConnectUntrusted,LsaDeregisterLogonProcess,LsaLookupAuthenticationPackage,LsaCallAuthenticationPackage,LsaFreeReturnBuffer,LsaRegisterLogonProcess,LsaLogonUser,TranslateNameA,TranslateNameW,CompleteAuthToken,ImpersonateSecurityContext,RevertSecurityContext,MakeSignature,VerifySignature,EncryptMessage,DecryptMessage,InitSecurityInterfaceA,InitSecurityInterfaceW")
duetos_stub_dll(mpr 0x10320000 "WNetOpenEnumA,WNetOpenEnumW,WNetEnumResourceA,WNetEnumResourceW,WNetCloseEnum,WNetAddConnection2A,WNetAddConnection2W,WNetAddConnection3W,WNetCancelConnection2W,WNetGetConnectionW,WNetGetResourceParentA,WNetGetResourceParentW,WNetGetResourceInformationA,WNetGetResourceInformationW,WNetGetUniversalNameW,WNetGetLastErrorA,WNetGetLastErrorW")
duetos_stub_dll(riched32 0x10330000 "REExtendedRegisterClass,CreateTextServices")

# OpenGL32 (WGL + software GL 1.1..3.3, 512 KiB VA slot 0x10400000..0x1047FFFF)
# and Win32 game/app companion DLLs (Unity, Unreal, Steam, SDL2, WinRAR).
duetos_stub_dll(opengl32 0x10400000 "wglCreateContext,wglDeleteContext,wglMakeCurrent,wglGetCurrentContext,wglGetCurrentDC,wglGetProcAddress,wglShareLists,wglSwapBuffers,wglCopyContext,wglUseFontBitmapsA,wglUseFontBitmapsW,wglGetLayerPaletteEntries,wglRealizeLayerPalette,wglSwapLayerBuffers,wglCreateLayerContext,wglDescribeLayerPlane,wglSetLayerPaletteEntries,glClear,glClearColor,glClearDepth,glClearStencil,glViewport,glScissor,glEnable,glDisable,glIsEnabled,glGetError,glGetString,glGetStringi,glGetIntegerv,glGetFloatv,glGetDoublev,glGetBooleanv,glFlush,glFinish,glBegin,glEnd,glVertex2f,glVertex3f,glVertex4f,glVertex2i,glVertex2d,glVertex3d,glColor3f,glColor4f,glColor3ub,glColor4ub,glColor3fv,glColor4fv,glTexCoord2f,glTexCoord2fv,glNormal3f,glNormal3fv,glDrawArrays,glDrawElements,glGenTextures,glDeleteTextures,glBindTexture,glTexImage2D,glTexSubImage2D,glTexParameteri,glTexParameteriv,glTexParameterf,glTexParameterfv,glTexEnvi,glTexEnvf,glReadPixels,glPixelStorei,glMatrixMode,glLoadIdentity,glLoadMatrixf,glMultMatrixf,glOrtho,glFrustum,glPushMatrix,glPopMatrix,glTranslatef,glScalef,glRotatef,glFrontFace,glCullFace,glDepthFunc,glDepthMask,glDepthRange,glColorMask,glBlendFunc,glAlphaFunc,glShadeModel,glPolygonMode,glLineWidth,glPointSize,glHint,glPushAttrib,glPopAttrib,glReadBuffer,glDrawBuffer,glVertexPointer,glColorPointer,glTexCoordPointer,glNormalPointer,glEnableClientState,glDisableClientState,glIsTexture,glPolygonOffset,glStencilFunc,glStencilOp,glStencilMask,glRectf,glRasterPos2f,glDrawPixels,glCopyTexSubImage2D")
duetos_stub_dll(hid 0x10360000 "HidD_GetHidGuid,HidD_GetAttributes,HidD_GetPreparsedData,HidD_FreePreparsedData,HidP_GetCaps,HidP_GetButtonCaps,HidP_GetValueCaps,HidP_SetUsages,HidP_SetUsageValue,HidP_MaxDataListLength,HidP_GetData,HidD_GetProductString,HidD_GetManufacturerString,HidD_GetSerialNumberString,HidD_GetFeature,HidD_SetFeature,HidD_GetInputReport,HidD_SetOutputReport,HidD_FlushQueue,HidP_GetUsages,HidP_GetUsageValue,HidP_GetScaledUsageValue,HidP_MaxUsageListLength,HidP_GetLinkCollectionNodes,HidP_GetSpecificButtonCaps,HidP_GetSpecificValueCaps")
duetos_stub_dll(imm32 0x10370000 "ImmGetContext,ImmReleaseContext,ImmAssociateContext,ImmAssociateContextEx,ImmCreateContext,ImmDestroyContext,ImmGetCompositionStringA,ImmGetCompositionStringW,ImmSetCompositionStringA,ImmSetCompositionStringW,ImmSetCompositionWindow,ImmGetCompositionWindow,ImmSetCandidateWindow,ImmGetCandidateWindow,ImmGetCandidateListA,ImmGetCandidateListW,ImmGetOpenStatus,ImmSetOpenStatus,ImmGetConversionStatus,ImmSetConversionStatus,ImmNotifyIME,ImmGetDefaultIMEWnd,ImmIsIME,ImmGetIMEFileNameA,ImmGetIMEFileNameW,ImmGetDescriptionA,ImmGetDescriptionW,ImmSetCompositionFontA,ImmSetCompositionFontW,ImmGetProperty,ImmDisableIME")
duetos_stub_dll(msimg32 0x10380000 "AlphaBlend,TransparentBlt,GradientFill,vSetDdrawflag,DllInitialize")
duetos_stub_dll(powrprof 0x10390000 "SetSuspendState,CallNtPowerInformation,PowerRegisterSuspendResumeNotification,PowerUnregisterSuspendResumeNotification,PowerGetActiveScheme,PowerReadACValueIndex,PowerReadDCValueIndex,GetPwrCapabilities,IsPwrSuspendAllowed,IsPwrHibernateAllowed,IsPwrShutdownAllowed,PowerDeterminePlatformRole,PowerDeterminePlatformRoleEx")
duetos_stub_dll(xinput1_3 0x103A0000 "XInputGetState@2,XInputSetState@3,XInputGetCapabilities@4,XInputEnable@5,XInputGetDSoundAudioDeviceGuids@6,XInputGetBatteryInformation@7,XInputGetKeystroke@8,XInputGetStateEx@100,XInputWaitForGuideButton@101,XInputCancelGuideButtonWait@102,XInputPowerOffController@103")
duetos_stub_dll(gdiplus 0x103B0000 "GdiplusStartup,GdiplusShutdown,GdipAlloc,GdipFree,GdipCreateFromHDC,GdipDeleteGraphics,GdipSetSmoothingMode,GdipSetInterpolationMode,GdipSetPixelOffsetMode,GdipGraphicsClear,GdipCreatePen1,GdipDeletePen,GdipSetPenLineJoin,GdipSetPenEndCap,GdipSetPenStartCap,GdipCreateSolidFill,GdipCloneBrush,GdipDeleteBrush,GdipCreatePath,GdipDeletePath,GdipAddPathArc,GdipAddPathLine,GdipClosePathFigure,GdipDrawLine,GdipDrawLineI,GdipDrawRectangle,GdipDrawRectangleI,GdipDrawEllipse,GdipDrawEllipseI,GdipDrawPath,GdipFillRectangle,GdipFillRectangleI,GdipFillEllipse,GdipFillEllipseI,GdipFillPolygon,GdipFillPath,GdipCreateBitmapFromFile,GdipCreateBitmapFromStream,GdipCreateBitmapFromHBITMAP,GdipCreateBitmapFromScan0,GdipCreateHBITMAPFromBitmap,GdipCloneImage,GdipDisposeImage,GdipBitmapGetPixel,GdipBitmapSetPixel,GdipGetImageWidth,GdipGetImageHeight,GdipDrawImageRectI,GdipDrawImageI,GdipLoadImageFromFile,GdipLoadImageFromStream")
duetos_stub_dll(wldap32 0x103C0000 "ldap_err2string@22,ldap_first_entry@26,ldap_next_entry@27,ldap_get_dn@30,ldap_first_attribute@32,ldap_next_attribute@33,ldap_get_values_len@35,ldap_msgfree@41,ldap_unbind_s@46,ldap_search_s@50,ldap_simple_bind_s@60,ldap_value_free_len@79,ldap_init@143,ldap_memfree@200,ldap_set_option@211,ber_free@301")
duetos_stub_dll(faultrep 0x103D0000 "ReportFault,AddERExcludedApplicationA,AddERExcludedApplicationW")
duetos_stub_dll(vcruntime140_1 0x104C0000 "__CxxFrameHandler4=vcruntime140.__CxxFrameHandler4,__NLG_Dispatch2,__NLG_Return2")
duetos_stub_dll(rpcrt4 0x104D0000 "UuidCreate,UuidCreateSequential,UuidCreateNil,UuidToStringA,UuidToStringW,UuidFromStringA,UuidFromStringW,RpcStringFreeA,RpcStringFreeW,UuidIsNil,UuidEqual,UuidCompare,UuidHash,RpcRaiseException,RpcBindingFromStringBindingA,RpcBindingFromStringBindingW,RpcBindingFree,RpcStringBindingComposeA,RpcStringBindingComposeW,NdrClientCall2,NdrClientCall3,I_RpcExceptionFilter,MesBufferHandleReset,MesDecodeBufferHandleCreate,MesDecodeIncrementalHandleCreate,MesEncodeFixedBufferHandleCreate,MesEncodeIncrementalHandleCreate,MesHandleFree,NdrMesTypeAlignSize2,NdrMesTypeDecode2,NdrMesTypeEncode2,RpcBindingToStringBindingA,RpcBindingToStringBindingW,RpcStringBindingParseA,RpcStringBindingParseW")
duetos_stub_dll(d3dcompiler_47 0x104E0000 "D3DCompile,D3DCompile2,D3DCompileFromFile,D3DCreateBlob,D3DReflect,D3DDisassemble,D3DPreprocess,D3DStripShader,D3DGetBlobPart,DuetOS_D3DCompiler_PeekBlobMagic")
duetos_stub_dll(mmdevapi 0x104F0000 "DllGetClassObject,DllCanUnloadNow,ActivateAudioInterfaceAsync")
duetos_stub_dll(dnsapi 0x10500000 "DnsQuery_A,DnsQuery_W,DnsQuery_UTF8,DnsRecordListFree,DnsFree,DnsQueryConfig,DnsQueryConfigAllocEx,DnsValidateName_A,DnsValidateName_W,DnsNameCompare_A,DnsNameCompare_W")

# Clean-room open-source Steamworks API PE64 DLL (steam_api64.dll) with
# explicit .def aliases for Steamworks SDK v1.35..1.60 versioned exports.
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/generated_steam_api64_dll.h"
    COMMAND bash "${CMAKE_SOURCE_DIR}/userland/libs/steam_api/build.sh"
            "${CMAKE_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/generated_steam_api64_dll.h"
    DEPENDS
        "${CMAKE_SOURCE_DIR}/userland/libs/steam_api/steam_api.c"
        "${CMAKE_SOURCE_DIR}/userland/libs/steam_api/steam_api.def"
        "${CMAKE_SOURCE_DIR}/userland/libs/steam_api/build.sh"
        ${DUETOS_DLL_HEADERS}
        "${DUETOS_EMBED_BLOB_SCRIPT}"
    COMMENT "Compiling + embedding steam_api64.dll (clean-room offline Steamworks PE64)"
    VERBATIM)
list(APPEND DUETOS_KERNEL_SHARED_SOURCES "${CMAKE_CURRENT_BINARY_DIR}/generated_steam_api64_dll.h")

duetos_stub_dll(shcore 0x10530000 "GetDpiForMonitor,SetProcessDpiAwareness,GetProcessDpiAwareness,GetScaleFactorForMonitor,RegisterScaleChangeEvent,UnregisterScaleChangeEvent")
duetos_stub_dll(avrt 0x10540000 "AvSetMmThreadCharacteristicsW,AvSetMmThreadCharacteristicsA,AvSetMmThreadPriority,AvRevertMmThreadCharacteristics,AvSetMmMaxThreadCharacteristicsW")
duetos_stub_dll(uiautomationcore 0x10550000 "UiaClientsAreListening,UiaDisconnectAllProviders,UiaDisconnectProvider,UiaHostProviderFromHwnd,UiaReturnRawElementProvider,UiaRaiseAutomationEvent,UiaRaiseAutomationPropertyChangedEvent,UiaRaiseStructureChangedEvent,UiaRaiseNotificationEvent,UiaGetReservedNotSupportedValue,UiaGetReservedMixedAttributeValue,UiaLookupId")

# msi.dll + msiexec.exe (Windows Installer subset). Both link against import
# libraries this build leaves behind, so they depend on those DLL headers.
duetos_embed_blob(generated_msi_dll.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msi-dll.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi.c"
    EXTRA_DEPS
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_util.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_cfb.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_db.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_cab.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_plan.h"
        "${CMAKE_SOURCE_DIR}/userland/libs/msi/msi_install.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_advapi32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_shell32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_ntdll_dll.h"
    COMMENT "Compiling + embedding msi.dll (per-user Windows Installer subset)")
duetos_embed_blob(generated_msiexec_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-msiexec.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/msiexec/msiexec.c"
    EXTRA_DEPS "${CMAKE_CURRENT_BINARY_DIR}/generated_msi_dll.h"
    COMMENT "Compiling + embedding msiexec.exe")

# DirectX peripheral DLLs v0 — input/audio/2D-blit/Direct2D/DirectWrite.
# Each is a real COM-vtable implementation that satisfies game/runtime
# probes; audio path is silent for now (HDA mixer not wired through).
duetos_stub_dll(dinput8 0x10270000 "DirectInput8Create")
duetos_stub_dll(xinput1_4 0x10280000 "XInputGetState,XInputSetState,XInputGetCapabilities,XInputGetBatteryInformation,XInputGetKeystroke,XInputEnable")
duetos_stub_dll(xaudio2_8 0x10290000 "XAudio2Create,CreateAudioReverb,CreateAudioVolumeMeter")
duetos_stub_dll(dsound 0x102A0000 "DirectSoundCreate,DirectSoundCreate8,DirectSoundEnumerateA,DirectSoundEnumerateW,GetDeviceID")
duetos_stub_dll(ddraw 0x102B0000 "DirectDrawCreate,DirectDrawCreateEx,DirectDrawEnumerateA,DirectDrawEnumerateW")
duetos_stub_dll(d2d1 0x102C0000 "D2D1CreateFactory")
duetos_stub_dll(dwrite 0x102D0000 "DWriteCreateFactory")

# HLSL compiler — userland d3dcompiler.dll. Real lex + parse + emit
# of a tiny HLSL subset; produces a deterministic DXBC-shaped blob.
# See userland/libs/d3dcompiler/d3dcompiler.c.
duetos_stub_dll(d3dcompiler 0x102E0000 "D3DCompile,D3DCompile2,D3DCreateBlob,D3DReflect,D3DDisassemble,DuetOS_D3DCompiler_PeekBlobMagic")

# vulkan-1.dll - Win32 PE library that any Vulkan-using game / app
# imports as `vulkan-1.dll`. The directory + .c basename use the
# underscore form (`vulkan_1`) because bash dollar-substitution in
# build-stub-dll.sh chokes on dashes; the 4th arg to the macro
# overrides the OUTPUT BASENAME so the embedded PE file is named
# `vulkan-1.dll` exactly. v0 surface: lifecycle (Create/Destroy
# instance/device, GetDeviceQueue, *WaitIdle), enumeration, version
# query, GetInstanceProcAddr / GetDeviceProcAddr string lookup,
# DuetOS_Vk_GetStatsCounter diagnostic accessor.
# comtest.dll — minimal COM in-proc server for testing the
# DLL-backed CoCreateInstance path. Exports DllGetClassObject +
# DllCanUnloadNow for CLSID_ComTest.
duetos_stub_dll(comtest 0x10300000 "DllGetClassObject,DllCanUnloadNow")

duetos_stub_dll(vulkan_1 0x102F0000 "vkCreateInstance,vkDestroyInstance,vkEnumeratePhysicalDevices,vkEnumeratePhysicalDeviceGroups,vkEnumeratePhysicalDeviceGroupsKHR,vkGetPhysicalDeviceToolProperties,vkGetPhysicalDeviceToolPropertiesEXT,vkGetPhysicalDeviceExternalBufferProperties,vkGetPhysicalDeviceExternalBufferPropertiesKHR,vkGetPhysicalDeviceExternalFenceProperties,vkGetPhysicalDeviceExternalFencePropertiesKHR,vkGetPhysicalDeviceExternalSemaphoreProperties,vkGetPhysicalDeviceExternalSemaphorePropertiesKHR,vkGetPhysicalDeviceSparseImageFormatProperties,vkGetPhysicalDeviceSparseImageFormatProperties2,vkGetPhysicalDeviceSparseImageFormatProperties2KHR,vkGetPhysicalDevicePresentRectanglesKHR,vkCreateDevice,vkDestroyDevice,vkGetDeviceQueue,vkGetDeviceQueue2,vkDeviceWaitIdle,vkQueueWaitIdle,vkEnumerateInstanceVersion,vkEnumerateInstanceExtensionProperties,vkEnumerateInstanceLayerProperties,vkEnumerateDeviceExtensionProperties,vkEnumerateDeviceLayerProperties,vkGetInstanceProcAddr,vkGetDeviceProcAddr,vkGetPhysicalDeviceProperties,vkGetPhysicalDeviceProperties2,vkGetPhysicalDeviceProperties2KHR,vkGetPhysicalDeviceFeatures,vkGetPhysicalDeviceFeatures2,vkGetPhysicalDeviceFeatures2KHR,vkGetPhysicalDeviceMemoryProperties,vkGetPhysicalDeviceMemoryProperties2,vkGetPhysicalDeviceMemoryProperties2KHR,vkGetPhysicalDeviceQueueFamilyProperties,vkGetPhysicalDeviceQueueFamilyProperties2,vkGetPhysicalDeviceQueueFamilyProperties2KHR,vkGetPhysicalDeviceFormatProperties,vkGetPhysicalDeviceFormatProperties2,vkGetPhysicalDeviceFormatProperties2KHR,vkGetPhysicalDeviceImageFormatProperties,vkGetPhysicalDeviceImageFormatProperties2,vkGetPhysicalDeviceImageFormatProperties2KHR,vkCreateWin32SurfaceKHR,vkDestroySurfaceKHR,vkGetPhysicalDeviceSurfaceSupportKHR,vkGetPhysicalDeviceWin32PresentationSupportKHR,vkGetPhysicalDeviceSurfaceCapabilitiesKHR,vkGetPhysicalDeviceSurfaceCapabilities2KHR,vkGetPhysicalDeviceSurfaceFormatsKHR,vkGetPhysicalDeviceSurfaceFormats2KHR,vkGetPhysicalDeviceSurfacePresentModesKHR,vkCreateSwapchainKHR,vkDestroySwapchainKHR,vkGetSwapchainImagesKHR,vkAcquireNextImageKHR,vkQueuePresentKHR,vkCreateImageView,vkDestroyImageView,vkCreateFramebuffer,vkDestroyFramebuffer,vkCreateFence,vkDestroyFence,vkWaitForFences,vkResetFences,vkGetFenceStatus,vkCreateSemaphore,vkDestroySemaphore,vkCreateSampler,vkDestroySampler,vkCreatePipelineCache,vkDestroyPipelineCache,vkGetPipelineCacheData,vkMergePipelineCaches,vkFlushMappedMemoryRanges,vkInvalidateMappedMemoryRanges,vkGetBufferMemoryRequirements,vkGetBufferMemoryRequirements2,vkGetBufferMemoryRequirements2KHR,vkGetImageMemoryRequirements,vkGetImageMemoryRequirements2,vkGetImageMemoryRequirements2KHR,vkGetImageSubresourceLayout,vkFreeCommandBuffers,vkResetCommandBuffer,vkResetCommandPool,vkCmdBeginRenderPass,vkCmdEndRenderPass,vkCmdNextSubpass,vkCmdDrawIndexed,vkCmdSetViewport,vkCmdSetScissor,vkCmdCopyBuffer,vkCmdCopyBufferToImage,vkCmdPipelineBarrier,vkCmdPushConstants,DuetOS_Vk_GetStatsCounter,DuetOS_Vk_ClearFramebufferRgba,DuetOS_Vk_CreateSurface,DuetOS_Vk_DestroySurface,DuetOS_Vk_Present,vkCreateShaderModule,vkDestroyShaderModule,vkAllocateMemory,vkFreeMemory,vkCreateBuffer,vkDestroyBuffer,vkBindBufferMemory,vkMapMemory,vkUnmapMemory,vkCreateImage,vkDestroyImage,vkBindImageMemory,vkCreateCommandPool,vkDestroyCommandPool,vkAllocateCommandBuffers,vkBeginCommandBuffer,vkEndCommandBuffer,vkCmdClearColorImage,vkQueueSubmit,vkCreatePipelineLayout,vkDestroyPipelineLayout,vkCreateRenderPass,vkDestroyRenderPass,vkCreateGraphicsPipelines,vkCreateComputePipelines,vkDestroyPipeline,vkCmdBindPipeline,vkCmdDraw,vkCmdDispatch,vkCmdBindVertexBuffers,vkCmdBindIndexBuffer,vkUpdateDescriptorSets,vkCreateDescriptorSetLayout,vkDestroyDescriptorSetLayout,vkCreateDescriptorPool,vkDestroyDescriptorPool,vkAllocateDescriptorSets,vkCmdBindDescriptorSets" "vulkan-1")


# delayload_pe.exe — proves the loader binds data directory 13
# (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT). mingw's ld cannot emit that
# directory, so this fixture is built the cxxeh_pe way: clang
# --target=x86_64-pc-windows-msvc + lld-link /delayload:user32.dll
# against our own kernel32.lib / user32.lib. Must come after the
# user32 stub-DLL rule so that import lib exists.
duetos_embed_blob(generated_delayload_pe.h
    SCRIPT  "${CMAKE_SOURCE_DIR}/tools/build/build-delayload-pe.sh"
    SRC     "${CMAKE_SOURCE_DIR}/userland/apps/delayload_pe/delayload_pe.c"
    EXTRA_DEPS
        "${CMAKE_CURRENT_BINARY_DIR}/generated_kernel32_dll.h"
        "${CMAKE_CURRENT_BINARY_DIR}/generated_user32_dll.h"
    COMMENT "Compiling + embedding delayload_pe.exe (lld-link /delayload)")


# ----------------------------------------------------------------------------
# KARL — Kernel Address Randomized Link (OpenBSD-style).
#
# When ON, the per-TU object order passed to the linker is randomized using
# tools/build/karl-shuffle.py. The shuffle is seeded so a given build is
# reproducible (DUETOS_KARL_SEED env var pins it; otherwise we draw a value
# at configure time), but two cleanly-configured builds with different seeds
# produce kernels whose function VAs do NOT match. KARL complements KASLR:
# KASLR randomizes the BASE on every boot, KARL randomizes the OFFSETS
# inside the binary on every build. A single function-pointer leak no
# longer derandomizes the rest of the image.
#
# Constraints the shuffle respects:
#   - .text.boot / .rodata.boot / .bss.boot all come from one TU (boot.S)
#     and are filtered into their own sections by the linker script, so a
#     shuffle of the input list cannot move them across .text.
#   - The linker script's ENTRY(_start) resolves the entry point by symbol
#     after link, so the boot.S object's link-position is irrelevant.
#   - C++ static-constructor ordering is governed by `.init_array.NNN`
#     priority slots in the linker script (KEEP'd in priority order); the
#     KERNEL_INITCALL macro registers each callback into an explicit phase
#     enum + RunPhase() dispatcher — no source-order coupling there either.
#   - The symbols TU pin (`symbols_stub.cpp` / `symbols_generated.cpp`) and
#     the kernel-blob TU stay at the tail of the source list because the
#     `add_executable` calls below append them AFTER the shuffled list.
#     That preserves the two-stage symbol-table contract documented at
#     the top of this file.
# ----------------------------------------------------------------------------
option(DUETOS_KARL "Enable KARL: randomize kernel-object link order per build" OFF)

if(DUETOS_KARL)
    set(_karl_seed "$ENV{DUETOS_KARL_SEED}")
    if(_karl_seed STREQUAL "")
        # No explicit seed — draw one at configure time. string(RANDOM) is
        # deterministic only within a single configure run, so a `--fresh`
        # reconfigure picks a new value (intentional: we want the kernel to
        # actually re-randomize across builds).
        string(RANDOM LENGTH 9 ALPHABET "0123456789" _karl_seed)
        # Strip a leading zero if present so the seed parses as a clean
        # base-10 integer in the Python helper.
        string(REGEX REPLACE "^0+" "" _karl_seed "${_karl_seed}")
        if(_karl_seed STREQUAL "")
            set(_karl_seed "1")
        endif()
    endif()
    set(DUETOS_KARL_BUILD_SEED "${_karl_seed}")
    set(DUETOS_KARL_SEED_RECORD "${CMAKE_CURRENT_BINARY_DIR}/karl-seed.txt")
    set(DUETOS_KARL_SHUFFLE_SCRIPT "${CMAKE_SOURCE_DIR}/tools/build/karl-shuffle.py")

    # Pipe the source list into karl-shuffle.py via a temp file, collect
    # the shuffled list back, and replace DUETOS_KERNEL_SHARED_SOURCES
    # with it. Configure-time work so the generator (Ninja) sees a stable
    # order on every incremental build until configure runs again.
    string(REPLACE ";" "\n" _karl_stdin "${DUETOS_KERNEL_SHARED_SOURCES}")
    set(_karl_tmp "${CMAKE_CURRENT_BINARY_DIR}/karl-input.txt")
    file(WRITE "${_karl_tmp}" "${_karl_stdin}\n")
    execute_process(
        COMMAND python3 "${DUETOS_KARL_SHUFFLE_SCRIPT}"
                --seed "${DUETOS_KARL_BUILD_SEED}"
                --record "${DUETOS_KARL_SEED_RECORD}"
        INPUT_FILE "${_karl_tmp}"
        OUTPUT_VARIABLE _karl_stdout
        RESULT_VARIABLE _karl_rc
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT _karl_rc EQUAL 0)
        message(FATAL_ERROR
            "KARL shuffle failed (rc=${_karl_rc}). seed=${DUETOS_KARL_BUILD_SEED}\n"
            "Output: ${_karl_stdout}")
    endif()
    string(REPLACE "\n" ";" DUETOS_KERNEL_SHARED_SOURCES "${_karl_stdout}")
    # Remove any empty trailing element from the split.
    list(REMOVE_ITEM DUETOS_KERNEL_SHARED_SOURCES "")
    list(LENGTH DUETOS_KERNEL_SHARED_SOURCES _karl_count)
    message(STATUS "KARL enabled — link order randomized (seed=${DUETOS_KARL_BUILD_SEED}, ${_karl_count} sources). Record: ${DUETOS_KARL_SEED_RECORD}")
else()
    set(DUETOS_KARL_BUILD_SEED "0")
endif()

set(DUETOS_KERNEL_LINKER_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/arch/x86_64/linker.ld")

# Shared link flags — applied identically to both stages so the symbol
# addresses extracted from stage 1 are valid for stage 2.
function(duetos_apply_kernel_link_flags target)
    target_link_options(${target} PRIVATE
        -T${DUETOS_KERNEL_LINKER_SCRIPT}
        -Wl,--gc-sections
        -Wl,--no-undefined
        -Wl,-n
    )
    set_target_properties(${target} PROPERTIES
        LINK_DEPENDS "${DUETOS_KERNEL_LINKER_SCRIPT}"
    )
endfunction()

# ----------------------------------------------------------------------------
# Stage 1: kernel with a stub symbol table. Throwaway — only exists so
# gen-symbols.sh has a linked ELF to read addresses out of.
#
# IMPORTANT: `symbols_stub.cpp` MUST be the last source in this list so
# the linker places its (near-empty) .rodata contribution at the very
# end of .rodata. The stage-2 kernel swaps in `symbols_generated.cpp`
# in the same trailing slot; rodata grows tail-ward and every other
# symbol's VA is preserved.
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# Rust leaf targets.
#
# Subsystem crates are Rust rlibs; `kernel/rust` is the single staticlib
# link unit that depends on them. This avoids duplicate core/alloc runtime
# objects when more than one Rust subsystem is linked into the C++ kernel.
#
# Adding a new Rust crate: add it to the root Cargo workspace, add it as a
# dependency of `kernel/rust/Cargo.toml`, add its hand-written C header to
# the include list below, then expose C++ wrappers through the owning
# subsystem directory.
# ----------------------------------------------------------------------------
add_subdirectory(rust)

set(USBCLASS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/usb/class_rust/include")
set(USBHID_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/usb/hid_rust/include")
set(DUETFS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fs/duetfs/include")
set(NETPARSERS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/net/parsers_rust/include")
set(MSCSCSI_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/usb/msc_scsi_rust/include")
set(IMGMETA_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/util/img_meta_rust/include")
set(EXECMETA_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/loader/exec_meta_rust/include")
# Skeleton crates — no current C++ caller, but the include dirs
# stay on the search path so the FFI headers are reachable the
# instant a caller appears.
set(NTFS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fs/ntfs_rust/include")
set(EXFAT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fs/exfat_rust/include")
set(EXT4_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/fs/ext4_rust/include")
set(ACPIRUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/acpi/acpi_rust/include")
set(SMBIOSRUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/arch/x86_64/smbios_rust/include")
set(PCICAPS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/pci/caps_rust/include")
set(MULTIBOOT2RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/mm/multiboot2_rust/include")
set(WIFI80211_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/net/wifi80211_rust/include")
set(HCIRUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/net/hci_rust/include")
set(TLSRUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/net/tls_rust/include")
set(VTRUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/util/vt_parser_rust/include")
set(NVIDIA_GSP_FW_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/gpu/nvidia_gsp_fw_rust/include")
set(AMD_GFX_FW_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/gpu/amd_gfx_fw_rust/include")
set(BCM43XX_FW_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/net/bcm43xx_fw_rust/include")
set(RTL88XX_FW_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/net/rtl88xx_fw_rust/include")
set(IWLWIFI_FW_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/net/iwlwifi_fw_rust/include")
set(DMAR_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/iommu/dmar_rust/include")
set(IVRS_RUST_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/drivers/iommu/ivrs_rust/include")

# Stage 1 needs a stub `kernel_elf_blob` so ramfs.cpp's references
# to kBinKernelElfBytes / kBinKernelElfBytes_len link cleanly.
# Stage 2 swaps in the real (or zero-len) blob populated by
# DUETOS_INSTALLER_KERNEL_EMBED. (DUETOS_KERNEL_BLOB_GEN is also
# referenced below for the stage-2 emit; set both here.)
set(DUETOS_KERNEL_BLOB_GEN "${CMAKE_SOURCE_DIR}/tools/build/gen-kernel-blob.sh")
set(DUETOS_KERNEL_BLOB_STAGE1_S "${CMAKE_CURRENT_BINARY_DIR}/kernel_elf_blob_stage1_stub.S")
add_custom_command(
    OUTPUT "${DUETOS_KERNEL_BLOB_STAGE1_S}"
    COMMAND "${DUETOS_KERNEL_BLOB_GEN}"
            "${DUETOS_KERNEL_BLOB_STAGE1_S}"
            "--empty"
    DEPENDS "${DUETOS_KERNEL_BLOB_GEN}"
    COMMENT "Generating stage-1 kernel-blob stub (always empty — stage 2 swaps in the real one)"
    VERBATIM)

# ----------------------------------------------------------------------------
# The shared objects. Both stages link the same objects, so each source is
# compiled once, in this library.
#
# Every include directory, definition and option of the kernel goes on
# duetos-kernel-config: the library and the two stages (for the files of their
# own) take their flags from there. A flag set on duetos-kernel or
# duetos-kernel-stage1 would reach two files only; the check at the end of the
# option blocks and tools/test/test-kernel-compile-once-contract.py refuse it.
#
# On the link line the objects come in the order of the source list (KARL
# shuffles that list), and the files of a stage come after them.
# ----------------------------------------------------------------------------
add_library(duetos-kernel-config INTERFACE)
target_include_directories(duetos-kernel-config INTERFACE
    "${USBCLASS_INCLUDE_DIR}"
    "${USBHID_INCLUDE_DIR}"
    "${DUETFS_INCLUDE_DIR}"
    "${NETPARSERS_INCLUDE_DIR}"
    "${MSCSCSI_INCLUDE_DIR}"
    "${IMGMETA_INCLUDE_DIR}"
    "${EXECMETA_INCLUDE_DIR}"
    "${NTFS_INCLUDE_DIR}"
    "${EXFAT_INCLUDE_DIR}"
    "${EXT4_INCLUDE_DIR}"
    "${ACPIRUST_INCLUDE_DIR}"
    "${SMBIOSRUST_INCLUDE_DIR}"
    "${PCICAPS_INCLUDE_DIR}"
    "${MULTIBOOT2RUST_INCLUDE_DIR}"
    "${WIFI80211_INCLUDE_DIR}"
    "${HCIRUST_INCLUDE_DIR}"
    "${TLSRUST_INCLUDE_DIR}"
    "${VTRUST_INCLUDE_DIR}"
    "${NVIDIA_GSP_FW_RUST_INCLUDE_DIR}"
    "${AMD_GFX_FW_RUST_INCLUDE_DIR}"
    "${BCM43XX_FW_RUST_INCLUDE_DIR}"
    "${RTL88XX_FW_RUST_INCLUDE_DIR}"
    "${IWLWIFI_FW_RUST_INCLUDE_DIR}"
    "${DMAR_RUST_INCLUDE_DIR}"
    "${IVRS_RUST_INCLUDE_DIR}"
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}
)

add_library(duetos-kernel-objects OBJECT ${DUETOS_KERNEL_SHARED_SOURCES})
target_link_libraries(duetos-kernel-objects PRIVATE duetos-kernel-config)
add_dependencies(duetos-kernel-objects ${DUETOS_KERNEL_RUST_TARGET} duetos-service-package-data)

# The build time is the last object to be made; both stages link the same one.
include("${CMAKE_SOURCE_DIR}/cmake/DuetOSBuildDate.cmake")
duetos_add_build_date(duetos-kernel-build-date
    DEPENDS
        $<TARGET_OBJECTS:duetos-kernel-objects>
        "${DUETOS_KERNEL_RUST_STATIC_LIB}"
        "${DUETOS_KERNEL_LINKER_SCRIPT}"
        "${DUETOS_KERNEL_BLOB_GEN}"
        "${CMAKE_SOURCE_DIR}/tools/build/gen-symbols.sh"
        "${CMAKE_CURRENT_SOURCE_DIR}/util/symbols_stub.cpp"
)
target_link_libraries(duetos-kernel-build-date PRIVATE duetos-kernel-config)
add_dependencies(duetos-kernel-build-date ${DUETOS_KERNEL_RUST_TARGET})

add_executable(duetos-kernel-stage1
    $<TARGET_OBJECTS:duetos-kernel-objects>
    $<TARGET_OBJECTS:duetos-kernel-build-date>
    util/symbols_stub.cpp
    "${DUETOS_KERNEL_BLOB_STAGE1_S}"
)
target_link_libraries(duetos-kernel-stage1 PRIVATE duetos-kernel-config "${DUETOS_KERNEL_RUST_STATIC_LIB}")
add_dependencies(duetos-kernel-stage1 ${DUETOS_KERNEL_RUST_TARGET})
add_dependencies(duetos-kernel-stage1 duetos-service-package-data)
set_target_properties(duetos-kernel-stage1 PROPERTIES
    OUTPUT_NAME "duetos-kernel-stage1.elf"
    # Stage 1 is internal plumbing — don't install or package it.
    EXCLUDE_FROM_ALL FALSE
)
duetos_apply_kernel_link_flags(duetos-kernel-stage1)

# ----------------------------------------------------------------------------
# Generate symbols_generated.cpp from the stage-1 ELF.
#
# gen-symbols.sh reads every higher-half function symbol, resolves
# addr -> (file, line) via addr2line, and emits a sorted-by-address
# `{addr, size, line, name, file}` table. The resulting TU is what the
# stage-2 kernel links against.
# ----------------------------------------------------------------------------
set(DUETOS_SYMBOLS_GENERATED "${CMAKE_CURRENT_BINARY_DIR}/symbols_generated.cpp")

add_custom_command(
    OUTPUT "${DUETOS_SYMBOLS_GENERATED}"
    COMMAND "${CMAKE_SOURCE_DIR}/tools/build/gen-symbols.sh"
            "$<TARGET_FILE:duetos-kernel-stage1>"
            "${DUETOS_SYMBOLS_GENERATED}"
            "${CMAKE_SOURCE_DIR}"
    DEPENDS duetos-kernel-stage1 "${CMAKE_SOURCE_DIR}/tools/build/gen-symbols.sh"
    COMMENT "Extracting kernel symbol table from stage-1 ELF"
    VERBATIM
)

# ----------------------------------------------------------------------------
# Optional: embed the stage-1 kernel ELF bytes into stage 2 so the disk
# installer can write a real /system/boot/duetos-kernel.elf onto the
# freshly-formatted system partition. Off by default — embedding ~10 MiB
# roughly doubles the kernel image size (and therefore the ISO + the
# memory GRUB loads at boot time). Operators who want a fully self-
# installable image enable this; iteration loops keep the cost off.
#
# Implementation note: `.incbin` is processed by the assembler in
# constant time, no matter how big the file. A constexpr u8 array
# literal would balloon compile time linearly with file size.
# ----------------------------------------------------------------------------
option(DUETOS_INSTALLER_KERNEL_EMBED
    "Embed stage-1 kernel.elf bytes for the disk installer (doubles kernel size)" OFF)

set(DUETOS_KERNEL_BLOB_S "${CMAKE_CURRENT_BINARY_DIR}/kernel_elf_blob.S")
if(DUETOS_INSTALLER_KERNEL_EMBED)
    add_custom_command(
        OUTPUT "${DUETOS_KERNEL_BLOB_S}"
        COMMAND "${DUETOS_KERNEL_BLOB_GEN}"
                "${DUETOS_KERNEL_BLOB_S}"
                "$<TARGET_FILE:duetos-kernel-stage1>"
        DEPENDS duetos-kernel-stage1 "${DUETOS_KERNEL_BLOB_GEN}"
        COMMENT "Generating .incbin blob for stage-1 kernel ELF (installer kernel-embed enabled)"
        VERBATIM)
else()
    # Off path: emit a trivial blob with len = 0 so the symbols
    # exist for the linker but the installer detects "no embedded
    # kernel.elf" and prints the staging-required note.
    add_custom_command(
        OUTPUT "${DUETOS_KERNEL_BLOB_S}"
        COMMAND "${DUETOS_KERNEL_BLOB_GEN}"
                "${DUETOS_KERNEL_BLOB_S}"
                "--empty"
        DEPENDS "${DUETOS_KERNEL_BLOB_GEN}"
        COMMENT "Generating empty installer kernel-embed stub (DUETOS_INSTALLER_KERNEL_EMBED=OFF)"
        VERBATIM)
endif()

# ----------------------------------------------------------------------------
# Stage 2: final kernel. Same objects as stage 1, but the stub is
# replaced by the generated TU. The generated TU defines the same
# three extern "C" symbols the resolver looks up, now populated with
# real data.
# ----------------------------------------------------------------------------
add_executable(duetos-kernel
    $<TARGET_OBJECTS:duetos-kernel-objects>
    $<TARGET_OBJECTS:duetos-kernel-build-date>
    "${DUETOS_SYMBOLS_GENERATED}"
    "${DUETOS_KERNEL_BLOB_S}"
)
target_link_libraries(duetos-kernel PRIVATE duetos-kernel-config "${DUETOS_KERNEL_RUST_STATIC_LIB}")
add_dependencies(duetos-kernel ${DUETOS_KERNEL_RUST_TARGET})
add_dependencies(duetos-kernel duetos-service-package-data)

# util/build_config.h kLabBuild (top-level DUETOS_LAB_BUILD option). Kernel
# image targets only: userland DLLs built from this file stay freestanding and
# do not rebuild when the knob flips.
target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_LAB_BUILD=$<BOOL:${DUETOS_LAB_BUILD}>)
target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_IMAGE_EPOCH=${DUETOS_IMAGE_EPOCH}ULL)

# Deliberate-panic build flag, consumed by kernel_main and triggered
# by tools/debug/test-panic.sh. OFF for normal builds — the demo panic
# halts the kernel on purpose and must not ship in a release preset.
option(DUETOS_PANIC_DEMO "Insert a deliberate Panic() at end of kernel_main (test-panic.sh)" OFF)
if(DUETOS_PANIC_DEMO)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_PANIC_DEMO=1)
endif()

# Turn on Intel VT-d translation at boot (RTADDR + GCMD.TE +
# context-cache + IOTLB invalidate) for every DMA Remapping
# Hardware Unit reported by the ACPI DMAR table. With identity-
# passthrough page tables (slice 27c) the IOMMU translates every
# IOVA back to itself, so existing DMA continues to work — the
# kernel just gains the ability to refuse a future DMA from
# unknown source-id (slice 28+ wires that part).
#
# ON by default: the VT-d path builds a full identity map (IOVA == phys
# for 0..512 GiB), so every existing driver's physical-address DMA keeps
# working unchanged while a buggy/malicious device is confined to the
# mapped range — the DMA-protection the hardware-safety contract calls
# for. Safe to default on because (a) the enable no-ops cleanly when no
# DMAR table is present (QEMU without `-device intel-iommu`, machines
# without VT-d), (b) a failed enable logs + leaves translation off rather
# than wedging, and (c) `iommu=off` on the kernel cmdline is the boot-time
# escape hatch if a real-hardware regression is suspected.
# tools/test/iommu-smoke.sh / DUETOS_IOMMU_DEVICE=1 tools/qemu/run.sh
# exercise it under QEMU's `-device intel-iommu`.
option(DUETOS_IOMMU_ENABLE "Enable Intel VT-d translation at boot (RTADDR + GCMD.TE)" ON)
if(DUETOS_IOMMU_ENABLE)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_IOMMU_ENABLE=1)
endif()

# Strict-mode companion to DUETOS_IOMMU_ENABLE: when ON, a failed
# IOMMU enable at boot PANICS the kernel instead of silently
# leaving translation off.
#
# Without this flag, an enable failure today logs a warning and
# continues — useful for development (you don't lose the boot just
# because intel-iommu wasn't plugged into the QEMU command). For
# production, the gentler behaviour is a foot-gun: a deployment
# that THINKS it has IOMMU defense but actually doesn't is
# worse than one that knows it has none. Set this flag in any
# release build that depends on the IOMMU for its threat model.
#
# Matrix:
#   ENABLE=OFF, REQUIRE=*    : translation off, no enable attempted (dev)
#   ENABLE=ON,  REQUIRE=OFF  : try to enable, log + continue on failure
#   ENABLE=ON,  REQUIRE=ON   : try to enable, PANIC on failure (release)
option(DUETOS_IOMMU_REQUIRE "Panic at boot if IOMMU enable was requested but failed" OFF)
if(DUETOS_IOMMU_REQUIRE)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_IOMMU_REQUIRE=1)
endif()

# Deliberate stack-smash build flag. Enables a small in-kernel_main
# block that overruns a local array past its stack canary, forcing
# __stack_chk_fail to fire on return. Intended for verifying the
# canary infrastructure works end-to-end; OFF for normal builds.
option(DUETOS_CANARY_DEMO "Insert a deliberate stack smash at end of kernel_main (verifies stack-canary panic path)" OFF)
if(DUETOS_CANARY_DEMO)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_CANARY_DEMO=1)
endif()

# Red-team attack-simulation flag. Runs the AttackSim suite once
# at the end of kernel_main, exercising every runtime-checker
# detector by performing the attack a rootkit would and
# verifying the detector catches it. OFF for normal boot — the
# simulations escalate the security guard to Enforce mode and
# the block write-guard to Deny, which would poison every
# subsequent image load / sensitive-LBA write for the session.
option(DUETOS_ATTACK_SIM "Run the AttackSim red-team suite at end of kernel_main" OFF)
if(DUETOS_ATTACK_SIM)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_ATTACK_SIM=1)
endif()

# Test-only DRSH listener used by the host attack harness. Normal builds keep
# remote access off until an admin sets a password and runs `drshd start`.
option(DUETOS_DRSH_AUTOSTART "Start DRSH on port 4322 with the test password (attack harness only)" OFF)
if(DUETOS_DRSH_AUTOSTART)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_DRSH_AUTOSTART=1)
endif()

# Test-only Bluetooth H:4 UART controller autostart on COM2 (0x2F8) used by
# tools/qemu/bt-uart-smoke.sh. Normal builds keep COM2 untouched; production
# attach is via `bt uart <io-base> <baud> [target-baud]`. Conflicts with
# DUETOS_GDB_SERVER which also owns COM2.
option(DUETOS_BTUART_COM2_AUTOSTART "Test fixture: attach a Bluetooth H:4 controller on COM2 at boot" OFF)
if(DUETOS_BTUART_COM2_AUTOSTART)
    if(DUETOS_GDB_SERVER OR DUETOS_GDB_DEMO)
        message(FATAL_ERROR "DUETOS_BTUART_COM2_AUTOSTART uses COM2 (0x2F8), which conflicts with DUETOS_GDB_SERVER; configure with -DDUETOS_GDB_SERVER=OFF -DDUETOS_GDB_DEMO=OFF")
    endif()
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_BTUART_COM2_AUTOSTART=1)
endif()


# Deliberate-CPU-exception build flag, consumed by kernel_main and
# triggered by tools/debug/test-trap.sh. Executes `ud2` to take a #UD fault
# so the trap dispatcher's crash-dump path can be verified end-to-end
# (extractable BEGIN/END record, symbolized RIP, backtrace). OFF for
# normal builds.
option(DUETOS_TRAP_DEMO "Execute ud2 at end of kernel_main to take #UD (test-trap.sh)" OFF)
if(DUETOS_TRAP_DEMO)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_TRAP_DEMO=1)
endif()

# DUETOS_INJECT_DOMAIN_FAULT - compile the synthetic "selftest.inject"
# fault domain (kernel/test/inject_domain_fault.cpp). Inert unless the
# kernel boots with `smoke=domain-fault`, which faults inside an
# extable-bound region and requires the heartbeat to dump and restart the
# domain (tools/test/profile-boot-smoke.sh domain-fault). OFF by default,
# so no shipped image carries a deliberate-fault function; the CI
# domain-fault leg configures it ON in its own build dir.
option(DUETOS_INJECT_DOMAIN_FAULT "Build the selftest.inject extable->domain-dump->restart fixture (smoke=domain-fault)" OFF)
if(DUETOS_INJECT_DOMAIN_FAULT)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_INJECT_DOMAIN_FAULT=1)
endif()

# DUETOS_GDB_SERVER — wire COM2 to the in-kernel GDB Remote
# Serial Protocol server (kernel/diag/gdb_server.{h,cpp}). When
# ON, int3 (#BP) and #DB in kernel code route to the GDB stop
# loop instead of the existing log-and-continue path; the
# kernel halts until an external debugger attached to QEMU's
# COM2 → tcp::1234 issues `c` / `D` / `k`. When OFF, the
# server stays dormant and int3 is recoverable as before —
# IMPORTANT because a server-wired build with no debugger
# attached would hang on any int3.
#
# Default-ON in the x86_64-debug preset (CMakePresets.json):
# debug builds are dev-loop builds where you might want to
# attach at any moment, so paying the trivial COM2-init cost
# is worth it. Release builds keep it OFF.
option(DUETOS_GDB_SERVER "Wire COM2 to the in-kernel GDB server (live debug via tcp::1234)" OFF)
if(DUETOS_GDB_SERVER)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_GDB_SERVER=1)
endif()

# DUETOS_GDB_DEMO — fire `int3` at end of kernel_main so an
# external GDB session can exercise the attach + inspect +
# continue cycle. Implies DUETOS_GDB_SERVER. NOT needed for
# normal use of the GDB server — that just needs DUETOS_GDB_SERVER
# (which the debug preset already turns on). DEMO is the
# "I want a guaranteed stop point so I can test the attach
# plumbing" convenience flag.
option(DUETOS_GDB_DEMO "Fire int3 at end of kernel_main to wait for GDB attach (testing only)" OFF)
if(DUETOS_GDB_DEMO)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_GDB_DEMO=1 DUETOS_GDB_SERVER=1)
endif()


# Initial boot mode: desktop (windowed shell) vs TTY (fullscreen
# framebuffer console). Runtime toggle with Ctrl+Alt+T works
# regardless of this flag; it only affects what the user sees
# when the kernel first hits kernel_main's compose phase. Useful
# for an install / rescue build that prefers text-first UX.
option(DUETOS_BOOT_TTY "Boot straight into TTY mode instead of the windowed desktop" OFF)
if(DUETOS_BOOT_TTY)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_BOOT_TTY=1)
endif()

# KARL — bake the build seed into both stage targets so the boot-info
# banner can print which seed produced this image. The seed flows into
# `build_config.h` as `kKarlBuildSeed`; the banner prints it at boot.
# The shuffle decision itself was made at configure time (above);
# these defines are pure metadata for triage.
if(DUETOS_KARL)
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_KARL=1 DUETOS_KARL_BUILD_SEED=${DUETOS_KARL_BUILD_SEED})
endif()

# Link-time optimization (build-flavor follow-up). When ON, every
# kernel TU is built with `-flto=thin` and the link consumes the
# bitcode-flavored .o files via lld's ThinLTO. The two-stage
# symbol-table generation still works because lld emits a real ELF
# for each stage; gen-symbols.sh reads the stage-1 ELF normally.
#
# Costs:
#   - First link is slower (lld walks the bitcode).
#   - Debug info is preserved but optimization may reorder code;
#     for triple-fault chases prefer a non-LTO debug build.
# Wins:
#   - Inlines across TU boundaries that single-TU codegen can't.
#     The klog hot path and the cap-gate hot path benefit visibly
#     on -O2 release.
#
# Wired off the top-level DUETOS_LTO option (declared in the root
# CMakeLists.txt). Applied to both stages so symbol addresses
# remain consistent across the symbol-table generation handoff.
# constexpr step limit. The Win32 thunk table's compile-time
# insertion sort is O(N^2) over ~1200 entries, which exceeds clang's
# default 1M-step constexpr budget. Bump to 20M; cost is purely
# compile-time. If the table grows past ~3000 entries, swap the
# sort for an O(N log N) merge sort instead of bumping further.
target_compile_options(duetos-kernel-config INTERFACE -fconstexpr-steps=20000000)

# Stack-protector — wiki/security/Linux-CVE-Audit.md class CC.
# `-fstack-protector-strong` emits the canary prologue/epilogue on
# any function with a local array, an `alloca`, or an address-taken
# local. The TU-level `-fno-stack-protector` override on
# security/stack_canary.cpp (above) keeps the canary updater itself
# from sampling __stack_chk_guard mid-write. Setting this flag here
# means the compiler default doesn't matter — what the kernel gets
# is explicit.
target_compile_options(duetos-kernel-config INTERFACE -fstack-protector-strong)

if(DUETOS_LTO)
    set(DUETOS_LTO_FLAGS -flto=thin)
    target_compile_options(duetos-kernel-config INTERFACE ${DUETOS_LTO_FLAGS})
    target_link_options(duetos-kernel-config INTERFACE ${DUETOS_LTO_FLAGS})
    message(STATUS "DUETOS_LTO=ON — building kernel with -flto=thin")
endif()

# Compiler-instrumented sanitizer suite (plan D5 + D5-followup).
#
# Only the diagnostic sanitizers whose `__ubsan_handle_*` call sites
# resolve to the in-tree runtime in `kernel/diag/ubsan.cpp` are
# usable here. ASan / TSan / MSan need shadow memory and a large
# host-style runtime the freestanding x86_64-unknown-elf kernel
# cannot host (clang also rejects `-fsanitize=kernel-address` for
# this target — see the top-level `DUETOS_KASAN` option); the
# in-tree KASAN-equivalent diagnostics (`DUETOS_KASAN`) are the
# ASan stand-in and are wired through the debug preset, not here.
#
# When ON, every kernel TU is built with the sanitizer flag set
# below. Each emitted handler logs one structured klog warning +
# serial line and returns ("visibility, not enforcement"). Use the
# `x86_64-debug-ubsan` preset for the default set, or the heavier
# `x86_64-debug-san` preset (adds the integer family) for
# adversarial runs.
option(DUETOS_ENABLE_UBSAN "Build the kernel with the diagnostic sanitizer suite (UBSan + nullability + float-divide-by-zero)" OFF)
# Opt-in for the integer family (`unsigned-integer-overflow`,
# `implicit-conversion`, …). OFF by default and NOT in the default
# debug preset: the kernel deliberately relies on unsigned
# wraparound (hashing, ring indices, PRNGs), so this set is mostly
# false positives in steady state and would drown the real UB
# signal. The `x86_64-debug-san` preset turns it on for runs that
# specifically hunt conversion/truncation bugs.
option(DUETOS_ENABLE_UBSAN_INTEGER "Also enable the noisy -fsanitize=integer family (opt-in; x86_64-debug-san)" OFF)
# Trap mode (opt-in; x86_64-debug-ubsan-trap). The default UBSan above
# is "visibility, not enforcement" — each check calls a handler in
# kernel/diag/ubsan.cpp that logs and returns, so a boot surfaces every
# UB site without dying. Trap mode is the opposite contract: each check
# emits a `ud1`/`ud2` instead of a call, so the FIRST UB faults into the
# existing #UD handler (→ ring-3 task-kill / ring-0 panic). No
# __ubsan_handle_* runtime is needed in trap mode (the link stays closed
# without ubsan.cpp), and there is no per-site log overhead. Use it as a
# fail-fast CI / on-hardware gate where "stop at the first UB" beats
# "log them all and keep going".
option(DUETOS_UBSAN_TRAP "Make UBSan checks trap (ud2 → #UD) instead of log-and-continue (opt-in; x86_64-debug-ubsan-trap)" OFF)
if(DUETOS_ENABLE_UBSAN)
    # `-fno-sanitize=function` suppresses the call-through-mismatched-
    # function-pointer-type check (`__ubsan_handle_function_type_mismatch`).
    # That check uses RTTI metadata the kernel deliberately does not
    # build; with it on, every callback dispatch (sched task entry,
    # IRQ handler, syscall thunk) emits a handler symbol the runtime
    # has no use for and the link fails. The remaining classes
    # (signed overflow, OOB, divrem, alignment, nullability,
    # float-divide-by-zero, …) cover what we want without dragging
    # in the C++-RTTI-shaped CFI surface. Every recoverable
    # `__ubsan_handle_*` these can emit has a handler in
    # `kernel/diag/ubsan.cpp`, so the link stays closed regardless
    # of which checks fire.
    set(DUETOS_UBSAN_FLAGS
        -fsanitize=undefined,nullability,float-divide-by-zero
        -fno-sanitize=function)
    if(DUETOS_UBSAN_TRAP)
        # Trap the same set we enable. Faults at the first UB via #UD;
        # no log-and-continue runtime is consulted for trapped checks.
        list(APPEND DUETOS_UBSAN_FLAGS -fsanitize-trap=undefined,nullability,float-divide-by-zero)
    else()
        # Log-and-continue: every check resolves to a kernel/diag/ubsan.cpp
        # handler that emits one klog warning + serial line and returns.
        list(APPEND DUETOS_UBSAN_FLAGS -fno-sanitize-trap=all)
    endif()
    if(DUETOS_ENABLE_UBSAN_INTEGER)
        list(APPEND DUETOS_UBSAN_FLAGS -fsanitize=integer)
        if(DUETOS_UBSAN_TRAP)
            list(APPEND DUETOS_UBSAN_FLAGS -fsanitize-trap=integer)
        endif()
    endif()
    target_compile_options(duetos-kernel-config INTERFACE ${DUETOS_UBSAN_FLAGS})
    target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_UBSAN=1)
    if(DUETOS_UBSAN_TRAP)
        # kernel/diag/ubsan.cpp skips its deliberate-overflow preset smoke in
        # trap mode (the first UB would be a real #UD, not a logged report).
        target_compile_definitions(duetos-kernel-config INTERFACE DUETOS_UBSAN_TRAP=1)
    endif()
endif()

# Integer-conversion audit (opt-in; x86_64-debug-conv preset).
#
# -Wconversion / -Wsign-conversion flag every implicit narrowing and
# signedness change. The kernel does this *deliberately* and pervasively
# — network header fields are u16, lengths are stored in u32, ring
# indices wrap — so the overwhelming majority are intentional, not bugs.
# That is the same reason the integer UBSan family above is off by
# default. Carrying these as a permanent -Werror gate would impose
# explicit-cast friction on every future net/fs line for almost no
# steady-state signal, so they are NOT part of the toolchain floor.
#
# Instead this is an on-demand audit: turn it ON to surface the full
# narrowing set in one build, then eyeball the list for the dangerous
# cases (an oversize length truncated to u32, a negative reaching an
# unsigned size). The -Wno-error= lines keep these as warnings so the
# audit run completes and shows ALL sites at once rather than failing at
# the first — the rest of the -Werror floor still bites as normal.
option(DUETOS_ENABLE_CONVERSION_AUDIT "Build the kernel with -Wconversion/-Wsign-conversion as non-fatal warnings (opt-in audit; x86_64-debug-conv)" OFF)
if(DUETOS_ENABLE_CONVERSION_AUDIT)
    set(DUETOS_CONV_AUDIT_FLAGS
        -Wconversion
        -Wsign-conversion
        -Wno-error=conversion
        -Wno-error=sign-conversion
        -Wno-error=shorten-64-to-32
        -Wno-error=implicit-int-conversion)
    target_compile_options(duetos-kernel-config INTERFACE ${DUETOS_CONV_AUDIT_FLAGS})
endif()

# Debug builds upgrade the toolchain's -fstack-protector-strong to
# -fstack-protector-all: a stack cookie on EVERY function, not just
# the ones the strong heuristic flags (arrays / address-of-local /
# alloca). clang takes the last -fstack-protector-* on the command
# line, so appending here wins for the kernel targets without
# touching the shared toolchain (release keeps -strong: an
# every-function prologue/epilogue is real per-call overhead the
# steady-state kernel shouldn't pay). The guard symbol and the
# __stack_chk_fail → panic path are unchanged.
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_options(duetos-kernel-config INTERFACE -fstack-protector-all)
endif()

set_target_properties(duetos-kernel PROPERTIES
    OUTPUT_NAME "duetos-kernel.elf"
)
set_target_properties(duetos-kernel-objects duetos-kernel-build-date duetos-kernel-stage1 duetos-kernel PROPERTIES
    C_STANDARD 17
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
)

# See duetos-kernel-config: a flag on one target would build a different kernel
# without an error.
foreach(_duetos_tgt IN ITEMS duetos-kernel-objects duetos-kernel-build-date duetos-kernel-stage1 duetos-kernel)
    foreach(_duetos_prop IN ITEMS COMPILE_DEFINITIONS COMPILE_OPTIONS INCLUDE_DIRECTORIES)
        get_target_property(_duetos_own_flags ${_duetos_tgt} ${_duetos_prop})
        # A new target starts with the options of its directory.
        get_property(_duetos_dir_flags DIRECTORY PROPERTY ${_duetos_prop})
        if(_duetos_own_flags AND NOT "${_duetos_own_flags}" STREQUAL "${_duetos_dir_flags}")
            message(FATAL_ERROR "${_duetos_prop} of ${_duetos_tgt} is set directly (${_duetos_own_flags}); "
                "set it on duetos-kernel-config, which every kernel source uses")
        endif()
    endforeach()
endforeach()

duetos_apply_kernel_link_flags(duetos-kernel)

# ----------------------------------------------------------------------------
# KARL symbol-map artefact for triage.
#
# A KARL build produces a unique address map per-seed; a panic RIP can only
# be decoded against the map that built it. Emit `kernel.symbols` next to
# the linked ELF (sorted by address) on every build — cheap, useful with or
# without KARL. Include in the ISO so a recovery shell can read it.
#
# We don't fail the build if `nm` is missing — the kernel is still linked
# and bootable; only the symbols artefact is skipped, with a status note.
# ----------------------------------------------------------------------------
find_program(NM_BIN nm)
if(NM_BIN)
    add_custom_command(TARGET duetos-kernel POST_BUILD
        COMMAND sh -c "${NM_BIN} -n \"$<TARGET_FILE:duetos-kernel>\" > \"$<TARGET_FILE_DIR:duetos-kernel>/kernel.symbols\""
        COMMENT "Generating KARL kernel.symbols map (nm -n) for triage"
        VERBATIM)
else()
    message(STATUS "kernel.symbols artefact skipped (nm not found on PATH).")
endif()

# ----------------------------------------------------------------------------
# Bootable ISO — uses GRUB as a third-party loader until our own UEFI boot
# loader exists. If grub-mkrescue / xorriso aren't installed, the kernel
# still builds; only the `duetos-iso` target is skipped, with a status
# message explaining what to install.
# ----------------------------------------------------------------------------

find_program(GRUB_MKRESCUE grub-mkrescue)
find_program(XORRISO       xorriso)

if(GRUB_MKRESCUE AND XORRISO)
    set(DUETOS_ISO_STAGE  "${CMAKE_CURRENT_BINARY_DIR}/iso-stage")
    set(DUETOS_ISO_OUTPUT "${CMAKE_BINARY_DIR}/duetos.iso")
    set(DUETOS_GRUB_CFG   "${CMAKE_SOURCE_DIR}/boot/grub/grub.cfg")

    add_custom_command(
        OUTPUT "${DUETOS_ISO_OUTPUT}"

        # Lay out the ISO root exactly the way grub.cfg expects.
        COMMAND ${CMAKE_COMMAND} -E rm -rf  "${DUETOS_ISO_STAGE}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${DUETOS_ISO_STAGE}/boot/grub"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:duetos-kernel>"
                                         "${DUETOS_ISO_STAGE}/boot/duetos-kernel.elf"
        COMMAND ${CMAKE_COMMAND} -E copy "${DUETOS_GRUB_CFG}"
                                         "${DUETOS_ISO_STAGE}/boot/grub/grub.cfg"
        # Best-effort copy of the KARL symbol-map artefact for triage.
        # If nm was missing at configure time (no NM_BIN) the file
        # wasn't generated; `cmake -E copy` over a missing source is
        # a hard error, so we test+copy via sh and swallow failure.
        # The ISO build itself is not gated on its presence.
        COMMAND sh -c "test -f \"$<TARGET_FILE_DIR:duetos-kernel>/kernel.symbols\" && cp \"$<TARGET_FILE_DIR:duetos-kernel>/kernel.symbols\" \"${DUETOS_ISO_STAGE}/boot/kernel.symbols\" || true"

        # Produce the ISO. grub-mkrescue embeds the i386-pc boot image so the
        # result is bootable on both legacy BIOS (via QEMU's default SeaBIOS)
        # and — when GRUB's EFI modules are present on the host — UEFI.
        COMMAND ${GRUB_MKRESCUE} --compress=xz -o "${DUETOS_ISO_OUTPUT}"
                                 "${DUETOS_ISO_STAGE}"
                                 # How `install` recognises its own media
                                 # (kInstallMediaVolumeId, fs/installer_plan.h).
                                 -- -volid DUETOS_INSTALL

        DEPENDS duetos-kernel "${DUETOS_GRUB_CFG}"
        COMMENT "Building bootable duetos.iso"
        VERBATIM
    )

    add_custom_target(duetos-iso ALL
        DEPENDS "${DUETOS_ISO_OUTPUT}"
    )
else()
    message(STATUS "duetos-iso target disabled (grub-mkrescue or xorriso not found).")
    message(STATUS "  Install with: sudo apt-get install -y grub-common grub-pc-bin xorriso mtools")
endif()

# ----------------------------------------------------------------------------
# AArch64 assemble-verify target.
#
# The top-level kernel/arch/aarch64/*.S files are linked into
# duetos-kernel-aarch64 by the aarch64-* presets. This rule also
# assembles them from the x86_64 build with clang's built-in aarch64
# backend (no cross toolchain needed), so a lane that only builds
# x86_64 still sees an aarch64 asm syntax break. It proves assembly
# only, not linkage: tools/test/test-aarch64-asm-wired.sh checks that
# every file here is in the aarch64 kernel source list. Link and boot
# coverage come from tools/test/qemu-aarch64-smoke.sh (CI job
# build-aarch64). Build it with
# `cmake --build build/x86_64-debug --target duetos-aarch64-asm-verify`
# or as part of `all`.
# ----------------------------------------------------------------------------
file(GLOB DUETOS_AARCH64_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/arch/aarch64/*.S")

if(DUETOS_AARCH64_SOURCES)
    set(_aarch64_objs)
    foreach(_aa_src IN LISTS DUETOS_AARCH64_SOURCES)
        get_filename_component(_aa_name "${_aa_src}" NAME_WE)
        set(_aa_obj "${CMAKE_CURRENT_BINARY_DIR}/aarch64-verify/${_aa_name}.o")
        add_custom_command(
            OUTPUT  "${_aa_obj}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/aarch64-verify"
            COMMAND ${CMAKE_C_COMPILER} --target=aarch64-elf
                                        -ffreestanding -nostdinc
                                        -c "${_aa_src}" -o "${_aa_obj}"
            DEPENDS "${_aa_src}"
            COMMENT "AArch64 assemble-verify: ${_aa_name}.S"
            VERBATIM)
        list(APPEND _aarch64_objs "${_aa_obj}")
    endforeach()
    add_custom_target(duetos-aarch64-asm-verify ALL
        DEPENDS ${_aarch64_objs})
else()
    message(STATUS "duetos-aarch64-asm-verify target disabled (no kernel/arch/aarch64/*.S).")
endif()
