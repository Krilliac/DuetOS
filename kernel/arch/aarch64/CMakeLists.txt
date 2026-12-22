# DuetOS aarch64 kernel - QEMU `virt` bring-up tier.
#
# Reached only through the top-level CMakeLists.txt branch
# `if(DUETOS_ARCH STREQUAL "aarch64")` (presets aarch64-debug /
# aarch64-release, toolchain cmake/toolchains/aarch64-kernel.cmake). The
# x86_64 kernel (kernel/CMakeLists.txt) globs every kernel TU; this target
# instead uses an explicit, arch-selected source list:
#
#   DUETOS_AARCH64_HW_SOURCES       boot path + hardware layer (hw/), aarch64 only
#   DUETOS_AARCH64_CONTRACT_SOURCES the portable contract TUs in this directory
#                                   (also built into x86_64 + host tests), now
#                                   driven with real register ops
#   DUETOS_AARCH64_NEUTRAL_SOURCES  arch-neutral kernel TUs that compile and
#                                   link cleanly for aarch64 today
#
# Everything else under kernel/ is not yet portable; see
# kernel/arch/aarch64/README.md for the list and the x86 seams in the way.
#
# Outputs (build/<preset>/kernel/):
#   duetos-kernel-aarch64.elf   linked image (symbols, for gdb/objdump)
#   duetos-kernel-aarch64.img   flat Linux-arm64-Image-format binary for
#                               `qemu-system-aarch64 -M virt -kernel`
#   el0/{init,proctest,child}.elf  the EL0 programs /init, /bin/proctest and
#                               /bin/child (C, freestanding), embedded into
#                               the kernel's .rodata

if(NOT DUETOS_ARCH STREQUAL "aarch64")
    message(FATAL_ERROR "kernel/arch/aarch64/CMakeLists.txt is only for DUETOS_ARCH=aarch64")
endif()

set(DUETOS_KERNEL_DIR "${CMAKE_SOURCE_DIR}/kernel")
set(DUETOS_AARCH64_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(DUETOS_AARCH64_OUT_DIR "${CMAKE_BINARY_DIR}/kernel")

# util/build_info.cpp takes the git strings from this generated header (same
# template the x86_64 kernel uses).
configure_file(
    "${CMAKE_SOURCE_DIR}/cmake/duetos_build_info.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/duetos_build_info.h"
    @ONLY)

set(DUETOS_AARCH64_HW_SOURCES
    boot.S
    exceptions.S
    hw/mmu_switch.S
    hw/sched_entry.S
    hw/secondary.S
    hw/user_entry.S
    hw/user/el0_init.S
    hw/user/el0_fp.S
    hw/fpsimd.S
    context_switch.S
    hw/console.cpp
    hw/fdt.cpp
    hw/fpsimd.cpp
    hw/gic.cpp
    hw/main.cpp
    hw/mmu.cpp
    hw/nmi.cpp
    hw/its.cpp
    hw/panic.cpp
    hw/klog.cpp
    hw/kheap.cpp
    hw/kstack.cpp
    hw/pci.cpp
    hw/percpu.cpp
    hw/sched.cpp
    hw/smp.cpp
    hw/user.cpp
    hw/vfs.cpp
    hw/virtio.cpp
    hw/pmm.cpp
    hw/psci.cpp
    hw/runtime.cpp
    hw/timer.cpp
    hw/traps.cpp
)

set(DUETOS_AARCH64_CONTRACT_SOURCES
    exc_dispatch.cpp
    gicv3.cpp
    mmu_arm64.cpp
    pl011_uart.cpp
    psci_virt.cpp
    timer_arm64.cpp
)

# Curated from the 160 arch-neutral TUs that compile AND form a link-closed
# set against this image today (README.md, "Arch-neutral wiring"): stable,
# dependency-light foundations only. Each links through the aarch64 seams
# in hw/ (serial API, klog emit, core::Panic, mm frame API, time::TickCount).
set(DUETOS_AARCH64_NEUTRAL_SOURCES
    ${DUETOS_KERNEL_DIR}/debug/probes.cpp
    ${DUETOS_KERNEL_DIR}/time/timezone.cpp
    ${DUETOS_KERNEL_DIR}/util/adler32.cpp
    ${DUETOS_KERNEL_DIR}/util/base64.cpp
    ${DUETOS_KERNEL_DIR}/util/build_info.cpp
    ${DUETOS_KERNEL_DIR}/util/crc32.cpp
    ${DUETOS_KERNEL_DIR}/util/datetime.cpp
    ${DUETOS_KERNEL_DIR}/util/deflate.cpp
    ${DUETOS_KERNEL_DIR}/util/gzip.cpp
    ${DUETOS_KERNEL_DIR}/util/soft_float.cpp
    ${DUETOS_KERNEL_DIR}/util/unicode.cpp
    ${DUETOS_KERNEL_DIR}/crypto/aes.cpp
    ${DUETOS_KERNEL_DIR}/crypto/aes_ccm.cpp
    ${DUETOS_KERNEL_DIR}/crypto/aes_gcm.cpp
    ${DUETOS_KERNEL_DIR}/crypto/aes_keywrap.cpp
    ${DUETOS_KERNEL_DIR}/crypto/asn1.cpp
    ${DUETOS_KERNEL_DIR}/crypto/bigint.cpp
    ${DUETOS_KERNEL_DIR}/crypto/blake2s.cpp
    ${DUETOS_KERNEL_DIR}/crypto/chacha20_poly1305.cpp
    ${DUETOS_KERNEL_DIR}/crypto/ed25519.cpp
    ${DUETOS_KERNEL_DIR}/crypto/hkdf.cpp
    ${DUETOS_KERNEL_DIR}/crypto/hmac.cpp
    ${DUETOS_KERNEL_DIR}/crypto/prf.cpp
    ${DUETOS_KERNEL_DIR}/crypto/rsa.cpp
    ${DUETOS_KERNEL_DIR}/crypto/sha1.cpp
    ${DUETOS_KERNEL_DIR}/crypto/sha256.cpp
    ${DUETOS_KERNEL_DIR}/crypto/sha384.cpp
    ${DUETOS_KERNEL_DIR}/crypto/sha512.cpp
    ${DUETOS_KERNEL_DIR}/crypto/x25519.cpp
    ${DUETOS_KERNEL_DIR}/crypto/x509.cpp
)

# ---- EL0 programs: freestanding static ELFs, embedded into the kernel ------
# Same toolchain and warning set as the kernel (CMAKE_C_FLAGS_INIT), minus
# the stack protector (no __stack_chk_guard in EL0). Each is linked at
# 0x400000 by hw/user/init/user.ld into one PT_LOAD per permission class
# and enters through hw/user/init/start.S; user.cpp loads them W^X
# (ProcessCreateElf, execve).
#   /init           hw/user/init/init.c          the syscall-table check
#   /bin/proctest   hw/user/proctest/proctest.c  threads, fork, execve, wait4, fds
#   /bin/child      hw/user/proctest/child.c     the execve target of proctest
set(DUETOS_EL0_INIT_DIR "${DUETOS_AARCH64_OUT_DIR}/el0")
set(DUETOS_EL0_INIT_LD "${DUETOS_AARCH64_DIR}/hw/user/init/user.ld")
function(duetos_el0_program target name source)
    add_executable(${target} hw/user/init/start.S ${source})
    set_target_properties(${target} PROPERTIES
        OUTPUT_NAME "${name}"
        SUFFIX ".elf"
        RUNTIME_OUTPUT_DIRECTORY "${DUETOS_EL0_INIT_DIR}"
        LINK_DEPENDS "${DUETOS_EL0_INIT_LD}"
    )
    target_compile_options(${target} PRIVATE $<$<COMPILE_LANGUAGE:C>:-fno-stack-protector>)
    target_link_options(${target} PRIVATE "-Wl,-T,${DUETOS_EL0_INIT_LD}")
endfunction()
duetos_el0_program(duetos-el0-init init hw/user/init/init.c)
duetos_el0_program(duetos-el0-proctest proctest hw/user/proctest/proctest.c)
duetos_el0_program(duetos-el0-child child hw/user/proctest/child.c)
set(DUETOS_EL0_INIT_ELF "${DUETOS_EL0_INIT_DIR}/init.elf")
set(DUETOS_EL0_PROCTEST_ELF "${DUETOS_EL0_INIT_DIR}/proctest.elf")
set(DUETOS_EL0_CHILD_ELF "${DUETOS_EL0_INIT_DIR}/child.elf")

# The kernel pulls the ELFs in with .incbin; OBJECT_DEPENDS re-assembles
# the wrapper whenever one of them is relinked.
set(DUETOS_EL0_INIT_BLOB_S "${CMAKE_CURRENT_BINARY_DIR}/el0_init_elf.S")
file(CONFIGURE OUTPUT "${DUETOS_EL0_INIT_BLOB_S}" CONTENT "/* generated by kernel/arch/aarch64/CMakeLists.txt */
    .section .rodata.el0_init_elf, \"a\", %progbits
    .balign 16
    .globl  __el0_init_elf_start
    .globl  __el0_init_elf_end
__el0_init_elf_start:
    .incbin \"@DUETOS_EL0_INIT_ELF@\"
__el0_init_elf_end:
    .balign 16
    .globl  __el0_proctest_elf_start
    .globl  __el0_proctest_elf_end
__el0_proctest_elf_start:
    .incbin \"@DUETOS_EL0_PROCTEST_ELF@\"
__el0_proctest_elf_end:
    .balign 16
    .globl  __el0_child_elf_start
    .globl  __el0_child_elf_end
__el0_child_elf_start:
    .incbin \"@DUETOS_EL0_CHILD_ELF@\"
__el0_child_elf_end:
" @ONLY)
set_source_files_properties("${DUETOS_EL0_INIT_BLOB_S}" PROPERTIES
    OBJECT_DEPENDS "${DUETOS_EL0_INIT_ELF};${DUETOS_EL0_PROCTEST_ELF};${DUETOS_EL0_CHILD_ELF}")

add_executable(duetos-kernel-aarch64
    ${DUETOS_AARCH64_HW_SOURCES}
    "${DUETOS_EL0_INIT_BLOB_S}"
    ${DUETOS_AARCH64_CONTRACT_SOURCES}
    ${DUETOS_AARCH64_NEUTRAL_SOURCES}
)

add_dependencies(duetos-kernel-aarch64 duetos-el0-init duetos-el0-proctest duetos-el0-child)

set_target_properties(duetos-kernel-aarch64 PROPERTIES
    OUTPUT_NAME "duetos-kernel-aarch64"
    SUFFIX ".elf"
    RUNTIME_OUTPUT_DIRECTORY "${DUETOS_AARCH64_OUT_DIR}"
    LINK_DEPENDS "${DUETOS_AARCH64_DIR}/linker.ld"
)

target_include_directories(duetos-kernel-aarch64 PRIVATE
    "${DUETOS_KERNEL_DIR}"
    "${CMAKE_CURRENT_BINARY_DIR}"
)

target_link_options(duetos-kernel-aarch64 PRIVATE
    "-Wl,-T,${DUETOS_AARCH64_DIR}/linker.ld"
    "-Wl,-Map,${DUETOS_AARCH64_OUT_DIR}/duetos-kernel-aarch64.map"
)

find_program(DUETOS_AARCH64_OBJCOPY
    NAMES llvm-objcopy llvm-objcopy-22 llvm-objcopy-21 llvm-objcopy-20 llvm-objcopy-19 llvm-objcopy-18
    REQUIRED)

add_custom_command(TARGET duetos-kernel-aarch64 POST_BUILD
    COMMAND "${DUETOS_AARCH64_OBJCOPY}" -O binary
            "$<TARGET_FILE:duetos-kernel-aarch64>"
            "${DUETOS_AARCH64_OUT_DIR}/duetos-kernel-aarch64.img"
    COMMENT "aarch64: flat Image -> kernel/duetos-kernel-aarch64.img"
    VERBATIM)

message(STATUS "DuetOS aarch64 kernel  : ${DUETOS_AARCH64_OUT_DIR}/duetos-kernel-aarch64.img")
