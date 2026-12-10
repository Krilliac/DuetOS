# DuetOS freestanding aarch64 kernel toolchain (QEMU `virt` bring-up tier).
#
# Mirrors cmake/toolchains/x86_64-kernel.cmake: clang + ld.lld, bare-metal
# ELF, no hosted libc, no exceptions, no RTTI, no FP/SIMD in kernel codegen
# (-mgeneral-regs-only — the FP/SIMD register file is per-thread state the
# scheduler will own, exactly like the x86_64 -mno-sse rule).
#
# Usage: `cmake --preset aarch64-debug` (see CMakePresets.json). The
# top-level CMakeLists.txt routes DUETOS_ARCH=aarch64 to
# kernel/arch/aarch64/CMakeLists.txt and never configures the x86_64
# kernel / userland / UEFI trees.
#
# x86_64-only flags deliberately absent here: -mretpoline, -mno-red-zone
# (AArch64 has no red zone in the kernel ABI we use; the AAPCS64 does not
# define one), -mcmodel=kernel (AArch64 `small` model is PC-relative via
# ADRP and works at any VA), -fcf-protection (x86 CET only).

set(CMAKE_SYSTEM_NAME      Generic)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(CMAKE_C_COMPILER   clang)
set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_ASM_COMPILER clang)

# Freestanding: the compiler-works probe would try to link a hosted binary.
set(CMAKE_C_COMPILER_WORKS   1)
set(CMAKE_CXX_COMPILER_WORKS 1)

set(CMAKE_LINKER lld)

set(DUETOS_KERNEL_TARGET "aarch64-none-elf")

set(DUETOS_KERNEL_C_FLAGS
    "--target=${DUETOS_KERNEL_TARGET}"
    -march=armv8-a
    -ffreestanding
    # Same canary policy as x86_64. On aarch64-none-elf the guard is the
    # global `__stack_chk_guard` symbol (no TLS slot exists), provided by
    # kernel/arch/aarch64/hw/runtime.cpp together with __stack_chk_fail.
    -fstack-protector-strong
    -fno-pic
    -fno-pie
    -fno-builtin
    -fno-common
    -fno-omit-frame-pointer
    # No DWARF CFI sections in the image (.eh_frame would need a runtime
    # the kernel does not have; -fno-exceptions alone does not drop them
    # on AArch64).
    -fno-asynchronous-unwind-tables
    -fno-unwind-tables
    # Atomics must be inline LL/SC (or LSE) instructions: there is no
    # libgcc / compiler-rt to provide the __aarch64_* outline helpers.
    -mno-outline-atomics
    -mgeneral-regs-only
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wdouble-promotion
    -Wfloat-equal
    -Wvla
    -Wcast-qual
    -Wpointer-arith
    -Wover-aligned
    -Wnull-dereference
    -Wconditional-uninitialized
    -Wundef
    -Wformat=2
    -Wcomma
    -Wextra-semi
    -Wmissing-declarations
    -Wimplicit-fallthrough
    -Wthread-safety
    -Werror
)

set(DUETOS_KERNEL_CXX_FLAGS
    ${DUETOS_KERNEL_C_FLAGS}
    -Wold-style-cast
    -Wzero-as-null-pointer-constant
    -Wnon-virtual-dtor
    -Woverloaded-virtual
    -fno-exceptions
    -fno-rtti
    -fno-threadsafe-statics
    -fno-use-cxa-atexit
    -std=c++23
)

set(DUETOS_KERNEL_ASM_FLAGS
    "--target=${DUETOS_KERNEL_TARGET}"
    -march=armv8-a
)

set(DUETOS_KERNEL_LINK_FLAGS
    "--target=${DUETOS_KERNEL_TARGET}"
    -fuse-ld=lld
    -nostdlib
    -static
    -Wl,--build-id=none
    -Wl,-z,max-page-size=0x1000
    -Wl,-z,noexecstack
)

string(REPLACE ";" " " _kernel_c_flags   "${DUETOS_KERNEL_C_FLAGS}")
string(REPLACE ";" " " _kernel_cxx_flags "${DUETOS_KERNEL_CXX_FLAGS}")
string(REPLACE ";" " " _kernel_asm_flags "${DUETOS_KERNEL_ASM_FLAGS}")
string(REPLACE ";" " " _kernel_ld_flags  "${DUETOS_KERNEL_LINK_FLAGS}")

set(CMAKE_C_FLAGS_INIT           "${_kernel_c_flags}"    CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_INIT         "${_kernel_cxx_flags}"  CACHE STRING "" FORCE)
set(CMAKE_ASM_FLAGS_INIT         "${_kernel_asm_flags}"  CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS_INIT  "${_kernel_ld_flags}"   CACHE STRING "" FORCE)

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
