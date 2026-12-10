#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/runtime.h"
#include "core/panic.h"

/*
 * DuetOS - AArch64 freestanding C/C++ runtime support.
 *
 * - memset / memcpy / memmove / memcmp: clang emits calls to these for
 *   aggregate copies and zero-initialisation even under -ffreestanding.
 *   x86_64 supplies them from util/string_erms.S (rep movsb/stosb); this is
 *   the portable byte/word loop equivalent. -ffreestanding implies
 *   -fno-builtin, which keeps LoopIdiomRecognize from turning these loops
 *   back into calls to themselves.
 * - __stack_chk_guard / __stack_chk_fail for -fstack-protector-strong
 *   (global guard: aarch64-none-elf has no TLS canary slot).
 * - __cxa_pure_virtual for abstract classes.
 *
 * Hot path notes: memcpy/memset use 8-byte strides once both pointers are
 * 8-byte aligned (normal memory permits unaligned access, but aligned
 * strides keep the loop to one load/store per word); everything else is
 * byte-wise. No SIMD (-mgeneral-regs-only). Never call these on device
 * memory - MMIO must go through hw::MmioRead32/MmioWrite32.
 */

using InitFn = void (*)();

extern "C"
{

    // Bounds of .init_array (linker.ld). Constructors of namespace-scope
    // objects with dynamic initialisation; run once by RunInitArray().
    extern InitFn __init_array_start[];
    extern InitFn __init_array_end[];

    __attribute__((used)) duetos::u64 __stack_chk_guard = 0x5A17C0DEDEADBEEFULL;

    [[noreturn]] __attribute__((no_stack_protector)) void __stack_chk_fail()
    {
        ::duetos::core::Panic("security/stack", "stack canary mismatch (__stack_chk_fail)");
    }

    [[noreturn]] void __cxa_pure_virtual()
    {
        ::duetos::core::Panic("runtime", "pure virtual function called");
    }

    void* memset(void* dst, int c, duetos::usize n)
    {
        auto* d = static_cast<duetos::u8*>(dst);
        const auto byte = static_cast<duetos::u8>(c);
        while (n != 0 && (reinterpret_cast<duetos::uptr>(d) & 7u) != 0)
        {
            *d++ = byte;
            --n;
        }
        const duetos::u64 word = 0x0101010101010101ULL * byte;
        while (n >= 8)
        {
            *reinterpret_cast<duetos::u64*>(d) = word;
            d += 8;
            n -= 8;
        }
        while (n != 0)
        {
            *d++ = byte;
            --n;
        }
        return dst;
    }

    void* memcpy(void* dst, const void* src, duetos::usize n)
    {
        auto* d = static_cast<duetos::u8*>(dst);
        const auto* s = static_cast<const duetos::u8*>(src);
        if (((reinterpret_cast<duetos::uptr>(d) ^ reinterpret_cast<duetos::uptr>(s)) & 7u) == 0)
        {
            while (n != 0 && (reinterpret_cast<duetos::uptr>(d) & 7u) != 0)
            {
                *d++ = *s++;
                --n;
            }
            while (n >= 8)
            {
                *reinterpret_cast<duetos::u64*>(d) = *reinterpret_cast<const duetos::u64*>(s);
                d += 8;
                s += 8;
                n -= 8;
            }
        }
        while (n != 0)
        {
            *d++ = *s++;
            --n;
        }
        return dst;
    }

    void* memmove(void* dst, const void* src, duetos::usize n)
    {
        auto* d = static_cast<duetos::u8*>(dst);
        const auto* s = static_cast<const duetos::u8*>(src);
        if (d == s || n == 0)
        {
            return dst;
        }
        if (d < s || d >= s + n)
        {
            return memcpy(dst, src, n);
        }
        // Overlapping with dst above src: copy backwards.
        d += n;
        s += n;
        while (n != 0)
        {
            *--d = *--s;
            --n;
        }
        return dst;
    }

    int memcmp(const void* a, const void* b, duetos::usize n)
    {
        const auto* pa = static_cast<const duetos::u8*>(a);
        const auto* pb = static_cast<const duetos::u8*>(b);
        for (duetos::usize i = 0; i < n; ++i)
        {
            if (pa[i] != pb[i])
            {
                return static_cast<int>(pa[i]) - static_cast<int>(pb[i]);
            }
        }
        return 0;
    }

} // extern "C"

namespace duetos::arch::aarch64::hw
{

__attribute__((no_stack_protector)) void RandomizeStackCanary()
{
    // ID_AA64ISAR0_EL1.RNDR [63:60] != 0 => FEAT_RNG (RNDR readable).
    // Encoded as S3_3_C2_C4_0 so the -march=armv8-a assembler accepts it.
    const u64 isar0 = DUETOS_A64_READ_SYSREG(id_aa64isar0_el1);
    u64 seed = DUETOS_A64_READ_SYSREG(cntpct_el0) * 0x9E3779B97F4A7C15ULL;
    if ((isar0 >> 60) != 0)
    {
        u64 rnd = 0;
        asm volatile("mrs %0, s3_3_c2_c4_0" : "=r"(rnd));
        seed ^= rnd;
    }
    seed ^= seed >> 29;
    // Keep a zero low byte: string overruns that stop at NUL cannot forge it.
    seed &= ~0xFFULL;
    if (seed != 0)
    {
        __stack_chk_guard = seed;
    }
}

void RunInitArray()
{
    for (InitFn* fn = __init_array_start; fn != __init_array_end; ++fn)
    {
        (*fn)();
    }
}

} // namespace duetos::arch::aarch64::hw
