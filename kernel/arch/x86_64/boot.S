/*
 * DuetOS x86_64 boot entry.
 *
 * A Multiboot2-compatible bootloader (e.g. GRUB) loads this image in 32-bit
 * protected mode. This file brings the CPU up to long mode, installs both an
 * identity map and a higher-half map over the first 1 GiB of physical memory,
 * then far-jumps into the high-virtual-address kernel and calls kernel_main().
 *
 * Virtual-memory layout set up here:
 *   0x0000000000 .. 0x0000040000000   First 1 GiB, IDENTITY-mapped.
 *                                     Needed for the bootstrap trampoline,
 *                                     the Multiboot2 info struct, and the
 *                                     frame allocator's bitmap home.
 *   0xFFFFFFFF80000000 .. +1 GiB      Same first 1 GiB of physical memory,
 *                                     mapped into the kernel's higher half.
 *                                     The linker places all non-boot sections
 *                                     up here.
 *
 * Section placement (see linker.ld for full layout):
 *   .text.boot, .rodata.boot, .bss.boot  — STAY at low VMA. Used before the
 *                                          higher-half mapping is active.
 *   .text / .rodata / .data / .bss       — linked at KERNEL_VIRTUAL_BASE + off.
 *
 * After a far jump through the 64-bit trampoline below, execution lands in
 * high-VMA `.text` and kernel_main() is invoked with Multiboot2 handoff
 * state still preserved in rdi/rsi.
 */

.intel_syntax noprefix

#define KERNEL_VIRTUAL_BASE_HI  0xFFFFFFFF
#define KERNEL_VIRTUAL_BASE_LO  0x80000000

/* ---------------------------------------------------------------------------
 * Multiboot2 header — lives in its own section so the linker script can
 * place it at the very start of the image where the loader will find it.
 * ------------------------------------------------------------------------- */
.section .multiboot2, "a"

#define MULTIBOOT2_MAGIC        0xE85250D6
#define MULTIBOOT2_ARCH_I386    0
#define MULTIBOOT2_TAG_END      0

.align 8
multiboot2_header_start:
    .long   MULTIBOOT2_MAGIC
    .long   MULTIBOOT2_ARCH_I386
    .long   multiboot2_header_end - multiboot2_header_start
    .long   -(MULTIBOOT2_MAGIC + MULTIBOOT2_ARCH_I386 + (multiboot2_header_end - multiboot2_header_start))

    /* Information-request tag (type 1). Ask GRUB to relay the EFI64
     * system-table pointer (type 12) in the boot info, which the UEFI
     * reader (arch/x86_64/uefi_nvram) consumes. We deliberately do NOT
     * request the EFI memory map (type 17): it can run to several KiB
     * and would blow the kernel's multiboot-info snapshot buffer, and
     * v0 does not consume it (GetVariable is GAP'd). flags bit 0 = 1
     * (optional): a non-EFI / legacy-BIOS boot where the tag doesn't
     * exist still boots — the reader then reports "no EFI system table
     * tag" rather than the box failing. */
    .align 8
    .word   1                   /* type = MULTIBOOT_HEADER_TAG_INFORMATION_REQUEST */
    .word   1                   /* flags = 1 → optional */
    .long   12                  /* size = 8 header + 1 × u32 request */
    .long   12                  /* MULTIBOOT_TAG_TYPE_EFI64 (system table) */

    /* Framebuffer request tag (type 5). This is the FALLBACK mode, not
     * the default. GRUB's `multiboot2` command copies this request into
     * `gfxpayload` ("1024x768x32,1024x768,auto"), replacing whatever
     * grub.cfg set before it. boot/grub/grub.cfg and the installed-disk
     * grub.cfg (kernel/fs/boot_slot.cpp) assign their own list after
     * `multiboot2` (1280x800x32, 1280x720x32, then that same string), so
     * they boot at 1280x800; every other grub.cfg (tools/) and any loader
     * that only reads this tag gets the mode below. The ",1024x768,auto"
     * part is what keeps a framebuffer on a PC BIOS whose VBE lacks the
     * mode at 32 bpp (GRUB's last resort there is VGA text).
     *
     * A concrete, universally supported mode rather than 0/0/0 "any":
     * with "any", GRUB lands at 1024x768 on QEMU std-vga but at the
     * lowest VBE mode (640x480) under VirtualBox, which renders the
     * desktop unusably oversized. 1024x768x32 is in every VBE/VBoxVGA
     * mode list and fits default VBox VRAM (3 MiB). Flags bit 0 = 1 ->
     * optional: if the mode is unavailable GRUB still boots us (EGA text
     * / serial); the kernel-side framebuffer driver treats "no tag 8" as
     * "no graphics, keep using serial" rather than a hard failure. */
    .align 8
    .word   5                   /* type = MULTIBOOT_HEADER_TAG_FRAMEBUFFER */
    .word   1                   /* flags = 1 → optional */
    .long   20                  /* size */
    .long   1024                /* width  */
    .long   768                 /* height */
    .long   32                  /* depth  */

    /* End tag */
    .align 8
    .word   MULTIBOOT2_TAG_END
    .word   0
    .long   8
multiboot2_header_end:

    /* Direct UEFI handoff entry descriptor (boot/uefi/boot_info.h).
     * Placed immediately after multiboot2_header_end so the Multiboot2
     * header length/checksum remain byte-identical for GRUB while the
     * UEFI loader can locate `entry_uefi` inside the first 4 KiB of the
     * loaded ELF image without parsing ELF symbol tables. */
    .align 8
.global duetos_uefi_entry_header
duetos_uefi_entry_header:
    .quad   0x5952544E45494645      /* kDuetosUefiEntryHeaderMagic ("EFIENTRY") */
    .long   1                       /* kDuetosUefiEntryHeaderVersion */
    .long   32                      /* sizeof(DuetosUefiEntryHeader) */
    .quad   entry_uefi              /* Higher-half VMA of entry_uefi */
    .quad   0xFFFFFFFF80000000      /* kKernelVirtualBase */


/* ---------------------------------------------------------------------------
 * Boot-local BSS. Stays at low VMA (= LMA) so the 32-bit bootstrap code can
 * write page-table entries and use the boot stack by physical address, with
 * no paging in effect.
 *
 *   boot_pml4       — top-level page map
 *   boot_pdpt       — identity-half PDPT (referenced by PML4[0])
 *   boot_pdpt_high  — higher-half PDPT (referenced by PML4[511])
 *   boot_pd         — shared 2 MiB PD; mapped from BOTH PDPTs so the first
 *                     1 GiB of physical memory is visible at phys==virt AND
 *                     at 0xFFFFFFFF80000000..
 * ------------------------------------------------------------------------- */
.section .bss.boot, "aw", @nobits
.align 4096

/* Guard page FIRST, then the stack, then the page tables (all in
 * .bss.boot, ascending). On x86_64 the stack grows DOWN — overflow
 * goes below `stack_bottom`. `boot_stack_guard_page` is the 4 KiB
 * immediately below stack_bottom; mm::InstallBootStackGuard() marks
 * it NOT-PRESENT once the kernel's page tables are up (it splits the
 * first higher-half 2 MiB PS page and clears the guard PTE). The first
 * byte an overflow writes below stack_bottom then takes an immediate
 * kernel #PF whose CR2 lands in the guard page; the #PF dispatcher
 * (traps.cpp) recognises that range and panics "boot stack overflow"
 * at the exact site — instead of the silent low-RAM scribble + wild
 * ret that the un-guarded stack produced (the 2026-06-05 boot-tail
 * cascade). This mirrors the per-slot guard the heap kstack arena
 * (mm/kstack.h) already carries; the boot stack was the one stack in
 * the system without one.
 *
 * History: stack used to sit AFTER the page tables (boot_pml4 ..
 * boot_pd ahead of stack_bottom). With page tables IMMEDIATELY
 * BELOW the stack base, every overflow scribbled the live PD/PDPT
 * before any fault could be raised, producing the #DF observed
 * during ring3 ELF smoke on 2026-05-11. Reordered 2026-05-11.
 *
 * Stack size history:
 *   - 16 KiB: pe-winapi / pe-winkill overflow (Fat32LookupPath chain).
 *   - 64 KiB: held until -fstack-protector-strong landed kernel-wide
 *     (the canary prologue adds 16-24 bytes per frame, eating headroom
 *     on the deep PE/ELF-load chain).
 *   - 128 KiB: post-canary headroom recovery (2026-05-11).
 *   - 512 KiB: boot-tail wild-jump fix (2026-06-05, VERIFIED). The
 *     post-x509 network self-tests (TlsSocketSelfTest / HttpSelfTest) run
 *     the full TLS-handshake → x509-verify → ASN.1 → RSA/EC crypto chain
 *     on THIS stack; a captured cascade resumed a context with
 *     rsp=0xffffffff800dfc40 (phys 0xdfc40, ~140 KiB BELOW stack_bottom),
 *     i.e. the 128 KiB stack overflowed by ~140 KiB (≈268 KiB total
 *     demand) and — because the higher-half 2 MiB map is RW — the
 *     overflow grew SILENTLY into low RAM instead of faulting, scribbling
 *     the frame and producing the ungated wild ret to RIP=0. 512 KiB
 *     covers the measured demand with headroom; with it the SMP=4 debug
 *     boot clears x509 → all HttpSelfTest PASS → steady-state runtime
 *     (verified to 215 s guest uptime, zero faults). See Roadmap
 *     "SMP=4 boot-tail wild-jump cascade — LANDED".
 *
 *     Measured (2026-06-05, tools/qemu/boot-stack-watermark.sh, debug
 *     KASAN+UBSAN, SMP=4): true high-water through the deep self-test
 *     chain is 318 KiB (peak rsp at phys 0x1326f8), leaving 194 KiB
 *     (37.8%) free. The ≈268 KiB above was a lower-bound ESTIMATE from
 *     the single captured wild-rsp frame; the direct scan shows demand
 *     runs ~50 KiB deeper, so the 128 KiB stack actually overflowed by
 *     ~190 KiB. Re-run that tool if the deep self-test set grows.
 *   - 1 MiB: permanent-headroom bump. The FS read-tier self-tests grew
 *     (ext4 depth>0 + multi-component, NTFS multi-component) and run
 *     ON THIS stack alongside the network/crypto chain, each lookup
 *     carrying a 4 KiB on-stack dir/MFT-record buffer. Rather than
 *     re-measure on every self-test addition, double 512→1 MiB so the
 *     318 KiB-and-growing demand keeps a ≥60% margin without further
 *     tuning. The guard page below still self-diagnoses a future
 *     overflow; the real long-term fix remains moving the deep
 *     self-tests off the boot task (Roadmap follow-up).
 *
 *     The guard page below now makes a FUTURE overflow self-diagnosing:
 *     a recurrence faults in boot_stack_guard_page with a named panic
 *     instead of corrupting low RAM. If that fires, the demand outgrew
 *     512 KiB and the real fix is to move the deep self-tests off the
 *     boot task's stack (or shrink the tower's on-stack buffers).
 */
.align 4096
.global boot_stack_guard_page
boot_stack_guard_page:
    .skip 4096                  /* guard: not-present after InstallBootStackGuard() */
.align 4096
stack_bottom:
    .skip 1048576                /* 1 MiB boot stack — see history above */
stack_top:

/* 8 KiB-aligned: under KPTI, CR3 bit 12 set means "a user root is live"
 * (mm/kpti_roots.h), so every kernel root, the boot PML4 included, must
 * have bit 12 clear. kpti.cpp asserts it. */
.align 8192
boot_pml4:
    .skip 4096
boot_pdpt:
    .skip 4096
boot_pdpt_high:
    .skip 4096
boot_pd:
    .skip 4096


/* ---------------------------------------------------------------------------
 * 32-bit entry. The Multiboot2 loader jumps here with:
 *   eax = 0x36d76289 (Multiboot2 magic)
 *   ebx = physical address of the Multiboot2 info structure
 * ------------------------------------------------------------------------- */
.section .text.boot, "ax"
.code32
.global _start
.type _start, @function
_start:
    cli
    cld

    /* Set up a temporary 32-bit stack. */
    mov     esp, offset stack_top

    /* Stash the Multiboot2 handoff state before we touch any registers.
     * Don't clobber edi/esi anywhere between here and kernel_main. */
    mov     edi, eax            /* edi = Multiboot2 magic      */
    mov     esi, ebx            /* esi = info struct phys addr */

    /*
     * Build the page hierarchy.
     *
     *   PML4[0]             -> boot_pdpt        (identity half)
     *   PML4[511]           -> boot_pdpt_high   (higher half)
     *   boot_pdpt[0]        -> boot_pd          (maps 0..1 GiB)
     *   boot_pdpt_high[510] -> boot_pd          (maps 0xFFFFFFFF80000000..+1G)
     *   boot_pd[0..511]     -> phys 0..1 GiB in 2 MiB PS pages
     *
     * PML4 index 511 covers virtual [0xFFFF800000000000 .. top].
     * Inside that, PDPT index 510 covers [0xFFFFFFFF80000000 .. +1 GiB].
     * Index 511 would be [0xFFFFFFFFC0000000 .. +1 GiB].
     *
     * All three tables live in .bss.boot and are zero-initialised, so we
     * write only the entries we care about — unused slots stay zero, and
     * absent PML4/PDPT entries cause any stray access to #PF rather than
     * silently aliasing memory.
     */

    /* PML4[0] -> boot_pdpt (identity) */
    mov     eax, offset boot_pdpt
    or      eax, 0x03                   /* present | writable */
    mov     [boot_pml4 + 0], eax

    /* PML4[511] -> boot_pdpt_high (higher half). Each PML4 entry is 8 bytes
     * so slot 511 is at offset 511 * 8 = 0xFF8. */
    mov     eax, offset boot_pdpt_high
    or      eax, 0x03
    mov     [boot_pml4 + 0xFF8], eax

    /* boot_pdpt[0] -> boot_pd (identity-maps 0..1 GiB) */
    mov     eax, offset boot_pd
    or      eax, 0x03
    mov     [boot_pdpt + 0], eax

    /* boot_pdpt_high[510] -> boot_pd (maps 0xFFFFFFFF80000000..+1 GiB to the
     * same physical range). Slot 510 is at offset 510 * 8 = 0xFF0. */
    mov     eax, offset boot_pd
    or      eax, 0x03
    mov     [boot_pdpt_high + 0xFF0], eax

    /* Fill boot_pd with 512 × 2 MiB PS pages covering phys 0..1 GiB.
     * ebx is free here (it was stashed into esi earlier) so we use it as
     * the PD cursor. DO NOT touch edi/esi. */
    mov     ecx, 512                    /* 512 PDEs = 1 GiB */
    mov     ebx, offset boot_pd
    mov     eax, 0x00000083             /* phys 0, P | RW | PS (2 MiB huge) */
fill_pd_loop:
    mov     [ebx], eax
    add     ebx, 8                      /* next PDE (high 32 bits stay zero) */
    add     eax, 0x00200000             /* advance physical by 2 MiB        */
    loop    fill_pd_loop

    /* Load PML4 into CR3. */
    mov     eax, offset boot_pml4
    mov     cr3, eax

    /* Enable PAE (CR4.PAE = bit 5) plus SSE support bits:
     *   CR4.OSFXSR     (bit 9)  — OS uses FXSAVE/FXRSTOR
     *   CR4.OSXMMEXCPT (bit 10) — OS handles SIMD FP exceptions
     *
     * SSE2 is architecturally guaranteed on x86-64 and is part
     * of the Microsoft x64 ABI, so any real Win32 PE (and
     * almost any clang-compiled C code) will emit MOVUPS /
     * MOVAPS etc. Without OSFXSR, those instructions #UD in
     * ring 3.
     *
     * The kernel itself is built with -mno-sse / -mno-sse2 /
     * -mgeneral-regs-only, so it won't touch XMM state; no
     * FXSAVE/FXRSTOR on context switch is needed until
     * multiple ring-3 tasks actually use SSE simultaneously.
     */
    mov     eax, cr4
    or      eax, (1 << 5) | (1 << 9) | (1 << 10)
    mov     cr4, eax

    /* CR0 tune-up for SSE:
     *   CR0.EM = 0 (bit 2) — don't emulate FPU; SSE lives here
     *   CR0.MP = 1 (bit 1) — WAIT/FWAIT triggers #NM when TS=1
     * PE (bit 0) is already set by the BIOS/loader handoff.
     */
    mov     eax, cr0
    and     eax, ~(1 << 2)   /* clear CR0.EM */
    or      eax, (1 << 1)    /* set CR0.MP */
    mov     cr0, eax

    /* Enable long mode via EFER.LME (MSR 0xC0000080, bit 8). */
    mov     ecx, 0xC0000080
    rdmsr
    or      eax, (1 << 8)
    wrmsr

    /* Enable paging — CR0.PG (bit 31). PE (bit 0) is already set. */
    mov     eax, cr0
    or      eax, (1 << 31)
    mov     cr0, eax

    /* Load the 64-bit GDT and far-jump into the low 64-bit trampoline.
     * The trampoline performs a 64-bit absolute jump to the high-half
     * `long_mode_entry`. We can't ljmp directly to the high-VMA target
     * because ljmp's offset field is only 32 bits. */
    lgdt    [gdt64_descriptor]
    ljmp    0x08, offset long_mode_trampoline

.size _start, . - _start


/* ---------------------------------------------------------------------------
 * 64-bit trampoline, still at LOW VMA. Bridges the 32-bit ljmp (32-bit
 * offset) and the high-VMA kernel entry (64-bit absolute address). Keeps
 * the Multiboot2 handoff in rdi/rsi by zero-extending edi/esi.
 * ------------------------------------------------------------------------- */
.code64
.global long_mode_trampoline
.type long_mode_trampoline, @function
long_mode_trampoline:
    /* Reload data segments. In long mode ds/es/fs/gs/ss are mostly ignored
     * for data access, but some corner cases still consult the selector
     * limit/present bits — null them explicitly. */
    xor     ax, ax
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    /* Switch onto the boot stack via its HIGH-VMA alias.
     *
     * `stack_top` is linked at LOW VMA (.bss.boot, identity-mapped). Per-
     * process address spaces zero PML4[0..255] (the low half) at create
     * time, so any low-VA pointer becomes unmapped the moment Schedule()
     * activates a user AS. The boot task — which keeps using this stack
     * forever — would then double-fault on its very next push the next
     * time it ran on the CPU.
     *
     * The same physical pages are mapped TWICE in boot_pml4: at low VA
     * via PML4[0]→PDPT[0]→PD (identity) AND at high VA via
     * PML4[511]→PDPT[510]→same PD. The high alias lives in PML4[511],
     * which every per-process AS copies verbatim, so it stays mapped
     * across every CR3 switch. Bias the boot stack pointer up to that
     * alias here, immediately after long mode + paging come up.
     *
     * KERNEL_VIRTUAL_BASE = 0xFFFFFFFF80000000. movabs is required —
     * the constant is a 64-bit immediate. */
    mov     rsp, offset stack_top
    movabs  rax, 0xFFFFFFFF80000000
    add     rsp, rax
    xor     rbp, rbp                    /* end the call-chain for debuggers */

    /* Zero-extend the 32-bit Multiboot2 handoff state stashed in edi/esi
     * into the 64-bit argument registers kernel_main expects. */
    mov     edi, edi
    mov     esi, esi

    /* Jump to the high-VMA kernel entry. `offset long_mode_entry` resolves
     * to a 64-bit immediate (the symbol is at 0xFFFFFFFF80xxxxxx); `mov r64,
     * imm64` encodes it, and `jmp rax` does the indirect branch. The high
     * mapping is already active via boot_pml4[511] -> boot_pdpt_high[510]
     * -> boot_pd, so the instruction fetch at the new RIP resolves to the
     * same physical pages as the identity-mapped copy. */
    mov     rax, offset long_mode_entry
    jmp     rax

.size long_mode_trampoline, . - long_mode_trampoline


/* ---------------------------------------------------------------------------
 * Bootstrap GDT used only while we're in the trampoline. The kernel
 * re-installs its own GDT (with the same layout) from gdt.cpp once it
 * reaches C++. Kept in .rodata.boot so lgdt's operand resolves to a low
 * physical address (paging is off when lgdt runs). The descriptor's base
 * field points to gdt64, also in .rodata.boot.
 * ------------------------------------------------------------------------- */
.section .rodata.boot, "a"
.align 16
gdt64:
    .quad   0                               /* null descriptor       */
    .quad   0x00AF9A000000FFFF              /* 0x08 = 64-bit code    */
    .quad   0x00AF92000000FFFF              /* 0x10 = 64-bit data    */
gdt64_end:

gdt64_descriptor:
    .word   gdt64_end - gdt64 - 1
    .quad   gdt64


/* ---------------------------------------------------------------------------
 * High-VMA 64-bit GDT used by direct UEFI handoff (`entry_uefi`).
 * Lives in `.rodata` (linked at 0xFFFFFFFF80xxxxxx) so its address stays
 * valid under a non-zero physical KASLR slide where low identity memory at
 * 0x10xxxx does NOT contain the slid kernel image.
 * ------------------------------------------------------------------------- */
.section .rodata, "a"
.align 16
uefi_gdt64:
    .quad   0                               /* 0x00 = null descriptor */
    .quad   0x00AF9A000000FFFF              /* 0x08 = 64-bit code     */
    .quad   0x00AF92000000FFFF              /* 0x10 = 64-bit data     */
uefi_gdt64_end:

uefi_gdt64_descriptor:
    .word   uefi_gdt64_end - uefi_gdt64 - 1
    .quad   uefi_gdt64


/* ---------------------------------------------------------------------------
 * Direct 64-bit UEFI kernel entry. Invoked by boot/uefi/BOOTX64.EFI after
 * ExitBootServices and CR3 switch to the loader-constructed 4-level PML4
 * (which maps both low identity 0..4 GiB and the slid higher-half kernel).
 *
 * Entry ABI (SysV x86_64):
 *   rdi = physical address of DuetosBootInfo (mapped 1:1 in low & high)
 * ------------------------------------------------------------------------- */
.section .text, "ax"
.code64
.global entry_uefi
.type entry_uefi, @function
entry_uefi:
    cli
    cld

    /* Preserve DuetosBootInfo physical pointer across stack/GDT setup. */
    mov     rbx, rdi

    /* Switch onto the kernel's higher-half boot stack (`stack_top` lives in
     * `.bss.boot` at low VMA; adding KERNEL_VIRTUAL_BASE aliases it through
     * the slid higher-half mapping established by BOOTX64.EFI). */
    mov     rsp, offset stack_top
    movabs  rax, 0xFFFFFFFF80000000
    add     rsp, rax
    xor     rbp, rbp

    /* Match Multiboot2's CR4/CR0 SSE setup (PAE + OSFXSR + OSXMMEXCPT,
     * CR0.EM=0, CR0.MP=1) in case firmware left OSXMMEXCPT clear. */
    mov     rax, cr4
    or      rax, (1 << 5) | (1 << 9) | (1 << 10)
    mov     cr4, rax

    mov     rax, cr0
    and     rax, ~(1 << 2)
    or      rax, (1 << 1)
    mov     cr0, rax

    /* Load high-VMA 64-bit GDT and reload CS = 0x08 via REX.W RETF
     * (spelled as raw bytes because Clang rejects `lretq` in Intel syntax). */
    lgdt    [rip + uefi_gdt64_descriptor]
    push    0x08
    lea     rax, [rip + .Luefi_cs_reloaded]
    push    rax
    .byte   0x48, 0xCB

.Luefi_cs_reloaded:
    xor     ax, ax
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    /* Pass UEFI boot magic + DuetosBootInfo phys to long_mode_entry -> kernel_main. */
    mov     edi, 0x44554546                 /* kDuetosUefiBootMagic ("DUEF") */
    mov     rsi, rbx                        /* DuetosBootInfo physical address */
    jmp     long_mode_entry

.size entry_uefi, . - entry_uefi


/* ---------------------------------------------------------------------------
 * High-VMA kernel entry. Landed here by the trampoline's `jmp rax`; RIP is
 * now in the 0xFFFFFFFF80000000 range and subsequent fetches go through
 * the higher-half mapping. Tail-calls kernel_main() with the Multiboot2
 * handoff still intact.
 * ------------------------------------------------------------------------- */
.section .text, "ax"
.code64
.global long_mode_entry
.type long_mode_entry, @function
long_mode_entry:
    /* Randomize __stack_chk_guard with a per-boot-unique value
     * BEFORE calling kernel_main. kernel_main's prologue samples
     * __stack_chk_guard at entry; if we write the cookie here,
     * every subsequent function gets the randomized value and
     * nothing can drift between prologue/epilogue.
     *
     * Why here and not from C++: updating the cookie FROM within
     * kernel_main (after its prologue has already stashed the
     * compile-time constant) would cause __stack_chk_fail to
     * trip the moment any wrapper returns — the stashed constant
     * doesn't match the replaced current cookie. We sidestep
     * that by doing it pre-kernel_main, in assembly with no
     * protector overhead.
     *
     * Entropy source: RDTSC. TSC value at boot differs every
     * power-on; across cold boots the variance is effectively
     * the CPU uptime since the board powered on. An attacker
     * with image access still can't predict the cookie without
     * also knowing boot time down to the nanosecond. Hardware
     * RNG (RDSEED/RDRAND) would be stronger but requires a
     * CPUID gate to avoid #UD on pre-Ivy Bridge CPUs; deferred
     * to a follow-on slice.
     */
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    or      rax, 1          /* keep the low byte non-NUL */
    mov     rcx, offset __stack_chk_guard
    mov     [rcx], rax

    /* Mask every line on the legacy 8259 PIC (master + slave) before
     * any C++ code can `sti`. UEFI firmware leaves the PIC masked;
     * SeaBIOS / legacy-BIOS firmware does not. Without this early
     * mask, the first arch::Sti() inside kernel_main (or any of the
     * subsystems it spins up before reaching PicDisable() in
     * main.cpp's late init) lets a held IRQ fire — and since the
     * IDT entries 0x08..0x0F overlap the CPU exception vectors
     * until PicDisable() remaps them, a held line lands on
     * #DF / #TS / #NP / etc., which then double-faults on a
     * trap frame the firmware-set IST never expected.
     *
     * 0x21 = master PIC IMR (data port). 0xA1 = slave PIC IMR.
     * 0xFF on each masks all 8 lines. The full PicDisable() in
     * pic.cpp later reprograms vector base + cascade and re-masks;
     * this is the t=0 belt-and-suspenders so nothing can sneak in
     * before then. */
    mov     al, 0xFF
    out     0x21, al
    out     0xA1, al

    call    kernel_main

    /* kernel_main should never return. If it does, halt deterministically. */
hang:
    cli
    hlt
    jmp     hang

.size long_mode_entry, . - long_mode_entry


/* Mark the stack non-executable so the linker doesn't emit a PT_GNU_STACK
 * entry with execute permission (lld warns otherwise). */
.section .note.GNU-stack, "", @progbits
