/*
 * DuetOS aarch64 kernel linker script (QEMU `virt` bring-up tier).
 *
 * The image is linked at a fixed higher-half VMA (TTBR1 region) and is
 * position-independent until the MMU is on: boot.S only uses PC-relative
 * ADR/ADRP before it switches to the high VA, so the flat `Image` can be
 * placed at any 2 MiB-aligned physical address (Linux arm64 Image protocol,
 * text_offset = 0). kimage_voffset = KERNEL_VBASE - <runtime load PA>.
 *
 *   0xFFFF000000000000 + PA        - linear "direct map" of physical memory
 *                                    (RAM normal WB, MMIO device-nGnRnE)
 *   0xFFFFFF8000000000 + off       - kernel image (TTBR1 L0[511])
 *
 * The LMAs below (KERNEL_LOAD_PA) only matter for ELF loaders: QEMU loads an
 * ELF at p_paddr and jumps to e_entry, which is set to the physical address
 * of the Image header so the CPU starts with the MMU off at a real PA.
 *
 * Layout (each region page-aligned so the final 4 KiB tables can apply
 * W^X per region):
 *   .text     RX   Image header, boot, vectors, code
 *   .rodata   R    (+ .init_array)
 *   .data     RW
 *   .bss      RW   zeroed by boot.S after the MMU is on
 *   .pgtbl    RW   early page tables (zeroed by boot.S with the MMU off)
 *   .stack    RW   boot stack
 */

OUTPUT_ARCH(aarch64)

KERNEL_VBASE   = 0xFFFFFF8000000000;
KERNEL_LOAD_PA = 0x40200000;

ENTRY(_kernel_entry_pa)

SECTIONS
{
    . = KERNEL_VBASE;
    _kernel_start = .;

    .text : AT(ADDR(.text) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        _text_start = .;
        KEEP(*(.text.head))
        *(.text.boot)
        KEEP(*(.text.vectors))
        *(.text .text.*)
    }
    . = ALIGN(4K);
    _text_end = .;

    .rodata : AT(ADDR(.rodata) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        _rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(8);
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;
    }
    . = ALIGN(4K);
    _rodata_end = .;

    .data : AT(ADDR(.data) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        _data_start = .;
        *(.data .data.*)
    }

    /* Everything below is NOBITS: not part of the flat Image file but
     * covered by the Image header's image_size so the loader keeps it
     * free. */
    . = ALIGN(4K);
    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4K);
    .pgtbl (NOLOAD) : AT(ADDR(.pgtbl) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        __early_pgtbl_start = .;
        . += 5 * 4096;
        __early_pgtbl_end = .;
    }

    . = ALIGN(4K);
    .stack (NOLOAD) : AT(ADDR(.stack) - KERNEL_VBASE + KERNEL_LOAD_PA)
    {
        __boot_stack_bottom = .;
        . += 64K;
        __boot_stack_top = .;
    }

    . = ALIGN(2M);
    _kernel_end = .;

    /DISCARD/ :
    {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
        *(.ARM.exidx* .ARM.extab*)
        *(.interp .dynamic .dynsym .dynstr .hash .gnu.hash)
    }
}

__kernel_image_size = _kernel_end - _kernel_start;
_data_end = __bss_start;
_kernel_entry_pa = KERNEL_LOAD_PA;

ASSERT(_kernel_end - _kernel_start <= 0x40000000, "kernel image exceeds the 1 GiB early L2 window")
ASSERT((__boot_stack_top & 0xF) == 0, "boot stack top must be 16-byte aligned")
