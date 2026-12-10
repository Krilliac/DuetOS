/*
 * kernel/arch/aarch64/hw/user/init/user.ld
 *
 * Link script of the EL0 /init ELF: static, non-PIC, at the classic
 * 0x400000. One PT_LOAD per permission class, each starting on its own
 * 4 KiB page so the loader can map them W^X without sharing a page:
 *   text   R+X   .text
 *   rodata R     .rodata
 *   data   R+W   .data + .bss (filesz < memsz: the loader zeroes the rest)
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
}

SECTIONS
{
    . = 0x400000;
    .text : { *(.text._start) *(.text .text.*) } :text

    . = ALIGN(4096);
    .rodata : { *(.rodata .rodata.*) } :rodata

    . = ALIGN(4096);
    .data : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame .eh_frame_hdr) }
}
