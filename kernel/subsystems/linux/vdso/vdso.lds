/*
 * kernel/subsystems/linux/vdso/vdso.lds
 *
 * Linker script for the Linux vDSO shared object (ld.lld -shared).
 *
 * Everything lives in ONE read+exec PT_LOAD that starts at file offset 0
 * and vaddr 0 (FILEHDR PHDRS), so the stripped file can be copied
 * verbatim into one page and mapped at any page-aligned base: file
 * offset == vaddr == offset from the base. PT_DYNAMIC points into the
 * same segment. No writable data, no relocations (the build script
 * checks), no TLS.
 *
 * `__ehdr_start` (provided by the linker because the ELF header is part of
 * the PT_LOAD) is the image base; vdso.S finds the vvar page at
 * `__ehdr_start - 4096`.
 */

PHDRS
{
    text    PT_LOAD    FILEHDR PHDRS FLAGS(5); /* R + X */
    dynamic PT_DYNAMIC FLAGS(4);
}

SECTIONS
{
    . = SIZEOF_HEADERS;

    .hash           : { *(.hash) }              :text
    .gnu.hash       : { *(.gnu.hash) }          :text
    .dynsym         : { *(.dynsym) }            :text
    .dynstr         : { *(.dynstr) }            :text
    .gnu.version    : { *(.gnu.version) }       :text
    .gnu.version_d  : { *(.gnu.version_d) }     :text
    .gnu.version_r  : { *(.gnu.version_r) }     :text
    .dynamic        : { *(.dynamic) }           :text :dynamic
    .rodata         : { *(.rodata .rodata.*) }  :text

    .text           : ALIGN(16) { *(.text .text.*) } :text

    /DISCARD/ : {
        *(.data .data.* .bss .bss.*)
        *(.note.*)
        *(.comment)
        *(.eh_frame*)
        *(.gnu.linkonce.*)
    }
}

VERSION
{
    LINUX_2.6 {
    global:
        __kernel_rt_sigreturn;
        clock_gettime;
        __vdso_clock_gettime;
        gettimeofday;
        __vdso_gettimeofday;
        time;
        __vdso_time;
        getcpu;
        __vdso_getcpu;
    local: *;
    };
}
