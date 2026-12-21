/*
 * DuetOS — userland `_start`, v1.
 *
 * Receives the SysV AMD64 native ELF initial stack from the kernel
 * (`PopulateNativeInitialStack`): 16-byte-aligned `%rsp` pointing to
 * `[argc, argv[0..argc-1], NULL, envp[0..envc-1], NULL, strings]`, and
 * invokes `main(argc, argv, envp)` with SysV register arguments
 * (`%rdi = argc`, `%rsi = argv`, `%rdx = envp`) and `%rsp % 16 == 0`
 * before `callq main` (so `main` enters with `%rsp % 16 == 8`).
 *
 * Compatibility:
 *   - `int main(void)` and `int main(int argc, char** argv)` callees are
 *     ABI-compatible because `%rdi/%rsi/%rdx` are caller-saved.
 *   - Legacy callers that enter `_start` with a `-8`-biased zeroed stack
 *     (`(%rsp & 15) != 0`, e.g. bootstrap service activation) synthesize an
 *     empty `{ NULL }` `argv`/`envp` pair on stack and pass `argc = 0`.
 *
 * `int 0x80` is the canonical DuetOS userland syscall ABI:
 *   eax = syscall number, rdi/rsi/rdx/r10/r8/r9 = args.
 */

    .text
    .globl _start
    .type _start, @function
_start:
    xorq    %rbp, %rbp              /* ABI: deepest stack frame has RBP = 0 */
    testq   $15, %rsp               /* 16-byte-aligned SysV native stack? */
    jnz     .Llegacy_empty_args
    movq    (%rsp), %rdi            /* arg0: argc */
    leaq    8(%rsp), %rsi           /* arg1: &argv[0] */
    leaq    16(%rsp,%rdi,8), %rdx   /* arg2: &envp[0] = &argv[argc + 1] */
    jmp     .Lcall_main
.Llegacy_empty_args:
    andq    $-16, %rsp              /* align stack down to 16 bytes */
    subq    $16, %rsp               /* reserve 16 bytes for empty { NULL } */
    movq    $0, (%rsp)
    movq    $0, 8(%rsp)
    xorl    %edi, %edi              /* argc = 0 */
    movq    %rsp, %rsi              /* argv = { NULL } */
    movq    %rsp, %rdx              /* envp = { NULL } */
.Lcall_main:
    callq   main                    /* main returns int in eax */

    /* Fall through into exit(eax). */
    movl    %eax, %edi              /* exit code */
    movl    $0, %eax                /* SYS_EXIT */
    int     $0x80
1:
    /* SYS_EXIT does not return; trap if it ever does. */
    ud2
    jmp     1b

    .size _start, .-_start

    .section .note.GNU-stack,"",@progbits
