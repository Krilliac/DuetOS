/*
 * userland/libs/vcruntime140_1/vcruntime140_1.c
 *
 * Freestanding DuetOS vcruntime140_1.dll — MSVC 2019+/2022 FH4 C++
 * exception-handling forwarder DLL.
 *
 * Exports __CxxFrameHandler4 as a PE cross-DLL forwarder to
 * vcruntime140.__CxxFrameHandler4 (our real FH4 personality in
 * userland/libs/vcruntime140/vcruntime140.c). This empty anchor TU
 * gives lld-link a valid COFF object while /export emits the forwarder
 * RVA into the export directory.
 *
 * Build: tools/build/build-stub-dll.sh at /base:0x104C0000.
 */

/*
 * __NLG_Dispatch2 / __NLG_Return2 are MSVC debugger non-local-goto
 * notification hooks invoked during C++ EH unwinding. No debugger is
 * attached under DuetOS, so both are safe no-ops rather than forwarding
 * to __CxxFrameHandler4 (whose 4-arg exception signature would fault).
 */
void __NLG_Dispatch2(void) {}

void __NLG_Return2(void) {}

int _duetos_vcruntime140_1_anchor(void)
{
    return 0;
}
