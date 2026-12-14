#include "ntdll_internal.h"
#include "../common/pe_unwind_bounds.h"

/* ------------------------------------------------------------------
 * SEH unwind helpers
 *
 * RtlCaptureContext (real register snapshot), RtlLookupFunctionEntry
 * (real table-based .pdata lookup for the main EXE), and
 * RtlVirtualUnwind (real UNWIND_INFO unwind-code interpreter) are
 * implemented — the T6-02 unwinder. RtlCaptureStackBackTrace uses
 * them but only resolves EXE frames (cross-module lookup is a
 * follow-on). RtlUnwindEx and the kernel fault -> user exception
 * dispatch are the next slice and still stub (terminate) so the
 * un-handled path fails safe rather than mis-unwinding.
 * ------------------------------------------------------------------ */

/* SYS_DLL_BASE_BY_NAME = 172, empty name => calling EXE's base
 * (post-ASLR). Same trampoline kernel32 GetModuleHandleW(NULL)
 * uses; ntdll issues it directly to stay the bottom layer. */
static unsigned long long ntdll_exe_base(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)172), "D"((long long)0), "S"((long long)0) : "memory");
    return (unsigned long long)rv;
}

/* SYS_MODULE_BASE_BY_VA = 207 — reverse-map a code VA to the load
 * base of the module (EXE or any preloaded DLL) that contains it.
 * This is what makes RtlLookupFunctionEntry cross-module: an SEH
 * frame walk that steps from the EXE into kernel32 / ntdll still
 * resolves each frame's .pdata. 0 = VA in no known module. */
static unsigned long long ntdll_module_base_by_va(unsigned long long va)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)207) /* SYS_MODULE_BASE_BY_VA */, "D"(va) : "memory");
    return (unsigned long long)rv;
}

__declspec(dllexport) void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage)
{
    const unsigned long long base = ntdll_module_base_by_va((unsigned long long)PcValue);
    if (BaseOfImage != (void**)0)
        *BaseOfImage = (void*)base;
    return (void*)base;
}

/* x64 IMAGE_RUNTIME_FUNCTION_ENTRY — three RVAs. */
typedef struct
{
    unsigned int BeginAddress;
    unsigned int EndAddress;
    unsigned int UnwindInfoAddress;
} RUNTIME_FUNCTION;

/* Dynamic x64 unwind table registry (RtlAddFunctionTable /
 * RtlInstallFunctionTableCallback / RtlDeleteFunctionTable).
 * Required by x64 JIT runtimes (Mono, .NET CoreCLR, V8, LLVM MCJIT)
 * so generated code ranges register SEH unwind info cleanly. */
typedef RUNTIME_FUNCTION* (*PGET_RUNTIME_FUNCTION_CALLBACK)(unsigned long long ControlPc, void* Context);

typedef struct
{
    unsigned char in_use;
    unsigned char is_callback;
    unsigned int entry_count_or_len;
    unsigned long long key;
    unsigned long long base_address;
    void* table_or_callback;
    void* context;
} NTDLL_DYN_FUNC_TABLE;

#define NTDLL_MAX_DYN_FUNC_TABLES 64u
static NTDLL_DYN_FUNC_TABLE g_dyn_func_tables[NTDLL_MAX_DYN_FUNC_TABLES];
static volatile int g_dyn_func_lock = 0;

static void ntdll_seh_yield(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)3) /* SYS_YIELD */ : "memory");
    (void)rv;
}

static void ntdll_dyn_lock(void)
{
    int expected = 0;
    while (!__atomic_compare_exchange_n(&g_dyn_func_lock, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
    {
        expected = 0;
        ntdll_seh_yield();
    }
}

static void ntdll_dyn_unlock(void)
{
    __atomic_store_n(&g_dyn_func_lock, 0, __ATOMIC_RELEASE);
}

__declspec(dllexport) unsigned char RtlAddFunctionTable(void* FunctionTable, unsigned int EntryCount,
                                                        unsigned long long BaseAddress)
{
    if (!FunctionTable || EntryCount == 0u)
        return 0u;
    const unsigned long long key = (unsigned long long)FunctionTable;
    ntdll_dyn_lock();
    int slot = -1;
    for (unsigned int i = 0u; i < NTDLL_MAX_DYN_FUNC_TABLES; ++i)
    {
        if (g_dyn_func_tables[i].in_use && g_dyn_func_tables[i].key == key)
        {
            slot = (int)i;
            break;
        }
        if (!g_dyn_func_tables[i].in_use && slot < 0)
            slot = (int)i;
    }
    if (slot < 0)
    {
        ntdll_dyn_unlock();
        return 0u;
    }
    g_dyn_func_tables[slot].in_use = 1u;
    g_dyn_func_tables[slot].is_callback = 0u;
    g_dyn_func_tables[slot].entry_count_or_len = EntryCount;
    g_dyn_func_tables[slot].key = key;
    g_dyn_func_tables[slot].base_address = BaseAddress;
    g_dyn_func_tables[slot].table_or_callback = FunctionTable;
    g_dyn_func_tables[slot].context = (void*)0;
    ntdll_dyn_unlock();
    return 1u;
}

__declspec(dllexport) unsigned char RtlInstallFunctionTableCallback(unsigned long long TableIdentifier,
                                                                    unsigned long long BaseAddress, unsigned int Length,
                                                                    void* Callback, void* Context,
                                                                    const unsigned short* OutOfProcessCallbackDll)
{
    (void)OutOfProcessCallbackDll;
    /* Per x64 Windows ABI, TableIdentifier MUST have low 2 bits == 0x3. */
    if ((TableIdentifier & 0x3ULL) != 0x3ULL || !Callback || Length == 0u ||
        (unsigned long long)Length > (~0ULL - BaseAddress))
        return 0u;
    ntdll_dyn_lock();
    int slot = -1;
    for (unsigned int i = 0u; i < NTDLL_MAX_DYN_FUNC_TABLES; ++i)
    {
        if (g_dyn_func_tables[i].in_use && g_dyn_func_tables[i].key == TableIdentifier)
        {
            slot = (int)i;
            break;
        }
        if (!g_dyn_func_tables[i].in_use && slot < 0)
            slot = (int)i;
    }
    if (slot < 0)
    {
        ntdll_dyn_unlock();
        return 0u;
    }
    g_dyn_func_tables[slot].in_use = 1u;
    g_dyn_func_tables[slot].is_callback = 1u;
    g_dyn_func_tables[slot].entry_count_or_len = Length;
    g_dyn_func_tables[slot].key = TableIdentifier;
    g_dyn_func_tables[slot].base_address = BaseAddress;
    g_dyn_func_tables[slot].table_or_callback = Callback;
    g_dyn_func_tables[slot].context = Context;
    ntdll_dyn_unlock();
    return 1u;
}

__declspec(dllexport) unsigned char RtlDeleteFunctionTable(void* FunctionTable)
{
    if (!FunctionTable)
        return 0u;
    const unsigned long long key = (unsigned long long)FunctionTable;
    unsigned char removed = 0u;
    ntdll_dyn_lock();
    for (unsigned int i = 0u; i < NTDLL_MAX_DYN_FUNC_TABLES; ++i)
    {
        if (g_dyn_func_tables[i].in_use && g_dyn_func_tables[i].key == key)
        {
            g_dyn_func_tables[i].in_use = 0u;
            removed = 1u;
            break;
        }
    }
    ntdll_dyn_unlock();
    return removed;
}

static void* ntdll_lookup_dynamic_function_entry(unsigned long long ControlPc, unsigned long long* ImageBase)
{
    for (unsigned int i = 0u; i < NTDLL_MAX_DYN_FUNC_TABLES; ++i)
    {
        ntdll_dyn_lock();
        NTDLL_DYN_FUNC_TABLE snap = g_dyn_func_tables[i];
        ntdll_dyn_unlock();
        if (!snap.in_use)
            continue;
        if (snap.is_callback)
        {
            if (ControlPc >= snap.base_address &&
                (ControlPc - snap.base_address) < (unsigned long long)snap.entry_count_or_len)
            {
                PGET_RUNTIME_FUNCTION_CALLBACK cb = (PGET_RUNTIME_FUNCTION_CALLBACK)snap.table_or_callback;
                RUNTIME_FUNCTION* rf = cb ? cb(ControlPc, snap.context) : (RUNTIME_FUNCTION*)0;
                if (rf != (RUNTIME_FUNCTION*)0)
                {
                    if (ImageBase != (unsigned long long*)0)
                        *ImageBase = snap.base_address;
                    return (void*)rf;
                }
            }
        }
        else if (ControlPc >= snap.base_address && (ControlPc - snap.base_address) <= 0xFFFFFFFFULL)
        {
            const unsigned int off = (unsigned int)(ControlPc - snap.base_address);
            const RUNTIME_FUNCTION* fns = (const RUNTIME_FUNCTION*)snap.table_or_callback;
            if (fns)
            {
                for (unsigned int j = 0u; j < snap.entry_count_or_len; ++j)
                {
                    if (off >= fns[j].BeginAddress && off < fns[j].EndAddress)
                    {
                        if (ImageBase != (unsigned long long*)0)
                            *ImageBase = snap.base_address;
                        return (void*)&fns[j];
                    }
                }
            }
        }
    }
    return (void*)0;
}

/* Real table-based RtlLookupFunctionEntry: find the
 * RUNTIME_FUNCTION whose [Begin,End) covers ControlPc by reading
 * the owning module's in-memory .pdata
 * (IMAGE_DIRECTORY_ENTRY_EXCEPTION). Cross-module: the kernel
 * resolves which image (EXE or any preloaded DLL) maps ControlPc,
 * so an SEH walk that crosses the EXE↔kernel32↔ntdll boundary
 * resolves every frame. Falls back to the EXE base when the
 * kernel can't classify the VA (keeps single-module PEs working
 * even pre-registration), and finally consults the dynamic JIT
 * function-table registry. Pure reads of already-mapped state. */
__declspec(dllexport) void* RtlLookupFunctionEntry(unsigned long long ControlPc, unsigned long long* ImageBase,
                                                   void* HistoryTable)
{
    (void)HistoryTable;
    unsigned long long base = ntdll_module_base_by_va(ControlPc);
    if (base == 0)
        base = ntdll_exe_base();
    if (base != 0 && ControlPc >= base)
    {
        DUET_PE_VIEW view;
        if (duet_pe_parse((const void*)base, &view) && ControlPc - base < view.size)
        {
            if (ImageBase != (unsigned long long*)0)
                *ImageBase = base;
            const RUNTIME_FUNCTION* fns = (const RUNTIME_FUNCTION*)(view.base + view.pdata_rva);
            const unsigned int n = view.pdata_size / (unsigned int)sizeof(RUNTIME_FUNCTION);
            const unsigned int off = (unsigned int)(ControlPc - base);
            /* .pdata is sorted by BeginAddress — binary search. */
            unsigned int lo = 0, hi = n;
            while (lo < hi)
            {
                const unsigned int mid = lo + (hi - lo) / 2;
                if (off < fns[mid].BeginAddress)
                    hi = mid;
                else if (off >= fns[mid].EndAddress)
                    lo = mid + 1;
                else
                    return (void*)&fns[mid];
            }
        }
    }
    return ntdll_lookup_dynamic_function_entry(ControlPc, ImageBase);
}

/* CONTEXT GPR offsets by x64 unwind register number (RSP=4). */
static const unsigned short k_ctx_gpr_off[16] = {0x78, 0x80, 0x88, 0x90, 0x98, 0xA0, 0xA8, 0xB0,
                                                 0xB8, 0xC0, 0xC8, 0xD0, 0xD8, 0xE0, 0xE8, 0xF0};
static unsigned long long* nt_reg(void* c, int i)
{
    return (unsigned long long*)((unsigned char*)c + k_ctx_gpr_off[i & 15]);
}
static unsigned long long* nt_rsp(void* c)
{
    return (unsigned long long*)((unsigned char*)c + 0x98);
}
static unsigned long long* nt_rip(void* c)
{
    return (unsigned long long*)((unsigned char*)c + 0xF8);
}
static void nt_restore_xmm(void* c, int i, const void* saved)
{
    /* CONTEXT.Xmm0 begins at 0x1a0; each M128A is 16 bytes.
     * Copy bytewise because unwind save slots need not satisfy a
     * native C alignment assumption. */
    unsigned char* dst = (unsigned char*)c + 0x1A0 + (unsigned)(i & 15) * 16u;
    const unsigned char* src = (const unsigned char*)saved;
    for (unsigned j = 0; j < 16u; ++j)
        dst[j] = src[j];
}
static int nt_nonvolatile_gpr(unsigned reg)
{
    return reg == 3u || reg == 5u || reg == 6u || reg == 7u || reg >= 12u;
}
static int nt_unwind_op_width(unsigned short code, unsigned frreg, unsigned* width)
{
    const unsigned op = (code >> 8) & 0x0Fu;
    const unsigned info = (code >> 12) & 0x0Fu;
    if (op == 0u)
    {
        if (!nt_nonvolatile_gpr(info))
            return 0;
        *width = 1u;
    }
    else if (op == 1u)
    {
        if (info > 1u)
            return 0;
        *width = info == 0u ? 2u : 3u;
    }
    else if (op == 2u)
    {
        *width = 1u;
    }
    else if (op == 3u)
    {
        if (info != 0u || frreg == 0u || !nt_nonvolatile_gpr(frreg))
            return 0;
        *width = 1u;
    }
    else if (op == 4u || op == 5u)
    {
        if (!nt_nonvolatile_gpr(info))
            return 0;
        *width = op == 4u ? 2u : 3u;
    }
    else if (op == 8u || op == 9u)
    {
        if (info < 6u)
            return 0;
        *width = op == 8u ? 2u : 3u;
    }
    else if (op == 10u)
    {
        if (info > 1u)
            return 0;
        *width = 1u;
    }
    else
    {
        return 0;
    }
    return 1;
}
static int nt_validate_unwind_chain(const DUET_PE_VIEW* view, const RUNTIME_FUNCTION* first)
{
    return duet_pe_validate_unwind_chain(view, first);
}
static unsigned nt_prolog_offset(const unsigned char* ui, unsigned long long image_base, const RUNTIME_FUNCTION* rf,
                                 unsigned long long control_pc)
{
    const unsigned long long begin = image_base + rf->BeginAddress;
    if (control_pc <= begin)
        return 0u;
    const unsigned long long offset = control_pc - begin;
    return offset >= (unsigned long long)ui[1] ? 0xFFu : (unsigned)offset;
}
static int nt_chain_frame_established(const DUET_PE_VIEW* view, const RUNTIME_FUNCTION* first,
                                      unsigned long long image_base, unsigned long long control_pc)
{
    return duet_pe_chain_frame_established(view, first, image_base, control_pc);
}

/* Validated handler/establisher lookup shared by the dispatch and
 * unwind passes. The returned handler is inside an executable image
 * section and its first handler-data word is in-bounds. */
unsigned char RtlpReadUnwindHandler(unsigned long long ImageBase, unsigned long long ControlPc, void* FunctionEntry,
                                    void* ContextRecord, void** Handler, void** HandlerData,
                                    unsigned long long* EstablisherFrame)
{
    if (Handler != (void**)0)
        *Handler = (void*)0;
    if (HandlerData != (void**)0)
        *HandlerData = (void*)0;
    if (FunctionEntry == (void*)0 || ContextRecord == (void*)0 || EstablisherFrame == (unsigned long long*)0)
        return 0;

    DUET_PE_VIEW view;
    const RUNTIME_FUNCTION* first = (const RUNTIME_FUNCTION*)FunctionEntry;
    if (ntdll_module_base_by_va(ControlPc) != ImageBase || !duet_pe_parse((const void*)ImageBase, &view) ||
        ControlPc < ImageBase || ControlPc - ImageBase >= view.size || !nt_validate_unwind_chain(&view, first))
        return 0;

    DUET_PE_UNWIND_LAYOUT head;
    if (!duet_pe_unwind_layout(&view, first, &head))
        return 0;
    const int frame_established = nt_chain_frame_established(&view, first, ImageBase, ControlPc);
    *EstablisherFrame = frame_established
                            ? (*nt_reg(ContextRecord, (int)head.frreg) - (unsigned long long)head.froff * 16ULL)
                            : *nt_rsp(ContextRecord);

    const RUNTIME_FUNCTION* rf = first;
    for (unsigned guard = 0; guard < 32u; ++guard)
    {
        DUET_PE_UNWIND_LAYOUT layout;
        if (!duet_pe_unwind_layout(&view, rf, &layout))
            return 0;
        if ((layout.flags & 0x4u) != 0u)
        {
            rf = (const RUNTIME_FUNCTION*)layout.tail;
            continue;
        }
        if ((layout.flags & 0x3u) != 0u)
        {
            const unsigned int handler_rva = duet_pe_u32(layout.tail);
            if (!duet_pe_rva_executable(&view, handler_rva))
                return 0;
            if (Handler != (void**)0)
                *Handler = (void*)(ImageBase + handler_rva);
            if (HandlerData != (void**)0)
                *HandlerData = (void*)(layout.tail + 4u);
        }
        return (unsigned char)layout.flags;
    }
    return 0;
}

/* Real x64 table-based RtlVirtualUnwind — see the matching
 * kernel32 copy for the full commentary (Windows forwards this
 * kernel32 -> ntdll; we carry both). Pure: interprets UNWIND_INFO
 * codes to lift ContextRecord to the caller frame, then pops the
 * return address into Rip. */
__declspec(dllexport) void* RtlVirtualUnwind(unsigned long HandlerType, unsigned long long ImageBase,
                                             unsigned long long ControlPc, void* FunctionEntry, void* ContextRecord,
                                             void** HandlerData, unsigned long long* EstablisherFrame,
                                             void* ContextPointers)
{
    (void)HandlerType;
    (void)ContextPointers;
    if (HandlerData != (void**)0)
        *HandlerData = (void*)0;
    if (FunctionEntry == (void*)0 || ContextRecord == (void*)0)
        return (void*)0;
    const RUNTIME_FUNCTION* rf = (const RUNTIME_FUNCTION*)FunctionEntry;
    DUET_PE_VIEW view;
    if (ntdll_module_base_by_va(ControlPc) != ImageBase || !duet_pe_parse((const void*)ImageBase, &view) ||
        ControlPc < ImageBase || ControlPc - ImageBase >= view.size || !nt_validate_unwind_chain(&view, rf))
        return (void*)0;
    DUET_PE_UNWIND_LAYOUT head;
    if (!duet_pe_unwind_layout(&view, rf, &head))
        return (void*)0;
    const int frame_established = nt_chain_frame_established(&view, rf, ImageBase, ControlPc);
    const unsigned long long frame_base =
        frame_established ? (*nt_reg(ContextRecord, (int)head.frreg) - (unsigned long long)head.froff * 16ULL)
                          : *nt_rsp(ContextRecord);
    for (int g = 0; g < 32; ++g)
    {
        const unsigned char* ui = (const unsigned char*)(ImageBase + rf->UnwindInfoAddress);
        const unsigned char flags = (unsigned char)(ui[0] >> 3);
        const unsigned char count = ui[2];
        const unsigned char frreg = (unsigned char)(ui[3] & 0x0F);
        const unsigned char froff = (unsigned char)(ui[3] >> 4);
        const unsigned short* codes = (const unsigned short*)(ui + 4);
        const unsigned prolog_offset = g == 0 ? nt_prolog_offset(ui, ImageBase, rf, ControlPc) : 0xFFu;
        const unsigned long long fb = frame_base;
        unsigned i = 0;
        while (i < count)
        {
            const unsigned short cw = codes[i];
            const unsigned op = (cw >> 8) & 0x0F, info = (cw >> 12) & 0x0F;
            const unsigned code_offset = cw & 0xFFu;
            unsigned width = 0;
            if (!nt_unwind_op_width(cw, frreg, &width) || width > count - i)
                return (void*)0;
            if (code_offset > prolog_offset)
            {
                i += width;
                continue;
            }
            unsigned long long* rsp = nt_rsp(ContextRecord);
            if (op == 0)
            {
                *nt_reg(ContextRecord, (int)info) = *(unsigned long long*)(*rsp);
                *rsp += 8;
            }
            else if (op == 1)
            {
                if (info == 0)
                    *rsp += (unsigned long long)codes[i + 1] * 8ULL;
                else
                    *rsp += (unsigned long long)duet_pe_u32(&codes[i + 1]);
            }
            else if (op == 2)
            {
                *rsp += (unsigned long long)info * 8ULL + 8ULL;
            }
            else if (op == 3)
            {
                *rsp = *nt_reg(ContextRecord, (int)frreg) - (unsigned long long)froff * 16ULL;
            }
            else if (op == 4)
            {
                *nt_reg(ContextRecord, (int)info) =
                    *(unsigned long long*)(fb + (unsigned long long)codes[i + 1] * 8ULL);
            }
            else if (op == 5)
            {
                *nt_reg(ContextRecord, (int)info) =
                    *(unsigned long long*)(fb + (unsigned long long)duet_pe_u32(&codes[i + 1]));
            }
            else if (op == 8)
            {
                const unsigned long long off = (unsigned long long)codes[i + 1] * 16ULL;
                nt_restore_xmm(ContextRecord, (int)info, (const void*)(fb + off));
            }
            else if (op == 9)
            {
                const unsigned long long off = (unsigned long long)duet_pe_u32(&codes[i + 1]);
                nt_restore_xmm(ContextRecord, (int)info, (const void*)(fb + off));
            }
            else if (op == 10)
            {
                const unsigned long long b = *rsp + (info ? 8ULL : 0ULL);
                *nt_rip(ContextRecord) = *(unsigned long long*)b;
                *rsp = *(unsigned long long*)(b + 24ULL);
                if (EstablisherFrame != (unsigned long long*)0)
                    *EstablisherFrame = fb;
                return (void*)0;
            }
            else
            {
                return (void*)0; /* prevalidation makes this unreachable */
            }
            i += width;
        }
        if (flags & 0x4)
        {
            rf = (const RUNTIME_FUNCTION*)(codes + (unsigned)((count + 1) & ~1u));
            continue;
        }
        break;
    }
    unsigned long long* rsp = nt_rsp(ContextRecord);
    *nt_rip(ContextRecord) = *(unsigned long long*)(*rsp);
    *rsp += 8;
    if (EstablisherFrame != (unsigned long long*)0)
        *EstablisherFrame = *rsp;
    return (void*)0;
}

/* RtlCaptureContext lives in seh_trampolines.S — naked-in-C was
 * too fragile (string-literal asm body, hand-copied CONTEXT
 * offsets per entry). The .S file consolidates the three SEH
 * trampolines (Capture/Restore/KiUserExceptionDispatcher) around
 * one canonical offset table. */
__declspec(dllexport) void RtlCaptureContext(void* ContextRecord);

__declspec(dllexport) unsigned short RtlCaptureStackBackTrace(unsigned long FramesToSkip, unsigned long FramesToCapture,
                                                              void** BackTrace, unsigned long* BackTraceHash)
{
    if (BackTrace == (void**)0 || FramesToCapture == 0)
        return 0;
    unsigned char ctxbuf[1232] __attribute__((aligned(16)));
    for (int z = 0; z < 1232; ++z)
        ctxbuf[z] = 0;
    RtlCaptureContext(ctxbuf);
    unsigned long hash = 0;
    unsigned short n = 0;
    for (unsigned long d = 0; d < FramesToSkip + FramesToCapture && n < 0xFFFF; ++d)
    {
        unsigned long long pc = *nt_rip(ctxbuf);
        if (pc == 0)
            break;
        unsigned long long ib = 0;
        void* fe = RtlLookupFunctionEntry(pc, &ib, (void*)0);
        if (fe == (void*)0)
            break;
        unsigned long long est = 0;
        RtlVirtualUnwind(0, ib, pc, fe, ctxbuf, (void**)0, &est, (void*)0);
        unsigned long long npc = *nt_rip(ctxbuf);
        if (npc == 0 || npc == pc)
            break;
        if (d >= FramesToSkip)
        {
            BackTrace[n++] = (void*)npc;
            hash += (unsigned long)npc;
        }
    }
    if (BackTraceHash != (unsigned long*)0)
        *BackTraceHash = hash;
    return n;
}

/* RtlUnwind / RtlUnwindEx now live in ntdll_dispatch.c (real
 * frame-walking unwinder, T6-02 slice 3). */

/* RtlGetVersion / RtlVerifyVersionInfo — same v0 build as
 * kernel32 GetVersionEx, but with NTSTATUS returns. Used by
 * Vista+ apps that bypass the deprecated GetVersionEx and ask
 * RtlGetVersion directly. Win10 build 19041 matches the
 * registry stub in advapi32. */
__declspec(dllexport) NTSTATUS RtlGetVersion(void* info)
{
    if (!info)
        return 0xC000000DUL;
    DWORD* p = (DWORD*)info;
    DWORD struct_size = p[0];
    if (struct_size < 276)
        return 0xC0000023UL;
    p[1] = 10;
    p[2] = 0;
    p[3] = 19041;
    p[4] = 2;
    unsigned short* csd = (unsigned short*)((unsigned char*)info + 20);
    csd[0] = 0;
    if (struct_size >= 284)
    {
        unsigned short* tail = (unsigned short*)((unsigned char*)info + 276);
        tail[0] = 0;
        tail[1] = 0;
        tail[2] = 0;
        tail[3] = 1;
    }
    return 0;
}

__declspec(dllexport) NTSTATUS RtlVerifyVersionInfo(void* info, DWORD type_mask, unsigned long long cond_mask)
{
    (void)info;
    (void)type_mask;
    (void)cond_mask;
    return 0;
}

/* RtlComputeCrc32. Reflected polynomial 0xEDB88320. */
__declspec(dllexport) DWORD RtlComputeCrc32(DWORD seed, const unsigned char* buf, ULONG len)
{
    DWORD crc = seed ^ 0xFFFFFFFFu;
    for (ULONG i = 0; i < len; ++i)
    {
        crc ^= buf[i];
        for (int j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc ^ 0xFFFFFFFFu;
}

/* SYS_RANDOM_BYTES (212): fill [buf, buf+len) from the kernel CSPRNG
 * (RDSEED/RDRAND-seeded). Returns the byte count written; a short count
 * means the kernel refused the buffer or faulted part-way. Host tests
 * (DUETOS_NTDLL_SEH_HOST_TEST) supply their own definition. */
#ifndef DUETOS_NTDLL_SEH_HOST_TEST
static long long ntdll_random_bytes(void* buf, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return rv;
}
#endif

/* The kernel caps one SYS_RANDOM_BYTES call at 1 MiB (kRandomBytesMax). */
#define NTDLL_RANDOM_CHUNK_MAX (1ULL << 20)

/* RtlGenRandom: cryptographically strong bytes from the kernel CSPRNG.
 * Returns TRUE only when every byte came from the kernel; any short or
 * negative count fails the call. There is deliberately no fallback
 * generator. */
__declspec(dllexport) BOOL RtlGenRandom(void* buf, ULONG len)
{
    if (len == 0)
        return 1;
    if (!buf)
        return 0;
    unsigned char* p = (unsigned char*)buf;
    unsigned long long done = 0;
    while (done < (unsigned long long)len)
    {
        const unsigned long long room = (unsigned long long)len - done;
        const unsigned long long chunk = room < NTDLL_RANDOM_CHUNK_MAX ? room : NTDLL_RANDOM_CHUNK_MAX;
        const long long got = ntdll_random_bytes(p + done, chunk);
        if (got < 0 || (unsigned long long)got != chunk)
            return 0;
        done += chunk;
    }
    return 1;
}

/* RtlSecureZeroMemory: same as RtlZeroMemory but the compiler
 * isn't allowed to optimise it away. The no-builtin attribute
 * already prevents that for our RtlZeroMemory; alias it. */
__declspec(dllexport) void* RtlSecureZeroMemory(void* dst, SIZE_T n)
{
    unsigned char volatile* d = (unsigned char volatile*)dst;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = 0;
    return dst;
}

/* RtlIpv4StringToAddressA / W — parse "a.b.c.d" into a 32-bit IN_ADDR.
 * Strict==TRUE rejects shorthand forms (a, a.b, a.b.c); strict==FALSE
 * tolerates them per the original inet_addr semantics:
 *   "a"        -> 0.0.0.0 with high 32 = a
 *   "a.b"      -> a.0.0.b
 *   "a.b.c"    -> a.b.0.c
 *   "a.b.c.d"  -> a.b.c.d
 * Returns NTSTATUS 0 (STATUS_SUCCESS) on success, STATUS_INVALID_PARAMETER
 * (0xC000000D) otherwise. *terminator points past the last consumed byte. */
__declspec(dllexport) NTSTATUS RtlIpv4StringToAddressA(const char* s, BOOL strict, const char** terminator,
                                                       unsigned char* addr_be)
{
    if (!s || !addr_be)
        return 0xC000000DUL;
    unsigned int parts[4];
    int part_count = 0;
    const char* p = s;
    while (part_count < 4)
    {
        if (*p < '0' || *p > '9')
            return 0xC000000DUL;
        unsigned int n = 0;
        int hex = 0, octal = 0;
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && !strict)
        {
            hex = 1;
            p += 2;
            while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F'))
            {
                int v = (*p >= '0' && *p <= '9') ? *p - '0' : ((*p | 0x20) - 'a' + 10);
                if (n > 0xFFFFFFFFu / 16u)
                    return 0xC000000DUL;
                n = n * 16 + (unsigned int)v;
                ++p;
            }
        }
        else if (p[0] == '0' && p[1] >= '0' && p[1] <= '7' && !strict)
        {
            octal = 1;
            ++p;
            while (*p >= '0' && *p <= '7')
            {
                if (n > 0xFFFFFFFFu / 8u)
                    return 0xC000000DUL;
                n = n * 8 + (unsigned int)(*p - '0');
                ++p;
            }
        }
        else
        {
            while (*p >= '0' && *p <= '9')
            {
                if (n > 0xFFFFFFFFu / 10u)
                    return 0xC000000DUL;
                n = n * 10 + (unsigned int)(*p - '0');
                ++p;
            }
        }
        (void)hex;
        (void)octal;
        parts[part_count++] = n;
        if (*p != '.')
            break;
        ++p;
    }
    if (strict && part_count != 4)
        return 0xC000000DUL;
    unsigned int out;
    switch (part_count)
    {
    case 1:
        out = parts[0];
        break;
    case 2:
        if (parts[0] > 0xFF || parts[1] > 0xFFFFFFu)
            return 0xC000000DUL;
        out = (parts[0] << 24) | parts[1];
        break;
    case 3:
        if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFFFFu)
            return 0xC000000DUL;
        out = (parts[0] << 24) | (parts[1] << 16) | parts[2];
        break;
    case 4:
        if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFF || parts[3] > 0xFF)
            return 0xC000000DUL;
        out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
        break;
    default:
        return 0xC000000DUL;
    }
    addr_be[0] = (unsigned char)((out >> 24) & 0xFF);
    addr_be[1] = (unsigned char)((out >> 16) & 0xFF);
    addr_be[2] = (unsigned char)((out >> 8) & 0xFF);
    addr_be[3] = (unsigned char)(out & 0xFF);
    if (terminator)
        *terminator = p;
    return 0;
}

__declspec(dllexport) NTSTATUS RtlIpv4StringToAddressW(const wchar_t16* s, BOOL strict, const wchar_t16** terminator,
                                                       unsigned char* addr_be)
{
    if (!s || !addr_be)
        return 0xC000000DUL;
    /* Re-encode to ASCII on the stack — IPv4 strings are at most
     * 15 chars + NUL; cap at 64 to be defensive. */
    char buf[64];
    int i = 0;
    for (; i < 63 && s[i]; ++i)
    {
        if (s[i] > 0x7F)
            return 0xC000000DUL;
        buf[i] = (char)s[i];
    }
    buf[i] = 0;
    const char* term = (const char*)0;
    NTSTATUS rc = RtlIpv4StringToAddressA(buf, strict, &term, addr_be);
    if (rc == 0 && terminator)
        *terminator = s + (term - buf);
    return rc;
}

/* RtlIpv4AddressToStringA / W — print 4-byte BE IPv4 as "a.b.c.d".
 * Returns pointer past the last char written (per Windows docs). */
__declspec(dllexport) char* RtlIpv4AddressToStringA(const unsigned char* addr_be, char* out)
{
    if (!addr_be || !out)
        return out;
    char* p = out;
    for (int i = 0; i < 4; ++i)
    {
        unsigned int v = addr_be[i];
        if (v >= 100)
        {
            *p++ = '0' + (v / 100);
            *p++ = '0' + (v / 10) % 10;
            *p++ = '0' + v % 10;
        }
        else if (v >= 10)
        {
            *p++ = '0' + (v / 10);
            *p++ = '0' + v % 10;
        }
        else
        {
            *p++ = '0' + v;
        }
        if (i < 3)
            *p++ = '.';
    }
    *p = 0;
    return p;
}

__declspec(dllexport) wchar_t16* RtlIpv4AddressToStringW(const unsigned char* addr_be, wchar_t16* out)
{
    if (!addr_be || !out)
        return out;
    char tmp[16] = {0};
    char* end = RtlIpv4AddressToStringA(addr_be, tmp);
    int n = (int)(end - tmp);
    for (int i = 0; i <= n; ++i)
        out[i] = (wchar_t16)(unsigned char)tmp[i];
    return out + n;
}
