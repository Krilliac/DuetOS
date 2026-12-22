/*
 * tests/host/test_pe32_seh.cpp
 *
 * Host unit tests for Wave 7 Slice 2 PE32 (i386) SEH3 + SEH4 engine
 * (`userland/libs/common/duet_seh32.h`) and kernel PE32 exception ABI
 * (`kernel/subsystems/win32/seh_dispatch.h`).
 */

#include "host_test_helper.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "../../kernel/subsystems/win32/seh_dispatch.h"
#include "../../userland/libs/common/duet_seh32.h"

namespace kwin32 = duetos::subsystems::win32;

namespace
{

/* ------------------------------------------------------------------
 * 1. Kernel ExceptionRecord32 / Context32 <-> duet_seh32.h ABI parity
 * ------------------------------------------------------------------ */

static_assert(sizeof(kwin32::ExceptionRecord32) == sizeof(DUET32_EXCEPTION_RECORD), "ExceptionRecord32 size parity");
static_assert(sizeof(kwin32::FloatingSaveArea32) == sizeof(DUET32_FLOATING_SAVE_AREA),
              "FloatingSaveArea32 size parity");
static_assert(sizeof(kwin32::Context32) == sizeof(DUET32_CONTEXT), "Context32 size parity");
static_assert(kwin32::kContextFlagsI386Default == DUET32_CONTEXT_I386_DEFAULT, "ContextFlags parity");

static_assert(offsetof(kwin32::ExceptionRecord32, ExceptionCode) == offsetof(DUET32_EXCEPTION_RECORD, ExceptionCode),
              "ExceptionCode offset");
static_assert(offsetof(kwin32::ExceptionRecord32, ExceptionFlags) == offsetof(DUET32_EXCEPTION_RECORD, ExceptionFlags),
              "ExceptionFlags offset");
static_assert(offsetof(kwin32::ExceptionRecord32, ExceptionAddress) ==
                  offsetof(DUET32_EXCEPTION_RECORD, ExceptionAddress),
              "ExceptionAddress offset");
static_assert(offsetof(kwin32::ExceptionRecord32, NumberParameters) ==
                  offsetof(DUET32_EXCEPTION_RECORD, NumberParameters),
              "NumberParameters offset");
static_assert(offsetof(kwin32::ExceptionRecord32, ExceptionInformation) ==
                  offsetof(DUET32_EXCEPTION_RECORD, ExceptionInformation),
              "ExceptionInformation offset");

static_assert(offsetof(kwin32::Context32, ContextFlags) == offsetof(DUET32_CONTEXT, ContextFlags),
              "ContextFlags offset");
static_assert(offsetof(kwin32::Context32, FloatSave) == offsetof(DUET32_CONTEXT, FloatSave), "FloatSave offset");
static_assert(offsetof(kwin32::Context32, SegGs) == offsetof(DUET32_CONTEXT, SegGs), "SegGs offset");
static_assert(offsetof(kwin32::Context32, SegFs) == offsetof(DUET32_CONTEXT, SegFs), "SegFs offset");
static_assert(offsetof(kwin32::Context32, SegEs) == offsetof(DUET32_CONTEXT, SegEs), "SegEs offset");
static_assert(offsetof(kwin32::Context32, SegDs) == offsetof(DUET32_CONTEXT, SegDs), "SegDs offset");
static_assert(offsetof(kwin32::Context32, Edi) == offsetof(DUET32_CONTEXT, Edi), "Edi offset");
static_assert(offsetof(kwin32::Context32, Esi) == offsetof(DUET32_CONTEXT, Esi), "Esi offset");
static_assert(offsetof(kwin32::Context32, Ebx) == offsetof(DUET32_CONTEXT, Ebx), "Ebx offset");
static_assert(offsetof(kwin32::Context32, Edx) == offsetof(DUET32_CONTEXT, Edx), "Edx offset");
static_assert(offsetof(kwin32::Context32, Ecx) == offsetof(DUET32_CONTEXT, Ecx), "Ecx offset");
static_assert(offsetof(kwin32::Context32, Eax) == offsetof(DUET32_CONTEXT, Eax), "Eax offset");
static_assert(offsetof(kwin32::Context32, Ebp) == offsetof(DUET32_CONTEXT, Ebp), "Ebp offset");
static_assert(offsetof(kwin32::Context32, Eip) == offsetof(DUET32_CONTEXT, Eip), "Eip offset");
static_assert(offsetof(kwin32::Context32, SegCs) == offsetof(DUET32_CONTEXT, SegCs), "SegCs offset");
static_assert(offsetof(kwin32::Context32, EFlags) == offsetof(DUET32_CONTEXT, EFlags), "EFlags offset");
static_assert(offsetof(kwin32::Context32, Esp) == offsetof(DUET32_CONTEXT, Esp), "Esp offset");
static_assert(offsetof(kwin32::Context32, SegSs) == offsetof(DUET32_CONTEXT, SegSs), "SegSs offset");
static_assert(offsetof(kwin32::Context32, ExtendedRegisters) == offsetof(DUET32_CONTEXT, ExtendedRegisters),
              "ExtendedRegisters offset");

void test_abi_parity_and_fp_seed()
{
    EXPECT_EQ(sizeof(kwin32::ExceptionRecord32), 0x50u);
    EXPECT_EQ(sizeof(kwin32::Context32), 0x2CCu);
    EXPECT_EQ(sizeof(DUET32_SEH_REGISTRATION32), 8u);
    EXPECT_EQ(sizeof(DUET32_EH3_SCOPETABLE_RECORD32), 12u);
    EXPECT_EQ(sizeof(DUET32_EH3_REGISTRATION32), 20u);
    EXPECT_EQ(sizeof(DUET32_EH4_SCOPETABLE_HEADER), 16u);
    EXPECT_EQ(sizeof(DUET32_EH4_SCOPETABLE_RECORD32), 12u);
    EXPECT_EQ(sizeof(DUET32_EH4_REGISTRATION32), 20u);

    DUET32_CONTEXT ctx{};
    duet_seh32_seed_fp_control(&ctx);
    EXPECT_EQ(ctx.FloatSave.ControlWord, 0x037Fu);
    EXPECT_EQ(ctx.FloatSave.TagWord, 0xFFFFu);
    EXPECT_EQ(ctx.ExtendedRegisters[0], 0x7Fu);
    EXPECT_EQ(ctx.ExtendedRegisters[1], 0x03u);
    EXPECT_EQ(ctx.ExtendedRegisters[24], 0x80u);
    EXPECT_EQ(ctx.ExtendedRegisters[25], 0x1Fu);
}

/* ------------------------------------------------------------------
 * Shared trace log & synthetic host frame helpers
 * ------------------------------------------------------------------ */

struct HostTraceState
{
    std::vector<const char*> events;
    std::vector<duet32_i32> observed_trylevels;
    std::vector<duet32_u32> checked_cookies;
    duet32_u32 last_exc_code = 0u;
    duet32_u32 last_exc_flags = 0u;
    int finally_a_calls = 0;
    int finally_b_calls = 0;
    int forbidden_calls = 0;
    int mid_raw_unwind_calls = 0;
    bool saw_exc_ptrs_in_filter = false;
};

HostTraceState g_trace;

void reset_all()
{
    duet_seh32_host_reset();
    g_trace = HostTraceState{};
}

int host_seh32_eh3_handler(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp)
{
    return duet_seh32_except_handler3(rec, frame, ctx, disp);
}

/* ------------------------------------------------------------------
 * 2. SEH3 tests: ContinueExecution, ContinueSearch -> outer + unwind
 * ------------------------------------------------------------------ */

int cb_filter_continue_exec(duet32_uintptr /*ebp*/)
{
    DUET32_EXCEPTION_POINTERS* ep = duet_seh32_host_exc_ptrs();
    g_trace.saw_exc_ptrs_in_filter = (ep != nullptr && ep->ExceptionRecord != nullptr && ep->ContextRecord != nullptr);
    if (ep && ep->ContextRecord)
        ep->ContextRecord->Eax = 0x11223344u;
    g_trace.events.push_back("filter_continue_exec");
    return DUET32_FILTER_CONTINUE_EXECUTION;
}

void cb_forbidden_handler(duet32_uintptr /*ebp*/)
{
    g_trace.forbidden_calls += 1;
    g_trace.events.push_back("forbidden");
}

int cb_mid_raw_handler(DUET32_EXCEPTION_RECORD* rec, void* /*frame*/, DUET32_CONTEXT* /*ctx*/, void* /*disp*/)
{
    if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWINDING) != 0u)
    {
        g_trace.mid_raw_unwind_calls += 1;
        g_trace.events.push_back("mid_raw_unwind");
    }
    else
    {
        g_trace.events.push_back("mid_raw_search");
    }
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

DUET32_EH3_REGISTRATION* g_inner_eh3_reg_ptr = nullptr;
DUET32_EH3_REGISTRATION* g_outer_eh3_reg_ptr = nullptr;

int cb_inner_search_filter(duet32_uintptr /*ebp*/)
{
    DUET32_EXCEPTION_POINTERS* ep = duet_seh32_host_exc_ptrs();
    g_trace.saw_exc_ptrs_in_filter = (ep != nullptr && ep->ExceptionRecord != nullptr);
    g_trace.events.push_back("inner_filter_search");
    return DUET32_FILTER_CONTINUE_SEARCH;
}

int cb_outer_exec_filter(duet32_uintptr /*ebp*/)
{
    DUET32_EXCEPTION_POINTERS* ep = duet_seh32_host_exc_ptrs();
    if (ep && ep->ExceptionRecord)
        g_trace.last_exc_code = ep->ExceptionRecord->ExceptionCode;
    g_trace.events.push_back("outer_filter_exec");
    return DUET32_FILTER_EXECUTE_HANDLER;
}

void cb_finally_a(duet32_uintptr /*ebp*/)
{
    g_trace.finally_a_calls += 1;
    if (g_inner_eh3_reg_ptr)
        g_trace.observed_trylevels.push_back(g_inner_eh3_reg_ptr->TryLevel);
    g_trace.events.push_back("finally_a");
}

void cb_finally_b(duet32_uintptr /*ebp*/)
{
    g_trace.finally_b_calls += 1;
    if (g_inner_eh3_reg_ptr)
        g_trace.observed_trylevels.push_back(g_inner_eh3_reg_ptr->TryLevel);
    g_trace.events.push_back("finally_b");
}

void cb_outer_except_handler(duet32_uintptr /*ebp*/)
{
    if (g_outer_eh3_reg_ptr)
        g_trace.observed_trylevels.push_back(g_outer_eh3_reg_ptr->TryLevel);
    g_trace.events.push_back("outer_except_handler");
}

void test_seh3_continue_and_noncontinuable()
{
    reset_all();
    DUET32_EH3_SCOPETABLE_RECORD scope[1]{};
    scope[0].EnclosingLevel = DUET32_EH3_TRYLEVEL_NONE;
    scope[0].FilterFunc = reinterpret_cast<duet32_uintptr>(&cb_filter_continue_exec);
    scope[0].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_forbidden_handler);

    DUET32_EH3_REGISTRATION reg{};
    reg.Next = reinterpret_cast<DUET32_EH3_REGISTRATION*>(duet_seh32_get_chain_head());
    reg.Handler = &host_seh32_eh3_handler;
    reg.ScopeTable = scope;
    reg.TryLevel = 0;
    reg.Ebp = 0xAABBCCDDu;
    duet_seh32_set_chain_head(reinterpret_cast<DUET32_SEH_REGISTRATION*>(&reg));

    DUET32_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = 0xC0000005u;
    DUET32_CONTEXT ctx{};
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_CONTINUE_EXECUTION);
    EXPECT_TRUE(g_trace.saw_exc_ptrs_in_filter);
    EXPECT_EQ(ctx.Eax, 0x11223344u);
    EXPECT_EQ(g_trace.forbidden_calls, 0);
    EXPECT_EQ(duet_seh32_host_exc_ptrs(), nullptr);

    /* EXCEPTION_NONCONTINUABLE rejects CONTINUE_EXECUTION */
    rec.ExceptionFlags = DUET32_EXCEPTION_NONCONTINUABLE;
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
}

void test_seh3_nested_frames_and_finally_order()
{
    reset_all();

    /* Outer frame catches; middle raw frame watches unwind; inner frame has
     * level 2 (filter=CONTINUE_SEARCH -> outer), enclosing level 1 (__finally A),
     * enclosing level 0 (__finally B). */
    DUET32_EH3_SCOPETABLE_RECORD outer_scope[1]{};
    outer_scope[0].EnclosingLevel = DUET32_EH3_TRYLEVEL_NONE;
    outer_scope[0].FilterFunc = reinterpret_cast<duet32_uintptr>(&cb_outer_exec_filter);
    outer_scope[0].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_outer_except_handler);

    DUET32_EH3_REGISTRATION outer_reg{};
    outer_reg.Next = reinterpret_cast<DUET32_EH3_REGISTRATION*>(duet_seh32_get_chain_head());
    outer_reg.Handler = &host_seh32_eh3_handler;
    outer_reg.ScopeTable = outer_scope;
    outer_reg.TryLevel = 0;

    DUET32_SEH_REGISTRATION mid_raw{};
    mid_raw.Next = reinterpret_cast<DUET32_SEH_REGISTRATION*>(&outer_reg);
    mid_raw.Handler = &cb_mid_raw_handler;

    DUET32_EH3_SCOPETABLE_RECORD inner_scope[3]{};
    inner_scope[0].EnclosingLevel = DUET32_EH3_TRYLEVEL_NONE;
    inner_scope[0].FilterFunc = 0u;
    inner_scope[0].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_finally_b);
    inner_scope[1].EnclosingLevel = 0;
    inner_scope[1].FilterFunc = 0u;
    inner_scope[1].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_finally_a);
    inner_scope[2].EnclosingLevel = 1;
    inner_scope[2].FilterFunc = reinterpret_cast<duet32_uintptr>(&cb_inner_search_filter);
    inner_scope[2].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_forbidden_handler);

    DUET32_EH3_REGISTRATION inner_reg{};
    inner_reg.Next = reinterpret_cast<DUET32_EH3_REGISTRATION*>(&mid_raw);
    inner_reg.Handler = &host_seh32_eh3_handler;
    inner_reg.ScopeTable = inner_scope;
    inner_reg.TryLevel = 2;

    g_inner_eh3_reg_ptr = &inner_reg;
    g_outer_eh3_reg_ptr = &outer_reg;
    duet_seh32_set_chain_head(reinterpret_cast<DUET32_SEH_REGISTRATION*>(&inner_reg));

    DUET32_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = 0xC0000094u;
    DUET32_CONTEXT ctx{};
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_CONTINUE_EXECUTION);

    EXPECT_TRUE(g_trace.saw_exc_ptrs_in_filter);
    EXPECT_EQ(g_trace.last_exc_code, 0xC0000094u);
    EXPECT_EQ(g_trace.forbidden_calls, 0);
    EXPECT_EQ(g_trace.mid_raw_unwind_calls, 1);
    EXPECT_EQ(g_trace.finally_a_calls, 1);
    EXPECT_EQ(g_trace.finally_b_calls, 1);
    EXPECT_EQ(duet_seh32_get_chain_head(), reinterpret_cast<DUET32_SEH_REGISTRATION*>(&outer_reg));
    EXPECT_EQ(inner_reg.TryLevel, DUET32_EH3_TRYLEVEL_NONE);
    EXPECT_EQ(outer_reg.TryLevel, DUET32_EH3_TRYLEVEL_NONE);

    const char* expected[] = {"inner_filter_search", "mid_raw_search", "outer_filter_exec",   "finally_a",
                              "finally_b",           "mid_raw_unwind", "outer_except_handler"};
    EXPECT_EQ(g_trace.events.size(), sizeof(expected) / sizeof(expected[0]));
    for (std::size_t i = 0; i < g_trace.events.size(); ++i)
        EXPECT_TRUE(std::strcmp(g_trace.events[i], expected[i]) == 0);

    /* Verify TryLevel was updated before each __finally / __except ran */
    EXPECT_EQ(g_trace.observed_trylevels.size(), 3u);
    EXPECT_EQ(g_trace.observed_trylevels[0], 0);
    EXPECT_EQ(g_trace.observed_trylevels[1], -1);
    EXPECT_EQ(g_trace.observed_trylevels[2], -1);
    g_inner_eh3_reg_ptr = nullptr;
    g_outer_eh3_reg_ptr = nullptr;
}

/* ------------------------------------------------------------------
 * 3. SEH4 tests: XOR scope decoding, GS/EH cookies, fail-closed 0xC0000409
 * ------------------------------------------------------------------ */

struct Eh4SyntheticTable
{
    DUET32_EH4_SCOPETABLE_HEADER Header;
    DUET32_EH4_SCOPETABLE_RECORD Records[2];
};

struct Eh4HostShimData
{
    duet32_u32* CookiePtr = nullptr;
    void* CheckFn = nullptr;
    duet32_uintptr EstablisherEbp = 0u;
};

Eh4HostShimData g_eh4_shim;

int host_eh4_dispatch_cb(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp)
{
    return duet_seh32_except_handler4_common_ex(g_eh4_shim.CookiePtr, g_eh4_shim.CheckFn, rec, frame, ctx, disp,
                                                g_eh4_shim.EstablisherEbp);
}

void host_cookie_check_cb(duet32_u32 recovered_cookie)
{
    g_trace.checked_cookies.push_back(recovered_cookie);
}

void test_seh4_valid_and_unwind()
{
    reset_all();
    duet32_u32 security_cookie = 0xD4E5F612u;

    Eh4SyntheticTable tbl{};
    tbl.Header.GSCookieOffset = -32;
    tbl.Header.GSCookieXOROffset = 0;
    tbl.Header.EHCookieOffset = -28;
    tbl.Header.EHCookieXOROffset = -8;
    tbl.Records[0].EnclosingLevel = DUET32_EH4_TRYLEVEL_NONE;
    tbl.Records[0].FilterFunc = reinterpret_cast<duet32_uintptr>(&cb_outer_exec_filter);
    tbl.Records[0].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_outer_except_handler);
    tbl.Records[1].EnclosingLevel = 0;
    tbl.Records[1].FilterFunc = 0u;
    tbl.Records[1].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_finally_a);

    DUET32_EH4_FRAME frame{};
    const duet32_uintptr ebp = reinterpret_cast<duet32_uintptr>(&frame.Reg.Ebp);
    /* Populate GS/EH cookies inside synthetic stack area relative to ebp:
     * Place cookie values inside a host buffer matching [ebp - 32 .. ebp + 4]. */
    alignas(16) duet32_u8 stack_buf[64]{};
    const duet32_uintptr fake_ebp = reinterpret_cast<duet32_uintptr>(&stack_buf[40]);
    const duet32_u32 gs_xor = static_cast<duet32_u32>(
        reinterpret_cast<duet32_uintptr>(&stack_buf[40] + static_cast<std::ptrdiff_t>(tbl.Header.GSCookieXOROffset)));
    const duet32_u32 eh_xor = static_cast<duet32_u32>(
        reinterpret_cast<duet32_uintptr>(&stack_buf[40] + static_cast<std::ptrdiff_t>(tbl.Header.EHCookieXOROffset)));
    const duet32_u32 gs_stored = security_cookie ^ gs_xor;
    const duet32_u32 eh_stored = security_cookie ^ eh_xor;
    std::memcpy(&stack_buf[40 - 32], &gs_stored, 4);
    std::memcpy(&stack_buf[40 - 28], &eh_stored, 4);
    (void)ebp;

    frame.Reg.Next = reinterpret_cast<DUET32_EH4_REGISTRATION*>(duet_seh32_get_chain_head());
    frame.Reg.Handler = &host_eh4_dispatch_cb;
    frame.Reg.EncodedScopeTable = reinterpret_cast<duet32_uintptr>(&tbl) ^ static_cast<duet32_uintptr>(security_cookie);
    frame.Reg.TryLevel = 1;

    g_eh4_shim.CookiePtr = &security_cookie;
    g_eh4_shim.CheckFn = reinterpret_cast<void*>(&host_cookie_check_cb);
    g_eh4_shim.EstablisherEbp = fake_ebp;

    duet_seh32_set_chain_head(reinterpret_cast<DUET32_SEH_REGISTRATION*>(&frame.Reg));

    DUET32_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = 0xE0441234u;
    DUET32_CONTEXT ctx{};
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_CONTINUE_EXECUTION);

    EXPECT_EQ(duet_seh32_host_env()->fastfail_called, 0);
    EXPECT_EQ(g_trace.last_exc_code, 0xE0441234u);
    EXPECT_EQ(g_trace.finally_a_calls, 1);
    EXPECT_EQ(frame.Reg.TryLevel, DUET32_EH4_TRYLEVEL_NONE);
    EXPECT_TRUE(g_trace.checked_cookies.size() >= 2u);
    for (duet32_u32 c : g_trace.checked_cookies)
        EXPECT_EQ(c, security_cookie);

    const char* expected[] = {"outer_filter_exec", "finally_a", "outer_except_handler"};
    EXPECT_EQ(g_trace.events.size(), 3u);
    for (std::size_t i = 0; i < 3u; ++i)
        EXPECT_TRUE(std::strcmp(g_trace.events[i], expected[i]) == 0);

    /* Exercise default non-_ex wrapper with DUET32_EH4_FRAME natural layout */
    reset_all();
    tbl.Header.GSCookieOffset = static_cast<duet32_i32>(
        static_cast<duet32_intptr>(offsetof(DUET32_EH4_FRAME, GsCookie)) -
        static_cast<duet32_intptr>(offsetof(DUET32_EH4_FRAME, Reg) + offsetof(DUET32_EH4_REGISTRATION, Ebp)));
    tbl.Header.GSCookieXOROffset = 0;
    tbl.Header.EHCookieOffset = static_cast<duet32_i32>(
        static_cast<duet32_intptr>(offsetof(DUET32_EH4_FRAME, EhCookie)) -
        static_cast<duet32_intptr>(offsetof(DUET32_EH4_FRAME, Reg) + offsetof(DUET32_EH4_REGISTRATION, Ebp)));
    tbl.Header.EHCookieXOROffset = -4;

    DUET32_EH4_FRAME natural_frame{};
    const duet32_uintptr nat_ebp = duet_seh32_establisher_ebp4(&natural_frame.Reg);
    natural_frame.GsCookie = security_cookie ^ static_cast<duet32_u32>(nat_ebp);
    natural_frame.EhCookie = security_cookie ^ static_cast<duet32_u32>(nat_ebp - 4u);
    natural_frame.Reg.EncodedScopeTable =
        reinterpret_cast<duet32_uintptr>(&tbl) ^ static_cast<duet32_uintptr>(security_cookie);
    natural_frame.Reg.TryLevel = 1;
    duet32_u32 rec_code = 0xE0449999u;
    rec.ExceptionCode = rec_code;
    rec.ExceptionFlags = 0u;
    EXPECT_EQ(duet_seh32_except_handler4_common(&security_cookie, reinterpret_cast<void*>(&host_cookie_check_cb), &rec,
                                                &natural_frame.Reg, &ctx, nullptr),
              DUET32_DISPOSITION_CONTINUE_EXECUTION);
    EXPECT_EQ(duet_seh32_host_env()->fastfail_called, 0);
    EXPECT_EQ(g_trace.finally_a_calls, 1);
}

void test_seh4_corrupted_cookies_fail_closed()
{
    for (int mode = 0; mode < 4; ++mode)
    {
        reset_all();
        duet32_u32 security_cookie = 0xCAFE1234u;

        Eh4SyntheticTable tbl{};
        tbl.Header.GSCookieOffset = (mode == 2) ? DUET32_EH4_NO_COOKIE : -32;
        tbl.Header.GSCookieXOROffset = 0;
        tbl.Header.EHCookieOffset = -28;
        tbl.Header.EHCookieXOROffset = -4;
        tbl.Records[0].EnclosingLevel = DUET32_EH4_TRYLEVEL_NONE;
        tbl.Records[0].FilterFunc = reinterpret_cast<duet32_uintptr>(&cb_outer_exec_filter);
        tbl.Records[0].HandlerFunc = reinterpret_cast<duet32_uintptr>(&cb_forbidden_handler);

        alignas(16) duet32_u8 stack_buf[64]{};
        const duet32_uintptr fake_ebp = reinterpret_cast<duet32_uintptr>(&stack_buf[40]);
        const duet32_u32 gs_stored = security_cookie ^ static_cast<duet32_u32>(fake_ebp);
        const duet32_u32 eh_stored = security_cookie ^ static_cast<duet32_u32>(fake_ebp - 4u);
        std::memcpy(&stack_buf[40 - 32], &gs_stored, 4);
        std::memcpy(&stack_buf[40 - 28], &eh_stored, 4);

        if (mode == 0)
            stack_buf[40 - 32] ^= 0x01u; /* corrupt GS cookie */
        else if (mode == 1)
            stack_buf[40 - 28] ^= 0x80u; /* corrupt EH cookie */
        else if (mode == 2)
            stack_buf[40 - 28] ^= 0x04u; /* GS skipped (-2), EH corrupted */

        DUET32_EH4_FRAME frame{};
        frame.Reg.Next = reinterpret_cast<DUET32_EH4_REGISTRATION*>(duet_seh32_get_chain_head());
        frame.Reg.Handler = &host_eh4_dispatch_cb;
        frame.Reg.EncodedScopeTable =
            (mode == 3) ? 0u : (reinterpret_cast<duet32_uintptr>(&tbl) ^ static_cast<duet32_uintptr>(security_cookie));
        frame.Reg.TryLevel = 0;

        g_eh4_shim.CookiePtr = (mode == 3) ? nullptr : &security_cookie;
        g_eh4_shim.CheckFn = nullptr;
        g_eh4_shim.EstablisherEbp = fake_ebp;

        duet_seh32_set_chain_head(reinterpret_cast<DUET32_SEH_REGISTRATION*>(&frame.Reg));

        DUET32_EXCEPTION_RECORD rec{};
        rec.ExceptionCode = 0xC0000005u;
        DUET32_CONTEXT ctx{};
        EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
        EXPECT_EQ(duet_seh32_host_env()->fastfail_called, 1);
        EXPECT_EQ(duet_seh32_host_env()->fastfail_code, DUET32_STATUS_STACK_BUFFER_OVERRUN);
        EXPECT_EQ(g_trace.events.size(), 0u);
        EXPECT_EQ(g_trace.forbidden_calls, 0);
    }
}

/* ------------------------------------------------------------------
 * 4. RtlUnwind TargetIp + ReturnValue + Collided unwind + Chain bounds
 * ------------------------------------------------------------------ */

int cb_record_unwind_flags(DUET32_EXCEPTION_RECORD* rec, void* /*frame*/, DUET32_CONTEXT* /*ctx*/, void* /*disp*/)
{
    g_trace.last_exc_flags = rec->ExceptionFlags;
    g_trace.last_exc_code = rec->ExceptionCode;
    g_trace.events.push_back("unwound_frame");
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

DUET32_SEH_REGISTRATION* g_collide_target = nullptr;

int cb_collided_unwind(DUET32_EXCEPTION_RECORD* /*rec*/, void* /*frame*/, DUET32_CONTEXT* /*ctx*/, void* disp)
{
    g_trace.events.push_back("collided");
    if (disp)
        *static_cast<void**>(disp) = g_collide_target;
    return DUET32_DISPOSITION_COLLIDED_UNWIND;
}

int g_count_calls;
int cb_count(DUET32_EXCEPTION_RECORD*, void*, DUET32_CONTEXT*, void*)
{
    ++g_count_calls;
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

void test_rtl_unwind_and_chain_guards()
{
    reset_all();
    auto* const sentinel_end = reinterpret_cast<DUET32_SEH_REGISTRATION*>(static_cast<duet32_uintptr>(0xFFFFFFFFu));
    DUET32_SEH_REGISTRATION f_outer{sentinel_end, &cb_record_unwind_flags};
    DUET32_SEH_REGISTRATION f_mid{&f_outer, &cb_record_unwind_flags};
    DUET32_SEH_REGISTRATION f_inner{&f_mid, &cb_collided_unwind};
    g_collide_target = &f_mid;
    duet_seh32_set_chain_head(&f_inner);

    DUET32_CONTEXT caller_ctx{};
    duet_seh32_capture_context_inline(&caller_ctx);
    duet_seh32_unwind(&f_outer, reinterpret_cast<void*>(static_cast<duet32_uintptr>(0x12345678u)), nullptr, 0x778899AAu,
                      &caller_ctx);

    EXPECT_EQ(duet_seh32_get_chain_head(), &f_outer);
    EXPECT_EQ(g_trace.events.size(), 2u);
    EXPECT_TRUE(std::strcmp(g_trace.events[0], "collided") == 0);
    EXPECT_TRUE(std::strcmp(g_trace.events[1], "unwound_frame") == 0);
    EXPECT_EQ(g_trace.last_exc_code, DUET32_STATUS_UNWIND);
    EXPECT_EQ(g_trace.last_exc_flags, DUET32_EXCEPTION_UNWINDING);
    EXPECT_EQ(duet_seh32_host_env()->restore_called, 1);
    EXPECT_EQ(duet_seh32_host_env()->last_restored_context.Eax, 0x778899AAu);
    EXPECT_EQ(duet_seh32_host_env()->last_restored_context.Eip, 0x12345678u);

    /* Exit unwind (target_frame == NULL) sets EXCEPTION_EXIT_UNWIND */
    reset_all();
    DUET32_SEH_REGISTRATION f_exit{sentinel_end, &cb_record_unwind_flags};
    duet_seh32_set_chain_head(&f_exit);
    duet_seh32_unwind(nullptr, nullptr, nullptr, 0u, &caller_ctx);
    EXPECT_EQ(g_trace.last_exc_flags, DUET32_EXCEPTION_UNWINDING | DUET32_EXCEPTION_EXIT_UNWIND);
    EXPECT_TRUE(duet_seh32_is_end_frame(duet_seh32_get_chain_head()));

    /* Cyclic chain terminates safely in both dispatch and unwind */
    reset_all();
    DUET32_SEH_REGISTRATION cyc_a{nullptr, &cb_mid_raw_handler};
    DUET32_SEH_REGISTRATION cyc_b{&cyc_a, &cb_mid_raw_handler};
    cyc_a.Next = &cyc_b;
    duet_seh32_set_chain_head(&cyc_a);
    DUET32_EXCEPTION_RECORD rec{};
    rec.ExceptionCode = 0xC0000005u;
    DUET32_CONTEXT ctx{};
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
    EXPECT_EQ(g_trace.events.size(), 2u);
    duet_seh32_unwind(nullptr, nullptr, &rec, 0u, &ctx);
    EXPECT_EQ(g_trace.mid_raw_unwind_calls, 2);

    /* Null Handler stops safely */
    reset_all();
    DUET32_SEH_REGISTRATION null_h{sentinel_end, nullptr};
    duet_seh32_set_chain_head(&null_h);
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);

    /* A long healthy chain is walked to its end: 80 nested functions with
     * destructors are ordinary C++. */
    reset_all();
    DUET32_SEH_REGISTRATION chain[80]{};
    for (std::size_t i = 0; i < 79; ++i)
    {
        chain[i].Next = &chain[i + 1];
        chain[i].Handler = &cb_count;
    }
    chain[79].Next = sentinel_end;
    chain[79].Handler = &cb_count;
    duet_seh32_set_chain_head(&chain[0]);
    g_count_calls = 0;
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
    EXPECT_EQ(g_count_calls, 80);
    g_count_calls = 0;
    duet_seh32_unwind(&chain[79], nullptr, &rec, 0u, &ctx);
    EXPECT_EQ(g_count_calls, 79);
    EXPECT_EQ(duet_seh32_get_chain_head(), &chain[79]);

    /* One that loops after more nodes than that still ends. */
    reset_all();
    for (std::size_t i = 0; i < 79; ++i)
        chain[i].Next = &chain[i + 1];
    chain[79].Next = &chain[78];
    duet_seh32_set_chain_head(&chain[0]);
    g_count_calls = 0;
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
    EXPECT_EQ(g_count_calls, 80);
}

/* What the C++ runtime linked into a /MT program does when it catches
 * (MSVC crt/src/i386/trnsctrl.cpp): _UnwindNestedFrames links the node it
 * found at fs:[0] back in after RtlUnwind, _JumpToContinuation drops the
 * first node of the chain. */
int cb_static_runtime_catch(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void*)
{
    if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) != 0u)
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    DUET32_SEH_REGISTRATION* const dispatcher = duet_seh32_get_chain_head();
    duet_seh32_unwind(frame, nullptr, rec, 0u, ctx);
    rec->ExceptionFlags &= ~DUET32_EXCEPTION_UNWINDING;
    dispatcher->Next = duet_seh32_get_chain_head();
    duet_seh32_set_chain_head(dispatcher);

    duet_seh32_set_chain_head(duet_seh32_get_chain_head()->Next);
    return DUET32_DISPOSITION_CONTINUE_EXECUTION;
}

void test_dispatcher_node()
{
    auto* const sentinel_end = reinterpret_cast<DUET32_SEH_REGISTRATION*>(static_cast<duet32_uintptr>(0xFFFFFFFFu));
    for (int crossed = 0; crossed < 2; ++crossed)
    {
        reset_all();
        DUET32_SEH_REGISTRATION outer{sentinel_end, &cb_count};
        DUET32_SEH_REGISTRATION catching{&outer, &cb_static_runtime_catch};
        DUET32_SEH_REGISTRATION inner{&catching, &cb_count};
        duet_seh32_set_chain_head(crossed != 0 ? &inner : &catching);
        DUET32_EXCEPTION_RECORD rec{};
        rec.ExceptionCode = 0xE06D7363u;
        DUET32_CONTEXT ctx{};
        EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_CONTINUE_EXECUTION);
        /* The function that caught is on top, and its own link still leads out. */
        EXPECT_EQ(duet_seh32_get_chain_head(), &catching);
        EXPECT_EQ(catching.Next, &outer);
    }

    /* A search that finds nothing leaves the chain as it was. */
    reset_all();
    DUET32_SEH_REGISTRATION only{sentinel_end, &cb_count};
    duet_seh32_set_chain_head(&only);
    DUET32_EXCEPTION_RECORD rec{};
    DUET32_CONTEXT ctx{};
    EXPECT_EQ(duet_seh32_dispatch(&rec, &ctx), DUET32_DISPATCH_UNHANDLED);
    EXPECT_EQ(duet_seh32_get_chain_head(), &only);
}

} // namespace

int main()
{
    test_abi_parity_and_fp_seed();
    test_seh3_continue_and_noncontinuable();
    test_seh3_nested_frames_and_finally_order();
    test_seh4_valid_and_unwind();
    test_seh4_corrupted_cookies_fail_closed();
    test_rtl_unwind_and_chain_guards();
    test_dispatcher_node();
    return duetos_host_test::finish_main("pe32_seh");
}
