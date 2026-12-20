#include "subsystems/win32/proc_env.h"

#include "time/tick.h"
#include "time/timekeeper.h"

namespace duetos::win32
{

namespace
{
// Write a little-endian u64 at `dst`.
inline void StoreLeU64(u8* dst, u64 value)
{
    for (u64 b = 0; b < 8; ++b)
        dst[b] = static_cast<u8>((value >> (b * 8)) & 0xFFULL);
}
// Write a little-endian u32 at `dst`.
inline void StoreLeU32(u8* dst, u32 value)
{
    for (u64 b = 0; b < 4; ++b)
        dst[b] = static_cast<u8>((value >> (b * 8)) & 0xFFU);
}
} // namespace

void Win32ProcEnvPopulate(u8* proc_env_page, const char* program_name, u64 module_base, const char* cmdline)
{
    if (proc_env_page == nullptr)
        return;

    // Caller is expected to have zeroed the frame, but be
    // defensive — populate only the specific fields we own,
    // leaving the rest at its incoming value.
    u8* const page = proc_env_page;

    StoreLeU64(page + kProcEnvModuleBaseOff, module_base);
    StoreLeU32(page + kProcEnvCommodeOff, 0);
    StoreLeU32(page + kProcEnvFmodeOff, 0);

    const char* name = (program_name != nullptr && program_name[0] != '\0') ? program_name : "a.exe";
    u64 copied = 0;
    while (copied + 1 < kProcEnvStringBudget && name[copied] != '\0')
    {
        page[kProcEnvStringOff + copied] = static_cast<u8>(name[copied]);
        ++copied;
    }
    page[kProcEnvStringOff + copied] = 0;

    const char* cmd_src = (cmdline != nullptr && cmdline[0] != '\0') ? cmdline : name;
    u64 cmd_len = 0;
    while (cmd_src[cmd_len] != '\0')
        ++cmd_len;

    // Mirror short wide/ANSI command lines into legacy 0x300 / 0x380 slots
    // while strictly staying within [0x300..0x380) and [0x380..0x400).
    constexpr u64 kShortWCap = (kProcEnvCmdlineAOff - kProcEnvCmdlineWOff) / 2;
    constexpr u64 kShortACap = kProcEnvEnvBlockWOff - kProcEnvCmdlineAOff;
    {
        u8* const w = page + kProcEnvCmdlineWOff;
        u8* const a = page + kProcEnvCmdlineAOff;
        const u64 w_copy = (cmd_len + 1 < kShortWCap) ? cmd_len : (kShortWCap - 1);
        const u64 a_copy = (cmd_len + 1 < kShortACap) ? cmd_len : (kShortACap - 1);
        for (u64 i = 0; i < w_copy; ++i)
        {
            w[2 * i + 0] = static_cast<u8>(cmd_src[i]);
            w[2 * i + 1] = 0;
        }
        w[2 * w_copy + 0] = 0;
        w[2 * w_copy + 1] = 0;
        for (u64 i = 0; i < a_copy; ++i)
            a[i] = static_cast<u8>(cmd_src[i]);
        a[a_copy] = 0;
    }

    u64 acmdln_va = kProcEnvVa + kProcEnvCmdlineAOff;
    u64 wcmdln_va = kProcEnvVa + kProcEnvCmdlineWOff;
    u32 argc = 1;
    u64 argv_array_va = kProcEnvVa + kProcEnvArgvArrayOff;
    u64 wargv_array_va = kProcEnvVa + kProcEnvWargvArrayOff;

    // Populate fallback argc=1 slots so legacy readers see valid pointers.
    const u64 argv0_user_va = kProcEnvVa + kProcEnvStringOff;
    StoreLeU64(page + kProcEnvArgvArrayOff, argv0_user_va);
    StoreLeU64(page + kProcEnvArgvArrayOff + 8, 0);
    StoreLeU64(page + kProcEnvWargvArrayOff, kProcEnvVa + kProcEnvCmdlineWOff);
    StoreLeU64(page + kProcEnvWargvArrayOff + 8, 0);

    // Tokenize multi-arg command line into the extended pool [0xB10..0x1000).
    if (cmdline != nullptr && cmdline[0] != '\0')
    {
        auto is_ws = [](char c) { return c == ' ' || c == '\t'; };
        u32 tok_count = 0;
        for (const char* p = cmd_src; *p != '\0' && tok_count < kProcEnvMaxArgs;)
        {
            while (*p != '\0' && is_ws(*p))
                ++p;
            if (*p == '\0')
                break;
            ++tok_count;
            bool in_q = false;
            while (*p != '\0' && (in_q || !is_ws(*p)))
            {
                if (*p == '\\' && p[1] == '"')
                    p += 2;
                else if (*p == '"')
                {
                    in_q = !in_q;
                    ++p;
                }
                else
                    ++p;
            }
        }

        if (tok_count >= 1)
        {
            u64 pool = kProcEnvPoolOff;
            const u64 ptrs_bytes = static_cast<u64>(tok_count + 1) * 8ULL;
            if (pool + ptrs_bytes * 2 <= kProcEnvPoolEnd)
            {
                const u64 ext_argv_off = pool;
                pool += ptrs_bytes;
                const u64 ext_wargv_off = pool;
                pool += ptrs_bytes;

                // Store full command lines in the pool if they overflow short buffers.
                if (cmd_len + 1 > kShortWCap)
                {
                    if (pool + cmd_len + 1 <= kProcEnvPoolEnd)
                    {
                        const u64 ext_a_off = pool;
                        for (u64 i = 0; i < cmd_len; ++i)
                            page[ext_a_off + i] = static_cast<u8>(cmd_src[i]);
                        page[ext_a_off + cmd_len] = 0;
                        acmdln_va = kProcEnvVa + ext_a_off;
                        pool += cmd_len + 1;
                    }
                    pool = (pool + 1ULL) & ~1ULL;
                    const u64 wbytes = (cmd_len + 1) * 2ULL;
                    if (pool + wbytes <= kProcEnvPoolEnd)
                    {
                        const u64 ext_w_off = pool;
                        for (u64 i = 0; i < cmd_len; ++i)
                        {
                            page[ext_w_off + 2 * i + 0] = static_cast<u8>(cmd_src[i]);
                            page[ext_w_off + 2 * i + 1] = 0;
                        }
                        page[ext_w_off + 2 * cmd_len + 0] = 0;
                        page[ext_w_off + 2 * cmd_len + 1] = 0;
                        wcmdln_va = kProcEnvVa + ext_w_off;
                        pool += wbytes;
                    }
                }

                u32 written = 0;
                const char* p = cmd_src;
                while (*p != '\0' && written < tok_count)
                {
                    while (*p != '\0' && is_ws(*p))
                        ++p;
                    if (*p == '\0')
                        break;

                    char tok[kProcEnvStringBudget];
                    u64 tlen = 0;
                    bool in_q = false;
                    while (*p != '\0' && (in_q || !is_ws(*p)))
                    {
                        char ch = *p;
                        if (ch == '\\' && p[1] == '"')
                        {
                            ch = '"';
                            p += 2;
                        }
                        else if (ch == '"')
                        {
                            in_q = !in_q;
                            ++p;
                            continue;
                        }
                        else
                        {
                            ++p;
                        }
                        if (tlen + 1 < sizeof(tok))
                            tok[tlen++] = ch;
                    }
                    tok[tlen] = '\0';

                    const u64 aligned_w_start = (pool + tlen + 1ULL + 1ULL) & ~1ULL;
                    const u64 need_end = aligned_w_start + (tlen + 1ULL) * 2ULL;
                    if (need_end > kProcEnvPoolEnd)
                        break;

                    const u64 a_off = pool;
                    for (u64 i = 0; i < tlen; ++i)
                        page[a_off + i] = static_cast<u8>(tok[i]);
                    page[a_off + tlen] = 0;

                    const u64 w_off = aligned_w_start;
                    for (u64 i = 0; i < tlen; ++i)
                    {
                        page[w_off + 2 * i + 0] = static_cast<u8>(tok[i]);
                        page[w_off + 2 * i + 1] = 0;
                    }
                    page[w_off + 2 * tlen + 0] = 0;
                    page[w_off + 2 * tlen + 1] = 0;

                    StoreLeU64(page + ext_argv_off + u64(written) * 8ULL, kProcEnvVa + a_off);
                    StoreLeU64(page + ext_wargv_off + u64(written) * 8ULL, kProcEnvVa + w_off);
                    pool = need_end;
                    ++written;
                }

                if (written >= 1)
                {
                    StoreLeU64(page + ext_argv_off + u64(written) * 8ULL, 0);
                    StoreLeU64(page + ext_wargv_off + u64(written) * 8ULL, 0);
                    argc = written;
                    argv_array_va = kProcEnvVa + ext_argv_off;
                    wargv_array_va = kProcEnvVa + ext_wargv_off;
                }
            }
        }
    }

    StoreLeU32(page + kProcEnvArgcOff, argc);
    StoreLeU64(page + kProcEnvArgvPtrOff, argv_array_va);
    StoreLeU64(page + kProcEnvWargvPtrOff, wargv_array_va);
    StoreLeU64(page + kProcEnvAcmdlnPtrOff, acmdln_va);
    StoreLeU64(page + kProcEnvWcmdlnPtrOff, wcmdln_va);

    (void)kProcEnvEnvBlockWOff;
    StoreLeU64(page + kProcEnvWenvironPtrOff, kProcEnvVa + kProcEnvWenvironArrayOff);
    StoreLeU64(page + kProcEnvWenvironArrayOff, 0);
    StoreLeU64(page + kProcEnvNarrowEnvPtrOff, kProcEnvVa + kProcEnvNarrowEnvArrayOff);
    StoreLeU64(page + kProcEnvNarrowEnvArrayOff, 0);
    (void)kProcEnvNarrowEnvBlockOff;

    const u64 fake_obj_va = kProcEnvVa + kProcEnvDataMissOff + 8;
    StoreLeU64(page + kProcEnvDataMissOff, fake_obj_va);
}

void Win32KuserSharedDataPopulate(u8* kusd_page)
{
    if (kusd_page == nullptr)
        return;
    u8* const page = kusd_page;

    // Uptime in ms on the Windows tick-count axis: the scheduler tick
    // (100 Hz -> 10 ms/tick) plus the S3 sleep total, because Windows tick
    // count and interrupt time include time asleep. Saturating.
    const u64 tick_ns = duetos::time::TicksToNs(duetos::time::TickCount());
    const u64 sleep_ns = duetos::time::BoottimeOffsetNs();
    const u64 uptime_ns = sleep_ns > ~u64{0} - tick_ns ? ~u64{0} : tick_ns + sleep_ns;
    const u64 uptime_ms = uptime_ns / 1'000'000ULL;

    // TickCountMultiplier: the fixed Windows constant used by the
    // GetTickCount fast path (TickCountQuad * Multiplier >> 24 == ms).
    // We store TickCountQuad directly in ms, so a multiplier of
    // (1 << 24) makes the fast-path arithmetic an identity.
    StoreLeU32(page + kKusdTickCountMultiplierOff, 1u << 24);

    // TickCountQuad — milliseconds since boot. KSYSTEM_TIME-style
    // GetTickCount64 readers take this directly.
    StoreLeU64(page + kKusdTickCountQuadOff, uptime_ms);

    // InterruptTime — 100ns units since boot (KSYSTEM_TIME: LowPart,
    // High1Time, High2Time). Both High copies equal so a torn-read
    // retry loop converges immediately.
    const u64 interrupt_100ns = uptime_ms * 10'000ULL;
    StoreLeU32(page + kKusdInterruptTimeOff + 0, static_cast<u32>(interrupt_100ns & 0xFFFFFFFFULL));
    StoreLeU32(page + kKusdInterruptTimeOff + 4, static_cast<u32>(interrupt_100ns >> 32));
    StoreLeU32(page + kKusdInterruptTimeOff + 8, static_cast<u32>(interrupt_100ns >> 32));

    // SystemTime — 100ns units since 1601-01-01 (FILETIME epoch).
    // We don't have a wall clock, so anchor at a fixed plausible date
    // (2024-01-01 00:00:00 UTC) plus uptime. 2024-01-01 in FILETIME =
    // 0x01DA43B5DC9E0000. Both High copies equal (torn-read contract).
    const u64 base_2024 = 0x01DA43B5DC9E0000ULL;
    const u64 system_100ns = base_2024 + interrupt_100ns;
    StoreLeU32(page + kKusdSystemTimeOff + 0, static_cast<u32>(system_100ns & 0xFFFFFFFFULL));
    StoreLeU32(page + kKusdSystemTimeOff + 4, static_cast<u32>(system_100ns >> 32));
    StoreLeU32(page + kKusdSystemTimeOff + 8, static_cast<u32>(system_100ns >> 32));

    // OS version winver / GetVersionEx fast-paths may read: report
    // Windows 10 (10.0) so version-gated code takes its modern path.
    StoreLeU32(page + kKusdNtMajorVersionOff, 10);
    StoreLeU32(page + kKusdNtMinorVersionOff, 0);
}

} // namespace duetos::win32
