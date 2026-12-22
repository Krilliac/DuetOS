// test_tpm_sealed_baseline_wave26.cpp -- host tests for the sealed
// measured-boot baseline wiring:
//   - kernel/drivers/tpm/tpm_event_log.{h,cpp}: TCG2 crypto-agile firmware
//     event log parser (Spec ID Event03, multi-bank digests, StartupLocality,
//     EV_NO_ACTION skipping, zero/0xFF tail) and its fail-closed rejections,
//     plus every-prefix / byte-flip robustness under ASan+UBSan.
//   - kernel/drivers/tpm/tpm_measure.cpp: replay from a StartupLocality PCR 0
//     start; TpmApplySealedBaselineOutcome folding into TpmBootIntegrity.
//   - kernel/drivers/tpm/tpm_baseline_store.{h,cpp}: TPMBASE.DAT codec and
//     the boot check (provision, verify, PCR-policy mismatch, corrupt store
//     never overwritten, divergent event log, I/O errors) against a fake TPM
//     whose unseal enforces a PCR policy.
//   - w3s-cg (S14): the TPM NV monotonic epoch counter anchoring the store
//     (TestEpochRollback): an older TPMBASE.DAT restored next to its older
//     OS image is RollbackRejected -> Mismatch, a deleted store next to a
//     defined counter is StoreMissing without `require`, an undefined
//     counter next to a store never falls back to floor 0, and an
//     unreadable / un-advanceable counter fails closed.
//   - fu-tpm-nostore (TestEpochRealReadPath): the check fed by the kernel's
//     real read path (tpm_baseline_boot.cpp ReadEpoch + RetryNvBusy compiled
//     verbatim, tpm_nv.cpp NvCounterReadAnchored) over a wire-level fake TPM:
//     a counter proven by NV_ReadPublic whose value read fails, next to no
//     store, is StoreMissing; unknown or disproved existence is NoStore.
// Linked with tpm_measure/tpm_crb_fde/tpm_crb/kcfi/me_psp_guard + crypto, as
// test_security_tpm_guard_kcfi_wave25.

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_baseline_store.h"
#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_event_log.h"
#include "drivers/tpm/tpm_measure.h"
#include "log/klog.h"
#include "net/firewall.h"

#include <cstring>
#include <string>
#include <vector>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
const char* BuildGitHashAndBranch()
{
    return "host-test host-branch";
}
} // namespace duetos::core

namespace
{
bool g_tpm_present = false;
duetos::u8 g_live_pcr[24][32] = {};
} // namespace

namespace duetos::drivers::tpm
{
bool TpmPresent()
{
    return g_tpm_present;
}
::duetos::core::Result<void> TpmPcrRead(u32 index, u8 out[32])
{
    if (!g_tpm_present || index >= 24u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    std::memcpy(out, g_live_pcr[index], 32u);
    return {};
}
::duetos::core::Result<void> TpmPcrExtend(u32 index, const u8 digest[32])
{
    if (!g_tpm_present || index >= 24u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    u8 buf[64];
    std::memcpy(buf, g_live_pcr[index], 32u);
    std::memcpy(buf + 32, digest, 32u);
    crypto::Sha256Hash(buf, 64u, g_live_pcr[index]);
    return {};
}
} // namespace duetos::drivers::tpm

namespace duetos::net::firewall
{
u32 FwAdd(const Rule&)
{
    return 0u;
}
u32 FwSnapshot(Rule*, u32)
{
    return 0u;
}
} // namespace duetos::net::firewall

// ---------------------------------------------------------------------------
// The kernel's real epoch-counter read path, minus the bus. ReadEpoch and
// RetryNvBusy are compiled verbatim from tpm_baseline_boot.cpp
// (host_kernel_function in tests/host/CMakeLists.txt) and
// nv::NvCounterReadAnchored from tpm_nv.cpp runs against a wire-level fake
// TPM that answers NV_ReadPublic / NV_Read with real TPM 2.0 response bytes.
// Only tpm.cpp's lock + transport binding is replaced: the
// TpmNvCounterReadAnchored below forwards to the nv code like tpm.cpp does.
// ---------------------------------------------------------------------------
namespace duetos::sched
{
void SchedSleepTicks(u64 ticks);
} // namespace duetos::sched

namespace duetos::drivers::tpm
{
namespace
{

constexpr u32 kWireAlways = 0xFFFFFFFFu;

struct WireTpm
{
    bool defined;
    bool written;
    bool foreign; // attributes differ from the DuetOS counter template
    u64 value;
    u32 read_public_rc;        // non-zero: ReadPublic answers this code ...
    u32 read_public_fail_left; // ... this many times
    u32 read_public_good_left; // good ReadPublics before read_public_rc applies (0 = at once)
    bool read_public_bus;      // ReadPublic: no response header at all
    u32 read_rc;               // non-zero: NV_Read answers this code ...
    u32 read_fail_left;        // ... this many times
    bool read_bus;             // NV_Read: no response header at all
    bool read_malformed;       // NV_Read: a 4-byte buffer instead of 8
    u32 read_public_calls;
    u32 read_calls;
    u32 other_calls; // define / increment / anything else: must stay 0 on a check
    u32 sleeps;      // SchedSleepTicks calls (RetryNvBusy backoff)
};

WireTpm g_wire{};

/// Same contract as tpm.cpp NvTransactLocked: an error code comes back as a
/// bare header with `*out_response_code` set; false = no header at all.
bool WireTransact(void* ctx, const u8* cmd, u32 len, u8* rsp, u32 cap, u32* out_len, u32* out_rc)
{
    WireTpm& t = *static_cast<WireTpm*>(ctx);
    if (!wire::CommandBytesAllowed(cmd, len))
        return false;
    wire::Reader r(cmd, len);
    (void)r.U16();
    (void)r.U32();
    const u32 cc = r.U32();
    auto fail = [&](u32 rc)
    {
        *out_len = wire::kResponseHeaderSize;
        *out_rc = rc;
        return true;
    };
    *out_rc = wire::kRcSuccess;

    if (cc == wire::kCcNvReadPublic)
    {
        ++t.read_public_calls;
        if (t.read_public_bus)
            return false;
        if (t.read_public_good_left > 0u)
            --t.read_public_good_left;
        else if (t.read_public_rc != 0u && t.read_public_fail_left > 0u)
        {
            if (t.read_public_fail_left != kWireAlways)
                --t.read_public_fail_left;
            return fail(t.read_public_rc);
        }
        if (!t.defined || r.U32() != nv::kNvIndexBaselineCounter)
            return fail(0x18Bu); // TPM_RC_HANDLE (handle 1)
        const u32 attributes = (t.foreign ? (nv::kCounterAttributes & ~nv::kAttrNoDa) : nv::kCounterAttributes) |
                               (t.written ? nv::kAttrWritten : 0u);
        u8 pub[nv::kCounterNvPublicBytes] = {};
        u8 name[nv::kCounterNameBytes] = {};
        if (nv::MarshalCounterNvPublic(pub, sizeof(pub), nv::kNvIndexBaselineCounter, attributes) != sizeof(pub) ||
            !nv::ComputeCounterName(nv::kNvIndexBaselineCounter, attributes, name))
            return false;
        wire::Writer w(rsp, cap);
        w.U16(wire::kStNoSessions);
        w.U32(0u);
        w.U32(wire::kRcSuccess);
        w.Buffer2B(pub, static_cast<u16>(sizeof(pub)));
        w.Buffer2B(name, static_cast<u16>(sizeof(name)));
        w.PatchU32At(2u, w.Length());
        *out_len = w.Length();
        return !w.Overflowed();
    }
    if (cc == wire::kCcNvRead)
    {
        ++t.read_calls;
        if (t.read_bus)
            return false;
        if (t.read_rc != 0u && t.read_fail_left > 0u)
        {
            if (t.read_fail_left != kWireAlways)
                --t.read_fail_left;
            return fail(t.read_rc);
        }
        if (!t.defined)
            return fail(0x28Bu); // TPM_RC_HANDLE (handle 2)
        if (!t.written)
            return fail(wire::kRcNvUninitialized);
        u8 params[10] = {0x00, 0x08};
        for (u32 i = 0u; i < 8u; ++i)
            params[2u + i] = static_cast<u8>(t.value >> (56u - 8u * i));
        if (t.read_malformed)
            params[1] = 0x04;
        wire::Writer w(rsp, cap);
        w.U16(wire::kStSessions);
        w.U32(0u);
        w.U32(wire::kRcSuccess);
        w.U32(static_cast<u32>(sizeof(params)));
        w.Bytes(params, static_cast<u32>(sizeof(params)));
        w.U16(0u);
        w.U8(wire::kSessionAttrContinue);
        w.U16(0u);
        w.PatchU32At(2u, w.Length());
        *out_len = w.Length();
        return !w.Overflowed();
    }
    ++t.other_calls;
    return fail(0x143u); // TPM_RC_COMMAND_CODE
}

} // namespace

::duetos::core::Result<u64, TpmNvError> TpmNvCounterReadAnchored(u32 nv_index, bool* out_anchor_proven)
{
    if (out_anchor_proven != nullptr)
        *out_anchor_proven = false;
    const nv::NvTransport transport{&g_wire, &WireTransact};
    return nv::NvCounterReadAnchored(transport, nv_index, out_anchor_proven);
}

namespace
{
#include "tsb_retry_nv_busy.inc"
#include "tsb_read_epoch.inc"
} // namespace

} // namespace duetos::drivers::tpm

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    ++::duetos::drivers::tpm::g_wire.sleeps;
}
} // namespace duetos::sched

namespace
{

using namespace duetos_host_test;
namespace tpm = duetos::drivers::tpm;
namespace crypto = duetos::crypto;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

void PutLe16(std::vector<u8>& v, u16 x)
{
    v.push_back(static_cast<u8>(x & 0xFFu));
    v.push_back(static_cast<u8>(x >> 8u));
}

void PutLe32(std::vector<u8>& v, u32 x)
{
    for (u32 i = 0u; i < 4u; ++i)
        v.push_back(static_cast<u8>((x >> (8u * i)) & 0xFFu));
}

void PutBytes(std::vector<u8>& v, const u8* p, u32 n)
{
    v.insert(v.end(), p, p + n);
}

struct SpecAlg
{
    u16 alg;
    u16 size;
};

std::vector<u8> SpecIdEvent(const std::vector<SpecAlg>& algs, const char* signature = "Spec ID Event03")
{
    std::vector<u8> ev;
    u8 sig[16] = {};
    std::memcpy(sig, signature, std::strlen(signature));
    PutBytes(ev, sig, 16u);
    PutLe32(ev, 0u);  // platformClass
    ev.push_back(0u); // minor
    ev.push_back(2u); // major
    ev.push_back(0u); // errata
    ev.push_back(2u); // uintnSize
    PutLe32(ev, static_cast<u32>(algs.size()));
    for (const SpecAlg& a : algs)
    {
        PutLe16(ev, a.alg);
        PutLe16(ev, a.size);
    }
    ev.push_back(0u); // vendorInfoSize
    std::vector<u8> out;
    PutLe32(out, 0u);
    PutLe32(out, tpm::kTcgEvNoAction);
    for (u32 i = 0u; i < 20u; ++i)
        out.push_back(0u);
    PutLe32(out, static_cast<u32>(ev.size()));
    out.insert(out.end(), ev.begin(), ev.end());
    return out;
}

struct Digest
{
    u16 alg;
    std::vector<u8> bytes;
};

void Event2(std::vector<u8>& log, u32 pcr, u32 type, const std::vector<Digest>& digests, const std::vector<u8>& data)
{
    PutLe32(log, pcr);
    PutLe32(log, type);
    PutLe32(log, static_cast<u32>(digests.size()));
    for (const Digest& d : digests)
    {
        PutLe16(log, d.alg);
        PutBytes(log, d.bytes.data(), static_cast<u32>(d.bytes.size()));
    }
    PutLe32(log, static_cast<u32>(data.size()));
    log.insert(log.end(), data.begin(), data.end());
}

std::vector<u8> Sha256Of(const char* s)
{
    std::vector<u8> d(32u);
    crypto::Sha256Hash(reinterpret_cast<const u8*>(s), static_cast<u32>(std::strlen(s)), d.data());
    return d;
}

std::vector<u8> StartupLocality(u8 locality)
{
    std::vector<u8> d(17u, 0u);
    std::memcpy(d.data(), "StartupLocality", 15u);
    d[16] = locality;
    return d;
}

void Extend(u8 pcr[32], const u8* digest)
{
    u8 buf[64];
    std::memcpy(buf, pcr, 32u);
    std::memcpy(buf + 32, digest, 32u);
    crypto::Sha256Hash(buf, 64u, pcr);
}

const std::vector<SpecAlg> kBanks = {{tpm::kTcgAlgSha1, 20u}, {tpm::kTcgAlgSha256, 32u}};

// Firmware log: Spec ID, StartupLocality(3), PCR0/PCR4/PCR7 extends (both
// banks), an EV_NO_ACTION in PCR 0, then 64 bytes of zero padding. Also
// returns the expected PCR 0/4/7 values.
std::vector<u8> GoodLog(u8 expect[24][32])
{
    std::vector<u8> log = SpecIdEvent(kBanks);
    Event2(log, 0u, tpm::kTcgEvNoAction,
           {{tpm::kTcgAlgSha1, std::vector<u8>(20u, 0u)}, {tpm::kTcgAlgSha256, std::vector<u8>(32u, 0u)}},
           StartupLocality(3u));
    const char* names[3] = {"crtm-version", "boot-manager", "secure-boot-db"};
    const u32 pcrs[3] = {0u, 4u, 7u};
    std::memset(expect, 0, 24u * 32u);
    for (u32 p = 17u; p <= 22u; ++p)
        std::memset(expect[p], 0xFF, 32u);
    expect[0][31] = 3u;
    for (u32 i = 0u; i < 3u; ++i)
    {
        const std::vector<u8> d = Sha256Of(names[i]);
        Event2(log, pcrs[i], 0x80000001u + i,
               {{tpm::kTcgAlgSha1, std::vector<u8>(20u, 0x11u)}, {tpm::kTcgAlgSha256, d}},
               std::vector<u8>(5u, static_cast<u8>('a' + i)));
        Extend(expect[pcrs[i]], d.data());
    }
    Event2(log, 0u, tpm::kTcgEvNoAction, {{tpm::kTcgAlgSha256, std::vector<u8>(32u, 0u)}}, std::vector<u8>(3u, 0u));
    log.insert(log.end(), 64u, 0u);
    return log;
}

void TestEventLogParser()
{
    u8 expect[24][32];
    const std::vector<u8> log = GoodLog(expect);
    tpm::TpmEventLogEntry ev[8] = {};
    tpm::TcgLogParseInfo info{};
    EXPECT_EQ(tpm::TpmParseTcg2EventLog(log.data(), static_cast<u32>(log.size()), ev, 8u, &info),
              tpm::TcgLogStatus::Ok);
    EXPECT_EQ(info.extend_events, 3u);
    EXPECT_EQ(info.no_action_events, 3u);
    EXPECT_TRUE(info.has_startup_locality);
    EXPECT_EQ(info.startup_locality, 3u);
    EXPECT_EQ(info.algorithm_count, 2u);
    EXPECT_EQ(info.bytes_consumed, static_cast<u32>(log.size()) - 64u);
    EXPECT_EQ(ev[1].pcr_index, 4u);
    EXPECT_EQ(ev[1].event_type, 0x80000002u);
    EXPECT_EQ(ev[1].event_size, 5u);

    // Replay from the StartupLocality start reproduces the firmware PCRs; the
    // old zero start (locality 0) does not.
    tpm::TpmPcrBankSnapshot bank{};
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(ev, 3u, 3u, &bank, expect, 0x91u, 3u), tpm::TpmReplayStatus::Ok);
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(ev, 3u, 3u, &bank, expect, 0x91u, 0u), tpm::TpmReplayStatus::PcrDivergence);
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(ev, 3u, 3u, &bank, expect, 0x91u, 5u), tpm::TpmReplayStatus::InvalidArgument);

    // 0xFF tail terminates as well.
    {
        std::vector<u8> ff = log;
        std::memset(ff.data() + ff.size() - 64u, 0xFF, 64u);
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(ff.data(), static_cast<u32>(ff.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Ok);
        EXPECT_EQ(info.extend_events, 3u);
    }
    // Output capacity is enforced.
    EXPECT_EQ(tpm::TpmParseTcg2EventLog(log.data(), static_cast<u32>(log.size()), ev, 2u, &info),
              tpm::TcgLogStatus::TooManyEvents);
    EXPECT_EQ(info.extend_events, 0u);

    // Not crypto-agile: wrong signature / legacy SHA-1 header with digest.
    {
        std::vector<u8> bad = SpecIdEvent(kBanks, "Spec ID Event02");
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::NotCryptoAgile);
        bad = log;
        bad[8] = 0x01u;
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::NotCryptoAgile);
    }
    // No SHA-256 bank.
    {
        const std::vector<u8> bad = SpecIdEvent({{tpm::kTcgAlgSha1, 20u}});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::NoSha256Bank);
    }
    // Duplicate algorithm, wrong SHA-256 size.
    {
        std::vector<u8> bad = SpecIdEvent({{tpm::kTcgAlgSha256, 32u}, {tpm::kTcgAlgSha256, 32u}});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
        bad = SpecIdEvent({{tpm::kTcgAlgSha256, 20u}});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
    }
    // Extend event without a SHA-256 digest; unknown algorithm; PCR 24;
    // illegal locality; two StartupLocality events.
    {
        std::vector<u8> bad = SpecIdEvent(kBanks);
        Event2(bad, 2u, 1u, {{tpm::kTcgAlgSha1, std::vector<u8>(20u, 1u)}}, {});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
        bad = SpecIdEvent(kBanks);
        Event2(bad, 2u, 1u, {{0x0012u, std::vector<u8>(32u, 1u)}}, {});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
        bad = SpecIdEvent(kBanks);
        Event2(bad, 24u, 1u, {{tpm::kTcgAlgSha256, std::vector<u8>(32u, 1u)}}, {});
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::InvalidPcrIndex);
        bad = SpecIdEvent(kBanks);
        Event2(bad, 0u, tpm::kTcgEvNoAction, {{tpm::kTcgAlgSha256, std::vector<u8>(32u, 0u)}}, StartupLocality(2u));
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
        bad = SpecIdEvent(kBanks);
        Event2(bad, 0u, tpm::kTcgEvNoAction, {{tpm::kTcgAlgSha256, std::vector<u8>(32u, 0u)}}, StartupLocality(3u));
        Event2(bad, 0u, tpm::kTcgEvNoAction, {{tpm::kTcgAlgSha256, std::vector<u8>(32u, 0u)}}, StartupLocality(3u));
        EXPECT_EQ(tpm::TpmParseTcg2EventLog(bad.data(), static_cast<u32>(bad.size()), ev, 8u, &info),
                  tpm::TcgLogStatus::Malformed);
    }
    // Every prefix: never reads past `len` (ASan), and a cut inside an event
    // is Truncated, never Ok with that event.
    const u32 consumed = static_cast<u32>(log.size()) - 64u;
    for (u32 n = 0u; n < consumed; ++n)
    {
        std::vector<u8> prefix(log.begin(), log.begin() + n);
        const tpm::TcgLogStatus st = tpm::TpmParseTcg2EventLog(prefix.data(), n, ev, 8u, &info);
        if (st == tpm::TcgLogStatus::Ok)
        {
            EXPECT_TRUE(info.bytes_consumed <= n);
            EXPECT_TRUE(info.extend_events <= 3u);
        }
    }
    // Byte flips: any status, no out-of-bounds access.
    for (u32 i = 0u; i < static_cast<u32>(log.size()); ++i)
    {
        std::vector<u8> flipped = log;
        flipped[i] = static_cast<u8>(flipped[i] ^ 0xA5u);
        (void)tpm::TpmParseTcg2EventLog(flipped.data(), static_cast<u32>(flipped.size()), ev, 8u, &info);
    }
    EXPECT_EQ(tpm::TpmParseTcg2EventLog(nullptr, 4u, ev, 8u, &info), tpm::TcgLogStatus::InvalidArgument);
    EXPECT_STREQ(tpm::TcgLogStatusName(tpm::TcgLogStatus::Truncated), "truncated");
}

// ---------------------------------------------------------------------------
// Fake platform for the boot check.
// ---------------------------------------------------------------------------
struct FakePlatform
{
    u8 pcrs[24][32];
    std::vector<u8> file;
    bool file_present;
    bool io_error;
    bool pcr_read_fail;
    bool unseal_ignores_policy; // a broken TPM: release the key regardless
    bool unseal_error;
    bool save_fail; // the FAT32 write fails (after the counter advanced)
    u32 saves;
    u32 rng_counter;
    std::vector<u8> event_log;
    // Fake TPM NV counter (tpm_nv.h semantics: monotonic; a first define +
    // initialise starts above 0, like the reference maxCount + 1).
    bool nv_defined;
    u64 nv_counter;
    u32 nv_advances;
    tpm::TpmNvError nv_read_error;    // forced read failure (None = honest)
    bool nv_anchor_proven;            // with nv_read_error: ReadPublic proved the counter
    tpm::TpmNvError nv_advance_error; // forced advance failure (None = honest)
};

FakePlatform g_fp{};

void PolicyComposite(const u8 pcrs[24][32], u32 mask, u8 out[32])
{
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    for (u32 p = 0u; p < 24u; ++p)
        if ((mask & (1u << p)) != 0u)
            crypto::Sha256Update(ctx, pcrs[p], 32u);
    crypto::Sha256Final(ctx, out);
}

tpm::TpmStoreLoad FakeLoad(void*, u8* buf, u32 cap, u32* out_len)
{
    *out_len = 0u;
    if (g_fp.io_error)
        return tpm::TpmStoreLoad::IoError;
    if (!g_fp.file_present)
        return tpm::TpmStoreLoad::Absent;
    *out_len = static_cast<u32>(g_fp.file.size());
    if (g_fp.file.size() <= cap)
        std::memcpy(buf, g_fp.file.data(), g_fp.file.size());
    return tpm::TpmStoreLoad::Loaded;
}

bool FakeSave(void*, const u8* buf, u32 len)
{
    if (g_fp.file_present || g_fp.save_fail)
        return false;
    g_fp.file.assign(buf, buf + len);
    g_fp.file_present = true;
    ++g_fp.saves;
    return true;
}

bool FakeReadPcrs(void*, u8 out[24][32])
{
    if (g_fp.pcr_read_fail)
        return false;
    std::memcpy(out, g_fp.pcrs, sizeof(g_fp.pcrs));
    return true;
}

// Blob layout (fake TPM): private = key[32] || policy composite[32].
bool FakeSeal(void*, u32 mask, const u8 key[32], tpm::SealedBlob* out)
{
    *out = tpm::SealedBlob{};
    out->pcr_mask = mask;
    out->private_len = 64u;
    out->public_len = 16u;
    std::memcpy(out->private_blob, key, 32u);
    PolicyComposite(g_fp.pcrs, mask, out->private_blob + 32u);
    std::memset(out->public_blob, 0x5A, 16u);
    return true;
}

tpm::TpmUnsealResult FakeUnseal(void*, const tpm::SealedBlob& blob, u8 key[32])
{
    if (g_fp.unseal_error || blob.private_len != 64u)
        return tpm::TpmUnsealResult::Error;
    u8 now[32];
    PolicyComposite(g_fp.pcrs, blob.pcr_mask, now);
    if (!g_fp.unseal_ignores_policy && std::memcmp(now, blob.private_blob + 32u, 32u) != 0)
        return tpm::TpmUnsealResult::PolicyMismatch;
    std::memcpy(key, blob.private_blob, 32u);
    return tpm::TpmUnsealResult::Ok;
}

bool FakeRandom(void*, u8* out, u32 len)
{
    for (u32 i = 0u; i < len; ++i)
        out[i] = static_cast<u8>(0x40u + (g_fp.rng_counter++ & 0x3Fu));
    return true;
}

tpm::TpmNvError FakeReadEpoch(void*, u64* out, bool* out_anchor_proven)
{
    *out = 0u;
    *out_anchor_proven = false;
    if (g_fp.nv_read_error != tpm::TpmNvError::None)
    {
        *out_anchor_proven = g_fp.nv_anchor_proven;
        return g_fp.nv_read_error;
    }
    if (!g_fp.nv_defined)
        return tpm::TpmNvError::NotDefined;
    *out = g_fp.nv_counter;
    *out_anchor_proven = true;
    return tpm::TpmNvError::None;
}

tpm::TpmNvError FakeAdvanceEpoch(void*, u64* out)
{
    *out = 0u;
    if (g_fp.nv_advance_error != tpm::TpmNvError::None)
        return g_fp.nv_advance_error;
    if (!g_fp.nv_defined)
    {
        g_fp.nv_defined = true;
        g_fp.nv_counter = 0x100u;
    }
    ++g_fp.nv_counter;
    ++g_fp.nv_advances;
    *out = g_fp.nv_counter;
    return tpm::TpmNvError::None;
}

tpm::TpmBaselineBootOps Ops()
{
    tpm::TpmBaselineBootOps ops{};
    ops.load_store = FakeLoad;
    ops.save_store = FakeSave;
    ops.read_pcrs = FakeReadPcrs;
    ops.unseal_key = FakeUnseal;
    ops.seal_key = FakeSeal;
    ops.get_random = FakeRandom;
    ops.read_epoch = FakeReadEpoch;
    ops.advance_epoch = FakeAdvanceEpoch;
    ops.event_log = g_fp.event_log.empty() ? nullptr : g_fp.event_log.data();
    ops.event_log_len = static_cast<u32>(g_fp.event_log.size());
    return ops;
}

tpm::TpmBaselineScratch g_scratch{};

tpm::TpmSealedBaselineOutcome Run(bool provision, tpm::TpmSealedBaselineReport* rep = nullptr)
{
    tpm::TpmSealedBaselineReport local{};
    return tpm::TpmRunSealedBaselineCheck(Ops(), provision, &g_scratch, rep != nullptr ? rep : &local);
}

// The owner-authorised re-provision (`tpm baseline reseal`): the only way to
// seal over an existing NV epoch counter.
tpm::TpmSealedBaselineOutcome RunAuthorised(tpm::TpmSealedBaselineReport* rep = nullptr)
{
    tpm::TpmSealedBaselineReport local{};
    return tpm::TpmRunSealedBaselineCheck(Ops(), true, &g_scratch, rep != nullptr ? rep : &local, false, true);
}

void ResetPlatform()
{
    g_fp = FakePlatform{};
    u8 expect[24][32];
    g_fp.event_log = GoodLog(expect);
    std::memcpy(g_fp.pcrs, expect, sizeof(expect));
    // OS-owned PCRs 10/11 hold kernel identity / cmdline measurements.
    std::memset(g_fp.pcrs[10], 0x10, 32u);
    std::memset(g_fp.pcrs[11], 0x11, 32u);
}

void TestStoreCodec()
{
    ResetPlatform();
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    const std::vector<u8> good = g_fp.file;
    EXPECT_EQ(good.size(), static_cast<std::size_t>(8u + 136u + 8u + 64u + 16u + 32u));

    tpm::TpmSealedBaselineManifest m{};
    tpm::SealedBlob b{};
    EXPECT_TRUE(tpm::TpmDecodeBaselineStore(good.data(), static_cast<u32>(good.size()), &m, &b));
    EXPECT_EQ(m.magic, tpm::kTpmBaselineMagic);
    EXPECT_EQ(m.pcr_mask, tpm::kTpmBaselinePcrMask);
    // The manifest carries the NV counter value the provisioning advanced to.
    EXPECT_EQ(m.policy_epoch, 0x101u);
    EXPECT_EQ(g_fp.nv_counter, 0x101u);
    EXPECT_EQ(m.event_count, 3u);
    EXPECT_EQ(b.private_len, 64u);
    EXPECT_EQ(b.public_len, 16u);

    std::vector<u8> re(tpm::kTpmBaselineStoreMaxBytes);
    u32 re_len = 0u;
    EXPECT_TRUE(tpm::TpmEncodeBaselineStore(m, b, re.data(), static_cast<u32>(re.size()), &re_len));
    EXPECT_EQ(re_len, static_cast<u32>(good.size()));
    EXPECT_EQ(std::memcmp(re.data(), good.data(), good.size()), 0);
    EXPECT_FALSE(tpm::TpmEncodeBaselineStore(m, b, re.data(), re_len - 1u, &re_len));

    for (u32 i = 0u; i < static_cast<u32>(good.size()); ++i)
    {
        std::vector<u8> bad = good;
        bad[i] = static_cast<u8>(bad[i] ^ 0x01u);
        EXPECT_FALSE(tpm::TpmDecodeBaselineStore(bad.data(), static_cast<u32>(bad.size()), &m, &b));
    }
    std::vector<u8> longer = good;
    longer.push_back(0u);
    EXPECT_FALSE(tpm::TpmDecodeBaselineStore(longer.data(), static_cast<u32>(longer.size()), &m, &b));
    for (u32 n = 0u; n < static_cast<u32>(good.size()); ++n)
        EXPECT_FALSE(tpm::TpmDecodeBaselineStore(good.data(), n, &m, &b));
}

void TestBootCheck()
{
    tpm::TpmSealedBaselineReport rep{};

    // No store, provisioning not requested: nothing written.
    ResetPlatform();
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::NoStore);
    EXPECT_EQ(g_fp.saves, 0u);
    EXPECT_EQ(rep.event_log, tpm::TpmEventLogCheck::Consistent);
    EXPECT_EQ(rep.log_replay_mask, 0x91u);

    // Provision, then the same boot verifies.
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Provisioned);
    EXPECT_EQ(g_fp.saves, 1u);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(rep.verify_status, tpm::TpmBaselineVerifyStatus::Verified);
    EXPECT_EQ(rep.event_log, tpm::TpmEventLogCheck::Consistent);
    // Provisioning again never overwrites the existing store.
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(g_fp.saves, 1u);
    // Without a firmware log the manifest alone still verifies.
    const std::vector<u8> log = g_fp.event_log;
    g_fp.event_log.clear();
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(rep.event_log, tpm::TpmEventLogCheck::Unavailable);
    g_fp.event_log = log;

    // A changed kernel command line (PCR 11): the TPM refuses the unseal.
    const std::vector<u8> sealed_file = g_fp.file;
    g_fp.pcrs[11][0] = static_cast<u8>(g_fp.pcrs[11][0] ^ 0x01u);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    // Same, with a TPM that ignores its policy: the manifest still catches it.
    g_fp.unseal_ignores_policy = true;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.verify_status, tpm::TpmBaselineVerifyStatus::PcrDigestDivergence);
    g_fp.unseal_ignores_policy = false;
    g_fp.pcrs[11][0] = static_cast<u8>(g_fp.pcrs[11][0] ^ 0x01u);
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Verified);

    // Firmware PCR 4 extended outside the log: the event log diverges from
    // the live PCRs. Even a TPM that releases the key cannot make this pass.
    u8 saved4[32];
    std::memcpy(saved4, g_fp.pcrs[4], 32u);
    const u8 extra[32] = {0xEE};
    Extend(g_fp.pcrs[4], extra);
    g_fp.unseal_ignores_policy = true;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.event_log, tpm::TpmEventLogCheck::Divergent);
    g_fp.unseal_ignores_policy = false;
    std::memcpy(g_fp.pcrs[4], saved4, 32u);

    // Malformed (truncated) firmware log with a good store: Mismatch.
    g_fp.event_log.resize(g_fp.event_log.size() - 64u - 5u);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.log_status, tpm::TcgLogStatus::Truncated);
    g_fp.event_log = log;

    // Corrupt store: StoreCorrupt, and provisioning does not replace it.
    g_fp.file[20] = static_cast<u8>(g_fp.file[20] ^ 0x80u);
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::StoreCorrupt);
    EXPECT_EQ(g_fp.saves, 1u);
    g_fp.file = sealed_file;
    g_fp.file.resize(tpm::kTpmBaselineStoreMaxBytes + 1u, 0u);
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::StoreCorrupt);
    g_fp.file = sealed_file;

    // I/O and TPM failures are Error (fail closed), never Verified.
    g_fp.io_error = true;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Error);
    g_fp.io_error = false;
    g_fp.pcr_read_fail = true;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Error);
    g_fp.pcr_read_fail = false;
    g_fp.unseal_error = true;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Error);
    g_fp.unseal_error = false;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Verified);

    // Provisioning refuses to seal a boot whose firmware log diverges.
    ResetPlatform();
    Extend(g_fp.pcrs[0], extra);
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(g_fp.saves, 0u);

    // Review S3: a provisioned machine (tpm.baseline=require) whose store was
    // deleted reports StoreMissing (-> Changed), never NoStore, and never
    // silently re-provisions -- even if provisioning is also requested.
    ResetPlatform();
    {
        tpm::TpmSealedBaselineReport rq{};
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), false, &g_scratch, &rq, /*store_required=*/true),
                  tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(rq.outcome, tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), true, &g_scratch, &rq, /*store_required=*/true),
                  tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(g_fp.saves, 0u);
        // With the store present, `require` verifies normally.
        EXPECT_EQ(Run(true, &rq), tpm::TpmSealedBaselineOutcome::Provisioned);
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), false, &g_scratch, &rq, /*store_required=*/true),
                  tpm::TpmSealedBaselineOutcome::Verified);
        // Delete TPMBASE.DAT after provisioning: caught.
        g_fp.file_present = false;
        g_fp.file.clear();
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), false, &g_scratch, &rq, /*store_required=*/true),
                  tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(g_fp.saves, 1u);
    }

    // Missing operations fail closed.
    tpm::TpmBaselineBootOps ops = Ops();
    ops.unseal_key = nullptr;
    EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(ops, false, &g_scratch, &rep), tpm::TpmSealedBaselineOutcome::Error);
}

void TestEpochRollback()
{
    tpm::TpmSealedBaselineReport rep{};

    // Image A: provision, then it verifies against the counter it set.
    ResetPlatform();
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Provisioned);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::None);
    const u64 epoch_a = rep.nv_epoch;
    EXPECT_TRUE(g_fp.nv_defined);
    EXPECT_EQ(g_fp.nv_counter, epoch_a);
    const std::vector<u8> store_a = g_fp.file;
    u8 pcr10_a[32];
    std::memcpy(pcr10_a, g_fp.pcrs[10], 32u);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(rep.nv_epoch, epoch_a);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(g_fp.nv_advances, 1u); // checks never write NV

    // Deleting the store is caught by the counter alone (no `require`).
    g_fp.file_present = false;
    g_fp.file.clear();
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(g_fp.saves, 1u);

    // Approved update to image B (new kernel identity in PCR 10): the
    // owner re-seals (admin + local console); the counter moves past A's epoch.
    g_fp.pcrs[10][0] = static_cast<u8>(g_fp.pcrs[10][0] ^ 0x5Au);
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing); // cmdline seal refused
    EXPECT_TRUE(rep.reprovision_refused);
    EXPECT_EQ(RunAuthorised(&rep), tpm::TpmSealedBaselineOutcome::Provisioned);
    EXPECT_TRUE(rep.nv_epoch > epoch_a);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);
    const std::vector<u8> store_b = g_fp.file;
    u8 pcr10_b[32];
    std::memcpy(pcr10_b, g_fp.pcrs[10], 32u);

    // Rollback: image A restored together with its own TPMBASE.DAT. The PCRs
    // are A's again, so the TPM unseals A's key and A's manifest MAC is
    // valid; only the NV epoch floor tells it apart.
    std::memcpy(g_fp.pcrs[10], pcr10_a, 32u);
    g_fp.file = store_a;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.verify_status, tpm::TpmBaselineVerifyStatus::RollbackRejected);
    EXPECT_EQ(rep.nv_epoch, g_fp.nv_counter);
    // Even with a TPM that releases the key regardless of policy.
    g_fp.unseal_ignores_policy = true;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.verify_status, tpm::TpmBaselineVerifyStatus::RollbackRejected);
    g_fp.unseal_ignores_policy = false;

    // Back on image B with its store: verified.
    std::memcpy(g_fp.pcrs[10], pcr10_b, 32u);
    g_fp.file = store_b;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Verified);

    EXPECT_FALSE(rep.anchor_missing);

    // Anchor removed next to a store: never a floor-0 fallback.
    g_fp.nv_defined = false;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::NotDefined);
    EXPECT_TRUE(rep.anchor_missing);
    g_fp.nv_read_error = tpm::TpmNvError::Uninitialized;
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_TRUE(rep.anchor_missing);
    // A PCR change is Mismatch before the anchor is consulted: not flagged.
    g_fp.pcrs[10][1] = static_cast<u8>(g_fp.pcrs[10][1] ^ 0x33u);
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_FALSE(rep.anchor_missing);
    std::memcpy(g_fp.pcrs[10], pcr10_b, 32u);
    g_fp.nv_read_error = tpm::TpmNvError::None;
    g_fp.nv_defined = true;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Verified);

    // Counter unreadable next to a store: Error (a store exists, so the
    // anchor should; fail closed), whether or not ReadPublic proved the
    // counter, for every failure the read can report.
    const tpm::TpmNvError read_failures[] = {
        tpm::TpmNvError::NvBusy,   tpm::TpmNvError::IndexMismatch, tpm::TpmNvError::AuthFailed,
        tpm::TpmNvError::Lockout,  tpm::TpmNvError::Transport,     tpm::TpmNvError::Corrupt,
        tpm::TpmNvError::TpmError, tpm::TpmNvError::NoDevice,
    };
    for (tpm::TpmNvError e : read_failures)
    {
        for (bool proven : {false, true})
        {
            g_fp.nv_read_error = e;
            g_fp.nv_anchor_proven = proven;
            EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Error);
            EXPECT_EQ(rep.epoch_error, e);
            EXPECT_EQ(rep.anchor_proven, proven);
            EXPECT_FALSE(rep.anchor_missing);
        }
    }
    // NotDefined / Uninitialized from the value read after ReadPublic proved
    // the counter is the TPM contradicting itself: Error, not anchor_missing.
    for (tpm::TpmNvError e : {tpm::TpmNvError::NotDefined, tpm::TpmNvError::Uninitialized})
    {
        g_fp.nv_read_error = e;
        g_fp.nv_anchor_proven = true;
        EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Error);
        EXPECT_FALSE(rep.anchor_missing);
    }
    g_fp.nv_read_error = tpm::TpmNvError::None;
    g_fp.nv_anchor_proven = false;

    // Owner decision 2026-12-13: no store and no PROVEN anchor (undefined,
    // foreign, or ReadPublic itself failed) is NoStore, never provisioned as
    // far as the boot can prove; the cause stays in epoch_error and nothing
    // is written. `require` still turns it into StoreMissing.
    ResetPlatform();
    for (tpm::TpmNvError e : read_failures)
    {
        g_fp.nv_read_error = e;
        g_fp.nv_anchor_proven = false;
        EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::NoStore);
        EXPECT_EQ(rep.epoch_error, e);
        EXPECT_FALSE(rep.anchor_missing);
        EXPECT_FALSE(rep.anchor_proven);
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), false, &g_scratch, &rep, /*store_required=*/true),
                  tpm::TpmSealedBaselineOutcome::StoreMissing);

        // The counter is proven (ReadPublic matched our written counter) but
        // its value read failed: the store was deleted, not never made.
        g_fp.nv_anchor_proven = true;
        EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(rep.epoch_error, e);
        EXPECT_TRUE(rep.anchor_proven);
    }
    for (tpm::TpmNvError e : {tpm::TpmNvError::NotDefined, tpm::TpmNvError::Uninitialized})
    {
        g_fp.nv_read_error = e;
        g_fp.nv_anchor_proven = true;
        EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    }
    EXPECT_EQ(g_fp.saves, 0u);
    EXPECT_EQ(g_fp.nv_advances, 0u);
    g_fp.nv_read_error = tpm::TpmNvError::None;
    g_fp.nv_anchor_proven = false;

    // Anchored-but-missing is unaffected: a provisioned machine whose store
    // was deleted is StoreMissing without `require`.
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    g_fp.file_present = false;
    g_fp.file.clear();
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::None);

    // Provisioning whose counter cannot advance writes nothing.
    ResetPlatform();
    g_fp.nv_advance_error = tpm::TpmNvError::AuthFailed;
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Error);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::AuthFailed);
    EXPECT_EQ(g_fp.saves, 0u);
    EXPECT_FALSE(g_fp.file_present);
    // Never provisioned: no store, no counter -> NoStore.
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::NoStore);

    // The save fails AFTER the counter advanced: Error, the counter stays
    // moved, and the next ordinary boot is StoreMissing (fail closed) until
    // the operator seals again.
    ResetPlatform();
    g_fp.save_fail = true;
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Error);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::None);
    EXPECT_TRUE(g_fp.nv_defined);
    EXPECT_EQ(g_fp.nv_advances, 1u);
    EXPECT_EQ(g_fp.saves, 0u);
    EXPECT_FALSE(g_fp.file_present);
    g_fp.save_fail = false;
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::StoreMissing);
    // A cmdline `seal` is refused over the moved counter; the owner path recovers.
    EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(g_fp.nv_advances, 1u);
    EXPECT_EQ(RunAuthorised(&rep), tpm::TpmSealedBaselineOutcome::Provisioned);
    EXPECT_EQ(g_fp.nv_advances, 2u);
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Verified);

    // Upgrade path: a store sealed before the anchor existed (epoch 1, no
    // counter) is Mismatch with anchor_missing; deleting it and sealing once
    // recovers.
    ResetPlatform();
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    g_fp.nv_defined = false; // what a pre-anchor machine looks like
    EXPECT_EQ(Run(false, &rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_TRUE(rep.anchor_missing);
    g_fp.file_present = false;
    g_fp.file.clear();
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::NoStore);
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    EXPECT_EQ(Run(false), tpm::TpmSealedBaselineOutcome::Verified);

    // Missing epoch operations fail closed.
    tpm::TpmBaselineBootOps ops = Ops();
    ops.read_epoch = nullptr;
    EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(ops, false, &g_scratch, &rep), tpm::TpmSealedBaselineOutcome::Error);
    ops = Ops();
    ops.advance_epoch = nullptr;
    EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(ops, true, &g_scratch, &rep), tpm::TpmSealedBaselineOutcome::Error);
}

// The boot check fed by the REAL kernel read path (tpm_baseline_boot.cpp
// ReadEpoch + RetryNvBusy, tpm_nv.cpp NvCounterReadAnchored) over a
// wire-level TPM: "counter proven, value unreadable" next to a deleted store
// is StoreMissing, "existence unknown or disproved" is NoStore.
tpm::TpmSealedBaselineOutcome RunReal(tpm::TpmSealedBaselineReport* rep, bool store_required = false)
{
    tpm::TpmBaselineBootOps ops = Ops();
    ops.read_epoch = tpm::ReadEpoch;
    return tpm::TpmRunSealedBaselineCheck(ops, false, &g_scratch, rep, store_required);
}

void ResetWire(u64 value = 9u)
{
    tpm::g_wire = tpm::WireTpm{};
    tpm::g_wire.defined = true;
    tpm::g_wire.written = true;
    tpm::g_wire.value = value;
}

void TestEpochRealReadPath()
{
    tpm::TpmSealedBaselineReport rep{};
    const u32 always = tpm::kWireAlways;

    // Readable counter, no store: StoreMissing with the value.
    ResetPlatform();
    ResetWire();
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::None);
    EXPECT_EQ(rep.nv_epoch, 9u);
    EXPECT_TRUE(rep.anchor_proven);
    EXPECT_EQ(tpm::g_wire.read_public_calls, 1u);
    EXPECT_EQ(tpm::g_wire.read_calls, 1u);

    // ReadPublic proves our written counter, then NV_Read fails: StoreMissing
    // whatever the failure, with the failure kept in epoch_error.
    struct ReadFailure
    {
        u32 rc;
        bool bus;
        bool malformed;
        tpm::TpmNvError expected;
        u32 reads; // NvBusy is retried by RetryNvBusy (5 attempts)
    };
    const ReadFailure read_failures[] = {
        {0x922u, false, false, tpm::TpmNvError::NvBusy, 5u}, // TPM_RC_RETRY
        {0x923u, false, false, tpm::TpmNvError::NvBusy, 5u}, // TPM_RC_NV_UNAVAILABLE
        {0u, true, false, tpm::TpmNvError::Transport, 1u},
        {0u, false, true, tpm::TpmNvError::Corrupt, 1u},
        {0x9A2u, false, false, tpm::TpmNvError::AuthFailed, 1u},
        {0x101u, false, false, tpm::TpmNvError::TpmError, 1u},     // TPM_RC_FAILURE
        {0x28Bu, false, false, tpm::TpmNvError::NotDefined, 1u},   // contradicts ReadPublic
        {0x14Au, false, false, tpm::TpmNvError::Uninitialized, 1u} // contradicts ReadPublic
    };
    for (const ReadFailure& f : read_failures)
    {
        ResetWire();
        tpm::g_wire.read_rc = f.rc;
        tpm::g_wire.read_fail_left = always;
        tpm::g_wire.read_bus = f.bus;
        tpm::g_wire.read_malformed = f.malformed;
        EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(rep.epoch_error, f.expected);
        EXPECT_TRUE(rep.anchor_proven);
        EXPECT_FALSE(rep.anchor_missing);
        EXPECT_EQ(tpm::g_wire.read_calls, f.reads);
        EXPECT_EQ(tpm::g_wire.sleeps, f.reads - 1u);
        EXPECT_EQ(tpm::g_wire.other_calls, 0u);
    }

    // Proof from an earlier attempt stands: attempt 1 proves the counter and
    // NV_Read is busy, every retry's ReadPublic is busy too.
    ResetWire();
    tpm::g_wire.read_rc = 0x922u;
    tpm::g_wire.read_fail_left = always;
    tpm::g_wire.read_public_good_left = 1u;
    tpm::g_wire.read_public_rc = 0x922u;
    tpm::g_wire.read_public_fail_left = always;
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::NvBusy);
    EXPECT_TRUE(rep.anchor_proven);
    EXPECT_EQ(tpm::g_wire.read_public_calls, 5u);
    EXPECT_EQ(tpm::g_wire.read_calls, 1u);

    // A transient busy value read is retried away: the value is read.
    ResetWire(11u);
    tpm::g_wire.read_rc = 0x922u;
    tpm::g_wire.read_fail_left = 2u;
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
    EXPECT_EQ(rep.epoch_error, tpm::TpmNvError::None);
    EXPECT_EQ(rep.nv_epoch, 11u);
    EXPECT_EQ(tpm::g_wire.read_calls, 3u);

    // Existence unknown (ReadPublic fails) or disproved (undefined, never
    // incremented, foreign index): NoStore, NV_Read never sent; `require`
    // still makes it StoreMissing.
    struct Unproven
    {
        tpm::WireTpm wire;
        tpm::TpmNvError expected;
        u32 read_publics;
    };
    tpm::WireTpm busy{};
    busy.defined = busy.written = true;
    busy.read_public_rc = 0x922u;
    busy.read_public_fail_left = always;
    tpm::WireTpm bus{};
    bus.defined = bus.written = true;
    bus.read_public_bus = true;
    tpm::WireTpm failure{};
    failure.defined = failure.written = true;
    failure.read_public_rc = 0x101u; // TPM_RC_FAILURE
    failure.read_public_fail_left = always;
    tpm::WireTpm undefined{};
    tpm::WireTpm fresh{};
    fresh.defined = true;
    tpm::WireTpm foreign{};
    foreign.defined = foreign.written = foreign.foreign = true;
    const Unproven unproven[] = {
        {busy, tpm::TpmNvError::NvBusy, 5u},         {bus, tpm::TpmNvError::Transport, 1u},
        {failure, tpm::TpmNvError::TpmError, 1u},    {undefined, tpm::TpmNvError::NotDefined, 1u},
        {fresh, tpm::TpmNvError::Uninitialized, 1u}, {foreign, tpm::TpmNvError::IndexMismatch, 1u},
    };
    for (const Unproven& u : unproven)
    {
        tpm::g_wire = u.wire;
        EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::NoStore);
        EXPECT_EQ(rep.epoch_error, u.expected);
        EXPECT_FALSE(rep.anchor_proven);
        EXPECT_EQ(tpm::g_wire.read_public_calls, u.read_publics);
        EXPECT_EQ(tpm::g_wire.read_calls, 0u);
        tpm::g_wire = u.wire;
        EXPECT_EQ(RunReal(&rep, /*store_required=*/true), tpm::TpmSealedBaselineOutcome::StoreMissing);
    }
    EXPECT_EQ(g_fp.saves, 0u);

    // With a store (provisioned through the fake advance, epoch 0x101): the
    // real read verifies it, catches a rollback, flags a removed anchor, and
    // fails closed on an unreadable value.
    ResetPlatform();
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    ResetWire(g_fp.nv_counter);
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(rep.nv_epoch, g_fp.nv_counter);
    ResetWire(g_fp.nv_counter + 1u);
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(rep.verify_status, tpm::TpmBaselineVerifyStatus::RollbackRejected);
    tpm::g_wire = tpm::WireTpm{};
    EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_TRUE(rep.anchor_missing);
    for (const ReadFailure& f : read_failures)
    {
        ResetWire(g_fp.nv_counter);
        tpm::g_wire.read_rc = f.rc;
        tpm::g_wire.read_fail_left = always;
        tpm::g_wire.read_bus = f.bus;
        tpm::g_wire.read_malformed = f.malformed;
        EXPECT_EQ(RunReal(&rep), tpm::TpmSealedBaselineOutcome::Error);
        EXPECT_FALSE(rep.anchor_missing);
    }
    for (const Unproven& u : unproven)
    {
        tpm::g_wire = u.wire;
        const bool absent = u.expected == tpm::TpmNvError::NotDefined || u.expected == tpm::TpmNvError::Uninitialized;
        EXPECT_EQ(RunReal(&rep),
                  absent ? tpm::TpmSealedBaselineOutcome::Mismatch : tpm::TpmSealedBaselineOutcome::Error);
        EXPECT_EQ(rep.anchor_missing, absent);
    }
    EXPECT_EQ(g_fp.saves, 1u);
    EXPECT_EQ(tpm::g_wire.other_calls, 0u);
}

void TestOutcomeFolding()
{
    // No TPM: nothing changes the NoTpm verdict.
    g_tpm_present = false;
    tpm::TpmMeasureBoot("root=/dev/sda");
    tpm::TpmApplySealedBaselineOutcome(tpm::TpmSealedBaselineOutcome::Mismatch);
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::NoTpm);

    // TPM, no cmdline pin: Unpinned -> sealed baseline decides.
    g_tpm_present = true;
    std::memset(g_live_pcr, 0, sizeof(g_live_pcr));
    tpm::TpmMeasureBoot("root=/dev/sda tpm.baseline=seal");
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Unpinned);
    tpm::TpmApplySealedBaselineOutcome(tpm::TpmSealedBaselineOutcome::NoStore);
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Unpinned);
    tpm::TpmApplySealedBaselineOutcome(tpm::TpmSealedBaselineOutcome::Verified);
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Match);
    for (tpm::TpmSealedBaselineOutcome bad :
         {tpm::TpmSealedBaselineOutcome::Mismatch, tpm::TpmSealedBaselineOutcome::StoreCorrupt,
          tpm::TpmSealedBaselineOutcome::StoreMissing, tpm::TpmSealedBaselineOutcome::Error})
    {
        tpm::TpmMeasureBoot("root=/dev/sda");
        tpm::TpmApplySealedBaselineOutcome(bad);
        EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Changed);
        EXPECT_EQ(tpm::TpmSealedBaselineLastOutcome(), bad);
        // A later "verified" cannot clear a Changed verdict.
        tpm::TpmApplySealedBaselineOutcome(tpm::TpmSealedBaselineOutcome::Verified);
        EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Changed);
    }
    EXPECT_STREQ(tpm::TpmSealedBaselineOutcomeName(tpm::TpmSealedBaselineOutcome::Mismatch), "MISMATCH");
    EXPECT_STREQ(tpm::TpmSealedBaselineOutcomeName(tpm::TpmSealedBaselineOutcome::StoreMissing), "STORE-MISSING");
    g_tpm_present = false;
}

// Review S3 (cycle 2): only a pinned digest is excluded from the PCR 11
// cmdline measurement. `tpm.baseline=require` is measured, so deleting it
// changes PCR 11 (and the sealed PCR set) instead of silently downgrading
// the StoreMissing check; `seal` is measured as `require` so the boot that
// provisions seals the PCRs of the `require` boots that follow it.
std::vector<u8> MeasuredCmdlinePcr(const char* cmdline)
{
    g_tpm_present = true;
    std::memset(g_live_pcr, 0, sizeof(g_live_pcr));
    tpm::TpmMeasureBoot(cmdline);
    return std::vector<u8>(g_live_pcr[11], g_live_pcr[11] + 32);
}

void TestCmdlineMeasurementPolicy()
{
    const char* digest = "tpm.baseline=0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
    const std::vector<u8> plain = MeasuredCmdlinePcr("root=/dev/sda quiet");
    const std::vector<u8> req = MeasuredCmdlinePcr("root=/dev/sda tpm.baseline=require quiet");
    // Removing `require` is visible in PCR 11.
    EXPECT_TRUE(plain != req);
    // `seal` (provisioning boot) measures exactly like the `require` boots after it.
    EXPECT_TRUE(MeasuredCmdlinePcr("root=/dev/sda quiet tpm.baseline=seal") == req);
    EXPECT_TRUE(MeasuredCmdlinePcr("tpm.baseline=seal root=/dev/sda tpm.baseline=require quiet") == req);
    // A digest pin is excluded wherever it stands, with or without require.
    std::string with_pin = std::string("root=/dev/sda ") + digest + " quiet";
    EXPECT_TRUE(MeasuredCmdlinePcr(with_pin.c_str()) == plain);
    with_pin = std::string("root=/dev/sda tpm.baseline=require quiet ") + digest;
    EXPECT_TRUE(MeasuredCmdlinePcr(with_pin.c_str()) == req);
    // ...and is still read as the pin when `require` precedes it (this
    // composite cannot equal the arbitrary pin: Changed, not Unpinned).
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Changed);
    // A short hex value is not a pin (it would only fill part of the digest).
    (void)MeasuredCmdlinePcr("root=/dev/sda tpm.baseline=00112233");
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::Unpinned);
    // Anything else under the key is measured verbatim (fail closed).
    EXPECT_TRUE(MeasuredCmdlinePcr("root=/dev/sda tpm.baseline=requir quiet") != plain);
    EXPECT_TRUE(MeasuredCmdlinePcr("root=/dev/sda tpm.baseline=0123 quiet") != plain);
    g_tpm_present = false;
}

// Review cycle 3 F3: the WHOLE stripped command line is measured. The old
// 1024-byte copy measured only a prefix, so an argument appended past byte
// 1023 left PCR 11 unchanged. A line beyond the scan bound is reported
// NotMeasured instead of being measured as a prefix.
void TestLongCmdlineFullyMeasured()
{
    std::string base = "root=/dev/sda";
    while (base.size() < 1500u)
        base += " pad=0123456789abcdef";
    const std::vector<u8> quiet = MeasuredCmdlinePcr((base + " quiet").c_str());
    EXPECT_TRUE(tpm::TpmBootIntegrity() != tpm::BootIntegrity::NotMeasured);
    const std::vector<u8> evil = MeasuredCmdlinePcr((base + " evil=1").c_str());
    EXPECT_TRUE(quiet != evil);
    // A pin past byte 1024 is still excluded (measurement stable across pinning).
    const std::string pin = " tpm.baseline=0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(MeasuredCmdlinePcr((base + " quiet" + pin).c_str()) == quiet);

    const std::string huge(70000u, 'a');
    const std::vector<u8> zero(32u, 0u);
    EXPECT_TRUE(MeasuredCmdlinePcr(huge.c_str()) == zero); // PCR 11 not extended
    EXPECT_EQ(tpm::TpmBootIntegrity(), tpm::BootIntegrity::NotMeasured);
    g_tpm_present = false;
}

// CRB simulator bank: platform-reset values match the replay bank (DRTM PCRs
// 17-22 all-0xFF, everything else zero), so a replayed log and the simulated
// chip agree on every PCR, DRTM ones included.
void TestCrbPcrBankResetMatchesReplay()
{
    namespace crb = duetos::drivers::tpm::crb;
    crb::CrbPcrBank bank{};
    std::memset(&bank, 0xA5, sizeof(bank));
    bank.Reset();
    for (u32 p = 0u; p < 24u; ++p)
    {
        const u8 want = (p >= tpm::kTpmDrtmPcrFirst && p <= tpm::kTpmDrtmPcrLast) ? 0xFFu : 0x00u;
        for (u32 b = 0u; b < 32u; ++b)
            EXPECT_EQ(bank.values[p][b], want);
    }
    EXPECT_EQ(bank.update_counter, 0u);

    tpm::TpmEventLogEntry ev[2] = {};
    ev[0].pcr_index = 17u;
    ev[1].pcr_index = 3u;
    std::memset(ev[0].digest, 0x17, 32u);
    std::memset(ev[1].digest, 0x03, 32u);
    EXPECT_TRUE(bank.Extend(17u, ev[0].digest).has_value());
    EXPECT_TRUE(bank.Extend(3u, ev[1].digest).has_value());
    tpm::TpmPcrBankSnapshot replay{};
    EXPECT_EQ(tpm::TpmReplayEventLogToPcr(ev, 2u, 2u, &replay, bank.values, 0u), tpm::TpmReplayStatus::Ok);
    EXPECT_EQ(std::memcmp(replay.values, bank.values, sizeof(replay.values)), 0);
}

// ---------------------------------------------------------------------------
// L19 C2/C3: `tpm.baseline=seal` provisions only a never-provisioned TPM; an
// owner-authorised re-provision (admin password + local console presence,
// checked by the caller) is the only path over an existing counter.
// ---------------------------------------------------------------------------
void TestReprovisionGate()
{
    // Counter proven present, store deleted, `seal` requested: refused before
    // any seal, NV increment or store write.
    ResetPlatform();
    g_fp.nv_defined = true;
    g_fp.nv_counter = 0x103u;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_TRUE(rep.reprovision_refused);
        EXPECT_EQ(g_fp.nv_advances, 0u);
        EXPECT_EQ(g_fp.saves, 0u);
        EXPECT_EQ(g_fp.nv_counter, 0x103u);
        EXPECT_FALSE(g_fp.file_present);
    }
    // Counter existence unverifiable (NV busy, nothing proven): Error, nothing written.
    ResetPlatform();
    g_fp.nv_defined = true;
    g_fp.nv_read_error = tpm::TpmNvError::NvBusy;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Error);
        EXPECT_TRUE(rep.reprovision_refused);
        EXPECT_EQ(g_fp.nv_advances, 0u);
        EXPECT_EQ(g_fp.saves, 0u);
    }
    // ReadPublic proved the counter though the value read failed: StoreMissing.
    ResetPlatform();
    g_fp.nv_defined = true;
    g_fp.nv_read_error = tpm::TpmNvError::NvBusy;
    g_fp.nv_anchor_proven = true;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_TRUE(rep.reprovision_refused);
        EXPECT_EQ(g_fp.nv_advances, 0u);
        EXPECT_EQ(g_fp.saves, 0u);
    }
    // A never-provisioned TPM still provisions on first `seal`.
    ResetPlatform();
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Provisioned);
        EXPECT_FALSE(rep.reprovision_refused);
        EXPECT_EQ(g_fp.nv_advances, 1u);
        EXPECT_EQ(g_fp.saves, 1u);
    }
    // A defined-but-never-written counter (provisioning died before the
    // increment) still reads absent: a retry provisions.
    ResetPlatform();
    g_fp.nv_defined = false;
    g_fp.nv_read_error = tpm::TpmNvError::Uninitialized;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(Run(true, &rep), tpm::TpmSealedBaselineOutcome::Provisioned);
        EXPECT_FALSE(rep.reprovision_refused);
    }
    // Owner-authorised re-provision over a proven counter: one advance, one save.
    ResetPlatform();
    g_fp.nv_defined = true;
    g_fp.nv_counter = 0x103u;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), true, &g_scratch, &rep, false, /*reprovision_authorised=*/true),
                  tpm::TpmSealedBaselineOutcome::Provisioned);
        EXPECT_FALSE(rep.reprovision_refused);
        EXPECT_EQ(g_fp.nv_advances, 1u);
        EXPECT_EQ(g_fp.saves, 1u);
        EXPECT_EQ(g_fp.nv_counter, 0x104u);
    }
    // Authorisation never turns a request-less check into a provision.
    ResetPlatform();
    g_fp.nv_defined = true;
    g_fp.nv_counter = 0x103u;
    {
        tpm::TpmSealedBaselineReport rep{};
        EXPECT_EQ(tpm::TpmRunSealedBaselineCheck(Ops(), false, &g_scratch, &rep, false, true),
                  tpm::TpmSealedBaselineOutcome::StoreMissing);
        EXPECT_EQ(g_fp.nv_advances, 0u);
        EXPECT_EQ(g_fp.saves, 0u);
    }
    // A present store plus `seal` never re-seals (guards the Absent-branch edit).
    ResetPlatform();
    EXPECT_EQ(Run(true), tpm::TpmSealedBaselineOutcome::Provisioned);
    {
        const u32 advances = g_fp.nv_advances;
        const u32 saves = g_fp.saves;
        tpm::TpmSealedBaselineReport rep{};
        (void)Run(true, &rep);
        EXPECT_EQ(g_fp.nv_advances, advances);
        EXPECT_EQ(g_fp.saves, saves);
        EXPECT_FALSE(rep.reprovision_refused);
    }
}

} // namespace

int main()
{
    TestReprovisionGate();
    TestCrbPcrBankResetMatchesReplay();
    TestEventLogParser();
    TestStoreCodec();
    TestBootCheck();
    TestEpochRollback();
    TestEpochRealReadPath();
    TestOutcomeFolding();
    TestCmdlineMeasurementPolicy();
    TestLongCmdlineFullyMeasured();
    return duetos_host_test::finish_main("tpm_sealed_baseline_wave26");
}
