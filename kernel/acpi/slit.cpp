#include "acpi/slit.h"

#include "acpi/acpi.h"
#include "util/wrap_arith.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "log/klog.h"
#endif

namespace duetos::acpi::slit
{

namespace
{

constinit u8 g_distance[kMaxNodes][kMaxNodes] = {};
constinit u8 g_locality_count = 0;
constinit bool g_present = false;
constinit bool g_corrupt = false;
constinit bool g_inited = false;

inline u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4)) << 32);
}

bool ChecksumOk(const u8* p, u32 length)
{
    u8 sum = 0;
    for (u32 i = 0; i < length; ++i)
    {
        sum = static_cast<u8>(sum + p[i]);
    }
    return sum == 0;
}

void ResetState()
{
    for (u8 i = 0; i < kMaxNodes; ++i)
    {
        for (u8 j = 0; j < kMaxNodes; ++j)
        {
            g_distance[i][j] = (i == j) ? kLocalDistance : kDefaultRemoteDistance;
        }
    }
    g_locality_count = 0;
    g_present = false;
    g_corrupt = false;
}

void RecordCorrupt(const char* msg, u64 val)
{
    g_corrupt = true;
    g_present = false;
    g_locality_count = 0;
#if !defined(DUETOS_HOST_TEST)
    KLOG_WARN_V("acpi/slit", msg, val);
    KBP_PROBE_V(::duetos::debug::ProbeId::kTopologyParseFailed, val);
#else
    (void)msg;
    (void)val;
#endif
}

#if !defined(DUETOS_HOST_TEST)
void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    WriteLe32(p + 4, static_cast<u32>(v >> 32));
}

void FinalizeChecksum(u8* buf, u32 length)
{
    buf[9] = 0;
    u8 sum = 0;
    for (u32 i = 0; i < length; ++i)
    {
        sum = static_cast<u8>(sum + buf[i]);
    }
    buf[9] = static_cast<u8>(util::WrapSub32(0u, sum));
}
#endif

} // namespace

void SlitInit(const void* slit_table)
{
    ResetState();
    g_inited = true;

    if (slit_table == nullptr)
    {
        return;
    }

    const auto* bytes = static_cast<const u8*>(slit_table);
    if (bytes[0] != 'S' || bytes[1] != 'L' || bytes[2] != 'I' || bytes[3] != 'T')
    {
        RecordCorrupt("table at SLIT slot has wrong signature", 0);
        return;
    }

    const u32 length = ReadLe32(bytes + 4);
    if (length < kSlitHeaderBytes || length > kMaxAcpiTableBytes)
    {
        RecordCorrupt("SLIT length out of bounds", length);
        return;
    }

    if (!ChecksumOk(bytes, length))
    {
        RecordCorrupt("SLIT checksum failed, treating as absent", length);
        return;
    }

    const u64 locality_count = ReadLe64(bytes + 36);
    if (locality_count == 0 || locality_count > kMaxNodes)
    {
        RecordCorrupt("SLIT locality_count out of supported range", locality_count);
        return;
    }

    // locality_count <= kMaxNodes (16), so matrix_bytes <= 256 (overflow-free).
    const u64 matrix_bytes = locality_count * locality_count;
    if (static_cast<u64>(length) - kSlitHeaderBytes < matrix_bytes)
    {
        RecordCorrupt("SLIT length smaller than 44 + N*N", length);
        return;
    }

    const u8* matrix = bytes + kSlitHeaderBytes;
    const u8 n = static_cast<u8>(locality_count);
    for (u8 i = 0; i < n; ++i)
    {
        for (u8 j = 0; j < n; ++j)
        {
            if (i == j)
            {
                // ACPI 6.5 §5.2.17 mandates diagonal entries equal 10.
                g_distance[i][j] = kLocalDistance;
            }
            else
            {
                const u8 raw = matrix[static_cast<u32>(i) * n + j];
                g_distance[i][j] = (raw < kLocalDistance) ? kLocalDistance : raw;
            }
        }
    }

    g_locality_count = n;
    g_present = true;
}

bool SlitPresent()
{
    return g_present;
}

bool SlitCorrupt()
{
    return g_corrupt;
}

u8 SlitLocalityCount()
{
    return g_locality_count;
}

u8 SlitDistance(u8 from_node, u8 to_node)
{
    if (from_node == to_node)
    {
        return kLocalDistance;
    }
    if (g_inited && g_present && from_node < g_locality_count && to_node < g_locality_count)
    {
        return g_distance[from_node][to_node];
    }
    return kDefaultRemoteDistance;
}

void SlitSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    using ::duetos::core::PanicWithValue;

    // Save live state so re-running the self-test is idempotent.
    u8 saved_distance[kMaxNodes][kMaxNodes];
    for (u8 i = 0; i < kMaxNodes; ++i)
    {
        for (u8 j = 0; j < kMaxNodes; ++j)
        {
            saved_distance[i][j] = g_distance[i][j];
        }
    }
    const u8 saved_count = g_locality_count;
    const bool saved_present = g_present;
    const bool saved_corrupt = g_corrupt;
    const bool saved_inited = g_inited;

    auto restore = [&]()
    {
        for (u8 i = 0; i < kMaxNodes; ++i)
        {
            for (u8 j = 0; j < kMaxNodes; ++j)
            {
                g_distance[i][j] = saved_distance[i][j];
            }
        }
        g_locality_count = saved_count;
        g_present = saved_present;
        g_corrupt = saved_corrupt;
        g_inited = saved_inited;
    };

    // 1. Absent table fallback: 10 local, 20 remote.
    SlitInit(nullptr);
    if (SlitPresent() || SlitCorrupt() || SlitLocalityCount() != 0 || SlitDistance(0, 0) != kLocalDistance ||
        SlitDistance(0, 1) != kDefaultRemoteDistance)
    {
        restore();
        PanicWithValue("acpi/slit", "absent SLIT fallback wrong", 1);
    }

    // 2. Valid 3x3 SLIT including a <10 off-diagonal entry (clamped to 10)
    //    and a non-10 diagonal entry (normalized to 10).
    u8 table[kSlitHeaderBytes + 9] = {};
    table[0] = 'S';
    table[1] = 'L';
    table[2] = 'I';
    table[3] = 'T';
    WriteLe32(table + 4, sizeof(table));
    table[8] = 1;
    WriteLe64(table + 36, 3);
    const u8 raw_matrix[9] = {
        7,  16, 32, // diag 7 -> normalized to 10
        16, 10, 5,  // off-diag 5 -> clamped to 10
        32, 20, 25, // diag 25 -> normalized to 10
    };
    for (u32 i = 0; i < 9; ++i)
    {
        table[kSlitHeaderBytes + i] = raw_matrix[i];
    }
    FinalizeChecksum(table, sizeof(table));

    SlitInit(table);
    if (!SlitPresent() || SlitCorrupt() || SlitLocalityCount() != 3 || SlitDistance(0, 0) != 10 ||
        SlitDistance(0, 1) != 16 || SlitDistance(0, 2) != 32 || SlitDistance(1, 2) != 10 || SlitDistance(2, 1) != 20 ||
        SlitDistance(2, 2) != 10 || SlitDistance(0, 4) != kDefaultRemoteDistance)
    {
        restore();
        PanicWithValue("acpi/slit", "valid 3x3 SLIT parse/clamp mismatch", 2);
    }

    // 3. Truncated table (declares N=4 -> needs 44+16=60, table length 53).
    WriteLe64(table + 36, 4);
    FinalizeChecksum(table, sizeof(table));
    SlitInit(table);
    if (SlitPresent() || !SlitCorrupt() || SlitDistance(0, 1) != kDefaultRemoteDistance)
    {
        restore();
        PanicWithValue("acpi/slit", "truncated SLIT was not rejected", 3);
    }

    // 4. Overflow locality_count (> kMaxNodes).
    WriteLe64(table + 36, kMaxNodes + 1u);
    FinalizeChecksum(table, sizeof(table));
    SlitInit(table);
    if (SlitPresent() || !SlitCorrupt())
    {
        restore();
        PanicWithValue("acpi/slit", "overflow locality_count SLIT was not rejected", 4);
    }

    restore();
    arch::SerialWrite("[acpi/slit-selftest] PASS\n");
#endif
}

} // namespace duetos::acpi::slit
