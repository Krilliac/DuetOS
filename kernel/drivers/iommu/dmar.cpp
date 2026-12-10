#include "drivers/iommu/dmar.h"

#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#endif

namespace duetos::drivers::iommu
{

namespace
{

constinit dmar::DuetosDmar g_dmar{};
constinit bool g_initialized = false;

#if !defined(DUETOS_HOST_TEST)
void SerialWriteHex64(u64 v)
{
    char buf[19] = {'0', 'x'};
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((v >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = nibble < 10u ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10u);
    }
    buf[18] = '\0';
    arch::SerialWrite(buf);
}

void SerialWriteDec(u32 v)
{
    char buf[12] = {0};
    if (v == 0u)
    {
        buf[0] = '0';
        arch::SerialWrite(buf);
        return;
    }
    char rev[12];
    int rl = 0;
    while (v != 0u)
    {
        rev[rl++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    }
    int bi = 0;
    while (rl > 0)
        buf[bi++] = rev[--rl];
    arch::SerialWrite(buf);
}
#endif

} // namespace

void DmarInit()
{
#if !defined(DUETOS_HOST_TEST)
    if (g_initialized)
        return;
    g_initialized = true;

    u64 phys = 0;
    u32 len = 0;
    if (!acpi::AcpiFindTablePhys("DMAR", &phys, &len))
    {
        arch::SerialWrite("[dmar] present=no (table absent)\n");
        return;
    }

    const void* mapped = acpi::AcpiMapTable(phys, len);
    if (mapped == nullptr || len == 0u)
    {
        arch::SerialWrite("[dmar] present=no (mapping failed)\n");
        return;
    }

    if (!dmar::duetos_dmar_parse(reinterpret_cast<const u8*>(mapped), len, &g_dmar))
    {
        arch::SerialWrite("[dmar] present=no (parse rejected the table)\n");
        // Zero the struct so accessors return safe defaults.
        dmar::duetos_dmar_zero(&g_dmar);
        return;
    }

    arch::SerialWrite("[dmar] present=yes haw=");
    SerialWriteDec(g_dmar.host_address_width);
    arch::SerialWrite(" drhds=");
    SerialWriteDec(g_dmar.n_drhds);
    arch::SerialWrite(" rmrrs=");
    SerialWriteDec(g_dmar.n_rmrrs);
    arch::SerialWrite(" flags=");
    SerialWriteHex64(g_dmar.flags);
    arch::SerialWrite("\n");

    for (u32 i = 0u; i < g_dmar.n_drhds; ++i)
    {
        arch::SerialWrite("[dmar] drhd[");
        SerialWriteDec(i);
        arch::SerialWrite("] base=");
        SerialWriteHex64(g_dmar.drhds[i].register_base);
        arch::SerialWrite(" segment=");
        SerialWriteDec(g_dmar.drhds[i].segment);
        arch::SerialWrite(" flags=");
        SerialWriteHex64(g_dmar.drhds[i].flags);
        arch::SerialWrite("\n");
    }

    const u8 max_bits = DmarMaxPhysBits();
    for (u32 i = 0u; i < g_dmar.n_rmrrs; ++i)
    {
        const DmarRmrrRange range = BuildRmrrUnityRange(g_dmar.rmrrs[i], max_bits);
        arch::SerialWrite("[dmar] rmrr[");
        SerialWriteDec(i);
        arch::SerialWrite("] segment=");
        SerialWriteDec(g_dmar.rmrrs[i].segment);
        arch::SerialWrite(" base=");
        SerialWriteHex64(g_dmar.rmrrs[i].base_address);
        arch::SerialWrite(" limit=");
        SerialWriteHex64(g_dmar.rmrrs[i].limit_address);
        if (!range.valid)
            arch::SerialWrite(" INVALID");
        else if (range.above_512gib)
            arch::SerialWrite(" (>512GiB)");
        arch::SerialWrite("\n");
    }
#endif
}

bool DmarPresent()
{
    return g_initialized && g_dmar.ok != 0u;
}

u8 DmarHostAddressWidth()
{
    return DmarPresent() ? g_dmar.host_address_width : static_cast<u8>(0u);
}

u8 DmarMaxPhysBits()
{
    if (!DmarPresent())
        return 0u;
    const u32 bits = static_cast<u32>(g_dmar.host_address_width) + 1u;
    return (bits > 52u) ? static_cast<u8>(52u) : static_cast<u8>(bits);
}

u8 DmarHeaderFlags()
{
    return DmarPresent() ? g_dmar.flags : static_cast<u8>(0u);
}

u32 DmarDrhdCount()
{
    return DmarPresent() ? g_dmar.n_drhds : 0u;
}

const dmar::DuetosDmarDrhd* DmarDrhd(u32 index)
{
    if (!DmarPresent() || index >= g_dmar.n_drhds)
        return nullptr;
    return &g_dmar.drhds[index];
}

u32 DmarRmrrCount()
{
    return DmarPresent() ? g_dmar.n_rmrrs : 0u;
}

const dmar::DuetosDmarRmrr* DmarRmrr(u32 index)
{
    if (!DmarPresent() || index >= g_dmar.n_rmrrs)
        return nullptr;
    return &g_dmar.rmrrs[index];
}

u32 DmarCollectUnityRegions(UnityRange* out, u32 out_capacity)
{
    if (!DmarPresent() || out == nullptr || out_capacity == 0u)
        return 0u;

    const u8 max_bits = DmarMaxPhysBits();
    u32 count = 0u;
    for (u32 i = 0u; i < g_dmar.n_rmrrs && count < out_capacity; ++i)
    {
        const DmarRmrrRange r = BuildRmrrUnityRange(g_dmar.rmrrs[i], max_bits);
        if (!r.valid)
            continue;

        UnityRange u{};
        u.phys_start = r.phys_start;
        u.phys_end = r.phys_end;
        u.segment = r.segment;
        u.devid_start = 0x0000u;
        u.devid_end = 0xFFFFu;
        u.read = true;
        u.write = true;
        // RMRRs parsed without per-BDF device scopes apply to all devices in their PCI segment.
        u.global = false;
        out[count++] = u;
    }
    return count;
}

void DmarSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    // Synthesise a small DMAR in stack memory: 48-byte header
    // (36-byte SDT + 12-byte DMAR-specific) + one DRHD + one RMRR.
    constexpr u32 kBufBytes = 256;
    u8 buf[kBufBytes] = {};

    // SDT header.
    buf[0] = 'D';
    buf[1] = 'M';
    buf[2] = 'A';
    buf[3] = 'R';
    // table length filled in below
    buf[8] = 1;     // revision
    buf[9] = 0;     // checksum (not validated by Rust parser — Acpi C++ side does that)
    buf[36] = 39;   // HAW
    buf[37] = 0x01; // INTR_REMAP

    u32 off = 48;
    // DRHD entry (16 bytes fixed; no device-scope after).
    buf[off + 0] = static_cast<u8>(dmar::kDmarTypeDrhd & 0xFFu);
    buf[off + 1] = static_cast<u8>((dmar::kDmarTypeDrhd >> 8) & 0xFFu);
    buf[off + 2] = 16; // length lo
    buf[off + 3] = 0;
    buf[off + 4] = dmar::kDmarDrhdFlagIncludePciAll;
    buf[off + 6] = 0; // segment
    buf[off + 7] = 0;
    // register_base = 0xFED90000
    buf[off + 8] = 0x00;
    buf[off + 9] = 0x00;
    buf[off + 10] = 0xD9;
    buf[off + 11] = 0xFE;
    buf[off + 12] = 0x00;
    buf[off + 13] = 0x00;
    buf[off + 14] = 0x00;
    buf[off + 15] = 0x00;
    off += 16;

    // RMRR entry (24 bytes fixed; no device-scope after).
    buf[off + 0] = static_cast<u8>(dmar::kDmarTypeRmrr & 0xFFu);
    buf[off + 1] = static_cast<u8>((dmar::kDmarTypeRmrr >> 8) & 0xFFu);
    buf[off + 2] = 24;
    buf[off + 3] = 0;
    // segment = 0
    // base = 0x000A0000
    buf[off + 8] = 0x00;
    buf[off + 9] = 0x00;
    buf[off + 10] = 0x0A;
    buf[off + 11] = 0x00;
    // limit = 0x000BFFFF
    buf[off + 16] = 0xFF;
    buf[off + 17] = 0xFF;
    buf[off + 18] = 0x0B;
    buf[off + 19] = 0x00;
    off += 24;

    // Patch table length.
    const u32 table_len = off;
    buf[4] = static_cast<u8>(table_len & 0xFFu);
    buf[5] = static_cast<u8>((table_len >> 8) & 0xFFu);
    buf[6] = static_cast<u8>((table_len >> 16) & 0xFFu);
    buf[7] = static_cast<u8>((table_len >> 24) & 0xFFu);

    // Save live state, run parse, restore.
    const dmar::DuetosDmar saved = g_dmar;
    const bool saved_init = g_initialized;

    dmar::DuetosDmar tmp{};
    KASSERT(dmar::duetos_dmar_parse(buf, table_len, &tmp), "drivers/iommu", "synthetic DMAR parse failed");
    KASSERT(tmp.ok == 1, "drivers/iommu", "ok flag not set");
    KASSERT(tmp.host_address_width == 39, "drivers/iommu", "HAW round-trip wrong");
    KASSERT(tmp.flags == 0x01, "drivers/iommu", "header flags round-trip wrong");
    KASSERT(tmp.n_drhds == 1, "drivers/iommu", "DRHD count wrong");
    KASSERT(tmp.drhds[0].register_base == 0xFED90000ull, "drivers/iommu", "DRHD base round-trip wrong");
    KASSERT(tmp.drhds[0].flags == dmar::kDmarDrhdFlagIncludePciAll, "drivers/iommu", "DRHD flags round-trip wrong");
    KASSERT(tmp.n_rmrrs == 1, "drivers/iommu", "RMRR count wrong");
    KASSERT(tmp.rmrrs[0].base_address == 0x000A0000ull, "drivers/iommu", "RMRR base round-trip wrong");
    KASSERT(tmp.rmrrs[0].limit_address == 0x000BFFFFull, "drivers/iommu", "RMRR limit round-trip wrong");

    const DmarRmrrRange rr = BuildRmrrUnityRange(tmp.rmrrs[0], 40u);
    KASSERT(rr.valid && rr.phys_start == 0x000A0000ULL && rr.phys_end == 0x000C0000ULL && !rr.above_512gib,
            "drivers/iommu", "BuildRmrrUnityRange mismatch");

    // Bad signature must reject.
    u8 bad[64] = {};
    bad[0] = 'X';
    bad[1] = 'M';
    bad[2] = 'A';
    bad[3] = 'R';
    KASSERT(!dmar::duetos_dmar_parse(bad, sizeof(bad), &tmp), "drivers/iommu", "bad signature accepted");

    // Restore live state.
    g_dmar = saved;
    g_initialized = saved_init;

    arch::SerialWrite("[dmar-selftest] PASS\n");
#endif
}

#if defined(DUETOS_HOST_TEST)
void DmarResetForHostTest()
{
    g_dmar = dmar::DuetosDmar{};
    g_initialized = false;
}

bool DmarAddRmrrForHostTest(u16 segment, u64 base_address, u64 limit_address, u8 haw)
{
    if (g_dmar.n_rmrrs >= dmar::kDmarMaxRmrrs)
        return false;
    g_initialized = true;
    g_dmar.ok = 1u;
    g_dmar.host_address_width = haw;
    dmar::DuetosDmarRmrr& e = g_dmar.rmrrs[g_dmar.n_rmrrs++];
    e = dmar::DuetosDmarRmrr{};
    e.segment = segment;
    e.base_address = base_address;
    e.limit_address = limit_address;
    return true;
}
#endif

} // namespace duetos::drivers::iommu
