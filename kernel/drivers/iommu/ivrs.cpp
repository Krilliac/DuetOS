#include "drivers/iommu/ivrs.h"

#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#endif

namespace duetos::drivers::iommu
{

namespace
{

constexpr usize kIvrsHeaderBytes = 48u;
constexpr usize kIvrsBlockCommonHeaderBytes = 4u;
constexpr usize kIvrsIvhdFixedBytes = 24u;
constexpr usize kIvrsIvhdExtendedBytes = 40u;

constinit ivrs::DuetosIvrs g_ivrs{};
constinit IvrsSpecialDevice g_special_devices[kIvrsMaxSpecialDevices]{};
constinit u32 g_special_device_count = 0u;
constinit bool g_initialized = false;
constinit bool g_table_rejected = false;   // table present but unusable or refused by the parser
constinit bool g_table_unreadable = false; // table not seen, but a root entry could not be read

inline u16 ReadLe16(const u8* buf, usize off)
{
    return static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
}

inline u32 ReadLe32(const u8* buf, usize off)
{
    return static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1u]) << 8u) |
           (static_cast<u32>(buf[off + 2u]) << 16u) | (static_cast<u32>(buf[off + 3u]) << 24u);
}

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

u32 IvrsParseSpecialDevices(const u8* buf, usize len, IvrsSpecialDevice* out, u32 max_out)
{
    if (buf == nullptr || len < kIvrsHeaderBytes || out == nullptr || max_out == 0u)
        return 0u;
    if (buf[0] != 'I' || buf[1] != 'V' || buf[2] != 'R' || buf[3] != 'S')
        return 0u;

    const u32 table_len = ReadLe32(buf, 4u);
    if (table_len < kIvrsHeaderBytes || static_cast<usize>(table_len) > len)
        return 0u;

    const usize walk_end = static_cast<usize>(table_len);
    usize off = kIvrsHeaderBytes;
    u32 found = 0u;
    u32 block_cap = 256u;

    while (off + kIvrsBlockCommonHeaderBytes <= walk_end && block_cap > 0u)
    {
        --block_cap;
        const u8 block_type = buf[off];
        const usize block_len = static_cast<usize>(ReadLe16(buf, off + 2u));
        if (block_len < kIvrsBlockCommonHeaderBytes || off + block_len > walk_end)
            break;

        const bool is_ivhd_fixed = (block_type == ivrs::kIvrsTypeIvhdFixed);
        const bool is_ivhd_ext = (block_type == ivrs::kIvrsTypeIvhdExtended || block_type == ivrs::kIvrsTypeIvhdFull);
        if (is_ivhd_fixed || is_ivhd_ext)
        {
            const usize fixed_hdr = is_ivhd_fixed ? kIvrsIvhdFixedBytes : kIvrsIvhdExtendedBytes;
            if (block_len > fixed_hdr)
            {
                const u16 iommu_devid = ReadLe16(buf, off + 4u);
                const u16 pci_segment = ReadLe16(buf, off + 16u);
                const usize block_end = off + block_len;
                usize cur = off + fixed_hdr;
                u32 dev_cap = 512u;

                while (cur < block_end && dev_cap > 0u)
                {
                    --dev_cap;
                    const u8 entry_type = buf[cur];
                    usize entry_len = 0u;
                    if (entry_type < 0x40u)
                    {
                        entry_len = 4u;
                    }
                    else if (entry_type < 0x80u)
                    {
                        entry_len = 8u;
                    }
                    else if (entry_type < 0xC0u)
                    {
                        entry_len = 16u;
                    }
                    else if (entry_type == kIvhdDevEntryAcpiHid)
                    {
                        if (cur + 22u > block_end)
                            break;
                        const usize uid_len = static_cast<usize>(buf[cur + 21u]);
                        entry_len = 22u + uid_len;
                    }
                    else
                    {
                        // Unknown variable-length entry format; stop scanning this IVHD block safely.
                        break;
                    }

                    if (entry_len == 0u || cur + entry_len > block_end)
                        break;

                    if (entry_type == kIvhdDevEntrySpecialDevice && entry_len == 8u)
                    {
                        const u8 dte_setting = buf[cur + 3u];
                        const u8 handle = buf[cur + 4u];
                        const u16 source_devid = ReadLe16(buf, cur + 5u);
                        const u8 raw_variety = buf[cur + 7u];

                        IvrsSpecialDeviceVariety variety = IvrsSpecialDeviceVariety::Unknown;
                        if (raw_variety == static_cast<u8>(IvrsSpecialDeviceVariety::IoApic))
                            variety = IvrsSpecialDeviceVariety::IoApic;
                        else if (raw_variety == static_cast<u8>(IvrsSpecialDeviceVariety::Hpet))
                            variety = IvrsSpecialDeviceVariety::Hpet;

                        if (found < max_out)
                        {
                            IvrsSpecialDevice rec{};
                            rec.pci_segment = pci_segment;
                            rec.iommu_device_id = iommu_devid;
                            rec.source_device_id = source_devid;
                            rec.handle = handle;
                            rec.dte_setting = dte_setting;
                            rec.variety = variety;
                            out[found++] = rec;
                        }
                    }

                    cur += entry_len;
                }
            }
        }

        off += block_len;
    }

    return found;
}

bool IvrsMatchSpecialDevice(const IvrsSpecialDevice* devices, u32 count, IvrsSpecialDeviceVariety variety, u8 handle,
                            u16* out_source_devid, u16* out_segment)
{
    if (devices == nullptr || count == 0u || variety == IvrsSpecialDeviceVariety::Unknown)
        return false;
    for (u32 i = 0u; i < count; ++i)
    {
        if (devices[i].variety == variety && devices[i].handle == handle)
        {
            if (out_source_devid != nullptr)
                *out_source_devid = devices[i].source_device_id;
            if (out_segment != nullptr)
                *out_segment = devices[i].pci_segment;
            return true;
        }
    }
    return false;
}

void IvrsInit()
{
#if !defined(DUETOS_HOST_TEST)
    if (g_initialized)
        return;
    g_initialized = true;

    u64 phys = 0;
    u32 len = 0;
    switch (acpi::AcpiLookupTable("IVRS", &phys, &len))
    {
    case acpi::AcpiTableLookup::Found:
        break;
    case acpi::AcpiTableLookup::Unusable:
        g_table_rejected = true;
        arch::SerialWrite("[ivrs] present=no (table listed but unusable)\n");
        return;
    case acpi::AcpiTableLookup::Unreadable:
        g_table_unreadable = true;
        arch::SerialWrite("[ivrs] present=no (not seen; an ACPI root entry is unreadable)\n");
        return;
    case acpi::AcpiTableLookup::Absent:
        arch::SerialWrite("[ivrs] present=no (table absent)\n");
        return;
    }

    const void* mapped = acpi::AcpiMapTable(phys, len);
    if (mapped == nullptr || len == 0u)
    {
        g_table_rejected = true;
        arch::SerialWrite("[ivrs] present=no (mapping failed)\n");
        return;
    }

    const auto* raw_bytes = reinterpret_cast<const u8*>(mapped);
    if (!ivrs::duetos_ivrs_parse(raw_bytes, len, &g_ivrs))
    {
        g_table_rejected = true;
        arch::SerialWrite("[ivrs] present=no (parse rejected the table)\n");
        ivrs::duetos_ivrs_zero(&g_ivrs);
        g_special_device_count = 0u;
        return;
    }

    g_special_device_count = IvrsParseSpecialDevices(raw_bytes, len, g_special_devices, kIvrsMaxSpecialDevices);

    arch::SerialWrite("[ivrs] present=yes iv_info=");
    SerialWriteHex64(g_ivrs.iv_info);
    arch::SerialWrite(" ivhds=");
    SerialWriteDec(g_ivrs.n_ivhds);
    arch::SerialWrite(" ivmds=");
    SerialWriteDec(g_ivrs.n_ivmds);
    arch::SerialWrite(" special_devs=");
    SerialWriteDec(g_special_device_count);
    arch::SerialWrite("\n");

    for (u32 i = 0u; i < g_ivrs.n_ivhds; ++i)
    {
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[ivrs] ivhd[");
            SerialWriteDec(i);
            arch::SerialWrite("] type=");
            SerialWriteHex64(g_ivrs.ivhds[i].block_type);
            arch::SerialWrite(" base=");
            SerialWriteHex64(g_ivrs.ivhds[i].iommu_base_address);
            arch::SerialWrite(" segment=");
            SerialWriteDec(g_ivrs.ivhds[i].pci_segment);
            arch::SerialWrite(" devid=");
            SerialWriteHex64(g_ivrs.ivhds[i].device_id);
            if (g_ivrs.ivhds[i].efr_register_image != 0ULL)
            {
                arch::SerialWrite(" efr=");
                SerialWriteHex64(g_ivrs.ivhds[i].efr_register_image);
            }
            arch::SerialWrite("\n");
        }
    }
#endif
}

bool IvrsTableRejected()
{
    return g_table_rejected;
}

bool IvrsTableUnreadable()
{
    return g_table_unreadable;
}

bool IvrsPresent()
{
    return g_initialized && g_ivrs.ok != 0u;
}

u32 IvrsInfo()
{
    return IvrsPresent() ? g_ivrs.iv_info : 0u;
}

u32 IvrsIvhdCount()
{
    return IvrsPresent() ? g_ivrs.n_ivhds : 0u;
}

const ivrs::DuetosIvrsIvhd* IvrsIvhd(u32 index)
{
    if (!IvrsPresent() || index >= g_ivrs.n_ivhds)
        return nullptr;
    return &g_ivrs.ivhds[index];
}

u32 IvrsIvmdCount()
{
    return IvrsPresent() ? g_ivrs.n_ivmds : 0u;
}

const ivrs::DuetosIvrsIvmd* IvrsIvmd(u32 index)
{
    if (!IvrsPresent() || index >= g_ivrs.n_ivmds)
        return nullptr;
    return &g_ivrs.ivmds[index];
}

u32 IvrsSpecialDeviceCount()
{
    return IvrsPresent() ? g_special_device_count : 0u;
}

const IvrsSpecialDevice* IvrsSpecialDeviceAt(u32 index)
{
    if (!IvrsPresent() || index >= g_special_device_count)
        return nullptr;
    return &g_special_devices[index];
}

bool IvrsFindIoApicDeviceId(u8 ioapic_id, u16* out_source_devid, u16* out_segment)
{
    if (!IvrsPresent())
        return false;
    return IvrsMatchSpecialDevice(g_special_devices, g_special_device_count, IvrsSpecialDeviceVariety::IoApic,
                                  ioapic_id, out_source_devid, out_segment);
}

bool IvrsFindHpetDeviceId(u8 hpet_id, u16* out_source_devid, u16* out_segment)
{
    if (!IvrsPresent())
        return false;
    return IvrsMatchSpecialDevice(g_special_devices, g_special_device_count, IvrsSpecialDeviceVariety::Hpet, hpet_id,
                                  out_source_devid, out_segment);
}

void IvrsSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    // Synthesise an IVRS in stack memory: 48-byte header
    // (36-byte SDT + 12-byte IVRS-specific) + 1 fixed IVHD
    // (type 0x10) + 1 extended IVHD (type 0x11) w/ IOAPIC+HPET SpecialDevices + 1 IVMD.
    constexpr u32 kBufBytes = 512;
    u8 buf[kBufBytes] = {};

    buf[0] = 'I';
    buf[1] = 'V';
    buf[2] = 'R';
    buf[3] = 'S';
    buf[8] = 1; // revision
    buf[9] = 0; // checksum (parser doesn't validate)
    // IVinfo at offset 36
    buf[36] = 0x02;
    buf[37] = 0x00;
    buf[38] = 0x01;
    buf[39] = 0x00;

    u32 off = 48;

    // IVHD fixed (type 0x10, 24 bytes).
    buf[off + 0] = ivrs::kIvrsTypeIvhdFixed;
    buf[off + 1] = 0x55; // flags
    buf[off + 2] = 24;   // length lo
    buf[off + 3] = 0;
    // iommu_base = 0xFEB80000
    buf[off + 8] = 0x00;
    buf[off + 9] = 0x00;
    buf[off + 10] = 0xB8;
    buf[off + 11] = 0xFE;
    buf[off + 12] = 0x00;
    buf[off + 13] = 0x00;
    buf[off + 14] = 0x00;
    buf[off + 15] = 0x00;
    off += 24;

    // IVHD extended (type 0x11, 40 bytes fixed + 16 bytes for two 0x48 SpecialDevice entries = 56 bytes)
    // with EFR=0x0123456789ABCDEF.
    buf[off + 0] = ivrs::kIvrsTypeIvhdExtended;
    buf[off + 1] = 0xAA;
    buf[off + 2] = 56;
    buf[off + 3] = 0;
    buf[off + 8] = 0x00;
    buf[off + 9] = 0x10;
    buf[off + 10] = 0xB8;
    buf[off + 11] = 0xFE;
    // EFR at +24
    buf[off + 24] = 0xEF;
    buf[off + 25] = 0xCD;
    buf[off + 26] = 0xAB;
    buf[off + 27] = 0x89;
    buf[off + 28] = 0x67;
    buf[off + 29] = 0x45;
    buf[off + 30] = 0x23;
    buf[off + 31] = 0x01;
    // SpecialDevice #0 at +40: IOAPIC handle=2, source_devid=0x00A0
    buf[off + 40] = kIvhdDevEntrySpecialDevice;
    buf[off + 43] = 0x01;
    buf[off + 44] = 0x02;
    buf[off + 45] = 0xA0;
    buf[off + 46] = 0x00;
    buf[off + 47] = static_cast<u8>(IvrsSpecialDeviceVariety::IoApic);
    // SpecialDevice #1 at +48: HPET handle=0, source_devid=0x00A1
    buf[off + 48] = kIvhdDevEntrySpecialDevice;
    buf[off + 51] = 0x00;
    buf[off + 52] = 0x00;
    buf[off + 53] = 0xA1;
    buf[off + 54] = 0x00;
    buf[off + 55] = static_cast<u8>(IvrsSpecialDeviceVariety::Hpet);
    off += 56;

    // IVMD (type 0x20, 32 bytes). Region 0xC0000..0xD0000.
    buf[off + 0] = ivrs::kIvrsTypeIvmdAll;
    buf[off + 2] = 32;
    buf[off + 3] = 0;
    // start_address at +16, memory_length at +24
    buf[off + 16] = 0x00;
    buf[off + 17] = 0x00;
    buf[off + 18] = 0x0C;
    buf[off + 19] = 0x00;
    buf[off + 24] = 0x00;
    buf[off + 25] = 0x00;
    buf[off + 26] = 0x01;
    buf[off + 27] = 0x00;
    off += 32;

    const u32 table_len = off;
    buf[4] = static_cast<u8>(table_len & 0xFFu);
    buf[5] = static_cast<u8>((table_len >> 8) & 0xFFu);
    buf[6] = static_cast<u8>((table_len >> 16) & 0xFFu);
    buf[7] = static_cast<u8>((table_len >> 24) & 0xFFu);

    static ivrs::DuetosIvrs saved; // static: keep off the kernel stack
    saved = g_ivrs;
    const bool saved_init = g_initialized;

    static ivrs::DuetosIvrs tmp; // fully overwritten by the parser
    KASSERT(ivrs::duetos_ivrs_parse(buf, table_len, &tmp), "drivers/iommu/ivrs", "synthetic IVRS parse failed");
    KASSERT(tmp.ok == 1, "drivers/iommu/ivrs", "ok flag not set");
    KASSERT(tmp.iv_info == 0x00010002, "drivers/iommu/ivrs", "IVinfo decode wrong");
    KASSERT(tmp.n_ivhds == 2, "drivers/iommu/ivrs", "IVHD count wrong");
    KASSERT(tmp.ivhds[0].block_type == ivrs::kIvrsTypeIvhdFixed, "drivers/iommu/ivrs", "IVHD[0] type wrong");
    KASSERT(tmp.ivhds[0].flags == 0x55, "drivers/iommu/ivrs", "IVHD[0] flags round-trip wrong");
    KASSERT(tmp.ivhds[0].iommu_base_address == 0xFEB80000ull, "drivers/iommu/ivrs", "IVHD[0] base round-trip wrong");
    KASSERT(tmp.ivhds[0].efr_register_image == 0, "drivers/iommu/ivrs", "IVHD[0] (type 0x10) should not have EFR");
    KASSERT(tmp.ivhds[1].block_type == ivrs::kIvrsTypeIvhdExtended, "drivers/iommu/ivrs", "IVHD[1] type wrong");
    KASSERT(tmp.ivhds[1].iommu_base_address == 0xFEB81000ull, "drivers/iommu/ivrs", "IVHD[1] base round-trip wrong");
    KASSERT(tmp.ivhds[1].efr_register_image == 0x0123456789ABCDEFull, "drivers/iommu/ivrs",
            "IVHD[1] EFR round-trip wrong");
    KASSERT(tmp.n_ivmds == 1, "drivers/iommu/ivrs", "IVMD count wrong");
    KASSERT(tmp.ivmds[0].start_address == 0x000C0000ull, "drivers/iommu/ivrs", "IVMD start round-trip wrong");
    KASSERT(tmp.ivmds[0].memory_length == 0x10000ull, "drivers/iommu/ivrs", "IVMD length round-trip wrong");

    IvrsSpecialDevice sdevs[4]{};
    const u32 n_sdev = IvrsParseSpecialDevices(buf, table_len, sdevs, 4u);
    KASSERT(n_sdev == 2u, "drivers/iommu/ivrs", "IVHD SpecialDevice count wrong");
    u16 ioapic_devid = 0u;
    u16 hpet_devid = 0u;
    KASSERT(IvrsMatchSpecialDevice(sdevs, n_sdev, IvrsSpecialDeviceVariety::IoApic, 2u, &ioapic_devid) &&
                ioapic_devid == 0x00A0u,
            "drivers/iommu/ivrs", "IVHD IOAPIC SpecialDevice decode wrong");
    KASSERT(IvrsMatchSpecialDevice(sdevs, n_sdev, IvrsSpecialDeviceVariety::Hpet, 0u, &hpet_devid) &&
                hpet_devid == 0x00A1u,
            "drivers/iommu/ivrs", "IVHD HPET SpecialDevice decode wrong");

    // Bad signature.
    u8 bad[64] = {};
    bad[0] = 'X';
    bad[1] = 'V';
    bad[2] = 'R';
    bad[3] = 'S';
    KASSERT(!ivrs::duetos_ivrs_parse(bad, sizeof(bad), &tmp), "drivers/iommu/ivrs", "bad signature accepted");

    g_ivrs = saved;
    g_initialized = saved_init;

    arch::SerialWrite("[ivrs-selftest] PASS\n");
#endif
}

#if defined(DUETOS_HOST_TEST)
void IvrsResetForHostTest()
{
    g_ivrs = ivrs::DuetosIvrs{};
    for (u32 i = 0u; i < kIvrsMaxSpecialDevices; ++i)
        g_special_devices[i] = IvrsSpecialDevice{};
    g_special_device_count = 0u;
    g_initialized = false;
    g_table_rejected = false;
    g_table_unreadable = false;
}
#endif

} // namespace duetos::drivers::iommu
