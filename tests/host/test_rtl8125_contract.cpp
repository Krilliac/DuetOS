#include "host_test_helper.h"

#include "drivers/net/rtl8125_contract.h"

using duetos::u16;
using duetos::u32;
using namespace duetos::drivers::net::rtl8125::contract;

int main()
{
    EXPECT_TRUE(IsExactHardware(0x10EC, 0x8125, 0x10EC, 0x0123, 0x05));
    EXPECT_FALSE(IsExactHardware(0x10EC, 0x8125, 0x10EC, 0x0123, 0x04));
    EXPECT_FALSE(IsExactHardware(0x10EC, 0x8125, 0x10EC, 0x9999, 0x05));

    EXPECT_EQ(PciPreflightCommand(0x0007), 0x0003);
    EXPECT_EQ(PciPreflightCommand(0x0000), 0x0002);
    EXPECT_TRUE(PciPreflightReadbackValid(0x0002));
    EXPECT_TRUE(PciPreflightReadbackValid(0x0003));
    EXPECT_FALSE(PciPreflightReadbackValid(0x0006));
    EXPECT_FALSE(PciPreflightReadbackValid(0x0000));
    EXPECT_EQ(PciSafeRestoreCommand(0x0007), 0x0003);
    EXPECT_TRUE(PciSafeRestoreReadbackValid(0x0007, 0x0003));
    EXPECT_FALSE(PciSafeRestoreReadbackValid(0x0007, 0x0007));

    {
        u16 writes[2]{};
        u16 reads[]{0x0002};
        u32 write_count = 0;
        u32 read_count = 0;
        const auto result = RunPciPreflight(
            0x0007, [&](u16 value) { writes[write_count++] = value; }, [&]() { return reads[read_count++]; });
        EXPECT_EQ(result, PciPreflightResult::ReadyForMmio);
        EXPECT_EQ(write_count, 1u);
        EXPECT_EQ(read_count, 1u);
        EXPECT_EQ(writes[0], 0x0003);
    }

    {
        u16 writes[2]{};
        u16 reads[]{0x0006, 0x0003};
        u32 write_count = 0;
        u32 read_count = 0;
        const auto result = RunPciPreflight(
            0x0007, [&](u16 value) { writes[write_count++] = value; }, [&]() { return reads[read_count++]; });
        EXPECT_EQ(result, PciPreflightResult::RestoredSafe);
        EXPECT_EQ(write_count, 2u);
        EXPECT_EQ(read_count, 2u);
        EXPECT_EQ(writes[0], 0x0003);
        EXPECT_EQ(writes[1], 0x0003);
    }

    {
        u16 writes[2]{};
        u16 reads[]{0x0006, 0x0007};
        u32 write_count = 0;
        u32 read_count = 0;
        const auto result = RunPciPreflight(
            0x0007, [&](u16 value) { writes[write_count++] = value; }, [&]() { return reads[read_count++]; });
        EXPECT_EQ(result, PciPreflightResult::QuarantinePciOnly);
        EXPECT_EQ(write_count, 2u);
        EXPECT_EQ(read_count, 2u);
        EXPECT_EQ(writes[1], 0x0003);
    }

    {
        u16 write = 0;
        EXPECT_TRUE(RunPciSafeRestore(0x0007, [&](u16 value) { write = value; }, []() { return u16{0x0003}; }));
        EXPECT_EQ(write, 0x0003);
        EXPECT_FALSE(RunPciSafeRestore(0x0007, [&](u16 value) { write = value; }, []() { return u16{0x0007}; }));
    }

    EXPECT_EQ(EncodeTx(0x12345000, 1500, true, true, false), 0x30000000u | 1500u);
    EXPECT_EQ(EncodeTx(0x12345003, 1500, true, true, false), 0u);
    EXPECT_TRUE(RingBaseValid(0x12345000, 4096));
    EXPECT_FALSE(RingBaseValid(0x12345010, 4096));
    EXPECT_EQ(EncodeRx(0x12345000, 16383, true), 0xC0003FFFu);
    EXPECT_FALSE(EncodeRx(0x12345003, 16383, false) != 0);
    EXPECT_TRUE(DescriptorAddressValid(0x12345000, 0x100000));
    EXPECT_FALSE(DescriptorAddressValid(0x12345003, 0x100000));

    EXPECT_EQ(ValidateRx(0, 0, 0x1000), RxDisposition::Drop);
    EXPECT_EQ(ValidateRx(kDescOwn, 64, 0x1000), RxDisposition::NotReady);
    EXPECT_EQ(ValidateRx(kDescFirst | kDescLast, 64, 0x1000), RxDisposition::Deliver);
    EXPECT_EQ(ValidateRx(kDescFirst | kDescLast | kRxCrcError, 64, 0x1000), RxDisposition::Drop);
    EXPECT_EQ(ValidateRx(kDescFirst | kDescLast, 0, 0x1000), RxDisposition::Drop);
    EXPECT_EQ(ValidateRx(kDescFirst | kDescLast, 16000, 0x1000), RxDisposition::Drop);
    EXPECT_EQ(RxPayloadLength(64), 60);
    EXPECT_EQ(RxPayloadLength(60), 0);

    TxCursor tx{};
    EXPECT_TRUE(TxPublish(tx));
    EXPECT_EQ(tx.in_flight, 1u);
    EXPECT_TRUE(TxReclaim(tx, true));
    EXPECT_EQ(tx.in_flight, 0u);
    EXPECT_FALSE(TxReclaim(tx, true));

    EXPECT_TRUE(TxPublish(tx));
    EXPECT_TRUE(TxReclaimAfterCpuSync(tx, true, true));
    EXPECT_TRUE(TxPublish(tx));
    EXPECT_FALSE(TxReclaimAfterCpuSync(tx, false, true));

    EXPECT_EQ(PrepareTxLength(42), 60);
    EXPECT_EQ(PrepareTxLength(1514), 1514);
    EXPECT_EQ(PrepareTxLength(1518), 1518);
    EXPECT_EQ(PrepareTxLength(1519), 0);

    EXPECT_EQ(kTxDoorbellQueue0, 0x0001);
    EXPECT_EQ(RxConfigFor(ChipRevision::Rtl8125A), (8u << 27) | (7u << 8) | 0x0Eu);
    EXPECT_EQ(RxConfigFor(ChipRevision::Rtl8125B), (8u << 27) | (7u << 8) | (1u << 11) | 0x0Eu);
    EXPECT_EQ(RxConfigFor(ChipRevision::Rtl8126A), (8u << 27) | (7u << 8) | (1u << 11) | 0x0Eu);
    EXPECT_EQ(RxConfigFor(ChipRevision::Unknown), (8u << 27) | (7u << 8) | 0x0Eu);
    EXPECT_FALSE(MmioWordGone(RxConfigFor(ChipRevision::Rtl8125B)));

    TeardownState retained{};
    EXPECT_TRUE(TeardownStep(retained, TeardownAction::CloseOperations));
    EXPECT_FALSE(TeardownStep(retained, TeardownAction::DisableBusMaster));
    EXPECT_EQ(retained.completed, 1u);
    EXPECT_TRUE(TeardownProof(true, true, true, true, true));
    EXPECT_FALSE(TeardownProof(true, true, true, true, false));

    TeardownState teardown{};
    EXPECT_TRUE(TeardownStep(teardown, TeardownAction::CloseOperations));
    EXPECT_TRUE(TeardownStep(teardown, TeardownAction::JoinWorker));
    EXPECT_TRUE(TeardownStep(teardown, TeardownAction::DisableDatapath));
    EXPECT_TRUE(TeardownStep(teardown, TeardownAction::DisableBusMaster));
    EXPECT_TRUE(TeardownStep(teardown, TeardownAction::FreeDma));
    EXPECT_FALSE(TeardownStep(teardown, TeardownAction::FreeDma));
    return duetos_host_test::finish_main("rtl8125_contract");
}
