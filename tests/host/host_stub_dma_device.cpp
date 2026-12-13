// Link stub for host tests that compile kernel/drivers/storage/block.cpp
// without kernel/mm/dma.cpp. No device is ever IOMMU-isolated here, so the
// block layer never takes the per-device bounce path (DP-20); the allocation
// half refuses and the free half is a no-op.
#include "mm/dma.h"

namespace duetos::mm
{
bool DmaDeviceIsolated(const DmaDevice&)
{
    return false;
}
bool DmaRangeIsMapped(const DmaDevice&, PhysAddr, u64)
{
    return true;
}
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64, Zone)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
void FreeDmaCoherent(const DmaBuffer&) {}
} // namespace duetos::mm
