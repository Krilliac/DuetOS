#pragma once

#include "drivers/net/net.h"
#include "drivers/net/rtl8125_contract.h"

namespace duetos::drivers::net
{

struct Rtl8125Status
{
    bool online;
    bool link_up;
    bool full_duplex;
    u8 mmio_bar;
    u16 device_id;
    u16 xid;
    u32 speed_mbps;
    u64 irq_count;
    rtl8125::contract::ChipRevision chip_revision;
    rtl8125::contract::InterruptMode irq_mode;
};

bool Rtl8125BringUp(NicInfo& nic, u32 iface_index);
bool Rtl8125QuiesceAll();
void Rtl8125HealthPoll();
bool Rtl8125StatusSnapshot(Rtl8125Status* out);

} // namespace duetos::drivers::net
