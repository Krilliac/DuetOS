#pragma once

#include "util/types.h"

/*
 * DuetOS — virtio-console multiport control contract (virtio 1.0 §5.3).
 *
 * Pure, freestanding, host-testable wire definitions and bounded port-table
 * state machine shared by `virtio_console.cpp` and hosted unit tests.
 */

namespace duetos::drivers::virtio::virtio_console_contract
{

inline constexpr u64 kFeatureSize = 1ULL << 0;
inline constexpr u64 kFeatureMultiport = 1ULL << 1;
inline constexpr u64 kFeatureEmergWrite = 1ULL << 2;

inline constexpr u32 kMaxPorts = 8u;
inline constexpr u32 kMaxPortNameLen = 32u;

// Control queue indices when VIRTIO_CONSOLE_F_MULTIPORT is negotiated (§5.3.2).
inline constexpr u16 kQueuePort0Rx = 0u;
inline constexpr u16 kQueuePort0Tx = 1u;
inline constexpr u16 kQueueCtrlRx = 2u;
inline constexpr u16 kQueueCtrlTx = 3u;

// Control message event codes (virtio 1.0 §5.3.6.2).
inline constexpr u16 kCtrlDeviceReady = 0u;
inline constexpr u16 kCtrlPortAdd = 1u;
inline constexpr u16 kCtrlPortRemove = 2u;
inline constexpr u16 kCtrlPortReady = 3u;
inline constexpr u16 kCtrlConsolePort = 4u;
inline constexpr u16 kCtrlResize = 5u;
inline constexpr u16 kCtrlPortOpen = 6u;
inline constexpr u16 kCtrlPortName = 7u;

struct ControlMessage
{
    u32 id;
    u16 event;
    u16 value;
};
static_assert(sizeof(ControlMessage) == 8u, "virtio_console_control must be 8 bytes");

struct PortInfo
{
    bool present;
    bool ready;
    bool is_console;
    bool host_open;
    bool guest_open;
    u8 _pad[3];
    u16 rx_queue_idx;
    u16 tx_queue_idx;
    char name[kMaxPortNameLen];
};

struct PortTable
{
    bool multiport_enabled;
    u8 _pad[3];
    u32 max_nr_ports;
    u32 active_count;
    PortInfo ports[kMaxPorts];
};

struct ControlReply
{
    bool send_port_ready;
    bool send_port_open;
    bool setup_port_queues;
    bool teardown_port_queues;
    u32 port_id;
    u16 port_ready_value;
    u16 port_open_value;
};

constexpr u16 PortRxQueueIndex(u32 port_id)
{
    return (port_id == 0u) ? kQueuePort0Rx : static_cast<u16>(2u * (port_id + 1u));
}

constexpr u16 PortTxQueueIndex(u32 port_id)
{
    return (port_id == 0u) ? kQueuePort0Tx : static_cast<u16>(2u * (port_id + 1u) + 1u);
}

constexpr bool PortQueuesFit(u32 port_id, u16 num_queues)
{
    if (port_id >= kMaxPorts)
        return false;
    return static_cast<u32>(PortTxQueueIndex(port_id)) < static_cast<u32>(num_queues);
}

constexpr ControlMessage MakeDeviceReady(bool ok)
{
    return ControlMessage{0u, kCtrlDeviceReady, ok ? static_cast<u16>(1u) : static_cast<u16>(0u)};
}

constexpr ControlMessage MakePortReady(u32 port_id, bool ok)
{
    return ControlMessage{port_id, kCtrlPortReady, ok ? static_cast<u16>(1u) : static_cast<u16>(0u)};
}

constexpr ControlMessage MakePortOpen(u32 port_id, bool open)
{
    return ControlMessage{port_id, kCtrlPortOpen, open ? static_cast<u16>(1u) : static_cast<u16>(0u)};
}

constexpr void InitPortTable(PortTable* table, bool multiport, u32 device_max_ports)
{
    if (table == nullptr)
        return;
    *table = {};
    table->multiport_enabled = multiport;
    if (multiport)
    {
        const u32 capped = (device_max_ports == 0u || device_max_ports > kMaxPorts) ? kMaxPorts : device_max_ports;
        table->max_nr_ports = capped;
    }
    else
    {
        table->max_nr_ports = 1u;
        table->active_count = 1u;
        table->ports[0].present = true;
        table->ports[0].ready = true;
        table->ports[0].is_console = true;
        table->ports[0].host_open = true;
        table->ports[0].guest_open = true;
        table->ports[0].rx_queue_idx = kQueuePort0Rx;
        table->ports[0].tx_queue_idx = kQueuePort0Tx;
    }
}

/// Process one host -> guest control message (and optional trailing payload
/// bytes for `PORT_NAME`) against the bounded port table. Returns the
/// follow-up control replies and queue lifecycle actions the driver must take.
constexpr ControlReply HandleHostControl(PortTable* table, const ControlMessage& msg, const u8* payload,
                                         u32 payload_len, u16 num_queues)
{
    ControlReply reply{};
    if (table == nullptr || !table->multiport_enabled)
        return reply;

    const u32 id = msg.id;
    reply.port_id = id;

    switch (msg.event)
    {
    case kCtrlPortAdd:
    {
        if (id >= table->max_nr_ports || id >= kMaxPorts || !PortQueuesFit(id, num_queues))
        {
            reply.send_port_ready = true;
            reply.port_ready_value = 0u;
            return reply;
        }
        PortInfo& slot = table->ports[id];
        if (!slot.present)
        {
            slot = {};
            slot.present = true;
            slot.rx_queue_idx = PortRxQueueIndex(id);
            slot.tx_queue_idx = PortTxQueueIndex(id);
            ++table->active_count;
            reply.setup_port_queues = true;
        }
        slot.ready = true;
        slot.guest_open = true;
        reply.send_port_ready = true;
        reply.port_ready_value = 1u;
        reply.send_port_open = true;
        reply.port_open_value = 1u;
        return reply;
    }
    case kCtrlPortRemove:
    {
        if (id >= table->max_nr_ports || id >= kMaxPorts)
            return reply;
        PortInfo& slot = table->ports[id];
        if (slot.present)
        {
            slot = {};
            if (table->active_count > 0u)
                --table->active_count;
            reply.teardown_port_queues = true;
        }
        return reply;
    }
    case kCtrlConsolePort:
    {
        if (id >= table->max_nr_ports || id >= kMaxPorts || !table->ports[id].present)
            return reply;
        table->ports[id].is_console = (msg.value != 0u);
        if (msg.value != 0u && !table->ports[id].guest_open)
        {
            table->ports[id].guest_open = true;
            reply.send_port_open = true;
            reply.port_open_value = 1u;
        }
        return reply;
    }
    case kCtrlPortOpen:
    {
        if (id >= table->max_nr_ports || id >= kMaxPorts || !table->ports[id].present)
            return reply;
        table->ports[id].host_open = (msg.value != 0u);
        return reply;
    }
    case kCtrlPortName:
    {
        if (id >= table->max_nr_ports || id >= kMaxPorts || !table->ports[id].present)
            return reply;
        PortInfo& slot = table->ports[id];
        u32 w = 0u;
        if (payload != nullptr)
        {
            for (u32 i = 0u; i < payload_len && w + 1u < kMaxPortNameLen; ++i)
            {
                const u8 ch = payload[i];
                if (ch == 0u)
                    break;
                if (ch >= 0x20u && ch <= 0x7Eu)
                    slot.name[w++] = static_cast<char>(ch);
            }
        }
        slot.name[w] = '\0';
        return reply;
    }
    case kCtrlResize:
    default:
        return reply;
    }
}

constexpr bool CanRoutePortIo(const PortTable& table, u32 port_id)
{
    if (port_id >= kMaxPorts || port_id >= table.max_nr_ports)
        return false;
    const PortInfo& slot = table.ports[port_id];
    return slot.present && slot.ready;
}

/// Clamp a device-reported control-RX `used_len` to the slot buffer stride
/// before computing trailing payload length, preventing an untrusted or
/// malformed device from causing `HandleHostControl` to read past the slot.
constexpr u32 ClampCtrlRxPayloadLen(u32 used_len, u32 slot_stride)
{
    const u32 clamped = (used_len > slot_stride) ? slot_stride : used_len;
    return (clamped > static_cast<u32>(sizeof(ControlMessage))) ? (clamped - static_cast<u32>(sizeof(ControlMessage)))
                                                                : 0u;
}

/// Pure lifecycle state shared by VirtIO single-slot drivers to keep I/O
/// admission (`up`) distinct from hardware/resource ownership (`attached`)
/// so surprise removal (`MarkGone`) never makes `Detach`/`Quiesce` a no-op.
struct DetachLifecycleState
{
    bool attached;
    bool up;
    u8 _pad[2];
    u32 bdf_key;
};

constexpr void LifecycleAttach(DetachLifecycleState* st, u32 bdf_key)
{
    if (st == nullptr)
        return;
    st->attached = true;
    st->up = true;
    st->bdf_key = bdf_key;
}

constexpr void LifecycleMarkGone(DetachLifecycleState* st)
{
    if (st == nullptr)
        return;
    st->up = false;
}

/// Returns true iff teardown should proceed (slot owns hardware matching `bdf_key`),
/// atomically transitioning both `up` and `attached` to false.
constexpr bool LifecycleBeginDetach(DetachLifecycleState* st, u32 bdf_key)
{
    if (st == nullptr || !st->attached || st->bdf_key != bdf_key)
        return false;
    st->up = false;
    st->attached = false;
    return true;
}

} // namespace duetos::drivers::virtio::virtio_console_contract
