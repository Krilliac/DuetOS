#pragma once

#include "util/types.h"

/*
 * DuetOS -- HCI transport seam between a controller transport (btusb,
 * btuart) and the Bluetooth host stack (bt_host). Exactly one transport is
 * attached to the host at a time (BtHostAttach / BtHostDetach).
 *
 * send_cmd: an HCI command packet without transport framing (opcode LE16,
 * parameter length, parameters). send_acl: an ACL packet including its
 * 4-byte HCI ACL header. Received events are delivered as
 * [event code, parameter length, parameters]; received ACL data is delivered
 * as a reassembled L2CAP B-frame (net/bluetooth/acl_ingress.h: 12-bit
 * connection handle, L2CAP header + SDU payload).
 * Every callback runs in task context, never from an IRQ.
 */

namespace duetos::net::bluetooth
{

using BtHostEventSink = void (*)(void* ctx, const u8* evt, u32 len);
using BtHostAclSink = void (*)(void* ctx, u16 acl_handle, const u8* pdu, u32 len);

struct BtHciTransport
{
    const char* name;
    void* ctx;
    bool (*send_cmd)(void* ctx, const u8* cmd, u32 len);
    bool (*send_acl)(void* ctx, const u8* acl_pkt, u32 len);
    /// Route the controller's received events / reassembled L2CAP B-frames to
    /// the host. Called once by BtHostAttach before the first command is
    /// queued, and with (nullptr, nullptr) by BtHostDetach.
    void (*set_rx_sinks)(void* ctx, BtHostEventSink on_event, BtHostAclSink on_acl);
};

} // namespace duetos::net::bluetooth
