#include "drivers/usb/usb_printer.h"

namespace duetos::drivers::usb::printer
{

namespace
{

void ZeroBytes(void* dst, usize count)
{
    auto* bytes = static_cast<u8*>(dst);
    for (usize i = 0u; i < count; ++i)
    {
        bytes[i] = 0u;
    }
}

void CopyBytes(void* dst, const void* src, usize count)
{
    auto* out = static_cast<u8*>(dst);
    const auto* in = static_cast<const u8*>(src);
    for (usize i = 0u; i < count; ++i)
    {
        out[i] = in[i];
    }
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

bool IsAsciiSpace(u8 c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

char AsciiToUpper(u8 c)
{
    if (c >= 'a' && c <= 'z')
    {
        return static_cast<char>(c - ('a' - 'A'));
    }
    return static_cast<char>(c);
}

bool KeyEqualsIgnoreCase(const u8* key, usize key_len, const char* target)
{
    usize i = 0u;
    while (i < key_len && target[i] != '\0')
    {
        if (AsciiToUpper(key[i]) != target[i])
        {
            return false;
        }
        ++i;
    }
    return i == key_len && target[i] == '\0';
}

void CopyBoundedField(char* dst, usize dst_cap, const u8* src, usize src_len, bool* truncated)
{
    if (dst_cap == 0u)
    {
        return;
    }
    const usize max_copy = dst_cap - 1u;
    usize copy_len = src_len;
    if (copy_len > max_copy)
    {
        copy_len = max_copy;
        if (truncated != nullptr)
        {
            *truncated = true;
        }
    }
    for (usize i = 0u; i < copy_len; ++i)
    {
        dst[i] = static_cast<char>(src[i]);
    }
    dst[copy_len] = '\0';
}

} // namespace

bool ParseConfigDescriptor(const u8* buf, usize len, UsbPrinterDescriptorInfo* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || len < 9u)
    {
        return false;
    }

    const u8 cfg_len = buf[0];
    if (cfg_len < 9u || buf[1] != kDescTypeConfig)
    {
        return false;
    }
    const u16 w_total = ReadLe16(buf + 2u);
    if (static_cast<usize>(w_total) < static_cast<usize>(cfg_len) || static_cast<usize>(w_total) > len)
    {
        return false;
    }

    out->config_value = buf[5];
    bool in_printer_iface = false;
    bool best_found = false;
    UsbPrinterDescriptorInfo current{};

    usize off = static_cast<usize>(cfg_len);
    const usize total = static_cast<usize>(w_total);
    while (off < total)
    {
        if (off + 2u > total)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<usize>(b_len) > total)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8* d = buf + off;

        if (b_type == kDescTypeInterface)
        {
            if (b_len < 9u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            if (in_printer_iface && current.ep_bulk_out != 0u)
            {
                if (!best_found || (!out->IsBidirectional() && current.IsBidirectional()))
                {
                    *out = current;
                    best_found = true;
                }
            }
            const u8 cls = d[5];
            const u8 sub = d[6];
            const u8 proto = d[7];
            if (cls == kClassPrinter && sub == kSubClassPrinter &&
                (proto == kProtoUnidirectional || proto == kProtoBidirectional || proto == kProtoIeee1284_4))
            {
                ZeroBytes(&current, sizeof(current));
                current.config_value = buf[5];
                current.interface_num = d[2];
                current.alt_setting = d[3];
                current.protocol = proto;
                in_printer_iface = true;
            }
            else
            {
                in_printer_iface = false;
            }
        }
        else if (b_type == kDescTypeEndpoint)
        {
            if (b_len < 7u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            if (in_printer_iface)
            {
                const u8 ep_addr = d[2];
                const u8 ep_attr = d[3];
                const u16 ep_mps = ReadLe16(d + 4u);
                if ((ep_attr & 0x03u) == 0x02u)
                {
                    if ((ep_addr & 0x80u) != 0u)
                    {
                        if (current.ep_bulk_in == 0u)
                        {
                            current.ep_bulk_in = ep_addr;
                            current.ep_bulk_in_mps = ep_mps;
                        }
                    }
                    else
                    {
                        if (current.ep_bulk_out == 0u)
                        {
                            current.ep_bulk_out = ep_addr;
                            current.ep_bulk_out_mps = ep_mps;
                        }
                    }
                }
            }
        }

        off += static_cast<usize>(b_len);
    }

    if (in_printer_iface && current.ep_bulk_out != 0u)
    {
        if (!best_found || (!out->IsBidirectional() && current.IsBidirectional()))
        {
            *out = current;
            best_found = true;
        }
    }

    if (!best_found)
    {
        ZeroBytes(out, sizeof(*out));
        return false;
    }

    out->valid = true;
    return true;
}

bool ParseIeee1284DeviceId(const u8* buf, usize buf_len, Ieee1284DeviceId* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || buf_len < 2u)
    {
        return false;
    }

    const u16 declared_len = ReadBe16(buf);
    if (declared_len <= 2u || static_cast<usize>(declared_len) > buf_len ||
        static_cast<usize>(declared_len) > kMaxDeviceIdWireBytes)
    {
        return false;
    }

    out->declared_length = declared_len;
    const usize end = static_cast<usize>(declared_len);
    usize pos = 2u;

    while (pos < end)
    {
        if (buf[pos] == 0u)
        {
            break;
        }
        usize seg_end = pos;
        while (seg_end < end && buf[seg_end] != ';' && buf[seg_end] != 0u)
        {
            ++seg_end;
        }

        usize colon = seg_end;
        for (usize i = pos; i < seg_end; ++i)
        {
            if (buf[i] == ':')
            {
                colon = i;
                break;
            }
        }

        if (colon < seg_end)
        {
            usize key_start = pos;
            usize key_end = colon;
            while (key_start < key_end && IsAsciiSpace(buf[key_start]))
            {
                ++key_start;
            }
            while (key_end > key_start && IsAsciiSpace(buf[key_end - 1u]))
            {
                --key_end;
            }

            usize val_start = colon + 1u;
            usize val_end = seg_end;
            while (val_start < val_end && IsAsciiSpace(buf[val_start]))
            {
                ++val_start;
            }
            while (val_end > val_start && IsAsciiSpace(buf[val_end - 1u]))
            {
                --val_end;
            }

            const usize key_len = key_end - key_start;
            const usize val_len = val_end - val_start;
            if (key_len > 0u)
            {
                ++out->pair_count;
                const u8* key_ptr = buf + key_start;
                const u8* val_ptr = buf + val_start;
                if (KeyEqualsIgnoreCase(key_ptr, key_len, "MFG") ||
                    KeyEqualsIgnoreCase(key_ptr, key_len, "MANUFACTURER"))
                {
                    CopyBoundedField(out->mfg, sizeof(out->mfg), val_ptr, val_len, &out->truncated_field);
                    out->has_mfg = true;
                }
                else if (KeyEqualsIgnoreCase(key_ptr, key_len, "MDL") || KeyEqualsIgnoreCase(key_ptr, key_len, "MODEL"))
                {
                    CopyBoundedField(out->mdl, sizeof(out->mdl), val_ptr, val_len, &out->truncated_field);
                    out->has_mdl = true;
                }
                else if (KeyEqualsIgnoreCase(key_ptr, key_len, "CMD") ||
                         KeyEqualsIgnoreCase(key_ptr, key_len, "COMMAND SET"))
                {
                    CopyBoundedField(out->cmd, sizeof(out->cmd), val_ptr, val_len, &out->truncated_field);
                    out->has_cmd = true;
                }
                else if (KeyEqualsIgnoreCase(key_ptr, key_len, "CLS") || KeyEqualsIgnoreCase(key_ptr, key_len, "CLASS"))
                {
                    CopyBoundedField(out->cls, sizeof(out->cls), val_ptr, val_len, &out->truncated_field);
                    out->has_cls = true;
                }
                else if (KeyEqualsIgnoreCase(key_ptr, key_len, "DES") ||
                         KeyEqualsIgnoreCase(key_ptr, key_len, "DESCRIPTION"))
                {
                    CopyBoundedField(out->des, sizeof(out->des), val_ptr, val_len, &out->truncated_field);
                    out->has_des = true;
                }
            }
        }

        if (seg_end < end && buf[seg_end] == ';')
        {
            pos = seg_end + 1u;
        }
        else
        {
            break;
        }
    }

    if (out->pair_count == 0u)
    {
        ZeroBytes(out, sizeof(*out));
        return false;
    }

    out->valid = true;
    return true;
}

UsbPrinterPortStatus DecodePortStatus(u8 status_byte)
{
    UsbPrinterPortStatus st{};
    st.raw = status_byte;
    st.paper_empty = (status_byte & kPortStatusPaperEmpty) != 0u;
    st.selected = (status_byte & kPortStatusSelected) != 0u;
    st.not_error = (status_byte & kPortStatusNotError) != 0u;
    return st;
}

u8 EncodePortStatus(const UsbPrinterPortStatus& st)
{
    u8 raw = 0u;
    if (st.paper_empty)
    {
        raw = static_cast<u8>(raw | kPortStatusPaperEmpty);
    }
    if (st.selected)
    {
        raw = static_cast<u8>(raw | kPortStatusSelected);
    }
    if (st.not_error)
    {
        raw = static_cast<u8>(raw | kPortStatusNotError);
    }
    return raw;
}

void SessionReset(UsbPrinterSession* session)
{
    if (session == nullptr)
    {
        return;
    }
    ZeroBytes(session, sizeof(*session));
}

bool SessionAttach(UsbPrinterSession* session, u8 slot_id, const UsbPrinterDescriptorInfo& desc)
{
    if (session == nullptr || !desc.valid || desc.ep_bulk_out == 0u)
    {
        return false;
    }
    SessionReset(session);
    session->attached = true;
    session->slot_id = slot_id;
    session->desc = desc;
    session->port_status = DecodePortStatus(static_cast<u8>(kPortStatusSelected | kPortStatusNotError));
    return true;
}

void SessionDetach(UsbPrinterSession* session)
{
    SessionReset(session);
}

bool SessionUpdatePortStatus(UsbPrinterSession* session, u8 status_byte)
{
    if (session == nullptr || !session->attached)
    {
        return false;
    }
    const UsbPrinterPortStatus next = DecodePortStatus(status_byte);
    ++session->status_polls;
    if (next.paper_empty)
    {
        ++session->paper_empty_events;
    }
    if (!next.not_error)
    {
        ++session->error_events;
    }
    session->port_status = next;
    return true;
}

bool SessionIngestBackchannel(UsbPrinterSession* session, const u8* data, usize len)
{
    if (session == nullptr || !session->attached || !session->desc.IsBidirectional())
    {
        return false;
    }
    if (data == nullptr || len == 0u)
    {
        return false;
    }

    ++session->backchannel_messages;
    const u32 add = (len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : static_cast<u32>(len);
    if (session->backchannel_bytes_rx <= 0xFFFFFFFFu - add)
    {
        session->backchannel_bytes_rx += add;
    }
    else
    {
        session->backchannel_bytes_rx = 0xFFFFFFFFu;
    }

    const usize copy_len = (len < (kBackchannelMaxBytes - 1u)) ? len : (kBackchannelMaxBytes - 1u);
    for (usize i = 0u; i < copy_len; ++i)
    {
        session->last_backchannel[i] = static_cast<char>(data[i]);
    }
    session->last_backchannel[copy_len] = '\0';
    session->last_backchannel_len = static_cast<u8>(copy_len);
    return true;
}

bool SessionEnqueueJobData(UsbPrinterSession* session, u32 job_id, const u8* data, usize len, bool final_chunk,
                           u32* out_chunks_enqueued)
{
    if (out_chunks_enqueued != nullptr)
    {
        *out_chunks_enqueued = 0u;
    }
    if (session == nullptr || !session->attached || job_id == 0u)
    {
        return false;
    }
    if (len > 0u && data == nullptr)
    {
        return false;
    }
    if (len == 0u && !final_chunk)
    {
        return false;
    }

    const usize chunks_needed = (len == 0u) ? 1u : (1u + ((len - 1u) / kPrintChunkMaxBytes));
    const u32 free_slots = kPrintQueueSlots - session->queue_count;
    if (chunks_needed > static_cast<usize>(free_slots))
    {
        return false;
    }

    usize offset = 0u;
    for (usize idx = 0u; idx < chunks_needed; ++idx)
    {
        const usize remaining = len - offset;
        const usize chunk_len = (remaining > kPrintChunkMaxBytes) ? kPrintChunkMaxBytes : remaining;
        UsbPrintChunk& slot = session->queue[session->queue_tail];
        ZeroBytes(&slot, sizeof(slot));
        slot.job_id = job_id;
        slot.sequence = session->next_sequence++;
        slot.length = static_cast<u16>(chunk_len);
        slot.final_chunk = final_chunk && (idx + 1u == chunks_needed);
        if (chunk_len > 0u)
        {
            CopyBytes(slot.data, data + offset, chunk_len);
        }

        session->queue_tail = (session->queue_tail + 1u) % kPrintQueueSlots;
        ++session->queue_count;
        ++session->chunks_enqueued_total;
        session->bytes_enqueued_total += static_cast<u32>(chunk_len);
        offset += chunk_len;
    }

    if (out_chunks_enqueued != nullptr)
    {
        *out_chunks_enqueued = static_cast<u32>(chunks_needed);
    }
    return true;
}

PrintDequeueResult SessionDequeueChunk(UsbPrinterSession* session, UsbPrintChunk* out)
{
    if (out != nullptr)
    {
        ZeroBytes(out, sizeof(*out));
    }
    if (session == nullptr || !session->attached)
    {
        return PrintDequeueResult::Detached;
    }
    if (!session->port_status.IsReady())
    {
        return PrintDequeueResult::PrinterNotReady;
    }
    if (session->queue_count == 0u)
    {
        return PrintDequeueResult::Empty;
    }

    if (out != nullptr)
    {
        *out = session->queue[session->queue_head];
    }
    const u32 popped_bytes = static_cast<u32>(session->queue[session->queue_head].length);
    ZeroBytes(&session->queue[session->queue_head], sizeof(session->queue[session->queue_head]));
    session->queue_head = (session->queue_head + 1u) % kPrintQueueSlots;
    --session->queue_count;
    ++session->chunks_dequeued_total;
    session->bytes_dequeued_total += popped_bytes;
    return PrintDequeueResult::Ok;
}

u32 SessionCancelJob(UsbPrinterSession* session, u32 job_id)
{
    if (session == nullptr || !session->attached || job_id == 0u || session->queue_count == 0u)
    {
        return 0u;
    }

    u32 kept = 0u;
    u32 dropped = 0u;
    for (u32 i = 0u; i < session->queue_count; ++i)
    {
        const u32 src = (session->queue_head + i) % kPrintQueueSlots;
        if (session->queue[src].job_id == job_id)
        {
            ++dropped;
        }
        else
        {
            const u32 dst = (session->queue_head + kept) % kPrintQueueSlots;
            if (dst != src)
            {
                session->queue[dst] = session->queue[src];
            }
            ++kept;
        }
    }

    for (u32 i = kept; i < session->queue_count; ++i)
    {
        const u32 clear_idx = (session->queue_head + i) % kPrintQueueSlots;
        ZeroBytes(&session->queue[clear_idx], sizeof(session->queue[clear_idx]));
    }

    session->queue_count = kept;
    session->queue_tail = (session->queue_head + kept) % kPrintQueueSlots;
    if (dropped > 0u)
    {
        ++session->jobs_cancelled;
    }
    return dropped;
}

void SessionSoftReset(UsbPrinterSession* session)
{
    if (session == nullptr || !session->attached)
    {
        return;
    }
    ZeroBytes(session->queue, sizeof(session->queue));
    session->queue_head = 0u;
    session->queue_tail = 0u;
    session->queue_count = 0u;
    session->port_status = DecodePortStatus(static_cast<u8>(kPortStatusSelected | kPortStatusNotError));
}

// ---------------------------------------------------------------------------
// Wave 23: Decoupled Bulk-Out/In & IEEE 1284 Status Polling Framing Hooks
// ---------------------------------------------------------------------------

UsbPrinterControlSetup BuildGetDeviceIdSetup(u8 config_index, u8 interface_num, u8 alt_setting, u16 max_len)
{
    UsbPrinterControlSetup s{};
    s.bm_request_type = kReqTypeClassInterfaceIn;
    s.b_request = kReqGetDeviceId;
    s.w_value = static_cast<u16>(config_index);
    s.w_index = static_cast<u16>((static_cast<u16>(interface_num) << 8u) | static_cast<u16>(alt_setting));
    s.w_length = max_len;
    return s;
}

UsbPrinterControlSetup BuildGetPortStatusSetup(u8 interface_num)
{
    UsbPrinterControlSetup s{};
    s.bm_request_type = kReqTypeClassInterfaceIn;
    s.b_request = kReqGetPortStatus;
    s.w_value = 0u;
    s.w_index = static_cast<u16>(interface_num);
    s.w_length = 1u;
    return s;
}

UsbPrinterControlSetup BuildSoftResetSetup(u8 interface_num)
{
    UsbPrinterControlSetup s{};
    s.bm_request_type = kReqTypeClassInterfaceOut;
    s.b_request = kReqSoftReset;
    s.w_value = 0u;
    s.w_index = static_cast<u16>(interface_num);
    s.w_length = 0u;
    return s;
}

void PipeHostInit(UsbPrinterPipeHost* host, UsbPrinterSession* session, const UsbPrinterTransportOps& ops)
{
    if (host == nullptr)
    {
        return;
    }
    ZeroBytes(host, sizeof(*host));
    host->session = session;
    host->ops = ops;
}

bool PipeHostFetchDeviceId(UsbPrinterPipeHost* host, u8* scratch, usize scratch_cap)
{
    if (host == nullptr || host->session == nullptr || !host->session->attached || host->ops.control_in == nullptr ||
        scratch == nullptr || scratch_cap < 4u)
    {
        if (host != nullptr)
        {
            ++host->device_id_fetches_err;
        }
        return false;
    }

    const u16 max_len =
        (scratch_cap > kMaxDeviceIdWireBytes) ? static_cast<u16>(kMaxDeviceIdWireBytes) : static_cast<u16>(scratch_cap);
    const UsbPrinterControlSetup setup =
        BuildGetDeviceIdSetup(0u, host->session->desc.interface_num, host->session->desc.alt_setting, max_len);

    usize got = 0u;
    if (!host->ops.control_in(host->ops.ctx, host->session->slot_id, setup, scratch, scratch_cap, &got) ||
        got > scratch_cap)
    {
        ++host->device_id_fetches_err;
        return false;
    }

    Ieee1284DeviceId parsed{};
    if (!ParseIeee1284DeviceId(scratch, got, &parsed))
    {
        ++host->device_id_fetches_err;
        return false;
    }

    host->session->device_id = parsed;
    ++host->device_id_fetches_ok;
    return true;
}

bool PipeHostPollPortStatus(UsbPrinterPipeHost* host)
{
    if (host == nullptr || host->session == nullptr || !host->session->attached || host->ops.control_in == nullptr)
    {
        if (host != nullptr)
        {
            ++host->status_polls_err;
        }
        return false;
    }

    const UsbPrinterControlSetup setup = BuildGetPortStatusSetup(host->session->desc.interface_num);
    u8 status_byte = 0u;
    usize got = 0u;
    if (!host->ops.control_in(host->ops.ctx, host->session->slot_id, setup, &status_byte, 1u, &got) || got < 1u)
    {
        ++host->status_polls_err;
        return false;
    }

    if (!SessionUpdatePortStatus(host->session, status_byte))
    {
        ++host->status_polls_err;
        return false;
    }
    ++host->status_polls_ok;
    return true;
}

PrintDequeueResult PipeHostPumpBulkOut(UsbPrinterPipeHost* host, u32 max_chunks, u32* out_sent)
{
    if (out_sent != nullptr)
    {
        *out_sent = 0u;
    }
    if (host == nullptr || host->session == nullptr || !host->session->attached || host->ops.bulk_out == nullptr)
    {
        return PrintDequeueResult::Detached;
    }
    if (!host->session->port_status.IsReady())
    {
        return PrintDequeueResult::PrinterNotReady;
    }
    if (host->session->queue_count == 0u || max_chunks == 0u)
    {
        return PrintDequeueResult::Empty;
    }

    u32 sent = 0u;
    for (u32 i = 0u; i < max_chunks; ++i)
    {
        if (!host->session->port_status.IsReady())
        {
            if (out_sent != nullptr)
            {
                *out_sent = sent;
            }
            return (sent > 0u) ? PrintDequeueResult::Ok : PrintDequeueResult::PrinterNotReady;
        }
        if (host->session->queue_count == 0u)
        {
            break;
        }

        const UsbPrintChunk& head = host->session->queue[host->session->queue_head];
        usize transferred = 0u;
        const bool ok = host->ops.bulk_out(host->ops.ctx, host->session->slot_id, host->session->desc.ep_bulk_out,
                                           head.data, static_cast<usize>(head.length), &transferred);
        if (!ok || transferred != static_cast<usize>(head.length))
        {
            ++host->bulk_out_err;
            if (out_sent != nullptr)
            {
                *out_sent = sent;
            }
            return (sent > 0u) ? PrintDequeueResult::Ok : PrintDequeueResult::PrinterNotReady;
        }

        const PrintDequeueResult dq = SessionDequeueChunk(host->session, nullptr);
        if (dq != PrintDequeueResult::Ok)
        {
            if (out_sent != nullptr)
            {
                *out_sent = sent;
            }
            return dq;
        }
        ++host->bulk_out_ok;
        ++sent;
    }

    if (out_sent != nullptr)
    {
        *out_sent = sent;
    }
    return (sent > 0u) ? PrintDequeueResult::Ok : PrintDequeueResult::Empty;
}

bool PipeHostPollBackchannel(UsbPrinterPipeHost* host, u8* scratch, usize scratch_cap)
{
    if (host == nullptr || host->session == nullptr || !host->session->attached ||
        !host->session->desc.IsBidirectional() || host->ops.bulk_in == nullptr || scratch == nullptr ||
        scratch_cap == 0u)
    {
        if (host != nullptr)
        {
            ++host->bulk_in_err;
        }
        return false;
    }

    usize got = 0u;
    if (!host->ops.bulk_in(host->ops.ctx, host->session->slot_id, host->session->desc.ep_bulk_in, scratch, scratch_cap,
                           &got) ||
        got == 0u || got > scratch_cap)
    {
        ++host->bulk_in_err;
        return false;
    }

    if (!SessionIngestBackchannel(host->session, scratch, got))
    {
        ++host->bulk_in_err;
        return false;
    }
    ++host->bulk_in_ok;
    return true;
}

bool PipeHostSoftReset(UsbPrinterPipeHost* host)
{
    if (host == nullptr || host->session == nullptr || !host->session->attached || host->ops.control_out == nullptr)
    {
        return false;
    }
    const UsbPrinterControlSetup setup = BuildSoftResetSetup(host->session->desc.interface_num);
    if (!host->ops.control_out(host->ops.ctx, host->session->slot_id, setup))
    {
        return false;
    }
    SessionSoftReset(host->session);
    ++host->soft_resets_sent;
    return true;
}

} // namespace duetos::drivers::usb::printer
