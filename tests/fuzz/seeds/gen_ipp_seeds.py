#!/usr/bin/env python3
# DuetOS IPP / Print Spooler / UVC / USB Printer fuzz seed generator.
#
# WHAT  Emits protocol-valid binary seeds for all 8 selector modes of
#       `tests/fuzz/fuzz_ipp.cpp`:
#         0: IPP v1.1/2.0 wire messages (`ipp::Decode` + re-encode)
#         1: Single `PrintSpooler::HandleIppRequest` operations
#         2: Multi-request `PrintSpooler` lifecycle stream (Create-Job,
#            Send-Document, Get-Job-Attributes, Get-Jobs, Cancel-Job)
#         3: UVC 1.1 & 1.5 USB Configuration Descriptors
#         4: UVC 1.0 (26 B) / 1.1 (34 B) / 1.5 (48 B) Probe/Commit controls
#         5: UVC multi-packet payload streams (PTS/SCR/FID/EOF/ERR) for `UvcFrameRing`
#         6: USB Printer Class (0x07) bidirectional Configuration Descriptor
#         7: IEEE 1284 Device ID wire buffer
#
# WHY   Every parser enforces strict framing headers, length prefixes, tag
#       delimiters, and bounds checks; seeding all 8 modes gets libFuzzer
#       past format gates on cycle 1.
#
# USAGE  python3 gen_ipp_seeds.py <out_dir>

import os
import struct
import sys


# IPP constants (RFC 8010 / RFC 8011)
OP_PRINT_JOB = 0x0002
OP_VALIDATE_JOB = 0x0004
OP_CREATE_JOB = 0x0005
OP_SEND_DOCUMENT = 0x0006
OP_CANCEL_JOB = 0x0008
OP_GET_JOB_ATTRIBUTES = 0x0009
OP_GET_JOBS = 0x000A
OP_GET_PRINTER_ATTRIBUTES = 0x000B

TAG_OPERATION_ATTRS = 0x01
TAG_JOB_ATTRS = 0x02
TAG_END_OF_ATTRS = 0x03

TAG_INTEGER = 0x21
TAG_BOOLEAN = 0x22
TAG_NAME_WITHOUT_LANG = 0x42
TAG_KEYWORD = 0x44
TAG_URI = 0x45
TAG_CHARSET = 0x47
TAG_NATURAL_LANG = 0x48
TAG_MIME_MEDIA_TYPE = 0x49


def ipp_attr_bytes(value_tag: int, name: bytes, val: bytes) -> bytes:
    return struct.pack(">BH", value_tag, len(name)) + name + struct.pack(">H", len(val)) + val


def ipp_str_attr(value_tag: int, name: str, val: str, additional: bool = False) -> bytes:
    name_b = b"" if additional else name.encode("ascii")
    return ipp_attr_bytes(value_tag, name_b, val.encode("ascii"))


def ipp_int_attr(name: str, val: int) -> bytes:
    return ipp_attr_bytes(TAG_INTEGER, name.encode("ascii"), struct.pack(">i", val))


def ipp_bool_attr(name: str, val: bool) -> bytes:
    return ipp_attr_bytes(TAG_BOOLEAN, name.encode("ascii"), bytes([1 if val else 0]))


def ipp_message(
    ver_major: int,
    ver_minor: int,
    op_id: int,
    req_id: int,
    op_attrs: list[bytes],
    job_attrs: list[bytes] | None = None,
    doc_payload: bytes = b"",
) -> bytes:
    out = bytearray(struct.pack(">BBHI", ver_major, ver_minor, op_id, req_id))
    if op_attrs:
        out.append(TAG_OPERATION_ATTRS)
        for attr in op_attrs:
            out.extend(attr)
    if job_attrs:
        out.append(TAG_JOB_ATTRS)
        for attr in job_attrs:
            out.extend(attr)
    out.append(TAG_END_OF_ATTRS)
    out.extend(doc_payload)
    return bytes(out)


def mandatory_op_attrs(uri: str = "ipp://duetos.local:631/ipp/print") -> list[bytes]:
    return [
        ipp_str_attr(TAG_CHARSET, "attributes-charset", "utf-8"),
        ipp_str_attr(TAG_NATURAL_LANG, "attributes-natural-language", "en"),
        ipp_str_attr(TAG_URI, "printer-uri", uri),
    ]


def finalize_usb_cfg(buf: bytearray) -> bytes:
    struct.pack_into("<H", buf, 2, len(buf))
    return bytes(buf)


def build_uvc11_config() -> bytes:
    c = bytearray()
    # Config (9 B) + IAD (8 B) + VC iface (9 B)
    c.extend([0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA])
    c.extend([0x08, 0x0B, 0x00, 0x02, 0x0E, 0x03, 0x00, 0x00])
    c.extend([0x09, 0x04, 0x00, 0x00, 0x01, 0x0E, 0x01, 0x00, 0x00])
    # VC_HEADER (13 B): bcdUVC=0x0110, clock=48MHz, inCollection=1, vsIface=1
    c.extend([0x0D, 0x24, 0x01, 0x10, 0x01, 0x34, 0x00])
    c.extend(struct.pack("<I", 48000000))
    c.extend([0x01, 0x01])
    # Camera Terminal (18 B)
    c.extend([0x12, 0x24, 0x02, 0x01, 0x01, 0x02, 0x00, 0x00])
    c.extend(struct.pack("<HHH", 10, 50, 20))
    c.extend([0x03, 0x0A, 0x00, 0x00])
    # Processing Unit (12 B)
    c.extend([0x0C, 0x24, 0x05, 0x02, 0x01, 0x64, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00])
    # Output Terminal (9 B)
    c.extend([0x09, 0x24, 0x03, 0x03, 0x01, 0x01, 0x00, 0x02, 0x00])
    # VC Interrupt IN EP 0x83 (7 B)
    c.extend([0x07, 0x05, 0x83, 0x03, 0x10, 0x00, 0x08])
    # VS iface 1 alt 0 (9 B) + VS_INPUT_HEADER (14 B)
    c.extend([0x09, 0x04, 0x01, 0x00, 0x00, 0x0E, 0x02, 0x00, 0x00])
    c.extend([0x0E, 0x24, 0x01, 0x01, 0x37, 0x00, 0x81, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x01])
    # VS_FORMAT_MJPEG (11 B)
    c.extend([0x0B, 0x24, 0x06, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00])
    # VS_FRAME_MJPEG (30 B): 1280x720, 1 discrete interval
    c.extend([0x1E, 0x24, 0x07, 0x01, 0x00])
    c.extend(struct.pack("<HHIIIIBI", 1280, 720, 20000000, 80000000, 1843200, 333333, 1, 333333))
    # VS iface 1 alt 1 + Iso IN EP 0x81 MPS 1024
    c.extend([0x09, 0x04, 0x01, 0x01, 0x01, 0x0E, 0x02, 0x00, 0x00])
    c.extend([0x07, 0x05, 0x81, 0x05, 0x00, 0x04, 0x01])
    return finalize_usb_cfg(c)


def build_uvc15_bulk_config() -> bytes:
    c = bytearray()
    c.extend([0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA])
    c.extend([0x09, 0x04, 0x00, 0x00, 0x00, 0x0E, 0x01, 0x01, 0x00])
    c.extend([0x0D, 0x24, 0x01, 0x50, 0x01, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01])
    c.extend([0x09, 0x04, 0x01, 0x00, 0x01, 0x0E, 0x02, 0x01, 0x00])
    c.extend([0x0E, 0x24, 0x01, 0x01, 0x19, 0x00, 0x82, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00])
    c.extend([0x0B, 0x24, 0x06, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00])
    c.extend([0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0x00])
    return finalize_usb_cfg(c)


def build_uvc_probe_commit(wire_len: int) -> bytes:
    base26 = struct.pack(
        "<HBB I HHHH H II",
        0x0001,  # bmHint
        1,       # bFormatIndex
        1,       # bFrameIndex
        333333,  # dwFrameInterval
        30,      # wKeyFrameRate
        29,      # wPFrameRate
        8000,    # wCompQuality
        16,      # wCompWindowSize
        10,      # wDelay
        1843200, # dwMaxVideoFrameSize
        3072,    # dwMaxPayloadTransferSize
    )
    if wire_len == 26:
        return base26
    ext11 = struct.pack("<IBBBB", 48000000, 0x03, 1, 1, 2)
    if wire_len == 34:
        return base26 + ext11
    ext15 = struct.pack("<BBBBHQ", 0x01, 8, 0x05, 4, 0x0002, 0x1122334455667788)
    return base26 + ext11 + ext15


def build_usb_printer_config() -> bytes:
    c = bytearray()
    c.extend([0x09, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0xC0, 0x01])
    # Alt 0: Unidirectional
    c.extend([0x09, 0x04, 0x00, 0x00, 0x01, 0x07, 0x01, 0x01, 0x00])
    c.extend([0x07, 0x05, 0x01, 0x02, 0x40, 0x00, 0x00])
    # Alt 1: Bidirectional
    c.extend([0x09, 0x04, 0x00, 0x01, 0x02, 0x07, 0x01, 0x02, 0x00])
    c.extend([0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00])
    c.extend([0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0x00])
    return finalize_usb_cfg(c)


def build_ieee1284_id() -> bytes:
    body = b"MFG:DuetPrint;MDL:LaserJet 9000;CMD:PCL5,PJL,PDF;CLS:PRINTER;DES:DuetOS Reference Laser;"
    return struct.pack(">H", 2 + len(body)) + body


def frame_stream(chunks: list[bytes]) -> bytes:
    out = bytearray()
    for ch in chunks:
        out.extend(struct.pack("<H", len(ch)))
        out.extend(ch)
    return bytes(out)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    # IPP request builders.
    req_print_job = ipp_message(
        2, 0, OP_PRINT_JOB, 1,
        mandatory_op_attrs() + [
            ipp_str_attr(TAG_NAME_WITHOUT_LANG, "job-name", "report.pdf"),
            ipp_str_attr(TAG_MIME_MEDIA_TYPE, "document-format", "application/pdf"),
        ],
        [ipp_int_attr("copies", 2)],
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n",
    )
    req_validate_job = ipp_message(
        2, 0, OP_VALIDATE_JOB, 2,
        mandatory_op_attrs() + [
            ipp_str_attr(TAG_MIME_MEDIA_TYPE, "document-format", "text/plain"),
        ],
        [ipp_int_attr("copies", 1)],
    )
    req_get_printer = ipp_message(
        1, 1, OP_GET_PRINTER_ATTRIBUTES, 3,
        mandatory_op_attrs() + [
            ipp_str_attr(TAG_KEYWORD, "requested-attributes", "printer-state"),
            ipp_str_attr(TAG_KEYWORD, "requested-attributes", "printer-state-reasons", additional=True),
        ],
    )
    req_create_job = ipp_message(
        2, 0, OP_CREATE_JOB, 4,
        mandatory_op_attrs() + [
            ipp_str_attr(TAG_NAME_WITHOUT_LANG, "job-name", "multi.txt"),
            ipp_str_attr(TAG_MIME_MEDIA_TYPE, "document-format", "text/plain"),
        ],
    )
    req_send_doc_1 = ipp_message(
        2, 0, OP_SEND_DOCUMENT, 5,
        mandatory_op_attrs() + [
            ipp_int_attr("job-id", 1),
            ipp_bool_attr("last-document", False),
            ipp_str_attr(TAG_MIME_MEDIA_TYPE, "document-format", "text/plain"),
        ],
        doc_payload=b"Line 1 of document.\n",
    )
    req_send_doc_2 = ipp_message(
        2, 0, OP_SEND_DOCUMENT, 6,
        mandatory_op_attrs() + [
            ipp_int_attr("job-id", 1),
            ipp_bool_attr("last-document", True),
        ],
        doc_payload=b"Line 2 final.\n",
    )
    req_get_job = ipp_message(
        2, 0, OP_GET_JOB_ATTRIBUTES, 7,
        mandatory_op_attrs() + [ipp_int_attr("job-id", 1)],
    )
    req_get_jobs = ipp_message(
        2, 0, OP_GET_JOBS, 8,
        mandatory_op_attrs() + [
            ipp_str_attr(TAG_KEYWORD, "which-jobs", "all"),
            ipp_int_attr("limit", 5),
        ],
    )
    req_cancel_job = ipp_message(
        2, 0, OP_CANCEL_JOB, 9,
        mandatory_op_attrs() + [ipp_int_attr("job-id", 1)],
    )

    # UVC payload packets for mode 5.
    uvc_pkt0 = bytes([0x0C, 0x8C]) + struct.pack("<IIH", 0x12345678, 0x89ABCDEF, 0x0123) + b"\x11\x22\x33\x44\x55\x66"
    uvc_pkt1 = bytes([0x02, 0x82]) + b"\x77\x88\x99\xAA"  # FID=0, EOF
    uvc_pkt_err = bytes([0x02, 0xC3]) + b"\xDE\xAD"       # FID=1, ERR | EOF
    uvc_pkt_f2 = bytes([0x02, 0x80]) + b"\x01\x02\x03\x04"  # FID=0
    uvc_pkt_f3 = bytes([0x02, 0x83]) + b"\x05\x06\x07\x08"  # FID=1, EOF (completes f2 via FID toggle, then f3 via EOF)

    seeds = {
        "00_ipp_print_job.bin": bytes([0]) + req_print_job,
        "00_ipp_get_printer.bin": bytes([0]) + req_get_printer,
        "01_spooler_print_job.bin": bytes([1]) + req_print_job,
        "01_spooler_validate_job.bin": bytes([1]) + req_validate_job,
        "01_spooler_get_printer.bin": bytes([1]) + req_get_printer,
        "01_spooler_get_jobs.bin": bytes([1]) + req_get_jobs,
        "02_spooler_lifecycle_stream.bin": (
            bytes([2, 0x18, 0x00])
            + frame_stream([
                req_create_job,
                req_send_doc_1,
                req_send_doc_2,
                req_get_job,
                req_get_jobs,
                req_cancel_job,
            ])
        ),
        "02_spooler_paper_empty_stream.bin": (
            bytes([2, 0x38, 0x01])
            + frame_stream([
                req_print_job,
                req_get_printer,
                req_get_job,
                req_get_jobs,
            ])
        ),
        "03_uvc11_config.bin": bytes([3]) + build_uvc11_config(),
        "03_uvc15_bulk_config.bin": bytes([3]) + build_uvc15_bulk_config(),
        "04_uvc_probe_26b.bin": bytes([4]) + build_uvc_probe_commit(26),
        "04_uvc_probe_34b.bin": bytes([4]) + build_uvc_probe_commit(34),
        "04_uvc_probe_48b.bin": bytes([4]) + build_uvc_probe_commit(48),
        "05_uvc_ring_stream.bin": bytes([5]) + frame_stream([uvc_pkt0, uvc_pkt1, uvc_pkt_err, uvc_pkt_f2, uvc_pkt_f3]),
        "05_uvc_single_pkt.bin": bytes([5]) + uvc_pkt0,
        "06_usb_printer_config.bin": bytes([6]) + build_usb_printer_config(),
        "07_ieee1284_device_id.bin": bytes([7]) + build_ieee1284_id(),
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_ipp_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
