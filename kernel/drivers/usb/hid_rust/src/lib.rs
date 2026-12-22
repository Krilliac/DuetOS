#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::{ptr, slice};

const USAGE_PAGE_GENERIC: u16 = 0x01;
const USAGE_PAGE_KEYBOARD: u16 = 0x07;
const USAGE_PAGE_LED: u16 = 0x08;
const USAGE_PAGE_BUTTON: u16 = 0x09;
const USAGE_PAGE_CONSUMER: u16 = 0x0C;
const USAGE_PAGE_DIGITIZER: u16 = 0x0D;

const USAGE_GENERIC_POINTER: u16 = 0x01;
const USAGE_GENERIC_MOUSE: u16 = 0x02;
const USAGE_GENERIC_JOYSTICK: u16 = 0x04;
const USAGE_GENERIC_GAMEPAD: u16 = 0x05;
const USAGE_GENERIC_KEYBOARD: u16 = 0x06;
const USAGE_GENERIC_KEYPAD: u16 = 0x07;
const USAGE_GENERIC_X: u32 = 0x30;
const USAGE_GENERIC_Y: u32 = 0x31;
const USAGE_GENERIC_WHEEL: u32 = 0x38;
const USAGE_CONSUMER_AC_PAN: u32 = 0x238;
const USAGE_LED_CAPS_LOCK: u32 = 0x02;

const TYPE_MAIN: u8 = 0;
const TYPE_GLOBAL: u8 = 1;
const TYPE_LOCAL: u8 = 2;

const MAIN_INPUT: u8 = 0x8;
const MAIN_OUTPUT: u8 = 0x9;
const MAIN_COLLECTION: u8 = 0xA;
const MAIN_FEATURE: u8 = 0xB;
const MAIN_END_COLLECTION: u8 = 0xC;

const GLOBAL_USAGE_PAGE: u8 = 0x0;
const GLOBAL_LOGICAL_MIN: u8 = 0x1;
const GLOBAL_LOGICAL_MAX: u8 = 0x2;
const GLOBAL_REPORT_SIZE: u8 = 0x7;
const GLOBAL_REPORT_ID: u8 = 0x8;
const GLOBAL_REPORT_COUNT: u8 = 0x9;
const GLOBAL_PUSH: u8 = 0xA;
const GLOBAL_POP: u8 = 0xB;

const LOCAL_USAGE: u8 = 0x0;
const LOCAL_USAGE_MIN: u8 = 0x1;
const LOCAL_USAGE_MAX: u8 = 0x2;

const KIND_UNKNOWN: u8 = 0;
const KIND_KEYBOARD: u8 = 1;
const KIND_MOUSE: u8 = 2;
const KIND_POINTER: u8 = 3;
const KIND_KEYPAD: u8 = 4;
const KIND_JOYSTICK: u8 = 5;
const KIND_GAMEPAD: u8 = 6;
const KIND_CONSUMER: u8 = 7;
const KIND_DIGITIZER: u8 = 8;
const KIND_OTHER: u8 = 9;

const GLOBAL_STACK_MAX: usize = 4;
const LOCAL_USAGE_MAX_COUNT: usize = 8;

// Cap on a declared Report Count. Real HID reports never exceed a few
// hundred fields per item; 4096 is far past anything legitimate. Every
// pass over the descriptor clamps through `cap_report_count` so a
// malicious `report_count = u32::MAX` cannot drive a per-field loop into
// a multi-billion-iteration stall during enumeration.
const MAX_REPORT_COUNT: u32 = 4096;

fn cap_report_count(data: u32) -> u32 {
    data.min(MAX_REPORT_COUNT)
}

// Largest Input payload (all Input items summed, in bits) a descriptor may
// describe: 4 KiB, far past any interrupt-IN report an xHCI endpoint can
// deliver (at most 3 KiB per service interval). Both passes reject a
// descriptor whose Input items add up to more, instead of saturating u32
// bit offsets.
//
// Kept equal BY HAND to kGamepadMaxInputReportBits in
// kernel/drivers/input/hid_gamepad.h (a separate literal on the C++
// side); tools/test/test-hid-report-limits-contract.py fails if the two
// (or the two Report Count caps) drift apart.
const MAX_INPUT_REPORT_BITS: u32 = 4096 * 8;

// Add one Input item's `report_size * report_count` bits to `total`.
// None when the sum exceeds MAX_INPUT_REPORT_BITS. Computed in u64, so a
// device-chosen u32 report_size cannot wrap or saturate the product.
fn add_input_bits(total: u32, report_size: u32, report_count: u32) -> Option<u32> {
    let sum = u64::from(total) + u64::from(report_size) * u64::from(report_count);
    if sum > u64::from(MAX_INPUT_REPORT_BITS) {
        None
    } else {
        Some(sum as u32)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DuetosUsbHidReportSummary {
    pub parse_ok: bool,
    pub bytes_consumed: u32,
    pub primary_kind: u8,
    pub top_usage_page: u16,
    pub top_usage: u16,
    pub collection_depth_max: u32,
    pub input_bits_total: u32,
    pub output_bits_total: u32,
    pub feature_bits_total: u32,
    pub button_field_count: u32,
    pub report_id_count: u32,
}

impl Default for DuetosUsbHidReportSummary {
    fn default() -> Self {
        Self {
            parse_ok: false,
            bytes_consumed: 0,
            primary_kind: KIND_UNKNOWN,
            top_usage_page: 0,
            top_usage: 0,
            collection_depth_max: 0,
            input_bits_total: 0,
            output_bits_total: 0,
            feature_bits_total: 0,
            button_field_count: 0,
            report_id_count: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosUsbHidMouseField {
    pub present: bool,
    pub is_signed: bool,
    pub bit_size: u8,
    pub is_absolute: bool,
    pub bit_offset: u32,
    pub logical_min: i32,
    pub logical_max: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosUsbHidMouseLayout {
    pub valid: bool,
    pub report_id: u8,
    pub report_size_bits: u32,
    pub buttons: DuetosUsbHidMouseField,
    pub x: DuetosUsbHidMouseField,
    pub y: DuetosUsbHidMouseField,
    pub wheel: DuetosUsbHidMouseField,
    pub h_tilt: DuetosUsbHidMouseField,
}

// What a keyboard interface needs beside its keys: which report they come in
// and where the Caps Lock light sits. `led_report_bytes` and `caps_lock_bit`
// do not count the report-ID byte.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosUsbHidKeyboardLayout {
    pub valid: bool,
    pub has_report_ids: bool,
    pub key_report_id: u8,
    pub led_present: bool,
    pub led_report_id: u8,
    pub caps_lock_bit: u16,
    pub led_report_bytes: u16,
}

#[derive(Clone, Copy, Default)]
struct GlobalState {
    usage_page: u16,
    report_size: u32,
    report_count: u32,
    report_id: u32,
    logical_min: i32,
    logical_max: i32,
    // The Logical Maximum item's data without sign extension.
    logical_max_unsigned: u32,
}

impl GlobalState {
    // A device whose Logical Minimum is not negative often encodes a large
    // maximum in too few bytes (26 FF FF for 65535), which sign-extends to a
    // negative number. Read it as unsigned then.
    fn effective_logical_max(&self) -> i32 {
        if self.logical_min >= 0 && self.logical_max < self.logical_min {
            i32::try_from(self.logical_max_unsigned).unwrap_or(i32::MAX)
        } else {
            self.logical_max
        }
    }
}

#[derive(Clone, Copy)]
struct LocalUsageList {
    count: usize,
    page: [u32; LOCAL_USAGE_MAX_COUNT],
    usage: [u32; LOCAL_USAGE_MAX_COUNT],
}

impl Default for LocalUsageList {
    fn default() -> Self {
        Self {
            count: 0,
            page: [0; LOCAL_USAGE_MAX_COUNT],
            usage: [0; LOCAL_USAGE_MAX_COUNT],
        }
    }
}

impl LocalUsageList {
    fn reset(&mut self) {
        self.count = 0;
    }

    fn append(&mut self, page: u32, usage: u32) {
        if self.count >= LOCAL_USAGE_MAX_COUNT {
            return;
        }
        self.page[self.count] = page;
        self.usage[self.count] = usage;
        self.count += 1;
    }
}

fn item_size(prefix: u8) -> u8 {
    match prefix & 0x03 {
        3 => 4,
        raw => raw,
    }
}

fn item_type(prefix: u8) -> u8 {
    (prefix >> 2) & 0x03
}

fn item_tag(prefix: u8) -> u8 {
    (prefix >> 4) & 0x0F
}

fn read_u_data(data: &[u8]) -> u32 {
    let mut value = 0u32;
    for (index, byte) in data.iter().copied().enumerate() {
        value |= u32::from(byte) << (index * 8);
    }
    value
}

fn sign_extend(data: u32, size: u8) -> i32 {
    match size {
        1 if (data & 0x80) != 0 => (data | 0xFFFF_FF00) as i32,
        2 if (data & 0x8000) != 0 => (data | 0xFFFF_0000) as i32,
        _ => data as i32,
    }
}

fn classify_top_usage(page: u16, usage: u16) -> u8 {
    if page == USAGE_PAGE_GENERIC {
        return match usage {
            USAGE_GENERIC_POINTER => KIND_POINTER,
            USAGE_GENERIC_MOUSE => KIND_MOUSE,
            USAGE_GENERIC_KEYBOARD => KIND_KEYBOARD,
            USAGE_GENERIC_KEYPAD => KIND_KEYPAD,
            USAGE_GENERIC_JOYSTICK => KIND_JOYSTICK,
            USAGE_GENERIC_GAMEPAD => KIND_GAMEPAD,
            _ => KIND_OTHER,
        };
    }
    if page == USAGE_PAGE_CONSUMER {
        return KIND_CONSUMER;
    }
    if page == USAGE_PAGE_DIGITIZER {
        return KIND_DIGITIZER;
    }
    if page == USAGE_PAGE_KEYBOARD {
        return KIND_KEYBOARD;
    }
    if page == USAGE_PAGE_BUTTON {
        return KIND_OTHER;
    }
    KIND_UNKNOWN
}

unsafe fn write_default<T: Default>(out: *mut T, _scope: &mut ()) -> Option<&mut T> {
    if out.is_null() {
        return None;
    }
    // SAFETY: The C ABI requires `out` to point at writable storage for `T`.
    // This FFI entry owns the only mutable borrow for the duration of the call
    // and initializes the complete object before any early return.
    unsafe {
        ptr::write(out, T::default());
        Some(&mut *out)
    }
}

unsafe fn descriptor_from_raw(buf: *const u8, len: u32, _scope: &()) -> Option<&[u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if buf.is_null() {
        return None;
    }
    // SAFETY: The FFI contract requires non-empty descriptors to provide `len`
    // readable bytes. The parser never writes through this view and every HID
    // item read below is checked against the slice bounds.
    Some(unsafe { slice::from_raw_parts(buf, len as usize) })
}

fn consume_long_item(desc: &[u8], off: &mut usize) -> bool {
    if *off + 3 > desc.len() {
        return false;
    }
    let data_size = usize::from(desc[*off + 1]);
    let Some(next) = off.checked_add(3 + data_size) else {
        return false;
    };
    if next > desc.len() {
        return false;
    }
    *off = next;
    true
}

/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_usbhid_parse_descriptor(
    buf: *const u8,
    len: u32,
    out: *mut DuetosUsbHidReportSummary,
) -> bool {
    let mut out_scope = ();
    let Some(out) = (unsafe { write_default(out, &mut out_scope) }) else {
        return false;
    };
    let buf_scope = ();
    let Some(desc) = (unsafe { descriptor_from_raw(buf, len, &buf_scope) }) else {
        return false;
    };

    let mut gs = GlobalState::default();
    let mut stack = [GlobalState::default(); GLOBAL_STACK_MAX];
    let mut stack_depth = 0usize;
    let mut coll_depth = 0u32;
    let mut saw_top_usage_page = false;
    let mut saw_top_usage = false;
    let mut report_id_seen = [false; 256];

    let mut off = 0usize;
    while off < desc.len() {
        let prefix = desc[off];
        if prefix == 0xFE {
            if !consume_long_item(desc, &mut off) {
                out.bytes_consumed = off as u32;
                return false;
            }
            continue;
        }

        let data_size = usize::from(item_size(prefix));
        let Some(data_end) = off.checked_add(1 + data_size) else {
            out.bytes_consumed = off as u32;
            return false;
        };
        if data_end > desc.len() {
            out.bytes_consumed = off as u32;
            return false;
        }

        let data = read_u_data(&desc[(off + 1)..data_end]);
        let item_type = item_type(prefix);
        let tag = item_tag(prefix);

        if item_type == TYPE_GLOBAL {
            match tag {
                GLOBAL_USAGE_PAGE => {
                    gs.usage_page = data as u16;
                    if !saw_top_usage_page {
                        out.top_usage_page = gs.usage_page;
                        saw_top_usage_page = true;
                    }
                }
                GLOBAL_REPORT_SIZE => gs.report_size = data,
                GLOBAL_REPORT_COUNT => gs.report_count = cap_report_count(data),
                GLOBAL_REPORT_ID => {
                    gs.report_id = data;
                    // HID Report IDs are one-byte, non-zero values. Keep the
                    // complete 1..=255 domain instead of a compact bitset so a
                    // malicious descriptor cannot hide high-numbered IDs.
                    if (1..=255).contains(&data) {
                        let id = data as usize;
                        if !report_id_seen[id] {
                            report_id_seen[id] = true;
                            out.report_id_count += 1;
                        }
                    }
                }
                GLOBAL_PUSH => {
                    if stack_depth < GLOBAL_STACK_MAX {
                        stack[stack_depth] = gs;
                        stack_depth += 1;
                    }
                }
                GLOBAL_POP => {
                    if stack_depth > 0 {
                        stack_depth -= 1;
                        gs = stack[stack_depth];
                    }
                }
                _ => {}
            }
        } else if item_type == TYPE_LOCAL {
            if tag == LOCAL_USAGE && !saw_top_usage {
                out.top_usage = data as u16;
                saw_top_usage = true;
            }
        } else if item_type == TYPE_MAIN {
            match tag {
                MAIN_COLLECTION => {
                    coll_depth += 1;
                    if coll_depth > out.collection_depth_max {
                        out.collection_depth_max = coll_depth;
                    }
                }
                MAIN_END_COLLECTION => {
                    coll_depth = coll_depth.saturating_sub(1);
                }
                MAIN_INPUT | MAIN_OUTPUT | MAIN_FEATURE => {
                    let bits = gs.report_size.saturating_mul(gs.report_count);
                    let is_constant = (data & 0x01) != 0;
                    if tag == MAIN_INPUT {
                        let Some(total) = add_input_bits(out.input_bits_total, gs.report_size, gs.report_count) else {
                            // Input layout larger than any deliverable report.
                            out.bytes_consumed = off as u32;
                            return false;
                        };
                        out.input_bits_total = total;
                        if !is_constant && gs.usage_page == USAGE_PAGE_BUTTON {
                            out.button_field_count += 1;
                        }
                    } else if tag == MAIN_OUTPUT {
                        out.output_bits_total = out.output_bits_total.saturating_add(bits);
                    } else {
                        out.feature_bits_total = out.feature_bits_total.saturating_add(bits);
                    }
                }
                _ => {}
            }
        }
        off = data_end;
    }

    out.bytes_consumed = off as u32;
    out.primary_kind = classify_top_usage(out.top_usage_page, out.top_usage);
    out.parse_ok = off == desc.len() && coll_depth == 0;
    out.parse_ok
}

// Record one axis (first declaration wins). `input_flags` is the Input item's
// data: bit 2 set means Relative (HID 1.11 6.2.2.5).
fn record_axis(field: &mut DuetosUsbHidMouseField, bit_offset: u32, bit_size: u8, gs: &GlobalState, input_flags: u32) {
    if field.present {
        return;
    }
    record_field(field, bit_offset, bit_size, gs.logical_min < 0);
    field.is_absolute = (input_flags & 0x04) == 0;
    field.logical_min = gs.logical_min;
    field.logical_max = gs.effective_logical_max();
}

fn record_field(field: &mut DuetosUsbHidMouseField, bit_offset: u32, bit_size: u8, is_signed: bool) {
    if field.present {
        return;
    }
    field.present = true;
    field.is_signed = is_signed;
    field.bit_size = bit_size;
    field.bit_offset = bit_offset;
}

/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_usbhid_extract_mouse_layout(
    buf: *const u8,
    len: u32,
    out: *mut DuetosUsbHidMouseLayout,
) -> bool {
    let mut out_scope = ();
    let Some(out) = (unsafe { write_default(out, &mut out_scope) }) else {
        return false;
    };
    let buf_scope = ();
    let Some(desc) = (unsafe { descriptor_from_raw(buf, len, &buf_scope) }) else {
        return false;
    };

    let mut summary = DuetosUsbHidReportSummary::default();
    // SAFETY: the same call-local `desc` guard above established the input
    // span, and `summary` is a live, uniquely borrowed output object.
    let summary_ok = unsafe { duetos_usbhid_parse_descriptor(buf, len, &mut summary) };
    if !summary_ok {
        return false;
    }
    if summary.primary_kind != KIND_MOUSE {
        return false;
    }

    let mut gs = GlobalState::default();
    let mut stack = [GlobalState::default(); GLOBAL_STACK_MAX];
    let mut stack_depth = 0usize;
    let mut locals = LocalUsageList::default();
    let mut usage_min_page = 0u32;
    let mut have_usage_min = false;
    let mut in_mouse_collection = false;
    let mut mouse_app_depth = 0u32;
    let mut coll_depth = 0u32;
    let mut bit_cursor = 0u32;

    let mut off = 0usize;
    while off < desc.len() {
        let prefix = desc[off];
        if prefix == 0xFE {
            if !consume_long_item(desc, &mut off) {
                break;
            }
            continue;
        }

        let data_size = item_size(prefix);
        let data_size_usize = usize::from(data_size);
        let Some(data_end) = off.checked_add(1 + data_size_usize) else {
            break;
        };
        if data_end > desc.len() {
            break;
        }

        let data_u = read_u_data(&desc[(off + 1)..data_end]);
        let data_s = sign_extend(data_u, data_size);
        let item_type = item_type(prefix);
        let tag = item_tag(prefix);

        if item_type == TYPE_GLOBAL {
            match tag {
                GLOBAL_USAGE_PAGE => gs.usage_page = data_u as u16,
                GLOBAL_LOGICAL_MIN => gs.logical_min = data_s,
                GLOBAL_LOGICAL_MAX => {
                    gs.logical_max = data_s;
                    gs.logical_max_unsigned = data_u;
                }
                GLOBAL_REPORT_SIZE => gs.report_size = data_u,
                GLOBAL_REPORT_COUNT => gs.report_count = cap_report_count(data_u),
                GLOBAL_REPORT_ID => {
                    gs.report_id = data_u;
                    if out.report_id == 0 && data_u != 0 && data_u <= 0xFF {
                        out.report_id = data_u as u8;
                    }
                }
                GLOBAL_PUSH => {
                    if stack_depth < GLOBAL_STACK_MAX {
                        stack[stack_depth] = gs;
                        stack_depth += 1;
                    }
                }
                GLOBAL_POP => {
                    if stack_depth > 0 {
                        stack_depth -= 1;
                        gs = stack[stack_depth];
                    }
                }
                _ => {}
            }
        } else if item_type == TYPE_LOCAL {
            match tag {
                LOCAL_USAGE => locals.append(u32::from(gs.usage_page), data_u),
                LOCAL_USAGE_MIN => {
                    usage_min_page = u32::from(gs.usage_page);
                    have_usage_min = true;
                }
                LOCAL_USAGE_MAX => {}
                _ => {}
            }
        } else if item_type == TYPE_MAIN {
            match tag {
                MAIN_COLLECTION => {
                    coll_depth += 1;
                    let app = data_u == 0x01;
                    let mut last_page = u32::from(gs.usage_page);
                    let mut last_usage = 0u32;
                    if locals.count > 0 {
                        last_page = locals.page[locals.count - 1];
                        last_usage = locals.usage[locals.count - 1];
                    }
                    if app
                        && last_page == u32::from(USAGE_PAGE_GENERIC)
                        && last_usage == u32::from(USAGE_GENERIC_MOUSE)
                        && !in_mouse_collection
                    {
                        in_mouse_collection = true;
                        mouse_app_depth = coll_depth;
                        bit_cursor = 0;
                    }
                    locals.reset();
                    have_usage_min = false;
                }
                MAIN_END_COLLECTION => {
                    if in_mouse_collection && coll_depth == mouse_app_depth {
                        in_mouse_collection = false;
                        mouse_app_depth = 0;
                    }
                    coll_depth = coll_depth.saturating_sub(1);
                    locals.reset();
                    have_usage_min = false;
                }
                MAIN_INPUT => {
                    let is_constant = (data_u & 0x01) != 0;
                    if in_mouse_collection {
                        // The summary pass above already rejects an Input
                        // layout over MAX_INPUT_REPORT_BITS (it sums every
                        // Input item, a superset of this collection's), so
                        // this is defence in depth: past it, bit_cursor +
                        // bits fits the limit and nothing below saturates.
                        let Some(next_cursor) = add_input_bits(bit_cursor, gs.report_size, gs.report_count) else {
                            *out = DuetosUsbHidMouseLayout::default();
                            return false;
                        };
                        let bits = next_cursor - bit_cursor;
                        if !is_constant && gs.report_size > 0 && gs.report_size <= 32 {
                            let size = gs.report_size;
                            if have_usage_min && usage_min_page == u32::from(USAGE_PAGE_BUTTON) {
                                let button_bits = if bits > 32 { 32 } else { bits } as u8;
                                record_field(&mut out.buttons, bit_cursor, button_bits, false);
                            } else {
                                for field_index in 0..gs.report_count {
                                    let mut field_page = u32::from(gs.usage_page);
                                    let mut field_usage = 0u32;
                                    let local_index = field_index as usize;
                                    if local_index < locals.count {
                                        field_page = locals.page[local_index];
                                        field_usage = locals.usage[local_index];
                                    } else if locals.count > 0 {
                                        field_page = locals.page[locals.count - 1];
                                        field_usage = locals.usage[locals.count - 1];
                                    }
                                    let sub_offset = bit_cursor.saturating_add(field_index.saturating_mul(size));
                                    if field_page == u32::from(USAGE_PAGE_GENERIC) {
                                        if field_usage == USAGE_GENERIC_X {
                                            record_axis(&mut out.x, sub_offset, size as u8, &gs, data_u);
                                        } else if field_usage == USAGE_GENERIC_Y {
                                            record_axis(&mut out.y, sub_offset, size as u8, &gs, data_u);
                                        } else if field_usage == USAGE_GENERIC_WHEEL {
                                            record_axis(&mut out.wheel, sub_offset, size as u8, &gs, data_u);
                                        }
                                    } else if field_page == u32::from(USAGE_PAGE_CONSUMER)
                                        && field_usage == USAGE_CONSUMER_AC_PAN
                                    {
                                        record_axis(&mut out.h_tilt, sub_offset, size as u8, &gs, data_u);
                                    }
                                }
                            }
                        }
                        bit_cursor = next_cursor;
                        if out.report_size_bits < bit_cursor {
                            out.report_size_bits = bit_cursor;
                        }
                    }
                    locals.reset();
                    have_usage_min = false;
                }
                MAIN_OUTPUT | MAIN_FEATURE => {
                    locals.reset();
                    have_usage_min = false;
                }
                _ => {}
            }
        }

        off = data_end;
    }

    out.valid = out.x.present && out.y.present;
    out.valid
}

/// # Safety
///
/// Every non-null input pointer must remain readable for its paired length, and
/// every non-null output pointer must remain writable for its declared C type.
/// Input and output ranges must not alias for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn duetos_usbhid_extract_keyboard_layout(
    buf: *const u8,
    len: u32,
    out: *mut DuetosUsbHidKeyboardLayout,
) -> bool {
    let mut out_scope = ();
    let Some(out) = (unsafe { write_default(out, &mut out_scope) }) else {
        return false;
    };
    let buf_scope = ();
    let Some(desc) = (unsafe { descriptor_from_raw(buf, len, &buf_scope) }) else {
        return false;
    };
    // The summary pass rejects truncated and oversized descriptors.
    let mut summary = DuetosUsbHidReportSummary::default();
    // SAFETY: as in `duetos_usbhid_extract_mouse_layout`.
    if !unsafe { duetos_usbhid_parse_descriptor(buf, len, &mut summary) } {
        return false;
    }
    if let Some(layout) = keyboard_layout(desc) {
        *out = layout;
    }
    out.valid
}

// Position of a usage among the usages of one main item.
#[derive(Clone, Copy, Default)]
struct UsageCursor {
    count: u32,
    min: Option<(u32, bool)>,  // value, and whether it names its page
    last_page: Option<u16>,    // page a 32-bit usage named
    caps: Option<u32>,         // Caps Lock on the LED page
    caps_unpaged: Option<u32>, // Caps Lock if the main item is on the LED page
}

impl UsageCursor {
    // Adds the usages `first..=last`; bits 16 and up are the page when `paged`.
    fn add(&mut self, first: u32, last: u32, paged: bool) {
        self.last_page = if paged { Some((first >> 16) as u16) } else { None };
        let caps = if paged {
            (u32::from(USAGE_PAGE_LED) << 16) | USAGE_LED_CAPS_LOCK
        } else {
            USAGE_LED_CAPS_LOCK
        };
        if first > last {
            return;
        }
        if first <= caps && caps <= last {
            let at = self.count.saturating_add(caps - first);
            let slot = if paged { &mut self.caps } else { &mut self.caps_unpaged };
            slot.get_or_insert(at);
        }
        self.count = self.count.saturating_add((last - first).saturating_add(1));
    }

    fn page(&self, global_page: u16) -> u16 {
        self.last_page.unwrap_or(global_page)
    }

    fn caps_index(&self, global_page: u16) -> Option<u32> {
        if global_page == USAGE_PAGE_LED {
            self.caps.or(self.caps_unpaged)
        } else {
            self.caps
        }
    }
}

fn keyboard_layout(desc: &[u8]) -> Option<DuetosUsbHidKeyboardLayout> {
    let mut out = DuetosUsbHidKeyboardLayout::default();
    let mut gs = GlobalState::default();
    let mut stack = [GlobalState::default(); GLOBAL_STACK_MAX];
    let mut stack_depth = 0usize;
    let mut usages = UsageCursor::default();
    // Output bits so far, by report ID. MAX_INPUT_REPORT_BITS fits a u16.
    let mut output_bits = [0u16; 256];
    let mut key_report: Option<u8> = None;
    let mut several_key_reports = false;

    let mut off = 0usize;
    while off < desc.len() {
        let prefix = desc[off];
        if prefix == 0xFE {
            if !consume_long_item(desc, &mut off) {
                return None;
            }
            continue;
        }
        let data_size = item_size(prefix);
        let data_end = off.checked_add(1 + usize::from(data_size))?;
        let data = read_u_data(desc.get((off + 1)..data_end)?);
        off = data_end;

        match (item_type(prefix), item_tag(prefix)) {
            (TYPE_GLOBAL, GLOBAL_USAGE_PAGE) => gs.usage_page = data as u16,
            (TYPE_GLOBAL, GLOBAL_REPORT_SIZE) => gs.report_size = data,
            (TYPE_GLOBAL, GLOBAL_REPORT_COUNT) => gs.report_count = cap_report_count(data),
            (TYPE_GLOBAL, GLOBAL_REPORT_ID) => {
                if data == 0 || data > 0xFF {
                    return None;
                }
                gs.report_id = data;
                out.has_report_ids = true;
            }
            (TYPE_GLOBAL, GLOBAL_PUSH) => {
                if stack_depth < GLOBAL_STACK_MAX {
                    stack[stack_depth] = gs;
                    stack_depth += 1;
                }
            }
            (TYPE_GLOBAL, GLOBAL_POP) => {
                if stack_depth > 0 {
                    stack_depth -= 1;
                    gs = stack[stack_depth];
                }
            }
            (TYPE_LOCAL, LOCAL_USAGE) => usages.add(data, data, data_size == 4),
            (TYPE_LOCAL, LOCAL_USAGE_MIN) => usages.min = Some((data, data_size == 4)),
            (TYPE_LOCAL, LOCAL_USAGE_MAX) => {
                if let Some((first, paged)) = usages.min.take() {
                    usages.add(first, data, paged);
                }
            }
            (TYPE_MAIN, tag) => {
                let is_constant = (data & 0x01) != 0;
                let is_variable = (data & 0x02) != 0;
                let id = gs.report_id as u8;
                if tag == MAIN_INPUT && !is_constant && usages.page(gs.usage_page) == USAGE_PAGE_KEYBOARD {
                    several_key_reports |= key_report.is_some_and(|seen| seen != id);
                    key_report = Some(id);
                }
                if tag == MAIN_OUTPUT {
                    let start = u32::from(output_bits[usize::from(id)]);
                    output_bits[usize::from(id)] = add_input_bits(start, gs.report_size, gs.report_count)? as u16;
                    if let Some(index) = usages.caps_index(gs.usage_page) {
                        if !is_constant
                            && is_variable
                            && gs.report_size > 0
                            && index < gs.report_count
                            && !out.led_present
                        {
                            out.led_present = true;
                            out.led_report_id = id;
                            out.caps_lock_bit = (start + index * gs.report_size) as u16;
                        }
                    }
                }
                usages = UsageCursor::default();
            }
            _ => {}
        }
    }

    if !several_key_reports {
        out.key_report_id = key_report.unwrap_or(0);
    }
    if out.led_present {
        out.led_report_bytes = output_bits[usize::from(out.led_report_id)].div_ceil(8);
    }
    out.valid = true;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Boot-style mouse: X/Y as two signed 8-bit fields (16 bits), then a
    // Wheel Input item with Report Size `size` and a 4-byte Report Count.
    fn mouse_with_wheel(size: u8, count: u32) -> [u8; 37] {
        let c = count.to_le_bytes();
        [
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x09, 0x01, // Usage (Pointer)
            0xA1, 0x00, // Collection (Physical)
            0x09, 0x30, // Usage (X)
            0x09, 0x31, // Usage (Y)
            0x15, 0x81, // Logical Minimum (-127)
            0x25, 0x7F, // Logical Maximum (127)
            0x75, 0x08, // Report Size (8)
            0x95, 0x02, // Report Count (2)
            0x81, 0x06, // Input (Data, Var, Rel)
            0x09, 0x38, // Usage (Wheel)
            0x75, size, // Report Size
            0x97, c[0], c[1], c[2], c[3], // Report Count (4-byte)
            0x81, 0x06, // Input (Data, Var, Rel)
            0xC0, // End Collection
            0xC0, // End Collection
        ]
    }

    fn extract(desc: &[u8]) -> (bool, DuetosUsbHidMouseLayout) {
        let mut out = DuetosUsbHidMouseLayout::default();
        // SAFETY: `desc` is a live slice for the whole call and `out` is
        // a uniquely borrowed local; neither aliases the other.
        let ok = unsafe { duetos_usbhid_extract_mouse_layout(desc.as_ptr(), desc.len() as u32, &mut out) };
        (ok, out)
    }

    fn summarize(desc: &[u8]) -> (bool, DuetosUsbHidReportSummary) {
        let mut summary = DuetosUsbHidReportSummary::default();
        // SAFETY: as in `extract`.
        let ok = unsafe { duetos_usbhid_parse_descriptor(desc.as_ptr(), desc.len() as u32, &mut summary) };
        (ok, summary)
    }

    #[test]
    fn mouse_pass_caps_report_count_like_summary_pass() {
        // 0x10000 one-bit fields: above the count cap, so the observable
        // is the capped bit total (uncapped it would also blow the
        // Input-bits limit and be rejected).
        let desc = mouse_with_wheel(1, 0x1_0000);
        let (ok, out) = extract(&desc);
        assert!(ok);
        assert!(out.x.present && out.y.present && out.wheel.present);
        assert_eq!(out.wheel.bit_offset, 16);
        assert_eq!(out.report_size_bits, 16 + MAX_REPORT_COUNT);

        let (parsed, summary) = summarize(&desc);
        assert!(parsed);
        assert_eq!(summary.input_bits_total, out.report_size_bits);
    }

    #[test]
    fn mouse_pass_bounds_u32_max_report_count() {
        // Uncapped, this walks about 4.3e9 fields during enumeration.
        let desc = mouse_with_wheel(1, u32::MAX);
        let (ok, out) = extract(&desc);
        assert!(ok);
        assert_eq!(out.report_size_bits, 16 + MAX_REPORT_COUNT);
    }

    #[test]
    fn input_layout_at_limit_is_accepted() {
        // 16 + 8 * 4094 == 32768 bits: exactly MAX_INPUT_REPORT_BITS.
        let desc = mouse_with_wheel(8, 4094);
        let (parsed, summary) = summarize(&desc);
        assert!(parsed);
        assert_eq!(summary.input_bits_total, MAX_INPUT_REPORT_BITS);
        let (ok, out) = extract(&desc);
        assert!(ok);
        assert_eq!(out.report_size_bits, MAX_INPUT_REPORT_BITS);
    }

    #[test]
    fn input_layout_over_limit_is_rejected_by_both_passes() {
        // 16 + 8 * 4096 == 32784 bits: the same layout hid_gamepad.cpp's
        // kGamepadMaxInputReportBits check rejects.
        let desc = mouse_with_wheel(8, 4096);
        let (parsed, summary) = summarize(&desc);
        assert!(!parsed);
        assert!(!summary.parse_ok);
        let (ok, out) = extract(&desc);
        assert!(!ok);
        assert!(!out.valid);
    }

    #[test]
    fn huge_report_size_is_rejected_not_saturated() {
        // Report Size 0x00100000 * Report Count 0x1000 == 2^32: wraps a
        // u32 product to 0 and saturated before the limit.
        let desc = [
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x77, 0x00, 0x00, 0x10, 0x00, // Report Size (0x00100000)
            0x96, 0x00, 0x10, // Report Count (0x1000)
            0x81, 0x03, // Input (Const)
            0xC0, // End Collection
        ];
        let (parsed, _) = summarize(&desc);
        assert!(!parsed);
    }

    // One Input item with X and Y (16 bits each); `flags` is its data byte.
    #[rustfmt::skip] // one descriptor item per line
    fn xy_pointer(logical_max: [u8; 2], flags: u8) -> [u8; 22] {
        [
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x09, 0x30, // Usage (X)
            0x09, 0x31, // Usage (Y)
            0x15, 0x00, // Logical Minimum (0)
            0x26, logical_max[0], logical_max[1], // Logical Maximum
            0x75, 0x10, // Report Size (16)
            0x95, 0x02, // Report Count (2)
            0x81, flags, // Input
            0xC0, // End Collection
        ]
    }

    #[test]
    fn relative_bit_and_logical_range_are_recorded() {
        let abs = xy_pointer([0xFF, 0x7F], 0x02);
        let (ok, out) = extract(&abs);
        assert!(ok);
        assert!(out.x.is_absolute && out.y.is_absolute);
        assert!(!out.x.is_signed);
        assert_eq!((out.x.logical_min, out.x.logical_max), (0, 0x7FFF));

        let rel = xy_pointer([0xFF, 0x7F], 0x06);
        let (ok, out) = extract(&rel);
        assert!(ok);
        assert!(!out.x.is_absolute && !out.y.is_absolute);
    }

    #[test]
    fn logical_max_in_too_few_bytes_is_unsigned() {
        let desc = xy_pointer([0xFF, 0xFF], 0x02);
        let (ok, out) = extract(&desc);
        assert!(ok);
        assert_eq!(out.x.logical_max, 0xFFFF);
    }

    #[test]
    fn input_bits_helper_boundaries() {
        assert_eq!(add_input_bits(0, 8, 4096), Some(MAX_INPUT_REPORT_BITS));
        assert_eq!(add_input_bits(1, 8, 4096), None);
        assert_eq!(add_input_bits(16, 1, 4096), Some(16 + 4096));
        assert_eq!(add_input_bits(0, u32::MAX, MAX_REPORT_COUNT), None);
        assert_eq!(
            add_input_bits(MAX_INPUT_REPORT_BITS, 0, u32::MAX),
            Some(MAX_INPUT_REPORT_BITS)
        );
    }

    #[test]
    fn report_count_cap_boundaries() {
        assert_eq!(cap_report_count(0), 0);
        assert_eq!(cap_report_count(MAX_REPORT_COUNT), MAX_REPORT_COUNT);
        assert_eq!(cap_report_count(MAX_REPORT_COUNT + 1), MAX_REPORT_COUNT);
        assert_eq!(cap_report_count(u32::MAX), MAX_REPORT_COUNT);
    }

    fn keyboard(desc: &[u8]) -> (bool, DuetosUsbHidKeyboardLayout) {
        let mut out = DuetosUsbHidKeyboardLayout::default();
        // SAFETY: as in `extract`.
        let ok = unsafe { duetos_usbhid_extract_keyboard_layout(desc.as_ptr(), desc.len() as u32, &mut out) };
        (ok, out)
    }

    #[test]
    fn keyboard_light_has_its_own_report_and_bit() {
        let desc = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, // Keyboard application
            0x85, 0x01, 0x05, 0x07, 0x19, 0x04, 0x29, 0x0B, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // keys, ID 1
            0x85, 0x04, 0x95, 0x03, 0x91, 0x01, // three spare output bits, ID 4
            0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x95, 0x05, 0x91, 0x02, // five lights
            0xC0,
        ];
        let (ok, l) = keyboard(&desc);
        assert!(ok && l.has_report_ids && l.led_present);
        assert_eq!((l.key_report_id, l.led_report_id), (1, 4));
        assert_eq!((l.caps_lock_bit, l.led_report_bytes), (4, 1));
    }

    #[test]
    fn keyboard_light_as_single_usages() {
        // Usages before the page item, and 32-bit usages that name the page.
        let late_page = [0x09, 0x01, 0x09, 0x02, 0x05, 0x08, 0x75, 0x01, 0x95, 0x02, 0x91, 0x02];
        let paged = [
            0x05, 0x01, 0x0B, 0x01, 0x00, 0x08, 0x00, 0x0B, 0x02, 0x00, 0x08, 0x00, 0x75, 0x01, 0x95, 0x02, 0x91, 0x02,
        ];
        for desc in [&late_page[..], &paged[..]] {
            let (ok, l) = keyboard(desc);
            assert!(ok && l.led_present && !l.has_report_ids);
            assert_eq!((l.led_report_id, l.caps_lock_bit, l.led_report_bytes), (0, 1, 1));
        }
    }

    #[test]
    fn keyboard_without_a_usable_light() {
        // Constant, array, too few fields for Caps Lock, another page.
        for desc in [
            [0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x05, 0x91, 0x01],
            [0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x05, 0x91, 0x00],
            [0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x01, 0x91, 0x02],
            [0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x05, 0x91, 0x02],
        ] {
            let (ok, l) = keyboard(&desc);
            assert!(ok && !l.led_present);
        }
        // An output report past the size limit is refused, not wrapped.
        let huge = [
            0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x75, 0xFF, 0x96, 0x00, 0x10, 0x91, 0x02,
        ];
        let (ok, l) = keyboard(&huge);
        assert!(!ok && !l.valid && !l.led_present);
    }

    #[test]
    fn keys_in_two_reports_have_no_single_id() {
        let desc = [
            0x05, 0x07, 0x75, 0x08, 0x95, 0x06, 0x85, 0x01, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0x85, 0x03, 0x19, 0x00,
            0x29, 0x65, 0x81, 0x00,
        ];
        let (ok, l) = keyboard(&desc);
        assert!(ok && l.has_report_ids);
        assert_eq!(l.key_report_id, 0);
    }
}
