#pragma once

/*
 * DuetOS — minimal UEFI ABI types, Phase A.
 *
 * Hand-rolled. We do NOT depend on EDK2 or gnu-efi headers — the
 * project is freestanding and the type surface a v0 loader needs is
 * small enough that vendoring the relevant slice keeps the build
 * tree closed (no system include path, no third-party header rot).
 *
 * Scope of this header:
 *   - Primitive UEFI types (EFI_STATUS, EFI_HANDLE, EFI_GUID,
 *     CHAR16, etc.) per the UEFI 2.10 spec, §2.3.
 *   - The EFI System Table + Boot Services + Runtime Services
 *     structures, with ONLY the fields a Phase A loader uses.
 *     Padding fields are typed as `void*` placeholders so the
 *     struct layout matches the spec without each field's full
 *     prototype clogging this header.
 *   - The Simple Text Output protocol (`ConOut`), which is all
 *     Phase A needs to print a banner.
 *
 * UEFI calling convention is Microsoft x64 (RCX/RDX/R8/R9, no red
 * zone). The build invocation pins `-target x86_64-unknown-windows`
 * so plain function pointers in this header inherit the right ABI
 * automatically — no explicit `__attribute__((ms_abi))`.
 *
 * Phase B (full kernel handoff) will append: Loaded Image protocol,
 * Simple File System / File protocol, Graphics Output Protocol,
 * GetMemoryMap / ExitBootServices / AllocatePages from Boot
 * Services. None of those are wired here; the placeholder slots
 * are flagged `void*` with a comment so the reader knows the spec
 * shape is preserved.
 */

namespace duetos::boot::uefi
{

// ---------------------------------------------------------------
// Primitives. UEFI uses fixed-width types throughout; we mirror
// them in our own namespace rather than including <stdint.h> so
// the loader stays self-contained.
// ---------------------------------------------------------------

using UINT8 = unsigned char;
using UINT16 = unsigned short;
using UINT32 = unsigned int;
using UINT64 = unsigned long long;
using INT8 = signed char;
using INT16 = signed short;
using INT32 = signed int;
using INT64 = signed long long;

using BOOLEAN = UINT8;
using UINTN = UINT64; // x86_64 native word
using INTN = INT64;
using CHAR8 = char;
using CHAR16 = char16_t; // UCS-2 — UEFI strings are UCS-2 (binary-compatible with u16)

using EFI_HANDLE = void*;
using EFI_EVENT = void*;
using EFI_STATUS = UINTN;
using EFI_PHYSICAL_ADDRESS = UINT64;
using EFI_VIRTUAL_ADDRESS = UINT64;

// ---------------------------------------------------------------
// EFI_STATUS values. The high bit set marks an error; otherwise
// it's a warning or success.
// ---------------------------------------------------------------

inline constexpr EFI_STATUS EFI_SUCCESS = 0;
inline constexpr EFI_STATUS EFI_LOAD_ERROR = 0x8000000000000001ULL;
inline constexpr EFI_STATUS EFI_INVALID_PARAMETER = 0x8000000000000002ULL;
inline constexpr EFI_STATUS EFI_UNSUPPORTED = 0x8000000000000003ULL;
inline constexpr EFI_STATUS EFI_BUFFER_TOO_SMALL = 0x8000000000000005ULL;
inline constexpr EFI_STATUS EFI_OUT_OF_RESOURCES = 0x8000000000000009ULL;
inline constexpr EFI_STATUS EFI_NOT_FOUND = 0x800000000000000EULL;

// ---------------------------------------------------------------
// EFI_GUID — identifies every UEFI protocol. The UEFI spec
// publishes these as little-endian DCE/UUID-style. Phase A uses
// none, but the type is needed for Phase B's
// `BootServices->LocateProtocol`.
// ---------------------------------------------------------------

struct EFI_GUID
{
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8 Data4[8];
};

// ---------------------------------------------------------------
// EFI_TABLE_HEADER — every UEFI table starts with this.
// Signature + revision + size let the firmware validate the table
// before handing the pointer to a loader.
// ---------------------------------------------------------------

struct EFI_TABLE_HEADER
{
    UINT64 Signature;
    UINT32 Revision;
    UINT32 HeaderSize;
    UINT32 CRC32;
    UINT32 Reserved;
};

// ---------------------------------------------------------------
// EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL — `ConOut` and `StdErr` on the
// System Table point to this. We only call `OutputString` in
// Phase A; the rest are `void*` placeholders so the offsets match.
// ---------------------------------------------------------------

struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;

using EFI_TEXT_RESET = EFI_STATUS (*)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self, BOOLEAN extended);
using EFI_TEXT_STRING = EFI_STATUS (*)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self, CHAR16* str);

struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL
{
    EFI_TEXT_RESET Reset;
    EFI_TEXT_STRING OutputString;
    void* TestString;        // EFI_TEXT_TEST_STRING
    void* QueryMode;         // EFI_TEXT_QUERY_MODE
    void* SetMode;           // EFI_TEXT_SET_MODE
    void* SetAttribute;      // EFI_TEXT_SET_ATTRIBUTE
    void* ClearScreen;       // EFI_TEXT_CLEAR_SCREEN
    void* SetCursorPosition; // EFI_TEXT_SET_CURSOR_POSITION
    void* EnableCursor;      // EFI_TEXT_ENABLE_CURSOR
    void* Mode;              // EFI_SIMPLE_TEXT_OUTPUT_MODE*
};

// ---------------------------------------------------------------
// EFI_MEMORY_TYPE — passed to AllocatePool / AllocatePages so
// the firmware classifies the allocation. EfiLoaderData is the
// right pool for transient loader buffers (we own them until
// ExitBootServices, after which the firmware reclaims any
// EfiLoaderCode/EfiLoaderData not preserved by the OS).
// ---------------------------------------------------------------

enum EFI_MEMORY_TYPE : UINT32
{
    EfiReservedMemoryType = 0,
    EfiLoaderCode = 1,
    EfiLoaderData = 2,
    EfiBootServicesCode = 3,
    EfiBootServicesData = 4,
    EfiRuntimeServicesCode = 5,
    EfiRuntimeServicesData = 6,
    EfiConventionalMemory = 7,
    EfiUnusableMemory = 8,
    EfiACPIReclaimMemory = 9,
    EfiACPIMemoryNVS = 10,
    EfiMemoryMappedIO = 11,
    EfiMemoryMappedIOPortSpace = 12,
    EfiPalCode = 13,
    EfiPersistentMemory = 14,
};

enum EFI_ALLOCATE_TYPE : UINT32
{
    AllocateAnyPages = 0,
    AllocateMaxAddress = 1,
    AllocateAddress = 2,
    MaxAllocateType = 3,
};

// EFI_MEMORY_DESCRIPTOR — returned by BootServices->GetMemoryMap.
// NOTE: firmware may return `descriptor_size > sizeof(EFI_MEMORY_DESCRIPTOR)`
// (OVMF commonly uses 48 bytes). Always step by `descriptor_size` bytes.
struct EFI_MEMORY_DESCRIPTOR
{
    UINT32 Type;
    UINT32 Pad;
    EFI_PHYSICAL_ADDRESS PhysicalStart;
    EFI_VIRTUAL_ADDRESS VirtualStart;
    UINT64 NumberOfPages;
    UINT64 Attribute;
};

static_assert(sizeof(EFI_MEMORY_DESCRIPTOR) == 40, "EFI_MEMORY_DESCRIPTOR base size must be 40 bytes");

// ---------------------------------------------------------------
// EFI_BOOT_SERVICES — populated by the firmware before it hands
// control to a loader. Typed through LocateProtocol per UEFI 2.10 §4.4.
// ---------------------------------------------------------------

using EFI_ALLOCATE_PAGES = EFI_STATUS (*)(EFI_ALLOCATE_TYPE type, EFI_MEMORY_TYPE memory_type, UINTN pages,
                                          EFI_PHYSICAL_ADDRESS* memory);
using EFI_FREE_PAGES = EFI_STATUS (*)(EFI_PHYSICAL_ADDRESS memory, UINTN pages);
using EFI_GET_MEMORY_MAP = EFI_STATUS (*)(UINTN* memory_map_size, EFI_MEMORY_DESCRIPTOR* memory_map, UINTN* map_key,
                                          UINTN* descriptor_size, UINT32* descriptor_version);
using EFI_ALLOCATE_POOL = EFI_STATUS (*)(EFI_MEMORY_TYPE pool_type, UINTN size, void** out_buffer);
using EFI_FREE_POOL = EFI_STATUS (*)(void* buffer);
using EFI_HANDLE_PROTOCOL = EFI_STATUS (*)(EFI_HANDLE handle, EFI_GUID* protocol, void** out_interface);
using EFI_EXIT_BOOT_SERVICES = EFI_STATUS (*)(EFI_HANDLE image_handle, UINTN map_key);
using EFI_STALL = EFI_STATUS (*)(UINTN microseconds);
using EFI_LOCATE_PROTOCOL = EFI_STATUS (*)(EFI_GUID* protocol, void* registration, void** out_interface);

struct EFI_BOOT_SERVICES
{
    EFI_TABLE_HEADER Hdr;

    // Task priority services
    void* RaiseTPL;
    void* RestoreTPL;

    // Memory services
    EFI_ALLOCATE_PAGES AllocatePages;
    EFI_FREE_PAGES FreePages;
    EFI_GET_MEMORY_MAP GetMemoryMap;
    EFI_ALLOCATE_POOL AllocatePool;
    EFI_FREE_POOL FreePool;

    // Event & timer services
    void* CreateEvent;
    void* SetTimer;
    void* WaitForEvent;
    void* SignalEvent;
    void* CloseEvent;
    void* CheckEvent;

    // Protocol handler services
    void* InstallProtocolInterface;
    void* ReinstallProtocolInterface;
    void* UninstallProtocolInterface;
    EFI_HANDLE_PROTOCOL HandleProtocol;
    void* Reserved;
    void* RegisterProtocolNotify;
    void* LocateHandle;
    void* LocateDevicePath;
    void* InstallConfigurationTable;

    // Image services
    void* LoadImage;
    void* StartImage;
    void* Exit;
    void* UnloadImage;
    EFI_EXIT_BOOT_SERVICES ExitBootServices;

    // Misc services
    void* GetNextMonotonicCount;
    EFI_STALL Stall;
    void* SetWatchdogTimer;

    // DriverSupport services
    void* ConnectController;
    void* DisconnectController;

    // Open and Close Protocol services
    void* OpenProtocol;
    void* CloseProtocol;
    void* OpenProtocolInformation;

    // Library services
    void* ProtocolsPerHandle;
    void* LocateHandleBuffer;
    EFI_LOCATE_PROTOCOL LocateProtocol;
};

static_assert(sizeof(EFI_BOOT_SERVICES) == 328, "EFI_BOOT_SERVICES prefix size through LocateProtocol must be 328");

// ---------------------------------------------------------------
// EFI_CONFIGURATION_TABLE — firmware table directory referenced by
// EFI_SYSTEM_TABLE::ConfigurationTable. Used to locate ACPI RSDP.
// ---------------------------------------------------------------

struct EFI_CONFIGURATION_TABLE
{
    EFI_GUID VendorGuid;
    void* VendorTable;
};

static_assert(sizeof(EFI_CONFIGURATION_TABLE) == 24, "EFI_CONFIGURATION_TABLE must be 24 bytes");

// ACPI 2.0+ RSDP GUID: 8868E871-E4F1-11D3-BC22-0080C73C8881
inline constexpr EFI_GUID kEfiAcpi20TableGuid = {
    0x8868E871, 0xE4F1, 0x11D3, {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}};

// ACPI 1.0 RSDP GUID: EB9D2D30-2D88-11D3-9A16-0090273FC14D
inline constexpr EFI_GUID kEfiAcpiTableGuid = {
    0xEB9D2D30, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

// ---------------------------------------------------------------
// EFI_SYSTEM_TABLE — top-level handoff from firmware to loader.
// Pointer is in RDX on entry; firmware passes our image handle
// in RCX.
// ---------------------------------------------------------------

struct EFI_SYSTEM_TABLE
{
    EFI_TABLE_HEADER Hdr;
    CHAR16* FirmwareVendor;
    UINT32 FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    void* ConIn; // EFI_SIMPLE_TEXT_INPUT_PROTOCOL*
    EFI_HANDLE ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* ConOut;
    EFI_HANDLE StandardErrorHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* StdErr;
    void* RuntimeServices;
    EFI_BOOT_SERVICES* BootServices;
    UINTN NumberOfTableEntries;
    EFI_CONFIGURATION_TABLE* ConfigurationTable;
};

// ---------------------------------------------------------------
// Phase B.1 — protocol surface for locating + reading the kernel
// ELF on the boot device.
//
// Path the loader walks:
//   image_handle -+ HandleProtocol(EFI_LOADED_IMAGE_PROTOCOL_GUID)
//                 |     -> EFI_LOADED_IMAGE_PROTOCOL { DeviceHandle }
//                 v
//   DeviceHandle -+ HandleProtocol(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID)
//                 |     -> EFI_SIMPLE_FILE_SYSTEM_PROTOCOL { OpenVolume }
//                 v
//   OpenVolume() ->  root EFI_FILE_PROTOCOL { Open, Read, Close }
//                 v
//   root.Open(L"\\duetos-kernel.elf", READ)
//                 v
//   kernel EFI_FILE_PROTOCOL — Read into a buffer.
// ---------------------------------------------------------------

inline constexpr EFI_GUID kEfiLoadedImageProtocolGuid = {
    0x5B1B31A1, 0x9562, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

inline constexpr EFI_GUID kEfiSimpleFileSystemProtocolGuid = {
    0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

// EFI_LOADED_IMAGE_PROTOCOL — describes the running loader image.
// We only need `DeviceHandle` (the EFI_HANDLE of the volume the
// loader was loaded from); the rest are placeholders preserving
// offsets per UEFI 2.10 §9.1.
struct EFI_LOADED_IMAGE_PROTOCOL
{
    UINT32 Revision;
    EFI_HANDLE ParentHandle;
    EFI_SYSTEM_TABLE* SystemTable;
    EFI_HANDLE DeviceHandle; // <-- this is what we walk to FS protocol
    void* FilePath;          // EFI_DEVICE_PATH_PROTOCOL*
    void* Reserved;
    UINT32 LoadOptionsSize;
    void* LoadOptions;
    void* ImageBase;
    UINT64 ImageSize;
    EFI_MEMORY_TYPE ImageCodeType;
    EFI_MEMORY_TYPE ImageDataType;
    void* Unload; // EFI_IMAGE_UNLOAD
};

// File-mode flags for EFI_FILE_PROTOCOL.Open. We open RO.
inline constexpr UINT64 kEfiFileModeRead = 0x0000000000000001ULL;

struct EFI_FILE_PROTOCOL;

using EFI_FILE_OPEN = EFI_STATUS (*)(EFI_FILE_PROTOCOL* self, EFI_FILE_PROTOCOL** new_handle, CHAR16* file_name,
                                     UINT64 open_mode, UINT64 attributes);
using EFI_FILE_CLOSE = EFI_STATUS (*)(EFI_FILE_PROTOCOL* self);
using EFI_FILE_READ = EFI_STATUS (*)(EFI_FILE_PROTOCOL* self, UINTN* buffer_size, void* buffer);
using EFI_FILE_SET_POSITION = EFI_STATUS (*)(EFI_FILE_PROTOCOL* self, UINT64 position);

struct EFI_FILE_PROTOCOL
{
    UINT64 Revision;
    EFI_FILE_OPEN Open;
    EFI_FILE_CLOSE Close;
    void* Delete; // EFI_FILE_DELETE
    EFI_FILE_READ Read;
    void* Write;       // EFI_FILE_WRITE
    void* GetPosition; // EFI_FILE_GET_POSITION
    EFI_FILE_SET_POSITION SetPosition;
    void* GetInfo; // EFI_FILE_GET_INFO
    void* SetInfo; // EFI_FILE_SET_INFO
    void* Flush;   // EFI_FILE_FLUSH
};

struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

using EFI_SIMPLE_FS_OPEN_VOLUME = EFI_STATUS (*)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* self, EFI_FILE_PROTOCOL** out_root);

struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL
{
    UINT64 Revision;
    EFI_SIMPLE_FS_OPEN_VOLUME OpenVolume;
};

// ---------------------------------------------------------------
// Phase B.2 — Graphics Output Protocol (UEFI 2.10 §12.9).
// Optional: headless / serial-only boots proceed if absent.
// ---------------------------------------------------------------

inline constexpr EFI_GUID kEfiGraphicsOutputProtocolGuid = {
    0x9042A9DE, 0x23DC, 0x4A38, {0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A}};

enum EFI_GRAPHICS_PIXEL_FORMAT : UINT32
{
    PixelRedGreenBlueReserved8BitPerColor = 0,
    PixelBlueGreenRedReserved8BitPerColor = 1,
    PixelBitMask = 2,
    PixelBltOnly = 3,
    PixelFormatMax = 4,
};

struct EFI_PIXEL_BITMASK
{
    UINT32 RedMask;
    UINT32 GreenMask;
    UINT32 BlueMask;
    UINT32 ReservedMask;
};

struct EFI_GRAPHICS_OUTPUT_MODE_INFORMATION
{
    UINT32 Version;
    UINT32 HorizontalResolution;
    UINT32 VerticalResolution;
    EFI_GRAPHICS_PIXEL_FORMAT PixelFormat;
    EFI_PIXEL_BITMASK PixelInformation;
    UINT32 PixelsPerScanLine;
};

static_assert(sizeof(EFI_GRAPHICS_OUTPUT_MODE_INFORMATION) == 36, "GOP mode info must be 36 bytes");

struct EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE
{
    UINT32 MaxMode;
    UINT32 Mode;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* Info;
    UINTN SizeOfInfo;
    EFI_PHYSICAL_ADDRESS FrameBufferBase;
    UINTN FrameBufferSize;
};

struct EFI_GRAPHICS_OUTPUT_PROTOCOL
{
    void* QueryMode;
    void* SetMode;
    void* Blt;
    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE* Mode;
};

} // namespace duetos::boot::uefi
