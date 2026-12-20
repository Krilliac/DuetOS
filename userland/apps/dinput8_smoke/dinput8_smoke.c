/*
 * dinput8_smoke -- exercise dinput8.dll DirectInput8Create + a keyboard device
 * through the real IDirectInputDevice8 vtable slot order (dinput.h):
 *   slot 4  EnumObjects          slot 7  Acquire        slot 8  Unacquire
 *   slot 9  GetDeviceState       slot 11 SetDataFormat  slot 13 SetCooperativeLevel
 *   slot 15 GetDeviceInfo
 * GetDeviceState before Acquire must fail with DIERR_NOTACQUIRED, and a GUID
 * that names no device must fail with DIERR_DEVICENOTREG.
 */
#include "smoke_common.h"

extern long DirectInput8Create(HMODULE inst, DWORD ver, const GUID* riid, void** out, void* unk);

static const GUID kIidDi = {0xbf798031, 0x483a, 0x4da2, {0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00}};
/* GUID_SysKeyboard = {6f1d2b61-d5a0-11cf-bfc7-444553540000} */
static const GUID kGuidSysKeyboard = {0x6f1d2b61, 0xd5a0, 0x11cf, {0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}};

#define SMOKE_DIERR_NOTACQUIRED 0x8007000CUL
#define SMOKE_DIERR_DEVICENOTREG 0x80040154UL

/* One step row, "[dinput8_smoke] <step> = PASS|FAIL", in a single console
 * write (a split label + verdict can interleave with another process's
 * output), counted through SmokeExpect. */
static void StepVerdictImpl(const char* label, int ok)
{
    char line[96];
    const DWORD n = SmokeAppend(line, 0, (DWORD)sizeof(line), label);
    SmokeAppend(line, n, (DWORD)sizeof(line), ok ? "PASS\r\n" : "FAIL\r\n");
    SmokeExpect(ok, line, line);
}
#define StepVerdict(label, cond) StepVerdictImpl((label), (cond) ? 1 : 0)

static int g_object_count = 0;

static int __stdcall CountObjectCb(const void* inst, void* ctx)
{
    (void)inst;
    (void)ctx;
    ++g_object_count;
    return 1; /* DIENUM_CONTINUE */
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dinput8_smoke] starting\r\n");

    void* di = NULL;
    long hr = DirectInput8Create(NULL, 0x800, &kIidDi, &di, NULL);
    StepVerdict("[dinput8_smoke] DirectInput8Create  = ", (hr == 0 && di));
    if (!di)
    {
        SmokeAbort("ring3-dinput8-smoke", "create");
    }

    void** di_vt = *(void***)di;

    /* slot 3 = CreateDevice: a GUID that is not a device is not registered. */
    void* dev = NULL;
    typedef long (*PFN_CreateDev)(void*, const GUID*, void**, void*);
    hr = ((PFN_CreateDev)di_vt[3])(di, &kIidDi, &dev, NULL);
    StepVerdict("[dinput8_smoke] CreateDevice(bad)   = ",
                ((unsigned long)hr == SMOKE_DIERR_DEVICENOTREG && dev == NULL));

    hr = ((PFN_CreateDev)di_vt[3])(di, &kGuidSysKeyboard, &dev, NULL);
    StepVerdict("[dinput8_smoke] CreateDevice(kbd)   = ", (hr == 0 && dev));
    if (!dev)
    {
        SmokeAbort("ring3-dinput8-smoke", "createdevice");
    }

    void** dev_vt = *(void***)dev;

    /* slot 9 = GetDeviceState: not acquired yet. */
    BYTE state[256];
    typedef long (*PFN_GDS)(void*, DWORD, void*);
    hr = ((PFN_GDS)dev_vt[9])(dev, sizeof(state), state);
    StepVerdict("[dinput8_smoke] GetState(unacq)     = ", ((unsigned long)hr == SMOKE_DIERR_NOTACQUIRED));

    /* slot 11 = SetDataFormat: DIDATAFORMAT {dwSize 24, dwObjSize 16, DIDF_RELAXIS, dwDataSize 256, 0, NULL}. */
    DWORD fmt[6] = {24, 16, 2, 256, 0, 0};
    typedef long (*PFN_SDF)(void*, const void*);
    hr = ((PFN_SDF)dev_vt[11])(dev, fmt);
    StepVerdict("[dinput8_smoke] SetDataFormat       = ", (hr == 0));

    /* slot 13 = SetCooperativeLevel(hwnd, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE). */
    typedef long (*PFN_SCL)(void*, HWND, DWORD);
    hr = ((PFN_SCL)dev_vt[13])(dev, NULL, 0x0000000A);
    StepVerdict("[dinput8_smoke] SetCooperativeLevel = ", (hr == 0));

    /* slot 7 = Acquire */
    typedef long (*PFN_Acq)(void*);
    hr = ((PFN_Acq)dev_vt[7])(dev);
    StepVerdict("[dinput8_smoke] Acquire             = ", (hr == 0));

    /* slot 9 = GetDeviceState */
    hr = ((PFN_GDS)dev_vt[9])(dev, sizeof(state), state);
    StepVerdict("[dinput8_smoke] GetDeviceState      = ", (hr == 0));

    /* slot 15 = GetDeviceInfo (DIDEVICEINSTANCEW is 1100 bytes). */
    DWORD info[1100 / 4];
    for (int i = 0; i < 1100 / 4; ++i)
        info[i] = 0;
    info[0] = 1100;
    typedef long (*PFN_GDI)(void*, void*);
    hr = ((PFN_GDI)dev_vt[15])(dev, info);
    StepVerdict("[dinput8_smoke] GetDeviceInfo       = ",
                (hr == 0 && (info[9] & 0xFF) == 0x13 /* DI8DEVTYPE_KEYBOARD */));

    /* slot 4 = EnumObjects */
    typedef long (*PFN_EO)(void*, void*, void*, DWORD);
    hr = ((PFN_EO)dev_vt[4])(dev, (void*)CountObjectCb, NULL, 0);
    StepVerdict("[dinput8_smoke] EnumObjects         = ", (hr == 0 && g_object_count > 0));

    /* slot 8 = Unacquire */
    hr = ((PFN_Acq)dev_vt[8])(dev);
    StepVerdict("[dinput8_smoke] Unacquire           = ", (hr == 0));

    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)dev_vt[2])(dev);
    ((PFN_Rel)di_vt[2])(di);

    SmokeOut("[dinput8_smoke] done\r\n");
    SmokeFinish("ring3-dinput8-smoke");
}
