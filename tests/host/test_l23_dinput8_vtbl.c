/* L23 dinput8: IDirectInputDevice8 / IDirectInput8 vtables are pinned to the
 * slot order of the Windows SDK dinput.h, the device honours the acquire
 * state machine, and the residual methods behave honestly.
 *
 * Before the fix the device vtable had 31 entries, GetDeviceState sat at
 * slot 10 and SetDataFormat at slot 9, so a real GetDeviceState(256, buf)
 * call landed in SetDataFormat, and 17 slots were DX_HSTUB.
 *
 * Includes the shipping dinput8.c with its int-0x80 wrappers replaced by
 * mocks (DUETOS_DINPUT8_HOST_TEST). No test here allocates a device from
 * the heap: devices live on the stack. */
#include "w2a_c_check.h"

#include <stdint.h>

#define DUETOS_DINPUT8_HOST_TEST 1

static int g_key_down_vk = 0;
static long long di_gamepad_wire(unsigned int slot, void* wire)
{
    (void)slot;
    (void)wire;
    return -1; /* no pad */
}
static long long di_gamepad_rumble(unsigned int slot, unsigned int l, unsigned int r)
{
    (void)slot;
    (void)l;
    (void)r;
    return -1;
}
static unsigned long long di_now_ms(void)
{
    return 0;
}
static int dx_get_key_state(int vk)
{
    return vk == g_key_down_vk ? 0x8000 : 0;
}
static int dx_get_mouse_delta(void* out)
{
    (void)out;
    return 0;
}

#pragma GCC diagnostic ignored "-Wpedantic"
#define __declspec(x)
#include "../../userland/libs/dinput8/dinput8.c"
#undef __declspec

#define HR(x) ((HRESULT)(x##UL))

/* Method signatures as dinput.h declares them (This is the implementation
 * struct). UBSan makes a call through the wrong type fatal, so these also check
 * the DLL's parameter lists. */
typedef HRESULT (*FnQueryInterface)(DiDeviceImpl*, REFIID, void**);
typedef HRESULT (*FnNoArgs)(DiDeviceImpl*);                    /* Acquire, Unacquire */
typedef HRESULT (*FnEnum)(DiDeviceImpl*, void*, void*, DWORD); /* EnumObjects, EnumCreatedEffectObjects */
typedef HRESULT (*FnOneStruct)(DiDeviceImpl*, void*);          /* GetDeviceInfo, Escape, GetImageInfo */
typedef HRESULT (*FnGetDeviceState)(DiDeviceImpl*, DWORD, void*);
typedef HRESULT (*FnSetDataFormat)(DiDeviceImpl*, const void*);
typedef HRESULT (*FnSetEventNotification)(DiDeviceImpl*, HANDLE);
typedef HRESULT (*FnGetObjectInfo)(DiDeviceImpl*, void*, DWORD, DWORD);
typedef HRESULT (*FnRunControlPanel)(DiDeviceImpl*, HWND, DWORD);
typedef HRESULT (*FnInitialize)(DiDeviceImpl*, HMODULE, DWORD, REFIID);
typedef HRESULT (*FnSendDeviceData)(DiDeviceImpl*, DWORD, const void*, DWORD*, DWORD);
typedef HRESULT (*FnCreateDevice)(DiImpl*, REFIID, void**, void*);
typedef HRESULT (*FnGetDeviceStatus)(DiImpl*, REFIID);
typedef HRESULT (*FnDiRunControlPanel)(DiImpl*, HWND, DWORD);

static DiDeviceImpl* make_dev(DiDeviceImpl* d, UINT kind, UINT unicode)
{
    memset(d, 0, sizeof(*d));
    didev_init_vtbl_once();
    d->lpVtbl = g_didev_vtbl;
    d->refcount = 1;
    d->kind = kind;
    d->is_unicode = unicode;
    d->range_min = 0;
    d->range_max = 65535;
    return d;
}

static void test_slot_order(void)
{
    didev_init_vtbl_once();
    W2A_EXPECT(sizeof(g_didev_vtbl) / sizeof(void*) == 32);
    W2A_EXPECT(g_didev_vtbl[3] == (void*)didev_GetCapabilities);
    W2A_EXPECT(g_didev_vtbl[4] == (void*)didev_EnumObjects);
    W2A_EXPECT(g_didev_vtbl[5] == (void*)didev_GetProperty);
    W2A_EXPECT(g_didev_vtbl[6] == (void*)didev_SetProperty);
    W2A_EXPECT(g_didev_vtbl[7] == (void*)didev_Acquire);
    W2A_EXPECT(g_didev_vtbl[8] == (void*)didev_Unacquire);
    W2A_EXPECT(g_didev_vtbl[9] == (void*)didev_GetDeviceState);
    W2A_EXPECT(g_didev_vtbl[10] == (void*)didev_GetDeviceData);
    W2A_EXPECT(g_didev_vtbl[11] == (void*)didev_SetDataFormat);
    W2A_EXPECT(g_didev_vtbl[12] == (void*)didev_SetEventNotification);
    W2A_EXPECT(g_didev_vtbl[13] == (void*)didev_SetCooperativeLevel);
    W2A_EXPECT(g_didev_vtbl[14] == (void*)didev_GetObjectInfo);
    W2A_EXPECT(g_didev_vtbl[15] == (void*)didev_GetDeviceInfo);
    W2A_EXPECT(g_didev_vtbl[18] == (void*)didev_CreateEffect);
    W2A_EXPECT(g_didev_vtbl[23] == (void*)didev_EnumCreatedEffectObjects);
    W2A_EXPECT(g_didev_vtbl[25] == (void*)didev_Poll);
    W2A_EXPECT(g_didev_vtbl[31] == (void*)didev_GetImageInfo);
    for (int i = 0; i < 32; ++i)
    {
        W2A_EXPECT(g_didev_vtbl[i] != NULL);
        W2A_EXPECT(g_didev_vtbl[i] != DX_HSTUB);
    }
    di_init_vtbl_once();
    W2A_EXPECT(sizeof(g_di_vtbl) / sizeof(void*) == 11);
    for (int i = 0; i < 11; ++i)
    {
        W2A_EXPECT(g_di_vtbl[i] != NULL);
        W2A_EXPECT(g_di_vtbl[i] != DX_HSTUB);
    }
}

static void test_acquire_state_machine(void)
{
    DiDeviceImpl dev;
    unsigned char state[256];
    unsigned int fmt[6] = {24u, 16u, 2u, 256u, 0u, 0u};
    DiDeviceImpl* d = make_dev(&dev, kDiKindKeyboard, 1);
    void** vt = (void**)d->lpVtbl;

    /* GetDeviceState before Acquire. */
    W2A_EXPECT(((FnGetDeviceState)vt[9])(d, (DWORD)sizeof(state), state) == HR(0x8007000C));
    /* SetDataFormat(NULL) is E_POINTER, a short header is E_INVALIDARG. */
    W2A_EXPECT(((FnSetDataFormat)vt[11])(d, NULL) == DX_E_POINTER);
    {
        unsigned int bad[6] = {8u, 16u, 2u, 256u, 0u, 0u};
        W2A_EXPECT(((FnSetDataFormat)vt[11])(d, bad) == DX_E_INVALIDARG);
    }
    /* Acquire needs a data format. */
    W2A_EXPECT(((FnNoArgs)vt[7])(d) == DX_E_INVALIDARG);
    W2A_EXPECT(((FnSetDataFormat)vt[11])(d, fmt) == DX_S_OK);
    W2A_EXPECT(d->format_size == 256u);
    /* Unacquire when not acquired is DI_NOEFFECT (S_FALSE). */
    W2A_EXPECT(((FnNoArgs)vt[8])(d) == DX_S_FALSE);
    W2A_EXPECT(((FnNoArgs)vt[7])(d) == DX_S_OK);
    W2A_EXPECT(((FnSetDataFormat)vt[11])(d, fmt) == HR(0x800700AA)); /* DIERR_ACQUIRED */
    W2A_EXPECT(((FnSetEventNotification)vt[12])(d, (void*)1) == HR(0x800700AA));

    g_key_down_vk = 'A';
    memset(state, 0, sizeof(state));
    W2A_EXPECT(((FnGetDeviceState)vt[9])(d, (DWORD)sizeof(state), state) == DX_S_OK);
    W2A_EXPECT(state[0x1E] == 0x80);
    W2A_EXPECT(state[0x30] == 0);
    g_key_down_vk = 0;

    W2A_EXPECT(((FnNoArgs)vt[8])(d) == DX_S_OK);
    W2A_EXPECT(((FnGetDeviceState)vt[9])(d, (DWORD)sizeof(state), state) == HR(0x8007000C));

    /* SetEventNotification: polled device. */
    W2A_EXPECT(((FnSetEventNotification)vt[12])(d, (void*)1) == HR(0x00000002));
}

typedef struct
{
    unsigned count;
    unsigned stop_after;
    unsigned last_size;
} EnumCtx;

static int enum_cb(const void* inst, void* ctx)
{
    EnumCtx* c = (EnumCtx*)ctx;
    c->last_size = *(const unsigned int*)inst;
    ++c->count;
    return (c->stop_after != 0u && c->count >= c->stop_after) ? 0 : 1;
}

static void test_objects(void)
{
    DiDeviceImpl dev;
    EnumCtx c;
    DiDeviceImpl* d;
    void** vt;
    DiObjInstW w;
    DiObjInstA a;
    DuetDiDeviceInstanceW inst_w;

    d = make_dev(&dev, kDiKindMouse, 1);
    vt = (void**)d->lpVtbl;
    memset(&c, 0, sizeof(c));
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, 0u) == DX_S_OK);
    W2A_EXPECT(c.count == 11u);
    W2A_EXPECT(c.last_size == 576u);
    memset(&c, 0, sizeof(c));
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, DI_DIDFT_PSHBUTTON) == DX_S_OK);
    W2A_EXPECT(c.count == 8u);
    memset(&c, 0, sizeof(c));
    c.stop_after = 2u;
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, 0u) == DX_S_OK);
    W2A_EXPECT(c.count == 2u);
    W2A_EXPECT(((FnEnum)vt[4])(d, NULL, &c, 0u) == DX_E_INVALIDARG);

    /* GetObjectInfo by offset: lY is at offset 4. */
    memset(&w, 0, sizeof(w));
    w.dwSize = sizeof(w);
    W2A_EXPECT(((FnGetObjectInfo)vt[14])(d, &w, 4u, 1u) == DX_S_OK);
    W2A_EXPECT(w.dwOfs == 4u);
    W2A_EXPECT(w.dwType == (DI_DIDFT_RELAXIS | DI_DIDFT_MAKEINSTANCE(1)));
    W2A_EXPECT(w.tszName[0] == 'Y');
    memset(&w, 0, sizeof(w));
    w.dwSize = sizeof(w);
    W2A_EXPECT(((FnGetObjectInfo)vt[14])(d, &w, 200u, 1u) == HR(0x80070002));
    /* An A-sized struct on a W device is rejected. */
    memset(&a, 0, sizeof(a));
    a.dwSize = sizeof(a);
    W2A_EXPECT(((FnGetObjectInfo)vt[14])(d, &a, 4u, 1u) == DX_E_INVALIDARG);

    /* ANSI device uses the A layout. */
    d = make_dev(&dev, kDiKindMouse, 0);
    vt = (void**)d->lpVtbl;
    memset(&c, 0, sizeof(c));
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, 0u) == DX_S_OK);
    W2A_EXPECT(c.last_size == 316u);
    memset(&a, 0, sizeof(a));
    a.dwSize = sizeof(a);
    W2A_EXPECT(((FnGetObjectInfo)vt[14])(d, &a, 12u, 1u) == DX_S_OK);
    W2A_EXPECT(a.tszName[0] == 'B' && a.tszName[7] == '0');

    /* Keyboard and gamepad object counts. */
    d = make_dev(&dev, kDiKindKeyboard, 1);
    vt = (void**)d->lpVtbl;
    memset(&c, 0, sizeof(c));
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, 0u) == DX_S_OK);
    W2A_EXPECT(c.count > 50u);
    d = make_dev(&dev, kDiKindGamepad, 1);
    vt = (void**)d->lpVtbl;
    memset(&c, 0, sizeof(c));
    W2A_EXPECT(((FnEnum)vt[4])(d, (void*)enum_cb, &c, 0u) == DX_S_OK);
    W2A_EXPECT(c.count == 17u);
    memset(&w, 0, sizeof(w));
    w.dwSize = sizeof(w);
    W2A_EXPECT(((FnGetObjectInfo)vt[14])(d, &w, 48u, 1u) == DX_S_OK);
    W2A_EXPECT(w.dwType == (DI_DIDFT_PSHBUTTON | DI_DIDFT_MAKEINSTANCE(0)));

    /* GetDeviceInfo. */
    d = make_dev(&dev, kDiKindMouse, 1);
    vt = (void**)d->lpVtbl;
    memset(&inst_w, 0, sizeof(inst_w));
    inst_w.dwSize = sizeof(inst_w);
    W2A_EXPECT(((FnOneStruct)vt[15])(d, &inst_w) == DX_S_OK);
    W2A_EXPECT(inst_w.dwDevType == DUET_DI8DEVTYPE_MOUSE);
    inst_w.dwSize = 4u;
    W2A_EXPECT(((FnOneStruct)vt[15])(d, &inst_w) == DX_E_INVALIDARG);
    W2A_EXPECT(((FnOneStruct)vt[15])(d, NULL) == DX_E_POINTER);
}

static int fx_cb(void* fx, void* ctx)
{
    unsigned* n = (unsigned*)ctx;
    (void)fx;
    ++*n;
    return 1;
}

static void test_residual_slots(void)
{
    DiDeviceImpl dev;
    DiDeviceImpl* d = make_dev(&dev, kDiKindGamepad, 1);
    void** vt = (void**)d->lpVtbl;
    unsigned n = 0;
    DWORD io = 77;
    void* out = NULL;

    W2A_EXPECT(((FnRunControlPanel)vt[16])(d, NULL, 0u) == HR(0x80004001)); /* RunControlPanel */
    W2A_EXPECT(((FnInitialize)vt[17])(d, NULL, 0u, NULL) == DX_S_OK);       /* Initialize */
    W2A_EXPECT(((FnOneStruct)vt[24])(d, NULL) == HR(0x80004001));           /* Escape */
    W2A_EXPECT(((FnSendDeviceData)vt[26])(d, 0u, NULL, &io, 0u) == HR(0x80004001));
    W2A_EXPECT(io == 0);
    W2A_EXPECT(((FnOneStruct)vt[31])(d, NULL) == HR(0x80004001)); /* GetImageInfo */

    /* EnumCreatedEffectObjects walks live_fx[]. */
    d->live_fx[2] = (struct DiEffectImpl*)(void*)&n;
    d->live_fx[5] = (struct DiEffectImpl*)(void*)&n;
    W2A_EXPECT(((FnEnum)vt[23])(d, (void*)fx_cb, &n, 0u) == DX_S_OK);
    W2A_EXPECT(n == 2u);
    W2A_EXPECT(((FnEnum)vt[23])(d, (void*)fx_cb, &n, 1u) == DX_E_INVALIDARG);

    /* IDirectInput8 side: unknown GUID is not registered; no allocation happens. */
    {
        DiImpl di;
        DxGuid unknown = {0x12345678, 0x1111, 0x2222, {1, 2, 3, 4, 5, 6, 7, 8}};
        void** dvt;
        memset(&di, 0, sizeof(di));
        di_init_vtbl_once();
        di.lpVtbl = g_di_vtbl;
        di.refcount = 1;
        di.is_unicode = 1;
        dvt = (void**)di.lpVtbl;
        out = (void*)1;
        W2A_EXPECT(((FnCreateDevice)dvt[3])(&di, &unknown, &out, NULL) == HR(0x80040154));
        W2A_EXPECT(out == NULL);
        W2A_EXPECT(((FnCreateDevice)dvt[3])(&di, NULL, &out, NULL) == DX_E_POINTER);
        W2A_EXPECT(((FnCreateDevice)dvt[3])(&di, &kGUID_SysKeyboard, &out, (void*)1) == HR(0x80040110));
        W2A_EXPECT(((FnGetDeviceStatus)dvt[5])(&di, &unknown) == HR(0x80040154));
        W2A_EXPECT(((FnGetDeviceStatus)dvt[5])(&di, &kGUID_SysKeyboard) == DX_S_OK);
        W2A_EXPECT(((FnGetDeviceStatus)dvt[5])(&di, &kGUID_SysMouseEm) == DX_S_OK);
        W2A_EXPECT(((FnDiRunControlPanel)dvt[6])(&di, NULL, 0u) == HR(0x80004001));
    }
    /* The ANSI device IID is accepted by the device QueryInterface. */
    {
        DiDeviceImpl dev2;
        DiDeviceImpl* e = make_dev(&dev2, kDiKindKeyboard, 0);
        void* got = NULL;
        W2A_EXPECT(((FnQueryInterface)((void**)e->lpVtbl)[0])(e, &kIID_IDirectInputDevice8A, &got) == DX_S_OK);
        W2A_EXPECT(got == e);
    }
}

int main(void)
{
    test_slot_order();
    test_acquire_state_machine();
    test_objects();
    test_residual_slots();
    return w2a_finish("l23_dinput8_vtbl");
}
