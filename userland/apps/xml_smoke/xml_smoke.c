/*
 * xml_smoke — exercise MSXML COM-based parsing surface.
 *
 *   CoCreateInstance(CLSID_DOMDocument)
 *
 * v0: MSXML is not implemented; the call should fail cleanly
 * with CLASS_E_CLASSNOTAVAILABLE rather than trap.
 */
#include "smoke_common.h"
#include <objbase.h>

static const CLSID kClsidDomDocument = {0x88d96a05, 0xf192, 0x11d4, {0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5}};
static const IID kIidIUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[xml_smoke] starting\r\n");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    SmokeOut("[xml_smoke] CoInitializeEx       = ");
    SmokeExpect(SUCCEEDED(hr), "PASS\r\n", "FAIL\r\n");

    void* p = NULL;
    hr = CoCreateInstance(&kClsidDomDocument, NULL, CLSCTX_INPROC_SERVER, &kIidIUnknown, &p);
    SmokeOut("[xml_smoke] CoCreateInstance(DOM) = ");
    SmokeExpect(FAILED(hr), "PASS (failed cleanly)\r\n", "FAIL\r\n");

    CoUninitialize();
    SmokeOut("[xml_smoke] done\r\n");
    SmokeFinish("ring3-xml-smoke");
}
