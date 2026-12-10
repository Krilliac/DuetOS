/*
 * userland/libs/ole32_32/ole32_32_internal.h
 *
 * Private interface between the ole32_32 translation units:
 * ole32_32.c (exports, local class registry, in-proc servers) and
 * ole32_32_dcom.c (remote activation and the DCOM client proxies).
 * Plain cdecl, int-typed HRESULTs; nothing here is exported.
 */

#ifndef DUETOS_OLE32_32_INTERNAL_H
#define DUETOS_OLE32_32_INTERNAL_H

#include "ole32_32_clsreg.h"

/* Exported allocator (ole32_32.c). */
__declspec(dllexport) void* __stdcall CoTaskMemAlloc(unsigned cb);
__declspec(dllexport) void __stdcall CoTaskMemFree(void* pv);

/* Remote activation on the machine a COSERVERINFO names (the caller
 * has established it is not this machine and that the class context
 * allows CLSCTX_REMOTE_SERVER). `results` is the caller's MULTI_QI
 * array of `count` entries, already reset to {NULL, E_NOINTERFACE}.
 * Returns S_OK / CO_S_NOTALLINTERFACES / a failure HRESULT, with
 * RPC_S_SERVER_UNAVAILABLE (0x800706BA) for an unreachable host. */
int Ole32DcomCreateInstanceEx(const Ole32Guid* clsid, const void* server_info, unsigned count, void* results);

/* Remote CoGetClassObject: a proxy for `riid` on the remote class
 * object (MODE_GET_CLASS_OBJECT activation). */
int Ole32DcomGetClassObject(const Ole32Guid* clsid, const void* server_info, const Ole32Guid* riid, void** ppv);

/* Process-wide default authentication level (CoInitializeSecurity's
 * dwAuthnLevel). DuetOS DCOM speaks only RPC_C_AUTHN_LEVEL_NONE, so a
 * stricter default makes remote activation fail up front with
 * RPC_S_UNSUPPORTED_AUTHN_LEVEL instead of silently downgrading. */
void Ole32DcomSetDefaultAuthnLevel(unsigned level);

#endif /* DUETOS_OLE32_32_INTERNAL_H */
