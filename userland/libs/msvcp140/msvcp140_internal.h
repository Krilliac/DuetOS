/*
 * userland/libs/msvcp140/msvcp140_internal.h
 *
 * DLL-internal declarations shared by msvcp140.c and msvcp140_throw.c, so both
 * translation units see one prototype for each cross-TU helper. Freestanding:
 * no kernel or libc headers. Not part of the DLL's export surface.
 */
#pragma once

#ifndef NORETURN
#define NORETURN __attribute__((noreturn))
#endif

/* SYS_HEAP_ALLOC / SYS_HEAP_FREE wrappers (msvcp140.c). */
void* msvcp_alloc(unsigned long long bytes);
void msvcp_free(void* p);

/* std::terminate path used when no exception can be raised. */
__declspec(dllexport) NORETURN void msvcp_terminate(void);

/* SYS_YIELD (msvcp140.c). */
void msvcp_yield(void);

/* The concurrency primitives' mutex type (defined and exported by msvcp140.c). */
struct DuetMtxImp;
__declspec(dllexport) int _Mtx_lock(struct DuetMtxImp* mtx);
__declspec(dllexport) int _Mtx_unlock(struct DuetMtxImp* mtx);
