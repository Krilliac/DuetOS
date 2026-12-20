// tests/host/fake_win/windows.h - minimal kernel32 shim so the freestanding
// userland/apps/smoke_common.h compiles and runs hosted. Records every
// console write and the exit code instead of touching a console.
#pragma once

#include <string>
#include <vector>

typedef void* HANDLE;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef long LONG;
#define STD_OUTPUT_HANDLE ((DWORD)-11)

struct FakeWin
{
    std::vector<std::string> writes;
    int exit_code = -1;
};
inline FakeWin g_fake_win;

inline HANDLE GetStdHandle(DWORD)
{
    return reinterpret_cast<HANDLE>(1);
}
inline BOOL WriteConsoleA(HANDLE, const void* buf, DWORD len, DWORD* written, void*)
{
    g_fake_win.writes.emplace_back(static_cast<const char*>(buf), len);
    if (written != nullptr)
        *written = len;
    return 1;
}
inline void ExitProcess(UINT code)
{
    g_fake_win.exit_code = static_cast<int>(code);
}
inline LONG InterlockedIncrement(volatile LONG* p)
{
    const LONG v = *p + 1;
    *p = v;
    return v;
}
