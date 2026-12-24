/*
 * gui_basics -- a small interactive window for checking the Win32 GUI basics
 * by eye. It is built with the smoke PEs but is not part of the boot battery:
 * stage gui_basics.exe on a FAT volume and open it from Files.
 *
 *   window   red rectangle painted through BeginPaint + FillRect, blue one
 *            through a memory DC + FillRect + BitBlt
 *   Ctrl+S   accelerator; counts
 *   Ctrl+V   shows the clipboard text (CF_UNICODETEXT)
 *   Ctrl+T   TaskDialog with Yes / No; shows the answer
 *   Ctrl+M   popup menu [A,B] with X inserted at 0
 *
 * The monitor and work-area rectangles are read again on every paint, so a
 * mode change shows up after the next key.
 */
#include "smoke_common.h"

#include <commctrl.h>

#define ID_SAVE 1
#define ID_PASTE 2
#define ID_TASK 3
#define ID_MENU 4

static int g_saves;
static int g_paints;
static int g_monitor_wrong;
static int g_answer;
static HRESULT g_task_hr;
static char g_pasted[64] = "-";

static DWORD AppendInt(char* buf, DWORD len, DWORD cap, int v)
{
    char digits[12];
    int n = 0;
    unsigned u = (v < 0) ? 0u - (unsigned)v : (unsigned)v;
    do
    {
        digits[n++] = (char)('0' + u % 10u);
        u /= 10u;
    } while (u != 0u);
    if (v < 0)
        digits[n++] = '-';
    while (n > 0 && len + 1 < cap)
        buf[len++] = digits[--n];
    buf[len] = '\0';
    return len;
}

static DWORD AppendRect(char* buf, DWORD len, DWORD cap, const char* label, const RECT* r)
{
    len = SmokeAppend(buf, len, cap, label);
    len = AppendInt(buf, len, cap, r->left);
    len = SmokeAppend(buf, len, cap, ",");
    len = AppendInt(buf, len, cap, r->top);
    len = SmokeAppend(buf, len, cap, "-");
    len = AppendInt(buf, len, cap, r->right);
    len = SmokeAppend(buf, len, cap, ",");
    return AppendInt(buf, len, cap, r->bottom);
}

static void LogLine(const char* line)
{
    char out[160];
    DWORD len = SmokeAppend(out, 0, sizeof(out), "[gui_basics] ");
    len = SmokeAppend(out, len, sizeof(out), line);
    SmokeAppend(out, len, sizeof(out), "\r\n");
    SmokeOut(out);
}

static void Paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    char line[128];
    DWORD len;
    HDC dc = BeginPaint(hwnd, &ps);
    HBRUSH red = CreateSolidBrush(RGB(220, 30, 40));
    HBRUSH blue = CreateSolidBrush(RGB(30, 60, 220));
    RECT r = {20, 20, 180, 100};
    RECT client;
    GetClientRect(hwnd, &client);
    FillRect(dc, &client, (HBRUSH)(COLOR_WINDOW + 1));
    FillRect(dc, &r, red);

    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 160, 80);
    HGDIOBJ old = SelectObject(mem, bmp);
    RECT all = {0, 0, 160, 80};
    FillRect(mem, &all, blue);
    BitBlt(dc, 200, 20, 160, 80, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    DeleteObject(red);
    DeleteObject(blue);

    ++g_paints;
    MONITORINFO mi;
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY), &mi))
    {
        g_monitor_wrong = 1;
    }
    else
    {
        RECT screen = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
        if (mi.rcMonitor.left != 0 || mi.rcMonitor.top != 0 || mi.rcMonitor.right != screen.right ||
            mi.rcMonitor.bottom != screen.bottom)
            g_monitor_wrong = 1;
        len = AppendRect(line, 0, sizeof(line), "metrics ", &screen);
        len = AppendRect(line, len, sizeof(line), "  monitor ", &mi.rcMonitor);
        TextOutA(dc, 20, 120, line, (int)len);
        LogLine(line);
        len = AppendRect(line, 0, sizeof(line), "work ", &mi.rcWork);
        TextOutA(dc, 20, 140, line, (int)len);
        LogLine(line);
    }
    len = SmokeAppend(line, 0, sizeof(line), "Ctrl+S: ");
    len = AppendInt(line, len, sizeof(line), g_saves);
    len = SmokeAppend(line, len, sizeof(line), "  TaskDialog: ");
    len = AppendInt(line, len, sizeof(line), g_answer);
    len = SmokeAppend(line, len, sizeof(line), " hr ");
    len = AppendInt(line, len, sizeof(line), (int)g_task_hr);
    TextOutA(dc, 20, 160, line, (int)len);
    len = SmokeAppend(line, 0, sizeof(line), "Pasted: ");
    len = SmokeAppend(line, len, sizeof(line), g_pasted);
    TextOutA(dc, 20, 180, line, (int)len);
    EndPaint(hwnd, &ps);
}

static void Paste(HWND hwnd)
{
    if (!OpenClipboard(hwnd))
        return;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    const WCHAR* w = h ? (const WCHAR*)GlobalLock(h) : NULL;
    int i = 0;
    for (; w != NULL && w[i] != 0 && i < (int)sizeof(g_pasted) - 1; ++i)
        g_pasted[i] = (w[i] >= 0x20 && w[i] < 0x7F) ? (char)w[i] : '?';
    g_pasted[i] = '\0';
    if (w != NULL)
        GlobalUnlock(h);
    CloseClipboard();
    LogLine("pasted:");
    LogLine(g_pasted);
}

static void Ask(HWND hwnd)
{
    typedef HRESULT(WINAPI * TaskDialogFn)(HWND, HINSTANCE, PCWSTR, PCWSTR, PCWSTR, int, PCWSTR, int*);
    HMODULE dll = LoadLibraryA("comctl32.dll");
    TaskDialogFn ask = dll ? (TaskDialogFn)(void*)GetProcAddress(dll, "TaskDialog") : NULL;
    if (ask == NULL)
        return;
    LogLine("asking");
    g_answer = 0;
    g_task_hr = ask(hwnd, NULL, L"Unsaved changes", L"Do you want to save your changes?",
                    L"Your changes will be lost if you do not save them.", 0x2 | 0x4 /* Yes | No */, NULL, &g_answer);
    LogLine(g_answer == IDYES ? "answer Yes" : (g_answer == IDNO ? "answer No" : "no answer"));
}

static void ShowMenu(HWND hwnd)
{
    HMENU menu = CreatePopupMenu();
    AppendMenuA(menu, MF_STRING, 101, "A");
    AppendMenuA(menu, MF_STRING, 102, "B");
    InsertMenuA(menu, 0, MF_BYPOSITION | MF_STRING, 100, "X (inserted at 0)");
    POINT pt = {40, 60};
    ClientToScreen(hwnd, &pt);
    TrackPopupMenu(menu, TPM_RETURNCMD, pt.x, pt.y, 0, hwnd, NULL);
    DestroyMenu(menu);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l)
{
    switch (msg)
    {
    case WM_PAINT:
        Paint(hwnd);
        return 0;
    case WM_COMMAND:
        if (LOWORD(w) == ID_SAVE)
        {
            ++g_saves;
            LogLine("Ctrl+S");
        }
        else if (LOWORD(w) == ID_PASTE)
            Paste(hwnd);
        else if (LOWORD(w) == ID_TASK)
            Ask(hwnd);
        else if (LOWORD(w) == ID_MENU)
            ShowMenu(hwnd);
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcA(hwnd, msg, w, l);
    }
}

void __cdecl mainCRTStartup(void)
{
    ACCEL keys[] = {{FCONTROL | FVIRTKEY, 'S', ID_SAVE},
                    {FCONTROL | FVIRTKEY, 'V', ID_PASTE},
                    {FCONTROL | FVIRTKEY, 'T', ID_TASK},
                    {FCONTROL | FVIRTKEY, 'M', ID_MENU}};
    static WNDCLASSA wc; /* zeroed without a memset import */
    MSG msg;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = "GuiBasics";
    RegisterClassA(&wc);
    /* Import comctl32 the way real programs do: under emulation the loader
     * leaves it out of processes that do not. */
    InitCommonControls();
    HWND hwnd = CreateWindowExA(0, "GuiBasics", "GUI basics", WS_OVERLAPPEDWINDOW, 200, 120, 520, 280, NULL, NULL,
                                wc.hInstance, NULL);
    if (hwnd == NULL)
    {
        SmokeAbort("gui-basics", "no window");
    }
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    HACCEL accel = CreateAcceleratorTableA(keys, 4);
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        if (TranslateAcceleratorA(hwnd, accel, &msg))
            continue;
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    DestroyAcceleratorTable(accel);
    SmokeOut("[gui_basics] painted without InvalidateRect = ");
    SmokeExpect(g_paints > 0, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[gui_basics] monitor = metrics on every paint = ");
    SmokeExpect(g_paints > 0 && !g_monitor_wrong, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[gui_basics] done\r\n");
    SmokeExit();
}
