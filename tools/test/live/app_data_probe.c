/*
 * app_data_probe.c - what a program started from Files may reach on disk.
 *
 * Reads data.txt beside itself, tries a file outside its folder, then loads
 * its settings from %APPDATA%, prints the run count found there and saves it
 * plus one. Start it twice from Files while signed in: the second run must
 * report runs=1. Nobody is signed in on the autologin image, so there it gets
 * no data folder and the save fails.
 * Every line goes to the serial console, prefix "[app-data-probe]".
 *
 * Build (any mingw-w64) and boot with it on the FAT32 disk:
 *   x86_64-w64-mingw32-gcc -O2 -nostdlib -ffreestanding -fno-builtin -Wl,-e,start \
 *       -o PROBE.EXE tools/test/live/app_data_probe.c -lkernel32
 *   DUETOS_STAGE_FILES="GAMES/PROBE/PROBE.EXE=PROBE.EXE" python3 tools/qemu/make-gpt-image.py nvme0.img
 */

#include <windows.h>

static void Say(const char* a, const char* b)
{
    char line[200];
    int n = 0;
    const char* parts[] = {"[app-data-probe] ", a, b, "\n"};
    for (int p = 0; p < 4; ++p)
        for (const char* s = parts[p]; *s && n < 199; ++s)
            line[n++] = *s;
    DWORD done = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)n, &done, 0);
}

static HANDLE Open(const char* path, DWORD access, DWORD how)
{
    return CreateFileA(path, access, FILE_SHARE_READ, 0, how, FILE_ATTRIBUTE_NORMAL, 0);
}

static void Try(const char* what, const char* path, DWORD access, DWORD how)
{
    HANDLE h = Open(path, access, how);
    Say(what, h != INVALID_HANDLE_VALUE ? "OPENED" : "refused");
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}

void start(void)
{
    static const char kSettings[] = "X:\\Users\\duetos\\AppData\\Roaming\\probe.ini";
    static char self[MAX_PATH]; // static: no memset to link against
    GetModuleFileNameA(0, self, sizeof(self));
    Say("module=", self);

    char text[2] = {'0', 0};
    DWORD got = 0;
    HANDLE h = Open(kSettings, GENERIC_READ, OPEN_EXISTING);
    if (h != INVALID_HANDLE_VALUE)
    {
        if (!ReadFile(h, text, 1, &got, 0) || got != 1)
            text[0] = '?';
        CloseHandle(h);
    }
    Say("runs=", text);

    static char beside[MAX_PATH + 16];
    int cut = 0;
    for (int i = 0; self[i]; ++i)
    {
        beside[i] = self[i];
        if (self[i] == '\\')
            cut = i + 1;
    }
    static const char kData[] = "data.txt";
    for (int i = 0; i < (int)sizeof(kData); ++i)
        beside[cut + i] = kData[i];
    Try("own data.txt, full path: ", beside, GENERIC_READ, OPEN_EXISTING);
    Try("own data.txt, relative: ", kData, GENERIC_READ, OPEN_EXISTING);
    Try("write beside itself: ", "X:\\GAMES\\PROBE\\new.txt", GENERIC_WRITE, CREATE_ALWAYS);
    Try("sibling folder: ", "X:\\GAMES\\OTHER\\data.txt", GENERIC_READ, OPEN_EXISTING);
    Try("dot-dot: ", "X:\\GAMES\\PROBE\\..\\OTHER\\data.txt", GENERIC_READ, OPEN_EXISTING);

    text[0] = (char)(text[0] >= '0' && text[0] < '9' ? text[0] + 1 : '1');
    h = Open(kSettings, GENERIC_WRITE, CREATE_ALWAYS);
    DWORD put = 0;
    const BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, text, 1, &put, 0) && put == 1;
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    Say("save: ", ok ? "ok" : "FAILED");
    ExitProcess(0);
}
