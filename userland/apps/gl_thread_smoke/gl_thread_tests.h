/*
 * gl_thread_tests.h - which thread has an OpenGL context, end to end.
 *
 * Shared by gl_thread_smoke.c (x86_64) and ../pe32_gl_thread/pe32_gl_thread.c
 * (i386): both OpenGL DLLs keep the current context in the thread environment
 * block, hold it with a kernel mutex, and wait for each other in the kernel
 * (userland/libs/common/duet_gl_thread.h). Host tests replace those three
 * parts, so only this program runs the real ones.
 * The including file defines GL_TAG, the prefix of its result lines.
 *
 * The contexts have no window: this OpenGL then draws into 640x480 pixels of
 * its own, which glReadPixels reads.
 */
#ifndef DUETOS_GL_THREAD_TESTS_H
#define DUETOS_GL_THREAD_TESTS_H

#include "smoke_common.h"

#include <GL/gl.h>

#define CHECK(cond, name) SmokeExpect(cond, GL_TAG name " = PASS\r\n", GL_TAG name " = FAIL\r\n")

/* A bound for every wait, so that a defect prints a FAIL line. */
#define GL_WAIT_MS 60000u

static void ClearTo(float r, float g, float b)
{
    glClearColor(r, g, b, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
}

/* The pixel at the lower left as 0xRRGGBB. */
static DWORD Pixel(void)
{
    BYTE p[4] = {1, 2, 3, 4};
    glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, p);
    return ((DWORD)p[0] << 16) | ((DWORD)p[1] << 8) | p[2];
}

static int RunThread(LPTHREAD_START_ROUTINE start, void* arg)
{
    HANDLE t = CreateThread(0, 0, start, arg, 0, 0);
    if (t == NULL)
        return 0;
    const int ended = WaitForSingleObject(t, GL_WAIT_MS) == WAIT_OBJECT_0;
    CloseHandle(t);
    return ended;
}

typedef struct Holder
{
    HGLRC taken; /* current on the main thread */
    HGLRC mine;
    HANDLE has_it;
    HANDLE end;
    BOOL started_without;
    BOOL refused;
    BOOL took;
} Holder;

/* Takes `mine`, draws, and ends without giving it back. */
static DWORD WINAPI HoldAndEnd(LPVOID arg)
{
    Holder* h = (Holder*)arg;
    h->started_without = wglGetCurrentContext() == NULL;
    SetLastError(0);
    h->refused = !wglMakeCurrent(NULL, h->taken) && GetLastError() == ERROR_BUSY && wglGetCurrentContext() == NULL;
    h->took = wglMakeCurrent(NULL, h->mine) && wglGetCurrentContext() == h->mine;
    ClearTo(1.0f, 0.0f, 0.0f);
    SetEvent(h->has_it);
    WaitForSingleObject(h->end, GL_WAIT_MS);
    return 0;
}

static void TestEndedThread(HGLRC a, HGLRC b)
{
    Holder h;
    h.taken = a;
    h.mine = b;
    h.has_it = CreateEventW(0, TRUE, FALSE, 0);
    h.end = CreateEventW(0, TRUE, FALSE, 0);
    h.started_without = FALSE;
    h.refused = FALSE;
    h.took = FALSE;
    CHECK(wglMakeCurrent(NULL, a) && wglGetCurrentContext() == a, "main-makes-current");
    ClearTo(0.0f, 0.0f, 1.0f);
    HANDLE t = CreateThread(0, 0, HoldAndEnd, &h, 0, 0);
    CHECK(t != NULL && WaitForSingleObject(h.has_it, GL_WAIT_MS) == WAIT_OBJECT_0, "thread-runs");
    CHECK(h.started_without, "new-thread-has-none");
    CHECK(h.refused, "busy-context-refused");
    CHECK(h.took, "thread-takes-free-context");
    SetLastError(0);
    CHECK(!wglMakeCurrent(NULL, b) && GetLastError() == ERROR_BUSY && wglGetCurrentContext() == a,
          "main-keeps-its-own");
    SetLastError(0);
    CHECK(!wglDeleteContext(b) && GetLastError() == ERROR_BUSY, "busy-context-not-deleted");
    CHECK(Pixel() == 0x0000FFu, "drawing-stays-apart");
    SetEvent(h.end);
    CHECK(WaitForSingleObject(t, GL_WAIT_MS) == WAIT_OBJECT_0, "thread-ended");
    CloseHandle(t);
    CloseHandle(h.has_it);
    CloseHandle(h.end);
    /* The mutex was given up by the kernel, and the drawing is still there. */
    CHECK(wglMakeCurrent(NULL, b) && wglGetCurrentContext() == b && Pixel() == 0xFF0000u, "ended-thread-loses-it");
    CHECK(wglMakeCurrent(NULL, NULL) && wglGetCurrentContext() == NULL, "main-gives-back");
}

typedef struct Relay
{
    HGLRC rc;
    DWORD seen;
    BOOL ok;
} Relay;

/* One of a row of threads that each take the context the last one died with.
 * Their thread blocks are likely the same page. */
static DWORD WINAPI TakeAndExit(LPVOID arg)
{
    Relay* r = (Relay*)arg;
    r->ok = r->ok && wglGetCurrentContext() == NULL && wglMakeCurrent(NULL, r->rc) && Pixel() == r->seen;
    r->seen = (r->seen == 0x00FF00u) ? 0xFFFFFFu : 0x00FF00u;
    ClearTo(r->seen == 0xFFFFFFu ? 1.0f : 0.0f, 1.0f, r->seen == 0xFFFFFFu ? 1.0f : 0.0f);
    ExitThread(0);
    return 0;
}

static void TestRelay(HGLRC rc)
{
    Relay r;
    int ended = 0;
    r.rc = rc;
    r.seen = 0xFF0000u; /* from TestEndedThread */
    r.ok = TRUE;
    for (int i = 0; i < 6; ++i)
        ended += RunThread(TakeAndExit, &r);
    CHECK(ended == 6 && r.ok, "six-threads-in-turn");
}

typedef struct Painter
{
    HGLRC rc;
    volatile LONG started;
    volatile LONG done;
    volatile LONG made; /* how often the main thread made lists */
    BOOL ok;
} Painter;

/* Each draw holds the lock of the objects shared, for many pixels long. Draws
 * on until the main thread has had the lock a few times: on a fast machine 40
 * draws can be over before the main thread runs again. */
static DWORD WINAPI Paint(LPVOID arg)
{
    static const float corners[6] = {-1.0f, -1.0f, 3.0f, -1.0f, -1.0f, 3.0f};
    Painter* p = (Painter*)arg;
    p->ok = wglMakeCurrent(NULL, p->rc);
    glViewport(0, 0, 128, 128);
    glVertexPointer(2, GL_FLOAT, 0, corners);
    glEnableClientState(GL_VERTEX_ARRAY);
    glColor3f(1.0f, 1.0f, 0.0f);
    ClearTo(0.0f, 0.0f, 0.0f);
    InterlockedExchange(&p->started, 1);
    const DWORD begin = GetTickCount();
    for (int i = 0; i < 40 || (p->made < 4 && GetTickCount() - begin < GL_WAIT_MS); ++i)
        glDrawArrays(GL_TRIANGLES, 0, 3);
    p->ok = p->ok && Pixel() == 0xFFFF00u && glGetError() == GL_NO_ERROR;
    wglMakeCurrent(NULL, NULL);
    InterlockedExchange(&p->done, 1);
    return 0;
}

/* Making and deleting lists needs that lock alone, so each side sleeps in the
 * kernel until the other wakes it. */
static void TestLockWaits(HGLRC a, HGLRC b)
{
    Painter p;
    int whole = 1;
    p.rc = b;
    p.started = 0;
    p.done = 0;
    p.made = 0;
    p.ok = FALSE;
    CHECK(wglShareLists(a, b), "share-lists");
    CHECK(wglMakeCurrent(NULL, a), "main-takes-its-own");
    HANDLE t = CreateThread(0, 0, Paint, &p, 0, 0);
    const DWORD begin = GetTickCount();
    while (t != NULL && p.done == 0 && GetTickCount() - begin < GL_WAIT_MS)
    {
        if (p.started == 0)
        {
            Sleep(1);
            continue;
        }
        const GLuint name = glGenLists(3);
        whole = whole && name != 0 && glIsList(name + 2u);
        glDeleteLists(name, 3);
        InterlockedIncrement(&p.made);
    }
    CHECK(t != NULL && WaitForSingleObject(t, GL_WAIT_MS) == WAIT_OBJECT_0 && p.ok, "painter-finishes");
    CHECK(p.made > 0 && whole, "lists-made-meanwhile");
    CloseHandle(t);
    CHECK(wglMakeCurrent(NULL, NULL), "main-gives-back-again");
}

static void RunGlThreadTests(void)
{
    HGLRC a = wglCreateContext(NULL);
    HGLRC b = wglCreateContext(NULL);
    if (!CHECK(a != NULL && b != NULL, "create-contexts"))
        return;
    TestEndedThread(a, b);
    TestRelay(b);
    TestLockWaits(a, b);
    CHECK(wglDeleteContext(a) && wglDeleteContext(b), "delete-contexts");
    SetLastError(0);
    CHECK(!wglMakeCurrent(NULL, b) && GetLastError() == ERROR_INVALID_HANDLE, "deleted-context-refused");
}

#endif
