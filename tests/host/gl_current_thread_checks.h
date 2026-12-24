/* tests/host/gl_current_thread_checks.h -- the checks shared by
 * test_gl_current_thread64.c and test_gl_current_thread32.c: the current OpenGL
 * context belongs to the thread that made it current.
 *
 * The includer brings the DLL source, gl_host_threads.h and:
 *   GL_TEST_NAME      the test's name
 *   GL_TEST_CONTEXTS  contexts a process can have (8, 4)
 *   g_fail_alloc_at   > 0: that allocation from now on fails, once
 *   g_live_allocs     allocations not freed yet
 * Numbers are the published GL and Win32 values. */
#include <pthread.h>

enum
{
    kSide = 8,
    kRgba = 0x1908,
    kUbyte = 0x1401,
    kTriangles = 4,
    kTriStrip = 5,
    kQuads = 7,
    kTexture2d = 0x0DE1,
    kErrorBusy = 170,
};

static HDC dc_of(int i)
{
    return (HDC)(size_t)(0x10 + i);
}

/* --- Two threads that take turns --- */

static pthread_mutex_t g_turn_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_turn_cond = PTHREAD_COND_INITIALIZER;
static int g_turn = 0;

/* Wait until step `n` is due. */
static void at_step(int n)
{
    pthread_mutex_lock(&g_turn_lock);
    while (g_turn < n)
        pthread_cond_wait(&g_turn_cond, &g_turn_lock);
    pthread_mutex_unlock(&g_turn_lock);
}

static void next_step(int n)
{
    pthread_mutex_lock(&g_turn_lock);
    g_turn = n;
    pthread_cond_broadcast(&g_turn_cond);
    pthread_mutex_unlock(&g_turn_lock);
}

typedef void* (*ThreadFn)(void*);

static void run_thread(ThreadFn fn, void* arg)
{
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, fn, arg) == 0);
    pthread_join(t, NULL);
}

/* --- Drawing --- */

/* 1 when every pixel of the current context's target is r, g, b. */
static int target_is(int r, int g, int b)
{
    unsigned char px[kSide * kSide * 4];
    memset(px, 0x5A, sizeof(px));
    glReadPixels(0, 0, kSide, kSide, kRgba, kUbyte, px);
    for (int i = 0; i < kSide * kSide; ++i)
        if (px[4 * i] != r || px[4 * i + 1] != g || px[4 * i + 2] != b)
            return 0;
    return 1;
}

static void clear_to(float r, float g, float b)
{
    glViewport(0, 0, kSide, kSide);
    glClearColor(r, g, b, 1.0f);
    glClear(0x4000 /* GL_COLOR_BUFFER_BIT */);
}

/* The whole target, drawn as a strip of `n` vertices that has an area only at
 * its end: a vertex of another thread's shape in between is seen. */
static void fill_with_strip(int n)
{
    glBegin(kTriStrip);
    for (int i = 0; i < n; ++i)
        glVertex2f((i / 2 < n / 2 - 1) ? -1.0f : 1.0f, (i & 1) ? -1.0f : 1.0f);
    glEnd();
}

static void draw_textured_quad(void)
{
    static const float corner[4][2] = {{-1, -1}, {1, -1}, {1, 1}, {-1, 1}};
    glColor3f(1.0f, 1.0f, 1.0f);
    glBegin(kQuads);
    for (int i = 0; i < 4; ++i)
    {
        glTexCoord2f(corner[i][0] * 0.5f + 0.5f, corner[i][1] * 0.5f + 0.5f);
        glVertex2f(corner[i][0], corner[i][1]);
    }
    glEnd();
}

static void upload_solid(int side, unsigned char r, unsigned char g, unsigned char b)
{
    unsigned char px[16 * 16 * 4];
    for (int i = 0; i < side * side; ++i)
    {
        px[4 * i] = r;
        px[4 * i + 1] = g;
        px[4 * i + 2] = b;
        px[4 * i + 3] = 255;
    }
    glTexImage2D(kTexture2d, 0, kRgba, side, side, 0, kRgba, kUbyte, px);
}

/* --- One context a thread --- */

static HGLRC g_a, g_b;

static void* other_thread(void* arg)
{
    (void)arg;
    gl_host_thread_enter(1);
    /* A new thread has no current context, whatever the main thread has. */
    W2A_EXPECT(wglGetCurrentContext() == NULL);
    W2A_EXPECT(wglGetCurrentDC() == NULL);
    clear_to(1.0f, 1.0f, 1.0f); /* nothing to draw into: no effect */
    W2A_EXPECT(wglMakeCurrent(dc_of(1), g_b) == 1);
    clear_to(0.0f, 0.0f, 1.0f);
    next_step(1);
    at_step(2);
    W2A_EXPECT(wglGetCurrentContext() == g_b);
    W2A_EXPECT(wglGetCurrentDC() == dc_of(1));
    W2A_EXPECT(target_is(0, 0, 255));
    /* A is the main thread's: it can be neither taken nor deleted. */
    DuetGlSetLastError(0);
    W2A_EXPECT(wglMakeCurrent(dc_of(1), g_a) == 0);
    W2A_EXPECT(t_gl_host_last_error == kErrorBusy);
    W2A_EXPECT(wglGetCurrentContext() == g_b);
    W2A_EXPECT(wglGetCurrentDC() == dc_of(1));
    DuetGlSetLastError(0);
    W2A_EXPECT(wglDeleteContext(g_a) == 0);
    W2A_EXPECT(t_gl_host_last_error == kErrorBusy);
    next_step(3);
    at_step(4);
    /* The main thread let go of A. */
    W2A_EXPECT(wglMakeCurrent(dc_of(2), g_a) == 1);
    W2A_EXPECT(wglGetCurrentContext() == g_a);
    W2A_EXPECT(wglGetCurrentDC() == dc_of(2));
    W2A_EXPECT(target_is(255, 0, 0));
    /* Again, on the same thread: allowed, and one release is enough. */
    W2A_EXPECT(wglMakeCurrent(dc_of(3), g_a) == 1);
    W2A_EXPECT(wglGetCurrentDC() == dc_of(3));
    W2A_EXPECT(wglMakeCurrent(NULL, NULL) == 1);
    W2A_EXPECT(wglGetCurrentContext() == NULL);
    W2A_EXPECT(wglMakeCurrent(NULL, NULL) == 1);
    gl_host_thread_leave();
    return NULL;
}

static void check_one_context_a_thread(void)
{
    g_a = wglCreateContext(dc_of(0));
    g_b = wglCreateContext(dc_of(1));
    W2A_EXPECT(g_a != NULL && g_b != NULL && g_a != g_b);
    W2A_EXPECT(wglMakeCurrent(dc_of(0), g_a) == 1);
    clear_to(1.0f, 0.0f, 0.0f);
    g_turn = 0;
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, other_thread, NULL) == 0);
    at_step(1);
    W2A_EXPECT(wglGetCurrentContext() == g_a);
    W2A_EXPECT(wglGetCurrentDC() == dc_of(0));
    W2A_EXPECT(target_is(255, 0, 0));
    next_step(2);
    at_step(3);
    W2A_EXPECT(wglGetCurrentContext() == g_a);
    W2A_EXPECT(target_is(255, 0, 0));
    W2A_EXPECT(wglMakeCurrent(NULL, NULL) == 1);
    next_step(4);
    pthread_join(t, NULL);
    W2A_EXPECT(wglMakeCurrent(dc_of(0), g_a) == 1);
    /* Deleting one's own current context leaves the thread without one. */
    W2A_EXPECT(wglDeleteContext(g_a) == 1);
    W2A_EXPECT(wglGetCurrentContext() == NULL);
    W2A_EXPECT(wglGetCurrentDC() == NULL);
    W2A_EXPECT(wglMakeCurrent(dc_of(0), g_a) == 0);
    W2A_EXPECT(wglDeleteContext(g_a) == 0);
    W2A_EXPECT(wglDeleteContext(NULL) == 0);
    W2A_EXPECT(wglDeleteContext(g_b) == 1);
}

/* --- A thread that ends with a current context --- */

static void* ends_with_current(void* arg)
{
    gl_host_thread_enter(2);
    W2A_EXPECT(wglMakeCurrent(dc_of(4), (HGLRC)arg) == 1);
    clear_to(0.0f, 1.0f, 0.0f);
    gl_host_thread_leave();
    return NULL;
}

static void* has_none(void* arg)
{
    (void)arg;
    gl_host_thread_enter(2); /* the block of the thread that ended */
    W2A_EXPECT(wglGetCurrentContext() == NULL);
    gl_host_thread_leave();
    return NULL;
}

static void check_ended_threads(void)
{
    HGLRC keep = wglCreateContext(dc_of(4));
    HGLRC drop = wglCreateContext(dc_of(5));
    run_thread(ends_with_current, keep);
    run_thread(has_none, NULL);
    W2A_EXPECT(wglMakeCurrent(dc_of(0), keep) == 1);
    W2A_EXPECT(target_is(0, 255, 0));
    run_thread(has_none, NULL); /* the main thread has one now, the new one still has none */
    run_thread(ends_with_current, drop);
    W2A_EXPECT(wglDeleteContext(drop) == 1);
    W2A_EXPECT(wglGetCurrentContext() == keep);
    W2A_EXPECT(wglDeleteContext(keep) == 1);
}

/* --- Both threads draw at once --- */

typedef struct
{
    int block;
    HGLRC rc;
    float r, g, b;
    int ok;
} Painter;

static void* paint(void* arg)
{
    Painter* p = (Painter*)arg;
    if (p->block)
        gl_host_thread_enter(p->block);
    p->ok = wglMakeCurrent(dc_of(p->block), p->rc) == 1;
    for (int i = 0; i < 40 && p->ok; ++i)
    {
        clear_to(0.0f, 0.0f, 0.0f);
        glColor3f(p->r, p->g, p->b);
        fill_with_strip(200 + 2 * i);
        p->ok = target_is((int)(p->r * 255.0f), (int)(p->g * 255.0f), (int)(p->b * 255.0f));
    }
    (void)wglMakeCurrent(NULL, NULL);
    if (p->block)
        gl_host_thread_leave();
    return NULL;
}

static void check_parallel_shapes(void)
{
    Painter a = {0, wglCreateContext(dc_of(0)), 1.0f, 0.0f, 0.0f, 0};
    Painter b = {3, wglCreateContext(dc_of(1)), 0.0f, 1.0f, 1.0f, 0};
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, paint, &b) == 0);
    paint(&a);
    pthread_join(t, NULL);
    W2A_EXPECT(a.ok);
    W2A_EXPECT(b.ok);
    W2A_EXPECT(wglDeleteContext(a.rc) == 1);
    W2A_EXPECT(wglDeleteContext(b.rc) == 1);
}

/* --- A loader thread --- */

enum
{
    kNames = 16,
};

typedef struct
{
    int block;
    HGLRC rc;
    unsigned names[kNames];
    unsigned replace; /* a texture to upload again and again */
} Loader;

static void* make_names(void* arg)
{
    Loader* l = (Loader*)arg;
    if (l->block)
        gl_host_thread_enter(l->block);
    W2A_EXPECT(wglMakeCurrent(dc_of(l->block), l->rc) == 1);
    for (int i = 0; i < kNames; ++i)
    {
        l->names[i] = 0;
        glGenTextures(1, &l->names[i]);
        glBindTexture(kTexture2d, l->names[i]);
    }
    if (l->replace)
    {
        glBindTexture(kTexture2d, l->replace);
        for (int i = 0; i < 200; ++i)
            upload_solid((i & 1) ? 16 : 2, 0, 255, 0);
    }
    (void)wglMakeCurrent(NULL, NULL);
    if (l->block)
        gl_host_thread_leave();
    return NULL;
}

static void check_loader_thread(void)
{
    HGLRC draw = wglCreateContext(dc_of(0));
    HGLRC load = wglCreateContext(dc_of(1));
    W2A_EXPECT(wglShareLists(draw, load) == 1);
    W2A_EXPECT(wglShareLists(draw, NULL) == 0);
    W2A_EXPECT(wglShareLists(NULL, load) == 0);
    /* Names made at the same time by two threads are different names. */
    Loader a = {0, draw, {0}, 0};
    Loader b = {4, load, {0}, 0};
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, make_names, &b) == 0);
    make_names(&a);
    pthread_join(t, NULL);
    int same = 0;
    for (int i = 0; i < kNames; ++i)
        for (int j = 0; j < kNames; ++j)
            same += a.names[i] == 0u || b.names[j] == 0u || a.names[i] == b.names[j];
    W2A_EXPECT(same == 0);
    /* A texture the loader uploads is there for the thread that draws, and may
     * be uploaded again, at another size, while it is drawn. */
    b.replace = a.names[3];
    run_thread(make_names, &b);
    W2A_EXPECT(wglMakeCurrent(dc_of(0), draw) == 1);
    glEnable(kTexture2d);
    glBindTexture(kTexture2d, a.names[3]);
    clear_to(0.0f, 0.0f, 0.0f);
    draw_textured_quad();
    W2A_EXPECT(target_is(0, 255, 0));
    W2A_EXPECT(pthread_create(&t, NULL, make_names, &b) == 0);
    for (int i = 0; i < 100; ++i)
    {
        draw_textured_quad();
        W2A_EXPECT(target_is(0, 255, 0));
    }
    pthread_join(t, NULL);
    for (int i = 0; i < kNames; ++i)
    {
        glDeleteTextures(1, &a.names[i]);
        glDeleteTextures(1, &b.names[i]);
    }
    /* The objects outlive the context that made them. */
    unsigned last = 0;
    glGenTextures(1, &last);
    glBindTexture(kTexture2d, last);
    upload_solid(2, 255, 0, 255);
    W2A_EXPECT(wglDeleteContext(draw) == 1);
    W2A_EXPECT(wglMakeCurrent(dc_of(1), load) == 1);
    glEnable(kTexture2d);
    glBindTexture(kTexture2d, last);
    clear_to(0.0f, 0.0f, 0.0f);
    draw_textured_quad();
    W2A_EXPECT(target_is(255, 0, 255));
    glDeleteTextures(1, &last);
    W2A_EXPECT(wglDeleteContext(load) == 1);
}

/* --- Limits and failures --- */

static void* make_and_delete(void* arg)
{
    const int block = (int)(size_t)arg;
    if (block)
        gl_host_thread_enter(block);
    for (int i = 0; i < 200; ++i)
    {
        HGLRC rc = wglCreateContext(dc_of(block));
        W2A_EXPECT(rc != NULL);
        W2A_EXPECT(wglMakeCurrent(dc_of(block), rc) == 1);
        W2A_EXPECT(wglGetCurrentDC() == dc_of(block));
        W2A_EXPECT(wglDeleteContext(rc) == 1);
    }
    if (block)
        gl_host_thread_leave();
    return NULL;
}

static void check_limits(void)
{
    HGLRC rc[GL_TEST_CONTEXTS];
    for (int i = 0; i < GL_TEST_CONTEXTS; ++i)
    {
        rc[i] = wglCreateContext(dc_of(i));
        W2A_EXPECT(rc[i] != NULL);
    }
    W2A_EXPECT(wglCreateContext(dc_of(0)) == NULL);
    for (int i = 0; i < GL_TEST_CONTEXTS; ++i)
        W2A_EXPECT(wglDeleteContext(rc[i]) == 1);
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, make_and_delete, (void*)(size_t)5) == 0);
    make_and_delete(NULL);
    pthread_join(t, NULL);
    /* No mutex, or no memory at any point: no context, and nothing kept. A
     * context made without its frame buffer gets one later and is fine too. */
    g_gl_host_fail_mutex = 1;
    W2A_EXPECT(wglCreateContext(dc_of(0)) == NULL);
    g_gl_host_fail_mutex = 0;
    int refused = 0;
    for (int at = 1; at <= 6; ++at)
    {
        g_fail_alloc_at = at;
        HGLRC c = wglCreateContext(dc_of(0));
        g_fail_alloc_at = 0;
        refused += c == NULL;
        if (c == NULL)
            continue;
        W2A_EXPECT(wglMakeCurrent(dc_of(0), c) == 1);
        clear_to(0.0f, 0.0f, 0.0f);
        glColor3f(1.0f, 1.0f, 0.0f);
        fill_with_strip(8);
        W2A_EXPECT(target_is(255, 255, 0));
        W2A_EXPECT(wglDeleteContext(c) == 1);
    }
    W2A_EXPECT(refused >= 1);
    W2A_EXPECT(g_live_allocs == 0);
    W2A_EXPECT(gl_host_mutexes_used() == 0);
}

int main(void)
{
    check_one_context_a_thread();
    check_ended_threads();
    check_parallel_shapes();
    check_loader_thread();
    check_limits();
    return w2a_finish(GL_TEST_NAME);
}
