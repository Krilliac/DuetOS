#ifndef DUETOS_COMMON_DUET_GL11_H
#define DUETOS_COMMON_DUET_GL11_H

/*
 * userland/libs/common/duet_gl11.h
 *
 * The part of the OpenGL 1.1 API that is the same code in the 64-bit and the
 * 32-bit opengl32.dll: display lists, client array elements, texture queries,
 * and the matrix and state calls that only change the type of an argument.
 * duet_gl11_variants.h holds the glVertex*, glColor*, ... families, and
 * duet_gl11_stubs.h what neither DLL draws yet. A DLL includes this file last,
 * after its own functions, and provides before it:
 *
 *   DUET_GL_CALL                calling convention (__stdcall on i386)
 *   DuetGlCtx                   its context type
 *   DuetGlCurrent()             the calling thread's context or null
 *   DuetGlError(ctx, code)      raise an OpenGL error
 *   DuetGlInBegin(ctx)          between glBegin and glEnd
 *   DuetGlLists(ctx)            the context's DuetGlListState
 *   DuetGlTable(ctx)            the DuetGlListTable of its share group
 *   DuetGlEmitElement(ctx, i)   element i of the enabled client arrays, as calls
 *   DuetGlUnpackAlign(ctx)      address of GL_UNPACK_ALIGNMENT
 *   DuetGlBoundTexture(ctx, v)  the bound texture, with the lock held
 *
 * tools/test/test-gl11-exports-contract.py compares the exports with the API.
 */

/* --- Display lists --- */

static void DuetGlPlay(DuetGlCtx* ctx, const DuetGlListBody* body);

/* Play list `name`, unless there is no such list or lists are nested too deep:
 * both are no error. */
static void DuetGlPlayName(DuetGlCtx* ctx, uint32_t name)
{
    DuetGlListState* st = DuetGlLists(ctx);
    if (st->depth >= DUET_GL_LIST_MAX_NESTING)
        return;
    DuetGlLock();
    const DuetGlListEntry* e = DuetGlTableFind(DuetGlTable(ctx), name);
    DuetGlListBody* body = e ? e->body : (DuetGlListBody*)0;
    if (body)
        ++body->refs;
    DuetGlUnlock();
    if (!body)
        return;
    ++st->depth;
    DuetGlPlay(ctx, body);
    --st->depth;
    DuetGlLock();
    DuetGlBodyDrop(body);
    DuetGlUnlock();
}

__declspec(dllexport) GLuint DUET_GL_CALL glGenLists(GLsizei range)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return 0u;
    if (range < 0 || DuetGlInBegin(ctx))
    {
        DuetGlError(ctx, range < 0 ? 0x0501u /* GL_INVALID_VALUE */ : 0x0502u /* GL_INVALID_OPERATION */);
        return 0u;
    }
    if (range == 0)
        return 0u;
    DuetGlLock();
    const uint32_t first = DuetGlTableReserve(DuetGlTable(ctx), (uint32_t)range);
    DuetGlUnlock();
    if (first == 0u)
        DuetGlError(ctx, 0x0505u /* GL_OUT_OF_MEMORY */);
    return first;
}

__declspec(dllexport) void DUET_GL_CALL glDeleteLists(GLuint list, GLsizei range)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return;
    if (range < 0 || DuetGlInBegin(ctx))
    {
        DuetGlError(ctx, range < 0 ? 0x0501u : 0x0502u);
        return;
    }
    DuetGlLock();
    DuetGlTableDelete(DuetGlTable(ctx), list, (uint32_t)range);
    DuetGlUnlock();
}

__declspec(dllexport) GLboolean DUET_GL_CALL glIsList(GLuint list)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return 0;
    DuetGlLock();
    const int found = DuetGlTableFind(DuetGlTable(ctx), list) != (DuetGlListEntry*)0;
    DuetGlUnlock();
    return (GLboolean)found;
}

__declspec(dllexport) void DUET_GL_CALL glNewList(GLuint list, GLenum mode)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return;
    DuetGlListState* st = DuetGlLists(ctx);
    if (list == 0u)
        DuetGlError(ctx, 0x0501u);
    else if (mode != DUET_GL_COMPILE && mode != DUET_GL_COMPILE_AND_EXECUTE)
        DuetGlError(ctx, 0x0500u /* GL_INVALID_ENUM */);
    else if (st->name != 0u || DuetGlInBegin(ctx))
        DuetGlError(ctx, 0x0502u);
    else
    {
        st->name = list;
        st->mode = mode;
        st->failed = 0;
    }
}

/* Only here does the new list take the place of an old one of that name; when
 * memory ran out the old one stays. */
__declspec(dllexport) void DUET_GL_CALL glEndList(void)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return;
    DuetGlListState* st = DuetGlLists(ctx);
    if (st->name == 0u)
    {
        DuetGlError(ctx, 0x0502u);
        return;
    }
    int stored = 0;
    if (!st->failed)
    {
        DuetGlLock();
        stored = DuetGlTableStore(DuetGlTable(ctx), st->name, st->body);
        DuetGlUnlock();
    }
    if (stored)
        st->body = (DuetGlListBody*)0;
    else
        DuetGlError(ctx, 0x0505u);
    DuetGlListDiscard(st);
}

__declspec(dllexport) void DUET_GL_CALL glListBase(GLuint base)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || DuetGlListRecord(DuetGlLists(ctx), DUET_GL_OP_LIST_BASE, &base, 1u))
        return;
    DuetGlLists(ctx)->base = base;
}

__declspec(dllexport) void DUET_GL_CALL glCallList(GLuint list)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || DuetGlListRecord(DuetGlLists(ctx), DUET_GL_OP_CALL_LIST, &list, 1u))
        return;
    DuetGlPlayName(ctx, list);
}

/* Entry `i` of the names passed to glCallLists. Two-, three- and four-byte
 * names have the high byte first. */
static uint32_t DuetGlListName(const void* lists, GLenum type, uint32_t i)
{
    const unsigned char* b = (const unsigned char*)lists;
    switch (type)
    {
    case 0x1400u: /* GL_BYTE */
        return (uint32_t)(int32_t)((const signed char*)lists)[i];
    case 0x1401u: /* GL_UNSIGNED_BYTE */
        return b[i];
    case 0x1402u: /* GL_SHORT */
        return (uint32_t)(int32_t)((const short*)lists)[i];
    case 0x1403u: /* GL_UNSIGNED_SHORT */
        return ((const unsigned short*)lists)[i];
    case 0x1404u: /* GL_INT */
    case 0x1405u: /* GL_UNSIGNED_INT */
        return ((const uint32_t*)lists)[i];
    case 0x1406u: /* GL_FLOAT */
    {
        const float f = ((const float*)lists)[i];
        return (f > -2147483648.0f && f < 2147483648.0f) ? (uint32_t)(int32_t)f : 0u;
    }
    case 0x1407u: /* GL_2_BYTES */
        return ((uint32_t)b[2u * i] << 8) | b[2u * i + 1u];
    case 0x1408u: /* GL_3_BYTES */
        return ((uint32_t)b[3u * i] << 16) | ((uint32_t)b[3u * i + 1u] << 8) | b[3u * i + 2u];
    default: /* GL_4_BYTES */
        return ((uint32_t)b[4u * i] << 24) | ((uint32_t)b[4u * i + 1u] << 16) | ((uint32_t)b[4u * i + 2u] << 8) |
               b[4u * i + 3u];
    }
}

__declspec(dllexport) void DUET_GL_CALL glCallLists(GLsizei n, GLenum type, const void* lists)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return;
    if (n < 0 || type < 0x1400u || type > 0x1409u)
    {
        DuetGlError(ctx, n < 0 ? 0x0501u : 0x0500u);
        return;
    }
    if (n == 0 || !lists)
        return;
    DuetGlListState* st = DuetGlLists(ctx);
    if (st->name != 0u)
    {
        /* The base is added when the list is played. */
        uint32_t* w = DuetGlListAppend(st, DUET_GL_OP_CALL_LISTS, (uint32_t)n);
        for (uint32_t i = 0; w && i < (uint32_t)n; ++i)
            w[i] = DuetGlListName(lists, type, i);
        if (DuetGlListOnly(st))
            return;
    }
    /* A list may change the base: that counts for the next call, not this one. */
    const uint32_t base = st->base;
    for (uint32_t i = 0; i < (uint32_t)n; ++i)
        DuetGlPlayName(ctx, base + DuetGlListName(lists, type, i));
}

/* Run the words of a list. The commands are the exported functions; the list
 * state's depth keeps them from being recorded a second time. */
static void DuetGlPlay(DuetGlCtx* ctx, const DuetGlListBody* body)
{
#define DUET_F(i) DuetGlFloatOf(a[i])
#define DUET_I(i) ((GLint)a[i])
    uint32_t at = 0u;
    while (at + 2u <= body->count)
    {
        const uint32_t op = body->words[at];
        const uint32_t n = body->words[at + 1u];
        const uint32_t* a = body->words + at + 2u;
        at += 2u + n;
        switch (op)
        {
        case DUET_GL_OP_BEGIN:
            glBegin(a[0]);
            break;
        case DUET_GL_OP_END:
            glEnd();
            break;
        case DUET_GL_OP_VERTEX4F:
            glVertex4f(DUET_F(0), DUET_F(1), DUET_F(2), DUET_F(3));
            break;
        case DUET_GL_OP_COLOR4F:
            glColor4f(DUET_F(0), DUET_F(1), DUET_F(2), DUET_F(3));
            break;
        case DUET_GL_OP_TEXCOORD2F:
            glTexCoord2f(DUET_F(0), DUET_F(1));
            break;
        case DUET_GL_OP_ENABLE:
            glEnable(a[0]);
            break;
        case DUET_GL_OP_DISABLE:
            glDisable(a[0]);
            break;
        case DUET_GL_OP_BIND_TEXTURE:
            glBindTexture(a[0], a[1]);
            break;
        case DUET_GL_OP_TEX_ENVI:
            glTexEnvi(a[0], a[1], DUET_I(2));
            break;
        case DUET_GL_OP_TEX_PARAMETERI:
            glTexParameteri(a[0], a[1], DUET_I(2));
            break;
        case DUET_GL_OP_TEX_IMAGE:
        case DUET_GL_OP_TEX_SUB_IMAGE:
        {
            /* The texels follow as 32-bit words, whatever the row alignment. */
            int* align = DuetGlUnpackAlign(ctx);
            const int saved = *align;
            *align = 4;
            if (op == DUET_GL_OP_TEX_IMAGE)
                glTexImage2D(a[0], DUET_I(1), DUET_I(2), DUET_I(3), DUET_I(4), DUET_I(5), 0x80E1u /* GL_BGRA */,
                             0x1401u /* GL_UNSIGNED_BYTE */, n > 6u ? (const void*)(a + 6) : (const void*)0);
            else
                glTexSubImage2D(a[0], DUET_I(1), DUET_I(2), DUET_I(3), DUET_I(4), DUET_I(5), 0x80E1u, 0x1401u, a + 6);
            *align = saved;
            break;
        }
        case DUET_GL_OP_COPY_TEX_SUB_IMAGE:
            glCopyTexSubImage2D(a[0], DUET_I(1), DUET_I(2), DUET_I(3), DUET_I(4), DUET_I(5), DUET_I(6), DUET_I(7));
            break;
        case DUET_GL_OP_MATRIX_MODE:
            glMatrixMode(a[0]);
            break;
        case DUET_GL_OP_LOAD_MATRIXF:
            glLoadMatrixf((const GLfloat*)a);
            break;
        case DUET_GL_OP_MULT_MATRIXF:
            glMultMatrixf((const GLfloat*)a);
            break;
        case DUET_GL_OP_PUSH_MATRIX:
            glPushMatrix();
            break;
        case DUET_GL_OP_POP_MATRIX:
            glPopMatrix();
            break;
        case DUET_GL_OP_VIEWPORT:
            glViewport(DUET_I(0), DUET_I(1), DUET_I(2), DUET_I(3));
            break;
        case DUET_GL_OP_SCISSOR:
            glScissor(DUET_I(0), DUET_I(1), DUET_I(2), DUET_I(3));
            break;
        case DUET_GL_OP_CLEAR:
            glClear(a[0]);
            break;
        case DUET_GL_OP_CLEAR_COLOR:
            glClearColor(DUET_F(0), DUET_F(1), DUET_F(2), DUET_F(3));
            break;
        case DUET_GL_OP_CLEAR_DEPTH:
            glClearDepth(DUET_F(0));
            break;
        case DUET_GL_OP_CLEAR_STENCIL:
            glClearStencil(DUET_I(0));
            break;
        case DUET_GL_OP_BLEND_FUNC:
            glBlendFunc(a[0], a[1]);
            break;
        case DUET_GL_OP_ALPHA_FUNC:
            glAlphaFunc(a[0], DUET_F(1));
            break;
        case DUET_GL_OP_DEPTH_FUNC:
            glDepthFunc(a[0]);
            break;
        case DUET_GL_OP_DEPTH_MASK:
            glDepthMask((GLboolean)a[0]);
            break;
        case DUET_GL_OP_DEPTH_RANGE:
            glDepthRange(DUET_F(0), DUET_F(1));
            break;
        case DUET_GL_OP_COLOR_MASK:
            glColorMask((GLboolean)a[0], (GLboolean)a[1], (GLboolean)a[2], (GLboolean)a[3]);
            break;
        case DUET_GL_OP_CULL_FACE:
            glCullFace(a[0]);
            break;
        case DUET_GL_OP_FRONT_FACE:
            glFrontFace(a[0]);
            break;
        case DUET_GL_OP_STENCIL_FUNC:
            glStencilFunc(a[0], DUET_I(1), a[2]);
            break;
        case DUET_GL_OP_STENCIL_OP:
            glStencilOp(a[0], a[1], a[2]);
            break;
        case DUET_GL_OP_STENCIL_MASK:
            glStencilMask(a[0]);
            break;
        case DUET_GL_OP_LIST_BASE:
            glListBase(a[0]);
            break;
        case DUET_GL_OP_CALL_LIST:
            glCallList(a[0]);
            break;
        case DUET_GL_OP_CALL_LISTS:
            glCallLists((GLsizei)n, 0x1405u /* GL_UNSIGNED_INT */, a);
            break;
        default:
            break;
        }
    }
#undef DUET_F
#undef DUET_I
}

/* Record a texture upload. The texels are copied now, through the unpack state
 * of now, as glNewList asks. Returns 1 when that is all the caller has to do.
 * `layout` is null for an image without texels. */
static int DuetGlRecordTexels(DuetGlCtx* ctx, uint32_t op, const uint32_t (*head)[6], GLsizei w, GLsizei h,
                              const DuetGlLayout* layout, const void* pixels)
{
    DuetGlListState* st = DuetGlLists(ctx);
    if (st->name == 0u)
        return 0;
    const uint32_t texels = layout ? (uint32_t)w * (uint32_t)h : 0u;
    uint32_t* out = DuetGlListAppend(st, op, 6u + texels);
    if (out)
    {
        DuetGlCopyWords(out, *head, 6u);
        const uint32_t align = (uint32_t)*DuetGlUnpackAlign(ctx);
        const size_t row = layout ? (((size_t)w * layout->texel_size + align - 1u) & ~(size_t)(align - 1u)) : 0u;
        for (uint32_t i = 0; i < texels; ++i)
        {
            const unsigned char* src = (const unsigned char*)pixels + (i / (uint32_t)w) * row;
            out[6u + i] = DuetGlLoadTexel(src + (size_t)(i % (uint32_t)w) * layout->texel_size, layout);
        }
    }
    return DuetGlListOnly(st);
}

/* --- Client arrays --- */

__declspec(dllexport) void DUET_GL_CALL glArrayElement(GLint i)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (ctx)
        DuetGlEmitElement(ctx, i);
}

/* A draw call while a list is recorded: the list keeps the elements, not the
 * arrays. The calls below record, and draw as well when the mode says so.
 * `indices` is null for glDrawArrays. */
static int DuetGlRecordDraw(DuetGlCtx* ctx, GLenum mode, GLint first, GLsizei count, GLenum type, const void* indices)
{
    const DuetGlListState* st = DuetGlLists(ctx);
    if (st->name == 0u || st->depth > 0)
        return 0;
    glBegin(mode);
    for (GLsizei i = 0; i < count; ++i)
    {
        uint32_t at = (uint32_t)first + (uint32_t)i;
        if (indices)
            at = DuetGlListName(indices, type, (uint32_t)i);
        DuetGlEmitElement(ctx, (GLint)at);
    }
    glEnd();
    return 1;
}

__declspec(dllexport) void DUET_GL_CALL glInterleavedArrays(GLenum format, GLsizei stride, const void* pointer)
{
    /* Per format from GL_V2F on: texture coordinates, colours (4 = bytes when
     * negative), normal, vertex. */
    static const signed char kFormats[14][4] = {{0, 0, 0, 2}, {0, 0, 0, 3}, {0, -4, 0, 2}, {0, -4, 0, 3}, {0, 3, 0, 3},
                                                {0, 0, 1, 3}, {0, 4, 1, 3}, {2, 0, 0, 3},  {4, 0, 0, 4},  {2, -4, 0, 3},
                                                {2, 3, 0, 3}, {2, 0, 1, 3}, {2, 4, 1, 3},  {4, 4, 1, 4}};
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx)
        return;
    if (format < 0x2A20u || format > 0x2A2Du || stride < 0)
    {
        DuetGlError(ctx, stride < 0 ? 0x0501u : 0x0500u);
        return;
    }
    const signed char* f = kFormats[format - 0x2A20u];
    const int color_floats = f[1] > 0 ? f[1] : (f[1] < 0 ? 1 : 0); /* four bytes take one float's room */
    const int size = 4 * (f[0] + color_floats + 3 * f[2] + f[3]);
    const unsigned char* p = (const unsigned char*)pointer;
    if (stride == 0)
        stride = size;
    if (f[0])
    {
        glEnableClientState(0x8078u /* GL_TEXTURE_COORD_ARRAY */);
        glTexCoordPointer(f[0], 0x1406u /* GL_FLOAT */, stride, p);
    }
    else
        glDisableClientState(0x8078u);
    p += 4 * f[0];
    if (f[1])
    {
        glEnableClientState(0x8076u /* GL_COLOR_ARRAY */);
        glColorPointer(f[1] < 0 ? 4 : f[1], f[1] < 0 ? 0x1401u /* GL_UNSIGNED_BYTE */ : 0x1406u, stride, p);
    }
    else
        glDisableClientState(0x8076u);
    p += 4 * color_floats;
    if (f[2])
    {
        glEnableClientState(0x8075u /* GL_NORMAL_ARRAY */);
        glNormalPointer(0x1406u, stride, p);
    }
    else
        glDisableClientState(0x8075u);
    p += 12 * f[2];
    glEnableClientState(0x8074u /* GL_VERTEX_ARRAY */);
    glVertexPointer(f[3], 0x1406u, stride, p);
}

/* --- Matrices and rectangles in the other argument types --- */

__declspec(dllexport) void DUET_GL_CALL glLoadMatrixd(const GLdouble* m)
{
    GLfloat f[16];
    if (!m)
        return;
    for (int i = 0; i < 16; ++i)
        f[i] = (GLfloat)m[i];
    glLoadMatrixf(f);
}

__declspec(dllexport) void DUET_GL_CALL glMultMatrixd(const GLdouble* m)
{
    GLfloat f[16];
    if (!m)
        return;
    for (int i = 0; i < 16; ++i)
        f[i] = (GLfloat)m[i];
    glMultMatrixf(f);
}

__declspec(dllexport) void DUET_GL_CALL glRotated(GLdouble angle, GLdouble x, GLdouble y, GLdouble z)
{
    glRotatef((GLfloat)angle, (GLfloat)x, (GLfloat)y, (GLfloat)z);
}

__declspec(dllexport) void DUET_GL_CALL glScaled(GLdouble x, GLdouble y, GLdouble z)
{
    glScalef((GLfloat)x, (GLfloat)y, (GLfloat)z);
}

__declspec(dllexport) void DUET_GL_CALL glTranslated(GLdouble x, GLdouble y, GLdouble z)
{
    glTranslatef((GLfloat)x, (GLfloat)y, (GLfloat)z);
}

__declspec(dllexport) void DUET_GL_CALL glPixelStoref(GLenum pname, GLfloat param)
{
    glPixelStorei(pname, (GLint)param);
}

/* --- Textures --- */

__declspec(dllexport) void DUET_GL_CALL glCopyTexImage2D(GLenum target, GLint level, GLenum internalFormat, GLint x,
                                                         GLint y, GLsizei width, GLsizei height, GLint border)
{
    glTexImage2D(target, level, (GLint)internalFormat, width, height, border, 0x1908u /* GL_RGBA */, 0x1401u,
                 (const void*)0);
    glCopyTexSubImage2D(target, level, 0, 0, x, y, width, height);
}

/* Every texture may be in memory, and memory is where all are drawn from. */
__declspec(dllexport) GLboolean DUET_GL_CALL glAreTexturesResident(GLsizei n, const GLuint* textures,
                                                                   GLboolean* residences)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || n < 0 || !textures)
        return 0;
    for (GLsizei i = 0; i < n; ++i)
    {
        if (!glIsTexture(textures[i]))
        {
            DuetGlError(ctx, 0x0501u);
            return 0;
        }
    }
    (void)residences; /* written only when some are not resident */
    return 1;
}

/* A hint about which textures to keep on the card. */
__declspec(dllexport) void DUET_GL_CALL glPrioritizeTextures(GLsizei n, const GLuint* textures,
                                                             const GLclampf* priorities)
{
    (void)n;
    (void)textures;
    (void)priorities;
}

__declspec(dllexport) void DUET_GL_CALL glGetTexLevelParameteriv(GLenum target, GLint level, GLenum pname,
                                                                 GLint* params)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || !params)
        return;
    DuetGlTextureView v = {0, 0, (const uint32_t*)0, 0u, 0u, 0u, 0u};
    DuetGlLockShared();
    if (target == 0x0DE1u /* GL_TEXTURE_2D */ && level == 0)
        (void)DuetGlBoundTexture(ctx, &v);
    DuetGlUnlockShared();
    switch (pname)
    {
    case 0x1000u: /* GL_TEXTURE_WIDTH */
        *params = v.width;
        break;
    case 0x1001u: /* GL_TEXTURE_HEIGHT */
        *params = v.height;
        break;
    case 0x1003u:         /* GL_TEXTURE_INTERNAL_FORMAT */
        *params = 0x8058; /* GL_RGBA8 */
        break;
    case 0x805Cu: /* GL_TEXTURE_RED_SIZE */
    case 0x805Du:
    case 0x805Eu:
    case 0x805Fu: /* GL_TEXTURE_ALPHA_SIZE */
        *params = v.texels ? 8 : 0;
        break;
    case 0x1005u: /* GL_TEXTURE_BORDER */
    case 0x8060u: /* GL_TEXTURE_LUMINANCE_SIZE */
    case 0x8061u: /* GL_TEXTURE_INTENSITY_SIZE */
        *params = 0;
        break;
    default:
        DuetGlError(ctx, 0x0500u);
        break;
    }
}

__declspec(dllexport) void DUET_GL_CALL glGetTexLevelParameterfv(GLenum target, GLint level, GLenum pname,
                                                                 GLfloat* params)
{
    GLint v = 0;
    if (!params || !DuetGlCurrent())
        return;
    glGetTexLevelParameteriv(target, level, pname, &v);
    *params = (GLfloat)v;
}

__declspec(dllexport) void DUET_GL_CALL glGetTexParameteriv(GLenum target, GLenum pname, GLint* params)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || !params)
        return;
    /* What a texture has before anything is set. */
    DuetGlTextureView v = {0, 0, (const uint32_t*)0, 0x2702u, 0x2601u, 0x2901u, 0x2901u};
    DuetGlLockShared();
    if (target == 0x0DE1u)
        (void)DuetGlBoundTexture(ctx, &v);
    DuetGlUnlockShared();
    switch (pname)
    {
    case 0x2800u: /* GL_TEXTURE_MAG_FILTER */
        *params = (GLint)v.mag_filter;
        break;
    case 0x2801u: /* GL_TEXTURE_MIN_FILTER */
        *params = (GLint)v.min_filter;
        break;
    case 0x2802u: /* GL_TEXTURE_WRAP_S */
        *params = (GLint)v.wrap_s;
        break;
    case 0x2803u: /* GL_TEXTURE_WRAP_T */
        *params = (GLint)v.wrap_t;
        break;
    case 0x8066u: /* GL_TEXTURE_PRIORITY */
    case 0x8067u: /* GL_TEXTURE_RESIDENT */
        *params = 1;
        break;
    case 0x1004u: /* GL_TEXTURE_BORDER_COLOR */
        params[0] = params[1] = params[2] = params[3] = 0;
        break;
    default:
        DuetGlError(ctx, 0x0500u);
        break;
    }
}

__declspec(dllexport) void DUET_GL_CALL glGetTexParameterfv(GLenum target, GLenum pname, GLfloat* params)
{
    GLint v[4] = {0, 0, 0, 0};
    if (!params || !DuetGlCurrent())
        return;
    glGetTexParameteriv(target, pname, v);
    for (int i = 0; i < (pname == 0x1004u ? 4 : 1); ++i)
        params[i] = (GLfloat)v[i];
}

__declspec(dllexport) void DUET_GL_CALL glGetTexImage(GLenum target, GLint level, GLenum format, GLenum type,
                                                      void* pixels)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (!ctx || !pixels)
        return;
    DuetGlLayout layout;
    const GLenum err = DuetGlPixelLayout(format, type, &layout);
    if (err != DUET_GL_NO_ERROR || target != 0x0DE1u)
    {
        DuetGlError(ctx, err != DUET_GL_NO_ERROR ? err : 0x0500u);
        return;
    }
    GLint align = 4;
    glGetIntegerv(0x0D05u /* GL_PACK_ALIGNMENT */, &align);
    DuetGlTextureView v = {0, 0, (const uint32_t*)0, 0u, 0u, 0u, 0u};
    DuetGlLockShared();
    if (level == 0 && DuetGlBoundTexture(ctx, &v) && v.texels)
    {
        const size_t a = (size_t)align;
        const size_t row = ((size_t)v.width * layout.texel_size + a - 1u) & ~(a - 1u);
        for (int y = 0; y < v.height; ++y)
        {
            unsigned char* out = (unsigned char*)pixels + (size_t)y * row;
            for (int x = 0; x < v.width; ++x)
                DuetGlStoreTexel(out + (size_t)x * layout.texel_size, &layout,
                                 v.texels[(size_t)y * (size_t)v.width + (size_t)x], 1.0f);
        }
    }
    DuetGlUnlockShared();
}

/* glGetIntegerv values that belong to this file. 1 when `pname` is one. */
static int DuetGlGetListValue(DuetGlCtx* ctx, GLenum pname, GLint* params)
{
    const DuetGlListState* st = ctx ? DuetGlLists(ctx) : (const DuetGlListState*)0;
    switch (pname)
    {
    case 0x0B30u: /* GL_LIST_MODE */
        *params = (st && st->name) ? (GLint)st->mode : 0;
        return 1;
    case 0x0B31u: /* GL_MAX_LIST_NESTING */
        *params = DUET_GL_LIST_MAX_NESTING;
        return 1;
    case 0x0B32u: /* GL_LIST_BASE */
        *params = st ? (GLint)st->base : 0;
        return 1;
    case 0x0B33u: /* GL_LIST_INDEX */
        *params = st ? (GLint)st->name : 0;
        return 1;
    default:
        return 0;
    }
}

#include "duet_gl11_stubs.h"
#include "duet_gl11_variants.h"

#endif /* DUETOS_COMMON_DUET_GL11_H */
