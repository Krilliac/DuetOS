#ifndef DUETOS_COMMON_DUET_GL11_STUBS_H
#define DUETOS_COMMON_DUET_GL11_STUBS_H

/*
 * userland/libs/common/duet_gl11_stubs.h
 *
 * The OpenGL 1.1 calls that neither OpenGL DLL carries out. They are exported
 * all the same: a 32-bit program that calls a name the loader could not find is
 * ended there, and a 64-bit one gets 0 and a line in the log. Each says what is
 * missing. Part of duet_gl11.h.
 */

/* --- What is lit, fogged and clipped --- */

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightf(GLenum light, GLenum pname, GLfloat param)
{
    (void)light;
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightfv(GLenum light, GLenum pname, const GLfloat* params)
{
    (void)light;
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLighti(GLenum light, GLenum pname, GLint param)
{
    (void)light;
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightiv(GLenum light, GLenum pname, const GLint* params)
{
    (void)light;
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightModelf(GLenum pname, GLfloat param)
{
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightModelfv(GLenum pname, const GLfloat* params)
{
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightModeli(GLenum pname, GLint param)
{
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glLightModeliv(GLenum pname, const GLint* params)
{
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glMaterialf(GLenum face, GLenum pname, GLfloat param)
{
    (void)face;
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glMaterialfv(GLenum face, GLenum pname, const GLfloat* params)
{
    (void)face;
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glMateriali(GLenum face, GLenum pname, GLint param)
{
    (void)face;
    (void)pname;
    (void)param;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glMaterialiv(GLenum face, GLenum pname, const GLint* params)
{
    (void)face;
    (void)pname;
    (void)params;
}

// STUB: no lighting; vertices keep their own colour
__declspec(dllexport) void DUET_GL_CALL glColorMaterial(GLenum face, GLenum mode)
{
    (void)face;
    (void)mode;
}

// STUB: no lighting, so nothing reads the normal
__declspec(dllexport) void DUET_GL_CALL glNormal3f(GLfloat nx, GLfloat ny, GLfloat nz)
{
    (void)nx;
    (void)ny;
    (void)nz;
}

// STUB: no fog
__declspec(dllexport) void DUET_GL_CALL glFogf(GLenum pname, GLfloat param)
{
    (void)pname;
    (void)param;
}

// STUB: no fog
__declspec(dllexport) void DUET_GL_CALL glFogfv(GLenum pname, const GLfloat* params)
{
    (void)pname;
    (void)params;
}

// STUB: no fog
__declspec(dllexport) void DUET_GL_CALL glFogi(GLenum pname, GLint param)
{
    (void)pname;
    (void)param;
}

// STUB: no fog
__declspec(dllexport) void DUET_GL_CALL glFogiv(GLenum pname, const GLint* params)
{
    (void)pname;
    (void)params;
}

// STUB: no clip planes; the view volume is the only clip
__declspec(dllexport) void DUET_GL_CALL glClipPlane(GLenum plane, const GLdouble* equation)
{
    (void)plane;
    (void)equation;
}

/* --- How primitives are drawn --- */

// STUB: colours are always blended over a primitive, never flat
__declspec(dllexport) void DUET_GL_CALL glShadeModel(GLenum mode)
{
    (void)mode;
}

// STUB: polygons are always filled
__declspec(dllexport) void DUET_GL_CALL glPolygonMode(GLenum face, GLenum mode)
{
    (void)face;
    (void)mode;
}

// STUB: no depth offset
__declspec(dllexport) void DUET_GL_CALL glPolygonOffset(GLfloat factor, GLfloat units)
{
    (void)factor;
    (void)units;
}

// STUB: no stipple patterns
__declspec(dllexport) void DUET_GL_CALL glPolygonStipple(const GLubyte* mask)
{
    (void)mask;
}

// STUB: no stipple patterns
__declspec(dllexport) void DUET_GL_CALL glLineStipple(GLint factor, GLushort pattern)
{
    (void)factor;
    (void)pattern;
}

// STUB: lines and points are one pixel wide
__declspec(dllexport) void DUET_GL_CALL glLineWidth(GLfloat width)
{
    (void)width;
}

// STUB: lines and points are one pixel wide
__declspec(dllexport) void DUET_GL_CALL glPointSize(GLfloat size)
{
    (void)size;
}

// STUB: no logic operations on pixels
__declspec(dllexport) void DUET_GL_CALL glLogicOp(GLenum opcode)
{
    (void)opcode;
}

// STUB: there is one colour buffer
__declspec(dllexport) void DUET_GL_CALL glReadBuffer(GLenum mode)
{
    (void)mode;
}

// STUB: there is one colour buffer
__declspec(dllexport) void DUET_GL_CALL glDrawBuffer(GLenum mode)
{
    (void)mode;
}

// STUB: no accumulation buffer
__declspec(dllexport) void DUET_GL_CALL glAccum(GLenum op, GLfloat value)
{
    (void)op;
    (void)value;
}

// STUB: no accumulation buffer
__declspec(dllexport) void DUET_GL_CALL glClearAccum(GLfloat red, GLfloat green, GLfloat blue, GLfloat alpha)
{
    (void)red;
    (void)green;
    (void)blue;
    (void)alpha;
}

/* --- Attribute stacks --- */

// STUB: nothing is saved or restored
__declspec(dllexport) void DUET_GL_CALL glPushAttrib(GLbitfield mask)
{
    (void)mask;
}

// STUB: nothing is saved or restored
__declspec(dllexport) void DUET_GL_CALL glPopAttrib(void) {}

// STUB: nothing is saved or restored
__declspec(dllexport) void DUET_GL_CALL glPushClientAttrib(GLbitfield mask)
{
    (void)mask;
}

// STUB: nothing is saved or restored
__declspec(dllexport) void DUET_GL_CALL glPopClientAttrib(void) {}

/* --- Pixel rectangles --- */

// STUB: no raster position, as nothing is drawn there
__declspec(dllexport) void DUET_GL_CALL glRasterPos4f(GLfloat x, GLfloat y, GLfloat z, GLfloat w)
{
    (void)x;
    (void)y;
    (void)z;
    (void)w;
}

// STUB: pixel rectangles are not drawn
__declspec(dllexport) void DUET_GL_CALL glBitmap(GLsizei width, GLsizei height, GLfloat xorig, GLfloat yorig,
                                                 GLfloat xmove, GLfloat ymove, const GLubyte* bitmap)
{
    (void)width;
    (void)height;
    (void)xorig;
    (void)yorig;
    (void)xmove;
    (void)ymove;
    (void)bitmap;
}

// STUB: pixel rectangles are not drawn
__declspec(dllexport) void DUET_GL_CALL glDrawPixels(GLsizei width, GLsizei height, GLenum format, GLenum type,
                                                     const void* pixels)
{
    (void)width;
    (void)height;
    (void)format;
    (void)type;
    (void)pixels;
}

// STUB: pixel rectangles are not drawn
__declspec(dllexport) void DUET_GL_CALL glCopyPixels(GLint x, GLint y, GLsizei width, GLsizei height, GLenum type)
{
    (void)x;
    (void)y;
    (void)width;
    (void)height;
    (void)type;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelZoom(GLfloat xfactor, GLfloat yfactor)
{
    (void)xfactor;
    (void)yfactor;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelTransferf(GLenum pname, GLfloat param)
{
    (void)pname;
    (void)param;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelTransferi(GLenum pname, GLint param)
{
    (void)pname;
    (void)param;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelMapfv(GLenum map, GLsizei mapsize, const GLfloat* values)
{
    (void)map;
    (void)mapsize;
    (void)values;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelMapuiv(GLenum map, GLsizei mapsize, const GLuint* values)
{
    (void)map;
    (void)mapsize;
    (void)values;
}

// STUB: pixels are moved unscaled and unmapped
__declspec(dllexport) void DUET_GL_CALL glPixelMapusv(GLenum map, GLsizei mapsize, const GLushort* values)
{
    (void)map;
    (void)mapsize;
    (void)values;
}

/* --- Textures --- */

// STUB: no one-dimensional textures
__declspec(dllexport) void DUET_GL_CALL glTexImage1D(GLenum target, GLint level, GLint internalformat, GLsizei width,
                                                     GLint border, GLenum format, GLenum type, const void* pixels)
{
    (void)target;
    (void)level;
    (void)internalformat;
    (void)width;
    (void)border;
    (void)format;
    (void)type;
    (void)pixels;
}

// STUB: no one-dimensional textures
__declspec(dllexport) void DUET_GL_CALL glTexSubImage1D(GLenum target, GLint level, GLint xoffset, GLsizei width,
                                                        GLenum format, GLenum type, const void* pixels)
{
    (void)target;
    (void)level;
    (void)xoffset;
    (void)width;
    (void)format;
    (void)type;
    (void)pixels;
}

// STUB: no one-dimensional textures
__declspec(dllexport) void DUET_GL_CALL glCopyTexImage1D(GLenum target, GLint level, GLenum internalFormat, GLint x,
                                                         GLint y, GLsizei width, GLint border)
{
    (void)target;
    (void)level;
    (void)internalFormat;
    (void)x;
    (void)y;
    (void)width;
    (void)border;
}

// STUB: no one-dimensional textures
__declspec(dllexport) void DUET_GL_CALL glCopyTexSubImage1D(GLenum target, GLint level, GLint xoffset, GLint x, GLint y,
                                                            GLsizei width)
{
    (void)target;
    (void)level;
    (void)xoffset;
    (void)x;
    (void)y;
    (void)width;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGend(GLenum coord, GLenum pname, GLdouble param)
{
    (void)coord;
    (void)pname;
    (void)param;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGendv(GLenum coord, GLenum pname, const GLdouble* params)
{
    (void)coord;
    (void)pname;
    (void)params;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGenf(GLenum coord, GLenum pname, GLfloat param)
{
    (void)coord;
    (void)pname;
    (void)param;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGenfv(GLenum coord, GLenum pname, const GLfloat* params)
{
    (void)coord;
    (void)pname;
    (void)params;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGeni(GLenum coord, GLenum pname, GLint param)
{
    (void)coord;
    (void)pname;
    (void)param;
}

// STUB: texture coordinates are not generated
__declspec(dllexport) void DUET_GL_CALL glTexGeniv(GLenum coord, GLenum pname, const GLint* params)
{
    (void)coord;
    (void)pname;
    (void)params;
}

/* --- Evaluators --- */

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMap1d(GLenum target, GLdouble u1, GLdouble u2, GLint stride, GLint order,
                                                const GLdouble* points)
{
    (void)target;
    (void)u1;
    (void)u2;
    (void)stride;
    (void)order;
    (void)points;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMap1f(GLenum target, GLfloat u1, GLfloat u2, GLint stride, GLint order,
                                                const GLfloat* points)
{
    (void)target;
    (void)u1;
    (void)u2;
    (void)stride;
    (void)order;
    (void)points;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMap2d(GLenum target, GLdouble u1, GLdouble u2, GLint ustride, GLint uorder,
                                                GLdouble v1, GLdouble v2, GLint vstride, GLint vorder,
                                                const GLdouble* points)
{
    (void)target;
    (void)u1;
    (void)u2;
    (void)ustride;
    (void)uorder;
    (void)v1;
    (void)v2;
    (void)vstride;
    (void)vorder;
    (void)points;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMap2f(GLenum target, GLfloat u1, GLfloat u2, GLint ustride, GLint uorder,
                                                GLfloat v1, GLfloat v2, GLint vstride, GLint vorder,
                                                const GLfloat* points)
{
    (void)target;
    (void)u1;
    (void)u2;
    (void)ustride;
    (void)uorder;
    (void)v1;
    (void)v2;
    (void)vstride;
    (void)vorder;
    (void)points;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMapGrid1d(GLint un, GLdouble u1, GLdouble u2)
{
    (void)un;
    (void)u1;
    (void)u2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMapGrid1f(GLint un, GLfloat u1, GLfloat u2)
{
    (void)un;
    (void)u1;
    (void)u2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMapGrid2d(GLint un, GLdouble u1, GLdouble u2, GLint vn, GLdouble v1,
                                                    GLdouble v2)
{
    (void)un;
    (void)u1;
    (void)u2;
    (void)vn;
    (void)v1;
    (void)v2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glMapGrid2f(GLint un, GLfloat u1, GLfloat u2, GLint vn, GLfloat v1, GLfloat v2)
{
    (void)un;
    (void)u1;
    (void)u2;
    (void)vn;
    (void)v1;
    (void)v2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord1d(GLdouble u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord1dv(const GLdouble* u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord1f(GLfloat u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord1fv(const GLfloat* u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord2d(GLdouble u, GLdouble v)
{
    (void)u;
    (void)v;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord2dv(const GLdouble* u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord2f(GLfloat u, GLfloat v)
{
    (void)u;
    (void)v;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalCoord2fv(const GLfloat* u)
{
    (void)u;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalMesh1(GLenum mode, GLint i1, GLint i2)
{
    (void)mode;
    (void)i1;
    (void)i2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalMesh2(GLenum mode, GLint i1, GLint i2, GLint j1, GLint j2)
{
    (void)mode;
    (void)i1;
    (void)i2;
    (void)j1;
    (void)j2;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalPoint1(GLint i)
{
    (void)i;
}

// STUB: curves and surfaces are not evaluated
__declspec(dllexport) void DUET_GL_CALL glEvalPoint2(GLint i, GLint j)
{
    (void)i;
    (void)j;
}

/* --- Selection and feedback --- */

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glSelectBuffer(GLsizei size, GLuint* buffer)
{
    (void)size;
    (void)buffer;
}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glFeedbackBuffer(GLsizei size, GLenum type, GLfloat* buffer)
{
    (void)size;
    (void)type;
    (void)buffer;
}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glInitNames(void) {}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glLoadName(GLuint name)
{
    (void)name;
}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glPushName(GLuint name)
{
    (void)name;
}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glPopName(void) {}

// STUB: nothing is recorded for selection or feedback
__declspec(dllexport) void DUET_GL_CALL glPassThrough(GLfloat token)
{
    (void)token;
}

// STUB: always drawing; no selection or feedback mode
__declspec(dllexport) GLint DUET_GL_CALL glRenderMode(GLenum mode)
{
    DuetGlCtx* ctx = DuetGlCurrent();
    if (ctx && mode != 0x1C00u /* GL_RENDER */)
        DuetGlError(ctx, 0x0502u /* GL_INVALID_OPERATION: no buffer for it */);
    return 0;
}

/* --- Queries of what is missing: zero, never the caller's own bytes --- */

// STUB: no clip planes
__declspec(dllexport) void DUET_GL_CALL glGetClipPlane(GLenum plane, GLdouble* equation)
{
    (void)plane;
    for (int i = 0; equation && i < 4; ++i)
        equation[i] = 0;
}

// STUB: no lighting
__declspec(dllexport) void DUET_GL_CALL glGetLightfv(GLenum light, GLenum pname, GLfloat* params)
{
    (void)light;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no lighting
__declspec(dllexport) void DUET_GL_CALL glGetLightiv(GLenum light, GLenum pname, GLint* params)
{
    (void)light;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no lighting
__declspec(dllexport) void DUET_GL_CALL glGetMaterialfv(GLenum face, GLenum pname, GLfloat* params)
{
    (void)face;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no lighting
__declspec(dllexport) void DUET_GL_CALL glGetMaterialiv(GLenum face, GLenum pname, GLint* params)
{
    (void)face;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no evaluators
__declspec(dllexport) void DUET_GL_CALL glGetMapdv(GLenum target, GLenum query, GLdouble* v)
{
    (void)target;
    (void)query;
    for (int i = 0; v && i < 1; ++i)
        v[i] = 0;
}

// STUB: no evaluators
__declspec(dllexport) void DUET_GL_CALL glGetMapfv(GLenum target, GLenum query, GLfloat* v)
{
    (void)target;
    (void)query;
    for (int i = 0; v && i < 1; ++i)
        v[i] = 0;
}

// STUB: no evaluators
__declspec(dllexport) void DUET_GL_CALL glGetMapiv(GLenum target, GLenum query, GLint* v)
{
    (void)target;
    (void)query;
    for (int i = 0; v && i < 1; ++i)
        v[i] = 0;
}

// STUB: no pixel maps
__declspec(dllexport) void DUET_GL_CALL glGetPixelMapfv(GLenum map, GLfloat* values)
{
    (void)map;
    for (int i = 0; values && i < 1; ++i)
        values[i] = 0;
}

// STUB: no pixel maps
__declspec(dllexport) void DUET_GL_CALL glGetPixelMapuiv(GLenum map, GLuint* values)
{
    (void)map;
    for (int i = 0; values && i < 1; ++i)
        values[i] = 0;
}

// STUB: no pixel maps
__declspec(dllexport) void DUET_GL_CALL glGetPixelMapusv(GLenum map, GLushort* values)
{
    (void)map;
    for (int i = 0; values && i < 1; ++i)
        values[i] = 0;
}

// STUB: no stipple patterns
__declspec(dllexport) void DUET_GL_CALL glGetPolygonStipple(GLubyte* mask)
{
    for (int i = 0; mask && i < 128; ++i)
        mask[i] = 0;
}

// STUB: no generated coordinates
__declspec(dllexport) void DUET_GL_CALL glGetTexGendv(GLenum coord, GLenum pname, GLdouble* params)
{
    (void)coord;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no generated coordinates
__declspec(dllexport) void DUET_GL_CALL glGetTexGenfv(GLenum coord, GLenum pname, GLfloat* params)
{
    (void)coord;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: no generated coordinates
__declspec(dllexport) void DUET_GL_CALL glGetTexGeniv(GLenum coord, GLenum pname, GLint* params)
{
    (void)coord;
    (void)pname;
    for (int i = 0; params && i < 4; ++i)
        params[i] = 0;
}

// STUB: the mode is not reported, only that of a new context
__declspec(dllexport) void DUET_GL_CALL glGetTexEnvfv(GLenum target, GLenum pname, GLfloat* params)
{
    (void)target;
    if (params)
        *params = pname == 0x2200u /* GL_TEXTURE_ENV_MODE */ ? (GLfloat)0x2100 /* GL_MODULATE */ : (GLfloat)0;
}

// STUB: the mode is not reported, only that of a new context
__declspec(dllexport) void DUET_GL_CALL glGetTexEnviv(GLenum target, GLenum pname, GLint* params)
{
    (void)target;
    if (params)
        *params = pname == 0x2200u /* GL_TEXTURE_ENV_MODE */ ? (GLint)0x2100 /* GL_MODULATE */ : (GLint)0;
}

// STUB: client array pointers are not reported
__declspec(dllexport) void DUET_GL_CALL glGetPointerv(GLenum pname, void** params)
{
    (void)pname;
    if (params)
        *params = (void*)0;
}

/* --- Nothing to do --- */

/* A program may not rely on any of these being followed. */
__declspec(dllexport) void DUET_GL_CALL glHint(GLenum target, GLenum mode)
{
    (void)target;
    (void)mode;
}

/* Edges show in wire frame only. */
__declspec(dllexport) void DUET_GL_CALL glEdgeFlag(GLboolean flag)
{
    (void)flag;
}

__declspec(dllexport) void DUET_GL_CALL glEdgeFlagv(const GLboolean* flag)
{
    (void)flag;
}

__declspec(dllexport) void DUET_GL_CALL glEdgeFlagPointer(GLsizei stride, const void* pointer)
{
    (void)stride;
    (void)pointer;
}

/* There are no colour index pixels. */
__declspec(dllexport) void DUET_GL_CALL glIndexMask(GLuint mask)
{
    (void)mask;
}

__declspec(dllexport) void DUET_GL_CALL glClearIndex(GLfloat c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexPointer(GLenum type, GLsizei stride, const void* pointer)
{
    (void)type;
    (void)stride;
    (void)pointer;
}

#endif /* DUETOS_COMMON_DUET_GL11_STUBS_H */
