#ifndef DUETOS_COMMON_DUET_GL11_VARIANTS_H
#define DUETOS_COMMON_DUET_GL11_VARIANTS_H

/*
 * userland/libs/common/duet_gl11_variants.h
 *
 * The OpenGL 1.1 calls that say the same thing in another argument type or
 * count: glVertex*, glTexCoord*, glColor*, glNormal*, glRasterPos*, glRect* and
 * glIndex*. Each passes its values on to the one function that does the work.
 * Part of duet_gl11.h, which the two OpenGL DLLs include.
 */

/* --- Vertices --- */

__declspec(dllexport) void DUET_GL_CALL glVertex2d(GLdouble x, GLdouble y)
{
    glVertex4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2dv(const GLdouble* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2f(GLfloat x, GLfloat y)
{
    glVertex4f(x, y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2fv(const GLfloat* v)
{
    if (v)
        glVertex4f(v[0], v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2i(GLint x, GLint y)
{
    glVertex4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2iv(const GLint* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2s(GLshort x, GLshort y)
{
    glVertex4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex2sv(const GLshort* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3d(GLdouble x, GLdouble y, GLdouble z)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3dv(const GLdouble* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3f(GLfloat x, GLfloat y, GLfloat z)
{
    glVertex4f(x, y, z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3fv(const GLfloat* v)
{
    if (v)
        glVertex4f(v[0], v[1], v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3i(GLint x, GLint y, GLint z)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3iv(const GLint* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3s(GLshort x, GLshort y, GLshort z)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex3sv(const GLshort* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4d(GLdouble x, GLdouble y, GLdouble z, GLdouble w)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4dv(const GLdouble* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4fv(const GLfloat* v)
{
    if (v)
        glVertex4f(v[0], v[1], v[2], v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4i(GLint x, GLint y, GLint z, GLint w)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4iv(const GLint* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4s(GLshort x, GLshort y, GLshort z, GLshort w)
{
    glVertex4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glVertex4sv(const GLshort* v)
{
    if (v)
        glVertex4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

/* --- Texture coordinates ---
 * Textures are flat, so the third coordinate names nothing. GAP: the fourth
 * divides here, per vertex, not per pixel -- revisit with projected textures. */

static void DuetGlTexCoord4(GLfloat s, GLfloat t, GLfloat q)
{
    if (q != 0.0f && q != 1.0f)
    {
        s /= q;
        t /= q;
    }
    glTexCoord2f(s, t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1d(GLdouble s)
{
    glTexCoord2f((GLfloat)s, 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1dv(const GLdouble* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1f(GLfloat s)
{
    glTexCoord2f(s, 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1fv(const GLfloat* v)
{
    if (v)
        glTexCoord2f(v[0], 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1i(GLint s)
{
    glTexCoord2f((GLfloat)s, 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1iv(const GLint* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1s(GLshort s)
{
    glTexCoord2f((GLfloat)s, 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord1sv(const GLshort* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], 0.0f);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2d(GLdouble s, GLdouble t)
{
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2dv(const GLdouble* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2fv(const GLfloat* v)
{
    if (v)
        glTexCoord2f(v[0], v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2i(GLint s, GLint t)
{
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2iv(const GLint* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2s(GLshort s, GLshort t)
{
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord2sv(const GLshort* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3d(GLdouble s, GLdouble t, GLdouble r)
{
    (void)r;
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3dv(const GLdouble* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3f(GLfloat s, GLfloat t, GLfloat r)
{
    (void)r;
    glTexCoord2f(s, t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3fv(const GLfloat* v)
{
    if (v)
        glTexCoord2f(v[0], v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3i(GLint s, GLint t, GLint r)
{
    (void)r;
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3iv(const GLint* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3s(GLshort s, GLshort t, GLshort r)
{
    (void)r;
    glTexCoord2f((GLfloat)s, (GLfloat)t);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord3sv(const GLshort* v)
{
    if (v)
        glTexCoord2f((GLfloat)v[0], (GLfloat)v[1]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4d(GLdouble s, GLdouble t, GLdouble r, GLdouble q)
{
    (void)r;
    DuetGlTexCoord4((GLfloat)s, (GLfloat)t, (GLfloat)q);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4dv(const GLdouble* v)
{
    if (v)
        DuetGlTexCoord4((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4f(GLfloat s, GLfloat t, GLfloat r, GLfloat q)
{
    (void)r;
    DuetGlTexCoord4(s, t, q);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4fv(const GLfloat* v)
{
    if (v)
        DuetGlTexCoord4(v[0], v[1], v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4i(GLint s, GLint t, GLint r, GLint q)
{
    (void)r;
    DuetGlTexCoord4((GLfloat)s, (GLfloat)t, (GLfloat)q);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4iv(const GLint* v)
{
    if (v)
        DuetGlTexCoord4((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4s(GLshort s, GLshort t, GLshort r, GLshort q)
{
    (void)r;
    DuetGlTexCoord4((GLfloat)s, (GLfloat)t, (GLfloat)q);
}

__declspec(dllexport) void DUET_GL_CALL glTexCoord4sv(const GLshort* v)
{
    if (v)
        DuetGlTexCoord4((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[3]);
}

/* --- Colours ---
 * Unsigned integers map to 0..1 and signed ones to -1..1, the largest value of
 * the type to exactly 1. */

static GLfloat DuetGlUnsignedColor(GLuint c, double max)
{
    return (GLfloat)((double)c / max);
}

static GLfloat DuetGlSignedColor(GLint c, double max)
{
    return (GLfloat)((2.0 * (double)c + 1.0) / max);
}

__declspec(dllexport) void DUET_GL_CALL glColor3b(GLbyte red, GLbyte green, GLbyte blue)
{
    glColor4f(DuetGlSignedColor(red, 255.0), DuetGlSignedColor(green, 255.0), DuetGlSignedColor(blue, 255.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3bv(const GLbyte* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 255.0), DuetGlSignedColor(v[1], 255.0), DuetGlSignedColor(v[2], 255.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3d(GLdouble red, GLdouble green, GLdouble blue)
{
    glColor4f((GLfloat)red, (GLfloat)green, (GLfloat)blue, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3dv(const GLdouble* v)
{
    if (v)
        glColor4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3f(GLfloat red, GLfloat green, GLfloat blue)
{
    glColor4f(red, green, blue, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3fv(const GLfloat* v)
{
    if (v)
        glColor4f(v[0], v[1], v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3i(GLint red, GLint green, GLint blue)
{
    glColor4f(DuetGlSignedColor(red, 4294967295.0), DuetGlSignedColor(green, 4294967295.0),
              DuetGlSignedColor(blue, 4294967295.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3iv(const GLint* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 4294967295.0), DuetGlSignedColor(v[1], 4294967295.0),
                  DuetGlSignedColor(v[2], 4294967295.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3s(GLshort red, GLshort green, GLshort blue)
{
    glColor4f(DuetGlSignedColor(red, 65535.0), DuetGlSignedColor(green, 65535.0), DuetGlSignedColor(blue, 65535.0),
              1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3sv(const GLshort* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 65535.0), DuetGlSignedColor(v[1], 65535.0), DuetGlSignedColor(v[2], 65535.0),
                  1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3ub(GLubyte red, GLubyte green, GLubyte blue)
{
    glColor4f(DuetGlUnsignedColor(red, 255.0), DuetGlUnsignedColor(green, 255.0), DuetGlUnsignedColor(blue, 255.0),
              1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3ubv(const GLubyte* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 255.0), DuetGlUnsignedColor(v[1], 255.0), DuetGlUnsignedColor(v[2], 255.0),
                  1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3ui(GLuint red, GLuint green, GLuint blue)
{
    glColor4f(DuetGlUnsignedColor(red, 4294967295.0), DuetGlUnsignedColor(green, 4294967295.0),
              DuetGlUnsignedColor(blue, 4294967295.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3uiv(const GLuint* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 4294967295.0), DuetGlUnsignedColor(v[1], 4294967295.0),
                  DuetGlUnsignedColor(v[2], 4294967295.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3us(GLushort red, GLushort green, GLushort blue)
{
    glColor4f(DuetGlUnsignedColor(red, 65535.0), DuetGlUnsignedColor(green, 65535.0),
              DuetGlUnsignedColor(blue, 65535.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor3usv(const GLushort* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 65535.0), DuetGlUnsignedColor(v[1], 65535.0),
                  DuetGlUnsignedColor(v[2], 65535.0), 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glColor4b(GLbyte red, GLbyte green, GLbyte blue, GLbyte alpha)
{
    glColor4f(DuetGlSignedColor(red, 255.0), DuetGlSignedColor(green, 255.0), DuetGlSignedColor(blue, 255.0),
              DuetGlSignedColor(alpha, 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4bv(const GLbyte* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 255.0), DuetGlSignedColor(v[1], 255.0), DuetGlSignedColor(v[2], 255.0),
                  DuetGlSignedColor(v[3], 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4d(GLdouble red, GLdouble green, GLdouble blue, GLdouble alpha)
{
    glColor4f((GLfloat)red, (GLfloat)green, (GLfloat)blue, (GLfloat)alpha);
}

__declspec(dllexport) void DUET_GL_CALL glColor4dv(const GLdouble* v)
{
    if (v)
        glColor4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glColor4fv(const GLfloat* v)
{
    if (v)
        glColor4f(v[0], v[1], v[2], v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glColor4i(GLint red, GLint green, GLint blue, GLint alpha)
{
    glColor4f(DuetGlSignedColor(red, 4294967295.0), DuetGlSignedColor(green, 4294967295.0),
              DuetGlSignedColor(blue, 4294967295.0), DuetGlSignedColor(alpha, 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4iv(const GLint* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 4294967295.0), DuetGlSignedColor(v[1], 4294967295.0),
                  DuetGlSignedColor(v[2], 4294967295.0), DuetGlSignedColor(v[3], 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4s(GLshort red, GLshort green, GLshort blue, GLshort alpha)
{
    glColor4f(DuetGlSignedColor(red, 65535.0), DuetGlSignedColor(green, 65535.0), DuetGlSignedColor(blue, 65535.0),
              DuetGlSignedColor(alpha, 65535.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4sv(const GLshort* v)
{
    if (v)
        glColor4f(DuetGlSignedColor(v[0], 65535.0), DuetGlSignedColor(v[1], 65535.0), DuetGlSignedColor(v[2], 65535.0),
                  DuetGlSignedColor(v[3], 65535.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4ub(GLubyte red, GLubyte green, GLubyte blue, GLubyte alpha)
{
    glColor4f(DuetGlUnsignedColor(red, 255.0), DuetGlUnsignedColor(green, 255.0), DuetGlUnsignedColor(blue, 255.0),
              DuetGlUnsignedColor(alpha, 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4ubv(const GLubyte* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 255.0), DuetGlUnsignedColor(v[1], 255.0), DuetGlUnsignedColor(v[2], 255.0),
                  DuetGlUnsignedColor(v[3], 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4ui(GLuint red, GLuint green, GLuint blue, GLuint alpha)
{
    glColor4f(DuetGlUnsignedColor(red, 4294967295.0), DuetGlUnsignedColor(green, 4294967295.0),
              DuetGlUnsignedColor(blue, 4294967295.0), DuetGlUnsignedColor(alpha, 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4uiv(const GLuint* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 4294967295.0), DuetGlUnsignedColor(v[1], 4294967295.0),
                  DuetGlUnsignedColor(v[2], 4294967295.0), DuetGlUnsignedColor(v[3], 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4us(GLushort red, GLushort green, GLushort blue, GLushort alpha)
{
    glColor4f(DuetGlUnsignedColor(red, 65535.0), DuetGlUnsignedColor(green, 65535.0),
              DuetGlUnsignedColor(blue, 65535.0), DuetGlUnsignedColor(alpha, 65535.0));
}

__declspec(dllexport) void DUET_GL_CALL glColor4usv(const GLushort* v)
{
    if (v)
        glColor4f(DuetGlUnsignedColor(v[0], 65535.0), DuetGlUnsignedColor(v[1], 65535.0),
                  DuetGlUnsignedColor(v[2], 65535.0), DuetGlUnsignedColor(v[3], 65535.0));
}

/* --- Normals --- */

__declspec(dllexport) void DUET_GL_CALL glNormal3b(GLbyte nx, GLbyte ny, GLbyte nz)
{
    glNormal3f(DuetGlSignedColor(nx, 255.0), DuetGlSignedColor(ny, 255.0), DuetGlSignedColor(nz, 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glNormal3bv(const GLbyte* v)
{
    if (v)
        glNormal3f(DuetGlSignedColor(v[0], 255.0), DuetGlSignedColor(v[1], 255.0), DuetGlSignedColor(v[2], 255.0));
}

__declspec(dllexport) void DUET_GL_CALL glNormal3d(GLdouble nx, GLdouble ny, GLdouble nz)
{
    glNormal3f((GLfloat)nx, (GLfloat)ny, (GLfloat)nz);
}

__declspec(dllexport) void DUET_GL_CALL glNormal3dv(const GLdouble* v)
{
    if (v)
        glNormal3f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2]);
}

__declspec(dllexport) void DUET_GL_CALL glNormal3fv(const GLfloat* v)
{
    if (v)
        glNormal3f(v[0], v[1], v[2]);
}

__declspec(dllexport) void DUET_GL_CALL glNormal3i(GLint nx, GLint ny, GLint nz)
{
    glNormal3f(DuetGlSignedColor(nx, 4294967295.0), DuetGlSignedColor(ny, 4294967295.0),
               DuetGlSignedColor(nz, 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glNormal3iv(const GLint* v)
{
    if (v)
        glNormal3f(DuetGlSignedColor(v[0], 4294967295.0), DuetGlSignedColor(v[1], 4294967295.0),
                   DuetGlSignedColor(v[2], 4294967295.0));
}

__declspec(dllexport) void DUET_GL_CALL glNormal3s(GLshort nx, GLshort ny, GLshort nz)
{
    glNormal3f(DuetGlSignedColor(nx, 65535.0), DuetGlSignedColor(ny, 65535.0), DuetGlSignedColor(nz, 65535.0));
}

__declspec(dllexport) void DUET_GL_CALL glNormal3sv(const GLshort* v)
{
    if (v)
        glNormal3f(DuetGlSignedColor(v[0], 65535.0), DuetGlSignedColor(v[1], 65535.0),
                   DuetGlSignedColor(v[2], 65535.0));
}

/* --- Raster position --- */

__declspec(dllexport) void DUET_GL_CALL glRasterPos2d(GLdouble x, GLdouble y)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2dv(const GLdouble* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2f(GLfloat x, GLfloat y)
{
    glRasterPos4f(x, y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2fv(const GLfloat* v)
{
    if (v)
        glRasterPos4f(v[0], v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2i(GLint x, GLint y)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2iv(const GLint* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2s(GLshort x, GLshort y)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos2sv(const GLshort* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], 0.0f, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3d(GLdouble x, GLdouble y, GLdouble z)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3dv(const GLdouble* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3f(GLfloat x, GLfloat y, GLfloat z)
{
    glRasterPos4f(x, y, z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3fv(const GLfloat* v)
{
    if (v)
        glRasterPos4f(v[0], v[1], v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3i(GLint x, GLint y, GLint z)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3iv(const GLint* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3s(GLshort x, GLshort y, GLshort z)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos3sv(const GLshort* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], 1.0f);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4d(GLdouble x, GLdouble y, GLdouble z, GLdouble w)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4dv(const GLdouble* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4fv(const GLfloat* v)
{
    if (v)
        glRasterPos4f(v[0], v[1], v[2], v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4i(GLint x, GLint y, GLint z, GLint w)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4iv(const GLint* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4s(GLshort x, GLshort y, GLshort z, GLshort w)
{
    glRasterPos4f((GLfloat)x, (GLfloat)y, (GLfloat)z, (GLfloat)w);
}

__declspec(dllexport) void DUET_GL_CALL glRasterPos4sv(const GLshort* v)
{
    if (v)
        glRasterPos4f((GLfloat)v[0], (GLfloat)v[1], (GLfloat)v[2], (GLfloat)v[3]);
}

/* --- Rectangles --- */

__declspec(dllexport) void DUET_GL_CALL glRectf(GLfloat x1, GLfloat y1, GLfloat x2, GLfloat y2)
{
    glBegin(0x0007u /* GL_QUADS */);
    glVertex4f(x1, y1, 0.0f, 1.0f);
    glVertex4f(x2, y1, 0.0f, 1.0f);
    glVertex4f(x2, y2, 0.0f, 1.0f);
    glVertex4f(x1, y2, 0.0f, 1.0f);
    glEnd();
}

__declspec(dllexport) void DUET_GL_CALL glRectd(GLdouble x1, GLdouble y1, GLdouble x2, GLdouble y2)
{
    glRectf((GLfloat)x1, (GLfloat)y1, (GLfloat)x2, (GLfloat)y2);
}

__declspec(dllexport) void DUET_GL_CALL glRectdv(const GLdouble* v1, const GLdouble* v2)
{
    if (v1 && v2)
        glRectf((GLfloat)v1[0], (GLfloat)v1[1], (GLfloat)v2[0], (GLfloat)v2[1]);
}

__declspec(dllexport) void DUET_GL_CALL glRectfv(const GLfloat* v1, const GLfloat* v2)
{
    if (v1 && v2)
        glRectf(v1[0], v1[1], v2[0], v2[1]);
}

__declspec(dllexport) void DUET_GL_CALL glRecti(GLint x1, GLint y1, GLint x2, GLint y2)
{
    glRectf((GLfloat)x1, (GLfloat)y1, (GLfloat)x2, (GLfloat)y2);
}

__declspec(dllexport) void DUET_GL_CALL glRectiv(const GLint* v1, const GLint* v2)
{
    if (v1 && v2)
        glRectf((GLfloat)v1[0], (GLfloat)v1[1], (GLfloat)v2[0], (GLfloat)v2[1]);
}

__declspec(dllexport) void DUET_GL_CALL glRects(GLshort x1, GLshort y1, GLshort x2, GLshort y2)
{
    glRectf((GLfloat)x1, (GLfloat)y1, (GLfloat)x2, (GLfloat)y2);
}

__declspec(dllexport) void DUET_GL_CALL glRectsv(const GLshort* v1, const GLshort* v2)
{
    if (v1 && v2)
        glRectf((GLfloat)v1[0], (GLfloat)v1[1], (GLfloat)v2[0], (GLfloat)v2[1]);
}

/* --- Colour index ---
 * Every pixel format is RGBA: the current index is state that no pixel shows. */

__declspec(dllexport) void DUET_GL_CALL glIndexd(GLdouble c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexdv(const GLdouble* c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexf(GLfloat c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexfv(const GLfloat* c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexi(GLint c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexiv(const GLint* c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexs(GLshort c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexsv(const GLshort* c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexub(GLubyte c)
{
    (void)c;
}

__declspec(dllexport) void DUET_GL_CALL glIndexubv(const GLubyte* c)
{
    (void)c;
}

#endif /* DUETOS_COMMON_DUET_GL11_VARIANTS_H */
