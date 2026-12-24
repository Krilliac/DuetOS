/*
 * smoke_pixels.h - read back what a program has drawn. Include after
 * smoke_common.h; link with -lgdi32. (gdi32's GetPixel has no read-back.)
 */
#ifndef DUETOS_SMOKE_PIXELS_H
#define DUETOS_SMOKE_PIXELS_H

/* One pixel of any DC, by way of a 1 x 1 bitmap. For a window pass the HWND
 * itself: gdi32's BitBlt hands its source to the kernel as it is. */
static COLORREF SmokePixelOf(HDC dc, int x, int y)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 1, -1, 1, 32, BI_RGB, 0, 0, 0, 0, 0}, {{0, 0, 0, 0}}};
    DWORD bgr = 0;
    COLORREF c = CLR_INVALID;
    HDC mem = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(NULL, 1, 1);
    if (mem != NULL && bmp != NULL)
    {
        HGDIOBJ old = SelectObject(mem, bmp);
        if (BitBlt(mem, 0, 0, 1, 1, dc, x, y, SRCCOPY) && GetDIBits(mem, bmp, 0, 1, &bgr, &info, DIB_RGB_COLORS) == 1)
            c = RGB((bgr >> 16) & 255, (bgr >> 8) & 255, bgr & 255);
        SelectObject(mem, old);
    }
    DeleteObject(bmp);
    DeleteDC(mem);
    return c;
}

/* True when `got` is (r, g, b), give or take 2. Prints any other colour as 00BBGGRR;
 * FFFFFFFF is a failed read. */
static int SmokeNear(COLORREF got, int r, int g, int b)
{
    const int dr = (int)GetRValue(got) - r, dg = (int)GetGValue(got) - g, db = (int)GetBValue(got) - b;
    if (got != CLR_INVALID && dr >= -2 && dr <= 2 && dg >= -2 && dg <= 2 && db >= -2 && db <= 2)
        return 1;
    char line[] = "(read 00000000)";
    for (int i = 0; i < 8; ++i)
        line[6 + i] = "0123456789ABCDEF"[(got >> (28 - 4 * i)) & 15u];
    SmokeOut(line);
    return 0;
}

#endif /* DUETOS_SMOKE_PIXELS_H */
