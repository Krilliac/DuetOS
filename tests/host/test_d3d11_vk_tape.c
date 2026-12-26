/* A D3D11 frame with more draws than one kernel command tape holds. The kernel
 * refuses the 1025th command and then the whole buffer, so d3d11 has to submit
 * before the tape is full. The fake below keeps those two rules and replays with
 * the same rasteriser the DLL uses. */
#include "d3d11_host_rig.h"

enum
{
    kTargetW = 640,
    kTargetH = 480,
    kCols = 40,
    kCellW = 16,
    kCellH = 32,
    kTapeCapacity = 1024, /* kernel kCmdTapeCapacity */
    kImageMem = 1,
    kVertexMem = 2,
};

typedef struct FakeOp
{
    int kind; /* DxVkOp_* */
    DWORD argb;
    UINT value; /* byte offset or vertex count */
} FakeOp;

static BYTE* g_mem[3];
static int g_next_mem = 1;
static FakeOp g_tape[kTapeCapacity];
static int g_ops = 0;
static int g_refused = 0;
static int g_submits = 0;

static long long fake_append(int kind, DWORD argb, UINT value)
{
    if (g_ops >= kTapeCapacity)
    {
        g_refused = 1;
        return 0;
    }
    g_tape[g_ops].kind = kind;
    g_tape[g_ops].argb = argb;
    g_tape[g_ops].value = value;
    ++g_ops;
    return 1;
}

static void fake_replay(void)
{
    DxBackBuffer img;
    memset(&img, 0, sizeof(img));
    img.width = kTargetW;
    img.height = kTargetH;
    img.pitch_bytes = kTargetW * 4;
    img.buffer_bytes = kTargetW * kTargetH * 4;
    img.pixels = g_mem[kImageMem];
    img.magic = DX_BB_MAGIC;
    UINT offset = 0;
    for (int i = 0; i < g_ops; ++i)
    {
        const FakeOp* op = &g_tape[i];
        if (op->kind == DxVkOp_CmdClearColorImage)
        {
            for (UINT p = 0; p < kTargetW * kTargetH; ++p)
                memcpy(img.pixels + p * 4u, &op->argb, 4);
        }
        else if (op->kind == DxVkOp_CmdBindVertexBuffer)
            offset = op->value;
        else
        {
            for (UINT v = 0; v + 2 < op->value; v += 3)
            {
                DxVkVertexV0 t[3];
                memcpy(t, g_mem[kVertexMem] + offset + v * sizeof(t[0]), sizeof(t));
                dxr_shade_tri(&img, t[0].x_px, t[0].y_px, t[1].x_px, t[1].y_px, t[2].x_px, t[2].y_px, t[0].argb,
                              t[1].argb, t[2].argb);
            }
        }
    }
}

static long long dx_host_vk(long long op, const long long a[4])
{
    switch (op)
    {
    case DxVkOp_CreateInstance:
        *(UINT64*)(size_t)a[0] = 0x10;
        return 1;
    case DxVkOp_EnumeratePhysicalDevices:
        *(UINT32*)(size_t)a[1] = 1;
        *(UINT64*)(size_t)a[2] = 0x11;
        return 1;
    case DxVkOp_CreateDevice:
    case DxVkOp_GetDeviceQueue:
        *(UINT64*)(size_t)a[1] = 0x12;
        return 1;
    case DxVkOp_AllocateMemory:
        g_mem[g_next_mem] = (BYTE*)calloc(1, (size_t)a[1]);
        return g_next_mem++;
    case DxVkOp_FreeMemory:
        free(g_mem[a[1]]);
        g_mem[a[1]] = NULL;
        return 1;
    case DxVkOp_MapMemory:
        return (long long)(size_t)g_mem[a[1]];
    case DxVkOp_BindImageMemory:
    case DxVkOp_BindBufferMemory:
        return 1;
    case DxVkOp_BeginCommandBuffer:
        g_ops = 0;
        g_refused = 0;
        return 1;
    case DxVkOp_CmdClearColorImage:
        return fake_append((int)op, (DWORD)a[2], 0);
    case DxVkOp_CmdBindVertexBuffer:
        return fake_append((int)op, 0, (UINT)a[3]);
    case DxVkOp_CmdDraw:
        return fake_append((int)op, 0, (UINT)((UINT64)a[1] >> 32));
    case DxVkOp_EndCommandBuffer:
        return g_refused ? 2 : 1;
    case DxVkOp_QueueSubmit:
        if (g_refused)
            return 0;
        ++g_submits;
        fake_replay();
        return 1;
    default:
        return 0x20; /* a handle; nobody checks the result of the destroy calls */
    }
}

int main(void)
{
    enum
    {
        kDraws = 600
    };
    rig_open();
    D3D11SwapChainImpl* sc = d3d11_swap_alloc(NULL, kTargetW, kTargetH);
    W2A_EXPECT(sc != NULL && DuetOS_D3D11_PeekBackendKind(sc) == 1);
    void* tex = NULL;
    void* rtv = NULL;
    W2A_EXPECT(d3d11sc_GetBuffer(sc, 0, &kIID_ID3D11Texture2D, &tex) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, tex, NULL, &rtv) == DX_S_OK);
    ID3D11RTVImpl* const rtvs[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, rtvs, NULL);

    static RigVertex v[kDraws * 3];
    for (int i = 0; i < kDraws; ++i)
    {
        const float x0 = (float)((i % kCols) * kCellW);
        const float y0 = (float)((i / kCols) * kCellH);
        const float px[3][2] = {{x0, y0}, {x0 + 12, y0}, {x0, y0 + 12}};
        for (int k = 0; k < 3; ++k)
        {
            RigVertex* o = &v[i * 3 + k];
            o->pos[0] = px[k][0] / (kTargetW / 2) - 1.0f;
            o->pos[1] = 1.0f - px[k][1] / (kTargetH / 2);
            o->pos[2] = 0.0f;
            o->pos[3] = 1.0f;
            o->col[0] = o->col[1] = o->col[2] = o->col[3] = 1.0f;
        }
    }
    ID3D11BufferImpl* vb = rig_bind_vertices(v, kDraws * 3);
    const float black[4] = {0, 0, 0, 1};
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, black);
    for (UINT i = 0; i < kDraws; ++i)
        ctx_Draw(g_rig_ctx, 3, i * 3);

    int visible = 0;
    W2A_EXPECT(d3d11sc_Present(sc, 0, 0) == DX_S_OK);
    for (int i = 0; i < kDraws; ++i)
    {
        DWORD px;
        const size_t x = (size_t)(i % kCols) * kCellW + 3, y = (size_t)(i / kCols) * kCellH + 3;
        memcpy(&px, sc->bb->pixels + (y * kTargetW + x) * 4u, 4);
        visible += (px & 0x00FFFFFFu) == 0x00FFFFFFu;
    }
    printf("visible triangles: %d of %d\n", visible, kDraws);
    W2A_EXPECT(visible == kDraws);
    W2A_EXPECT(g_submits >= 1);

    /* A clear on a full tape is not lost either. */
    const float red[4] = {1, 0, 0, 1};
    for (int i = 0; i < kTapeCapacity; ++i)
        ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, black);
    ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, red);
    W2A_EXPECT(d3d11sc_Present(sc, 0, 0) == DX_S_OK);
    DWORD px;
    memcpy(&px, sc->bb->pixels, 4);
    W2A_EXPECT(px == 0xFFFF0000u);

    /* A clear and a draw of one colour meet without a seam, on every step and
     * between two. */
    const float kShades[] = {0.0f, 0.1f, 0.25f, 0.5f, 0.75f, 32.0f / 255.0f, 254.0f / 255.0f, 1.0f};
    for (size_t i = 0; i < sizeof(kShades) / sizeof(kShades[0]); ++i)
    {
        const float c = kShades[i], col[4] = {c, c, c, 1.0f};
        const RigVertex half[3] = {
            {{-1, 1, 0, 1}, {c, c, c, 1}}, {{1, 1, 0, 1}, {c, c, c, 1}}, {{-1, -1, 0, 1}, {c, c, c, 1}}};
        ID3D11BufferImpl* hb = rig_bind_vertices(half, 3);
        ctx_ClearRenderTargetView(g_rig_ctx, (ID3D11RTVImpl*)rtv, col);
        ctx_Draw(g_rig_ctx, 3, 0);
        W2A_EXPECT(DuetOS_D3D11_PeekBackendKind(sc) == 1);
        W2A_EXPECT(d3d11sc_Present(sc, 0, 0) == DX_S_OK);
        DWORD drawn, cleared;
        memcpy(&drawn, sc->bb->pixels + (10u * kTargetW + 10u) * 4u, 4);
        memcpy(&cleared, sc->bb->pixels + (470u * kTargetW + 630u) * 4u, 4);
        if (drawn != cleared)
            printf("shade %f: drawn %08x, cleared %08x\n", (double)c, (unsigned)drawn, (unsigned)cleared);
        W2A_EXPECT(drawn == cleared);
        buf_Release(hb);
    }

    buf_Release(vb);
    rtv_Release((ID3D11RTVImpl*)rtv);
    tx_Release((ID3D11Texture2DImpl*)tex);
    rig_close();
    d3d11sc_Release(sc);
    return w2a_finish("d3d11_vk_tape");
}
