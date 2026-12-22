/* Without a depth-stencil view, or with one that does not fit the target, there
 * is no depth test. d3d11 must not invent a private depth buffer. */
#include "d3d11_host_rig.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

static const float kBlack[4] = {0, 0, 0, 1};

static ID3D11RTVImpl* make_target(UINT w, UINT h, ID3D11Texture2DImpl** tex)
{
    void* rtv = NULL;
    W2A_EXPECT(rig_texture(w, h, 1, 87, NULL, tex) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, *tex, NULL, &rtv) == DX_S_OK);
    return (ID3D11RTVImpl*)rtv;
}

static void* make_depth(UINT w, UINT h)
{
    ID3D11Texture2DImpl* t = NULL;
    void* dsv = NULL;
    W2A_EXPECT(rig_texture(w, h, 1, 45 /* D24_UNORM_S8_UINT */, NULL, &t) == DX_S_OK);
    W2A_EXPECT(dev_CreateDepthStencilView(g_rig_dev, t, NULL, &dsv) == DX_S_OK);
    tx_Release(t);
    return dsv;
}

/* Depth LESS with writes; stencil optional: EQUAL against ref, keep. */
static void bind_depth_state(int stencil, UINT ref)
{
    UINT desc[13];
    memset(desc, 0, sizeof(desc));
    desc[0] = 1;                      /* DepthEnable */
    desc[1] = 1;                      /* D3D11_DEPTH_WRITE_MASK_ALL */
    desc[2] = 2;                      /* LESS */
    desc[3] = (UINT)stencil;          /* StencilEnable */
    desc[4] = 0x0000FFFFu;            /* read / write masks */
    for (int f = 5; f < 13; f += 4)
    {
        desc[f] = desc[f + 1] = desc[f + 2] = 1; /* KEEP */
        desc[f + 3] = 3;                         /* EQUAL */
    }
    void* dss = NULL;
    W2A_EXPECT(dev_CreateDepthStencilState(g_rig_dev, desc, &dss) == DX_S_OK);
    ctx_OMSetDepthStencilState(g_rig_ctx, (ID3D11StateImpl*)dss, ref);
    state_Release((ID3D11StateImpl*)dss);
}

int main(void)
{
    rig_open();
    ID3D11Texture2DImpl* tex = NULL;
    ID3D11RTVImpl* rtv = make_target(64, 64, &tex);
    ID3D11RTVImpl* const rtvs[1] = {rtv};

    /* No view: the later quad wins at equal depth. */
    bind_depth_state(0, 0);
    ctx_OMSetRenderTargets(g_rig_ctx, 1, rtvs, NULL);
    ctx_ClearRenderTargetView(g_rig_ctx, rtv, kBlack);
    rig_quad(0.0f, 1, 0, 0);
    rig_quad(0.0f, 0, 1, 0);
    W2A_EXPECT(rig_pixel(tex, 32, 32) == 0xFF00FF00u);

    /* No view: no stencil test either, whatever the state asks for. */
    bind_depth_state(1, 5);
    rig_quad(0.0f, 0, 0, 1);
    W2A_EXPECT(rig_pixel(tex, 32, 32) == 0xFF0000FFu);
    bind_depth_state(0, 0);

    /* A view of another size: the same picture every frame. */
    void* small = make_depth(32, 32);
    ctx_OMSetRenderTargets(g_rig_ctx, 1, rtvs, small);
    for (int frame = 0; frame < 2; ++frame)
    {
        ctx_ClearRenderTargetView(g_rig_ctx, rtv, kBlack);
        ctx_ClearDepthStencilView(g_rig_ctx, small, 1, 1.0f, 0);
        rig_quad(0.5f, 1, 1, 0);
        W2A_EXPECT(rig_pixel(tex, 32, 32) == 0xFFFFFF00u);
    }

    /* A view that fits still occludes. */
    void* dsv = make_depth(64, 64);
    ctx_OMSetRenderTargets(g_rig_ctx, 1, rtvs, dsv);
    ctx_ClearDepthStencilView(g_rig_ctx, dsv, 1, 1.0f, 0);
    rig_quad(0.2f, 0, 1, 0);
    rig_quad(0.8f, 1, 0, 0);
    W2A_EXPECT(rig_pixel(tex, 32, 32) == 0xFF00FF00u);

    ctx_OMSetRenderTargets(g_rig_ctx, 0, NULL, NULL);
    dsv_Release((ID3D11DSVImpl*)small);
    dsv_Release((ID3D11DSVImpl*)dsv);
    rtv_Release(rtv);
    tx_Release(tex);
    rig_close();
    return w2a_finish("d3d11_hidden_depth");
}
