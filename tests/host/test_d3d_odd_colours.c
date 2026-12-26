/* Colours and mip levels that are no numbers, or none in range, through the
 * shipping d3d11.c and the packers all Direct3D DLLs share. A clear, a draw
 * and the Vulkan tape give the same byte: a NaN is 0, everything above 1 is
 * 255, infinity too. Built with -fsanitize=float-cast-overflow. */
#include "d3d11_host_rig.h"
#include "dxbc_build.h"

static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0; /* no Vulkan device */
}

static const struct
{
    UINT bits;
    BYTE want;
} kColours[] = {
    {0x00000000u, 0},   {0x80000000u, 0},   /* 0, -0 */
    {0x3F800000u, 255}, {0x3F000000u, 127}, /* 1, 0.5 */
    {0x3F7FFFFFu, 255}, {0x3F800001u, 255}, /* next to 1 */
    {0x00000001u, 0},   {0xBF800000u, 0},   /* the smallest, -1 */
    {0x40000000u, 255}, {0x7F7FFFFFu, 255}, /* 2, the largest */
    {0xFF7FFFFFu, 0},   {0x7F800000u, 255}, /* its negative, infinity */
    {0xFF800000u, 0},   {0x7FC00000u, 0},   /* -infinity, NaN */
    {0xFFC00000u, 0},   {0x7F800001u, 0},   /* -NaN, a signalling NaN */
};

static void expect_px(const char* what, UINT bits, DWORD got, DWORD want)
{
    if (got != want)
        printf("%s of %08x: got %08x, want %08x\n", what, bits, (unsigned)got, (unsigned)want);
    W2A_EXPECT(got == want);
}

/* A pixel shader whose output is the constant `bits` in every component. */
static ID3D11ShaderImpl* constant_shader(UINT bits)
{
    static const SigEl kIn[1] = {{"SV_Position", 0, 1, 3, 0, 15}};
    static const SigEl kOut[1] = {{"SV_Target", 0, 0, 3, 0, 15}};
    static BYTE code[4096];
    const UINT body[] = {OP(54, 8), OUT(0), 0x00004E46u, bits, bits, bits, bits, RET};
    void* ps = NULL;
    const UINT n = dxbc_build(code, 0, kIn, 1, kOut, 1, body, sizeof(body) / 4);
    W2A_EXPECT(dev_CreatePixelShader(g_rig_dev, code, n, NULL, &ps) == DX_S_OK && ps);
    return (ID3D11ShaderImpl*)ps;
}

static void check_colours(void)
{
    static const SigEl kVsIn[2] = {{"POSITION", 0, 0, 3, 0, 15}, {"COLOR", 0, 0, 3, 1, 15}};
    static const SigEl kVsOut[1] = {{"SV_Position", 0, 1, 3, 0, 15}};
    static const UINT kPass[] = {MOV(OUT(0), IN(0)), RET};
    static BYTE code[4096];
    ID3D11Texture2DImpl* target = NULL;
    void *rtv = NULL, *vs = NULL;
    const UINT n = dxbc_build(code, 1, kVsIn, 2, kVsOut, 1, kPass, sizeof(kPass) / 4);
    W2A_EXPECT(dev_CreateVertexShader(g_rig_dev, code, n, NULL, &vs) == DX_S_OK && vs);
    W2A_EXPECT(rig_texture(8, 8, 1, 87, NULL, &target) == DX_S_OK);
    W2A_EXPECT(dev_CreateRenderTargetView(g_rig_dev, target, NULL, &rtv) == DX_S_OK);
    ID3D11RTVImpl* const views[1] = {(ID3D11RTVImpl*)rtv};
    ctx_OMSetRenderTargets(g_rig_ctx, 1, views, NULL);
    for (size_t i = 0; i < sizeof(kColours) / sizeof(kColours[0]); ++i)
    {
        const UINT bits = kColours[i].bits;
        const DWORD want = 0x01010101u * kColours[i].want;
        float c[4];
        for (int k = 0; k < 4; ++k)
            memcpy(&c[k], &bits, 4);
        /* What the tape records for a clear. */
        expect_px("tape", bits, dxr_pack_rgba(c[0], c[1], c[2], c[3]), want);
        ctx_ClearRenderTargetView(g_rig_ctx, views[0], c);
        expect_px("clear", bits, rig_pixel(target, 3, 3), want);

        const float other[4] = {0.2f, 0.4f, 0.6f, 0.8f};
        ctx_ClearRenderTargetView(g_rig_ctx, views[0], other);
        ID3D11ShaderImpl* const ps = constant_shader(bits);
        ctx_VSSetShader(g_rig_ctx, (ID3D11ShaderImpl*)vs, NULL, 0);
        ctx_PSSetShader(g_rig_ctx, ps, NULL, 0);
        rig_quad(0.5f, 1.0f, 1.0f, 1.0f);
        expect_px("draw", bits, rig_pixel(target, 3, 3), want);
        shader_Release(ps);
    }
    /* One odd component leaves the other three alone. */
    const float mixed[4] = {1.0f, dxbc_u2f(0x7FC00000u), dxbc_u2f(0x7F800000u), 0.5f};
    ctx_ClearRenderTargetView(g_rig_ctx, views[0], mixed);
    expect_px("clear (1, NaN, infinity, 0.5)", 0, rig_pixel(target, 0, 0), 0x7FFF00FFu);
    ctx_ClearState(g_rig_ctx);
    shader_Release((ID3D11ShaderImpl*)vs);
    rtv_Release((ID3D11RTVImpl*)rtv);
    tx_Release(target);
}

/* sample_l: a level past the last one is the last one, however far past. */
static void check_lod(void)
{
    static BYTE pixels[16 * 16 * 4];
    for (UINT i = 0; i < sizeof(pixels); ++i)
        pixels[i] = (BYTE)(i * 37u + i / 64u * 11u);
    DxbcTexture2D tex;
    DxbcSampler samp;
    memset(&tex, 0, sizeof(tex));
    memset(&samp, 0, sizeof(samp));
    tex.pixels = pixels;
    tex.width = tex.height = 16;
    tex.format = 87;
    samp.filter = DXBC_FILTER_BILINEAR;
    static const struct
    {
        UINT bits;
        float same_as;
    } kLods[] = {
        {0x40000000u, 2.5f}, {0x3FFFFFFFu, 1.0f}, {0x3F7FFFFFu, 0.0f}, /* 2, next below 2, next below 1 */
        {0x4F000000u, 3.0f}, {0x7E28E7F0u, 3.0f}, {0x7F7FFFFFu, 3.0f}, /* 2^31, 5.6e37, the largest */
        {0x7F800000u, 3.0f}, {0xFF800000u, 0.0f}, {0x7FC00000u, 0.0f}, /* infinity, -infinity, NaN */
        {0xBF800000u, 0.0f},
    };
    const DxbcVec4 last = dxbc_sample_2d_lod(&tex, &samp, 0.3f, 0.7f, 3.0f);
    const DxbcVec4 first = dxbc_sample_2d_lod(&tex, &samp, 0.3f, 0.7f, 1.0f);
    W2A_EXPECT(memcmp(&last, &first, sizeof(last)) != 0); /* the levels can be told apart */
    for (size_t i = 0; i < sizeof(kLods) / sizeof(kLods[0]); ++i)
    {
        const DxbcVec4 got = dxbc_sample_2d_lod(&tex, &samp, 0.3f, 0.7f, dxbc_u2f(kLods[i].bits));
        const DxbcVec4 want = dxbc_sample_2d_lod(&tex, &samp, 0.3f, 0.7f, kLods[i].same_as);
        if (memcmp(&got, &want, sizeof(got)) != 0)
            printf("level %08x is not level %.1f\n", kLods[i].bits, (double)kLods[i].same_as);
        W2A_EXPECT(memcmp(&got, &want, sizeof(got)) == 0);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* what failed is on record when a sanitizer stops the run */
    rig_open();
    check_colours();
    check_lod();
    rig_close();
    return w2a_finish("d3d_odd_colours");
}
