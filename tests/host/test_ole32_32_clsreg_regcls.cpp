// test_ole32_32_clsreg_regcls.cpp - REGCLS semantics of the PE32 ole32
// class-object table (userland/libs/ole32_32/ole32_32_clsreg.h):
//   * REGCLS_SINGLEUSE is retired by its first Ole32ClassActivate;
//   * MULTIPLEUSE / MULTI_SEPARATE survive activation;
//   * REGCLS_SUSPENDED registrations are invisible until
//     Ole32ClassResume (CoResumeClassObjects);
//   * Ole32ClassLookup stays a non-consuming peek.

#include "host_test_helper.h"

#include <cstring>

#include "../../userland/libs/ole32_32/ole32_32_clsreg.h"

using namespace duetos_host_test;

namespace
{
const Ole32Guid kClsA = {0x11111111u, 0x2222, 0x3333, {1, 2, 3, 4, 5, 6, 7, 8}};
const Ole32Guid kClsB = {0xAAAAAAAAu, 0xBBBB, 0xCCCC, {8, 7, 6, 5, 4, 3, 2, 1}};
} // namespace

int main()
{
    static Ole32ClassTable t;
    std::memset(&t, 0, sizeof(t));
    int fa = 0;
    int fb = 0;
    unsigned ca = 0;
    unsigned cb = 0;
    void* got = nullptr;
    int retired = 0;

    // SINGLEUSE: peek does not consume, activate does, exactly once.
    EXPECT_EQ(Ole32ClassRegister(&t, &kClsA, &fa, OLE32_CLSCTX_INPROC_SERVER, OLE32_REGCLS_SINGLEUSE, &ca), OLE32_S_OK);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kClsA, OLE32_CLSCTX_INPROC_SERVER) == &fa);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kClsA, OLE32_CLSCTX_INPROC_SERVER) == &fa);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsA, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_S_OK);
    EXPECT_TRUE(got == &fa);
    EXPECT_EQ(retired, 1);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsA, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_REGDB_E_CLASSNOTREG);
    EXPECT_TRUE(got == nullptr);
    EXPECT_EQ(retired, 0);
    EXPECT_EQ(Ole32ClassRevoke(&t, ca, &got), OLE32_REGDB_E_CLASSNOTREG);
    // The CLSID can be registered again once the single-use entry is gone.
    EXPECT_EQ(Ole32ClassRegister(&t, &kClsA, &fa, OLE32_CLSCTX_INPROC_SERVER, OLE32_REGCLS_MULTIPLEUSE, &ca),
              OLE32_S_OK);

    // MULTIPLEUSE survives repeated activation.
    for (int i = 0; i < 3; ++i)
    {
        EXPECT_EQ(Ole32ClassActivate(&t, &kClsA, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_S_OK);
        EXPECT_TRUE(got == &fa);
        EXPECT_EQ(retired, 0);
    }
    EXPECT_EQ(Ole32ClassRevoke(&t, ca, &got), OLE32_S_OK);

    // SUSPENDED is hidden from both lookups until resumed.
    EXPECT_EQ(Ole32ClassRegister(&t, &kClsB, &fb, OLE32_CLSCTX_INPROC_SERVER,
                                 OLE32_REGCLS_MULTIPLEUSE | OLE32_REGCLS_SUSPENDED, &cb),
              OLE32_S_OK);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER) == nullptr);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_REGDB_E_CLASSNOTREG);
    EXPECT_EQ(Ole32ClassResume(&t), OLE32_S_OK);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER) == &fb);
    EXPECT_EQ(Ole32ClassResume(&t), OLE32_S_OK); // idempotent
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_S_OK);
    EXPECT_TRUE(got == &fb);
    EXPECT_EQ(retired, 0);

    // A suspended SINGLEUSE entry is neither consumed nor visible early.
    EXPECT_EQ(Ole32ClassRevoke(&t, cb, &got), OLE32_S_OK);
    EXPECT_EQ(Ole32ClassRegister(&t, &kClsB, &fb, OLE32_CLSCTX_INPROC_SERVER,
                                 OLE32_REGCLS_SINGLEUSE | OLE32_REGCLS_SUSPENDED, &cb),
              OLE32_S_OK);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_REGDB_E_CLASSNOTREG);
    EXPECT_EQ(Ole32ClassResume(&t), OLE32_S_OK);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsB, OLE32_CLSCTX_INPROC_SERVER, &got, &retired), OLE32_S_OK);
    EXPECT_EQ(retired, 1);

    // Argument validation.
    EXPECT_EQ(Ole32ClassActivate(&t, nullptr, 1, &got, &retired), OLE32_E_INVALIDARG);
    EXPECT_EQ(Ole32ClassActivate(&t, &kClsA, 1, nullptr, &retired), OLE32_E_INVALIDARG);

    return duetos_host_test::finish_main("ole32_32_clsreg_regcls");
}
