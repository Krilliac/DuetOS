// libFuzzer harness for msi.dll's untrusted-input parsers
// (userland/libs/msi): compound file, string pool and tables, the MSZIP
// cabinet, and the plan built from them.
//
// Two entry paths per input, chosen by the first byte: the whole input as a
// .msi package, or as a bare cabinet (so the cabinet and DEFLATE decoder are
// reached without first having to synthesise a compound file around them).

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define MSI_ALLOC(n) malloc(n)
#define MSI_FREE(p) free(p)
#include "../../userland/libs/msi/msi_install.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > (1u << 20))
        return 0;
    const u8* body = data + 1;
    const u32 len = static_cast<u32>(size - 1);
    if (data[0] & 1)
    {
        MsiCab cab;
        if (MsiCabOpen(&cab, body, len))
        {
            const u8* out = nullptr;
            u32 out_len = 0;
            (void)MsiCabExtract(&cab, "HelloFile", &out, &out_len);
            (void)MsiCabExtract(&cab, "BigFile", &out, &out_len);
        }
        MsiCabClose(&cab);
        return 0;
    }
    MsiPlan* plan = static_cast<MsiPlan*>(malloc(sizeof(MsiPlan)));
    if (plan)
    {
        (void)MsiPlanBuild(plan, body, len, "X:\\Users\\fuzz", 1);
        MsiPlanClose(plan);
        free(plan);
    }
    return 0;
}
