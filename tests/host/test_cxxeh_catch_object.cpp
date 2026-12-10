// tests/host/test_cxxeh_catch_object.cpp
//
// Host unit test for userland/libs/vcruntime140/cxx_catch_object.h, the
// catch-object construction of the vcruntime140 C++ EH personality
// (review G5). Expected values follow MSVC 14.44.35207
// crt/src/vcruntime/frame.cpp BuildCatchObjectHelperInternal and
// ehhelpers.cpp __AdjustPointer:
//   - a thrown Derived* caught by value as Base2* (multiple inheritance,
//     Base2 at a non-zero offset) is the Base2 sub-object pointer;
//   - a null pointer stays null; a non-pointer simple type is copied
//     unadjusted;
//   - a pointer to a class with a virtual base is adjusted through the
//     pointed-to object's vbtable;
//   - references bind the adjusted exception-object address (including
//     MSVC's reference-to-pointer behaviour);
//   - classes: copied from, or copy-constructed from, the adjusted
//     sub-object.

#include "host_test_helper.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../../userland/libs/vcruntime140/cxx_catch_object.h"

namespace
{

struct Base1
{
    long long a;
};
struct Base2
{
    long long b;
};
struct Derived : Base1, Base2
{
    long long c;
};

catchable_type ct_simple_ptr(int mdisp, int pdisp = -1, int vdisp = 0)
{
    return catchable_type{CT_IS_SIMPLE_TYPE, 1, mdisp, pdisp, vdisp, static_cast<int>(sizeof(void*)), 0};
}

void test_pointer_by_value_is_base_adjusted()
{
    Derived d{};
    d.a = 0x1111;
    d.b = 0x2222;
    d.c = 0x3333;
    Derived* thrown = &d; // the exception object is the pointer itself
    const int base2_off = static_cast<int>(reinterpret_cast<char*>(static_cast<Base2*>(&d)) - reinterpret_cast<char*>(&d));
    EXPECT_TRUE(base2_off != 0);

    // catch (Base2* p): p must be the Base2 sub-object.
    const catchable_type ct = ct_simple_ptr(base2_off);
    void* slot[2] = {nullptr, nullptr};
    void* src = reinterpret_cast<void*>(1);
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ct, &thrown, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(static_cast<Base2*>(&d)));
    EXPECT_EQ(static_cast<Base2*>(slot[0])->b, 0x2222);
    EXPECT_TRUE(src == nullptr);

    // catch (Base1* p): offset 0, unchanged.
    const catchable_type ct1 = ct_simple_ptr(0);
    slot[0] = nullptr;
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ct1, &thrown, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(&d));

    // A thrown null Derived* stays null (MSVC: `&& *pCatchBuffer`).
    Derived* null_thrown = nullptr;
    slot[0] = reinterpret_cast<void*>(0x55);
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ct, &null_thrown, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == nullptr);

    // A non-pointer simple type (int, size 4) is copied, never adjusted.
    int thrown_int = 0x7788;
    const catchable_type cti{CT_IS_SIMPLE_TYPE, 1, 0, -1, 0, 4, 0};
    int islot[4] = {0, 0, 0, 0};
    EXPECT_EQ(cxx_build_catch_object(reinterpret_cast<void**>(islot), 0, &cti, &thrown_int, &src), CXX_CATCH_DONE);
    EXPECT_EQ(islot[0], 0x7788);
    EXPECT_EQ(islot[1], 0);
}

void test_pointer_to_virtual_base()
{
    // Model a class whose virtual base sits at vbptr + vbtable[1]:
    // object = { vbptr @0, ..., virtual base @40 }.
    alignas(8) unsigned char obj[64] = {};
    alignas(4) int vbtable[2] = {0, 40}; // vbtable[0] = self, [1] = offset of the vbase from the vbptr
    unsigned char* vbptr_val = reinterpret_cast<unsigned char*>(vbtable);
    std::memcpy(obj, &vbptr_val, sizeof(vbptr_val));
    void* thrown = obj;
    const catchable_type ct = ct_simple_ptr(0, 0, 4); // mdisp 0, pdisp 0, vdisp 4
    void* slot[1] = {nullptr};
    void* src = nullptr;
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ct, &thrown, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(obj + 40));
}

void test_references_and_classes()
{
    Derived d{};
    d.b = 0x4242;
    const int base2_off = static_cast<int>(reinterpret_cast<char*>(static_cast<Base2*>(&d)) - reinterpret_cast<char*>(&d));
    // catch (Base2& r) of a thrown Derived (class, by reference).
    const catchable_type ctc{0, 1, base2_off, -1, 0, static_cast<int>(sizeof(Base2)), 0};
    void* slot[4] = {nullptr, nullptr, nullptr, nullptr};
    void* src = nullptr;
    EXPECT_EQ(cxx_build_catch_object(slot, 1, &ctc, &d, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(static_cast<Base2*>(&d)));
    // catch (Base2 v): trivially copyable, copied from the sub-object.
    Base2 v{};
    EXPECT_EQ(cxx_build_catch_object(reinterpret_cast<void**>(&v), 0, &ctc, &d, &src), CXX_CATCH_DONE);
    EXPECT_EQ(v.b, 0x4242);
    // catch (Base2 v) with a copy constructor: the caller runs it on the sub-object.
    const catchable_type ctx{0, 1, base2_off, -1, 0, static_cast<int>(sizeof(Base2)), 0x1000};
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ctx, &d, &src), CXX_CATCH_COPY_CTOR);
    EXPECT_TRUE(src == static_cast<void*>(static_cast<Base2*>(&d)));
    const catchable_type ctv{CT_HAS_VIRTUAL_BASE, 1, base2_off, -1, 0, static_cast<int>(sizeof(Base2)), 0x1000};
    EXPECT_EQ(cxx_build_catch_object(slot, 0, &ctv, &d, &src), CXX_CATCH_COPY_CTOR_VB);
    // catch (int& r): the exception object's address.
    int thrown_int = 5;
    const catchable_type cti{CT_IS_SIMPLE_TYPE, 1, 0, -1, 0, 4, 0};
    EXPECT_EQ(cxx_build_catch_object(slot, 1, &cti, &thrown_int, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(&thrown_int));
    // catch (Base1*& r) of a thrown Derived*: Base1 is at offset 0, so the
    // reference binds the thrown pointer object itself.
    Derived* thrown_ptr = &d;
    const catchable_type ctp0 = ct_simple_ptr(0);
    EXPECT_EQ(cxx_build_catch_object(slot, 1, &ctp0, &thrown_ptr, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(&thrown_ptr));
    // catch (Base2*& r): MSVC applies THISDISP to the exception object's
    // address (frame.cpp 1867-1868); reproduced as is.
    const catchable_type ctp = ct_simple_ptr(base2_off);
    EXPECT_EQ(cxx_build_catch_object(slot, 1, &ctp, &thrown_ptr, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(reinterpret_cast<char*>(&thrown_ptr) + base2_off));
    // catch (...): no type, the slot gets the thrown object's address.
    EXPECT_EQ(cxx_build_catch_object(slot, 0, nullptr, &d, &src), CXX_CATCH_DONE);
    EXPECT_TRUE(slot[0] == static_cast<void*>(&d));
}

} // namespace

int main()
{
    test_pointer_by_value_is_base_adjusted();
    test_pointer_to_virtual_base();
    test_references_and_classes();
    return duetos_host_test::finish_main("cxxeh_catch_object");
}
