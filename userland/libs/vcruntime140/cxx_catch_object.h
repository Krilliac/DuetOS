/*
 * userland/libs/vcruntime140/cxx_catch_object.h
 *
 * Catch-object construction for the vcruntime140 C++ EH personality:
 * how the object a catch clause names is produced from the thrown
 * object, given the CatchableType the type match selected. Freestanding
 * (no libc, no syscalls), shared by vcruntime140.c and the host test
 * tests/host/test_cxxeh_catch_object.cpp.
 *
 * Reference: MSVC 14.44.35207 crt/src/vcruntime/frame.cpp,
 * BuildCatchObjectHelperInternal (lines 1812-1905) and
 * BuildCatchObjectInternal (lines 1992-2004), and
 * crt/src/vcruntime/ehhelpers.cpp __AdjustPointer (lines 43-60):
 *
 *   - catch by reference (frame.cpp 1860-1869): the reference binds
 *     __AdjustPointer(exception object, CT_THISDISP) -- for every type,
 *     simple or not (a simple type's THISDISP is zero unless it is a
 *     pointer to a class, see below);
 *   - simple type by value (1870-1881): CT_SIZE bytes are copied, and
 *     when CT_SIZE == sizeof(void*) and the copied value is non-null it
 *     is itself passed through __AdjustPointer: a thrown Derived*
 *     caught as Base2* becomes the Base2 sub-object pointer;
 *   - class by value without a copy function (1884-1888): CT_SIZE bytes
 *     copied from the adjusted sub-object;
 *   - class by value with a copy function (1889-1897, 1992-2004): the
 *     copy constructor runs on the adjusted sub-object, with the extra
 *     "most derived" argument 1 when CT_HASVB.
 *
 * MSVC quirk kept as is: a reference to a pointer (catch(Base2*&)) of a
 * thrown Derived* binds &thrown_pointer + mdisp, exactly as frame.cpp
 * does -- MSVC applies THISDISP to the address of the exception object,
 * not to the pointer value. With mdisp == 0 (single inheritance, or the
 * first base) that is the thrown pointer itself, as programs expect.
 */
#ifndef DUETOS_VCRUNTIME140_CXX_CATCH_OBJECT_H
#define DUETOS_VCRUNTIME140_CXX_CATCH_OBJECT_H

/* MSVC CatchableType (image-relative RVAs on x64). */
typedef struct
{
    unsigned int properties;
    int type_info; /* RVA TypeDescriptor */
    int this_mdisp;
    int this_pdisp;
    int this_vdisp;
    int size;
    int copy_ctor; /* RVA, 0 = bitwise copy */
} catchable_type;

/* CatchableType::properties bits. */
#define CT_IS_SIMPLE_TYPE 0x1u /* scalar / pointer */
#define CT_HAS_VIRTUAL_BASE 0x4u

/* cxx_build_catch_object results (MSVC's BuildCatchObjectHelper return). */
#define CXX_CATCH_DONE 0         /* catch object complete (or none) */
#define CXX_CATCH_COPY_CTOR 1    /* call copy_ctor(slot, *out_src) */
#define CXX_CATCH_COPY_CTOR_VB 2 /* call copy_ctor(slot, *out_src, 1) */

/* __AdjustPointer: the address of the sub-object `ct`'s PMD names inside
 * the object at `p` -- a base at a fixed offset, or a virtual base found
 * through the vbtable at p + pdisp. */
static inline void* cxx_adjust_pointer(void* p, const catchable_type* ct)
{
    unsigned char* r = (unsigned char*)p + ct->this_mdisp;
    if (ct->this_pdisp >= 0)
    {
        const unsigned char* vbtable = *(const unsigned char* const*)((unsigned char*)p + ct->this_pdisp);
        r += *(const int*)(vbtable + ct->this_vdisp);
        r += ct->this_pdisp;
    }
    return r;
}

/* Build the catch object in `slot` (the catch variable's frame slot).
 * `ct` is the matched CatchableType, NULL for catch(...). `by_ref` is the
 * handler's HT_IsReference adjective. On CXX_CATCH_COPY_CTOR[_VB],
 * *out_src is the adjusted source the caller passes to the copy
 * constructor. A null thrown object (never produced by
 * _CxxThrowException) leaves a null in the slot. */
static inline int cxx_build_catch_object(void** slot, int by_ref, const catchable_type* ct, void* thrown_obj,
                                         void** out_src)
{
    *out_src = (void*)0;
    if (ct == (const catchable_type*)0 || thrown_obj == (void*)0)
    {
        /* catch(...) names no object; keep the address for a handler
         * that reads it anyway. */
        *slot = thrown_obj;
        return CXX_CATCH_DONE;
    }
    if (by_ref)
    {
        *slot = cxx_adjust_pointer(thrown_obj, ct);
        return CXX_CATCH_DONE;
    }
    if ((ct->properties & CT_IS_SIMPLE_TYPE) != 0u)
    {
        unsigned char* d = (unsigned char*)slot;
        const unsigned char* s = (const unsigned char*)thrown_obj;
        for (int k = 0; k < ct->size; ++k)
            d[k] = s[k];
        if (ct->size == (int)sizeof(void*) && *slot != (void*)0)
            *slot = cxx_adjust_pointer(*slot, ct);
        return CXX_CATCH_DONE;
    }
    void* src = cxx_adjust_pointer(thrown_obj, ct);
    if (ct->copy_ctor != 0)
    {
        *out_src = src;
        return ((ct->properties & CT_HAS_VIRTUAL_BASE) != 0u) ? CXX_CATCH_COPY_CTOR_VB : CXX_CATCH_COPY_CTOR;
    }
    if (ct->size != 0)
    {
        unsigned char* d = (unsigned char*)slot;
        const unsigned char* s = (const unsigned char*)src;
        for (int k = 0; k < ct->size; ++k)
            d[k] = s[k];
        return CXX_CATCH_DONE;
    }
    /* Unsized, uncopyable record: hand the handler the sub-object address. */
    *slot = src;
    return CXX_CATCH_DONE;
}

#endif /* DUETOS_VCRUNTIME140_CXX_CATCH_OBJECT_H */
