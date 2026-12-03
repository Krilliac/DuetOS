/*
 * userland/libs/avrt/avrt.c — DuetOS avrt.dll (PE64).
 *
 * Implements Multimedia Class Scheduler Service (MMCSS) exports used by
 * Godot 4 (Material Maker) and WASAPI audio threads.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10540000).
 */

typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;

__declspec(dllexport) HANDLE AvSetMmThreadCharacteristicsW(const unsigned short* TaskName, DWORD* TaskIndex)
{
    (void)TaskName;
    if (TaskIndex && *TaskIndex == 0u)
        *TaskIndex = 1u;
    return (HANDLE)0x41565254ULL; /* non-NULL task handle sentinel */
}

__declspec(dllexport) HANDLE AvSetMmThreadCharacteristicsA(const char* TaskName, DWORD* TaskIndex)
{
    (void)TaskName;
    if (TaskIndex && *TaskIndex == 0u)
        *TaskIndex = 1u;
    return (HANDLE)0x41565254ULL;
}

__declspec(dllexport) BOOL AvSetMmThreadPriority(HANDLE AvrtHandle, int Priority)
{
    (void)AvrtHandle;
    (void)Priority;
    return 1;
}

__declspec(dllexport) BOOL AvRevertMmThreadCharacteristics(HANDLE AvrtHandle)
{
    (void)AvrtHandle;
    return 1;
}

__declspec(dllexport) HANDLE AvSetMmMaxThreadCharacteristicsW(const unsigned short* FirstTask,
                                                              const unsigned short* SecondTask, DWORD* TaskIndex)
{
    (void)SecondTask;
    return AvSetMmThreadCharacteristicsW(FirstTask, TaskIndex);
}
