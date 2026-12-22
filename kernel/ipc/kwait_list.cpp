/*
 * DuetOS - per-object list of multi-object waiters. See kwait_list.h.
 */

#include "ipc/kwait_list.h"

#include "core/panic.h"

namespace duetos::ipc
{

void KWaitListAdd(KWaitList* list, KWaitBlock* block, KMultiWaiter* waiter)
{
    KASSERT(list != nullptr && block != nullptr && waiter != nullptr, "ipc/kwait", "add: null argument");
    sync::SpinLockGuard guard(list->lock);
    block->waiter = waiter;
    block->prev = nullptr;
    block->next = list->head;
    if (list->head != nullptr)
        list->head->prev = block;
    list->head = block;
}

void KWaitListRemove(KWaitList* list, KWaitBlock* block)
{
    KASSERT(list != nullptr && block != nullptr, "ipc/kwait", "remove: null argument");
    sync::SpinLockGuard guard(list->lock);
    KASSERT(block->prev != nullptr || list->head == block, "ipc/kwait", "remove: block is not on this list");
    if (block->prev != nullptr)
        block->prev->next = block->next;
    else
        list->head = block->next;
    if (block->next != nullptr)
        block->next->prev = block->prev;
    *block = KWaitBlock{};
}

void KWaitListSignal(KWaitList* list)
{
    // The lock is held across the wakes on purpose: it is what keeps each
    // waiter's stack frame alive, because a waiter has to take it to unlink
    // before it can return.
    sync::SpinLockGuard guard(list->lock);
    for (KWaitBlock* block = list->head; block != nullptr; block = block->next)
    {
        KMultiWaiter* waiter = block->waiter;
        (void)__atomic_add_fetch(&waiter->sequence, 1, __ATOMIC_RELEASE);
        (void)sched::WaitQueueWakeAll(&waiter->queue);
    }
}

} // namespace duetos::ipc
