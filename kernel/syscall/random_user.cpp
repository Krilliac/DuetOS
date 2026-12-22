#include "syscall/random_user.h"

#include "crypto/wipe.h"
#include "mm/paging.h"
#include "sched/task_irq_window.h"
#include "util/random.h"

namespace duetos::core
{

u64 RandomFillUser(u64 user_buf, u64 len, bool (*stop)())
{
    u8 chunk[256];
    crypto::ScopeWipe wipe_chunk{chunk, sizeof(chunk)};
    u64 done = 0;
    while (done < len && (done == 0 || !stop()))
    {
        const u64 step = (len - done < sizeof(chunk)) ? (len - done) : sizeof(chunk);
        {
            // The copy stays outside: it runs with SMAP open, and a page
            // fault in it opens its own window.
            sched::ScopedTaskIrqEnable irq_window;
            RandomFillBytes(chunk, step);
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf + done), chunk, step))
            break;
        done += step;
    }
    return done;
}

} // namespace duetos::core
