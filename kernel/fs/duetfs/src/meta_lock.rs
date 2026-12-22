// DuetFS metadata lock — serializes every FFI entry that touches a device.
//
// Each FFI call has its own `Fs` (superblock, bitmap, CRC table: read from
// the device, or taken from the state the last call left, mount_cache.rs,
// which this lock guards too) and mutates on-disk metadata through it. Two
// tasks running such calls at once each scan the node table / bitmap
// privately, pick the same free inode or block, and publish over each
// other: the per-block I/O mutex on the C++ side only keeps single 4 KiB
// transfers whole. Holding one lock across the whole call (open, scan,
// allocate, publish, journal commit) makes every FFI entry atomic with
// respect to every other.
//
// The lock is global (all DuetFS volumes share it), not per volume, because
// it guards the one slot of kept mount state (mount_cache.rs), whose rules
// need every call of every volume to pass through it one at a time.
// Transfers do not serialize volumes by themselves; only the C++ side's
// buffer for unaligned blocks is shared, and it has its own mutex.
//
// Kernel builds call two C symbols the kernel defines
// (kernel/fs/duetfs_block_dev.cpp, backed by a sleeping `sched::Mutex`):
//   u32  duetos_duetfs_meta_lock()          -> LOCK_TAKEN if this call took
//        the mutex, LOCK_NOT_NEEDED if it did not need to (same task
//        already holds it, or no scheduler task exists yet in early boot),
//        LOCK_REFUSED if the caller is inside a critical section, where the
//        mutex cannot be slept on: the FFI call then fails (make_dev
//        returns None -> STATUS_INVALID) instead of running unlocked;
//   void duetos_duetfs_meta_unlock(u32 taken) releases only when taken.
// Hosted tests (`cfg(test)`) use an equivalent re-entrant std lock so the
// concurrency test exercises the same guard placement.
//
// Thread affinity: the guard must be dropped on the thread that created
// it (it is a stack value inside one FFI call, never sent anywhere).

#[cfg(not(test))]
extern "C" {
    fn duetos_duetfs_meta_lock() -> u32;
    fn duetos_duetfs_meta_unlock(taken: u32);
}

// Return values of duetos_duetfs_meta_lock (mirrored in duetfs_block_dev.cpp).
const LOCK_NOT_NEEDED: u32 = 0;
const LOCK_TAKEN: u32 = 1;
const LOCK_REFUSED: u32 = 2;

/// RAII hold of the DuetFS metadata lock for one FFI call.
pub(crate) struct MetaLockGuard {
    taken: u32,
}

impl MetaLockGuard {
    /// `None` when the lock was refused: the FFI call must fail closed.
    pub(crate) fn acquire() -> Option<Self> {
        match lock_impl() {
            LOCK_TAKEN => Some(Self { taken: LOCK_TAKEN }),
            LOCK_NOT_NEEDED => Some(Self { taken: LOCK_NOT_NEEDED }),
            // LOCK_REFUSED, and any value this crate does not know.
            LOCK_REFUSED => None,
            _ => None,
        }
    }
}

impl Drop for MetaLockGuard {
    fn drop(&mut self) {
        unlock_impl(self.taken);
    }
}

#[cfg(not(test))]
fn lock_impl() -> u32 {
    // SAFETY: the kernel defines this symbol; it takes no arguments and
    // may sleep, which every DuetFS FFI caller already permits (block
    // transfers sleep on the I/O mutex).
    unsafe { duetos_duetfs_meta_lock() }
}

#[cfg(not(test))]
fn unlock_impl(taken: u32) {
    // SAFETY: `taken` is exactly the value the matching lock call returned
    // on this task.
    unsafe { duetos_duetfs_meta_unlock(taken) }
}

#[cfg(test)]
mod host {
    use std::cell::Cell;
    use std::sync::{Condvar, Mutex};
    use std::thread::ThreadId;

    pub(super) static OWNER: Mutex<Option<ThreadId>> = Mutex::new(None);
    pub(super) static FREED: Condvar = Condvar::new();
    std::thread_local! {
        // Test hook: this thread's next lock attempts are refused, as the
        // kernel refuses a caller inside a critical section.
        pub(super) static REFUSE: Cell<bool> = const { Cell::new(false) };
    }
}

/// Hosted tests only: make this thread's lock attempts report LOCK_REFUSED.
#[cfg(test)]
pub(crate) fn set_refuse_for_test(refuse: bool) {
    host::REFUSE.with(|r| r.set(refuse));
}

#[cfg(test)]
fn lock_impl() -> u32 {
    if host::REFUSE.with(|r| r.get()) {
        return LOCK_REFUSED;
    }
    let me = std::thread::current().id();
    let mut owner = host::OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if *owner == Some(me) {
        return LOCK_NOT_NEEDED;
    }
    while owner.is_some() {
        owner = host::FREED.wait(owner).unwrap_or_else(|e| e.into_inner());
    }
    *owner = Some(me);
    LOCK_TAKEN
}

#[cfg(test)]
fn unlock_impl(taken: u32) {
    if taken != LOCK_TAKEN {
        return;
    }
    let mut owner = host::OWNER.lock().unwrap_or_else(|e| e.into_inner());
    *owner = None;
    drop(owner);
    host::FREED.notify_one();
}
