// DuetFS metadata lock — serializes every FFI entry that touches a device.
//
// Each FFI call opens its own `Fs` (superblock, bitmap, node table read
// fresh from the device) and mutates on-disk metadata through it. Two
// tasks running such calls at once each scan the node table / bitmap
// privately, pick the same free inode or block, and publish over each
// other: the per-block I/O mutex on the C++ side only keeps single 4 KiB
// transfers whole. Holding one lock across the whole call (open, scan,
// allocate, publish, journal commit) makes every FFI entry atomic with
// respect to every other.
//
// The lock is global (all DuetFS volumes share it), not per volume: block
// transfers are already serialized globally through one DMA bounce buffer,
// so a per-volume lock would buy no parallelism today.
//
// Kernel builds call two C symbols the kernel defines
// (kernel/fs/duetfs_block_dev.cpp, backed by a sleeping `sched::Mutex`):
//   u32  duetos_duetfs_meta_lock()          -> 1 if this call took the
//        mutex, 0 if it did not need to (same task already holds it, or
//        no scheduler task exists yet in early boot);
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

/// RAII hold of the DuetFS metadata lock for one FFI call.
pub(crate) struct MetaLockGuard {
    taken: u32,
}

impl MetaLockGuard {
    pub(crate) fn acquire() -> Self {
        Self { taken: lock_impl() }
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
    use std::sync::{Condvar, Mutex};
    use std::thread::ThreadId;

    pub(super) static OWNER: Mutex<Option<ThreadId>> = Mutex::new(None);
    pub(super) static FREED: Condvar = Condvar::new();
}

#[cfg(test)]
fn lock_impl() -> u32 {
    let me = std::thread::current().id();
    let mut owner = host::OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if *owner == Some(me) {
        return 0;
    }
    while owner.is_some() {
        owner = host::FREED.wait(owner).unwrap_or_else(|e| e.into_inner());
    }
    *owner = Some(me);
    1
}

#[cfg(test)]
fn unlock_impl(taken: u32) {
    if taken == 0 {
        return;
    }
    let mut owner = host::OWNER.lock().unwrap_or_else(|e| e.into_inner());
    *owner = None;
    drop(owner);
    host::FREED.notify_one();
}
