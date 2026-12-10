//! Keeps the cleaner from competing with interactive work.

use std::sync::atomic::{AtomicBool, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(true);

pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

#[cfg(unix)]
extern "C" {
    fn setpriority(which: i32, who: u32, priority: i32) -> i32;
}

#[cfg(target_os = "macos")]
extern "C" {
    fn setiopolicy_np(iotype: i32, scope: i32, policy: i32) -> i32;
    fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
}

#[cfg(target_os = "macos")]
const IOPOL_TYPE_DISK: i32 = 0;
#[cfg(target_os = "macos")]
const IOPOL_SCOPE_PROCESS: i32 = 0;
#[cfg(target_os = "macos")]
const IOPOL_THROTTLE: i32 = 3;
#[cfg(target_os = "macos")]
const QOS_CLASS_BACKGROUND: u32 = 0x09;

/// Lowest CPU priority and throttled disk I/O for this process and every child
/// it spawns (including `cargo clean`). Failures are ignored; throttling is
/// best effort.
pub fn lower_process_priority() {
    if !enabled() {
        return;
    }
    #[cfg(unix)]
    // SAFETY: plain libc calls with valid constant arguments; `who` 0 is this process.
    unsafe {
        setpriority(0, 0, 19);
    }
    #[cfg(target_os = "macos")]
    // SAFETY: as above.
    unsafe {
        setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE);
    }
}

/// On macOS, moves the calling thread to the background QoS class so the
/// scheduler keeps it on efficiency cores and behind interactive work.
pub fn background_current_thread() {
    if !enabled() {
        return;
    }
    #[cfg(target_os = "macos")]
    // SAFETY: the call only changes the scheduling class of the calling thread.
    unsafe {
        pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
    }
}
