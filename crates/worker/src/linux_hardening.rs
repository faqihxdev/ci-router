#![allow(
    unsafe_code,
    reason = "Linux prctl(PR_SET_DUMPABLE, 0) FFI prevents same-UID job subprocesses from reading /proc/<pid>/environ or ptrace-attaching to the worker daemon"
)]

/// Disables dumpability on Linux so `/proc/<daemon>/environ`, `/proc/<daemon>/mem`, and `ptrace`
/// are owned by root and inaccessible to same-UID child CI steps.
pub(crate) fn harden_process_credentials() -> std::io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` is a standard Linux syscall with no pointer args.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
