#![allow(
    unsafe_code,
    reason = "Win32 Job Object and ToolHelp FFI enforce zero-gap descendant process containment on Windows"
)]

use std::mem;
use std::ptr;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, OpenProcess, OpenThread, PROCESS_SET_QUOTA, PROCESS_TERMINATE, ResumeThread,
    THREAD_SUSPEND_RESUME, TerminateProcess,
};

pub(crate) const CREATE_SUSPENDED_FLAG: u32 = CREATE_SUSPENDED;
pub(crate) const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

/// RAII handle to a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
///
/// Child processes are spawned with `CREATE_SUSPENDED`, assigned to this job before executing any
/// instructions, and then resumed so no descendant can escape containment.
pub(crate) struct WinJobHandle {
    handle: HANDLE,
}

// SAFETY: Win32 Job Object handles are kernel handles that can safely be moved across threads
// and terminated/closed from any thread in the owning process.
unsafe impl Send for WinJobHandle {}

impl WinJobHandle {
    pub(crate) fn new() -> std::io::Result<Self> {
        // SAFETY: Passing null security attributes and null name creates an anonymous Job Object
        // owned by the current process with the default security descriptor.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let info_size =
            u32::try_from(mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0);
        // SAFETY: `handle` is a valid Job Object handle and `info` is a properly initialized
        // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of `info_size` bytes.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                info_size,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `handle` was validly created above and is closed once on setup failure.
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(err);
        }

        Ok(Self { handle })
    }

    /// Assigns a `CREATE_SUSPENDED` child process to this Job Object before resuming its threads.
    /// If assignment or resume fails, terminates the suspended process immediately.
    pub(crate) fn assign_and_resume_pid(&self, pid: u32) -> std::io::Result<()> {
        // SAFETY: `OpenProcess` with `PROCESS_SET_QUOTA | PROCESS_TERMINATE` requests the exact
        // access rights required by `AssignProcessToJobObject` and failure cleanup.
        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        // SAFETY: Both `self.handle` (Job Object) and `proc_handle` (process handle) are valid.
        let assigned = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        if assigned == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `proc_handle` has `PROCESS_TERMINATE`; kill the suspended process before closing.
            unsafe {
                let _ = TerminateProcess(proc_handle, 1);
                let _ = CloseHandle(proc_handle);
            }
            return Err(err);
        }

        let resume_res = resume_process_threads(pid);
        if let Err(err) = resume_res {
            // SAFETY: `proc_handle` has `PROCESS_TERMINATE`; kill the process if resume failed.
            unsafe {
                let _ = TerminateProcess(proc_handle, 1);
                let _ = CloseHandle(proc_handle);
            }
            return Err(err);
        }

        // SAFETY: `proc_handle` was opened above and is no longer needed after job assignment.
        unsafe {
            let _ = CloseHandle(proc_handle);
        }
        Ok(())
    }

    pub(crate) fn terminate(&self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` is a valid Job Object handle owned by `self`.
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }
}

fn resume_process_threads(pid: u32) -> std::io::Result<()> {
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)` snapshots all system threads.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(mem::size_of::<THREADENTRY32>()).unwrap_or(0),
        ..Default::default()
    };
    let mut resumed_any = false;
    let mut first_err: Option<std::io::Error> = None;

    // SAFETY: `snapshot` is valid and `entry.dwSize` is initialized to `size_of::<THREADENTRY32>()`.
    let mut has_next = unsafe { Thread32First(snapshot, &raw mut entry) } != 0;
    while has_next {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: Requesting only `THREAD_SUSPEND_RESUME` for a thread belonging to `pid`.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() || thread == INVALID_HANDLE_VALUE {
                if first_err.is_none() {
                    first_err = Some(std::io::Error::last_os_error());
                }
            } else {
                // SAFETY: `thread` is a valid handle with `THREAD_SUSPEND_RESUME`.
                let prev_count = unsafe { ResumeThread(thread) };
                if prev_count == u32::MAX {
                    if first_err.is_none() {
                        first_err = Some(std::io::Error::last_os_error());
                    }
                } else {
                    resumed_any = true;
                }
                // SAFETY: `thread` was opened above and is closed once.
                unsafe {
                    let _ = CloseHandle(thread);
                }
            }
        }
        // SAFETY: `snapshot` is valid and `entry` remains properly sized.
        has_next = unsafe { Thread32Next(snapshot, &raw mut entry) } != 0;
    }

    // SAFETY: `snapshot` was created above and is closed once.
    unsafe {
        let _ = CloseHandle(snapshot);
    }

    if resumed_any {
        Ok(())
    } else {
        Err(first_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no threads found for suspended process {pid}"),
            )
        }))
    }
}

impl Drop for WinJobHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` is exclusively owned by `self`; terminate any remaining
            // processes in the job and close the kernel handle once.
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
                let _ = CloseHandle(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}
