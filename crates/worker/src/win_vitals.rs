#![allow(
    unsafe_code,
    reason = "Direct Win32 FFI replaces spawning PowerShell/WMI/Roslyn subprocesses for host vitals sampling"
)]

use crate::config::GuardPolicy;
use chrono::Utc;
use ci_router_protocol::routing::WorkerVitals;
use std::collections::HashSet;
use std::mem;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetSystemTimes;
use windows_sys::Win32::UI::Shell::{
    QUERY_USER_NOTIFICATION_STATE, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
    SHQueryUserNotificationState,
};

#[derive(Clone, Copy)]
struct CpuTimes {
    idle: u64,
    kernel: u64,
    user: u64,
}

#[derive(Clone, Copy)]
struct CpuSampleState {
    times: CpuTimes,
    sampled_at: Instant,
    last_pct: f32,
}

static PREV_CPU: Mutex<Option<CpuSampleState>> = Mutex::new(None);
const CPU_REUSE_WINDOW: Duration = Duration::from_millis(250);
const CPU_COLD_SEED_SLEEP: Duration = Duration::from_millis(80);

pub(crate) fn sample_windows(
    policy: &GuardPolicy,
    disk_path: &Path,
) -> (WorkerVitals, Vec<String>) {
    let (ram_total_mb, ram_used_mb) = sample_ram().unwrap_or((None, None));
    let cpu_pct = sample_cpu_pct();
    let disk_free_gb = sample_disk_free_gb(disk_path);
    let (on_ac, battery_pct) = sample_power();
    let fullscreen_active = if policy.check_fullscreen {
        sample_fullscreen()
    } else {
        None
    };
    let processes = if policy.blocked_processes.is_empty() {
        Vec::new()
    } else {
        sample_process_names()
    };

    let vitals = WorkerVitals {
        cpu_pct,
        ram_used_mb,
        ram_total_mb,
        disk_free_gb,
        battery_pct,
        on_ac,
        thermal_band: None,
        memory_pressure: None,
        fullscreen_active,
        sampled_at: Some(Utc::now()),
    };
    (vitals, processes)
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn read_system_times() -> Option<CpuTimes> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: All three pointers reference valid stack-allocated `FILETIME` structs.
    let ok = unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
    if ok == 0 {
        return None;
    }
    Some(CpuTimes {
        idle: filetime_to_u64(idle),
        kernel: filetime_to_u64(kernel),
        user: filetime_to_u64(user),
    })
}

fn compute_cpu_pct(prev: CpuTimes, cur: CpuTimes) -> Option<f32> {
    // Win32 `kernel` time includes `idle` time.
    let idle_delta = cur.idle.saturating_sub(prev.idle);
    let kernel_delta = cur.kernel.saturating_sub(prev.kernel);
    let user_delta = cur.user.saturating_sub(prev.user);
    let total = kernel_delta.saturating_add(user_delta);
    if total == 0 {
        return None;
    }
    let busy = total.saturating_sub(idle_delta);
    Some(((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32)
}

fn sample_cpu_pct() -> Option<f32> {
    let prev_opt = PREV_CPU.lock().ok().and_then(|g| *g);
    if let Some(prev) = prev_opt {
        let now = Instant::now();
        if now.duration_since(prev.sampled_at) < CPU_REUSE_WINDOW {
            return Some(prev.last_pct);
        }
        let cur = read_system_times()?;
        let pct = compute_cpu_pct(prev.times, cur).unwrap_or(prev.last_pct);
        if let Ok(mut guard) = PREV_CPU.lock() {
            *guard = Some(CpuSampleState {
                times: cur,
                sampled_at: now,
                last_pct: pct,
            });
        }
        return Some(pct);
    }

    // First call: take two samples separated by a short window to establish a baseline delta.
    let a = read_system_times()?;
    std::thread::sleep(CPU_COLD_SEED_SLEEP);
    let b = read_system_times()?;
    let pct = compute_cpu_pct(a, b).unwrap_or(0.0);
    if let Ok(mut guard) = PREV_CPU.lock() {
        *guard = Some(CpuSampleState {
            times: b,
            sampled_at: Instant::now(),
            last_pct: pct,
        });
    }
    Some(pct)
}

fn sample_ram() -> Option<(Option<u64>, Option<u64>)> {
    let mut mem_status = MEMORYSTATUSEX {
        dwLength: u32::try_from(mem::size_of::<MEMORYSTATUSEX>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: `mem_status.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()` as required.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut mem_status) };
    if ok == 0 {
        return None;
    }
    let total_mb = mem_status.ullTotalPhys / (1024 * 1024);
    let avail_mb = mem_status.ullAvailPhys / (1024 * 1024);
    let used_mb = total_mb.saturating_sub(avail_mb);
    Some((Some(total_mb), Some(used_mb)))
}

fn windows_drive_root(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:\\", bytes[0] as char)
    } else {
        "C:\\".to_owned()
    }
}

fn sample_disk_free_gb(disk_path: &Path) -> Option<f32> {
    let root = windows_drive_root(disk_path);
    let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and all output pointers are valid stack locals.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut avail,
            &raw mut total,
            &raw mut total_free,
        )
    };
    if ok == 0 {
        return None;
    }
    Some((avail as f64 / (1024.0 * 1024.0 * 1024.0)) as f32)
}

fn sample_power() -> (Option<bool>, Option<u8>) {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a valid stack-allocated `SYSTEM_POWER_STATUS` struct.
    let ok = unsafe { GetSystemPowerStatus(&raw mut status) };
    if ok == 0 {
        return (None, None);
    }
    // BatteryFlag 128 = no system battery, 255 = unknown status.
    if status.BatteryFlag == 255 || (status.BatteryFlag & 128) != 0 {
        return (None, None);
    }
    let on_ac = match status.ACLineStatus {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let battery_pct = (status.BatteryLifePercent <= 100).then_some(status.BatteryLifePercent);
    (on_ac, battery_pct)
}

fn sample_fullscreen() -> Option<bool> {
    let mut state: QUERY_USER_NOTIFICATION_STATE = 0;
    // SAFETY: `state` is a valid stack-allocated `QUERY_USER_NOTIFICATION_STATE` (`i32`).
    let hr = unsafe { SHQueryUserNotificationState(&raw mut state) };
    if hr != 0 {
        return None;
    }
    Some(matches!(
        state,
        QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE
    ))
}

fn sample_process_names() -> Vec<String> {
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` takes a read-only process snapshot.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };
    let mut unique = HashSet::with_capacity(256);
    // SAFETY: `snapshot` is valid and `entry.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
    let mut has_next = unsafe { Process32FirstW(snapshot, &raw mut entry) } != 0;
    while has_next {
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        if nul_pos > 0 {
            let name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
            let stem = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(&name);
            if !stem.is_empty() {
                unique.insert(stem.to_owned());
            }
        }
        // SAFETY: `snapshot` is valid and `entry` remains properly sized.
        has_next = unsafe { Process32NextW(snapshot, &raw mut entry) } != 0;
    }

    // SAFETY: `snapshot` was validly created above and is closed once.
    unsafe {
        let _ = CloseHandle(snapshot);
    }

    unique.into_iter().collect()
}
