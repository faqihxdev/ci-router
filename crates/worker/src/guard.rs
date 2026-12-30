use crate::config::GuardPolicy;
#[cfg(any(not(target_os = "windows"), test))]
use chrono::Utc;
use ci_router_protocol::routing::{MemoryPressure, ThermalBand, WorkerGuardState, WorkerVitals};
use ci_router_protocol::wire::WorkerControlMode;
use std::path::Path;

/// Evaluates manual controls and machine guard thresholds into a deterministic guard state.
#[must_use]
pub fn evaluate_guard(
    vitals: &WorkerVitals,
    policy: &GuardPolicy,
    running_processes: &[String],
    manual_control: Option<(WorkerControlMode, Option<String>)>,
) -> WorkerGuardState {
    if let Some((mode, reason)) = manual_control {
        match mode {
            WorkerControlMode::Pause => {
                let text = reason
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "paused by operator".to_owned());
                return WorkerGuardState::PausedManual { reason: text };
            }
            WorkerControlMode::Drain => {
                let text = reason
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "draining by operator".to_owned());
                return WorkerGuardState::Draining { reason: text };
            }
            WorkerControlMode::Resume => {}
        }
    }

    if policy.min_disk_free_gb > 0.0 {
        match vitals.disk_free_gb {
            Some(disk_free_gb) if disk_free_gb.is_finite() => {
                if disk_free_gb < policy.min_disk_free_gb {
                    return WorkerGuardState::Guarded {
                        code: "disk_low".to_owned(),
                        reason: format!(
                            "disk {disk_free_gb:.1} GiB free (min {:.1} GiB)",
                            policy.min_disk_free_gb
                        ),
                    };
                }
            }
            _ => {
                return WorkerGuardState::Guarded {
                    code: "disk_unknown".to_owned(),
                    reason: format!(
                        "free disk unavailable (min {:.1} GiB)",
                        policy.min_disk_free_gb
                    ),
                };
            }
        }
    }

    if policy.min_ram_free_mb > 0 {
        match (vitals.ram_total_mb, vitals.ram_used_mb) {
            (Some(total_mb), Some(used_mb)) => {
                let free_mb = total_mb.saturating_sub(used_mb);
                if free_mb < policy.min_ram_free_mb {
                    return WorkerGuardState::Guarded {
                        code: "ram_low".to_owned(),
                        reason: format!(
                            "free RAM {free_mb} MiB (min {} MiB)",
                            policy.min_ram_free_mb
                        ),
                    };
                }
            }
            _ => {
                return WorkerGuardState::Guarded {
                    code: "ram_unknown".to_owned(),
                    reason: format!("free RAM unavailable (min {} MiB)", policy.min_ram_free_mb),
                };
            }
        }
    }

    if vitals.fullscreen_active == Some(true) {
        return WorkerGuardState::Guarded {
            code: "fullscreen".to_owned(),
            reason: "fullscreen application active".to_owned(),
        };
    }

    if let Some(matched) = find_blocked_process(&policy.blocked_processes, running_processes) {
        return WorkerGuardState::Guarded {
            code: "blocked_process".to_owned(),
            reason: format!("blocked process running: {matched}"),
        };
    }

    if vitals.on_ac == Some(false)
        && let Some(battery_pct) = vitals.battery_pct
        && battery_pct < policy.min_battery_pct
    {
        return WorkerGuardState::Guarded {
            code: "battery_low".to_owned(),
            reason: format!("battery {battery_pct}% (min {}%)", policy.min_battery_pct),
        };
    }

    if policy.require_normal_thermal
        && let Some(thermal_band) = vitals.thermal_band
        && thermal_band != ThermalBand::Normal
    {
        return WorkerGuardState::Guarded {
            code: "thermal".to_owned(),
            reason: format!("thermal state {thermal_band:?}").to_lowercase(),
        };
    }

    if policy.require_green_memory_pressure
        && let Some(pressure) = vitals.memory_pressure
        && pressure != MemoryPressure::Green
    {
        return WorkerGuardState::Guarded {
            code: "memory_pressure".to_owned(),
            reason: format!("memory pressure {pressure:?}").to_lowercase(),
        };
    }

    if let Some(cpu_pct) = vitals.cpu_pct
        && cpu_pct > policy.max_cpu_pct
    {
        return WorkerGuardState::Guarded {
            code: "cpu_busy".to_owned(),
            reason: format!("CPU {cpu_pct:.0}% (max {:.0}%)", policy.max_cpu_pct),
        };
    }

    WorkerGuardState::Ready
}

fn normalize_process_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_owned()
}

fn find_blocked_process(blocked: &[String], running: &[String]) -> Option<String> {
    if blocked.is_empty() || running.is_empty() {
        return None;
    }
    let normalized_blocked: Vec<(String, &str)> = blocked
        .iter()
        .filter_map(|name| {
            let norm = normalize_process_name(name);
            if norm.is_empty() {
                None
            } else {
                Some((norm, name.as_str()))
            }
        })
        .collect();

    for proc_name in running {
        let norm_proc = normalize_process_name(proc_name);
        if norm_proc.is_empty() {
            continue;
        }
        for (norm_blocked, original) in &normalized_blocked {
            if &norm_proc == norm_blocked {
                return Some((*original).to_owned());
            }
        }
    }
    None
}

/// Samples OS vitals and (when configured) active process names using short-timeout lightweight probes.
#[must_use]
pub fn sample_vitals(policy: &GuardPolicy) -> (WorkerVitals, Vec<String>) {
    let probe_path = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
    sample_vitals_for_path(policy, &probe_path)
}

/// Samples OS vitals checking free disk headroom on the volume backing `disk_path`.
#[must_use]
pub fn sample_vitals_for_path(
    policy: &GuardPolicy,
    disk_path: &Path,
) -> (WorkerVitals, Vec<String>) {
    #[cfg(target_os = "linux")]
    {
        sample_linux(policy, disk_path)
    }

    #[cfg(target_os = "macos")]
    {
        sample_macos(policy, disk_path)
    }

    #[cfg(target_os = "windows")]
    {
        crate::win_vitals::sample_windows(policy, disk_path)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (policy, disk_path);
        (
            WorkerVitals {
                sampled_at: Some(Utc::now()),
                ..WorkerVitals::default()
            },
            Vec::new(),
        )
    }
}

#[cfg(target_os = "linux")]
fn sample_linux(policy: &GuardPolicy, disk_path: &Path) -> (WorkerVitals, Vec<String>) {
    use crate::config::run_probe_command;
    use std::time::Duration;

    let (ram_total_mb, ram_used_mb) = linux_meminfo().unwrap_or((None, None));
    let cpu_pct = linux_cpu_pct();
    let disk_free_gb = {
        let path_str = disk_path.to_string_lossy().into_owned();
        run_probe_command("df", &["-BG", "-P", &path_str], Duration::from_secs(2))
            .and_then(|out| parse_df_gb(&out))
    };

    let processes = if policy.blocked_processes.is_empty() {
        Vec::new()
    } else {
        linux_process_names()
    };

    let vitals = WorkerVitals {
        cpu_pct,
        ram_used_mb,
        ram_total_mb,
        disk_free_gb,
        battery_pct: None,
        on_ac: None,
        thermal_band: None,
        memory_pressure: None,
        fullscreen_active: None,
        sampled_at: Some(Utc::now()),
    };
    (vitals, processes)
}

#[cfg(target_os = "linux")]
fn linux_meminfo() -> Option<(Option<u64>, Option<u64>)> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemFree:") {
            free_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }

    let total_mb = total_kb.map(|kb| kb / 1024);
    let avail_mb = avail_kb.or(free_kb).map(|kb| kb / 1024);
    let used_mb = match (total_mb, avail_mb) {
        (Some(t), Some(a)) => Some(t.saturating_sub(a)),
        _ => None,
    };
    Some((total_mb, used_mb))
}

#[cfg(target_os = "linux")]
fn linux_cpu_pct() -> Option<f32> {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy)]
    struct LinuxCpuState {
        total: u64,
        idle: u64,
        sampled_at: Instant,
        last_pct: f32,
    }

    static PREV_LINUX_CPU: Mutex<Option<LinuxCpuState>> = Mutex::new(None);
    let prev_opt = PREV_LINUX_CPU.lock().ok().and_then(|g| *g);
    if let Some(prev) = prev_opt {
        let now = Instant::now();
        if now.duration_since(prev.sampled_at) < Duration::from_millis(250) {
            return Some(prev.last_pct);
        }
        let sample_b = read_proc_stat_totals()?;
        let total_delta = sample_b.0.saturating_sub(prev.total);
        let idle_delta = sample_b.1.saturating_sub(prev.idle);
        let pct = if total_delta == 0 {
            prev.last_pct
        } else {
            let busy = total_delta.saturating_sub(idle_delta) as f32;
            (busy / total_delta as f32 * 100.0).clamp(0.0, 100.0)
        };
        if let Ok(mut guard) = PREV_LINUX_CPU.lock() {
            *guard = Some(LinuxCpuState {
                total: sample_b.0,
                idle: sample_b.1,
                sampled_at: now,
                last_pct: pct,
            });
        }
        return Some(pct);
    }

    let sample_a = read_proc_stat_totals()?;
    std::thread::sleep(Duration::from_millis(80));
    let sample_b = read_proc_stat_totals()?;

    let total_delta = sample_b.0.saturating_sub(sample_a.0);
    let idle_delta = sample_b.1.saturating_sub(sample_a.1);
    if total_delta == 0 {
        return None;
    }
    let busy = total_delta.saturating_sub(idle_delta) as f32;
    let pct = (busy / total_delta as f32 * 100.0).clamp(0.0, 100.0);
    if let Ok(mut guard) = PREV_LINUX_CPU.lock() {
        *guard = Some(LinuxCpuState {
            total: sample_b.0,
            idle: sample_b.1,
            sampled_at: Instant::now(),
            last_pct: pct,
        });
    }
    Some(pct)
}

#[cfg(target_os = "linux")]
fn read_proc_stat_totals() -> Option<(u64, u64)> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    let first = raw.lines().next()?;
    let mut parts = first.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
    if nums.len() < 4 {
        return None;
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

#[cfg(target_os = "linux")]
fn linux_process_names() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                names.push(trimmed.to_owned());
            }
        }
    }
    names
}

#[cfg(target_os = "macos")]
fn sample_macos(policy: &GuardPolicy, disk_path: &Path) -> (WorkerVitals, Vec<String>) {
    use crate::config::run_probe_command;
    use std::sync::OnceLock;
    use std::time::Duration;

    static MACOS_RAM_TOTAL_MB: OnceLock<Option<u64>> = OnceLock::new();
    let timeout = Duration::from_secs(2);
    let path_str = disk_path.to_string_lossy().into_owned();
    let need_procs = !policy.blocked_processes.is_empty();

    let (batt, thermal_band, memory_pressure, ram_used_mb, disk_free_gb, ps_out) =
        std::thread::scope(|scope| {
            let h_batt = scope.spawn(|| {
                run_probe_command("/usr/bin/pmset", &["-g", "batt"], timeout)
                    .map(|out| parse_pmset_batt(&out))
                    .unwrap_or((None, None))
            });
            let h_therm = scope.spawn(|| {
                run_probe_command("/usr/bin/pmset", &["-g", "therm"], timeout)
                    .and_then(|out| parse_pmset_therm(&out))
            });
            let h_mem = scope.spawn(|| {
                run_probe_command("/usr/bin/memory_pressure", &[], timeout)
                    .and_then(|out| parse_macos_memory_pressure(&out))
            });
            let h_vm = scope.spawn(|| {
                run_probe_command("/usr/bin/vm_stat", &[], timeout)
                    .and_then(|out| parse_macos_vm_stat_used_mb(&out))
            });
            let h_df = scope.spawn(|| {
                run_probe_command("/bin/df", &["-g", &path_str], timeout)
                    .and_then(|out| parse_df_gb(&out))
            });
            let h_ps = scope.spawn(|| {
                if need_procs {
                    run_probe_command("/bin/ps", &["-A", "-o", "%cpu=,comm="], timeout)
                } else {
                    run_probe_command("/bin/ps", &["-A", "-o", "%cpu="], timeout)
                }
            });

            (
                h_batt.join().unwrap_or((None, None)),
                h_therm.join().ok().flatten(),
                h_mem.join().ok().flatten(),
                h_vm.join().ok().flatten(),
                h_df.join().ok().flatten(),
                h_ps.join().ok().flatten(),
            )
        });

    let ram_total_mb = *MACOS_RAM_TOTAL_MB.get_or_init(|| {
        run_probe_command("/usr/sbin/sysctl", &["-n", "hw.memsize"], timeout)
            .and_then(|out| out.trim().parse::<u64>().ok())
            .map(|bytes| bytes / (1024 * 1024))
    });

    let (cpu_pct, processes) = match ps_out {
        Some(out) if need_procs => {
            let mut sum = 0.0f32;
            let mut count = 0usize;
            let mut procs = Vec::new();
            for line in out.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut parts = trimmed.splitn(2, char::is_whitespace);
                if let Some(cpu_tok) = parts.next()
                    && let Ok(val) = cpu_tok.parse::<f32>()
                {
                    sum += val;
                    count += 1;
                }
                if let Some(comm) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    procs.push(comm.to_owned());
                }
            }
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as f32)
                .unwrap_or(1.0);
            let cpu = (count > 0).then_some((sum / cores).clamp(0.0, 100.0));
            (cpu, procs)
        }
        Some(out) => (parse_macos_cpu_pct(&out), Vec::new()),
        None => (None, Vec::new()),
    };

    let vitals = WorkerVitals {
        cpu_pct,
        ram_used_mb,
        ram_total_mb,
        disk_free_gb,
        battery_pct: batt.1,
        on_ac: batt.0,
        thermal_band,
        memory_pressure,
        fullscreen_active: None,
        sampled_at: Some(Utc::now()),
    };
    (vitals, processes)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn parse_df_gb(output: &str) -> Option<f32> {
    let data_line = output.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    let avail = cols.get(3)?;
    let numeric = avail.trim_end_matches(['G', 'g']);
    numeric.parse::<f32>().ok()
}

#[cfg(any(target_os = "macos", test))]
fn parse_pmset_batt(output: &str) -> (Option<bool>, Option<u8>) {
    let on_ac = if output.contains("AC Power") {
        Some(true)
    } else if output.contains("Battery Power") {
        Some(false)
    } else {
        None
    };

    let battery_pct = output.split_whitespace().find_map(|tok| {
        let cleaned = tok.trim_end_matches([';', ',']);
        let num = cleaned.strip_suffix('%')?;
        num.parse::<u8>().ok()
    });

    (on_ac, battery_pct)
}

#[cfg(any(target_os = "macos", test))]
fn parse_pmset_therm(output: &str) -> Option<ThermalBand> {
    for line in output.lines() {
        if let Some((_, val)) = line.split_once("CPU_Speed_Limit") {
            let digits: String = val.chars().filter(char::is_ascii_digit).collect();
            if let Ok(limit) = digits.parse::<u32>() {
                return Some(if limit >= 95 {
                    ThermalBand::Normal
                } else if limit >= 75 {
                    ThermalBand::Warm
                } else if limit >= 50 {
                    ThermalBand::Hot
                } else {
                    ThermalBand::Critical
                });
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_memory_pressure(output: &str) -> Option<MemoryPressure> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("critical") {
        return Some(MemoryPressure::Red);
    }
    if lower.contains("warn") {
        return Some(MemoryPressure::Yellow);
    }
    if lower.contains("normal") {
        return Some(MemoryPressure::Green);
    }
    for line in lower.lines() {
        if line.contains("free percentage")
            && let Some(pct) = line
                .split_whitespace()
                .find_map(|tok| tok.strip_suffix('%').and_then(|n| n.parse::<u32>().ok()))
        {
            return Some(if pct <= 10 {
                MemoryPressure::Red
            } else if pct <= 25 {
                MemoryPressure::Yellow
            } else {
                MemoryPressure::Green
            });
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_vm_stat_used_mb(output: &str) -> Option<u64> {
    let mut page_size: u64 = 4096;
    if let Some(first) = output.lines().next()
        && let Some(start) = first.find("page size of ")
    {
        let rest = &first[start + "page size of ".len()..];
        if let Some(size) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
            page_size = size;
        }
    }

    let mut active: u64 = 0;
    let mut wired: u64 = 0;
    let mut compressed: u64 = 0;
    let mut found = false;

    for line in output.lines() {
        let parse_val = |l: &str| -> Option<u64> {
            let (_, rhs) = l.split_once(':')?;
            rhs.trim().trim_end_matches('.').parse::<u64>().ok()
        };
        if line.starts_with("Pages active:") {
            if let Some(v) = parse_val(line) {
                active = v;
                found = true;
            }
        } else if line.starts_with("Pages wired down:") {
            if let Some(v) = parse_val(line) {
                wired = v;
                found = true;
            }
        } else if line.starts_with("Pages occupied by compressor:")
            && let Some(v) = parse_val(line)
        {
            compressed = v;
            found = true;
        }
    }

    if !found {
        return None;
    }
    let bytes = active
        .saturating_add(wired)
        .saturating_add(compressed)
        .saturating_mul(page_size);
    Some(bytes / (1024 * 1024))
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_cpu_pct(output: &str) -> Option<f32> {
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1) as f32;
    let mut sum: f32 = 0.0;
    let mut count = 0usize;
    for line in output.lines() {
        if let Ok(val) = line.trim().parse::<f32>() {
            sum += val;
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    Some((sum / cores).clamp(0.0, 100.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_vitals() -> WorkerVitals {
        WorkerVitals {
            cpu_pct: Some(20.0),
            ram_used_mb: Some(4096),
            ram_total_mb: Some(16384),
            disk_free_gb: Some(50.0),
            battery_pct: Some(90),
            on_ac: Some(true),
            thermal_band: Some(ThermalBand::Normal),
            memory_pressure: Some(MemoryPressure::Green),
            fullscreen_active: Some(false),
            sampled_at: Some(Utc::now()),
        }
    }

    #[test]
    fn ready_when_all_vitals_healthy() {
        let state = evaluate_guard(&healthy_vitals(), &GuardPolicy::default(), &[], None);
        assert_eq!(state, WorkerGuardState::Ready);
    }

    #[test]
    fn manual_pause_and_drain_take_precedence() {
        let paused = evaluate_guard(
            &healthy_vitals(),
            &GuardPolicy::default(),
            &[],
            Some((WorkerControlMode::Pause, Some("maintenance".to_owned()))),
        );
        assert_eq!(
            paused,
            WorkerGuardState::PausedManual {
                reason: "maintenance".to_owned()
            }
        );

        let draining = evaluate_guard(
            &healthy_vitals(),
            &GuardPolicy::default(),
            &[],
            Some((WorkerControlMode::Drain, None)),
        );
        assert!(matches!(draining, WorkerGuardState::Draining { .. }));

        let resumed = evaluate_guard(
            &healthy_vitals(),
            &GuardPolicy::default(),
            &[],
            Some((WorkerControlMode::Resume, None)),
        );
        assert_eq!(resumed, WorkerGuardState::Ready);
    }

    #[test]
    fn guards_low_disk_and_low_ram() {
        let mut low_disk = healthy_vitals();
        low_disk.disk_free_gb = Some(3.2);
        let state = evaluate_guard(&low_disk, &GuardPolicy::default(), &[], None);
        assert!(matches!(
            state,
            WorkerGuardState::Guarded { ref code, .. } if code == "disk_low"
        ));

        let mut low_ram = healthy_vitals();
        low_ram.ram_total_mb = Some(8192);
        low_ram.ram_used_mb = Some(7500);
        let state = evaluate_guard(&low_ram, &GuardPolicy::default(), &[], None);
        assert!(matches!(
            state,
            WorkerGuardState::Guarded { ref code, .. } if code == "ram_low"
        ));
    }

    #[test]
    fn guards_battery_only_when_unplugged() {
        let mut unplugged_low = healthy_vitals();
        unplugged_low.on_ac = Some(false);
        unplugged_low.battery_pct = Some(28);
        let state = evaluate_guard(&unplugged_low, &GuardPolicy::default(), &[], None);
        assert!(matches!(
            state,
            WorkerGuardState::Guarded { ref code, .. } if code == "battery_low"
        ));

        let mut plugged_low = unplugged_low;
        plugged_low.on_ac = Some(true);
        let state = evaluate_guard(&plugged_low, &GuardPolicy::default(), &[], None);
        assert_eq!(state, WorkerGuardState::Ready);
    }

    #[test]
    fn guards_thermal_memory_pressure_fullscreen_cpu_and_blocked_process() {
        let mut warm = healthy_vitals();
        warm.thermal_band = Some(ThermalBand::Warm);
        assert!(matches!(
            evaluate_guard(&warm, &GuardPolicy::default(), &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "thermal"
        ));

        let mut red_mem = healthy_vitals();
        red_mem.memory_pressure = Some(MemoryPressure::Red);
        assert!(matches!(
            evaluate_guard(&red_mem, &GuardPolicy::default(), &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "memory_pressure"
        ));

        let mut fullscreen = healthy_vitals();
        fullscreen.fullscreen_active = Some(true);
        assert!(matches!(
            evaluate_guard(&fullscreen, &GuardPolicy::default(), &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "fullscreen"
        ));

        let mut busy_cpu = healthy_vitals();
        busy_cpu.cpu_pct = Some(92.5);
        assert!(matches!(
            evaluate_guard(&busy_cpu, &GuardPolicy::default(), &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "cpu_busy"
        ));

        let policy = GuardPolicy {
            blocked_processes: vec!["obs64".to_owned(), "valorant".to_owned()],
            ..GuardPolicy::default()
        };
        let running = vec!["explorer.exe".to_owned(), "OBS64.EXE".to_owned()];
        assert!(matches!(
            evaluate_guard(&healthy_vitals(), &policy, &running, None),
            WorkerGuardState::Guarded { ref code, .. } if code == "blocked_process"
        ));
    }

    #[test]
    fn parses_unix_probe_outputs() {
        let df_out = "Filesystem     1G-blocks  Used Available Capacity Mounted on\n/dev/sda1           100G   40G       55G      43% /\n";
        assert_eq!(parse_df_gb(df_out), Some(55.0));

        let batt = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123) 34%; discharging; 1:20 remaining\n";
        assert_eq!(parse_pmset_batt(batt), (Some(false), Some(34)));

        let therm = "CPU_Scheduler_Limit = 100\nCPU_Speed_Limit = 80\n";
        assert_eq!(parse_pmset_therm(therm), Some(ThermalBand::Warm));

        let mp = "System-wide memory free percentage: 9%\n";
        assert_eq!(parse_macos_memory_pressure(mp), Some(MemoryPressure::Red));

        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages active: 10000.\nPages wired down: 5000.\nPages occupied by compressor: 1000.\n";
        assert_eq!(parse_macos_vm_stat_used_mb(vm), Some(250));

        let cpu = "10.0\n20.0\n";
        assert!(parse_macos_cpu_pct(cpu).is_some());
    }

    #[test]
    fn sample_vitals_populates_timestamp_and_disk_headroom() {
        let policy = GuardPolicy {
            check_fullscreen: false,
            blocked_processes: Vec::new(),
            ..GuardPolicy::default()
        };
        let (vitals, procs) = sample_vitals(&policy);
        assert!(vitals.sampled_at.is_some());
        assert!(procs.is_empty());
        assert!(
            vitals.disk_free_gb.is_some_and(|gb| gb > 0.0),
            "expected positive disk_free_gb on host, got {:?}",
            vitals.disk_free_gb
        );
        assert!(
            vitals.ram_total_mb.is_some_and(|mb| mb > 0),
            "expected positive ram_total_mb on host, got {:?}",
            vitals.ram_total_mb
        );
    }

    #[test]
    fn fails_safe_when_required_disk_or_ram_probe_is_missing() {
        let policy = GuardPolicy::default();

        let mut missing_disk = healthy_vitals();
        missing_disk.disk_free_gb = None;
        assert!(matches!(
            evaluate_guard(&missing_disk, &policy, &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "disk_unknown"
        ));

        let mut nan_disk = healthy_vitals();
        nan_disk.disk_free_gb = Some(f32::NAN);
        assert!(matches!(
            evaluate_guard(&nan_disk, &policy, &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "disk_unknown"
        ));

        let mut missing_ram_total = healthy_vitals();
        missing_ram_total.ram_total_mb = None;
        assert!(matches!(
            evaluate_guard(&missing_ram_total, &policy, &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "ram_unknown"
        ));

        let mut missing_ram_used = healthy_vitals();
        missing_ram_used.ram_used_mb = None;
        assert!(matches!(
            evaluate_guard(&missing_ram_used, &policy, &[], None),
            WorkerGuardState::Guarded { ref code, .. } if code == "ram_unknown"
        ));

        // Disabled thresholds (0) allow missing probes to pass Ready.
        let disabled = GuardPolicy {
            min_disk_free_gb: 0.0,
            min_ram_free_mb: 0,
            ..GuardPolicy::default()
        };
        let mut both_missing = healthy_vitals();
        both_missing.disk_free_gb = None;
        both_missing.ram_total_mb = None;
        both_missing.ram_used_mb = None;
        assert_eq!(
            evaluate_guard(&both_missing, &disabled, &[], None),
            WorkerGuardState::Ready
        );
    }
}
