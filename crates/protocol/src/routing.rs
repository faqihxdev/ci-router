use crate::config::{JobTier, TargetOs};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerOs {
    Linux,
    Macos,
    Windows,
}

impl WorkerOs {
    #[must_use]
    pub fn matches_requirement(self, allowed: &[TargetOs]) -> bool {
        allowed.iter().any(|req| {
            matches!(
                (self, req),
                (_, TargetOs::Any)
                    | (Self::Linux, TargetOs::Linux)
                    | (Self::Macos, TargetOs::Macos)
                    | (Self::Windows, TargetOs::Windows)
            )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerArch {
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThermalBand {
    Normal,
    Warm,
    Hot,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryPressure {
    Green,
    Yellow,
    Red,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorkerGuardState {
    Ready,
    PausedManual { reason: String },
    Draining { reason: String },
    Guarded { code: String, reason: String },
    Offline,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerCapabilities {
    pub id: String,
    pub display_name: String,
    pub os: WorkerOs,
    pub arch: WorkerArch,
    pub allowed_tiers: Vec<JobTier>,
    pub max_slots: u32,
    pub max_heavy_slots: u32,
    pub tools: Vec<String>,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WorkerVitals {
    pub cpu_pct: Option<f32>,
    pub ram_used_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub disk_free_gb: Option<f32>,
    pub battery_pct: Option<u8>,
    pub on_ac: Option<bool>,
    pub thermal_band: Option<ThermalBand>,
    pub memory_pressure: Option<MemoryPressure>,
    pub fullscreen_active: Option<bool>,
    pub sampled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveRunSummary {
    pub run_id: Uuid,
    pub repo: String,
    pub ref_name: String,
    pub tier: JobTier,
    pub current_step: Option<String>,
    pub step_index: usize,
    pub total_steps: usize,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuSample {
    pub at: DateTime<Utc>,
    pub cpu_pct: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerSnapshot {
    pub capabilities: WorkerCapabilities,
    pub guard_state: WorkerGuardState,
    pub vitals: WorkerVitals,
    #[serde(default)]
    pub cpu_history: Vec<CpuSample>,
    pub active_runs: Vec<ActiveRunSummary>,
    pub connected: bool,
    pub connected_at: Option<DateTime<Utc>>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRequirements {
    pub tier: JobTier,
    pub os: Vec<TargetOs>,
    pub tools: Vec<String>,
    pub target_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerEligibility {
    pub worker_id: String,
    pub eligible: bool,
    pub reason: String,
    pub priority_rank: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDecision {
    pub selected_worker: Option<String>,
    pub evaluations: Vec<WorkerEligibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PriorityOrder {
    pub light: Vec<String>,
    pub heavy: Vec<String>,
}

impl Default for PriorityOrder {
    fn default() -> Self {
        Self {
            light: vec!["vps-1".to_owned(), "mac-1".to_owned(), "win-1".to_owned()],
            heavy: vec!["mac-1".to_owned(), "win-1".to_owned()],
        }
    }
}

/// Evaluates all known workers deterministically and explains why each target was chosen or skipped.
#[must_use]
pub fn evaluate_routing(
    job: &JobRequirements,
    workers: &[WorkerSnapshot],
    priority: &PriorityOrder,
) -> RoutingDecision {
    let preferred_order = match job.tier {
        JobTier::Light => &priority.light,
        JobTier::Heavy => &priority.heavy,
    };

    let mut evaluations = Vec::with_capacity(workers.len());
    let mut candidates: Vec<(usize, String)> = Vec::new();

    for worker in workers {
        let id = &worker.capabilities.id;
        let rank = preferred_order
            .iter()
            .position(|entry| entry == id)
            .unwrap_or(preferred_order.len());

        if let Some(pinned) = &job.target_override
            && pinned != id
        {
            evaluations.push(WorkerEligibility {
                worker_id: id.clone(),
                eligible: false,
                reason: format!("skipped: target pinned to '{pinned}'"),
                priority_rank: Some(rank),
            });
            continue;
        }

        // Check static capabilities before dynamic state when the worker has announced them,
        // so an unrelated OS/tier/tool machine's CPU guard or offline state never masks why it cannot run the job.
        if !worker.capabilities.allowed_tiers.is_empty() {
            if !worker.capabilities.allowed_tiers.contains(&job.tier) {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!("skipped: {:?} tier not allowed on this worker", job.tier)
                        .to_lowercase(),
                    priority_rank: Some(rank),
                });
                continue;
            }

            if !worker.capabilities.os.matches_requirement(&job.os) {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!(
                        "skipped: os {:?} does not match requirement",
                        worker.capabilities.os
                    )
                    .to_lowercase(),
                    priority_rank: Some(rank),
                });
                continue;
            }

            if let Some(missing) = missing_tool(&job.tools, &worker.capabilities.tools) {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!("skipped: missing tool '{missing}'"),
                    priority_rank: Some(rank),
                });
                continue;
            }
        }

        if !worker.connected || matches!(worker.guard_state, WorkerGuardState::Offline) {
            evaluations.push(WorkerEligibility {
                worker_id: id.clone(),
                eligible: false,
                reason: "offline".to_owned(),
                priority_rank: Some(rank),
            });
            continue;
        }

        match &worker.guard_state {
            WorkerGuardState::PausedManual { reason } => {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!("paused: {reason}"),
                    priority_rank: Some(rank),
                });
                continue;
            }
            WorkerGuardState::Draining { reason } => {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!("draining: {reason}"),
                    priority_rank: Some(rank),
                });
                continue;
            }
            WorkerGuardState::Guarded { reason, .. } => {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!("guarded: {reason}"),
                    priority_rank: Some(rank),
                });
                continue;
            }
            WorkerGuardState::Offline => continue,
            WorkerGuardState::Ready => {}
        }

        if worker.capabilities.allowed_tiers.is_empty() {
            evaluations.push(WorkerEligibility {
                worker_id: id.clone(),
                eligible: false,
                reason: format!("skipped: {:?} tier not allowed on this worker", job.tier)
                    .to_lowercase(),
                priority_rank: Some(rank),
            });
            continue;
        }

        let active_total = worker.active_runs.len() as u32;
        if active_total >= worker.capabilities.max_slots {
            evaluations.push(WorkerEligibility {
                worker_id: id.clone(),
                eligible: false,
                reason: format!(
                    "busy: {active_total}/{} slots",
                    worker.capabilities.max_slots
                ),
                priority_rank: Some(rank),
            });
            continue;
        }

        if job.tier == JobTier::Heavy {
            let active_heavy = worker
                .active_runs
                .iter()
                .filter(|r| r.tier == JobTier::Heavy)
                .count() as u32;
            if active_heavy >= worker.capabilities.max_heavy_slots {
                evaluations.push(WorkerEligibility {
                    worker_id: id.clone(),
                    eligible: false,
                    reason: format!(
                        "busy: {active_heavy}/{} heavy slots",
                        worker.capabilities.max_heavy_slots
                    ),
                    priority_rank: Some(rank),
                });
                continue;
            }
        }

        evaluations.push(WorkerEligibility {
            worker_id: id.clone(),
            eligible: true,
            reason: format!(
                "ready ({active_total}/{} slots)",
                worker.capabilities.max_slots
            ),
            priority_rank: Some(rank),
        });
        candidates.push((rank, id.clone()));
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let selected_worker = candidates.first().map(|(_, id)| id.clone());

    evaluations.sort_by(|a, b| {
        a.priority_rank
            .cmp(&b.priority_rank)
            .then_with(|| a.worker_id.cmp(&b.worker_id))
    });

    RoutingDecision {
        selected_worker,
        evaluations,
        hold_reason: None,
    }
}

fn missing_tool<'a>(required: &'a [String], available: &[String]) -> Option<&'a str> {
    for req in required {
        let satisfied = available.iter().any(|avail| tool_matches(req, avail));
        if !satisfied {
            return Some(req.as_str());
        }
    }
    None
}

/// Matches exact tool names (`pnpm`) or major-version prefixes (`node:24` matches `node:24.19`).
fn tool_matches(required: &str, available: &str) -> bool {
    let req = required.trim().to_ascii_lowercase();
    let avail = available.trim().to_ascii_lowercase();
    if req == avail {
        return true;
    }
    if let Some((req_name, req_ver)) = req.split_once(':') {
        if let Some((avail_name, avail_ver)) = avail.split_once(':') {
            return req_name == avail_name
                && (avail_ver == req_ver || avail_ver.starts_with(&format!("{req_ver}.")));
        }
        return false;
    }
    avail.starts_with(&format!("{req}:"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_worker(
        id: &str,
        os: WorkerOs,
        tiers: Vec<JobTier>,
        max_slots: u32,
        max_heavy_slots: u32,
        guard_state: WorkerGuardState,
    ) -> WorkerSnapshot {
        let connected = !matches!(guard_state, WorkerGuardState::Offline);
        WorkerSnapshot {
            capabilities: WorkerCapabilities {
                id: id.to_owned(),
                display_name: id.to_owned(),
                os,
                arch: WorkerArch::X86_64,
                allowed_tiers: tiers,
                max_slots,
                max_heavy_slots,
                tools: vec![
                    "node:24.19".to_owned(),
                    "pnpm:11".to_owned(),
                    "playwright".to_owned(),
                ],
                version: "0.1.0".to_owned(),
            },
            guard_state,
            vitals: WorkerVitals::default(),
            cpu_history: Vec::new(),
            active_runs: Vec::new(),
            connected,
            connected_at: Some(Utc::now()),
            last_heartbeat_at: Some(Utc::now()),
        }
    }

    #[test]
    fn always_on_first_routes_light_to_vps_and_heavy_to_mac_then_pc() {
        let workers = vec![
            sample_worker(
                "vps-1",
                WorkerOs::Linux,
                vec![JobTier::Light],
                1,
                0,
                WorkerGuardState::Ready,
            ),
            sample_worker(
                "mac-1",
                WorkerOs::Macos,
                vec![JobTier::Light, JobTier::Heavy],
                2,
                1,
                WorkerGuardState::Ready,
            ),
            sample_worker(
                "win-1",
                WorkerOs::Windows,
                vec![JobTier::Light, JobTier::Heavy],
                2,
                1,
                WorkerGuardState::Ready,
            ),
        ];

        let light = evaluate_routing(
            &JobRequirements {
                tier: JobTier::Light,
                os: vec![TargetOs::Any],
                tools: vec!["node:24".to_owned(), "pnpm".to_owned()],
                target_override: None,
            },
            &workers,
            &PriorityOrder::default(),
        );
        assert_eq!(light.selected_worker.as_deref(), Some("vps-1"));

        let heavy = evaluate_routing(
            &JobRequirements {
                tier: JobTier::Heavy,
                os: vec![TargetOs::Any],
                tools: vec!["node:24".to_owned(), "playwright".to_owned()],
                target_override: None,
            },
            &workers,
            &PriorityOrder::default(),
        );
        assert_eq!(heavy.selected_worker.as_deref(), Some("mac-1"));
    }

    #[test]
    fn heavy_falls_over_from_guarded_mac_to_pc() {
        let workers = vec![
            sample_worker(
                "vps-1",
                WorkerOs::Linux,
                vec![JobTier::Light],
                1,
                0,
                WorkerGuardState::Ready,
            ),
            sample_worker(
                "mac-1",
                WorkerOs::Macos,
                vec![JobTier::Light, JobTier::Heavy],
                2,
                1,
                WorkerGuardState::Guarded {
                    code: "battery_low".to_owned(),
                    reason: "battery 28% (min 40%)".to_owned(),
                },
            ),
            sample_worker(
                "win-1",
                WorkerOs::Windows,
                vec![JobTier::Light, JobTier::Heavy],
                2,
                1,
                WorkerGuardState::Ready,
            ),
        ];

        let decision = evaluate_routing(
            &JobRequirements {
                tier: JobTier::Heavy,
                os: vec![TargetOs::Any],
                tools: vec!["pnpm".to_owned()],
                target_override: None,
            },
            &workers,
            &PriorityOrder::default(),
        );
        assert_eq!(decision.selected_worker.as_deref(), Some("win-1"));
        assert!(
            decision
                .evaluations
                .iter()
                .any(|e| e.worker_id == "mac-1" && e.reason.contains("battery 28%"))
        );
    }

    #[test]
    fn static_os_and_tier_mismatches_beat_dynamic_guards_and_offline() {
        let workers = vec![
            sample_worker(
                "vps-1",
                WorkerOs::Linux,
                vec![JobTier::Light],
                2,
                0,
                WorkerGuardState::PausedManual {
                    reason: "maintenance".to_owned(),
                },
            ),
            sample_worker(
                "mac-1",
                WorkerOs::Macos,
                vec![JobTier::Light, JobTier::Heavy],
                2,
                1,
                WorkerGuardState::Guarded {
                    code: "cpu_busy".to_owned(),
                    reason: "CPU 94% (max 85%)".to_owned(),
                },
            ),
            sample_worker(
                "win-1",
                WorkerOs::Windows,
                vec![JobTier::Light, JobTier::Heavy],
                4,
                1,
                WorkerGuardState::Guarded {
                    code: "cpu_busy".to_owned(),
                    reason: "CPU 91% (max 85%)".to_owned(),
                },
            ),
        ];

        let decision = evaluate_routing(
            &JobRequirements {
                tier: JobTier::Heavy,
                os: vec![TargetOs::Windows],
                tools: vec![],
                target_override: None,
            },
            &workers,
            &PriorityOrder::default(),
        );
        assert_eq!(decision.selected_worker, None);
        let reason_for = |id: &str| -> &str {
            decision
                .evaluations
                .iter()
                .find(|e| e.worker_id == id)
                .map_or("", |e| e.reason.as_str())
        };
        assert!(reason_for("vps-1").starts_with("skipped: heavy tier not allowed"));
        assert!(reason_for("mac-1").starts_with("skipped: os macos"));
        assert!(reason_for("win-1").starts_with("guarded: CPU 91%"));
    }

    #[test]
    fn routing_decision_omits_empty_hold_reason_and_decodes_legacy_json()
    -> Result<(), serde_json::Error> {
        let decision = RoutingDecision {
            selected_worker: Some("win-1".to_owned()),
            evaluations: vec![],
            hold_reason: None,
        };
        let json = serde_json::to_string(&decision)?;
        assert!(!json.contains("holdReason"), "unexpected key in {json}");

        let legacy = r#"{"selectedWorker":"win-1","evaluations":[]}"#;
        let parsed: RoutingDecision = serde_json::from_str(legacy)?;
        assert_eq!(parsed, decision);
        Ok(())
    }
}
