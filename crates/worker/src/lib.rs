pub mod client;
pub mod config;
pub mod guard;
pub mod isolation;
#[cfg(target_os = "linux")]
mod linux_hardening;
pub mod masking;
#[cfg(windows)]
mod win_job;
#[cfg(windows)]
mod win_vitals;

pub use client::{WorkerError, run_worker};
pub use config::{
    ConfigLoadError, GuardPolicy, WORKER_TOKEN_ENV, WorkerConfig, detect_local_capabilities,
};
pub use guard::{evaluate_guard, sample_vitals, sample_vitals_for_path};
pub use isolation::{
    IsolationError, StepExecutionOutcome, apply_job_env, build_isolated_env,
    build_isolated_env_for_job, build_job_env, cleanup_job_dir, collect_and_upload_artifacts,
    pin_repo_root, prepare_and_checkout, run_job_steps, run_job_steps_with_timeout,
};

pub use masking::SecretMasker;

#[must_use]
pub fn crate_name() -> &'static str {
    "ci-router-worker"
}
