use ci_router_protocol::config::JobTier;
use ci_router_protocol::obs::{PostHogConfig, RELEASE_VERSION, redact_token};
use ci_router_protocol::routing::{WorkerArch, WorkerCapabilities, WorkerOs};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigLoadError {
    #[error("failed to read worker config '{path}': {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid worker config JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid worker config: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GuardPolicy {
    pub min_disk_free_gb: f32,
    pub min_ram_free_mb: u64,
    pub max_cpu_pct: f32,
    pub min_battery_pct: u8,
    pub require_normal_thermal: bool,
    pub require_green_memory_pressure: bool,
    pub check_fullscreen: bool,
    pub blocked_processes: Vec<String>,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            min_disk_free_gb: 5.0,
            min_ram_free_mb: 1024,
            max_cpu_pct: 85.0,
            min_battery_pct: 40,
            require_normal_thermal: true,
            require_green_memory_pressure: true,
            check_fullscreen: cfg!(target_os = "windows"),
            blocked_processes: Vec::new(),
        }
    }
}

pub const WORKER_TOKEN_ENV: &str = "CI_ROUTER_WORKER_TOKEN";

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WorkerConfig {
    pub id: String,
    pub display_name: String,
    pub broker_ws_url: String,
    #[serde(default)]
    pub token: String,
    pub work_root: PathBuf,
    pub cache_root: PathBuf,
    #[serde(default)]
    pub log_file: Option<PathBuf>,
    pub allowed_tiers: Vec<JobTier>,
    pub max_slots: u32,
    pub max_heavy_slots: u32,
    pub extra_tools: Vec<String>,
    pub guards: GuardPolicy,
    #[serde(default)]
    pub posthog: Option<PostHogConfig>,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("broker_ws_url", &self.broker_ws_url)
            .field("token", &redact_token(&self.token))
            .field("work_root", &self.work_root)
            .field("cache_root", &self.cache_root)
            .field("log_file", &self.log_file)
            .field("allowed_tiers", &self.allowed_tiers)
            .field("max_slots", &self.max_slots)
            .field("max_heavy_slots", &self.max_heavy_slots)
            .field("extra_tools", &self.extra_tools)
            .field("guards", &self.guards)
            .field("posthog", &self.posthog)
            .finish()
    }
}

impl Default for WorkerConfig {
    fn default() -> Self {
        let base_dir = std::env::temp_dir().join("ci-router-worker");
        Self {
            id: default_worker_id(),
            display_name: default_worker_id(),
            broker_ws_url: "ws://127.0.0.1:43874/ws/worker".to_owned(),
            token: String::new(),
            work_root: base_dir.join("work"),
            cache_root: base_dir.join("cache"),
            log_file: None,
            allowed_tiers: vec![JobTier::Light],
            max_slots: 1,
            max_heavy_slots: 0,
            extra_tools: Vec::new(),
            guards: GuardPolicy::default(),
            posthog: None,
        }
    }
}

impl WorkerConfig {
    pub fn load_from_file(path: &Path) -> Result<Self, ConfigLoadError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigLoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_json(&raw)
    }

    pub fn parse_json(raw: &str) -> Result<Self, ConfigLoadError> {
        let env_token = std::env::var(WORKER_TOKEN_ENV).ok();
        Self::parse_json_with_env_token(raw, env_token.as_deref())
    }

    pub(crate) fn parse_json_with_env_token(
        raw: &str,
        env_token: Option<&str>,
    ) -> Result<Self, ConfigLoadError> {
        let mut cfg: Self = serde_json::from_str(raw)?;
        cfg.token = cfg.token.trim().to_owned();
        if cfg.token.is_empty()
            && let Some(env_val) = env_token
        {
            let trimmed = env_val.trim();
            if !trimmed.is_empty() {
                cfg.token = trimmed.to_owned();
            }
        }
        if let Some(ph) = &mut cfg.posthog {
            ph.normalize_and_validate()
                .map_err(ConfigLoadError::Validation)?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigLoadError> {
        if self.id.trim().is_empty() {
            return Err(ConfigLoadError::Validation(
                "worker id must not be empty".to_owned(),
            ));
        }
        if self.display_name.trim().is_empty() {
            return Err(ConfigLoadError::Validation(
                "displayName must not be empty".to_owned(),
            ));
        }
        let ws_url = self.broker_ws_url.trim();
        if ws_url.is_empty() || ws_url != self.broker_ws_url {
            return Err(ConfigLoadError::Validation(
                "brokerWsUrl must be a valid ws:// or wss:// URL without surrounding whitespace"
                    .to_owned(),
            ));
        }
        let parsed = reqwest::Url::parse(ws_url).map_err(|err| {
            ConfigLoadError::Validation(format!("brokerWsUrl is not a valid URL: {err}"))
        })?;
        match parsed.scheme() {
            "wss" => {
                if parsed.host_str().is_none() {
                    return Err(ConfigLoadError::Validation(
                        "brokerWsUrl must include a host".to_owned(),
                    ));
                }
            }
            "ws" => {
                let is_loopback =
                    matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
                if !is_loopback {
                    return Err(ConfigLoadError::Validation(
                        "brokerWsUrl must use wss:// for non-loopback hosts (ws:// is only allowed for 127.0.0.1, localhost, or [::1])"
                            .to_owned(),
                    ));
                }
            }
            _ => {
                return Err(ConfigLoadError::Validation(
                    "brokerWsUrl must start with ws:// or wss://".to_owned(),
                ));
            }
        }
        if self.token.trim().is_empty() {
            return Err(ConfigLoadError::Validation(format!(
                "token must not be empty (set \"token\" in config or {WORKER_TOKEN_ENV})"
            )));
        }
        if self.allowed_tiers.is_empty() {
            return Err(ConfigLoadError::Validation(
                "allowedTiers must not be empty".to_owned(),
            ));
        }
        if self.max_slots == 0 {
            return Err(ConfigLoadError::Validation(
                "maxSlots must be at least 1".to_owned(),
            ));
        }
        if self.max_heavy_slots > self.max_slots {
            return Err(ConfigLoadError::Validation(
                "maxHeavySlots cannot exceed maxSlots".to_owned(),
            ));
        }
        Ok(())
    }
}

fn default_worker_id() -> String {
    if cfg!(target_os = "macos") {
        "mac-1".to_owned()
    } else if cfg!(target_os = "windows") {
        "win-1".to_owned()
    } else {
        "vps-1".to_owned()
    }
}

#[must_use]
pub fn detect_worker_os() -> WorkerOs {
    if cfg!(target_os = "macos") {
        WorkerOs::Macos
    } else if cfg!(target_os = "windows") {
        WorkerOs::Windows
    } else {
        WorkerOs::Linux
    }
}

#[must_use]
pub fn detect_worker_arch() -> WorkerArch {
    if cfg!(target_arch = "aarch64") {
        WorkerArch::Aarch64
    } else {
        WorkerArch::X86_64
    }
}

/// Detects host OS, CPU architecture, and installed toolchain capabilities quickly with short timeouts.
#[must_use]
pub fn detect_local_capabilities(config: &WorkerConfig) -> WorkerCapabilities {
    let mut tools = probe_installed_tools(&config.cache_root);
    let mut seen: HashSet<String> = tools.iter().map(|t| t.to_ascii_lowercase()).collect();

    for extra in &config.extra_tools {
        let trimmed = extra.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            tools.push(trimmed.to_owned());
        }
    }

    WorkerCapabilities {
        id: config.id.clone(),
        display_name: config.display_name.clone(),
        os: detect_worker_os(),
        arch: detect_worker_arch(),
        allowed_tiers: config.allowed_tiers.clone(),
        max_slots: config.max_slots,
        max_heavy_slots: config.max_heavy_slots,
        tools,
        version: RELEASE_VERSION.to_owned(),
    }
}

const TOOL_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

fn probe_installed_tools(cache_root: &Path) -> Vec<String> {
    let cache_pw = cache_root.join("ms-playwright");
    let wanted = [
        "cargo", "git", "swift", "dotnet", "pnpm", "node", "rustc", "python3", "python",
    ];
    let found = scan_path_executables(&wanted);

    // Presence-only tools resolve via PATH/filesystem checks without spawning subprocesses,
    // while guarding against stub proxies without an installed toolchain or SDK.
    let has_cargo = found.get("cargo").is_some_and(|p| is_usable_cargo(p));
    let has_git = found
        .get("git")
        .is_some_and(|p| is_usable_macos_tool(p, "git"));
    let has_playwright = dir_has_playwright_browser(&cache_pw);
    let has_swift = found
        .get("swift")
        .is_some_and(|p| is_usable_macos_tool(p, "swift"));
    let has_dotnet = found.get("dotnet").is_some_and(|p| is_usable_dotnet(p));

    let pnpm_exe = found.get("pnpm").cloned();
    let pnpm_fast = pnpm_exe
        .as_deref()
        .and_then(probe_pnpm_version_from_metadata);
    let node_exe = found
        .get("node")
        .map(|p| resolve_scoop_shim(p).unwrap_or_else(|| p.clone()));
    let rustc_exe = found
        .get("rustc")
        .map(|p| resolve_direct_rustc(p).unwrap_or_else(|| p.clone()));
    let python_exe = found
        .get("python3")
        .or_else(|| found.get("python"))
        .map(|p| resolve_scoop_shim(p).unwrap_or_else(|| p.clone()));

    let node_handle = node_exe.map(|exe| {
        thread::spawn(move || {
            probe_version_path(&exe, &["--version"])
                .and_then(|v| extract_major_minor(&v))
                .map(|ver| format!("node:{ver}"))
        })
    });
    let pnpm_handle = if pnpm_fast.is_some() {
        None
    } else {
        pnpm_exe.map(|exe| {
            thread::spawn(move || {
                probe_version_path(&exe, &["--version"])
                    .or_else(|| probe_version("pnpm", &["--version"]))
                    .and_then(|v| extract_major_minor(&v))
                    .map(|ver| format!("pnpm:{ver}"))
            })
        })
    };
    let rustc_handle = rustc_exe.map(|exe| {
        thread::spawn(move || {
            probe_version_path(&exe, &["--version"])
                .or_else(|| probe_version("rustc", &["--version"]))
                .and_then(|v| extract_major_minor(&v))
                .map(|ver| format!("rust:{ver}"))
        })
    });
    let python_handle = python_exe.map(|exe| {
        thread::spawn(move || {
            probe_version_path(&exe, &["--version"])
                .and_then(|v| extract_major_minor(&v))
                .map(|ver| format!("python:{ver}"))
        })
    });

    let mut tools = Vec::new();
    if let Some(Ok(Some(tool))) = node_handle.map(thread::JoinHandle::join) {
        tools.push(tool);
    }
    if let Some(ver) = pnpm_fast.and_then(|v| extract_major_minor(&v)) {
        tools.push(format!("pnpm:{ver}"));
    } else if let Some(Ok(Some(tool))) = pnpm_handle.map(thread::JoinHandle::join) {
        tools.push(tool);
    }
    if let Some(Ok(Some(tool))) = rustc_handle.map(thread::JoinHandle::join) {
        tools.push(tool);
    }
    if has_cargo {
        tools.push("cargo".to_owned());
    }
    if has_git {
        tools.push("git".to_owned());
    }
    if has_playwright {
        tools.push("playwright".to_owned());
    }
    if let Some(Ok(Some(tool))) = python_handle.map(thread::JoinHandle::join) {
        tools.push(tool);
    }
    if has_swift {
        tools.push("swift".to_owned());
    }
    if has_dotnet {
        tools.push("dotnet".to_owned());
    }
    tools
}

/// Scans `PATH` in a single `read_dir` pass per directory instead of thousands of per-tool `stat` calls.
fn scan_path_executables(wanted: &[&str]) -> std::collections::HashMap<&'static str, PathBuf> {
    let mut found: std::collections::HashMap<&'static str, PathBuf> =
        std::collections::HashMap::with_capacity(wanted.len());
    let Some(raw_path) = std::env::var_os("PATH") else {
        return found;
    };

    #[cfg(windows)]
    let targets: Vec<(&'static str, Vec<String>)> = {
        const EXTS: [&str; 4] = [".exe", ".cmd", ".bat", ".com"];
        wanted
            .iter()
            .filter_map(|&name| {
                let static_name: &'static str = match name {
                    "cargo" => "cargo",
                    "git" => "git",
                    "swift" => "swift",
                    "dotnet" => "dotnet",
                    "pnpm" => "pnpm",
                    "node" => "node",
                    "rustc" => "rustc",
                    "python3" => "python3",
                    "python" => "python",
                    _ => return None,
                };
                let candidates = EXTS
                    .iter()
                    .map(|ext| format!("{static_name}{ext}"))
                    .collect();
                Some((static_name, candidates))
            })
            .collect()
    };

    #[cfg(not(windows))]
    let targets: Vec<&'static str> = wanted
        .iter()
        .filter_map(|&name| match name {
            "cargo" => Some("cargo"),
            "git" => Some("git"),
            "swift" => Some("swift"),
            "dotnet" => Some("dotnet"),
            "pnpm" => Some("pnpm"),
            "node" => Some("node"),
            "rustc" => Some("rustc"),
            "python3" => Some("python3"),
            "python" => Some("python"),
            _ => None,
        })
        .collect();

    for dir in std::env::split_paths(&raw_path) {
        if found.len() == targets.len() {
            break;
        }
        if dir.as_os_str().is_empty() {
            continue;
        }
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };

        #[cfg(windows)]
        {
            // Store lowercased filename -> original PathBuf for O(1) extension priority checks.
            let mut dir_entries: std::collections::HashMap<String, PathBuf> =
                std::collections::HashMap::new();
            for entry in read_dir.flatten() {
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                dir_entries.entry(fname).or_insert_with(|| entry.path());
            }
            for (name, candidates) in &targets {
                if found.contains_key(name) {
                    continue;
                }
                for cand in candidates {
                    if let Some(path) = dir_entries.get(cand)
                        && is_runnable_file(path)
                    {
                        found.insert(*name, path.clone());
                        break;
                    }
                }
            }
        }

        #[cfg(not(windows))]
        {
            let mut dir_entries: HashSet<String> = HashSet::new();
            for entry in read_dir.flatten() {
                if let Some(s) = entry.file_name().to_str() {
                    dir_entries.insert(s.to_owned());
                }
            }
            for &name in &targets {
                if found.contains_key(name) || !dir_entries.contains(name) {
                    continue;
                }
                let path = dir.join(name);
                if is_runnable_file(&path) {
                    found.insert(name, path);
                }
            }
        }
    }
    found
}

fn is_runnable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        // Skip 0-byte Microsoft Store execution-alias stubs (e.g. WindowsApps\python3.exe).
        !(meta.len() == 0
            && path
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("\\windowsapps\\"))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
}

fn resolve_scoop_shim(exe_path: &Path) -> Option<PathBuf> {
    let shim_path = exe_path.with_extension("shim");
    let text = std::fs::read_to_string(&shim_path).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("path")
            && let Some(eq) = rest.trim().strip_prefix('=')
        {
            let target = PathBuf::from(eq.trim().trim_matches('"').trim_matches('\''));
            if is_runnable_file(&target) {
                return Some(target);
            }
        }
    }
    None
}

fn is_rustup_proxy(tool_path: &Path) -> bool {
    let rustup_name = if cfg!(windows) {
        "rustup.exe"
    } else {
        "rustup"
    };
    tool_path
        .parent()
        .is_some_and(|dir| dir.join(rustup_name).is_file())
}

fn resolve_rustup_toolchain_bin(tool_path: &Path, bin_name: &str) -> Option<PathBuf> {
    if !is_rustup_proxy(tool_path) || std::env::var_os("RUSTUP_TOOLCHAIN").is_some() {
        return None;
    }
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(|h| PathBuf::from(h).join(".rustup"))
        })?;
    let settings = std::fs::read_to_string(rustup_home.join("settings.toml")).ok()?;
    let toolchain = settings.lines().find_map(|line| {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("default_toolchain")?.trim();
        let rest = rest.strip_prefix('=')?.trim();
        let val = rest.trim_matches('"').trim_matches('\'').trim();
        (!val.is_empty()).then(|| val.to_owned())
    })?;
    let direct = rustup_home
        .join("toolchains")
        .join(toolchain)
        .join("bin")
        .join(bin_name);
    is_runnable_file(&direct).then_some(direct)
}

fn resolve_direct_rustc(rustc_path: &Path) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) { "rustc.exe" } else { "rustc" };
    resolve_rustup_toolchain_bin(rustc_path, exe_name)
}

fn is_usable_cargo(cargo_path: &Path) -> bool {
    if !is_rustup_proxy(cargo_path) {
        return true;
    }
    let exe_name = if cfg!(windows) { "cargo.exe" } else { "cargo" };
    if resolve_rustup_toolchain_bin(cargo_path, exe_name).is_some() {
        return true;
    }
    probe_version_path(cargo_path, &["--version"]).is_some()
}

fn is_usable_dotnet(dotnet_path: &Path) -> bool {
    let resolved = resolve_scoop_shim(dotnet_path)
        .or_else(|| std::fs::canonicalize(dotnet_path).ok())
        .unwrap_or_else(|| dotnet_path.to_path_buf());
    if resolved
        .parent()
        .is_some_and(|dir| dir_has_entries(&dir.join("sdk")))
    {
        return true;
    }
    if let Some(root) = std::env::var_os("DOTNET_ROOT")
        && dir_has_entries(&PathBuf::from(root).join("sdk"))
    {
        return true;
    }
    probe_version_path(dotnet_path, &["--version"]).is_some()
}

fn developer_dir_has_tool(dev_dir: &Path, tool: &str) -> bool {
    is_runnable_file(&dev_dir.join("usr/bin").join(tool))
        || is_runnable_file(
            &dev_dir
                .join("Toolchains/XcodeDefault.xctoolchain/usr/bin")
                .join(tool),
        )
}

fn is_usable_macos_tool(path: &Path, tool: &str) -> bool {
    if cfg!(target_os = "macos") && path == Path::new("/usr/bin").join(tool) {
        if let Some(dev) = std::env::var_os("DEVELOPER_DIR")
            && developer_dir_has_tool(&PathBuf::from(dev), tool)
        {
            return true;
        }
        if developer_dir_has_tool(Path::new("/Library/Developer/CommandLineTools"), tool)
            || developer_dir_has_tool(
                Path::new("/Applications/Xcode.app/Contents/Developer"),
                tool,
            )
        {
            return true;
        }
        // `xcode-select -p` prints the active developer dir without triggering the GUI install dialog.
        if let Some(dev_dir) = probe_version("xcode-select", &["-p"]) {
            let trimmed = dev_dir.trim();
            if !trimmed.is_empty() && developer_dir_has_tool(Path::new(trimmed), tool) {
                return true;
            }
        }
        return false;
    }
    true
}

fn is_scoop_pnpm_dir(dir: &Path) -> bool {
    let norm = dir
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    norm.contains("/apps/pnpm/")
}

fn probe_pnpm_version_from_metadata(exe_path: &Path) -> Option<String> {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    let resolved = resolve_pnpm_target(exe_path).unwrap_or_else(|| exe_path.to_path_buf());
    if let Some(parent) = resolved.parent() {
        candidate_dirs.push(parent.to_path_buf());
        if let Some(grand) = parent.parent() {
            candidate_dirs.push(grand.to_path_buf());
        }
    }
    for dir in candidate_dirs {
        let pkg_path = dir.join("package.json");
        if let Ok(raw) = std::fs::read_to_string(&pkg_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && matches!(
                val.get("name").and_then(serde_json::Value::as_str),
                Some("pnpm" | "@pnpm/exe")
            )
            && let Some(ver) = val.get("version").and_then(serde_json::Value::as_str)
            && !ver.trim().is_empty()
        {
            return Some(ver.trim().to_owned());
        }
        if is_scoop_pnpm_dir(&dir) {
            let manifest_path = dir.join("manifest.json");
            if let Ok(raw) = std::fs::read_to_string(&manifest_path)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(ver) = val.get("version").and_then(serde_json::Value::as_str)
                && !ver.trim().is_empty()
            {
                return Some(ver.trim().to_owned());
            }
        }
    }
    None
}

fn resolve_pnpm_target(exe_path: &Path) -> Option<PathBuf> {
    let ext = exe_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("cmd" | "bat"))
        && let Ok(text) = std::fs::read_to_string(exe_path)
        && let Some(parent) = exe_path.parent()
    {
        for line in text.lines() {
            let Some(start) = line.find("%~dp0") else {
                continue;
            };
            let after = &line[start + "%~dp0".len()..];
            let rel = after
                .split(['"', '\r', '\n'])
                .next()
                .unwrap_or("")
                .trim_start_matches(['\\', '/']);
            if !rel.is_empty() {
                let target = parent.join(rel);
                if target.exists() {
                    return std::fs::canonicalize(&target).ok().or(Some(target));
                }
            }
        }
    }
    if let Some(target) = resolve_scoop_shim(exe_path) {
        return std::fs::canonicalize(&target).ok().or(Some(target));
    }
    std::fs::canonicalize(exe_path).ok()
}

fn dir_has_playwright_browser(path: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if (name.starts_with("chromium")
            || name.starts_with("firefox")
            || name.starts_with("webkit"))
            && dir_has_entries(&entry.path())
        {
            return true;
        }
    }
    false
}

fn dir_has_entries(path: &Path) -> bool {
    std::fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn probe_version(program: &str, args: &[&str]) -> Option<String> {
    let output = run_probe_command(program, args, TOOL_PROBE_TIMEOUT)?;
    let trimmed = output.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn probe_version_path(program: &Path, args: &[&str]) -> Option<String> {
    let output = run_probe_command_os(program.as_os_str(), args, TOOL_PROBE_TIMEOUT)?;
    let trimmed = output.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub(crate) fn run_probe_command(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    run_probe_command_os(std::ffi::OsStr::new(program), args, timeout)
}

fn run_probe_command_os(
    program: &std::ffi::OsStr,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Strip worker/control credentials so helper probes never expose secrets in /proc/<pid>/environ.
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("CI_ROUTER_")
        {
            cmd.env_remove(&key);
        }
    }

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut reader = stdout;
        let _ = reader.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });

    // Wait on stdout EOF with timeout rather than polling try_wait() every 15 ms.
    let bytes = match rx.recv_timeout(timeout) {
        Ok(bytes) => bytes,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };

    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn extract_major_minor(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let candidate = token.trim_start_matches(['v', 'V']);
        let mut parts = candidate.split('.');
        let Some(major) = parts.next() else {
            continue;
        };
        if major.is_empty() || !major.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(minor_raw) = parts.next() {
            let minor: String = minor_raw.chars().take_while(char::is_ascii_digit).collect();
            if !minor.is_empty() {
                return Some(format!("{major}.{minor}"));
            }
        }
        return Some(major.to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_config_redacts_token_in_debug() {
        let cfg = WorkerConfig {
            token: "super-secret-worker-token-12345".to_owned(),
            ..WorkerConfig::default()
        };
        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("super-secret-worker-token-12345"));
        assert!(debug_str.contains("[redacted]"));
    }

    #[test]
    fn worker_config_loads_json_with_defaults() -> Result<(), ConfigLoadError> {
        let cfg = WorkerConfig::parse_json(
            r#"{
                "id": "win-1",
                "displayName": "Windows PC",
                "brokerWsUrl": "wss://ci.example.com/ws/worker",
                "token": "tok_1234567890",
                "allowedTiers": ["light", "heavy"],
                "maxSlots": 2,
                "maxHeavySlots": 1,
                "extraTools": ["custom-sdk"]
            }"#,
        )?;
        assert_eq!(cfg.id, "win-1");
        assert_eq!(cfg.max_slots, 2);
        assert_eq!(cfg.max_heavy_slots, 1);
        assert!((cfg.guards.min_disk_free_gb - 5.0).abs() < f32::EPSILON);
        assert_eq!(cfg.guards.min_ram_free_mb, 1024);
        assert_eq!(cfg.guards.min_battery_pct, 40);
        assert!(cfg.guards.require_normal_thermal);
        assert!(cfg.guards.require_green_memory_pressure);
        assert_eq!(cfg.extra_tools, vec!["custom-sdk".to_owned()]);
        Ok(())
    }

    #[test]
    fn extract_major_minor_parses_common_tool_outputs() {
        assert_eq!(extract_major_minor("v24.19.0"), Some("24.19".to_owned()));
        assert_eq!(
            extract_major_minor("rustc 1.89.0 (29483883e 2025-08-04)"),
            Some("1.89".to_owned())
        );
        assert_eq!(
            extract_major_minor("Python 3.12.7"),
            Some("3.12".to_owned())
        );
        assert_eq!(extract_major_minor("10.12.1"), Some("10.12".to_owned()));
    }

    #[test]
    fn worker_config_falls_back_to_env_token_when_omitted_or_blank() -> Result<(), ConfigLoadError>
    {
        let omitted = WorkerConfig::parse_json_with_env_token(
            r#"{
                "id": "vps-1",
                "displayName": "VPS",
                "brokerWsUrl": "wss://ci.example.com/ws/worker",
                "allowedTiers": ["light"],
                "maxSlots": 1
            }"#,
            Some("  tok_from_env_123  "),
        )?;
        assert_eq!(omitted.token, "tok_from_env_123");

        let blank = WorkerConfig::parse_json_with_env_token(
            r#"{
                "id": "vps-1",
                "displayName": "VPS",
                "brokerWsUrl": "wss://ci.example.com/ws/worker",
                "token": "   ",
                "allowedTiers": ["light"],
                "maxSlots": 1
            }"#,
            Some("tok_from_env_456"),
        )?;
        assert_eq!(blank.token, "tok_from_env_456");

        let json_wins = WorkerConfig::parse_json_with_env_token(
            r#"{
                "id": "vps-1",
                "displayName": "VPS",
                "brokerWsUrl": "wss://ci.example.com/ws/worker",
                "token": "tok_from_json",
                "allowedTiers": ["light"],
                "maxSlots": 1
            }"#,
            Some("tok_from_env_ignored"),
        )?;
        assert_eq!(json_wins.token, "tok_from_json");

        let missing = WorkerConfig::parse_json_with_env_token(
            r#"{
                "id": "vps-1",
                "displayName": "VPS",
                "brokerWsUrl": "wss://ci.example.com/ws/worker",
                "allowedTiers": ["light"],
                "maxSlots": 1
            }"#,
            None,
        );
        assert!(matches!(missing, Err(ConfigLoadError::Validation(_))));
        Ok(())
    }

    #[test]
    fn detect_local_capabilities_merges_extra_tools() {
        let cfg = WorkerConfig {
            id: "test-worker".to_owned(),
            display_name: "Test Worker".to_owned(),
            extra_tools: vec!["my-custom-tool".to_owned(), "git".to_owned()],
            ..WorkerConfig::default()
        };
        let caps = detect_local_capabilities(&cfg);
        assert_eq!(caps.id, "test-worker");
        assert!(caps.tools.iter().any(|t| t == "my-custom-tool"));
        assert!(caps.tools.iter().any(|t| t == "git"));
    }

    #[test]
    fn pnpm_metadata_rejects_corepack_and_unscoped_manifest() -> Result<(), std::io::Error> {
        let tmp =
            std::env::temp_dir().join(format!("ci-router-pnpm-meta-{}", uuid::Uuid::new_v4()));
        let corepack_dist = tmp.join("corepack").join("dist");
        std::fs::create_dir_all(&corepack_dist)?;
        std::fs::write(
            tmp.join("corepack").join("package.json"),
            r#"{"name":"corepack","version":"0.36.0"}"#,
        )?;
        let corepack_shim = corepack_dist.join("pnpm.cmd");
        std::fs::write(&corepack_shim, "@echo off\n")?;
        assert_eq!(probe_pnpm_version_from_metadata(&corepack_shim), None);

        let random_dir = tmp.join("other-tool");
        std::fs::create_dir_all(&random_dir)?;
        std::fs::write(random_dir.join("manifest.json"), r#"{"version":"9.9.9"}"#)?;
        let random_exe = random_dir.join("pnpm.exe");
        std::fs::write(&random_exe, "stub")?;
        assert_eq!(probe_pnpm_version_from_metadata(&random_exe), None);

        let scoop_dir = tmp.join("apps").join("pnpm").join("current");
        std::fs::create_dir_all(&scoop_dir)?;
        std::fs::write(scoop_dir.join("manifest.json"), r#"{"version":"10.28.2"}"#)?;
        let scoop_exe = scoop_dir.join("pnpm.exe");
        std::fs::write(&scoop_exe, "stub")?;
        assert_eq!(
            probe_pnpm_version_from_metadata(&scoop_exe),
            Some("10.28.2".to_owned())
        );

        let npm_pnpm_bin = tmp.join("node_modules").join("pnpm").join("bin");
        std::fs::create_dir_all(&npm_pnpm_bin)?;
        std::fs::write(
            tmp.join("node_modules").join("pnpm").join("package.json"),
            r#"{"name":"pnpm","version":"10.12.1"}"#,
        )?;
        let npm_exe = npm_pnpm_bin.join("pnpm.cjs");
        std::fs::write(&npm_exe, "// pnpm")?;
        assert_eq!(
            probe_pnpm_version_from_metadata(&npm_exe),
            Some("10.12.1".to_owned())
        );

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn direct_rustc_and_dotnet_sdk_guards_respect_real_layout() -> Result<(), std::io::Error> {
        let tmp =
            std::env::temp_dir().join(format!("ci-router-tool-guard-{}", uuid::Uuid::new_v4()));
        // Non-rustup rustc directory (no sibling rustup binary) must NOT shortcut to rustup default.
        let standalone_rust = tmp.join("standalone-rust").join("bin");
        std::fs::create_dir_all(&standalone_rust)?;
        let standalone_rustc =
            standalone_rust.join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
        std::fs::write(&standalone_rustc, "stub")?;
        assert!(!is_rustup_proxy(&standalone_rustc));
        assert_eq!(resolve_direct_rustc(&standalone_rustc), None);

        // dotnet binary without an sdk/ directory must not advertise dotnet.
        let dotnet_dir = tmp.join("dotnet-nosdk");
        std::fs::create_dir_all(&dotnet_dir)?;
        let dotnet_exe = dotnet_dir.join(if cfg!(windows) {
            "dotnet.exe"
        } else {
            "dotnet"
        });
        std::fs::write(&dotnet_exe, "stub")?;
        if std::env::var_os("DOTNET_ROOT").is_none() {
            assert!(!is_usable_dotnet(&dotnet_exe));
        }
        std::fs::create_dir_all(dotnet_dir.join("sdk").join("9.0.100"))?;
        assert!(is_usable_dotnet(&dotnet_exe));

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn playwright_browser_detection_ignores_metadata_only_cache() -> Result<(), std::io::Error> {
        let tmp = std::env::temp_dir().join(format!("ci-router-pw-probe-{}", uuid::Uuid::new_v4()));
        let cache_pw = tmp.join("ms-playwright");
        std::fs::create_dir_all(cache_pw.join(".links"))?;
        std::fs::write(cache_pw.join(".settings"), "{}")?;
        std::fs::create_dir_all(cache_pw.join("ffmpeg-1013"))?;
        std::fs::create_dir_all(cache_pw.join("chromium-1259"))?;
        // Metadata, ffmpeg-only, and empty browser directories must not advertise playwright.
        assert!(!dir_has_playwright_browser(&cache_pw));

        std::fs::write(
            cache_pw.join("chromium-1259").join("INSTALLATION_COMPLETE"),
            "",
        )?;
        assert!(dir_has_playwright_browser(&cache_pw));

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn worker_config_rejects_non_loopback_plaintext_ws_urls() {
        let cfg_with_url = |url: &str| WorkerConfig {
            broker_ws_url: url.to_owned(),
            token: "tok_valid_123".to_owned(),
            ..WorkerConfig::default()
        };

        for allowed in [
            "wss://ci.example.com/ws/worker",
            "wss://10.0.0.5:8443/ws/worker",
            "ws://127.0.0.1:43874/ws/worker",
            "ws://localhost:43874/ws/worker",
            "ws://LOCALHOST/ws/worker",
            "ws://[::1]:43874/ws/worker",
        ] {
            assert!(
                cfg_with_url(allowed).validate().is_ok(),
                "expected {allowed} to be accepted"
            );
        }

        for rejected in [
            "ws://ci.example.com/ws/worker",
            "ws://10.0.0.5:43874/ws/worker",
            "ws://127.0.0.1.evil.com/ws/worker",
            "ws://127.0.0.1@evil.com/ws/worker",
            "ws://0.0.0.0:43874/ws/worker",
            "http://127.0.0.1:43874/ws/worker",
            "https://ci.example.com/ws/worker",
            " ws://127.0.0.1:43874/ws/worker",
            "ws://",
        ] {
            assert!(
                matches!(
                    cfg_with_url(rejected).validate(),
                    Err(ConfigLoadError::Validation(_))
                ),
                "expected {rejected} to be rejected"
            );
        }
    }
}
