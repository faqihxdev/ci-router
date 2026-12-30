use ci_router_protocol::config::{
    ArtifactConfig, ArtifactWhen, CiConfig, JobTier, OsRequirement, ShellKind, TargetOs,
};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

pub const SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/faqihxdev/ci-router/main/docs/schema/ci.v1.json";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeneratedManifest<'a> {
    #[serde(rename = "$schema")]
    schema: &'a str,
    #[serde(flatten)]
    config: GeneratedCiConfig,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeneratedCiConfig {
    tier: JobTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    os: Option<OsRequirement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shell: Option<ShellKind>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    paths_ignore: Vec<String>,
    tested_tree_skip: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifacts: Option<ArtifactConfig>,
    steps: Vec<String>,
}

#[derive(Debug)]
pub struct GeneratedInit {
    pub json: String,
    pub notes: Vec<String>,
}

pub fn run_init(dir: &Path, schema_url: &str, write: bool, force: bool) -> Result<(), String> {
    let generated = generate_ci_init(dir, schema_url)?;
    for note in &generated.notes {
        crate::write_stderr_line(note)?;
    }
    if write {
        let target = dir.join(".ci.json");
        if target.exists() && !force {
            return Err(format!(
                "{} already exists (pass --force to overwrite)",
                target.display()
            ));
        }
        std::fs::write(&target, format!("{}\n", generated.json))
            .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
        crate::write_stdout_line(&format!("wrote {}", target.display()))
    } else {
        crate::write_stdout_line(&generated.json)
    }
}

pub fn generate_ci_init(dir: &Path, schema_url: &str) -> Result<GeneratedInit, String> {
    if !dir.exists() {
        return Err(format!("directory does not exist: {}", dir.display()));
    }
    if !dir.is_dir() {
        return Err(format!("path is not a directory: {}", dir.display()));
    }

    let (config, notes) = detect_config(dir)?;
    let json = serde_json::to_string_pretty(&GeneratedManifest {
        schema: schema_url,
        config,
    })
    .map_err(|e| format!("failed to serialize generated .ci.json: {e}"))?;

    // Validate the exact emitted JSON through the canonical protocol validator.
    CiConfig::parse_and_validate(&json)
        .map_err(|e| format!("generated .ci.json failed validation: {e}"))?;

    Ok(GeneratedInit { json, notes })
}

fn read_text_strip_bom(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(raw.strip_prefix('\u{feff}').unwrap_or(&raw).to_owned())
}

type CheckScriptSpec = (Option<OsRequirement>, Option<ShellKind>, Vec<String>);

fn detect_check_script(dir: &Path) -> Option<CheckScriptSpec> {
    if dir.join("scripts").join("check.sh").is_file() {
        Some((None, None, vec!["sh scripts/check.sh".to_owned()]))
    } else if dir.join("scripts").join("check.ps1").is_file() {
        Some((
            Some(OsRequirement::Single(TargetOs::Windows)),
            Some(ShellKind::Pwsh),
            vec!["pwsh -NoProfile -File scripts/check.ps1".to_owned()],
        ))
    } else {
        None
    }
}

fn detect_config(dir: &Path) -> Result<(GeneratedCiConfig, Vec<String>), String> {
    let has_cargo = dir.join("Cargo.toml").is_file();
    let has_package = dir.join("package.json").is_file();

    if has_cargo && has_package {
        return detect_dual_rust_node(dir);
    }
    if has_cargo {
        return Ok((detect_rust(dir), Vec::new()));
    }
    if has_package {
        return Ok((detect_node(dir)?, Vec::new()));
    }
    if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        return Ok((detect_python(dir)?, Vec::new()));
    }
    if let Some((os, shell, steps)) = detect_check_script(dir) {
        return Ok((
            GeneratedCiConfig {
                tier: JobTier::Light,
                os,
                shell,
                tools: Vec::new(),
                paths_ignore: vec!["**/*.md".to_owned()],
                tested_tree_skip: true,
                artifacts: None,
                steps,
            },
            Vec::new(),
        ));
    }

    Err(format!(
        "could not detect project stack in {} (expected Cargo.toml, package.json, pyproject.toml, requirements.txt, or scripts/check.*)",
        dir.display()
    ))
}

fn detect_dual_rust_node(dir: &Path) -> Result<(GeneratedCiConfig, Vec<String>), String> {
    let mut rust = detect_rust(dir);
    let mut notes = Vec::new();

    if detect_check_script(dir).is_some() {
        let mut extra_tools = vec!["node".to_owned()];
        if let Ok(pkg) = parse_package_json(&dir.join("package.json")) {
            let pm = package_manager_name(&pkg);
            if dir.join("pnpm-lock.yaml").is_file() || pm == Some("pnpm") {
                extra_tools.push("pnpm".to_owned());
            }
            let pw_roots = detect_playwright_roots(dir, &pkg);
            if !pw_roots.is_empty() {
                extra_tools.push("playwright".to_owned());
                rust.artifacts = Some(playwright_artifacts(&pw_roots));
            }
        }
        merge_unique(&mut rust.tools, extra_tools);
        notes.push(
            "note: detected both Cargo.toml and package.json; using repo check script with combined Rust + Node tools"
                .to_owned(),
        );
        return Ok((rust, notes));
    }

    match detect_node(dir) {
        Ok(node) => {
            merge_unique(&mut rust.tools, node.tools);
            rust.steps.extend(node.steps);
            if rust.artifacts.is_none() {
                rust.artifacts = node.artifacts;
            }
            notes.push(
                "note: detected both Cargo.toml and package.json; combined Rust and Node checks"
                    .to_owned(),
            );
            Ok((rust, notes))
        }
        Err(err) => {
            notes.push(format!(
                "warning: detected both Cargo.toml and package.json, but skipped Node setup ({err}); review .ci.json manually"
            ));
            Ok((rust, notes))
        }
    }
}

fn merge_unique(target: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        if !target.iter().any(|existing| existing == &item) {
            target.push(item);
        }
    }
}

fn detect_rust(dir: &Path) -> GeneratedCiConfig {
    let (os, shell, steps) = detect_check_script(dir).unwrap_or_else(|| {
        (
            None,
            None,
            vec![
                "cargo fmt --all -- --check".to_owned(),
                "cargo clippy --workspace --all-targets -- -D warnings".to_owned(),
                "cargo test --workspace".to_owned(),
            ],
        )
    });

    GeneratedCiConfig {
        tier: JobTier::Heavy,
        os,
        shell,
        tools: vec!["rust".to_owned(), "cargo".to_owned()],
        paths_ignore: vec!["**/*.md".to_owned()],
        tested_tree_skip: true,
        artifacts: None,
        steps,
    }
}

fn parse_package_json(pkg_path: &Path) -> Result<Value, String> {
    let raw = read_text_strip_bom(pkg_path)?;
    let pkg: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", pkg_path.display()))?;
    if !pkg.is_object() {
        return Err(format!("{} must contain a JSON object", pkg_path.display()));
    }
    Ok(pkg)
}

fn package_manager_name(pkg: &Value) -> Option<&str> {
    let raw = pkg.get("packageManager").and_then(Value::as_str)?.trim();
    if raw.is_empty() {
        return None;
    }
    let name = raw.split('@').next().unwrap_or(raw).trim();
    if name.is_empty() { None } else { Some(name) }
}

fn detect_node(dir: &Path) -> Result<GeneratedCiConfig, String> {
    let pkg_path = dir.join("package.json");
    let pkg = parse_package_json(&pkg_path)?;
    let pm = package_manager_name(&pkg);

    let is_yarn = dir.join("yarn.lock").is_file() || pm == Some("yarn");
    if is_yarn {
        return Err(
            "yarn is not auto-configured by ci-router init; configure .ci.json manually".to_owned(),
        );
    }

    let is_bun =
        dir.join("bun.lock").is_file() || dir.join("bun.lockb").is_file() || pm == Some("bun");
    if is_bun {
        return Err(
            "bun is not auto-configured by ci-router init; configure .ci.json manually".to_owned(),
        );
    }

    let has_pnpm_lock = dir.join("pnpm-lock.yaml").is_file();
    let is_pnpm = has_pnpm_lock || pm == Some("pnpm");
    let has_npm_lock =
        dir.join("package-lock.json").is_file() || dir.join("npm-shrinkwrap.json").is_file();

    if !is_pnpm && !has_npm_lock {
        return Err(format!(
            "no supported lockfile found in {} (expected pnpm-lock.yaml, package-lock.json, or npm-shrinkwrap.json); commit a lockfile or author .ci.json manually",
            dir.display()
        ));
    }

    let pw_roots = detect_playwright_roots(dir, &pkg);

    let mut check_steps = Vec::new();
    let scripts = pkg.get("scripts").and_then(Value::as_object);
    if let Some(script_map) = scripts {
        if has_non_empty_script(script_map, "check") {
            check_steps.push(format_node_script(is_pnpm, "check"));
        } else {
            let candidates = ["lint", "typecheck", "test", "build", "prove"];
            for name in candidates {
                if let Some(cmd) = script_map.get(name).and_then(Value::as_str) {
                    let trimmed = cmd.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if name == "test" && trimmed.contains("no test specified") {
                        continue;
                    }
                    check_steps.push(format_node_script(is_pnpm, name));
                }
            }
        }
    }

    let mut os = None;
    let mut shell = None;
    let mut steps = Vec::new();
    let install_step = if has_pnpm_lock {
        "pnpm install --frozen-lockfile".to_owned()
    } else if is_pnpm {
        "pnpm install".to_owned()
    } else {
        "npm ci".to_owned()
    };

    if !check_steps.is_empty() {
        steps.push(install_step);
        steps.extend(check_steps);
    } else if let Some((script_os, script_shell, script_steps)) = detect_check_script(dir) {
        os = script_os;
        shell = script_shell;
        steps.push(install_step);
        steps.extend(script_steps);
    } else {
        return Err(format!(
            "no runnable check scripts (check, lint, typecheck, test, build, prove) found in {}; add a script or author .ci.json manually",
            pkg_path.display()
        ));
    }

    let mut tools = vec!["node".to_owned()];
    if is_pnpm {
        tools.push("pnpm".to_owned());
    }

    let (tier, artifacts) = if !pw_roots.is_empty() {
        tools.push("playwright".to_owned());
        (JobTier::Heavy, Some(playwright_artifacts(&pw_roots)))
    } else {
        (JobTier::Light, None)
    };

    Ok(GeneratedCiConfig {
        tier,
        os,
        shell,
        tools,
        paths_ignore: vec!["**/*.md".to_owned()],
        tested_tree_skip: true,
        artifacts,
        steps,
    })
}

fn playwright_artifacts(roots: &[String]) -> ArtifactConfig {
    let mut paths = Vec::with_capacity(roots.len().saturating_mul(2));
    for rel in roots {
        if rel.is_empty() {
            paths.push("playwright-report".to_owned());
            paths.push("test-results".to_owned());
        } else {
            paths.push(format!("{rel}/playwright-report"));
            paths.push(format!("{rel}/test-results"));
        }
    }
    ArtifactConfig {
        when: ArtifactWhen::Failure,
        paths,
    }
}

fn format_node_script(is_pnpm: bool, script: &str) -> String {
    if is_pnpm {
        format!("pnpm {script}")
    } else if script == "test" {
        "npm test".to_owned()
    } else {
        format!("npm run {script}")
    }
}

fn has_non_empty_script(scripts: &serde_json::Map<String, Value>, key: &str) -> bool {
    scripts
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn detect_playwright_roots(dir: &Path, root_pkg: &Value) -> Vec<String> {
    let mut roots = Vec::new();
    if has_playwright_config(dir) || has_playwright_dependency(root_pkg) {
        roots.push(String::new());
    }

    // Check common single-level workspace directories.
    for sub in ["web", "frontend", "client", "e2e"] {
        let path = dir.join(sub);
        if path.is_dir() && dir_has_playwright(&path) {
            roots.push(sub.to_owned());
        }
    }

    // Check common two-level monorepo directories (apps/*, packages/*).
    for container in ["apps", "packages"] {
        let parent = dir.join(container);
        let Ok(entries) = std::fs::read_dir(&parent) else {
            continue;
        };
        let mut child_names: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        child_names.sort();
        for name in child_names {
            let child = parent.join(&name);
            if dir_has_playwright(&child) {
                roots.push(format!("{container}/{name}"));
            }
        }
    }

    roots
}

fn dir_has_playwright(dir: &Path) -> bool {
    if has_playwright_config(dir) {
        return true;
    }
    let pkg_path = dir.join("package.json");
    if pkg_path.is_file()
        && let Ok(pkg) = parse_package_json(&pkg_path)
    {
        return has_playwright_dependency(&pkg);
    }
    false
}

fn has_playwright_config(dir: &Path) -> bool {
    [
        "playwright.config.ts",
        "playwright.config.js",
        "playwright.config.mjs",
        "playwright.config.cjs",
    ]
    .iter()
    .any(|name| dir.join(name).is_file())
}

fn has_playwright_dependency(pkg: &Value) -> bool {
    ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .filter_map(|section| pkg.get(section).and_then(Value::as_object))
        .any(|deps| deps.contains_key("@playwright/test") || deps.contains_key("playwright"))
}

fn detect_python(dir: &Path) -> Result<GeneratedCiConfig, String> {
    if let Some((os, shell, steps)) = detect_check_script(dir) {
        return Ok(GeneratedCiConfig {
            tier: JobTier::Light,
            os,
            shell,
            tools: vec!["python".to_owned()],
            paths_ignore: vec!["**/*.md".to_owned()],
            tested_tree_skip: true,
            artifacts: None,
            steps,
        });
    }

    let pyproject = read_text_strip_bom(&dir.join("pyproject.toml")).ok();
    let mut combined_hints = String::new();
    if let Some(content) = &pyproject {
        combined_hints.push_str(&content.to_ascii_lowercase());
        combined_hints.push('\n');
    }
    for file in [
        "requirements.txt",
        "requirements-dev.txt",
        "dev-requirements.txt",
    ] {
        if let Ok(content) = read_text_strip_bom(&dir.join(file)) {
            combined_hints.push_str(&content.to_ascii_lowercase());
            combined_hints.push('\n');
        }
    }

    let has_ruff = dir.join("ruff.toml").is_file()
        || dir.join(".ruff.toml").is_file()
        || contains_token(&combined_hints, "ruff");
    let has_pytest = dir.join("pytest.ini").is_file()
        || dir.join("conftest.py").is_file()
        || dir.join("tests").is_dir()
        || contains_token(&combined_hints, "pytest");

    if !has_ruff && !has_pytest {
        return Err(format!(
            "detected Python project in {}, but no check/test runner (ruff, pytest, or scripts/check.*) was found; add ruff/pytest or author .ci.json manually",
            dir.display()
        ));
    }

    let install_args =
        build_python_pip_install_args(dir, pyproject.as_deref(), has_ruff, has_pytest);
    let mut steps = vec![format!(
        "python3 -m venv .venv && .venv/bin/python -m pip install {install_args}"
    )];
    if has_ruff {
        steps.push(".venv/bin/ruff check .".to_owned());
    }
    if has_pytest {
        steps.push(".venv/bin/pytest".to_owned());
    }

    Ok(GeneratedCiConfig {
        tier: JobTier::Light,
        os: Some(OsRequirement::Multiple(vec![
            TargetOs::Linux,
            TargetOs::Macos,
        ])),
        shell: None,
        tools: vec!["python".to_owned()],
        paths_ignore: vec!["**/*.md".to_owned()],
        tested_tree_skip: true,
        artifacts: None,
        steps,
    })
}

fn build_python_pip_install_args(
    dir: &Path,
    pyproject: Option<&str>,
    has_ruff: bool,
    has_pytest: bool,
) -> String {
    let mut args = Vec::new();
    let has_req = dir.join("requirements.txt").is_file();
    let has_req_dev = dir.join("requirements-dev.txt").is_file();
    let has_dev_req = dir.join("dev-requirements.txt").is_file();

    if has_req {
        args.push("-r requirements.txt".to_owned());
    }
    if has_req_dev {
        args.push("-r requirements-dev.txt".to_owned());
    } else if has_dev_req {
        args.push("-r dev-requirements.txt".to_owned());
    }

    if let Some(content) = pyproject {
        let lower = content.to_ascii_lowercase();
        if lower.contains("[build-system]") {
            let has_dev_extra =
                lower.contains("[project.optional-dependencies]") && contains_token(&lower, "dev");
            if has_dev_extra {
                args.push("-e \".[dev]\"".to_owned());
            } else {
                args.push("-e .".to_owned());
            }
        }
    }

    // Always install every runner tool explicitly so steps never fail if an extra/requirements file
    // omits them (pip deduplicates repeated requirement specs cleanly).
    if has_ruff {
        args.push("ruff".to_owned());
    }
    if has_pytest {
        args.push("pytest".to_owned());
    }

    args.join(" ")
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() || bytes.len() < needle_bytes.len() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle_bytes.len();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Result<Self, String> {
            let path = std::env::temp_dir()
                .join(format!("ci-router-{prefix}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&path)
                .map_err(|e| format!("failed to create temp dir {}: {e}", path.display()))?;
            Ok(Self { path })
        }

        fn write_file(&self, rel: &str, content: &str) -> Result<(), String> {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create parent {}: {e}", parent.display()))?;
            }
            std::fs::write(&full, content)
                .map_err(|e| format!("failed to write {}: {e}", full.display()))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn detects_rust_with_check_script() -> Result<(), String> {
        let dir = TempDir::new("rust-script")?;
        dir.write_file("Cargo.toml", "[package]\nname = \"demo\"\n")?;
        dir.write_file("scripts/check.sh", "#!/usr/bin/env sh\ncargo test\n")?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.schema.as_deref(), Some(SCHEMA_URL));
        assert_eq!(cfg.tier, JobTier::Heavy);
        assert_eq!(cfg.shell, ShellKind::Bash);
        assert_eq!(cfg.tools, vec!["rust", "cargo"]);
        assert_eq!(cfg.steps, vec!["sh scripts/check.sh"]);
        assert!(cfg.tested_tree_skip);
        assert_eq!(cfg.paths_ignore, vec!["**/*.md"]);
        assert!(init.notes.is_empty());
        Ok(())
    }

    #[test]
    fn detects_rust_without_check_script() -> Result<(), String> {
        let dir = TempDir::new("rust-default")?;
        dir.write_file("Cargo.toml", "[package]\nname = \"demo\"\n")?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Heavy);
        assert_eq!(cfg.tools, vec!["rust", "cargo"]);
        assert_eq!(
            cfg.steps,
            vec![
                "cargo fmt --all -- --check",
                "cargo clippy --workspace --all-targets -- -D warnings",
                "cargo test --workspace",
            ]
        );
        Ok(())
    }

    #[test]
    fn detects_rust_with_ps1_only_check_script() -> Result<(), String> {
        let dir = TempDir::new("rust-ps1")?;
        dir.write_file("Cargo.toml", "[package]\nname = \"demo\"\n")?;
        dir.write_file("scripts/check.ps1", "cargo test\n")?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Heavy);
        assert_eq!(cfg.os.as_list(), vec![TargetOs::Windows]);
        assert_eq!(cfg.shell, ShellKind::Pwsh);
        assert_eq!(cfg.steps, vec!["pwsh -NoProfile -File scripts/check.ps1"]);
        Ok(())
    }

    #[test]
    fn detects_generic_ps1_check_script() -> Result<(), String> {
        let dir = TempDir::new("generic-ps1")?;
        dir.write_file("scripts/check.ps1", "Write-Host ok\n")?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Light);
        assert_eq!(cfg.os.as_list(), vec![TargetOs::Windows]);
        assert_eq!(cfg.shell, ShellKind::Pwsh);
        assert_eq!(cfg.steps, vec!["pwsh -NoProfile -File scripts/check.ps1"]);
        Ok(())
    }

    #[test]
    fn detects_node_pnpm_with_check_script_and_utf8_bom() -> Result<(), String> {
        let dir = TempDir::new("node-pnpm-bom")?;
        dir.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")?;
        dir.write_file(
            "package.json",
            "\u{feff}{\n  \"name\": \"web-app\",\n  \"scripts\": { \"check\": \"pnpm lint && pnpm test\" }\n}",
        )?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Light);
        assert_eq!(cfg.tools, vec!["node", "pnpm"]);
        assert_eq!(
            cfg.steps,
            vec!["pnpm install --frozen-lockfile", "pnpm check"]
        );
        assert!(cfg.artifacts.paths.is_empty());
        Ok(())
    }

    #[test]
    fn detects_node_pnpm_root_and_workspace_playwright_literal_paths() -> Result<(), String> {
        let root_dir = TempDir::new("node-pnpm-root-pw")?;
        root_dir.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")?;
        root_dir.write_file(
            "package.json",
            r#"{
              "name": "root-e2e",
              "scripts": { "check": "playwright test" },
              "devDependencies": { "@playwright/test": "^1.50.0" }
            }"#,
        )?;
        let root_init = generate_ci_init(&root_dir.path, SCHEMA_URL)?;
        let root_cfg = CiConfig::parse_and_validate(&root_init.json).map_err(|e| e.to_string())?;
        assert_eq!(root_cfg.tier, JobTier::Heavy);
        assert_eq!(root_cfg.tools, vec!["node", "pnpm", "playwright"]);
        assert_eq!(root_cfg.artifacts.when, ArtifactWhen::Failure);
        assert_eq!(
            root_cfg.artifacts.paths,
            vec!["playwright-report", "test-results"]
        );

        let dir = TempDir::new("node-pnpm-ws-pw")?;
        dir.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")?;
        dir.write_file(
            "package.json",
            r#"{
              "name": "monorepo",
              "scripts": {
                "lint": "eslint .",
                "typecheck": "tsc --noEmit",
                "test": "vitest run",
                "build": "turbo build"
              }
            }"#,
        )?;
        dir.write_file("apps/web/playwright.config.ts", "export default {};\n")?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Heavy);
        assert_eq!(cfg.tools, vec!["node", "pnpm", "playwright"]);
        assert_eq!(
            cfg.steps,
            vec![
                "pnpm install --frozen-lockfile",
                "pnpm lint",
                "pnpm typecheck",
                "pnpm test",
                "pnpm build",
            ]
        );
        assert_eq!(cfg.artifacts.when, ArtifactWhen::Failure);
        assert_eq!(
            cfg.artifacts.paths,
            vec!["apps/web/playwright-report", "apps/web/test-results"]
        );
        Ok(())
    }

    #[test]
    fn detects_node_npm_with_package_lock() -> Result<(), String> {
        let dir = TempDir::new("node-npm-lock")?;
        dir.write_file("package-lock.json", "{}")?;
        dir.write_file(
            "package.json",
            r#"{
              "name": "npm-app",
              "scripts": {
                "test": "jest",
                "build": "tsc"
              }
            }"#,
        )?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Light);
        assert_eq!(cfg.tools, vec!["node"]);
        assert_eq!(cfg.steps, vec!["npm ci", "npm test", "npm run build"]);
        Ok(())
    }

    #[test]
    fn rejects_yarn_bun_and_missing_node_lockfile() -> Result<(), String> {
        let yarn_dir = TempDir::new("node-yarn")?;
        yarn_dir.write_file("yarn.lock", "")?;
        yarn_dir.write_file("package.json", r#"{ "scripts": { "test": "jest" } }"#)?;
        let yarn_err = generate_ci_init(&yarn_dir.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected yarn error".to_owned())?;
        assert!(yarn_err.contains("yarn"));

        let bun_dir = TempDir::new("node-bun")?;
        bun_dir.write_file("bun.lock", "")?;
        bun_dir.write_file("package.json", r#"{ "scripts": { "test": "bun test" } }"#)?;
        let bun_err = generate_ci_init(&bun_dir.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected bun error".to_owned())?;
        assert!(bun_err.contains("bun"));

        let nolock_dir = TempDir::new("node-nolock")?;
        nolock_dir.write_file("package.json", r#"{ "scripts": { "test": "jest" } }"#)?;
        let nolock_err = generate_ci_init(&nolock_dir.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected lockfile error".to_owned())?;
        assert!(nolock_err.contains("lockfile"));
        Ok(())
    }

    #[test]
    fn rejects_non_object_package_json_and_empty_node_scripts() -> Result<(), String> {
        let arr_dir = TempDir::new("node-array")?;
        arr_dir.write_file("package-lock.json", "{}")?;
        arr_dir.write_file("package.json", "[]")?;
        let arr_err = generate_ci_init(&arr_dir.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected non-object error".to_owned())?;
        assert!(arr_err.contains("JSON object"));

        let empty_dir = TempDir::new("node-empty-scripts")?;
        empty_dir.write_file("package-lock.json", "{}")?;
        empty_dir.write_file(
            "package.json",
            r#"{ "name": "empty", "scripts": { "test": "echo \"Error: no test specified\" && exit 1" } }"#,
        )?;
        let empty_err = generate_ci_init(&empty_dir.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected empty scripts error".to_owned())?;
        assert!(empty_err.contains("no runnable check scripts"));
        Ok(())
    }

    #[test]
    fn combines_dual_stack_rust_and_node_or_warns_when_node_skipped() -> Result<(), String> {
        let combined_dir = TempDir::new("dual-combined")?;
        combined_dir.write_file("Cargo.toml", "[package]\nname = \"app\"\n")?;
        combined_dir.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")?;
        combined_dir.write_file(
            "package.json",
            r#"{ "name": "ui", "scripts": { "check": "vite build" } }"#,
        )?;

        let combined = generate_ci_init(&combined_dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&combined.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Heavy);
        assert_eq!(cfg.tools, vec!["rust", "cargo", "node", "pnpm"]);
        assert!(cfg.steps.iter().any(|s| s == "cargo test --workspace"));
        assert!(
            cfg.steps
                .iter()
                .any(|s| s == "pnpm install --frozen-lockfile")
        );
        assert!(cfg.steps.iter().any(|s| s == "pnpm check"));
        assert!(!combined.notes.is_empty());

        let warn_dir = TempDir::new("dual-warn")?;
        warn_dir.write_file("Cargo.toml", "[package]\nname = \"app\"\n")?;
        warn_dir.write_file("package.json", r#"{ "name": "ui" }"#)?;
        let warned = generate_ci_init(&warn_dir.path, SCHEMA_URL)?;
        let cfg2 = CiConfig::parse_and_validate(&warned.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg2.tools, vec!["rust", "cargo"]);
        assert!(warned.notes.iter().any(|n| n.contains("warning:")));
        Ok(())
    }

    #[test]
    fn detects_python_with_venv_install_and_rejects_unconfigured_python() -> Result<(), String> {
        let dir = TempDir::new("python-ruff-pytest")?;
        dir.write_file(
            "pyproject.toml",
            "\u{feff}[build-system]\nrequires = [\"hatchling\"]\n[project]\nname = \"pydemo\"\n[project.optional-dependencies]\ndev = [\"ruff\", \"pytest\"]\n[tool.ruff]\nline-length = 100\n",
        )?;

        let init = generate_ci_init(&dir.path, SCHEMA_URL)?;
        let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.tier, JobTier::Light);
        assert_eq!(cfg.os.as_list(), vec![TargetOs::Linux, TargetOs::Macos]);
        assert_eq!(cfg.tools, vec!["python"]);
        assert_eq!(
            cfg.steps,
            vec![
                "python3 -m venv .venv && .venv/bin/python -m pip install -e \".[dev]\" ruff pytest",
                ".venv/bin/ruff check .",
                ".venv/bin/pytest",
            ]
        );

        let flat_dir = TempDir::new("python-flat-repo")?;
        flat_dir.write_file(
            "pyproject.toml",
            "[project]\nname = \"flat\"\n[tool.ruff]\nline-length = 100\n",
        )?;
        flat_dir.write_file("requirements.txt", "requests\n")?;
        let flat_init = generate_ci_init(&flat_dir.path, SCHEMA_URL)?;
        let flat_cfg = CiConfig::parse_and_validate(&flat_init.json).map_err(|e| e.to_string())?;
        assert_eq!(
            flat_cfg.steps,
            vec![
                "python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt ruff",
                ".venv/bin/ruff check .",
            ]
        );

        let bare_py = TempDir::new("python-no-runner")?;
        bare_py.write_file("pyproject.toml", "[project]\nname = \"bare\"\n")?;
        let err = generate_ci_init(&bare_py.path, SCHEMA_URL)
            .err()
            .ok_or_else(|| "expected python runner error".to_owned())?;
        assert!(err.contains("no check/test runner"));
        Ok(())
    }

    #[test]
    fn write_refuses_overwrite_without_force_and_overwrites_with_force() -> Result<(), String> {
        let dir = TempDir::new("write-force")?;
        dir.write_file("Cargo.toml", "[package]\nname = \"demo\"\n")?;
        dir.write_file(".ci.json", r#"{ "steps": ["echo old"] }"#)?;

        let err = run_init(&dir.path, SCHEMA_URL, true, false);
        assert!(err.is_err());
        let before = std::fs::read_to_string(dir.path.join(".ci.json"))
            .map_err(|e| format!("read failed: {e}"))?;
        assert!(before.contains("echo old"));

        run_init(&dir.path, SCHEMA_URL, true, true)?;
        let after = std::fs::read_to_string(dir.path.join(".ci.json"))
            .map_err(|e| format!("read failed: {e}"))?;
        let parsed = CiConfig::parse_and_validate(&after).map_err(|e| e.to_string())?;
        assert_eq!(parsed.tools, vec!["rust", "cargo"]);
        assert!(after.ends_with('\n'));
        Ok(())
    }

    #[test]
    fn schema_url_defaults_to_the_public_copy_and_can_be_overridden() -> Result<(), String> {
        let dir = TempDir::new("schema-url")?;
        dir.write_file("Cargo.toml", "[package]\nname = \"demo\"\n")?;
        let own_broker = "https://ci.example.com/schema/ci.v1.json";

        for (flags, expected) in [
            (&[][..], SCHEMA_URL),
            (&["--schema-url", own_broker][..], own_broker),
        ] {
            let args = [&["ci-router", "init"][..], flags].concat();
            let cli = crate::Cli::try_parse_from(args).map_err(|e| e.to_string())?;
            let crate::Command::Init { schema_url, .. } = cli.command else {
                return Err("expected the init command".to_owned());
            };
            let init = generate_ci_init(&dir.path, &schema_url)?;
            let cfg = CiConfig::parse_and_validate(&init.json).map_err(|e| e.to_string())?;
            assert_eq!(cfg.schema.as_deref(), Some(expected));
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_unknown_directory() -> Result<(), String> {
        let dir = TempDir::new("unknown")?;
        let res = generate_ci_init(&dir.path, SCHEMA_URL);
        assert!(res.is_err());
        Ok(())
    }
}
