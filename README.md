# <img src="docs/assets/logo.svg" width="24" height="24" alt="" /> CI Router

Single-binary Rust CI broker, outbound worker daemon, live dashboard, and CLI that routes private repository checks and post-check deploys across your own Linux, macOS, and Windows machines with opt-in GitHub Hosted overflow.

Private repositories run with zero GitHub Actions minutes; the broker ignores public repositories and fork pull requests so they stay on GitHub Actions.  
[Demo](#demo) · [Architecture](#architecture) · [Highlights](#engineering-highlights) · [Quick start](#quick-start) · [Set up with an agent](#set-up-with-an-agent) · [Checks](.github/workflows/check.yml)

<a id="demo"></a>

<img alt="CI Router dashboard demo: vps-1, mac-1 and win-1 cards with CPU, memory and job slots, an Active section with a live acme/api run, and a Runs table with one square per step; pointing at the squares of a failed acme/desktop run lists its steps and shows that pnpm test ended with exit 1; mac-1 reaches 92% CPU over its 85% limit and its slots close; a heavy acme/desktop run starts on win-1 instead, while a heavy acme/web run waits in the queue with the reason and a GitHub overflow countdown; the acme/desktop log opens with its steps and why each machine was chosen or skipped, streams while a search for updater highlights matches, and ends with the run passed and an installer artifact" src="docs/images/demo.webp" />

## Architecture

A private GitHub App sends HMAC-verified webhooks to the Rust broker on `127.0.0.1:43874`, which stores runs and logs in SQLite and serves the embedded UI behind Cloudflare Access or bearer-token auth. Workers connect outbound over WebSocket with SHA-256 hashed tokens, execute secret-free checks inside isolated `0700` workspaces, and receive broker-encrypted secrets only for authorized post-check deploys.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-light.svg" />
  <img alt="CI Router architecture: private GitHub App webhooks enter the Rust broker on 127.0.0.1:43874 with SQLite, which dispatches jobs over outbound WebSockets through worker isolation boundaries to Linux, macOS, and Windows workers, releases XChaCha20-Poly1305 secrets only to authorized deploys, gates opt-in GitHub Actions overflow by quota reserve, serves the authenticated dashboard and CLI, and sends optional webhook alerts and PostHog errors" src="docs/images/architecture-light.svg" />
</picture>

## Engineering highlights

| Area | Implementation |
| --- | --- |
| **Secret-free check isolation** | `crates/worker/src/isolation.rs` builds an allowlisted environment stripping `GH_*`, `GITHUB_*`, `CLOUDFLARE_*`, `AWS_*`, and AI keys, passes a short-lived clone token only on `git fetch`, resets `GIT_CONFIG_GLOBAL`, partitions caches per repo and trust tier (`check` vs `deploy`), and kills process trees on timeout or cancel. |
| **Encrypted deploy secrets** | `crates/broker/src/secrets.rs` seals deploy secrets with XChaCha20-Poly1305 bound to repository and key name. Only authorized pushes or admin triggers receive them on an exclusive worker slot, and `crates/worker/src/masking.rs` scrubs values from logs (including across 64 KiB line truncations) and ZIP artifact names and bodies. |
| **Deterministic routing and skip** | `crates/protocol/src/routing.rs` evaluates tier (`light` across Linux, macOS, Windows; `heavy` across macOS and Windows), OS, exact major tool versions, slots, and machine guards (battery, thermal, memory pressure, fullscreen), recording per-machine reasons on each run. `crates/broker/src/state.rs` cancels superseded PR runs, coalesces `main` bursts, and skips redundant `main` checks via `testedTreeSkip` unless steps branch on event-dependent `CI_ROUTER_*` variables. |
| **Fail-closed overflow budget** | `crates/broker/src/github.rs` polls GitHub Actions billing usage (with OS minute multipliers and public-repo exclusions) and pauses automatic overflow whenever remaining free minutes fall below the configured reserve, billing data goes stale, or the token is missing. |
| **Checks, schema, and live proof** | `scripts/check.sh` and `scripts/check.ps1` enforce `rustfmt`, zero `TODO` or `FIXME`, Clippy `-D warnings` (denying `unsafe_code`, `print_stdout`, `unwrap_used`, and `expect_used`), all workspace tests, and JSON Schema parity with [docs/schema/ci.v1.json](docs/schema/ci.v1.json). `scripts/prove.ps1` boots a real broker and worker on an ephemeral port to verify WebSocket auth, secret isolation, deploy masking, and pause/resume. |

## Quick start

Needs **Rust 1.89+** (`cargo`).

```sh
cargo build --release --locked -p ci-router
sh scripts/check.sh
pwsh -NoProfile -File scripts/prove.ps1
```

Copy `deploy.example.json` to `deploy.local.json` (gitignored) and see [docs/deployment.md](docs/deployment.md) for Linux systemd units, Nginx and Cloudflare Access config, macOS LaunchAgent, Windows Scheduled Task setup, and rolling deploys via `scripts/deploy.ps1`. Design and security records live in [docs/design.md](docs/design.md).

## Set up with an agent

This repository includes an agent setup guide at [docs/agent-setup.md](docs/agent-setup.md). Paste this prompt into Claude Code, Codex, Cursor, OpenCode, or Antigravity from a clone of this repo:

```text
Read docs/agent-setup.md, docs/deployment.md, and SECURITY.md in this repo.
Ask me which machines, domain, TLS proxy, and auth mode I want to use, then walk me step by step through creating my GitHub App, generating tokens and keys, configuring broker/worker services and deploy.local.json, verifying /health and origin 401 auth, and onboarding my first private repo with ci-router init.
Confirm before running sudo, firewall, DNS, or service changes, and never print or commit raw tokens, keys, or secrets.
```

<details>
<summary><strong>Minimal and full .ci.json reference</strong>: per-repository opt-in manifest</summary>

Minimal repository config:

```json
{
  "$schema": "https://raw.githubusercontent.com/faqihxdev/ci-router/main/docs/schema/ci.v1.json",
  "steps": ["pnpm install --frozen-lockfile", "pnpm check"]
}
```

Full options are validated against [docs/schema/ci.v1.json](docs/schema/ci.v1.json) and served live at `GET /schema/ci.v1.json` on your broker (`tier`, `os`, `shell`, `tools`, `env`, `pathsIgnore`, `testedTreeSkip`, `timeoutMinutes`, `fallback`, `events.pull_request`, `events.push`, `events.schedule`, `artifacts`, and `deploy`).

</details>

<details>
<summary><strong>CLI commands</strong>: broker, worker, logs, secrets, and fleet control</summary>

| Command | Purpose |
| --- | --- |
| `ci-router broker --config <broker.json>` | Start the control-plane broker, webhook receiver, WebSocket hub, and live UI |
| `ci-router worker --config <worker.json>` | Start an outbound worker daemon on Linux, macOS, or Windows |
| `ci-router init [--write] [--force] [--schema-url <url>]` | Detect repository stack and generate a validated `.ci.json` |
| `ci-router validate [.ci.json]` | Validate a repository CI manifest locally |
| `ci-router status [--broker <url>] [--json]` | Show connected workers, guard states, slots, and queue depth |
| `ci-router logs [<run-id>\|--latest] [--repo <o/r>] [--step N] [--tail N]` | Stream or inspect step logs for a run from the terminal |
| `ci-router pause\|drain\|resume <worker>` | Control job intake on a machine without killing active runs |
| `ci-router force-cancel <worker>` | Cancel all active runs on a machine immediately |
| `ci-router trigger --repo ... --clone-url ... --sha ...` | Trigger a manual run via the broker API (`--deploy` runs the `deploy` block) |
| `ci-router secret set <NAME> --scope <owner/repo\|*> [--value-file <path>]` | Store an encrypted deploy secret from a file or stdin |
| `ci-router secret list\|rm\|gen-key` | List secret names, delete a secret, or generate the broker master key |
| `ci-router hash-token [raw]` | Generate a random worker token and its SHA-256 config digest |
| `ci-router schema [--write]` | Print or regenerate `docs/schema/ci.v1.json` |

</details>

## Security

Report security issues privately through GitHub Private Vulnerability Reporting. See [SECURITY.md](SECURITY.md) for boundaries and operator guidance.

## License

MIT. See [LICENSE](LICENSE).
