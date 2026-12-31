# CI Router

One Rust binary runs the broker, outbound workers and operator CLI. The broker routes private repository checks to Linux, macOS or Windows workers. Repositories can opt into GitHub-hosted overflow.

## Run

Use Rust 1.89 or later. Keep development on loopback with disposable databases, workspaces, caches and credentials.

- Start the broker with `cargo run -p ci-router -- broker --config broker.json`. The default bind address is `127.0.0.1:43874`.
- Start a worker with `cargo run -p ci-router -- worker --config worker.json`.
- Inspect the local broker with `cargo run -p ci-router -- status --broker http://127.0.0.1:43874`.

## Check

Run `pwsh -NoProfile -File scripts/check.ps1` or `sh scripts/check.sh` for formatting, comment hygiene, Clippy, workspace tests and schema drift. Enable the pre-commit hook with `git config core.hooksPath .githooks`.

Use `cargo test -p ci-router-broker` for a single crate. Regenerate the [schema](docs/schema/ci.v1.json) with `cargo run -q -p ci-router -- schema --write` when the manifest changes. Route runtime logging and error reporting through `ci_router_protocol::obs`.

## Prove

On Windows with Git Bash, run `pwsh -NoProfile -File scripts/prove.ps1`. The script starts a broker and worker on loopback and exercises authentication, isolated checkout, live logs, artifacts, secret masking, the dashboard, schema and worker controls against a disposable repository.

For dashboard UI changes (`crates/broker/ui/index.html`), also run `node scripts/verify-ui.mjs` to verify headless Chromium rendering and interactions against a mock broker (long machine names, checkout-phase null steps, long failure summaries, SSE transitions, pagination, forced colors, and `320`–`1280px` viewports).

## Ship

- Submit a branch and pull request to `faqihxdev/ci-router`. GitHub Actions runs [check-linux and check-windows](.github/workflows/check.yml) on pull requests to `main` and pushes to `main`.
- For an authorized deployment, run `pwsh -NoProfile -File scripts/deploy.ps1`. It reads the gitignored `deploy.local.json`. See [deployment and rollback](docs/deployment.md).
- Watch `/health` and service logs. PostHog and webhook alerting are optional.

## Exceptions

None.

See the [design](docs/design.md), [stack decision](docs/decisions/0001-stack.md) and [security policy](SECURITY.md).
