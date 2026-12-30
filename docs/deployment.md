# Deploy ci-router

The supplied rollout installs a Linux broker and light worker behind Nginx. It can also update a macOS worker over SSH and a Windows worker on the machine running PowerShell. Use one deployment at a time. Linux builds share a staging directory.

For guided setup, see the [agent skill](../skills/ci-router-setup/SKILL.md). Use only trusted private repositories. A job runs with the worker account's file access.

## Prepare Linux

Install Git, Bash, a Rust toolchain, a C compiler, CMake, curl, OpenSSL and Nginx with support for `http2 on` and the `sites-enabled` directory. Install the tools your jobs require. The script uses a privileged SSH account for Linux installation. Review the commit before building it with those privileges.

Create separate system users and groups named `ci-router` and `ci-router-worker`. Keep binaries and service definitions root-owned. Prepare the following paths before starting the services.

| Path | Owner and purpose |
| --- | --- |
| `/opt/ci-router/config/broker.json`, `/opt/ci-router/config/github-app.pem` | Broker account, mode `0600` |
| `/opt/ci-router/data` | Broker account, writable SQLite and artifact storage |
| `/etc/ci-router/secrets.key` | Broker account, mode `0400`, optional deploy encryption key |
| `/opt/ci-router-worker/worker.json` | Worker account, no token in this file |
| `/etc/ci-router-worker/token.env` | Root, mode `0600`, contains `CI_ROUTER_WORKER_TOKEN` |
| `/opt/ci-router-worker/work`, `/opt/ci-router-worker/cache` | Worker account, writable |
| `/opt/ci-router-worker/toolchain` | Optional read-only tools. The service adds `node24/bin` to PATH. |

Copy the [broker](../deploy/broker-linux/broker.example.json) and [Linux worker](../deploy/broker-linux/worker.example.json) examples to their installed locations. Set the public HTTPS URL, GitHub App ID, private key path, webhook secret and `github.allowedInstallationIds` (pinning the installation ID ensures only your own GitHub App installation can enqueue runs). Generate a unique token for each worker and one for the admin CLI using the [credential procedure](../skills/ci-router-setup/SKILL.md#generate-credentials). Store only hashes in `workerTokens` and `adminTokenSha256`. Keep `requireAdminAuth` enabled.

Match worker IDs across the broker, workers and rollout config. Delete unused workers from both priority lists and the token map. Remove unused `cloudflareAccess`, `githubBilling`, `notifyHub` and `posthog` sections. For billing, load `CI_ROUTER_GITHUB_BILLING_TOKEN` from root-only `/etc/ci-router/billing.env`.

## TLS and authentication

Bind the broker to `127.0.0.1:43874`. Point the public domain at the TLS proxy and install a trusted certificate and key. The [Nginx template](../deploy/broker-linux/nginx-ci-router.conf) supports WebSocket upgrades, unbuffered server-sent events and rate-limited worker uploads. The activation script can generate a self-signed origin certificate if both default files are absent. Clients and upstream proxies must trust the origin certificate before use. Supply existing files for custom paths.

Protect the dashboard, `/runs/*` and `/api/*` with Cloudflare Access or an admin bearer token. For Access, configure the team domain and application audience. The broker verifies the JWT. Retain a separate admin token for scripted rollouts over SSH. Never forward a shared admin token on behalf of anonymous visitors.

Allow these routes through the interactive login layer.

| Route | Broker policy |
| --- | --- |
| `/webhooks/github` | GitHub HMAC signature |
| `/ws/worker`, `/worker/*` | Worker bearer token and applicable run ownership checks |
| `/health`, `/schema/*` | Public |

Caddy and Cloudflare Tunnel can proxy the same routes. Install the units and binary manually with those proxies. The Linux rollout always installs and reloads Nginx.

## Optional workers

- **macOS**. Use a dedicated logged-in account with SSH access, Rust and Git. Install [worker.json](../deploy/worker-macos/worker.example.json) under `/Users/Shared/ci-router` by default. Restrict the directory to the worker account and set the file to `0600`. The script renders the LaunchAgent with the SSH user's home, checks it with `plutil` and loads it in that user's GUI session.
- **Windows**. Run PowerShell 7 on the worker with Git, Rust and the MSVC build tools installed. Save [worker.json](../deploy/worker-windows/worker.example.json) under `C:\ci-router` by default. Restrict the directory ACL to the worker account and administrators. The rollout creates an interactive logon task or updates its action. It runs the worker through `conhost.exe --headless`.

Set each worker's `token`, `brokerWsUrl`, work and cache roots, and Windows log path. Use `wss://ci.example.com/ws/worker` with your domain. Adjust slot limits and guards for each machine.

## Configure and roll out

Start from a clean checkout. Remote builds use `git archive HEAD` and the Windows build uses the current checkout. Copy [deploy.example.json](../deploy.example.json) to the ignored `deploy.local.json`. Keep credentials outside the checkout.

- Set `brokerUrl` and `linux.sshHost`. Worker-only updates still use the Linux broker for control. Verify SSH host keys and batch login before deploying.
- Set `adminTokenFile` to a protected path. Relative paths resolve beside the config. The `CI_ROUTER_ADMIN_TOKEN` environment variable takes precedence. The script pipes the token over SSH to the loopback CLI.
- Optional Linux fields include `domain` (defaults to the broker hostname), `nginxSite`, `tlsCert`, `tlsKey`, `rustupHome` and `cargoHome`. Use absolute Linux paths without whitespace.
- Omit `mac` or `windows` for machines you do not use. Set `mac.sshHost` to enable macOS. Override `workerId`, `installDir`, `mac.label` or `windows.taskName` as needed. Keep the installed worker paths in sync.

After preparing the configs and confirming there are no jobs, bootstrap the Linux host once.

```powershell
pwsh -NoProfile -File scripts/deploy.ps1 -Targets linux -SkipDrain
```

Use `-SkipDrain` for each new worker's first install only when it has no active jobs. For subsequent deployments, run the full rollout or select a configured target by platform or worker ID.

```powershell
pwsh -NoProfile -File scripts/deploy.ps1
pwsh -NoProfile -File scripts/deploy.ps1 -ConfigPath deploy.local.json -Targets mac-1
```

The script drains selected workers and waits up to 60 seconds for active runs. It builds in parallel, then activates Linux, macOS and Windows in order. A build failure triggers a resume attempt. After activation starts, a failure can leave workers drained. Check the release and service logs before resuming them manually. `-Force` can bypass drain failures and interrupt jobs.

The script checks `/health`, verifies the Linux release version and waits for every resumed worker to reconnect in a ready or guarded state. At least one worker must be ready. Check the origin separately from the public proxy. The last command must print `401` when run on the broker host.

```sh
curl -fsS https://ci.example.com/health
curl -fsS http://127.0.0.1:43874/health
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:43874/api/snapshot
```

## Operations and rollback

Watch `journalctl -u ci-router-broker -u ci-router-worker`, the macOS install directory's `logs/` and the configured Windows log file. Monitor `/health` externally. PostHog and notification webhooks are optional.

The examples retain logs for 14 days and artifacts for 7 days up to 2 GiB. Linux activation requires 5 GiB free on `/`, keeps the live release plus two older releases and clears the build cache above 2.5 GiB. Monitor worker caches separately.

Back up the master key separately from the database. Losing it makes stored secrets unreadable. With authenticated CLI access, use `ci-router secret set DEPLOY_TOKEN --scope owner/repo --value-file /secure/token` and verify the name with `ci-router secret list`.

To roll Linux back, drain the worker, repoint `/opt/ci-router/current` to a known-good directory in `/opt/ci-router/releases/` and restart both units. Restore matching unit and proxy files separately if they changed. Check health and authentication before resuming. For desktop workers, check out the prior commit and deploy just that worker.
