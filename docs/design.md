# How CI Router runs a check

The GitHub App sends a signed webhook to the broker. The broker ignores public repositories and fork pull requests. For a private repository it reads `.ci.json` at the requested commit, creates a GitHub Check Run and queues the work. A worker connects outbound to `wss://ci.example.com/ws/worker`. Each worker has its own bearer token. The broker stores its SHA-256 digest.

```mermaid
flowchart TD
  GH[GitHub App] -->|signed webhook| BR[Broker and SQLite]
  BR -->|Check Run| GH
  BR -->|private repository| Q[Queue]
  Q -->|light| L[vps-1 Linux]
  Q -->|light or heavy| M[mac-1 macOS]
  Q -->|light or heavy| W[win-1 Windows]
  Q -.->|opt-in checks only| A[GitHub Actions]
  L & M & W -->|logs and artifacts| BR
  BR -->|authenticated events| UI[Dashboard]
```

## Routing

The example broker prioritizes `vps-1`, `mac-1`, then `win-1` for light jobs. Heavy jobs try `mac-1` followed by `win-1`. Workers must match the OS, tier, tools, available slots and local guards.

| Example | Slots | Heavy limit | Local constraints |
| --- | ---: | ---: | --- |
| Linux VPS | 2 | 0 | 5 GiB free disk, 768 MiB available RAM, systemd CPU and memory limits |
| macOS | 3 | 2 | 30% battery when unplugged, normal thermal state, green memory pressure |
| Windows | 4 | 2 | Fullscreen detection, process blocklist, 3072 MiB available RAM |

Guard changes and draining stop new assignments. Active jobs finish unless explicitly cancelled or timed out. If no worker qualifies, the check waits. GitHub-hosted overflow requires an opted-in repository, a dispatchable workflow and sufficient verified quota for automatic dispatch.

## Workspace

- `crates/protocol` defines the configuration, routing types, schema and wire messages.
- `crates/broker` handles webhooks, GitHub API calls, scheduling, SQLite, encrypted secrets, retention and the dashboard.
- `crates/worker` handles checkout, job execution, resource guards and process cleanup.
- `crates/cli` builds the executable with broker, worker and operator commands.

## Per-repository contract (`.ci.json`)

Repositories opt in by adding `.ci.json` at the repository root. A minimal file needs only `steps`.

```json
{
  "steps": [
    "pnpm install --frozen-lockfile",
    "pnpm check"
  ]
}
```

The [schema](schema/ci.v1.json) defines these fields.

- `tier`: `"light"` (default) or `"heavy"`.
- `os`: `"any"` (default), `"linux"`, `"macos"`, `"windows"`, or an array of allowed OS values.
- `shell`: `"bash"` (default, POSIX `bash -euo pipefail`, Git Bash on Windows) or `"pwsh"`.
- `tools`: Required worker capabilities (e.g. `["node:24", "pnpm", "playwright"]`, `["rust"]`).
- `pathsIgnore`: Glob patterns skipped when all changed files match (e.g. `["**/*.md"]`).
- `testedTreeSkip`: Boolean (default `false`). When `true`, a `push` to the default branch whose Git tree SHA and effective plan hash already passed on a non-draft same-repo PR posts an immediate green Check Run linking that PR run. Repositories whose scripts branch on `CI_ROUTER_EVENT`, `CI_ROUTER_BASE_SHA`, `CI_ROUTER_PR_NUMBER`, or `CI_ROUTER_REF` must either define distinct `events.pull_request.steps` / `events.push.steps` or keep `testedTreeSkip: false` (steps referencing those variables directly never record or reuse tested-tree entries).
- `timeoutMinutes`: Integer `1..=120` (default `15`).
- `concurrency`: `"cancel-in-progress"` on pull requests. `"queue-latest"` on default branch pushes (serializes in-progress runs and coalesces queued bursts to the newest head).
- `fallback`: `{ "mode": "queue" }` (default) or `{ "mode": "github", "afterMinutes": 5, "workflow": "ci-fallback.yml" }`.
- `events`: Optional per-event overrides for `pull_request` (`skipDraft`, `steps`), `push` (`branches`, `steps`), and `schedule` (`cron`, `branch`, `steps`). Omitting `push.branches` or `schedule.branch` uses the repository's default branch.
- `artifacts`: `{ "when": "failure" | "always" | "never", "paths": [...] }` for zip upload on completion.
- `deploy`: Optional deploy phase with broker-stored secrets, described below.

The broker exposes the generated JSON Schema at `GET /schema/ci.v1.json`.

## Check and deploy split

```json
{
  "steps": ["pnpm install --frozen-lockfile", "pnpm check"],
  "deploy": {
    "steps": ["pnpm install --frozen-lockfile", "pnpm wrangler deploy"],
    "env": { "CLOUDFLARE_ACCOUNT_ID": "<account-id>" },
    "secrets": ["CLOUDFLARE_API_TOKEN"]
  }
}
```

| | `check` | `deploy` |
| --- | --- | --- |
| Triggers | Pull request, push, schedule, manual | Push to an allowed branch or tag, or an admin `ci-router trigger --deploy` |
| Secrets | Never | Only the names in `deploy.secrets` |
| Concurrency | Per pull request or branch | One at a time per repository (`deploy:<owner/repo>`). A newer deploy replaces queued work and leaves the running deploy alone. |
| GitHub overflow | Opt-in | Never |

### Deploy options

- `enabled` (default `true`) and `steps` (required while enabled).
- `branches` (defaults to the repository's default branch): exact branch names, plus tag prefixes ending in `*` such as `"v*"`. A pattern matches tags only, never branches. An empty list allows only admin-triggered deploys.
- `afterCheck` (default `true`): deploy only after the check for the same commit succeeds, including a `testedTreeSkip` success. On an allowed tag the check steps run first as the gate. With `false` the deploy starts at push time.
- `env`: non-secret variables. The top-level `env` is not inherited.
- `secrets`: up to 32 names. A name cannot also appear in `deploy.env`.
- `tier`, `os`, `shell`, `tools`, `timeoutMinutes`, and `artifacts` work as for checks, with the same defaults.

### Authorization and retries

- **A commit cannot authorize its own ref.** A deploy from any ref other than the default branch must also be allowed by the default branch's `.ci.json`. A GitHub re-request checks the default branch's current `.ci.json` for every ref, so removing a branch or disabling `deploy` there also stops repeats of old deploys.
- **The exact commit's config is used.** The `deploy` block is stored with the check run at push time, so a later change cannot alter a pending deploy.
- **No accidental rollback.** Re-running an old check does not deploy when a newer commit on that ref already has a deploy run. Re-running a deploy run itself is an explicit admin action and always runs.
- **Missing secrets fail closed.** The run fails before dispatch, names the missing secrets, and reports through the Check Run and any configured notification webhook.

### Secret storage and handling

- **At rest:** XChaCha20-Poly1305 with a random nonce per write and `scope\0name` as associated data, so a ciphertext cannot be moved to another repository or name. The 32-byte master key is a separate file (`secretsKeyPath` or `CI_ROUTER_SECRETS_KEY_PATH`), which the broker refuses if group or others can access it. Without a key file the broker runs normally and only deploys that need secrets fail.
- **Scopes:** `owner/repo`, or `*` for every repository. A repository secret overrides a `*` secret of the same name.
- **API:** `GET`, `PUT`, and `DELETE /api/secrets` need admin authentication and never return a value. The CLI reads values from a file or stdin, never from an argument.
- **On the worker:** Secrets are added to the environment of deploy step subprocesses only. Git commands never see them and the worker never writes them to disk. The worker checks the run type and secret names again before using them.
- **Masking:** The worker replaces secret values with `***` in logs, step commands, summaries, and errors before anything leaves the machine, and overwrites them in uploaded artifacts, including file and directory names (`___`). It covers the raw value, each line of a multi-line value, JSON, percent, and base64 encodings, and values split by terminal color codes.

### Limits

- Values shorter than 4 bytes are not masked, nor are transformed values such as a hash, a compressed file, or a reversed string.
- Deploys use exclusive deploy slots and dedicated per-repo `deploy/` cache partitions isolated from `check/` caches, while still sharing the worker's OS user account (separate per-job OS accounts and Linux transient cgroup scopes are tracked follow-ups). Only give repository write access to people trusted with its deploy secrets.
- A tag deploy and a branch deploy of the same repository share one queue, so a newer one can replace a queued older one.
- If the broker stops between a check finishing and its deploy being queued, that deploy is lost. Start it with `ci-router trigger --deploy`.

## Job isolation

The broker verifies the HMAC-SHA256 signature on GitHub webhooks. For checkout, it issues a short-lived installation token with read access to one repository. The worker scopes the Git authorization header to the clone origin in the fetch process. Job steps receive a separate environment with per-job home and configuration directories.

Workers create private workspaces and partition writable caches by repository and run type. Check jobs share the Playwright browser cache. Deploys run alone on a worker. Steps run in Unix process groups or Windows Job Objects for cancellation and timeout cleanup. The worker account remains a shared trust boundary.

## Dashboard and operations

The broker serves the dashboard and streams changes over `/api/events`. Workers report state changes continuously and send detailed vitals while a client watches. Machine cards stay compact and align per row with slot pips and click-to-filter. Running and queued jobs appear in a dedicated `Active` section above `Runs` (hiding when idle and staying visible across history filters), where queued runs explain concurrency holds or capable-machine blocks cleanly without repeating unrelated machine skips. `Runs` is a one-line history table whose `Steps` column uses compact rounded-square step pips (or a proportional strip above 8 steps) with an on-demand popover for step commands and full error or cancellation summaries. A Check Run links to `/runs/<id>` for live logs, step timings, full routing traces, artifacts and controls.

The dashboard drains a busy worker before taking it out of rotation. It offers a bulk stop action when multiple jobs run on a worker. At phone widths, runs stack into compact cards and run details use separate log, step and detail views.

See [deployment](deployment.md) for the proxy, authentication, retention and rollback procedures.
