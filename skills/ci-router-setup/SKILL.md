---
name: ci-router-setup
description: Set up a self-hosted ci-router broker and workers, connect a GitHub App, verify authentication, and onboard the first trusted private repository.
---

# Set up ci-router

Work from the ci-router checkout. Read [deployment](../../docs/deployment.md) and [security](../../SECURITY.md) before preparing files. Keep the first job free of deploy steps.

## Establish the deployment plan

Ask for any missing details together.

- Which Linux host will run the broker? Which Linux, macOS and Windows hosts can run jobs? Confirm the SSH accounts, available resources, tools and first private repository.
- Which domain and TLS proxy will serve the broker? Identify Nginx, Caddy or Cloudflare Tunnel, the certificate source and the DNS owner.
- Will the dashboard use Cloudflare Access or admin bearer authentication? Is GitHub-hosted overflow required?

Show the user the exact target, commands and effects. **Always obtain confirmation before sudo, firewall, DNS or service changes**, including a rollout that changes services over SSH. Obtain approval for GitHub App creation, installation and repository writes. Stop at any unapproved change. Never print tokens, keys, webhook secrets or populated configs in chat, logs or command arguments. Never commit them.

Build the CLI with `cargo build --release --locked -p ci-router` and use the binary under `target/release`. Commands below assume it is on PATH. On Windows, optionally run `pwsh -NoProfile -File scripts/prove.ps1` for a disposable loopback test.

## Register a GitHub App

In GitHub developer settings create an App for the intended account. Set its homepage to the broker URL and its webhook to `https://ci.example.com/webhooks/github` using the chosen domain. Enable TLS verification. Have the operator set a random webhook secret through a secure input and provide the same secret to the broker through a protected file or secret manager.

Grant repository permissions for **Checks** (read and write), **Contents** (read), **Metadata** (read) and **Pull requests** (read, required for the [pull_request event](https://docs.github.com/en/webhooks/webhook-events-and-payloads#pull_request)). Grant **Actions** (read and write) only for hosted overflow. Subscribe to `push`, `pull_request`, `check_run` and `check_suite`.

Record the numeric App ID, generate a private key and transfer the PEM directly to the broker account. Install the App only on selected trusted private repositories. The broker ignores public repositories and fork pull requests. Restrict repository write access to people trusted to run code on the worker.

## Generate credentials

Use a private directory outside the checkout. Disable tracing. On Unix, run this in a fresh shell with a restrictive umask. Repeat the token command with a different filename for each worker. Generate the encryption key once, only for a new store.

```sh
set -eu
set -C
umask 077
ci-router hash-token > admin.pair
ci-router hash-token > vps-1.pair
awk '$1 == "token:" {print $2}' admin.pair > admin.token
awk '$1 == "token:" {print "CI_ROUTER_WORKER_TOKEN=" $2}' vps-1.pair > token.env
ci-router secret gen-key > secrets.key
chmod 0400 secrets.key
```

Read each `sha256:` field into the broker config programmatically. Map the admin digest to `adminTokenSha256` and each worker digest to `workerTokens[id]`. Transfer the raw `token:` value only to the corresponding worker or admin client. Use mode `0600` or a private Windows ACL. Remove temporary pair files after verifying the transfer. Back up `secrets.key` separately from the database. Never overwrite an existing key. Supply deploy secret values through stdin or `--value-file`.

## Prepare files and start services

1. Generate `broker.json` from `deploy/broker-linux/broker.example.json`. Keep `bindAddr` on loopback and `requireAdminAuth` true. Fill in `publicUrl`, App ID, PEM path, webhook secret and token digests. Configure Access team domain and audience or remove `cloudflareAccess` for bearer-only access. Keep an admin token for the rollout CLI. Remove unused optional integrations and worker IDs.
2. Create a `worker.json` per host from the corresponding `deploy/broker-linux`, `deploy/worker-macos` or `deploy/worker-windows` example. Match IDs, tools, directories, guards and tiers to the fleet. Set `brokerWsUrl` to `wss://ci.example.com/ws/worker` with the chosen domain. Use the Linux service's root-only `token.env` or supply the desktop token inside a protected worker config.
3. Copy `deploy.example.json` to `deploy.local.json`. Configure the broker URL, SSH hosts, admin token file path, worker IDs and install directories. Omit unused desktop sections. Check `git check-ignore deploy.local.json`. Keep all real credentials outside the checkout.
4. After confirmation, create the accounts and install the files with the owners and modes in the deployment guide. Configure TLS and the proxy. Protect the dashboard, run pages and all `/api/*` routes. Permit signed webhooks, authenticated workers, health and schema requests through interactive login. Support WebSocket upgrades and disable buffering on `/api/events`.
5. For a new, idle Linux host with Nginx, confirm the rollout and run `pwsh -NoProfile -File scripts/deploy.ps1 -Targets linux -SkipDrain`. This installs both systemd units and the Nginx site. For Caddy or Tunnel, install the built binary under `/opt/ci-router/current/ci-router`, copy both service files to `/etc/systemd/system`, then run `systemctl daemon-reload` and `systemctl enable --now ci-router-broker ci-router-worker` after confirmation. Configure that proxy separately.
6. Verify Linux before adding desktops. For each new idle worker, repeat the confirmed first rollout with `-Targets mac` for the logged-in user's LaunchAgent or `-Targets windows` locally for the headless Scheduled Task. Omit `-SkipDrain` for routine updates. Never bypass a failed drain on an active fleet.

## Verify and onboard

Run these probes on the Linux host using the actual domain.

```sh
curl -fsS https://ci.example.com/health
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:43874/api/snapshot
```

Require `ok` and `dbOk` to be true, and require HTTP `401` from the unauthenticated origin. An edge login redirect alone proves nothing about the origin. Stop if authentication fails. Check the authenticated dashboard for each expected worker and its guard state. Verify the GitHub webhook delivery before onboarding.

In the first private repository, inspect any existing manifest. Preserve it if present. For a new manifest, use the following commands with the real domain.

```sh
ci-router init --write --schema-url https://ci.example.com/schema/ci.v1.json
ci-router validate .ci.json
```

Review the generated commands, OS, tools and tier. After an authorized push, confirm the GitHub Check Run matches the commit and inspect the worker and logs in the dashboard. Report the endpoints, verified worker IDs, check result and any remaining blockers without credentials.
