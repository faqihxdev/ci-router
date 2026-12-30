# Roadmap

These items are open. Measure each change against a representative workload before adopting it.

## Dashboard

- Switch the runs table to cards based on available text width. Check repository and branch names at 200% text zoom on tablets.
- Let the inspector shrink long artifact names without hiding step durations.
- Recognize Playwright, ESLint, Biome, Vitest and package manager errors. Open a failed step at the first useful diagnostic and skip stack frames.
- Close the mobile log menu on an outside tap or Escape.
- When a selected step predates the loaded log window, offer to load earlier lines until the step appears.
- Distinguish a worker finishing its last job from one that has finished draining.
- Reserve space for reconnect notices and keep fleet controls accessible below long queues on small screens.

## Logs and storage

- Render offscreen log chunks as plain text until visible. Check ANSI colors and browser search when replacing chunks.
- Benchmark an optional compact response for `/api/runs/{id}/logs`. Preserve the current response for existing clients.
- Compare chunked SQLite writes with removing `idx_run_logs_created`. Measure retention queries and plan a reversible migration.
- Measure HTTP compression with and without an upstream proxy before spending broker CPU on it.

## Workers and GitHub

- Evaluate separate OS accounts per job and transient systemd scopes on Linux. Jobs currently share the worker account.
- Test bare Git mirrors for large checkouts only after isolating writable mirrors from job code.
- Evaluate caching GitHub App installation tokens and queuing Check Run updates. Account for permission scope, revocation, expiry and retry ordering.
- Compare native disk and system metrics with subprocess probes on Linux and macOS. Test failure paths on both platforms before introducing native bindings.
