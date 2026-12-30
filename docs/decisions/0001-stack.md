# 0001. Use a Rust workspace and ship one binary

Accepted on 2026-12-29.

## Context

The broker shares a Linux host with other services. Workers run in the background on Linux, macOS and Windows. Idle memory matters on all three platforms. A cancelled job must also stop its child processes.

## Decision

Build the broker, worker and CLI into one executable per platform. Axum and Tokio handle HTTP and WebSockets. The broker embeds the dashboard and uses SQLite through bundled rusqlite. Clap defines the CLI. Serde and Schemars share the manifest types across parsing and JSON Schema generation.

Rust gives the worker access to Windows Job Objects and Unix process groups. Operators can install the binary without a separate database server, JavaScript runtime or frontend build. Workers still need Git, the selected shell and each job's tools.

## Alternatives and costs

Go also supports a single binary. We preferred Rust's shared schema types and platform bindings. A TypeScript implementation using Node.js and a native SQLite addon would require a runtime and platform-specific addon builds.

Rust builds take time. The deployment script builds on each target OS and reuses Cargo output between releases. Revisit this decision if a required platform loses Rust support or the dashboard needs a separate build.
