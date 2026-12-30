#!/usr/bin/env sh
set -eu

echo "==> Checking formatting"
cargo fmt --all -- --check

echo "==> Checking comment hygiene (no TODO/FIXME)"
if grep -rnE '(^|[^A-Za-z0-9_])(TODO|FIXME)([^A-Za-z0-9_]|$)' crates/ --include='*.rs'; then
  echo "Found TODO/FIXME in crates/" >&2
  exit 1
fi

echo "==> Running clippy (workspace, all targets)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Running tests"
cargo test --workspace

echo "==> Verifying committed JSON Schema is up to date"
SCHEMA_PATH="docs/schema/ci.v1.json"
if [ ! -f "$SCHEMA_PATH" ]; then
  echo "Missing $SCHEMA_PATH" >&2
  exit 1
fi
TMP_SCHEMA="$(mktemp)"
trap 'rm -f "$TMP_SCHEMA"' EXIT
cargo run -q -p ci-router -- schema > "$TMP_SCHEMA"
diff -u "$SCHEMA_PATH" "$TMP_SCHEMA"

echo "==> All checks passed"
