$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

Write-Host '==> Checking formatting'
cargo fmt --all -- --check

Write-Host '==> Checking comment hygiene (no TODO/FIXME)'
$todoHits = Get-ChildItem -Path crates -Recurse -Filter '*.rs' |
    Select-String -Pattern '(?i)\b(TODO|FIXME)\b'
if ($todoHits) {
    $todoHits | ForEach-Object { Write-Error "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
    exit 1
}

Write-Host '==> Running clippy (workspace, all targets)'
cargo clippy --workspace --all-targets -- -D warnings

Write-Host '==> Running tests'
cargo test --workspace

Write-Host '==> Verifying committed JSON Schema is up to date'
$schemaPath = 'docs/schema/ci.v1.json'
if (!(Test-Path -LiteralPath $schemaPath)) {
    Write-Error "Missing schema file: $schemaPath (run: cargo run -q -p ci-router -- schema --write)"
    exit 1
}
$expected = (cargo run -q -p ci-router -- schema) -join "`n"
$actual = ([IO.File]::ReadAllText((Resolve-Path $schemaPath))).Replace("`r`n", "`n").TrimEnd("`n")
if ($expected.TrimEnd("`n") -ne $actual) {
    Write-Error "$schemaPath is out of date. Run: cargo run -q -p ci-router -- schema --write"
    exit 1
}

Write-Host '==> All checks passed'
