$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

Write-Host '==> Building ci-router binary'
cargo build -p ci-router

$bin = Resolve-Path 'target/debug/ci-router.exe'
$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ("ci-router-prove-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$repoDir = Join-Path $tmpRoot 'sample-repo'
$brokerDir = Join-Path $tmpRoot 'broker'
$workerDir = Join-Path $tmpRoot 'worker'
New-Item -ItemType Directory -Path $repoDir, $brokerDir, $workerDir -Force | Out-Null

# Pick a free loopback port
$tcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$tcp.Start()
$port = ([Net.IPEndPoint]$tcp.LocalEndpoint).Port
$tcp.Stop()
$brokerUrl = "http://127.0.0.1:$port"

$brokerProc = $null
$workerProc = $null
$previousAdminToken = $env:CI_ROUTER_ADMIN_TOKEN

try {
    Write-Host "==> Creating temporary git repo in $repoDir"
    git -C $repoDir init -b main | Out-Null
    git -C $repoDir config user.email 'prove@ci-router.local'
    git -C $repoDir config user.name 'ci-router prove'

    $ciJson = @'
{
  "name": "prove / check",
  "tier": "light",
  "os": "any",
  "shell": "bash",
  "steps": [
    "echo \"hello from isolated ci-router worker\"",
    "test -z \"${GH_TOKEN:-}\" && test -z \"${CLOUDFLARE_API_TOKEN:-}\" && test -z \"${CI_ROUTER_WORKER_TOKEN:-}\" && test -z \"${PROVE_SECRET:-}\" && echo \"isolation verified\"",
    "cat hello.txt"
  ],
  "artifacts": {
    "when": "always",
    "paths": ["hello.txt"]
  },
  "deploy": {
    "secrets": ["PROVE_SECRET", "PROVE_PIPED"],
    "steps": [
      "test ${#PROVE_SECRET} -eq 32 && test ${#PROVE_PIPED} -eq 32 && echo \"deploy received its secrets\"",
      "echo \"raw=$PROVE_SECRET;\" && echo \"piped=$PROVE_PIPED;\" >&2",
      "echo \"b64=$(printf %s \"$PROVE_SECRET\" | base64);\""
    ]
  }
}
'@
    [IO.File]::WriteAllText((Join-Path $repoDir '.ci.json'), $ciJson)
    [IO.File]::WriteAllText((Join-Path $repoDir 'hello.txt'), "ci-router-ok`n")
    git -C $repoDir add -A | Out-Null
    git -C $repoDir commit -m 'initial commit' | Out-Null
    $sha = (git -C $repoDir rev-parse HEAD).Trim()

    Write-Host '==> Validating .ci.json via CLI'
    & $bin validate (Join-Path $repoDir '.ci.json')

    Write-Host '==> Generating worker and admin tokens via CLI'
    $tokenLines = & $bin hash-token
    $rawToken = ($tokenLines | Where-Object { $_ -like 'token:*' }).Split(':', 2)[1].Trim()
    $tokenHash = ($tokenLines | Where-Object { $_ -like 'sha256:*' }).Split(':', 2)[1].Trim()

    $adminLines = & $bin hash-token
    $adminToken = ($adminLines | Where-Object { $_ -like 'token:*' }).Split(':', 2)[1].Trim()
    $adminHash = ($adminLines | Where-Object { $_ -like 'sha256:*' }).Split(':', 2)[1].Trim()

    $keyPath = Join-Path $brokerDir 'secrets.key'
    [IO.File]::WriteAllText($keyPath, (& $bin secret gen-key))

    $brokerCfg = @{
        bindAddr = "127.0.0.1:$port"
        publicUrl = $brokerUrl
        dbPath = (Join-Path $brokerDir 'ci-router.db')
        artifactsDir = (Join-Path $brokerDir 'artifacts')
        requireAdminAuth = $true
        adminTokenSha256 = $adminHash
        secretsKeyPath = $keyPath
        workerTokens = @{ 'proof-worker' = $tokenHash }
    } | ConvertTo-Json -Depth 5
    $brokerCfgPath = Join-Path $brokerDir 'broker.json'
    [IO.File]::WriteAllText($brokerCfgPath, $brokerCfg)

    $workerCfg = @{
        id = 'proof-worker'
        displayName = 'Local proof worker'
        brokerWsUrl = "ws://127.0.0.1:$port/ws/worker"
        workRoot = (Join-Path $workerDir 'work')
        cacheRoot = (Join-Path $workerDir 'cache')
        allowedTiers = @('light', 'heavy')
        maxSlots = 1
        maxHeavySlots = 1
        extraTools = @()
        guards = @{
            minDiskFreeGb = 1.0
            minRamFreeMb = 256
            maxCpuPct = 99.0
            minBatteryPct = 0
            requireNormalThermal = $false
            requireGreenMemoryPressure = $false
            checkFullscreen = $false
            blockedProcesses = @()
        }
    } | ConvertTo-Json -Depth 5
    $workerCfgPath = Join-Path $workerDir 'worker.json'
    [IO.File]::WriteAllText($workerCfgPath, $workerCfg)

    Write-Host "==> Starting live broker on $brokerUrl"
    $brokerOut = Join-Path $brokerDir 'broker.stdout.log'
    $brokerErr = Join-Path $brokerDir 'broker.stderr.log'
    $brokerProc = Start-Process -FilePath $bin -ArgumentList @('broker', '--config', $brokerCfgPath) `
        -RedirectStandardOutput $brokerOut -RedirectStandardError $brokerErr -PassThru -WindowStyle Hidden

    $healthy = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "$brokerUrl/health" -TimeoutSec 2
            if ($h.ok) { $healthy = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 250
    }
    if (!$healthy) { throw "Broker failed to become healthy. stderr: $(Get-Content $brokerErr -Raw)" }

    Write-Host '==> Starting live worker with CI_ROUTER_WORKER_TOKEN env and canary secrets'
    $env:CI_ROUTER_WORKER_TOKEN = $rawToken
    $env:GH_TOKEN = 'ghp_canary_must_not_leak'
    $env:CLOUDFLARE_API_TOKEN = 'cf_canary_must_not_leak'
    $workerOut = Join-Path $workerDir 'worker.stdout.log'
    $workerErr = Join-Path $workerDir 'worker.stderr.log'
    $workerProc = Start-Process -FilePath $bin -ArgumentList @('worker', '--config', $workerCfgPath) `
        -RedirectStandardOutput $workerOut -RedirectStandardError $workerErr -PassThru -WindowStyle Hidden
    Remove-Item Env:CI_ROUTER_WORKER_TOKEN, Env:GH_TOKEN, Env:CLOUDFLARE_API_TOKEN -ErrorAction SilentlyContinue

    $connected = $false
    for ($i = 0; $i -lt 80; $i++) {
        $h = Invoke-RestMethod -Uri "$brokerUrl/health" -TimeoutSec 2
        if ($h.connectedWorkers -ge 1 -and $h.readyWorkers -ge 1) { $connected = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (!$connected) { throw "Worker failed to connect. stdout: $(Get-Content $workerOut -Raw) stderr: $(Get-Content $workerErr -Raw)" }

    $authHeaders = @{ Authorization = "Bearer $adminToken" }

    Write-Host '==> Verifying unauthenticated reads and controls are rejected (401)'
    foreach ($probe in @(
        @{ Method = 'Get'; Uri = "$brokerUrl/api/snapshot"; Body = $null },
        @{ Method = 'Get'; Uri = "$brokerUrl/api/secrets"; Body = $null },
        @{ Method = 'Post'; Uri = "$brokerUrl/api/workers/proof-worker/control"; Body = '{"mode":"pause"}' }
    )) {
        $unauthStatus = 0
        try {
            if ($probe.Body) {
                Invoke-WebRequest -Method $probe.Method -Uri $probe.Uri -ContentType 'application/json' -Body $probe.Body -TimeoutSec 5 | Out-Null
            } else {
                Invoke-WebRequest -Method $probe.Method -Uri $probe.Uri -TimeoutSec 5 | Out-Null
            }
        } catch {
            $unauthStatus = [int]$_.Exception.Response.StatusCode
        }
        if ($unauthStatus -ne 401) { throw "Expected 401 for unauthenticated $($probe.Method) $($probe.Uri), got $unauthStatus" }
    }

    $env:CI_ROUTER_ADMIN_TOKEN = $adminToken
    Write-Host '==> Checking live status via CLI (with admin token)'
    & $bin status --broker $brokerUrl

    Write-Host '==> Verifying embedded HTML UI and JSON schema endpoints'
    $html = (Invoke-WebRequest -Uri "$brokerUrl/" -Headers $authHeaders -TimeoutSec 5).Content
    if ($html -notmatch '<html' -or $html -notmatch '/api/events' -or $html -notmatch 'id="ci-boot"') {
        throw 'GET / did not return the embedded live dashboard UI with SSR bootstrap'
    }
    $schema = Invoke-RestMethod -Uri "$brokerUrl/schema/ci.v1.json" -TimeoutSec 5
    if (!$schema.properties) { throw 'GET /schema/ci.v1.json missing properties' }

    Write-Host '==> Triggering real end-to-end job through broker -> WS worker -> isolated git checkout'
    $cloneUrl = $repoDir.Replace('\', '/')
    $triggerOut = & $bin trigger --broker $brokerUrl --repo 'example/prove-sample' `
        --clone-url $cloneUrl --ref 'main' --sha $sha --config (Join-Path $repoDir '.ci.json')
    Write-Host $triggerOut
    if ($triggerOut -notmatch 'triggered run ([0-9a-f-]+)') { throw "Unexpected trigger output: $triggerOut" }
    $runId = $Matches[1]

    $finalRun = $null
    for ($i = 0; $i -lt 120; $i++) {
        $detail = Invoke-RestMethod -Uri "$brokerUrl/api/runs/$runId" -Headers $authHeaders -TimeoutSec 5
        if ($detail.run.status -eq 'completed') { $finalRun = $detail; break }
        Start-Sleep -Milliseconds 250
    }
    if (!$finalRun) { throw "Run $runId did not complete within 30s" }
    if ($finalRun.run.conclusion -ne 'success') {
        $logs = Invoke-RestMethod -Uri "$brokerUrl/api/runs/$runId/logs" -Headers $authHeaders -TimeoutSec 5
        $logText = ($logs | ForEach-Object { $_.text }) -join "`n"
        throw "Run $runId failed ($($finalRun.run.conclusion)):`n$logText"
    }

    $logs = Invoke-RestMethod -Uri "$brokerUrl/api/runs/$runId/logs" -Headers $authHeaders -TimeoutSec 5
    $combinedLogs = ($logs | ForEach-Object { $_.text }) -join "`n"
    if ($combinedLogs -notmatch 'isolation verified' -or $combinedLogs -notmatch 'ci-router-ok') {
        throw "Expected markers missing from streamed logs:`n$combinedLogs"
    }
    if ($finalRun.artifacts.Count -lt 1 -or $finalRun.artifacts[0].name -ne 'artifacts.zip') {
        throw "Expected uploaded artifacts.zip on run $runId, got: $($finalRun.artifacts | ConvertTo-Json -Compress)"
    }
    $artifactResp = Invoke-WebRequest -Uri "$brokerUrl/api/runs/$runId/artifacts/artifacts.zip" -Headers $authHeaders -TimeoutSec 5
    if ($artifactResp.RawContentLength -lt 30 -or $artifactResp.Content[0] -ne 0x50 -or $artifactResp.Content[1] -ne 0x4B) {
        throw "Downloaded artifact is not a valid ZIP archive"
    }
    Write-Host "==> Verified run $runId succeeded with $($logs.Count) streamed log lines, secret isolation, and valid artifacts.zip ($($artifactResp.RawContentLength) bytes)"

    Write-Host '==> Proving encrypted deploy secrets: file and stdin input, step injection, masking'
    $secretValue = [Guid]::NewGuid().ToString('N')
    $pipedValue = [Guid]::NewGuid().ToString('N')
    $valueFile = Join-Path $tmpRoot 'secret-value.txt'
    [IO.File]::WriteAllText($valueFile, "$secretValue`n")
    & $bin secret set PROVE_SECRET --scope '*' --value-file $valueFile --broker $brokerUrl
    $pipedValue | & $bin secret set PROVE_PIPED --scope 'example/prove-sample' --broker $brokerUrl
    $secretList = (& $bin secret list --broker $brokerUrl) -join "`n"
    Write-Host $secretList
    if ($secretList -notmatch 'PROVE_SECRET' -or $secretList -notmatch 'PROVE_PIPED') { throw 'secret list is incomplete' }

    function Invoke-ProveDeploy {
        $out = & $bin trigger --deploy --broker $brokerUrl --repo 'example/prove-sample' `
            --clone-url $cloneUrl --ref 'main' --sha $sha --config (Join-Path $repoDir '.ci.json')
        if ($out -notmatch 'triggered run ([0-9a-f-]+)') { throw "Unexpected deploy trigger output: $out" }
        $id = $Matches[1]
        for ($i = 0; $i -lt 120; $i++) {
            $d = Invoke-RestMethod -Uri "$brokerUrl/api/runs/$id" -Headers $authHeaders -TimeoutSec 5
            if ($d.run.status -eq 'completed') { return $d }
            Start-Sleep -Milliseconds 250
        }
        throw "Deploy run $id did not complete within 30s"
    }

    $deploy = Invoke-ProveDeploy
    $rawLogs = Invoke-RestMethod -Uri "$brokerUrl/api/runs/$($deploy.run.id)/logs/raw" -Headers $authHeaders -TimeoutSec 5
    if ($deploy.run.conclusion -ne 'success' -or !$deploy.run.isDeploy) { throw "Deploy run failed:`n$rawLogs" }
    foreach ($marker in @('deploy received its secrets', 'raw=***;', 'piped=***;', 'b64=***;')) {
        if (!$rawLogs.Contains($marker)) { throw "Deploy log is missing '$marker':`n$rawLogs" }
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($secretValue)).TrimEnd('=')
    foreach ($file in Get-ChildItem -LiteralPath $brokerDir, $workerDir -Recurse -File) {
        $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite, Delete')
        $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::Latin1)
        $content = $reader.ReadToEnd()
        $reader.Dispose()
        foreach ($needle in @($secretValue, $pipedValue, $encoded)) {
            if ($content.Contains($needle)) { throw "Plaintext secret found in $($file.FullName)" }
        }
    }

    & $bin secret rm PROVE_PIPED --scope 'example/prove-sample' --broker $brokerUrl
    $missing = Invoke-ProveDeploy
    if ($missing.run.conclusion -ne 'failure' -or $missing.run.summary -notmatch 'PROVE_PIPED') {
        throw "Expected a deploy without its secret to fail by name, got: $($missing.run.summary)"
    }
    Write-Host "==> Verified deploy run $($deploy.run.id): secrets reached steps, were masked in logs, and are absent from broker and worker files"

    Write-Host '==> Proving pause / resume worker controls via CLI with admin token'
    & $bin pause proof-worker --broker $brokerUrl --reason 'manual control test'
    $snapPaused = Invoke-RestMethod -Uri "$brokerUrl/api/snapshot" -Headers $authHeaders -TimeoutSec 5
    $wPaused = $snapPaused.workers | Where-Object { $_.capabilities.id -eq 'proof-worker' }
    if ($wPaused.guardState.status -ne 'paused_manual') {
        throw "Expected paused_manual, got $($wPaused.guardState.status)"
    }
    & $bin resume proof-worker --broker $brokerUrl
    $snapResumed = Invoke-RestMethod -Uri "$brokerUrl/api/snapshot" -Headers $authHeaders -TimeoutSec 5
    $wResumed = $snapResumed.workers | Where-Object { $_.capabilities.id -eq 'proof-worker' }
    if ($wResumed.guardState.status -ne 'ready') {
        throw "Expected ready after resume, got $($wResumed.guardState.status)"
    }

    Write-Host '==> End-to-end live proof PASSED'
} finally {
    $env:CI_ROUTER_ADMIN_TOKEN = $previousAdminToken
    if ($workerProc -and !$workerProc.HasExited) { Stop-Process -Id $workerProc.Id -Force -ErrorAction SilentlyContinue }
    if ($brokerProc -and !$brokerProc.HasExited) { Stop-Process -Id $brokerProc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}
