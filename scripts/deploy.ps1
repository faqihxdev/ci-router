#!/usr/bin/env pwsh
#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '../deploy.local.json'),
    [string[]]$Targets = @('all'),
    [string]$BrokerUrl,
    [string]$AdminTokenFile,
    [switch]$SkipDrain,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Missing deployment config at $ConfigPath. Copy deploy.example.json to deploy.local.json and configure your hosts first."
}
$config = Get-Content -Raw -LiteralPath $ConfigPath | ConvertFrom-Json -AsHashtable
$linux = $config['linux']
$mac = $config['mac']
$windows = $config['windows']
if ($null -eq $linux) { throw 'Configure linux.sshHost for broker control.' }
$brokerHost = $linux['sshHost']
if (-not $BrokerUrl) { $BrokerUrl = $config['brokerUrl'] ?? "https://$($linux['domain'])" }
$BrokerUrl = $BrokerUrl.TrimEnd('/')
if ($BrokerUrl -notmatch '^https://[a-z0-9.-]+(:[0-9]+)?\z') { throw 'Set brokerUrl to an HTTPS origin' }
$domain = $linux['domain'] ?? ([uri]$BrokerUrl).Host
if (-not $AdminTokenFile) {
    $configDir = Split-Path -Parent (Resolve-Path -LiteralPath $ConfigPath).Path
    $AdminTokenFile = [IO.Path]::GetFullPath(($config['adminTokenFile'] ?? 'admin.token'), $configDir)
}

function Assert-Setting([string]$Name, [string]$Value, [string]$Pattern) {
    if ($Value -cnotmatch $Pattern) { throw "Invalid or missing deployment setting: $Name" }
}

$sshPattern = '^[A-Za-z0-9_][A-Za-z0-9_@.-]*\z'
$idPattern = '^[A-Za-z0-9][A-Za-z0-9._-]*\z'
$pathPattern = '^/[A-Za-z0-9._/-]+\z'
Assert-Setting 'linux.sshHost' $brokerHost $sshPattern
Assert-Setting 'linux.domain' $domain '^[A-Za-z0-9][A-Za-z0-9.-]*\z'
$workerIds = [ordered]@{ linux = $linux['workerId'] ?? 'vps-1' }
if ($null -ne $mac -and $mac['sshHost']) { $workerIds.mac = $mac['workerId'] ?? 'mac-1' }
if ($null -ne $windows) { $workerIds.windows = $windows['workerId'] ?? 'win-1' }
foreach ($name in $workerIds.Keys) {
    Assert-Setting "$name.workerId" $workerIds[$name] $idPattern
    if ($workerIds[$name] -in @('all', 'linux', 'mac', 'windows') -and $workerIds[$name] -ne $name) {
        throw "Ambiguous worker ID: $($workerIds[$name])"
    }
}
if (@($workerIds.Values | Sort-Object -Unique).Count -ne $workerIds.Count) { throw 'Duplicate worker IDs' }
foreach ($target in $Targets) {
    if ($target -ne 'all' -and $target -notin $workerIds.Keys -and $target -notin $workerIds.Values) {
        throw "Unknown or unconfigured target: $target"
    }
}
$selected = @($workerIds.Keys | Where-Object { 'all' -in $Targets -or $_ -in $Targets -or $workerIds[$_] -in $Targets })
if (!$selected.Count) { throw 'No deployment targets selected' }
$drainList = @($selected | ForEach-Object { $workerIds[$_] })
$doVps = 'linux' -in $selected
$doMac = 'mac' -in $selected
$doPc = 'windows' -in $selected

if ($doVps) {
    $site = $linux['nginxSite'] ?? 'ci-router'
    Assert-Setting 'linux.nginxSite' $site $idPattern
    foreach ($key in 'rustupHome', 'cargoHome', 'tlsCert', 'tlsKey') {
        if ($linux[$key]) { Assert-Setting "linux.$key" $linux[$key] $pathPattern }
    }
}
if ($doMac) {
    $macHost = $mac['sshHost']
    $label = $mac['label'] ?? 'com.example.ci-router-worker'
    $macDir = $mac['installDir'] ?? '/Users/Shared/ci-router'
    Assert-Setting 'mac.sshHost' $macHost $sshPattern
    Assert-Setting 'mac.label' $label $idPattern
    Assert-Setting 'mac.installDir' $macDir '^/[A-Za-z0-9._/ -]+\z'
}
if ($doPc) {
    if (-not $IsWindows) { throw 'Run the windows target on the Windows worker.' }
    $taskName = $windows['taskName'] ?? 'ci-router-worker'
    $winDir = $windows['installDir'] ?? 'C:\ci-router'
    Assert-Setting 'windows.taskName' $taskName '^[A-Za-z0-9][A-Za-z0-9._ -]*\z'
    if (-not [IO.Path]::IsPathFullyQualified($winDir)) { throw 'windows.installDir must be absolute' }
    $winBin = Join-Path $winDir 'ci-router.exe'
    $winConfig = Join-Path $winDir 'worker.json'
    if (-not (Test-Path -LiteralPath $winConfig -PathType Leaf)) { throw "Missing $winConfig" }
    if ((Get-Content -LiteralPath $winConfig -Raw | ConvertFrom-Json).id -cne $workerIds.windows) {
        throw 'windows.workerId does not match the installed worker config'
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $deploySw = [System.Diagnostics.Stopwatch]::StartNew()
    $releaseId = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $gitSha = (git rev-parse --short HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($gitSha)) {
        throw 'Failed to resolve git HEAD SHA'
    }
    $releaseTag = "0.1.0+$gitSha"
    $ssh = 'ssh'
    $scp = 'scp'

    $adminToken = $env:CI_ROUTER_ADMIN_TOKEN
    if ([string]::IsNullOrWhiteSpace($adminToken) -and (Test-Path -LiteralPath $AdminTokenFile)) {
        $adminToken = (Get-Content -Raw -LiteralPath $AdminTokenFile).Trim()
    }

    $localBin = Join-Path $repoRoot 'target\release\ci-router.exe'
    $drainedWorkers = @()

    function Invoke-WorkerControl([string]$WorkerId, [string]$Action) {
        if ([string]::IsNullOrWhiteSpace($adminToken)) { return $false }
        # Keep credentials off argv and use loopback even behind an identity proxy.
        $remoteCmd = 'IFS= read -r tok; tok=$(printf "%s" "$tok" | tr -d "\r\n"); CI_ROUTER_ADMIN_TOKEN="$tok" /opt/ci-router/current/ci-router ' +
            "$Action '$WorkerId' --broker http://127.0.0.1:43874"
        if ($Action -eq 'drain') { $remoteCmd += ' --reason "deploy rollout"' }
        try {
            $adminToken | & $ssh -o BatchMode=yes $brokerHost $remoteCmd | Out-Null
            return ($LASTEXITCODE -eq 0)
        } catch {
            return $false
        }
    }

    function Get-BrokerSnapshot {
        if ([string]::IsNullOrWhiteSpace($adminToken)) { return $null }
        $remoteCmd = 'IFS= read -r tok; tok=$(printf "%s" "$tok" | tr -d "\r\n"); CI_ROUTER_ADMIN_TOKEN="$tok" /opt/ci-router/current/ci-router status --broker http://127.0.0.1:43874 --json'
        $raw = $adminToken | & $ssh -o BatchMode=yes $brokerHost $remoteCmd
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to fetch broker status JSON (exit $LASTEXITCODE)"
        }
        return (($raw -join "`n") | ConvertFrom-Json)
    }

    function Resume-DrainedWorkers([string[]]$WorkerIds) {
        $failedResumes = @()
        foreach ($w in $WorkerIds) {
            if (Invoke-WorkerControl $w 'resume') {
                Write-Host "==> Resumed $w"
            } else {
                Write-Warning "Failed to resume worker $w"
                $failedResumes += $w
            }
        }
        return ,$failedResumes
    }

    $activated = $false
    try {
        if (-not $SkipDrain) {
            if ([string]::IsNullOrWhiteSpace($adminToken)) {
                $msg = "Cannot drain target workers ($($drainList -join ', ')): CI_ROUTER_ADMIN_TOKEN is unset and $AdminTokenFile was not found"
                if ($Force) {
                    Write-Warning "$msg (continuing because -Force was passed)"
                } else {
                    throw "Aborted before activation: $msg (pass -Force or -SkipDrain to bypass)"
                }
            } else {
                $failedDrains = @()
                foreach ($w in $drainList) {
                    if (Invoke-WorkerControl $w 'drain') {
                        Write-Host "==> Drained $w"
                        $drainedWorkers += $w
                    } else {
                        $failedDrains += $w
                    }
                }
                if ($failedDrains.Count -gt 0) {
                    $msg = "failed to drain worker(s): $($failedDrains -join ', ')"
                    if ($Force) {
                        Write-Warning "$msg (continuing because -Force was passed)"
                    } else {
                        throw "Aborted before activation: $msg (pass -Force to override)"
                    }
                }

                if ($drainedWorkers.Count -gt 0) {
                    Write-Host "==> Waiting up to 60s for active runs to finish on targeted workers ($($drainedWorkers -join ', '))"
                    $drained = $false
                    $lastStatusErr = $null
                    $lastTargetRunning = $null
                    for ($i = 0; $i -lt 30; $i++) {
                        try {
                            $snap = Get-BrokerSnapshot
                            $lastStatusErr = $null
                            $targetRunning = 0
                            $seen = @()
                            foreach ($worker in @($snap.workers)) {
                                if ($drainedWorkers -contains $worker.capabilities.id) {
                                    $seen += $worker.capabilities.id
                                    $targetRunning += @($worker.activeRuns).Count
                                }
                            }
                            $missing = @($drainedWorkers | Where-Object { $_ -cnotin $seen })
                            if ($missing.Count) { throw "Missing workers: $($missing -join ', ')" }
                            $lastTargetRunning = $targetRunning
                            if ($targetRunning -eq 0) {
                                $drained = $true
                                break
                            }
                        } catch {
                            $lastStatusErr = $_.Exception.Message
                        }
                        Start-Sleep -Seconds 2
                    }
                    if (-not $drained) {
                        $detail = if ($null -ne $lastStatusErr) {
                            "broker status check failed: $lastStatusErr"
                        } else {
                            "$lastTargetRunning run(s) still active on targeted workers after 60s"
                        }
                        if ($Force) {
                            Write-Warning "Drain did not complete ($detail); continuing because -Force was passed"
                        } else {
                            throw "Aborted before activation: targeted workers did not drain in time ($detail; pass -Force to override)"
                        }
                    }
                }
            }
        }

        # Phase 1: Build and stage all selected targets in parallel before activating any host.
        $bundle = $null
        $buildJobs = @()
        try {
            if ($doVps -or $doMac) {
                $bundle = Join-Path ([IO.Path]::GetTempPath()) "ci-router-src-$releaseId.tar.gz"
                git archive --format=tar.gz -o $bundle HEAD
                if ($LASTEXITCODE -ne 0) { throw 'git archive failed' }
            }

            Write-Host "==> Building release $releaseTag ($releaseId) in parallel: $($selected -join ', ')"

            if ($doVps) {
                $buildJobs += Start-Job -Name 'linux' -ArgumentList $ssh, $scp, $bundle, $releaseTag, $brokerHost, $linux['rustupHome'], $linux['cargoHome'] -ScriptBlock {
                    param([string]$sshExe, [string]$scpExe, [string]$bundlePath, [string]$tag, $brokerHost, $rustupHome, $cargoHome)
                    $ErrorActionPreference = 'Stop'
                    Set-StrictMode -Version Latest
                    $PSNativeCommandUseErrorActionPreference = $false

                    & $sshExe -o BatchMode=yes $brokerHost 'install -d -m 0755 /opt/ci-router/tmp && rm -rf /opt/ci-router/src /opt/ci-router/tmp/deploy /opt/ci-router/tmp/ci-router /opt/ci-router/tmp/activate.sh && mkdir -p /opt/ci-router/src' 2>&1 | ForEach-Object { "$_" }
                    if ($LASTEXITCODE -ne 0) { throw "Linux prep failed (exit $LASTEXITCODE)" }

                    & $scpExe -o BatchMode=yes $bundlePath "${brokerHost}:/opt/ci-router/tmp/src.tar.gz" 2>&1 | ForEach-Object { "$_" }
                    if ($LASTEXITCODE -ne 0) { throw "Linux scp failed (exit $LASTEXITCODE)" }

                    $vpsBuildCmd = @"
set -euo pipefail
trap 'rm -rf /opt/ci-router/src /opt/ci-router/tmp/src.tar.gz' EXIT
tar -xzf /opt/ci-router/tmp/src.tar.gz -C /opt/ci-router/src
rm -f /opt/ci-router/tmp/src.tar.gz
if [ -n '$rustupHome' ]; then export RUSTUP_HOME='$rustupHome'; fi
if [ -n '$cargoHome' ]; then export CARGO_HOME='$cargoHome'; fi
export PATH="`${CARGO_HOME:-`$HOME/.cargo}/bin:`$PATH"
cd /opt/ci-router/src
CARGO_TARGET_DIR=/opt/ci-router/build-cache CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CI_ROUTER_RELEASE="$tag" cargo build --release --locked -p ci-router
install -m 0755 /opt/ci-router/build-cache/release/ci-router /opt/ci-router/tmp/ci-router
cp -r /opt/ci-router/src/deploy/broker-linux /opt/ci-router/tmp/deploy
install -m 0755 /opt/ci-router/src/deploy/broker-linux/activate.sh /opt/ci-router/tmp/activate.sh
"@
                    $vpsBuildCmd.Replace("`r`n", "`n") | & $sshExe -o BatchMode=yes $brokerHost 'tr -d "\r" | bash -s' 2>&1 | ForEach-Object { "$_" }
                    if ($LASTEXITCODE -ne 0) { throw "Linux build failed (exit $LASTEXITCODE)" }
                }
            }

            if ($doMac) {
                $buildJobs += Start-Job -Name 'mac' -ArgumentList $ssh, $scp, $bundle, $releaseTag, $macHost, $macDir, $label -ScriptBlock {
                    param([string]$sshExe, [string]$scpExe, [string]$bundlePath, [string]$tag, $macHost, $macDir, $label)
                    $ErrorActionPreference = 'Stop'
                    Set-StrictMode -Version Latest
                    $PSNativeCommandUseErrorActionPreference = $false

                    $stageOut = & $sshExe -o BatchMode=yes $macHost 'umask 077 && mktemp -d "${TMPDIR:-/tmp}/ci-router-stage.XXXXXX"' 2>&1
                    $stageDir = ($stageOut | Select-Object -Last 1).ToString().Trim()
                    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($stageDir) -or $stageDir -notmatch '^/[A-Za-z0-9_./-]+/ci-router-stage\.[A-Za-z0-9]+\z') {
                        throw "macOS staging directory creation failed (exit $LASTEXITCODE): $($stageOut -join '; ')"
                    }
                    $remoteTar = "$stageDir/src.tar.gz"

                    try {
                        & $scpExe -o BatchMode=yes $bundlePath "${macHost}:$remoteTar" 2>&1 | ForEach-Object { "$_" }
                        if ($LASTEXITCODE -ne 0) { throw "macOS scp failed (exit $LASTEXITCODE)" }

                        $macBuildCmd = @"
set -euo pipefail
export PATH="`$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
STAGE="$stageDir"
WORK="`$STAGE/src"
BUILD_CACHE="`$HOME/.cache/ci-router-build"
trap 'rm -rf "`$STAGE"' EXIT
mkdir -p "`$WORK" "`$BUILD_CACHE" "$macDir/logs" "$macDir/work" "$macDir/cache"
tar -xzf "`$STAGE/src.tar.gz" -C "`$WORK"
cd "`$WORK"
CARGO_TARGET_DIR="`$BUILD_CACHE" CI_ROUTER_RELEASE="$tag" cargo build --release --locked -p ci-router
install -m 0755 "`$BUILD_CACHE/release/ci-router" "$macDir/ci-router.new"
sed -e 's|com\.example\.ci-router-worker|$label|g' \
    -e 's|/Users/Shared/ci-router|$macDir|g' \
    -e "s|/Users/&lt;your-user&gt;|`$HOME|g" \
    deploy/worker-macos/com.example.ci-router-worker.plist > "$macDir/$label.plist.new"
plutil -lint "$macDir/$label.plist.new"
"@
                        $macBuildCmd.Replace("`r`n", "`n") | & $sshExe -o BatchMode=yes $macHost 'tr -d "\r" | zsh -s' 2>&1 | ForEach-Object { "$_" }
                        if ($LASTEXITCODE -ne 0) { throw "macOS build failed (exit $LASTEXITCODE)" }
                    } finally {
                        & $sshExe -o BatchMode=yes $macHost "rm -rf -- '$stageDir'" 2>&1 | Out-Null
                    }
                }
            }

            if ($doPc) {
                $buildJobs += Start-Job -Name 'windows' -ArgumentList $repoRoot, $releaseTag -ScriptBlock {
                    param([string]$rootDir, [string]$tag)
                    $ErrorActionPreference = 'Stop'
                    Set-StrictMode -Version Latest
                    $PSNativeCommandUseErrorActionPreference = $false

                    Set-Location $rootDir
                    $env:CI_ROUTER_RELEASE = $tag
                    cargo build --release --locked -p ci-router 2>&1 | ForEach-Object { "$_" }
                    if ($LASTEXITCODE -ne 0) { throw "Windows cargo build failed (exit $LASTEXITCODE)" }
                }
            }

            Wait-Job -Job $buildJobs | Out-Null

            $failedBuilds = @()
            foreach ($job in $buildJobs) {
                $elapsed = ''
                if ($null -ne $job.PSBeginTime -and $null -ne $job.PSEndTime) {
                    $elapsed = " ($([math]::Round(($job.PSEndTime - $job.PSBeginTime).TotalSeconds, 1))s)"
                }
                Write-Host "==> Build [$($job.Name)]${elapsed}: $($job.State)"
                Receive-Job -Job $job -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
                if ($job.State -ne 'Completed') {
                    $reason = $null
                    if ($job.ChildJobs.Count -gt 0) {
                        $reason = $job.ChildJobs[0].JobStateInfo.Reason
                    }
                    $detail = if ($null -ne $reason) { $reason.Message } else { $job.State }
                    Write-Host "    ERROR: $detail"
                    $failedBuilds += "$($job.Name) ($detail)"
                }
            }

            if ($failedBuilds.Count -gt 0) {
                throw "Aborted before activation because builds failed: $($failedBuilds -join '; ')"
            }
        } finally {
            foreach ($job in $buildJobs) {
                if ($job.State -eq 'Running') {
                    Stop-Job -Job $job -ErrorAction SilentlyContinue
                }
                Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
            }
            if ($null -ne $bundle) {
                Remove-Item -Force -ErrorAction SilentlyContinue $bundle
            }
        }

        # Phase 2: Activate staged binaries sequentially (broker first, then remote/local workers).
        $activated = $true
        if ($doVps) {
            Write-Host "==> Activating Linux release $releaseId"
            $activateCmd = "CI_ROUTER_DOMAIN='$domain' CI_ROUTER_NGINX_SITE='$site' " +
                "CI_ROUTER_TLS_CERT='$($linux['tlsCert'])' CI_ROUTER_TLS_KEY='$($linux['tlsKey'])' " +
                "bash /opt/ci-router/tmp/activate.sh '$releaseId'" +
                '; status=$?; rm -f /opt/ci-router/tmp/activate.sh; exit $status'
            & $ssh -o BatchMode=yes $brokerHost $activateCmd
            if ($LASTEXITCODE -ne 0) { throw 'Linux activation failed' }
        }

        if ($doMac) {
            Write-Host "==> Activating macOS release $releaseId"
            $macActivateCmd = @"
set -euo pipefail
mkdir -p "`$HOME/Library/LaunchAgents"
mv -f "$macDir/ci-router.new" "$macDir/ci-router"
mv -f "$macDir/$label.plist.new" "`$HOME/Library/LaunchAgents/$label.plist"
UID_NUM="`$(id -u)"
launchctl bootout "gui/`$UID_NUM/$label" 2>/dev/null || true
launchctl bootstrap "gui/`$UID_NUM" "`$HOME/Library/LaunchAgents/$label.plist"
launchctl kickstart -k "gui/`$UID_NUM/$label"
"@
            $macActivateCmd.Replace("`r`n", "`n") | & $ssh -o BatchMode=yes $macHost 'tr -d "\r" | zsh -s'
            if ($LASTEXITCODE -ne 0) { throw 'macOS activation failed' }
        }

        if ($doPc) {
            Write-Host "==> Activating Windows release $releaseId"
            foreach ($dir in 'work', 'cache', 'logs') {
                [IO.Directory]::CreateDirectory((Join-Path $winDir $dir)) | Out-Null
            }
            $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
            if ($task) { Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue }
            Get-CimInstance Win32_Process -Filter "Name='ci-router.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.ExecutablePath -eq $winBin } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            for ($i = 0; $i -lt 25; $i++) {
                $stillRunning = @(Get-CimInstance Win32_Process -Filter "Name='ci-router.exe'" -ErrorAction SilentlyContinue |
                    Where-Object { $_.ExecutablePath -eq $winBin })
                if ($stillRunning.Count -eq 0) { break }
                Start-Sleep -Milliseconds 200
            }
            Copy-Item -LiteralPath $localBin -Destination "$winBin.new" -Force
            [IO.File]::Move("$winBin.new", $winBin, $true)
            $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\conhost.exe') `
                -Argument "--headless `"$winBin`" worker --config `"$winConfig`"" -WorkingDirectory $winDir
            if ($task) {
                Set-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action | Out-Null
            } else {
                $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
                $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
                $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
                Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal `
                    -Trigger $trigger -Settings $settings | Out-Null
            }
            Start-ScheduledTask -TaskName $taskName -TaskPath '\'
        }

        Write-Host "==> Checking live broker health at $BrokerUrl/health"
        $health = Invoke-RestMethod -Uri "$BrokerUrl/health" -TimeoutSec 10
        Write-Host ($health | ConvertTo-Json -Compress)
        if (-not $health.ok) { throw 'Broker /health reported ok=false' }
        if ($doVps -and $health.version -ne $releaseTag) {
            throw "Broker /health reported version '$($health.version)' (expected '$releaseTag')"
        }

        $resumedWorkers = @($drainedWorkers)
        if ($resumedWorkers.Count -gt 0) {
            $failedResumes = Resume-DrainedWorkers $resumedWorkers
            $drainedWorkers = $failedResumes
            if ($failedResumes.Count -gt 0) {
                throw "Failed to resume drained worker(s): $($failedResumes -join ', ')"
            }
        }

        Write-Host "==> Waiting up to 30s for readyWorkers to recover at $BrokerUrl/health"
        $readyRecovered = $false
        $postHealth = $health
        $lastRecoveryDetail = $null
        $resumedStates = @()
        for ($i = 0; $i -lt 15; $i++) {
            try {
                $postHealth = Invoke-RestMethod -Uri "$BrokerUrl/health" -TimeoutSec 5
                $pending = @()
                $resumedStates = @()
                if ($resumedWorkers.Count -gt 0) {
                    $snap = Get-BrokerSnapshot
                    foreach ($wid in $resumedWorkers) {
                        $worker = $snap.workers | Where-Object { $_.capabilities.id -ceq $wid } | Select-Object -First 1
                        $state = if ($null -eq $worker) { 'missing' } elseif (!$worker.connected) { 'offline' } else { $worker.guardState.status }
                        $resumedStates += "${wid}=$state"
                        if ($state -notin 'ready', 'guarded') { $pending += "${wid}=$state" }
                    }
                }
                if ($postHealth.ok -and $postHealth.readyWorkers -ge 1 -and $pending.Count -eq 0) {
                    $readyRecovered = $true
                    break
                }
                $lastRecoveryDetail = "readyWorkers=$($postHealth.readyWorkers), pending=$($pending -join ', ')"
            } catch {
                $lastRecoveryDetail = $_.Exception.Message
            }
            Start-Sleep -Seconds 2
        }
        Write-Host ($postHealth | ConvertTo-Json -Compress)
        if ($resumedStates.Count -gt 0) {
            Write-Host "==> Resumed worker states: $($resumedStates -join ', ')"
            $guardedResumed = @($resumedStates | Where-Object { $_ -like '*=guarded' })
            if ($guardedResumed.Count -gt 0) {
                Write-Warning "Resumed worker(s) currently guarded: $($guardedResumed -join ', ')"
            }
        }
        if (-not $readyRecovered) {
            throw "Workers did not recover to ready state after deploy ($lastRecoveryDetail)"
        }
    } finally {
        if (-not $activated -and $drainedWorkers.Count -gt 0) {
            $rollbackFailed = Resume-DrainedWorkers $drainedWorkers
            if ($rollbackFailed.Count -gt 0) {
                Write-Warning "Failed to resume drained worker(s) during pre-activation rollback: $($rollbackFailed -join ', '); resume manually."
            }
        } elseif ($activated -and $drainedWorkers.Count -gt 0) {
            Write-Warning "Leaving drained worker(s) ($($drainedWorkers -join ', ')) drained because post-activation verification or resume did not complete."
        }
    }

    Write-Host "==> Deploy finished in $([math]::Round($deploySw.Elapsed.TotalSeconds, 1))s"
} finally {
    Pop-Location
}
