param(
    [switch]$ExecuteChaos,
    [switch]$Quick,
    [switch]$IncludeDatabaseFailover,
    [guid]$DispatchBrigadeId,
    [guid]$DispatchDepartmentId,
    [guid]$DispatchCategoryId,
    [int]$Rate = 20,
    [int]$PreAllocatedVUs = 30,
    [int]$MaxVUs = 150,
    [int]$RecoveryTimeoutSeconds = 240,
    [string]$ReportDirectory = ""
)

$ErrorActionPreference = "Stop"
$namespace = "automatic-system"
$jobName = "k6-kubernetes-chaos"
$expectedContext = "docker-desktop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$scriptPath = Join-Path $repoRoot "load-tests/kubernetes-chaos.js"
$jobManifest = Join-Path $repoRoot "k8s/load-testing/k6-job.yaml"

if (-not $ReportDirectory) {
    $ReportDirectory = Join-Path $repoRoot "test-results/k6-kubernetes-chaos"
}

function Invoke-Kubectl {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

    & kubectl @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "kubectl failed: $($Arguments -join ' ')"
    }
}

function Wait-Workload {
    param([ValidateSet("deployment", "statefulset")][string]$Kind, [string]$Name)

    Invoke-Kubectl rollout status "--namespace=$namespace" "$Kind/$Name" "--timeout=${RecoveryTimeoutSeconds}s"
}

function Get-PodName {
    param([string]$Selector)

    $pod = kubectl get pod "--namespace=$namespace" "--selector=$Selector" --output=jsonpath='{.items[0].metadata.name}'
    if ($LASTEXITCODE -ne 0 -or -not $pod) {
        throw "Pod not found for selector: $Selector"
    }
    return $pod
}

function Invoke-ChaosEvent {
    param([string]$Name, [scriptblock]$Fault, [scriptblock]$Recovery)

    $startedAt = [DateTimeOffset]::UtcNow
    $faultAppliedAt = $null
    Write-Host "CHAOS START: $Name"
    try {
        & $Fault
        $faultAppliedAt = [DateTimeOffset]::UtcNow
        & $Recovery
        $recoveredAt = [DateTimeOffset]::UtcNow
        $script:chaosEvents.Add([pscustomobject]@{
            Name = $Name
            Status = "recovered"
            StartedAt = $startedAt.ToString("o")
            FaultAppliedAt = $faultAppliedAt
            RecoveredAt = $recoveredAt
            RecoverySeconds = [math]::Round(($recoveredAt - $startedAt).TotalSeconds, 2)
        })
        Write-Host "CHAOS RECOVERED: $Name"
    }
    catch {
        $script:chaosEvents.Add([pscustomobject]@{
            Name = $Name
            Status = "failed"
            StartedAt = $startedAt.ToString("o")
            FaultAppliedAt = $faultAppliedAt
            Error = $_.Exception.Message
        })
        throw
    }
}

function Wait-K6Job {
    param([int]$TimeoutSeconds)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $job = kubectl get job $jobName "--namespace=$namespace" --output=json | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to read k6 Job status."
        }
        if ($job.status.succeeded -ge 1) {
            return 0
        }
        if ($job.status.failed -ge 1) {
            return 1
        }
        Start-Sleep -Seconds 10
    } while ((Get-Date) -lt $deadline)
    throw "k6 Job did not finish within $TimeoutSeconds seconds."
}

function Wait-K6PodRunning {
    $deadline = (Get-Date).AddSeconds($RecoveryTimeoutSeconds)
    do {
        $pod = kubectl get pod "--namespace=$namespace" "--selector=job-name=$jobName" `
            --output=jsonpath='{.items[0].status.phase}' 2>$null
        if ($LASTEXITCODE -eq 0 -and $pod -eq "Running") {
            return
        }
        if ($pod -eq "Failed" -or $pod -eq "Succeeded") {
            throw "k6 Pod finished before reaching the Running phase."
        }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    throw "k6 Pod did not enter the Running phase."
}

function Wait-K6LoadStart {
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds($RecoveryTimeoutSeconds)
    do {
        $lines = kubectl logs "--namespace=$namespace" "job/$jobName" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $marker = $lines | Where-Object { $_ -match '^chaos-load-start ' } | Select-Object -First 1
            if ($marker) { return [DateTimeOffset]::Parse($marker.Substring('chaos-load-start '.Length)) }
        }
        Start-Sleep -Seconds 2
    } while ([DateTimeOffset]::UtcNow -lt $deadline)
    throw 'k6 did not report the start of its load scenarios.'
}

function Write-DispatchProbeReport {
    param([string[]]$Lines, [DateTimeOffset]$LoadStart)
    $prefix = 'dispatch-probe '
    $probes = @($Lines | Where-Object { $_.StartsWith($prefix) } | ForEach-Object {
        $_.Substring($prefix.Length) | ConvertFrom-Json
    })
    $keys = @($Lines | Where-Object { $_.StartsWith('dispatch-probe-start ') } | ForEach-Object {
        ($_.Substring('dispatch-probe-start '.Length) | ConvertFrom-Json).key
    } | Select-Object -Unique)
    $unresolved = @($keys | Where-Object {
        $key = $_
        -not ($probes | Where-Object { $_.key -eq $key -and $_.result -eq 'verified' })
    })
    $duplicates = @($probes | Where-Object { $_.outcome -in @('duplicate_assignment', 'duplicate_assignment_event') })
    $baselineEnd = $LoadStart.AddSeconds($timing.ChaosDelaySeconds - 10)
    $baselineStart = $LoadStart.AddSeconds($(if ($Quick) { 15 } else { 60 }))
    $baseline = @($probes | Where-Object {
        $_.result -eq 'verified' -and -not $_.resumed -and
            [DateTimeOffset]$_.startedAt -ge $baselineStart -and [DateTimeOffset]$_.finishedAt -lt $baselineEnd
    } | ForEach-Object { $_.durationMs } | Sort-Object)
    $baselineOK = $baseline.Count -ge 2
    $baselineP95 = if ($baselineOK) { $baseline[[int]([math]::Ceiling($baseline.Count * .95) - 1)] }
    $recoveryLimitMs = if ($baselineOK) { [math]::Max(1000, 2 * $baselineP95) }
    for ($i = 0; $i -lt $chaosEvents.Count; $i++) {
        $fault = $chaosEvents[$i]
        $nextFault = if ($i + 1 -lt $chaosEvents.Count) {
            [DateTimeOffset]$chaosEvents[$i + 1].StartedAt
        } else { [DateTimeOffset]::MaxValue }
        $consecutive = 0
        $businessRecovery = $null
        if ($fault.FaultAppliedAt -and $baselineOK) {
            foreach ($probe in $probes) {
                if ([DateTimeOffset]$probe.startedAt -lt $fault.FaultAppliedAt -or
                    [DateTimeOffset]$probe.finishedAt -ge $nextFault) { continue }
                if ($probe.result -eq 'verified' -and -not $probe.resumed -and $probe.durationMs -le $recoveryLimitMs) { $consecutive++ }
                else { $consecutive = 0 }
                if ($consecutive -eq 2) {
                    $businessRecovery = [DateTimeOffset]$probe.finishedAt
                    break
                }
            }
        }
        $fault | Add-Member -NotePropertyName BusinessRecoveredAt -NotePropertyValue $businessRecovery
        $seconds = if ($businessRecovery) {
            [math]::Round(($businessRecovery - [DateTimeOffset]$fault.StartedAt).TotalSeconds, 2)
        } else { $null }
        $fault | Add-Member -NotePropertyName BusinessRecoverySeconds -NotePropertyValue $seconds
    }

    $verdict = if ($duplicates.Count -gt 0 -or $unresolved.Count -gt 0) { 'integrity unconfirmed' }
        elseif (-not $baselineOK -or @($chaosEvents | Where-Object { -not $_.BusinessRecoveredAt }).Count -gt 0) { 'insufficient data' }
        else { 'verified' }
    @{
        verdict = $verdict; baseline_verified = $baselineOK; unresolved_probes = $unresolved
        baseline_p95_ms = $baselineP95; recovery_limit_ms = $recoveryLimitMs
        duplicate_assignments = $duplicates; probes = $probes
    } | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $ReportDirectory 'dispatch-probes.json')
    return $verdict
}

if ($DispatchBrigadeId -and (-not $DispatchDepartmentId -or -not $DispatchCategoryId)) {
    throw 'The dispatch probe requires a dedicated brigade and its department and category IDs.'
}

$context = kubectl config current-context
if ($context -ne $expectedContext) {
    throw "Refusing load/chaos test on context '$context'; expected '$expectedContext'."
}
if ($Rate -lt 1 -or $PreAllocatedVUs -lt 1 -or $MaxVUs -lt $PreAllocatedVUs) {
    throw "Invalid k6 capacity parameters."
}

$timing = if ($Quick) {
    @{
        WarmupDuration = "15s"
        BaselineStart = "15s"
        BaselineDuration = "30s"
        ChaosStart = "45s"
        ChaosDuration = "2m"
        RecoveryStart = "2m45s"
        RecoveryDuration = "30s"
        ChaosDelaySeconds = 55
        ProbeDuration = "3m15s"
    }
} else {
    @{
        WarmupDuration = "1m"
        BaselineStart = "1m"
        BaselineDuration = "2m"
        ChaosStart = "3m"
        ChaosDuration = "4m"
        RecoveryStart = "7m"
        RecoveryDuration = "2m"
        ChaosDelaySeconds = 190
        ProbeDuration = "9m"
    }
}

New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null
$chaosEvents = [System.Collections.Generic.List[object]]::new()

Invoke-Kubectl create configmap k6-kubernetes-chaos-script "--namespace=$namespace" `
    "--from-file=kubernetes-chaos.js=$scriptPath" --dry-run=client --output=yaml |
    kubectl apply --filename -
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply k6 script ConfigMap."
}

$probeArguments = @()
if ($DispatchBrigadeId) {
    $probeArguments = @(
        "--from-literal=K6_CHAOS_BRIGADE_ID=$DispatchBrigadeId",
        "--from-literal=K6_CHAOS_DEPARTMENT_ID=$DispatchDepartmentId",
        "--from-literal=K6_CHAOS_CATEGORY_ID=$DispatchCategoryId",
        "--from-literal=K6_CHAOS_PROBE_DURATION=$($timing.ProbeDuration)"
    )
}
$configArguments = @(
    "create", "configmap", "k6-kubernetes-chaos-config", "--namespace=$namespace",
    "--from-literal=BASE_URL=http://api-gateway:8081",
    "--from-literal=K6_RATE=$Rate",
    "--from-literal=K6_PREALLOCATED_VUS=$PreAllocatedVUs",
    "--from-literal=K6_MAX_VUS=$MaxVUs",
    "--from-literal=K6_WARMUP_DURATION=$($timing.WarmupDuration)",
    "--from-literal=K6_BASELINE_START=$($timing.BaselineStart)",
    "--from-literal=K6_BASELINE_DURATION=$($timing.BaselineDuration)",
    "--from-literal=K6_CHAOS_START=$($timing.ChaosStart)",
    "--from-literal=K6_CHAOS_DURATION=$($timing.ChaosDuration)",
    "--from-literal=K6_RECOVERY_START=$($timing.RecoveryStart)",
    "--from-literal=K6_RECOVERY_DURATION=$($timing.RecoveryDuration)",
    $probeArguments
    "--dry-run=client", "--output=yaml"
)
& kubectl @configArguments | kubectl apply --filename -
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply k6 configuration ConfigMap."
}

kubectl delete job $jobName "--namespace=$namespace" --ignore-not-found --wait=true | Out-Null
kubectl delete pod "--namespace=$namespace" "--selector=job-name=$jobName" `
    --ignore-not-found --wait=true | Out-Null
Invoke-Kubectl apply --filename $jobManifest

try {
    Wait-K6PodRunning
    $loadStart = Wait-K6LoadStart

    if ($ExecuteChaos) {
        $remainingDelay = [math]::Max(0, ($loadStart.AddSeconds($timing.ChaosDelaySeconds) - [DateTimeOffset]::UtcNow).TotalSeconds)
        while ($remainingDelay -gt 0) {
            $sleepSeconds = [math]::Min(30, $remainingDelay)
            Start-Sleep -Seconds $sleepSeconds
            $remainingDelay -= $sleepSeconds
        }

        Invoke-ChaosEvent "kafka-single-broker" {
            Invoke-Kubectl delete pod kafka-1-0 "--namespace=$namespace"
        } {
            Wait-Workload statefulset kafka-1
        }

        Invoke-ChaosEvent "ticket-service-pod" {
            $pod = Get-PodName "app=ticket-service"
            Invoke-Kubectl delete pod $pod "--namespace=$namespace"
        } {
            Wait-Workload deployment ticket-service
        }

        Invoke-ChaosEvent "redis-gateway" {
            Invoke-Kubectl delete pod redis-gateway-0 "--namespace=$namespace"
        } {
            Wait-Workload statefulset redis-gateway
        }

        Invoke-ChaosEvent "pgbouncer-ticket-primary" {
            $pod = Get-PodName "app.kubernetes.io/name=pgbouncer,app.kubernetes.io/instance=ticket-primary"
            Invoke-Kubectl delete pod $pod "--namespace=$namespace"
        } {
            Wait-Workload deployment pgbouncer-ticket-primary
        }

        Invoke-ChaosEvent "platform-read-replica" {
            $pod = Get-PodName "cluster-name=postgres-platform,role=replica"
            Invoke-Kubectl delete pod $pod "--namespace=$namespace"
        } {
            Wait-Workload statefulset postgres-platform
        }

        if ($IncludeDatabaseFailover) {
            Invoke-ChaosEvent "platform-primary-failover" {
                $script:oldPrimary = Get-PodName "cluster-name=postgres-platform,role=primary"
                Invoke-Kubectl delete pod $script:oldPrimary "--namespace=$namespace"
            } {
                $deadline = (Get-Date).AddSeconds($RecoveryTimeoutSeconds)
                do {
                    $newPrimary = Get-PodName "cluster-name=postgres-platform,role=primary"
                    if ($newPrimary -ne $script:oldPrimary) {
                        break
                    }
                    Start-Sleep -Seconds 2
                } while ((Get-Date) -lt $deadline)
                if ($newPrimary -eq $script:oldPrimary) {
                    throw "Patroni primary did not fail over."
                }
                Wait-Workload statefulset postgres-platform
                Wait-Workload deployment pgbouncer-platform-primary
            }
        }
    }

    $waitSeconds = if ($Quick) { 300 } else { 720 }
    $jobExitCode = Wait-K6Job -TimeoutSeconds $waitSeconds

    $pod = Get-PodName "job-name=$jobName"
    $lines = kubectl logs "--namespace=$namespace" $pod | Tee-Object -FilePath (Join-Path $ReportDirectory "k6.log")
    $lines | Out-Host
    $summaryPath = Join-Path $ReportDirectory "summary.json"
    $relativeSummaryPath = [System.IO.Path]::GetRelativePath($repoRoot, $summaryPath)
    Push-Location $repoRoot
    try {
        kubectl cp "${namespace}/${pod}:/results/summary.json" $relativeSummaryPath
    }
    finally {
        Pop-Location
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Unable to copy k6 summary.json; the full console summary is preserved in k6.log."
    }

    $probeVerdict = if ($DispatchBrigadeId) { Write-DispatchProbeReport -Lines $lines -LoadStart $loadStart }
    if ($probeVerdict -and $probeVerdict -ne 'verified') {
        throw "Dispatch probe verdict: $probeVerdict. See dispatch-probes.json."
    }

    if ($jobExitCode -ne 0) {
        throw "k6 thresholds failed. See $ReportDirectory."
    }
    if ($chaosEvents.Where({ $_.Status -eq "failed" }).Count -gt 0) {
        throw "One or more chaos events failed to recover. See $ReportDirectory."
    }
}
finally {
    ConvertTo-Json -InputObject @($chaosEvents.ToArray()) -Depth 6 | Set-Content `
        -LiteralPath (Join-Path $ReportDirectory "chaos-events.json") -Encoding utf8
    Write-Host "k6/chaos artifacts: $ReportDirectory"
}
