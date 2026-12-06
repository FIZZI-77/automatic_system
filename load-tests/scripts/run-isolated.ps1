param(
    [ValidateSet('department', 'ticket', 'auth', 'profile', 'brigade', 'dispatch', 'routing', 'location', 'sla', 'analytics')]
    [string[]]$Service = @('department', 'ticket'),
    [ValidatePattern('^[1-9]\d*(,[1-9]\d*)*$')]
    [string]$Rates = '10,25,50',
    [ValidateRange(1, 1000000)]
    [int]$Rows = 10000,
    [ValidatePattern('^[1-9]\d*[sm]$')]
    [string]$Warmup = '15s',
    [ValidatePattern('^[1-9]\d*[sm]$')]
    [string]$Measurement = '60s',
    [ValidatePattern('^[1-9]\d*[sm]$')]
    [string]$Stabilization = '10s',
    [switch]$Adaptive
)

$ErrorActionPreference = 'Stop'
if (@($Service | Sort-Object -Unique).Count -ne $Service.Count) {
    throw 'Select each service once.'
}
if (@($Rates.Split(',') | Sort-Object -Unique).Count -ne $Rates.Split(',').Count) {
    throw 'Select each request rate once.'
}
$requestedRates = @($Rates.Split(',') | ForEach-Object { [int]$_ })
if ($Adaptive -and ($requestedRates[-1] -gt 1000 -or
    ($requestedRates -join ',') -ne (($requestedRates | Sort-Object) -join ','))) {
    throw 'Adaptive rates must increase and end at or below 1000.'
}

$admin = '{"x-actor-roles":"admin","x-actor-user-id":"40000000-0000-4000-8000-000000000001"}'
$targets = @{
    department = @{ Module = 'Department_Service'; Proto = 'department/v1/department.proto'
        Method = 'department.v1.DepartmentService/ListDepartments'; Topics = @('departments.events.v1'); Metadata = '{}' }
    ticket = @{ Module = 'Ticket_Service'; Proto = 'ticket/v1/ticket.proto'
        Method = 'ticket.v1.TicketService/ListTickets'; Topics = @('tickets.events.v1', 'routing.events.v1', 'reports.events.v1')
        Metadata = $admin }
    auth = @{ Module = 'Auth_Service'; Proto = 'auth/v1/auth.proto'; Method = 'auth.v1.AuthService/Login'
        Topics = @(); Field = 'accessToken'; Expected = 'present'; NoKafka = $true
        Body = '{"email":"benchmark@example.test","password":"IsolatedLoadFixture7!","clientId":"isolated-k6","ip":"127.0.0.1","userAgent":"isolated-k6"}' }
    profile = @{ Module = 'Profile_Service'; Proto = 'profile/v1/profile.proto'
        Method = 'profile.v1.ProfileService/ListUserProfiles'; Topics = @('profiles.events.v1'); Metadata = $admin }
    brigade = @{ Module = 'Brigade_Service'; Proto = 'brigade/v1/brigade.proto'
        Method = 'brigade.v1.BrigadeService/ListBrigades'; PostgresImage = 'postgis/postgis:16-3.4-alpine'
        Topics = @('brigades.events.v1', 'profiles.events.v1', 'tickets.events.v1', 'routing.events.v1'); Metadata = $admin }
    dispatch = @{ Module = 'Dispatch_Service'; Proto = 'dispatch/v1/dispatch.proto'
        Method = 'dispatch.v1.DispatchService/ListDispatches'; Topics = @('dispatch.events.v1', 'tickets.events.v1')
        Outbox = 'dispatch_outbox_events'; Metadata = $admin }
    routing = @{ Module = 'Routing_Service'; Proto = 'routing/v1/routing.proto'
        Method = 'routing.v1.RoutingService/ListRoutes'; Topics = @('routing.events.v1', 'tickets.events.v1'); Metadata = $admin }
    location = @{ Module = 'Location_Service'; Proto = 'location/v1/location.proto'
        Method = 'location.v1.LocationService/ListPositionHistory'; PostgresImage = 'postgis/postgis:16-3.4-alpine'
        Redis = $true; NoOutbox = $true; Topics = @('locations.events.v1')
        Body = '{"limit":20,"brigadeId":"40000000-0000-4000-8000-000000000003","from":"2026-01-01T00:00:00Z","to":"2026-01-01T01:00:00Z"}' }
    sla = @{ Module = 'SLA_Service'; Proto = 'sla/v1/sla.proto'
        Method = 'sla.v1.SLAService/ListRules'; Topics = @('sla.events.v1', 'tickets.events.v1'); Metadata = $admin }
    analytics = @{ Module = 'Analytics_Service'; Proto = 'analytics/v1/analytics.proto'
        Method = 'analytics.v1.AnalyticsService/GetTicketOverview'; ClickHouse = $true; NoOutbox = $true
        Topics = @('tickets.events.v1'); Metadata = $admin; Body = '{}'; Field = 'created' }
}
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$composeFile = Join-Path $root 'load-tests/docker-compose.isolated.yml'
$scenario = Join-Path $root 'load-tests/k6/services/isolated-grpc.js'
$runId = "$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$result = (New-Item -ItemType Directory -Path (Join-Path $root "load-tests/results/isolated/$runId") -Force).FullName
$composeSnapshot = Join-Path $result 'compose.yml'
Copy-Item -LiteralPath $composeFile -Destination $composeSnapshot
$goose = (Get-Command goose -CommandType Application).Source
$k6 = (Get-Command k6 -CommandType Application).Source
$savedEnv = @{}
$envNames = @('GOOS', 'GOARCH', 'CGO_ENABLED', 'GOWORK', 'GOCACHE', 'K6_RATES', 'K6_WARMUP',
    'K6_MEASUREMENT', 'K6_STABILIZATION', 'K6_SMOKE', 'K6_SEGMENT_SECONDS', 'K6_RUN_ID', 'K6_STAGES_PATH',
    'ISOLATED_LOAD_BINARY', 'ISOLATED_LOAD_APP_CONFIG', 'ISOLATED_LOAD_METHOD', 'ISOLATED_LOAD_ADDRESS',
    'ISOLATED_LOAD_BODY', 'ISOLATED_LOAD_METADATA', 'ISOLATED_LOAD_ROWS', 'ISOLATED_LOAD_PROTO_ROOT',
    'ISOLATED_LOAD_PROTO', 'ISOLATED_LOAD_RESULT_FIELD', 'ISOLATED_LOAD_RUN_DIR', 'ISOLATED_LOAD_POSTGRES_IMAGE')
foreach ($key in $envNames) { $savedEnv[$key] = [Environment]::GetEnvironmentVariable($key, 'Process') }

$results = [System.Collections.Generic.List[object]]::new()
try {
    $env:GOWORK = 'off'
    $env:GOCACHE = Join-Path $root '.gocache'
    $env:K6_RATES = $Rates
    $env:K6_WARMUP = $Warmup
    $env:K6_MEASUREMENT = $Measurement
    $env:K6_STABILIZATION = $Stabilization
    Remove-Item Env:K6_SMOKE, Env:K6_SEGMENT_SECONDS -ErrorAction SilentlyContinue

    foreach ($name in $Service) {
        $target = $targets[$name]
        $project = "ac-load-$name-$runId"
        $dir = (New-Item -ItemType Directory -Path (Join-Path $result $name)).FullName
        $module = Join-Path $root $target.Module
        $compose = @('compose', '-p', $project, '-f', $composeSnapshot)
        $env:ISOLATED_LOAD_BINARY = Join-Path $dir 'server'
        $env:ISOLATED_LOAD_RUN_DIR = $dir
        $env:ISOLATED_LOAD_POSTGRES_IMAGE = if ($target.PostgresImage) { $target.PostgresImage } else { 'postgres:16' }
        $env:ISOLATED_LOAD_APP_CONFIG = Join-Path $module 'config.yaml'
        $env:ISOLATED_LOAD_METHOD = $target.Method
        $env:ISOLATED_LOAD_PROTO = $target.Proto
        $env:ISOLATED_LOAD_BODY = if ($target.Body) { $target.Body } else { '{"limit":20}' }
        $env:ISOLATED_LOAD_METADATA = if ($target.Metadata) { $target.Metadata } else { '{}' }
        $env:ISOLATED_LOAD_ROWS = if ($target.Expected) { [string]$target.Expected } else { [string]$Rows }
        $env:ISOLATED_LOAD_RESULT_FIELD = if ($target.Field) { $target.Field } else { 'total' }
        $env:K6_RUN_ID = $project
        $env:K6_STAGES_PATH = Join-Path $dir 'stages.json'
        $process = $null
        $started = $false
        $summary = [ordered]@{ service = $name; rpc = $target.Method; rows = $(if ($name -eq 'auth') { 1 } else { $Rows }); outcome = 'failed'
            contract_version = $null; k6_exit_code = $null; resource_samples = 0; outbox_before = $null
            outbox_after = $null; highest_passed = $null; attempts = @(); error = $null }

        try {
            Write-Host "Running $name ($($target.Method))"
            Push-Location $module
            try {
                $contract = go list -m -json github.com/FIZZI-77/automatic-system-contracts
                if ($LASTEXITCODE -ne 0) { throw 'Unable to resolve the service contract' }
                $contract = $contract | ConvertFrom-Json
                if (!$contract.Dir) { throw 'Download the service Go modules first' }
                $env:ISOLATED_LOAD_PROTO_ROOT = $contract.Dir
                $summary.contract_version = $contract.Version
                $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
                go build -o $env:ISOLATED_LOAD_BINARY ./src/cmd/server
                if ($LASTEXITCODE -ne 0) { throw 'Service build failed' }
            }
            finally {
                foreach ($key in @('GOOS', 'GOARCH', 'CGO_ENABLED')) {
                    [Environment]::SetEnvironmentVariable($key, $savedEnv[$key], 'Process')
                }
                Pop-Location
            }

            if ($name -eq 'auth') {
                $key = [System.Security.Cryptography.RSA]::Create(2048)
                try { Set-Content -LiteralPath (Join-Path $dir 'jwt.pem') -Value $key.ExportRSAPrivateKeyPem() -Encoding ascii }
                finally { $key.Dispose() }
            }
            [string[]]$infra = if ($target.ClickHouse) { 'clickhouse' } else { 'postgres' }
            if (!$target.NoKafka) { $infra += 'kafka' }
            if ($target.Redis) { $infra += 'redis' }
            $summary.infrastructure = @($infra)
            $started = $true
            docker @compose up -d --wait --wait-timeout 100 @infra
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "$name dependencies failed to start. Retrying once in the same project."
                docker @compose up -d --wait --wait-timeout 100 @infra
            }
            if ($LASTEXITCODE -ne 0) { throw 'Dependencies did not become ready' }
            $seed = Join-Path $root "load-tests/data/isolated/$name.sql"
            if ($target.ClickHouse) {
                $chArgs = @('exec', '-T', 'clickhouse', 'clickhouse-client', '--user', 'loadtest', '--password', 'loadtest', '--multiquery')
                Get-Content -Raw -LiteralPath (Join-Path $module 'scheme/001_events.sql') | docker @compose @chArgs
                if ($LASTEXITCODE -ne 0) { throw 'ClickHouse schema setup failed' }
                Get-Content -Raw -LiteralPath $seed | docker @compose @chArgs "--param_rows=$Rows"
                if ($LASTEXITCODE -ne 0) { throw 'Synthetic ClickHouse fixture failed' }
            } else {
                $dbAddress = docker @compose port postgres 5432
                if ($LASTEXITCODE -ne 0 -or $dbAddress -notmatch '^127\.0\.0\.1:[0-9]+$') {
                    throw 'Expected a loopback PostgreSQL address'
                }
                & $goose -dir (Join-Path $module 'scheme') postgres "postgres://loadtest:loadtest@$dbAddress/loadtest?sslmode=disable" up
                if ($LASTEXITCODE -ne 0) { throw 'Database migration failed' }
                Get-Content -Raw -LiteralPath $seed |
                    docker @compose exec -T postgres psql -v ON_ERROR_STOP=1 -v "rows=$Rows" -U loadtest -d loadtest
                if ($LASTEXITCODE -ne 0) { throw 'Synthetic fixture failed' }
            }
            foreach ($topic in $target.Topics) {
                $topicArgs = @('--create', '--if-not-exists', '--topic', $topic, '--partitions', '3', '--replication-factor', '1')
                docker @compose exec -T kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 @topicArgs
                if ($LASTEXITCODE -ne 0) { throw "Kafka topic $topic failed" }
            }
            docker @compose up -d --no-deps app
            if ($LASTEXITCODE -ne 0) { throw 'Service start failed' }
            $env:ISOLATED_LOAD_ADDRESS = docker @compose port app 50051
            if ($LASTEXITCODE -ne 0 -or $env:ISOLATED_LOAD_ADDRESS -notmatch '^127\.0\.0\.1:[0-9]+$') {
                throw 'Expected a loopback gRPC address'
            }
            $containerIds = @(docker @compose ps -q app @infra)
            if ($LASTEXITCODE -ne 0 -or $containerIds.Count -ne (1 + $infra.Count)) { throw 'A service container exited during startup' }

            $table = if ($target.Outbox) { $target.Outbox } else { 'outbox_events' }
            $countOutbox = "SELECT count(*) FROM $table WHERE status IN ('PENDING','PROCESSING')"
            if (!$target.NoOutbox) {
                $before = docker @compose exec -T postgres psql -At -U loadtest -d loadtest -c $countOutbox
                if ($LASTEXITCODE -eq 0 -and $before -match '^\d+$') { $summary.outbox_before = [long]$before }
            }
            $pending = [System.Collections.Generic.Queue[int]]::new()
            foreach ($rate in $requestedRates) { $pending.Enqueue($rate) }
            $stages = [System.Collections.Generic.List[object]]::new()
            $attempts = [System.Collections.Generic.List[object]]::new()
            $backoffs = 0
            do {
                $rate = if ($Adaptive) { $pending.Dequeue() } else { 0 }
                $env:K6_RATES = if ($Adaptive) { [string]$rate } else { $Rates }
                $prefix = if ($Adaptive) { "rate-$rate" } else { 'k6' }
                if ($Adaptive) { Write-Host "  $name at $rate requests/s" }
                $env:K6_STAGES_PATH = Join-Path $dir "$prefix.stages.json"
                $launch = @{
                    FilePath = $k6
                    ArgumentList = @('run', '--quiet', ('"' + $scenario + '"'))
                    WindowStyle = 'Hidden'
                    RedirectStandardOutput = Join-Path $dir "$prefix.log"
                    RedirectStandardError = Join-Path $dir "$prefix.err.log"
                    PassThru = $true
                }
                $process = Start-Process @launch
                $resourcePath = Join-Path $dir 'containers.jsonl'
                $pressure = 0
                $guard = $false
                while (!$process.HasExited) {
                    $sample = docker stats --no-stream --format '{{json .}}' @containerIds
                    $hostCpu = $null
                    $freeMiB = $null
                    if ($Adaptive) {
                        try {
                            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
                            $freeMiB = [math]::Round($os.FreePhysicalMemory / 1024)
                            $hostCpu = (Get-CimInstance Win32_Processor -ErrorAction Stop |
                                Measure-Object LoadPercentage -Average).Average
                            if ($hostCpu -ge 92 -or $freeMiB -lt [math]::Max(1200, $os.TotalVisibleMemorySize / 1024 * 0.08)) {
                                $pressure++
                            } else { $pressure = 0 }
                        } catch { $pressure = 0 }
                    }
                    if ($LASTEXITCODE -eq 0 -and $sample) {
                        $entry = [ordered]@{ sampled_at = [DateTimeOffset]::UtcNow.ToString('o')
                            target_rate = $rate; host_cpu_percent = $hostCpu; host_free_mib = $freeMiB
                            containers = @($sample | ForEach-Object { $_ | ConvertFrom-Json }) }
                        $entry | ConvertTo-Json -Compress -Depth 5 | Add-Content -LiteralPath $resourcePath
                        $summary.resource_samples++
                    }
                    if ($pressure -ge 2) {
                        $guard = $true
                        if (!$process.HasExited) { Stop-Process -Id $process.Id }
                        break
                    }
                    if (!$process.HasExited) { Start-Sleep -Seconds 2 }
                }
                $process.WaitForExit()
                $summary.k6_exit_code = $process.ExitCode
                $measured = @(
                    if (Test-Path -LiteralPath $env:K6_STAGES_PATH) {
                    @(Get-Content -Raw -LiteralPath $env:K6_STAGES_PATH | ConvertFrom-Json | ForEach-Object { $_ })
                    }
                )
                foreach ($stage in $measured) { $stages.Add($stage) }
                $attempt = [ordered]@{ rate = $rate; outcome = 'failed'; k6_exit_code = $process.ExitCode }
                if ($guard) {
                    $attempt.outcome = 'host-pressure'
                } elseif ($measured.Count -ne $env:K6_RATES.Split(',').Count -or
                    @($measured | Where-Object { $null -eq $_.throughput -or $null -eq $_.p99_ms }).Count -gt 0) {
                    throw 'k6 did not produce all measurement stages'
                } elseif ($process.ExitCode -eq 0) {
                    $attempt.outcome = 'passed'
                    $summary.highest_passed = ($measured | Measure-Object target_iterations_per_second -Maximum).Maximum
                } elseif ($process.ExitCode -eq 99) {
                    $attempt.outcome = 'thresholds-exceeded'
                } else {
                    throw "k6 exited with code $($process.ExitCode)"
                }
                $attempts.Add([pscustomobject]$attempt)
                $summary.attempts = $attempts.ToArray()
                ConvertTo-Json -InputObject @($stages.ToArray()) -Depth 10 | Set-Content -LiteralPath (Join-Path $dir 'stages.json')
                if ($attempt.outcome -ne 'passed') {
                    $summary.outcome = $attempt.outcome
                    $pending.Clear()
                    if ($Adaptive -and $backoffs -lt 3 -and $rate -gt 1) {
                        $floor = if ($summary.highest_passed) { $summary.highest_passed } else { 0 }
                        $lower = [int][math]::Floor(($floor + $rate) / 2)
                        if ($lower -gt $floor) {
                            $pending.Enqueue($lower)
                            $backoffs++
                            Start-Sleep -Seconds 5
                        }
                    }
                } elseif ($backoffs -eq 0) {
                    $summary.outcome = 'completed'
                }
            } while ($Adaptive -and $pending.Count -gt 0)
            if (!$target.NoOutbox) {
                $after = docker @compose exec -T postgres psql -At -U loadtest -d loadtest -c $countOutbox
                if ($LASTEXITCODE -eq 0 -and $after -match '^\d+$') { $summary.outbox_after = [long]$after }
            }
        }
        catch {
            $summary.error = $_.Exception.Message
            Write-Warning "$name failed. $($summary.error)"
        }
        finally {
            if ($process -and !$process.HasExited) { Stop-Process -Id $process.Id }
            if ($started) {
                docker @compose logs --no-color --tail 80 *> (Join-Path $dir 'compose.log')
                docker @compose down --volumes
                if ($LASTEXITCODE -ne 0) {
                    $summary.error = 'Could not stop the dedicated Compose project.'
                    $summary.outcome = 'failed'
                }
            }
            $results.Add([pscustomobject]$summary)
            ConvertTo-Json -InputObject @($results.ToArray()) -Depth 5 | Set-Content -LiteralPath (Join-Path $result 'suite.json')
            Remove-Item -LiteralPath $env:ISOLATED_LOAD_BINARY, (Join-Path $dir 'jwt.pem') -ErrorAction SilentlyContinue
        }
        if ($summary.error -eq 'Could not stop the dedicated Compose project.') { break }
    }
}
finally {
    foreach ($key in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($key, $savedEnv[$key], 'Process') }
}
Write-Host "Results in $result"
if (@($results | Where-Object outcome -ne 'completed').Count -gt 0) { exit 1 }
