#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('runner-token', 'report-token', 'transponder-token')]
    [string]$Task,
    [string]$Context = 'docker-desktop'
)

$ErrorActionPreference = 'Stop'
if ($Task -eq 'runner-token') {
    $namespace = 'arc-runners'
    $name = 'github-runner-secret'
    $key = 'github_token'
} else {
    $namespace = 'automatic-system'
    $name = 'runtime-secrets'
    $key = if ($Task -eq 'report-token') { 'REPORT_INTERNAL_TOKEN' } else { 'TRANSPONDER_API_KEY' }
}

$target = @('--context', $Context, '-n', $namespace)
$secret = kubectl @target get secret $name -o json | ConvertFrom-Json -AsHashtable
if ($LASTEXITCODE -ne 0) { throw "Unable to read $name" }
if ($null -eq $secret.data[$key]) { throw "Missing $key in $name" }

$token = Read-Host "$Context / $namespace / $name / $key" -MaskInput
try {
    if ([string]::IsNullOrWhiteSpace($token)) { throw "$key cannot be empty" }
    $secret.data[$key] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($token.Trim()))
    $secret | ConvertTo-Json -Depth 100 -Compress | kubectl @target replace -f -
    if ($LASTEXITCODE -ne 0) { throw "Unable to update $name" }
} finally {
    Remove-Variable token, secret
}
