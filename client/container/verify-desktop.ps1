param([string]$EvidenceDirectory)

$ErrorActionPreference = 'Stop'
$m230Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$m230Project = 'm2-desktop-check-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
if (-not $EvidenceDirectory) { $EvidenceDirectory = Join-Path ([System.IO.Path]::GetTempPath()) $m230Project }
$m230Evidence = [System.IO.Path]::GetFullPath($EvidenceDirectory)
if ($m230Evidence.Equals($m230Root, [StringComparison]::OrdinalIgnoreCase) -or
    $m230Evidence.StartsWith($m230Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Desktop evidence must be outside the project'
}
New-Item -ItemType Directory -Path $m230Evidence -Force | Out-Null
$m230Empty = Join-Path $m230Evidence 'empty.env'
[System.IO.File]::WriteAllText($m230Empty, '')
$m230OldAlice = [Environment]::GetEnvironmentVariable('M2_ALICE_PORT', 'Process')
$m230OldBob = [Environment]::GetEnvironmentVariable('M2_BOB_PORT', 'Process')
$m230Started = $false
$m230Result = 1
$m230Checker = $null
$m230Listeners = @()
Push-Location $m230Root
try {
    foreach ($m230Index in 0,1) {
        $m230Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $m230Listener.Start()
        $m230Listeners += $m230Listener
    }
    $env:M2_ALICE_PORT = [string]$m230Listeners[0].LocalEndpoint.Port
    $env:M2_BOB_PORT = [string]$m230Listeners[1].LocalEndpoint.Port
    foreach ($m230Listener in $m230Listeners) { $m230Listener.Stop() }
    $m230Args = @('compose', '--env-file', $m230Empty, '-p', $m230Project,
        '-f', 'compose.member2.desktop.yml', '-f', 'compose.member2.desktop-test.yml', '--profile', 'check')
    function Wait-DesktopHealth([string[]]$Sides) {
        $m230HealthDeadline = [DateTime]::UtcNow.AddSeconds(60)
        do {
            $m230Healthy = $true
            foreach ($m230Side in $Sides) {
                $m230UIContainer = & docker @m230Args ps -q $m230Side
                if (-not $m230UIContainer -or (docker inspect $m230UIContainer --format '{{.State.Health.Status}}') -ne 'healthy') {
                    $m230Healthy = $false
                }
            }
            if ($m230Healthy) { return }
            Start-Sleep -Seconds 1
        } while ([DateTime]::UtcNow -lt $m230HealthDeadline)
        throw 'Desktop did not become ready after restart'
    }
    & docker @m230Args build
    if ($LASTEXITCODE -ne 0) { throw 'Desktop acceptance build failed' }
    $m230Started = $true
    & docker @m230Args up -d browser-check
    if ($LASTEXITCODE -ne 0) { throw 'Desktop acceptance start failed' }
    $m230Checker = & docker @m230Args ps -a -q browser-check
    $m230HostChecks = foreach ($m230Port in $env:M2_ALICE_PORT, $env:M2_BOB_PORT) {
        $m230Response = Invoke-WebRequest -UseBasicParsing -Uri ("http://127.0.0.1:${m230Port}/vnc.html") -TimeoutSec 10
        if ($m230Response.StatusCode -ne 200) { throw 'Desktop is unavailable from the host browser' }
        [pscustomobject]@{ Port = [int]$m230Port; Status = $m230Response.StatusCode }
    }
    $m230HostChecks | ConvertTo-Json | Out-File -Encoding utf8 (Join-Path $m230Evidence 'host-access.json')
    $m230Restarted = $false
    $m230RevokedRestarted = $false
    $m230Deadline = [DateTime]::UtcNow.AddMinutes(12)
    while ((docker inspect $m230Checker --format '{{.State.Running}}') -eq 'true') {
        if ([DateTime]::UtcNow -gt $m230Deadline) { throw 'Desktop acceptance timed out' }
        if (-not $m230Restarted) {
            docker exec $m230Checker test -f /evidence/restart.ready
            if ($LASTEXITCODE -eq 0) {
                & docker @m230Args restart alice bob
                if ($LASTEXITCODE -ne 0) { throw 'Client restart failed' }
                Wait-DesktopHealth @('alice','bob')
                docker exec $m230Checker python -c "from pathlib import Path; Path('/evidence/restart.complete').touch()"
                $m230Restarted = $true
                Write-Host 'Both UI containers restarted; preserving their data volumes.'
            }
        }
        if (-not $m230RevokedRestarted) {
            docker exec $m230Checker test -f /evidence/revoked-restart.ready
            if ($LASTEXITCODE -eq 0) {
                & docker @m230Args restart alice
                if ($LASTEXITCODE -ne 0) { throw 'Revoked client restart failed' }
                Wait-DesktopHealth @('alice')
                docker exec $m230Checker python -c "from pathlib import Path; Path('/evidence/revoked-restart.complete').touch()"
                $m230RevokedRestarted = $true
                Write-Host 'Revoked UI container restarted for persistent-state verification.'
            }
        }
        Start-Sleep -Seconds 2
    }
    $m230Result = [int](docker inspect $m230Checker --format '{{.State.ExitCode}}')
    if (-not $m230Restarted -or -not $m230RevokedRestarted) { $m230Result = 1 }
} finally {
    if ($m230Started) {
        if ($m230Checker) {
            docker cp "${m230Checker}:/evidence/." $m230Evidence
            docker inspect $m230Checker | Out-File -Encoding utf8 (Join-Path $m230Evidence 'browser-container.json')
            $m230LogSettings = @{
                FilePath = 'docker'
                ArgumentList = @('logs', $m230Checker)
                WindowStyle = 'Hidden'
                Wait = $true
                PassThru = $true
                RedirectStandardOutput = (Join-Path $m230Evidence 'browser.stdout.log')
                RedirectStandardError = (Join-Path $m230Evidence 'browser.stderr.log')
            }
            $m230Log = Start-Process @m230LogSettings
        }
        $m230DesktopLogs = @{
            FilePath = 'docker'
            ArgumentList = @($m230Args) + @('logs', '--no-color', '--tail', '200', 'alice', 'bob', 'server')
            WindowStyle = 'Hidden'
            Wait = $true
            PassThru = $true
            RedirectStandardOutput = (Join-Path $m230Evidence 'desktop.stdout.log')
            RedirectStandardError = (Join-Path $m230Evidence 'desktop.stderr.log')
        }
        $m230DesktopLog = Start-Process @m230DesktopLogs
        foreach ($m230Side in 'alice','bob') {
            $m230Container = & docker @m230Args ps -a -q $m230Side
            if ($m230Container) {
                docker cp "${m230Container}:/data/client/desktop-observation.json" (Join-Path $m230Evidence ($m230Side + '.json'))
            }
        }
        & docker @m230Args down --volumes
        if ($LASTEXITCODE -ne 0) { $m230Result = 1 }
        docker image rm ($m230Project + '-browser-check:latest')
    }
    foreach ($m230Listener in $m230Listeners) { $m230Listener.Stop() }
    [Environment]::SetEnvironmentVariable('M2_ALICE_PORT', $m230OldAlice, 'Process')
    [Environment]::SetEnvironmentVariable('M2_BOB_PORT', $m230OldBob, 'Process')
    Pop-Location
    Write-Host "Desktop evidence: $m230Evidence"
}
exit $m230Result
