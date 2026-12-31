param(
    [ValidateSet('up', 'stop', 'start', 'restart', 'status', 'logs', 'down', 'reset')]
    [string]$Action = 'up',
    [ValidatePattern('^[a-z][a-z0-9-]{2,50}$')]
    [string]$ProjectName = 'infosec-member2-desktop',
    [ValidateRange(1024, 65535)][int]$AlicePort = 6082,
    [ValidateRange(1024, 65535)][int]$BobPort = 6083,
    [switch]$ConfirmReset
)

$ErrorActionPreference = 'Stop'
if ($ProjectName -eq 'infosec-chatroom-system') { throw 'Use a dedicated Member 2 project name' }
if ($AlicePort -eq $BobPort) { throw 'Alice and Bob require different ports' }
if ($Action -eq 'reset' -and -not $ConfirmReset) {
    throw 'reset deletes this desktop project data. Add -ConfirmReset only when intended.'
}
$m230Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$m230Empty = [System.IO.Path]::GetTempFileName()
$m230OldAlice = [Environment]::GetEnvironmentVariable('M2_ALICE_PORT', 'Process')
$m230OldBob = [Environment]::GetEnvironmentVariable('M2_BOB_PORT', 'Process')
$m230Result = 1
Push-Location $m230Root
try {
    $env:M2_ALICE_PORT = [string]$AlicePort
    $env:M2_BOB_PORT = [string]$BobPort
    $m230Args = @('compose', '--env-file', $m230Empty, '-p', $ProjectName, '-f', 'compose.member2.desktop.yml')
    switch ($Action) {
        'up'      { & docker @m230Args up -d --build --wait alice bob }
        'start'   { & docker @m230Args up -d --wait alice bob }
        'stop'    { & docker @m230Args stop }
        'restart' { & docker @m230Args restart alice bob }
        'status'  { & docker @m230Args ps -a }
        'logs'    { & docker @m230Args logs --tail 100 config-init alice bob server }
        'down'    { & docker @m230Args down }
        'reset'   { & docker @m230Args down --volumes }
    }
    $m230Result = $LASTEXITCODE
    if ($m230Result -ne 0 -and $Action -in @('up', 'start', 'restart')) {
        Write-Warning 'Desktop startup failed. Showing TLS initialization and application logs; all data volumes are preserved.'
        & docker @m230Args logs --tail 40 config-init alice bob server
    }
    if ($m230Result -eq 0 -and $Action -eq 'restart') {
        $m230ReadyDeadline = [DateTime]::UtcNow.AddSeconds(60)
        do {
            $m230Ready = $true
            foreach ($m230Side in 'alice','bob') {
                $m230UIContainer = & docker @m230Args ps -q $m230Side
                if (-not $m230UIContainer -or (docker inspect $m230UIContainer --format '{{.State.Health.Status}}') -ne 'healthy') {
                    $m230Ready = $false
                }
            }
            if ($m230Ready) { break }
            Start-Sleep -Seconds 1
        } while ([DateTime]::UtcNow -lt $m230ReadyDeadline)
        if (-not $m230Ready) { throw 'Desktops are not ready after restart' }
    }
    if ($m230Result -eq 0 -and $Action -in @('up', 'start', 'restart')) {
        Write-Host "Alice: http://localhost:$AlicePort/vnc.html?autoconnect=true&resize=scale"
        Write-Host "Bob:   http://localhost:$BobPort/vnc.html?autoconnect=true&resize=scale"
        Write-Host 'Register your own accounts. No default chat credentials.'
        Write-Host 'Backend: https://server:8000 (trusted local desktop certificate).'
        Write-Host 'Legacy HTTP device keys, trust and history remain in their old scope; no automatic migration.'
    }
} finally {
    [Environment]::SetEnvironmentVariable('M2_ALICE_PORT', $m230OldAlice, 'Process')
    [Environment]::SetEnvironmentVariable('M2_BOB_PORT', $m230OldBob, 'Process')
    Pop-Location
    Remove-Item -LiteralPath $m230Empty
}
exit $m230Result
