param(
    [ValidateSet('main', 'protocol-integration')]
    [string]$BackendRef = 'main'
)

$ErrorActionPreference = 'Stop'
$m222Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$m222TemporaryRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$m222Workspace = Join-Path $m222TemporaryRoot ('infosec-m2-backend-' + [guid]::NewGuid().ToString('N'))
$m222Project = 'm2-acceptance-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$m222OldValues = @{}
foreach ($m222Name in @('M2_BACKEND_SOURCE', 'M2_BACKEND_REF', 'M2_BACKEND_REVISION')) {
    $m222OldValues[$m222Name] = [Environment]::GetEnvironmentVariable($m222Name, 'Process')
}
$m222Started = $false
$m222Result = 1
Push-Location $m222Root
try {
    $m222Revision = git rev-parse --verify ($BackendRef + '^{commit}')
    if ($LASTEXITCODE -ne 0) { throw 'Backend ref could not be resolved' }
    New-Item -ItemType Directory -Path $m222Workspace | Out-Null
    $m222EmptyEnv = Join-Path $m222Workspace 'empty.env'
    [System.IO.File]::WriteAllText($m222EmptyEnv, '')
    $m222Archive = Join-Path $m222Workspace 'backend.zip'
    git archive --format=zip --output=$m222Archive $m222Revision server
    if ($LASTEXITCODE -ne 0) { throw 'Backend archive could not be exported' }
    Expand-Archive -LiteralPath $m222Archive -DestinationPath $m222Workspace
    $env:M2_BACKEND_SOURCE = Join-Path $m222Workspace 'server'
    $env:M2_BACKEND_REF = $BackendRef
    $env:M2_BACKEND_REVISION = $m222Revision.Trim()
    Write-Host "Backend acceptance: $BackendRef $($env:M2_BACKEND_REVISION)"
    $m222Started = $true
    docker compose --env-file $m222EmptyEnv -p $m222Project -f compose.member2.integration.yml build
    if ($LASTEXITCODE -ne 0) { throw 'Acceptance image build failed' }
    docker compose --env-file $m222EmptyEnv -p $m222Project -f compose.member2.integration.yml up --abort-on-container-exit --exit-code-from acceptance acceptance
    $m222Result = $LASTEXITCODE
    if ($m222Result -ne 0) {
        docker compose --env-file $m222EmptyEnv -p $m222Project -f compose.member2.integration.yml logs --tail 50 server
    }
} finally {
    if ($m222Started) {
        docker compose --env-file $m222EmptyEnv -p $m222Project -f compose.member2.integration.yml down --volumes --remove-orphans
        if ($LASTEXITCODE -ne 0) { $m222Result = 1 }
    }
    foreach ($m222Name in $m222OldValues.Keys) {
        [Environment]::SetEnvironmentVariable($m222Name, $m222OldValues[$m222Name], 'Process')
    }
    Pop-Location
    $m222Resolved = [System.IO.Path]::GetFullPath($m222Workspace)
    if (-not $m222Resolved.StartsWith($m222TemporaryRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
        -not ([System.IO.Path]::GetFileName($m222Resolved)).StartsWith('infosec-m2-backend-')) {
        throw 'Refusing cleanup outside the created temporary workspace'
    }
    if (Test-Path -LiteralPath $m222Resolved) { Remove-Item -LiteralPath $m222Resolved -Recurse -Force }
}
exit $m222Result
