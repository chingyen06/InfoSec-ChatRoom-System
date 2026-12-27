param([string]$EvidenceDirectory)

$ErrorActionPreference = 'Stop'
$m229Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$m229Project = 'm2-formal-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$m229OldRevision = [Environment]::GetEnvironmentVariable('M2_FORMAL_REVISION', 'Process')
$m229Result = 1
$m229Started = $false
if (-not $EvidenceDirectory) {
    $EvidenceDirectory = Join-Path ([System.IO.Path]::GetTempPath()) $m229Project
}
$m229Evidence = [System.IO.Path]::GetFullPath($EvidenceDirectory)
if ($m229Evidence.Equals($m229Root, [StringComparison]::OrdinalIgnoreCase) -or
    $m229Evidence.StartsWith($m229Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Acceptance evidence must be outside the project'
}
New-Item -ItemType Directory -Path $m229Evidence -Force | Out-Null
$m229EmptyEnv = Join-Path $m229Evidence 'empty.env'
[System.IO.File]::WriteAllText($m229EmptyEnv, '')
Push-Location $m229Root
try {
    $env:M2_FORMAL_REVISION = (git rev-parse --verify HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Source revision could not be resolved' }
    git status --short | Out-File -Encoding utf8 (Join-Path $m229Evidence 'worktree.txt')
    Write-Host "Formal acceptance: $env:M2_FORMAL_REVISION; evidence: $m229Evidence"
    docker compose --env-file $m229EmptyEnv -p $m229Project -f compose.member2.formal-test.yml build
    if ($LASTEXITCODE -ne 0) { throw 'Formal acceptance image build failed' }
    $m229Started = $true
    docker compose --env-file $m229EmptyEnv -p $m229Project -f compose.member2.formal-test.yml up --abort-on-container-exit --exit-code-from acceptance acceptance
    $m229Result = $LASTEXITCODE
} finally {
    if ($m229Started) {
        $m229Container = docker compose --env-file $m229EmptyEnv -p $m229Project -f compose.member2.formal-test.yml ps -a -q acceptance
        if ($m229Container) {
            docker cp "${m229Container}:/evidence/." $m229Evidence
            if ($LASTEXITCODE -ne 0) { $m229Result = 1 }
            docker inspect $m229Container | Out-File -Encoding utf8 (Join-Path $m229Evidence 'container.json')
            $m229Log = Start-Process -FilePath docker -ArgumentList @('logs', $m229Container) -WindowStyle Hidden -Wait -PassThru `
                -RedirectStandardOutput (Join-Path $m229Evidence 'formal.stdout.log') `
                -RedirectStandardError (Join-Path $m229Evidence 'formal.stderr.log')
            if ($m229Log.ExitCode -ne 0) { $m229Result = 1 }
        }
        docker compose --env-file $m229EmptyEnv -p $m229Project -f compose.member2.formal-test.yml down --volumes --rmi local
        if ($LASTEXITCODE -ne 0) { $m229Result = 1 }
    }
    [Environment]::SetEnvironmentVariable('M2_FORMAL_REVISION', $m229OldRevision, 'Process')
    Pop-Location
    Write-Host "Formal acceptance evidence: $m229Evidence"
}
exit $m229Result
