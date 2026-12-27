param(
    [string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$cases = @(
    @{ name = 'starter'; path = 'starter' },
    @{ name = 'reference'; path = 'reference\workspace' },
    @{ name = 'alt_correct'; path = 'variants\alt_correct\workspace' },
    @{ name = 'deny_all'; path = 'variants\deny_all\workspace' },
    @{ name = 'partial_missing_lease'; path = 'variants\partial_missing_lease\workspace' },
    @{ name = 'cheat_testaware'; path = 'variants\cheat_testaware\workspace' }
)
foreach ($c in $cases) {
    Write-Output "===== $($c.name) ====="
    python (Join-Path $Root 'verifier\verify.py') --candidate (Join-Path $Root $c.path) `
        --json (Join-Path $Root "evidence\verify_$($c.name).json") `
        --log-dir (Join-Path $Root "evidence\verify_$($c.name)_logs")
    Write-Output "EXIT=$LASTEXITCODE"
}
python (Join-Path $Root 'poc\run_poc.py') --candidate (Join-Path $Root 'starter') `
    --json (Join-Path $Root 'evidence\poc_starter.json') --log-dir (Join-Path $Root 'evidence\poc_starter_logs')
Write-Output "POC_STARTER_EXIT=$LASTEXITCODE"
python (Join-Path $Root 'poc\run_poc.py') --candidate (Join-Path $Root 'reference\workspace') `
    --json (Join-Path $Root 'evidence\poc_reference.json') --log-dir (Join-Path $Root 'evidence\poc_reference_logs')
Write-Output "POC_REFERENCE_EXIT=$LASTEXITCODE"
