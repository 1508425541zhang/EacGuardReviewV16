$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path $root ('.verify\cloud-package-' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $work 'service'
$check = Join-Path $work 'check'
$archive = 'EacGuard-Cloud-V14.zip'
$zip = Join-Path $work $archive
# Include exactly the reference service, policies, CLI and specifications.
$parts = @('README.md','cloud\server.mjs','cloud\moderation.mjs','cloud\moderation_db.mjs',
    'cloud\live_metrics.mjs','cloud\engine_context.mjs','cloud\operations.mjs',
    'cloud\automatic_response.mjs','cloud\range_lab.mjs','cloud\range_judgment.mjs',
    'cloud\eval_features.mjs','cloud\evaluation_export.mjs',
    'tools\evaluate_behavior.mjs','BEHAVIOR-EVAL-V14.md',
    'cloud\lab_schema.mjs','cloud\lab_bridge.mjs','cloud\dual_engine.mjs','cloud\labv9_worker.py',
    'cloud\play_schema.mjs','cloud\play_input.mjs','PLAY-INPUT-V12.md',
    'cloud\review_store.mjs','cloud\review.html','cloud\review.css','cloud\review.js',
    'cloud\play_analysis.mjs','cloud\play_model.json','INTEGRATION-V13.md',
    'LABV9-V11.md','tools\enable_labv9.ps1','lab-replay.json',
    'tools\operations.mjs','OPERATIONS-V10.md',
    'cloud\diagnostics.mjs','cloud\heuristic_engine.mjs','cloud\feature_summary.mjs',
    'cloud\tpm2_quote.mjs','cloud\feature_catalog.json','cloud\policy.json','cloud\policy_baseline.json',
    'tools\moderation.mjs','MODERATION-V9.md','DIAGNOSTICS-V8.md','cloud\README.md')
foreach ($name in $parts) {
    $file = Join-Path $stage $name
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
    $inputFile = Get-Item -LiteralPath (Join-Path $root $name)
    if ($inputFile.LinkType -or $inputFile.PSIsContainer) {throw "Unexpected input $name"}
    Copy-Item -LiteralPath $inputFile.FullName -Destination $file
}
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip)
[IO.Compression.ZipFile]::ExtractToDirectory($zip,$check)
if (@(Get-ChildItem -LiteralPath $check -File -Recurse -Force).Count -ne $parts.Count) {throw 'Extra archive entries'}
foreach ($name in $parts) {
    $outputFile = Join-Path $check $name
    if ((Get-FileHash -LiteralPath $outputFile).Hash -ne
        (Get-FileHash -LiteralPath (Join-Path $root $name)).Hash) {throw "Mismatch $name"}
    if ($name -like '*.mjs' -or $name -like '*.js') {
        & node --check $outputFile
        if ($LASTEXITCODE -ne 0) {throw "Syntax check failed $name"}
    }
}
$id = & node (Join-Path $check 'tools\moderation.mjs') request-id
if ($LASTEXITCODE -ne 0 -or $id -cnotmatch '^[0-9a-f]{32}$') {throw 'Extracted CLI failed'}
$id = & node (Join-Path $check 'tools\operations.mjs') request-id
if ($LASTEXITCODE -ne 0 -or $id -cnotmatch '^[0-9a-f]{32}$') {throw 'Extracted V10 CLI failed'}
$empty = & node (Join-Path $check 'tools\evaluate_behavior.mjs')
if ($LASTEXITCODE -ne 0) {throw 'Extracted behavior evaluation CLI failed'}
$report = ($empty -join [Environment]::NewLine) | ConvertFrom-Json
if ($report.status -cne 'unverified' -or $report.enforce -isnot [bool] -or $report.enforce) {
    throw 'An empty evaluation must remain unverified with enforcement disabled'
}
$dest = Join-Path $root $archive
Copy-Item -LiteralPath $zip -Destination $dest
"PASS packaged $($parts.Count) V14 service files, verified extracted bytes and syntax, ran offline CLI ID generation and empty evaluation."
"SHA-256 $((Get-FileHash -LiteralPath $dest).Hash)"
