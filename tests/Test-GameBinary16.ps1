#Requires -Version 7.2
# Read the release set and exercise only the offline verification mode.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'out'
$exe = 'eac_guard_range.exe'
$manifest = 'game-integrity.sha256'
$scratch = Join-Path $root ('obj\verify-release\'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
New-Item -ItemType Directory -Path "$root\reports" -Force | Out-Null
$report = [Collections.Generic.List[string]]::new()
$pin = (Get-FileHash -LiteralPath "$out\$manifest").Hash
$gameHash = (Get-FileHash -LiteralPath "$out\$exe").Hash
$report.Add("SHA256 $gameHash  $exe")
$report.Add("SHA256 $pin  $manifest")
function Test-ReleaseIntegrity([string]$Folder,[string]$Label,[string]$ExpectedPin,[int]$Code,[string]$Pattern) {
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = Join-Path $Folder $exe
    $psi.Arguments = '--verify-integrity'
    $psi.WorkingDirectory = $Folder
    $psi.RedirectStandardOutput = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    [void]$psi.Environment.Remove('EG_GAME_MANIFEST_SHA256')
    if ($ExpectedPin) { $psi.Environment['EG_GAME_MANIFEST_SHA256'] = $ExpectedPin }
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $text = $p.StandardOutput.ReadToEnd().Trim()
        $p.WaitForExit()
        if ($p.ExitCode -ne $Code -or $text -notmatch $Pattern) {
            throw "$Label exit=$($p.ExitCode) $text"
        }
        $report.Add("PASS $Label exit=$Code  $text")
    } finally { $p.Dispose() }
}
try {
    Test-ReleaseIntegrity $out 'build manifest' '' 0 '^verified files=1 modules=1 sections=[1-9]'
    Test-ReleaseIntegrity $out 'pinned release' $pin 0 '^verified files=1 modules=1 sections=[1-9]'
    Test-ReleaseIntegrity $out 'invalid pin' 'invalid' 2 '^incomplete '
    Test-ReleaseIntegrity $out 'another manifest' ('F'*64) 3 '^mismatch '
    Copy-Item -LiteralPath "$out\$exe" -Destination $scratch
    Test-ReleaseIntegrity $scratch 'missing manifest' '' 2 '^incomplete '
    [IO.File]::WriteAllText("$scratch\$manifest",('0'*64)+'  '+$exe+[char]10)
    Test-ReleaseIntegrity $scratch 'wrong file hash' '' 3 '^mismatch '
    & "$root\tools\New-GameManifest.ps1" -GameExe "$scratch\$exe" | Out-Null
    if ((Get-FileHash -LiteralPath "$scratch\$manifest").Hash -ne $pin) { throw 'Manifest generation mismatch' }
    Test-ReleaseIntegrity $scratch 'regenerated trusted manifest' $pin 0 '^verified '
    if ((Get-FileHash -LiteralPath "$out\$manifest").Hash -ne $pin -or
        (Get-FileHash -LiteralPath "$out\$exe").Hash -ne $gameHash) { throw 'Release changed' }
} catch {
    $report.Add("FAIL $($_.Exception.Message)")
    throw
} finally {
    $report | Set-Content "$root\reports\game-binary16.txt" -Encoding utf8
    $report | Write-Output
}
