#Requires -Version 7.2
# Generate only from the trusted build output. Never learn a baseline on a player machine.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$GameExe,
    [string[]]$Dll = @()
)
$ErrorActionPreference = 'Stop'
$game = Get-Item -LiteralPath $GameExe
if ($game.Extension -ine '.exe' -or $game.PSIsContainer) { throw 'Expected a game executable.' }
$root = $game.Directory.FullName
$target = Join-Path $root 'game-integrity.sha256'
$names = @($game.Name) + @($Dll)
if ($names.Count -gt 512) { throw 'Too many files.' }
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$lines = [Collections.Generic.List[string]]::new()
$sum = [int64]0
foreach ($item in $names) {
    $name = $item.Replace('/','\')
    if ($name -match '[:*?"<>|\x00-\x1f\x7f]' -or $name.Length -gt 1024 -or
        !($name -ieq $game.Name -or $name -imatch '\.dll$') -or !$seen.Add($name)) {
        throw "Invalid or repeated release file $name"
    }
    $path = $root
    foreach ($part in $name.Split('\')) {
        if (!$part -or $part -match '^ |[ .]$') { throw "Invalid relative name $name" }
        $path = Join-Path $path $part
        $file = Get-Item -LiteralPath $path -Force
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirected path $name" }
    }
    if ($file.PSIsContainer -or !$file.Length -or $file.Length -gt 512MB) { throw "Invalid size $name" }
    $sum += $file.Length
    if ($sum -gt 2GB) { throw 'Release verification budget exceeded.' }
    $lines.Add((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash+'  '+$name)
}
$bytes = [Text.Encoding]::UTF8.GetBytes(($lines -join [char]10)+[char]10)
if ($bytes.Length -gt 256KB) { throw 'Manifest too large.' }
$temp = Join-Path $root ([IO.Path]::GetRandomFileName())
$stream = [IO.File]::Open($temp,'CreateNew','Write','None')
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
if ([IO.File]::Exists($target)) {
    if ([IO.File]::GetAttributes($target) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected manifest.' }
    [IO.File]::Move($temp,$target,$true)
} else {
    [IO.File]::Move($temp,$target)
}
Write-Output ("Game manifest files={0} SHA256={1}" -f $names.Count,(Get-FileHash -LiteralPath $target).Hash)
