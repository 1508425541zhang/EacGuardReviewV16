# Build a separate Windows game with the two public keys from a local server.
# Example from V14: .\tools\stage_game_build.ps1 -PublicKeyDirectory C:\Public -Destination C:\Builds\Range01
[CmdletBinding(DefaultParameterSetName='Directory')]
param(
    [Parameter(Mandatory,ParameterSetName='Directory')][Alias('PublicKeyDir')][string]$PublicKeyDirectory,
    [Parameter(Mandatory,ParameterSetName='Files')][string]$UploadPublicPem,
    [Parameter(Mandatory,ParameterSetName='Files')][string]$PolicyPublicPem,
    [Parameter(Mandatory)][string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-LocalPath([string]$Name) {
    $path = $Name.Replace('/','\')
    if (!$path -or $path -match '^\\|^[A-Za-z]:(?!\\)|(^|\\)\.\.(\\|$)' -or
        $path -match '[\x00-\x1f%!"&^<>|*?]' -or ($path -replace '^[A-Za-z]:','').Contains(':')) {
        throw 'Use a local filesystem path without traversal, streams or command characters.'
    }
    if (![IO.Path]::IsPathRooted($path)) {
        $path = [IO.Path]::Combine($ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath,$path)
    }
    if ($path -notmatch '^[A-Za-z]:\\' -or $path -match '[\x00-\x1f%!"&^<>|*?]') {
        throw 'Only local drive paths are supported.'
    }
    foreach ($part in $path.Substring(3).Split('\')) {
        if ($part -eq '.') { continue }
        if ($part -match '[. ]$|^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9]|LPT[0-9])(\.|$)') {
            throw 'Unsafe Windows path component.'
        }
    }
    $path = [IO.Path]::GetFullPath($path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'A fixed local drive is required.' }
    if ($path.Length -gt 3) { $path = $path.TrimEnd('\') }
    return $path
}

function Confirm-LocalChain([string]$Path) {
    # Inspect the parent before trying to access anything below a junction.
    $chain = [Collections.Generic.Stack[string]]::new()
    while ($Path) {
        $chain.Push($Path)
        $Path = [IO.Path]::GetDirectoryName($Path)
    }
    foreach ($element in $chain) {
        if ([IO.File]::GetAttributes($element) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Symbolic links, junctions and other reparse points are not allowed.'
        }
    }
}

$project = Get-LocalPath ([IO.Path]::GetDirectoryName($PSScriptRoot))
if ($PSCmdlet.ParameterSetName -eq 'Directory') {
    $dir = Get-LocalPath $PublicKeyDirectory
    $UploadPublicPem = [IO.Path]::Combine($dir,'upload_public.pem')
    $PolicyPublicPem = [IO.Path]::Combine($dir,'policy_public.pem')
}
$upload = Get-LocalPath $UploadPublicPem
$policy = Get-LocalPath $PolicyPublicPem
$dest = Get-LocalPath $Destination
if ([IO.Path]::GetFileName($upload) -cne 'upload_public.pem' -or
    [IO.Path]::GetFileName($policy) -cne 'policy_public.pem') {
    throw 'Expected exactly upload_public.pem and policy_public.pem.'
}
$parent = [IO.Path]::GetDirectoryName($dest)
if (!$parent -or $dest.Length -gt 190) { throw 'Choose a new build directory with a shorter local path.' }
foreach ($path in $project,$upload,$policy,$parent) { Confirm-LocalChain $path }
try {
    [void][IO.File]::GetAttributes($dest)
    throw 'Destination already exists. Choose a new directory.'
} catch [IO.FileNotFoundException] {
    # Expected. The exclusive mkdir below is still authoritative.
}
foreach ($folder in 'src','game','sdk','tools','out','cloud','tests','client') {
    $blocked = [IO.Path]::Combine($project,$folder) + '\'
    if (($dest+'\').StartsWith($blocked,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The build directory must be separate from the project sources and outputs.'
    }
}

# Use explicit source names. Do not traverse the server directory or copy its
# keys, state, database, .env, generated SDK header or any prior build output.
$files = @(
    'build_sdk.cmd','src\eac_guard_ioctl.h',
    'game\integrity16.hpp','game\integrity16.cpp','tools\New-GameManifest.ps1',
    'game\range.cpp','game\game_session.cpp','game\game_session.hpp','game\attestation.cpp',
    'game\driver_status.hpp','game\range_relations.hpp','DRIVER-V14.md',
    'tools\eac_guard_cloud_agent.cpp','tools\collect_session.inl','tools\receipt.hpp','tools\tpm_quote.cpp',
    'sdk\local\eac_guard_local_sdk.cpp','sdk\local\eac_guard_local_sdk.h',
    'sdk\cloud\eac_guard_cloud_sdk.cpp','sdk\cloud\eac_guard_cloud_sdk.h',
    'sdk\cloud\diagnostics.inl','sdk\cloud\moderation.inl','sdk\cloud\operations.inl',
    'sdk\cloud\relations.inl','sdk\cloud\gameplay.inl','sdk\cloud\play_input.hpp',
    'sdk\cloud\cjson\cJSON.c','sdk\cloud\cjson\cJSON.h','sdk\cloud\cjson\LICENSE'
)
foreach ($file in $files) { Confirm-LocalChain ([IO.Path]::Combine($project,$file)) }
$node = Get-LocalPath (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
Confirm-LocalChain $node
$config = @{project=$project; dest=$dest; upload=$upload; policy=$policy; files=$files} | ConvertTo-Json -Compress
$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($config))
$program = @'
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { project, dest, upload, policy, files } = JSON.parse(Buffer.from('CONFIG_B64','base64').toString('utf8'));

process.on('uncaughtException', error => {
  console.error('Stage failed: ' + error.message);
  process.exitCode = 1;
});
function check(condition, reason) {
  if (!condition) throw Error(reason);
}
function regular(name, limit) {
  const info = fs.lstatSync(name);
  check(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= limit, 'Invalid or linked input file');
  const fd = fs.openSync(name, 'r');
  try {
    const opened = fs.fstatSync(fd);
    check(opened.ino === info.ino && opened.dev === info.dev && opened.nlink === 1 && opened.size === info.size,
          'Input changed during staging');
    const data = Buffer.alloc(info.size);
    check(fs.readSync(fd, data, 0, data.length, 0) === data.length, 'Incomplete input file');
    return data;
  } finally { fs.closeSync(fd); }
}
function publicParts(file) {
  const text = regular(file, 4096).toString('latin1').replace(/\r\n/g, '\n');
  const match = /^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PUBLIC KEY-----\n?$/.exec(text);
  check(match && match[0].length === text.length, 'Expected one public SPKI PEM only');
  const encoded = match[1].replace(/\n/g, '');
  const key = crypto.createPublicKey({key: Buffer.from(encoded, 'base64'), type: 'spki', format: 'der'});
  check(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength === 3072 &&
        key.export({type:'spki', format:'der'}).toString('base64') === encoded, 'Expected RSA-3072 SPKI');
  const { n, e } = key.export({format:'jwk'});
  return { MODULUS: Buffer.from(n,'base64url').toString('base64'), EXPONENT: Buffer.from(e,'base64url').toString('base64') };
}
const keys = { UPLOAD:publicParts(upload), POLICY:publicParts(policy) };
const header = ['#pragma once', '// Generated from public SPKI files for this build only.',
                '#define EG_CLOUD_UPLOAD_KEY_ID 1u', '#define EG_CLOUD_POLICY_KEY_ID 2u'];
for (const [role, parts] of Object.entries(keys)) {
  for (const [field, value] of Object.entries(parts)) {
    header.push('static const char *EG_CLOUD_' + role + '_' + field + '_B64 =', '    "' + value + '";');
  }
}
const source = files.map(rel => [rel, regular(path.join(project, rel), 4194304)]);
// This mkdir must fail on an existing path, even when a concurrent writer wins.
fs.mkdirSync(dest);
for (const rel of ['src','game','tools','sdk','sdk/local','sdk/cloud','sdk/cloud/cjson','buildtmp']) {
  fs.mkdirSync(path.join(dest,rel));
}
for (const [rel, data] of source) fs.writeFileSync(path.join(dest,rel),data,{flag:'wx'});
const keyFile = path.join(dest,'sdk/cloud/eg_cloud_public_keys.h');
const body = header.join('\n') + '\n';
fs.writeFileSync(keyFile,body,{encoding:'ascii',flag:'wx'});
check(regular(keyFile,4096).toString('ascii') === body, 'Public header verification failed');
const tmp = path.join(dest,'buildtmp');
const build = spawnSync(process.env.ComSpec, ['/d','/v:off','/c','build_sdk.cmd'], {
  cwd:dest, windowsHide:true, stdio:['ignore','inherit','inherit'],
  env:{...process.env, TEMP:tmp, TMP:tmp, USERPROFILE:tmp, APPDATA:tmp, LOCALAPPDATA:tmp}
});
check(!build.error && build.status === 0, 'Staged build failed');
for (const file of ['eac_guard_cloud_sdk.lib','eac_guard_cloud_agent.exe','eac_guard_range.exe']) {
  const binary = regular(path.join(dest,'out',file), 67108864);
  for (const [role, parts] of Object.entries(keys)) {
    check(binary.includes(parts.MODULUS) && binary.includes(parts.EXPONENT), file+' missing '+role+' public key');
  }
}
console.log('PASS isolated build and embedded upload/policy public keys in SDK, agent and game.');
'@

# Do not pass through the caller's credentials, compiler overrides or Node options.
$windows = [Environment]::GetFolderPath('Windows')
$system = [Environment]::GetFolderPath('System')
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = $node
$info.Arguments = '-'
$info.WorkingDirectory = $system
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.CreateNoWindow = $true
$info.EnvironmentVariables.Clear()
$clean = @{
    SystemRoot=$windows; windir=$windows; SystemDrive=[IO.Path]::GetPathRoot($windows).TrimEnd('\')
    ComSpec="$system\cmd.exe"; OS='Windows_NT'; PROCESSOR_ARCHITECTURE='AMD64'
    Path="$system;$windows;$system\Wbem;$system\WindowsPowerShell\v1.0"; PATHEXT='.COM;.EXE;.BAT;.CMD'
    ProgramFiles=[Environment]::GetFolderPath('ProgramFiles')
    'ProgramFiles(x86)'=[Environment]::GetFolderPath('ProgramFilesX86')
    ProgramData=[Environment]::GetFolderPath('CommonApplicationData')
    VSCMD_SKIP_SENDTELEMETRY='1'; DOTNET_CLI_TELEMETRY_OPTOUT='1'
}
foreach ($pair in $clean.GetEnumerator()) { $info.EnvironmentVariables[$pair.Key] = $pair.Value }
$process = [Diagnostics.Process]::Start($info)
try {
    $process.StandardInput.Write($program.Replace('CONFIG_B64',$encoded))
    $process.StandardInput.Close()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw 'Key validation or isolated build failed. Existing files were not overwritten.' }
} finally {
    $process.Dispose()
}
Write-Output (Join-Path $dest 'out\eac_guard_range.exe')
