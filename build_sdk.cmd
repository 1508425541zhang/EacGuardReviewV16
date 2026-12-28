@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not exist out mkdir out
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || goto failed
)
set "FLAGS=/nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /Isrc /Isdk\local /Isdk\cloud /Isdk\cloud\cjson"
cl %FLAGS% /c sdk\local\eac_guard_local_sdk.cpp /Fo:out\local.obj || goto failed
lib /nologo /OUT:out\eac_guard_local_sdk.lib out\local.obj || goto failed
cl /nologo /utf-8 /O2 /W3 /TC /c sdk\cloud\cjson\cJSON.c /Fo:out\cjson.obj || goto failed
cl %FLAGS% /c sdk\cloud\eac_guard_cloud_sdk.cpp /Fo:out\cloud.obj || goto failed
lib /nologo /OUT:out\eac_guard_cloud_sdk.lib out\cloud.obj out\cjson.obj || goto failed
cl %FLAGS% tools\eac_guard_cloud_agent.cpp /Fo:out\agent.obj /Fe:out\eac_guard_cloud_agent.exe out\eac_guard_local_sdk.lib out\eac_guard_cloud_sdk.lib winhttp.lib bcrypt.lib crypt32.lib || goto failed
echo PASS built local and cloud static libraries and linked agent. No device or network access.
cl %FLAGS% /Itools /c game\game_session.cpp /Fo:out\game_session.obj || goto failed
cl %FLAGS% /Itools /c game\attestation.cpp /Fo:out\attestation.obj || goto failed
lib /nologo /OUT:out\eac_guard_session.lib out\game_session.obj out\attestation.obj || goto failed
cl %FLAGS% /c game\integrity16.cpp /Fo:out\integrity16.obj || goto failed
cl %FLAGS% game\range.cpp /Fo:out\range.obj /Fe:out\eac_guard_range.exe out\integrity16.obj out\game_session.obj out\attestation.obj out\eac_guard_local_sdk.lib out\eac_guard_cloud_sdk.lib winhttp.lib bcrypt.lib crypt32.lib tbs.lib psapi.lib user32.lib gdi32.lib /link /SUBSYSTEM:WINDOWS || goto failed
rem The stock game ships as one EXE. For a DLL distribution use tools\New-GameManifest.ps1 on the final release set.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $exe=Get-Item -LiteralPath '.\out\eac_guard_range.exe'; $m=Join-Path $exe.DirectoryName 'game-integrity.sha256'; $sha=[Security.Cryptography.SHA256]::Create(); $line=[BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($exe.FullName))).Replace('-','')+'  '+$exe.Name+[char]10; if(Test-Path -LiteralPath $m){if((Get-Item -Force -LiteralPath $m).LinkType){throw 'Linked manifest'}}; [IO.File]::WriteAllText($m,$line,[Text.Encoding]::ASCII)" || goto failed
echo PASS V16 linked game, session, diagnostics, optional TPM and game integrity.
popd
exit /b 0
:failed
popd
exit /b 1
