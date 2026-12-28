@echo off
setlocal
cd /d "%~dp0.."
set "VS=C:\Program Files\Microsoft Visual Studio\2022\Community"
if not exist "%VS%\VC\Auxiliary\Build\vcvars64.bat" set "VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cl /nologo /EHsc /O2 /W3 /utf-8 /I"src" /I"sdk\local" /I"sdk\cloud" /Fe:"out\cloud_json_smoke.exe" /Fo:"out\cloud_json_smoke.obj" "tests\cloud_json_smoke.cpp" "out\eac_guard_cloud_sdk.lib" bcrypt.lib winhttp.lib crypt32.lib
if errorlevel 1 exit /b 1
out\cloud_json_smoke.exe out\cloud_json_smoke.json
exit /b %errorlevel%
