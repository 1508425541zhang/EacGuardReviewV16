@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
if not exist ".verify\cloud-fixtures" mkdir ".verify\cloud-fixtures"
cd /d ".verify" || exit /b 1
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
set "FLAGS=/nologo /std:c++17 /utf-8 /EHsc /W4 /WX /I..\src /I..\sdk\local /I..\sdk\cloud /I..\sdk\cloud\cjson"
if /i not "%~1"=="--existing" (call ..\build_sdk.cmd || exit /b 2)
cl %FLAGS% /O2 ..\tests\file_summary.cpp /Fe:file_summary.exe || exit /b 34
file_summary.exe || exit /b 35
cl /nologo /W4 /utf-8 /std:c++17 /EHsc /I..\src /I..\sdk\local /I..\sdk\cloud /I..\sdk\cloud\cjson /analyze:only /analyze:external- /analyze:log sdk-analysis.xml ..\sdk\local\eac_guard_local_sdk.cpp ..\sdk\cloud\eac_guard_cloud_sdk.cpp ..\tools\eac_guard_cloud_agent.cpp || exit /b 6
cl %FLAGS% /O2 ..\tests\local_contract.cpp /Fe:local_contract.exe || exit /b 3
local_contract.exe || exit /b 4
copy /y ..\out\cjson.obj cjson.obj >nul || exit /b 5
cl %FLAGS% /Gy /O2 ..\tests\attestation.cpp cjson.obj /Fe:attestation_test.exe /link /OPT:REF || exit /b 37
attestation_test.exe || exit /b 38
..\out\eac_guard_range.exe --self-test
if not "%errorlevel%"=="0" exit /b 39
echo PASS V13 game host offline sampler and gameplay self-test
cl %FLAGS% /O2 /I..\game ..\tests\driver_status.cpp /Fe:driver_status.exe || exit /b 41
driver_status.exe || exit /b 42
cl %FLAGS% /O2 /I..\game ..\tests\range_relations.cpp /Fe:range_relations.exe || exit /b 43
range_relations.exe || exit /b 44
node ..\tests\range_lab.mjs || exit /b 45
node ..\tests\automatic_response.mjs || exit /b 46
node ..\tests\evaluate_behavior.mjs || exit /b 47
node ..\tests\evaluation_export.mjs || exit /b 48
cl %FLAGS% /O2 ..\tests\diagnostics_contract.cpp cjson.obj /Fe:diagnostics_contract.exe || exit /b 18
diagnostics_contract.exe || exit /b 19
node ..\tests\diagnostics_store.mjs || exit /b 20
node ..\tests\moderation_store.mjs || exit /b 24
node ..\tests\moderation_restart.mjs || exit /b 25
node ..\tests\engine_context.mjs || exit /b 26
node ..\tests\operations_store.mjs || exit /b 27
node ..\tests\relations_schema.mjs || exit /b 28
node ..\tests\dual_engine.mjs || exit /b 29
cl %FLAGS% /O2 ..\tests\play_sampler.cpp /Fe:play_sampler.exe || exit /b 30
play_sampler.exe || exit /b 31
node ..\tests\play_cases.mjs || exit /b 32
node ..\tests\play_store.mjs || exit /b 33
node ..\tests\play_analysis.mjs || exit /b 36
node ..\tests\review_store.mjs || exit /b 40
cl %FLAGS% /O2 ..\tests\cloud_json_smoke.cpp ..\out\eac_guard_cloud_sdk.lib winhttp.lib bcrypt.lib crypt32.lib /Fe:cloud_fixture.exe || exit /b 8
for %%C in (ok empty skipped no-pid failed dups compact compact-single all-arrays status-failure) do (
    cloud_fixture.exe cloud-fixtures\%%C.json %%C || exit /b 9
)
echo PASS native cloud builder, 10 modes and balanced row releases
node ..\tests\feature_catalog.mjs || exit /b 10
dumpbin /nologo /linkermember:1 ..\out\eac_guard_cloud_sdk.lib >cloud-exports.txt || exit /b 21
dumpbin /nologo /linkermember:1 ..\out\eac_guard_local_sdk.lib >local-exports.txt || exit /b 22
node ..\tests\check_sdk_exports.mjs || exit /b 23
node ..\tests\feature_summary_tests.mjs || exit /b 11
cl %FLAGS% /Gy /O2 ..\tests\agent_contract.cpp cjson.obj /Fe:agent_contract.exe /link /OPT:REF || exit /b 15
agent_contract.exe > agent-mocks.txt 2>&1 || (type agent-mocks.txt & exit /b 16)
findstr /C:"PASS agent collect" agent-mocks.txt || exit /b 16
findstr /C:"PASS V8 agent diagnostics" agent-mocks.txt || exit /b 16
node ..\tests\cloud_loopback.mjs || exit /b 17
exit /b 0
