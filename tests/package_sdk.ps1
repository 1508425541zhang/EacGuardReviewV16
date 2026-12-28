$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path $root ('.verify\package-' + [guid]::NewGuid().ToString('N'))
$stage = Join-Path $work 'sdk'
$check = Join-Path $work 'check'
$archive = 'EacGuard-SDK-V16-x64.zip'
$zip = Join-Path $work $archive
$parts = [ordered]@{
    'README.md' = 'README.md'
    'bin\eac_guard_range.exe' = 'out\eac_guard_range.exe'
    'bin\game-integrity.sha256' = 'out\game-integrity.sha256'
    'include\integrity16.hpp' = 'game\integrity16.hpp'
    'src\integrity16.cpp' = 'game\integrity16.cpp'
    'tools\New-GameManifest.ps1' = 'tools\New-GameManifest.ps1'
    'bin\eac_guard_cloud_agent.exe' = 'out\eac_guard_cloud_agent.exe'
    'include\game_session.hpp' = 'game\game_session.hpp'
    'include\driver_status.hpp' = 'game\driver_status.hpp'
    'include\range_relations.hpp' = 'game\range_relations.hpp'
    'DRIVER-V14.md' = 'DRIVER-V14.md'
    'lib\eac_guard_session.lib' = 'out\eac_guard_session.lib'
    'INTEGRATION-V13.md' = 'INTEGRATION-V13.md'
    'include\eac_guard_cloud_sdk.h' = 'sdk\cloud\eac_guard_cloud_sdk.h'
    'include\play_input.hpp' = 'sdk\cloud\play_input.hpp'
    'examples\play_input_example.cpp' = 'examples\play_input_example.cpp'
    'PLAY-INPUT-V12.md' = 'PLAY-INPUT-V12.md'
    'include\eac_guard_local_sdk.h' = 'sdk\local\eac_guard_local_sdk.h'
    'include\eac_guard_ioctl.h' = 'src\eac_guard_ioctl.h'
    'lib\eac_guard_cloud_sdk.lib' = 'out\eac_guard_cloud_sdk.lib'
    'lib\eac_guard_local_sdk.lib' = 'out\eac_guard_local_sdk.lib'
    'examples\diagnostic_report.cpp' = 'examples\diagnostic_report.cpp'
    'examples\moderation_preview.cpp' = 'examples\moderation_preview.cpp'
    'examples\operations_example.cpp' = 'examples\operations_example.cpp'
    'licenses\cJSON-LICENSE.txt' = 'sdk\cloud\cjson\LICENSE'
    'feature_catalog.json' = 'cloud\feature_catalog.json'
    'DIAGNOSTICS-V8.md' = 'DIAGNOSTICS-V8.md'
    'MODERATION-V9.md' = 'MODERATION-V9.md'
    'OPERATIONS-V10.md' = 'OPERATIONS-V10.md'
    'LABV9-V11.md' = 'LABV9-V11.md'
    'examples\relations_example.cpp' = 'examples\relations_example.cpp'
}
foreach($entry in $parts.GetEnumerator()) {
    $file = Join-Path $stage $entry.Key
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
    $inputFile = Get-Item -LiteralPath (Join-Path $root $entry.Value)
    if ($inputFile.LinkType -or $inputFile.PSIsContainer) {throw "Unexpected input $($entry.Value)"}
    Copy-Item -LiteralPath $inputFile.FullName -Destination $file
}
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip)
[IO.Compression.ZipFile]::ExtractToDirectory($zip,$check)
if (@(Get-ChildItem -LiteralPath $check -File -Recurse -Force).Count -ne $parts.Count) {throw 'Extra archive entries'}
foreach($entry in $parts.GetEnumerator()) {
    if ((Get-FileHash -LiteralPath (Join-Path $root $entry.Value)).Hash -ne
        (Get-FileHash -LiteralPath (Join-Path $check $entry.Key)).Hash) {throw "Mismatch $($entry.Key)"}
}
Push-Location $check
try {
    @'
#include "examples/diagnostic_report.cpp"
#include "examples/moderation_preview.cpp"
#include "examples/operations_example.cpp"
#include "examples/relations_example.cpp"
#include "examples/play_input_example.cpp"
#include "game_session.hpp"
#include "driver_status.hpp"
#include "range_relations.hpp"
template<class Call, class... Args>
bool RejectsEmpty(Call call, Args... args) {
    char* reply=nullptr;
    unsigned bytes=1;
    const int rc=call(nullptr,nullptr,args...,&reply,&bytes);
    if (reply) { EgCloudFree(reply); return false; }
    return rc==EG_CLOUD_ERR_PARAM && bytes==0;
}
int main() {
    eg13::GameSession session;
    if (session.active() || session.stats().sent) return 12;
    eg14::RangeRelations observations;
    eg14::RangeGraph graph{};
    static_assert(sizeof(eg13::SessionStats)==13*sizeof(unsigned));
    if (observations.take(graph) || session.rangeStats().rangeGraphs ||
        session.rangeStats().predictions || !session.stopped()) return 13;
    if (eg14::driver::onQueryFailure(ERROR_INVALID_DATA)!=eg14::driver::Status::incompatible) return 14;
    char* json=nullptr;
    unsigned size=1;
    const auto rc=SubmitTimingReport(nullptr,nullptr,1,2,0,false,&json,&size);
    if (rc!=EG_CLOUD_ERR_PARAM || json || size) return 1;
    HeartbeatPreview preview;
    preview.requestId[0]='x';
    preview.bytes=1;
    if (PreviewHeartbeatChallenge(nullptr,nullptr,nullptr,preview)!=EG_CLOUD_ERR_PARAM ||
        preview.requestId[0] || preview.json || preview.bytes) return 2;
    char shortId[32]={'x'};
    if (EgCloudCreateActionRequestId(shortId,sizeof(shortId))!=EG_CLOUD_ERR_PARAM || shortId[0]) return 3;
    AccountContext views;
    views.accountBytes=views.contextBytes=1;
    if (ReadLocalPageCounts(nullptr)!=EG_CLOUD_ERR_PARAM ||
        QueryAccountContext(nullptr,nullptr,nullptr,views)!=EG_CLOUD_ERR_PARAM ||
        views.account || views.context || views.accountBytes || views.contextBytes) return 4;
    if (!RejectsEmpty(EgCloudAdminWhoAmI) || !RejectsEmpty(EgCloudAdminListRoles) ||
        !RejectsEmpty(EgCloudAdminListAudit) || !RejectsEmpty(EgCloudAdminListProposals) ||
        !RejectsEmpty(EgCloudAdminQueryAudit,nullptr) ||
        !RejectsEmpty(EgCloudAdminGetAccount,nullptr) ||
        !RejectsEmpty(EgCloudAdminGetHeuristicContext,nullptr)) return 5;
    if (!RejectsEmpty(EgCloudAdminProposeAction,nullptr) ||
        !RejectsEmpty(EgCloudAdminApproveProposal,nullptr,nullptr,nullptr) ||
        !RejectsEmpty(EgCloudAdminRejectProposal,nullptr,nullptr,nullptr) ||
        !RejectsEmpty(EgCloudAdminCancelProposal,nullptr,nullptr,nullptr)) return 6;
    if (EgCloudReadPageMetrics(nullptr)!=EG_CLOUD_ERR_PARAM ||
        !RejectsEmpty(EgCloudSendPageMetrics,nullptr,nullptr,nullptr) ||
        !RejectsEmpty(EgCloudGetPageMetrics,nullptr) ||
        !RejectsEmpty(EgCloudDeletePageMetrics,nullptr)) return 7;
    if (!RejectsEmpty(EgCloudSubmitRelations,nullptr,nullptr,nullptr) ||
        !RejectsEmpty(EgCloudGetRelations,nullptr) ||
        !RejectsEmpty(EgCloudDeleteRelations,nullptr) ||
        !RejectsEmpty(EgCloudAdminGetEngineStatus) ||
        SendRelationSample(nullptr,nullptr,nullptr,nullptr,nullptr,&json,&size)!=EG_CLOUD_ERR_PARAM ||
        json || size) return 8;
    if (!RejectsEmpty(EgCloudSubmitPlayInput,nullptr,nullptr,nullptr) ||
        !RejectsEmpty(EgCloudGetPlayInput,nullptr) ||
        !RejectsEmpty(EgCloudDeletePlayInput,nullptr)) return 9;
    GameTelemetry game(nullptr,10);
    if (game.begin(true,true,false,0,0)!=eg::play::Status::Paused) return 10;
    eg::play::Sampler sampler(10);
    constexpr eg::play::Gate gate{true,true,true,false};
    EG_CLOUD_PLAY_BATCH batch{};
    if (sampler.start(0,gate)!=eg::play::Status::Ok ||
        sampler.feed(1,gate,{2,-3,0,1,eg::play::Jump})!=eg::play::Status::Ok ||
        sampler.tick(1000,gate)!=eg::play::Status::Ok ||
        !sampler.take(gate,batch) || batch.FrameCount!=25 ||
        batch.Frames[0].ActionsPressed!=eg::play::Jump || batch.Frames[24].Mouse!=1) return 11;
    return 0;
}
'@ | Set-Content -LiteralPath consumer.cpp -Encoding ascii
    @'
@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cl /nologo /MT /std:c++17 /EHsc /utf-8 /W4 /WX /Iinclude consumer.cpp lib\eac_guard_session.lib lib\eac_guard_cloud_sdk.lib lib\eac_guard_local_sdk.lib winhttp.lib bcrypt.lib crypt32.lib psapi.lib tbs.lib /Fe:consumer.exe || exit /b 2
consumer.exe || exit /b 3
bin\eac_guard_range.exe --self-test
if not "%errorlevel%"=="0" exit /b 4
'@ | Set-Content -LiteralPath consumer.cmd -Encoding ascii
    & (Join-Path $check 'consumer.cmd')
    if ($LASTEXITCODE -ne 0) {throw "Consumer validation failed $LASTEXITCODE"}
} finally { Pop-Location }
$dest=Join-Path $root $archive
Copy-Item -LiteralPath $zip -Destination $dest
$hash = (Get-FileHash -LiteralPath $dest).Hash
"PASS packaged $($parts.Count) files, verified extracted bytes, linked five examples and the V14 worker, checked the game self-test, range and driver headers and the ten-slot input contract."
"SHA-256 $hash"
