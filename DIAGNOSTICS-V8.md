# EacGuard V8 云端诊断接口

## 选择数据

V8 增加 12 个公开函数和 9 条 HTTP 路由。V7 的 30 个云 SDK 函数和 15 个本地接口仍可使用。原有 `collect`、`--compact`、策略、心跳和任务不会开启新采集。新增的 `EG_CLOUD_DIAGNOSTICS` 需要零初始化并设置 `Size=sizeof(EG_CLOUD_DIAGNOSTICS)`。`Groups` 由调用方本地选择，至少一组，用按位或组合。未选择的组不序列化。

| 组 | 结构字段 | 值和来源 |
| --- | --- | --- |
| `EG_DIAG_PLATFORM` | `Architecture`、`CpuBucket`、`RamGiBBucket` | SDK 可在本地读取。架构限 x86、x64、ARM、ARM64、其他。逻辑处理器数量向下取 2 的幂，范围 1–256。物理内存以 GiB 分档，范围 1–1024 |
| `EG_DIAG_MEMORY` | `LoadPercent`、`AvailableGiBBucket` | SDK 可在本地读取。内存负载向下取 10 的倍数，范围 0–100。可用内存按 GiB 向下取 2 的幂，上限 1024，不到 1 GiB 记为 0 |
| `EG_DIAG_PERFORMANCE` | `CollectionMs`、`UploadMs`、`QueueDepth` | 调用方提供已完成的采集、上传耗时，各 0–3,600,000 毫秒，队列深度 0–1,000,000 |
| `EG_DIAG_RELIABILITY` | `Successful`、`Failed`、`Retries`、`LastErrorCode` | 调用方按同一统计周期提供三项计数，各 0–1,000,000，最后错误码 0–65,535 |

所有字段均为无符号整数。平台组使用头文件的 `EG_DIAG_ARCH_*` 常量，由 SDK 转换成枚举字符串。所选组内所有字段都要有效。未测量的可选组应省略，不能把缺失数据当成零。此协议不提供自由文本、设备序列号、账号、进程路径、命令行或内存内容字段。历史 v1 证据接口的采集范围保持原样。

## 12 个函数

| 函数 | HTTP 请求 | 作用 |
| --- | --- | --- |
| `EgCloudReadRuntimeDiagnostics` | 本地 | 读取所选平台或内存组，重新初始化整个输出结构，不联网。应先采样，再填写调用方计数 |
| `EgCloudSealDiagnostics` | 本地 | 校验、生成请求编号和时间戳、封装为 EGC1，返回密文 |
| `EgCloudPostDiagnostics` | `POST /v1/diagnostics` | 上传密文，重试可以复用同一封包 |
| `EgCloudSendDiagnostics` | 封装后调用上述 POST | 一次完成封装和发送，每次新调用生成新的请求编号 |
| `EgCloudGetFeatureCatalog` | `GET /v1/features/catalog` | 无需已有回执即可查询接口与功能目录 |
| `EgCloudGetDiagnosticCatalog` | `GET /v1/diagnostics/catalog` | 获取字段、枚举、分档及大小限制 |
| `EgCloudGetDiagnosticReceipt` | `GET /v1/diagnostics/receipt?id=…` | 本身份的单条诊断回执 |
| `EgCloudListDiagnosticReceipts` | `GET /v1/diagnostics/receipts` | 本身份最近 50 条有效回执，按新到旧排列 |
| `EgCloudGetDiagnosticSummary` | `GET /v1/diagnostics/summary` | 最近 50 条有效报告的分组覆盖数，以及含失败、重试、队列积压的报告数 |
| `EgCloudDeleteDiagnostics` | `POST /v1/diagnostics/delete` | 删除自己的报告，正文仅提交 `report_id` |
| `EgCloudGetTaskSummary` | `GET /v1/session/task-summary?session_id=…` | 查看待领取、已下发、过期和撤销数量 |
| `EgCloudGetTaskStatus` | `GET /v1/session/task-status?session_id=…&task_id=…` | 查看任务状态和时间。无参数回显，不会导致任务出队 |

任务接口要求会话所有者的玩家访问令牌，已下发不表示客户端执行成功。其他新路由接受玩家令牌或静态遥测令牌。共用同一个静态令牌的客户端共享诊断记录范围。需要逐个区分时使用单独的身份。返回的 JSON 和密文缓冲区由调用方通过 `EgCloudFree` 释放。调用方还应在使用后清理自己的采样结构。

## 集成

SDK 压缩包内的 `include` 是头文件目录。链接 `lib/eac_guard_cloud_sdk.lib`、`lib/eac_guard_local_sdk.lib` 和 Windows 的 `winhttp.lib`、`bcrypt.lib`、`crypt32.lib`。参考 [C++ 调用示例](examples/diagnostic_report.cpp)。示例只定义函数，调用方决定提交的服务地址、身份凭据及字段组。业务统计必须来自实际测量。

源码项目可用 `.\build_sdk.cmd` 编译。云端需要同步使用 V8 的 `cloud/server.mjs`、`cloud/diagnostics.mjs` 以及更新的 `cloud/feature_catalog.json`，并保留 V7 服务依赖。云端的上传私钥必须与 SDK 内置公钥匹配。压缩包内没有私钥。联调使用临时密钥，与运行环境分离。

代理新增 `diagnostics`、`diagnostic-list`、`diagnostic-summary` 和 `diagnostic-delete`。均要求显式的 `--url` 和 `--token`。上报时还要选择 `--platform`、`--memory` 中至少一项，删除时要求 `--report-id`。新增诊断命令拒绝 `--json` 和 `--out`。代理参数可能出现在命令行历史中，正式集成可由应用直接调用 SDK 并在内存中传递令牌。性能、可靠性组由 SDK 调用方填写。

## 加密、缓存与错误

- 报告使用 `eacguard.diagnostics.v1`，通过已有 EGC1 信封上传。SDK 使用 AES-256-GCM 加密数据，以 RSA-OAEP/SHA-256 封装每次生成的数据密钥。诊断提交不使用通用的 JSON 请求接口。新增请求对非回环地址要求 HTTPS，并使用 [WinHTTP 的禁止自动重定向选项](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags)。
- 云端会在内存中解密，以完成校验和计算。完整报告的缓存副本采用密文，另存身份范围、请求和回执编号、摘要、时间、组名以及包含失败、重试、排队的三个指示值。回执只含接受与重复标志、报告编号、组名和接收与过期时间。诊断回执没有 v1 证据回执的独立签名。没有新增原始指标回读、数据库持久化或评分路径。
- 每个信封最多 16 KiB，时间偏差最多 5 分钟，最多缓存 2,048 条，有效期 15 分钟，服务重启会清空内存数据。删除、过期、淘汰时清零缓存密文。服务对访问时的过期时间进行检查，空闲时每 15 秒清理一次。托管运行时的临时字符串不保证能立即擦除。
- 相同身份、请求编号和明文字节在有效期内复用回执。相同编号对应不同内容返回 HTTP 409。主动删除后，在旧时间戳有效期内保留身份与请求编号的组合摘要，拦截迟到的原请求。此索引最多 2,048 条，重启或容量淘汰后不再提供该保护。
- `EG_CLOUD_ERR_NOT_FOUND` 为 11，表示无记录或不可见。`EG_CLOUD_ERR_LOCAL_METRICS` 为 12，表示本地采样失败。`EG_CLOUD_ERR_EXPIRED` 为 13，表示 HTTP 410，例如访问过期会话或重发刚删除的报告。HTTP 409 仍返回 `EG_CLOUD_ERR_CONFLICT`。
- Windows 采样使用 [GetNativeSystemInfo](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getnativesysteminfo) 和 [GlobalMemoryStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-globalmemorystatusex)。内存信息反映采样时的状态，不能当作固定设备标记。
