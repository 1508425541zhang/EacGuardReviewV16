# V7 采集与云端功能对照

[功能目录](cloud/feature_catalog.json) · [合成报告摘要](cloud/sample-summary.json) · [本地 SDK](sdk/local/eac_guard_local_sdk.cpp) · [云 SDK](sdk/cloud/eac_guard_cloud_sdk.h) · [服务端](cloud/server.mjs) · [代理](tools/eac_guard_cloud_agent.cpp)

## 每个接口在云端能看到什么

上传的 `collection.sources` 记录 8 个常规查询和 2 个条件查询的结果。服务端校验数量、字段类型、目标和状态的一致性。`feature_summary` 提供下面的查询结果。完整目录通过 `EgCloudGetFeatureCoverage` 按需获取，包含 14 个接口、7 个能力位、55 类发现、39 个扫描阶段、15 个本地 SDK 接口和 30 个云 SDK 接口。

| 驱动接口 | 本地 SDK | 云端来源 | 摘要内容或行为 |
| --- | --- | --- | --- |
| `PING` | `EgLocalPing` | `ping` | 版本、能力位、与状态接口能力位的差异 |
| `STATUS` | `EgLocalStatus` | `status` | 驱动状态、授权标志、待处理数、打开数、自检分项和原因码 |
| `DMA_STATUS` | `EgLocalDmaStatus` | `dma` | DMA、VBS、HVCI、启动和 TPM 状态，PCIe、辅助驱动、物理内存句柄计数及风险分数 |
| `CAPTURE_STATUS` | `EgLocalCaptureStatus` | `capture` | 运行项、事件、丢失数、重复数及截断标志 |
| `HWID` | `EgLocalHwid` | `hwid` | MAC 数量与重复数、启动和 TPM 状态、与 DMA 查询的差异 |
| `SCAN` | `EgLocalScan` | `scan` | 标志、命中类别、次数、去重数、最高严重度、扫描上下文和可用的诊断计数 |
| `PROCESS_LIST` | `EgLocalGetProcesses` | `processes` | 进程行数及去重统计，比较时包括创建时间 |
| `MODULE_LIST` | `EgLocalGetKernelModules` | `modules` | 内核模块行数及去重统计 |
| `PROCESS_MODULES` | `EgLocalGetProcessModules` | `target_modules` | 启用目标详情且有受保护进程时查询，单独报告结果 |
| `PROCESS_THREADS` | `EgLocalGetProcessThreads` | `target_threads` | 与目标模块相同的启用条件，单独报告结果 |
| `PROTECT` | `EgLocalProtect` | 仅目录 | 保留原本地控制接口，采集不会调用 |
| `ENFORCE` | `EgLocalEnforce` | 仅目录 | 保留原本地控制接口，采集不会调用 |
| `PHYS_RW` | 未封装 | 仅目录 | 未增加云端调用和数据上传 |
| `READ_PROCESS` | 未封装 | 仅目录 | 未增加云端调用和数据上传 |

- `ok` 表示查询返回有效结构或非空列表。`empty` 表示扫描或列表查询成功，记录数为零。`failed` 表示查询失败。`skipped` 表示未满足目标查询条件。旧版缺少足够信息时记为 `unknown`。各状态来自客户端上报和结构校验，不能作为独立的设备证明。
- `STATUS` 是构造报告的前置条件。失败时本地直接返回 `EG_CLOUD_ERR_LOCAL_STATUS`，值为 9，原来误归为网络错误。此时服务端收不到本次报告。
- `lists` 分别统计扫描、进程、内核模块、目标模块、目标线程、运行中的捕获项、捕获事件、MAC 摘要。上限依次是 128、1024、2048、64、256、8、16、8。`at_limit` 只能表明已达容量。`omitted` 只计摘要处理时因上限而略过的旧版数据。不同页来自不同快照，仍可能出现重叠或缺项。
- `finding_types` 只列本次出现的 ID。编号 0 表示信息项。新编号归入 `unknown`。按 `feature_catalog.findings` 还原名称。未出现的类别没有可据此推断的执行结论。
- `scan_context` 仅在识别出与扫描 PID、标志一致的完成记录时，提取当时的进程数和内核模块数。它们与稍后分页取得的 `lists` 分开。`dma_age_ms` 是 DMA 最近检查时间到扫描开始时间的毫秒差，时间未知或顺序不符时为 `null`。
- `scan_stage_groups` 把扫描主流程分为 18 个主体阶段、3 个依赖进程快照的阶段、2 个依赖目标的阶段、15 个依赖内核模块快照的阶段和 1 个受扫描范围限制的阶段。`scan_context.conditions` 仅说明可推断的入口条件。没有完成记录、快照为空且无法判断原因时保留 `null`。目前驱动 ABI 没有逐阶段成功位。`diagnostics` 只解析原有诊断格式，64 位覆盖数使用十进制字符串。
- 新摘要只保留白名单数值、枚举名称和计数。原有 v1 证据仍含硬件指纹或哈希、进程名、路径、标识、地址和命中详情。紧凑传输可还原原始行，不能用作匿名化。决策输出、服务日志和显式保存的 `--json` 文件沿用原有数据范围。

## 如何使用

在项目目录运行 `.\build_sdk.cmd` 会在 `out` 生成两个 SDK 静态库和云代理。`.\tests\verify_sdk.cmd` 使用模拟设备返回、合成数据、本机回环和临时密钥验证，不需加载驱动。构建脚本按本机 VS 2022 Community x64 环境设置，测试还需要 Node.js 24。服务端需同时包含 `feature_summary.mjs` 与 `feature_catalog.json`。

默认 `EgCloudCollectEvidenceJson` 与 `EgCloudSendEvidence` 仍发送完整 v1 行。服务端升级后，可选择 `EgCloudCollectCompactEvidenceJson` 或给代理的 `collect` 追加 `--compact`。遇到完全重复的行，SDK 采用 `eacguard.cloud.evidence.v1.r1`，只引用同一数组中较早的完整行，从零编号。没有重复时继续使用 v1。服务器拒绝越界、前向引用和串联引用。先对实际收到的明文计算摘要，再还原顺序、内容、次数，最后进入原评分流程。不要把还原后重新序列化的数据用于验证原始回执。

`POST /v1/telemetry?summary=counts` 只返回统计数字和原有决策、回执。代理的紧凑模式自动使用此选项。通过 `GET /v1/evidence/ack?id=<ack_id>&catalog=1` 或 `EgCloudGetFeatureCoverage` 可按需获取完整摘要和目录。使用 `EgCloudFree` 释放 SDK 返回的 JSON。`EgCloudVerifyEvidenceAck` 校验原有签名回执，摘要和目录位于签名对象之外，只用作查询信息。

同一身份、会话和请求编号重发相同明文会复用原回执，不重复评分。改动明文后再用原编号会收到 HTTP 409，SDK 返回 `EG_CLOUD_ERR_CONFLICT`，值为 10。HTTP 400 返回 `EG_CLOUD_ERR_FORMAT`。两者均停止自动重试。重试需保留最初的明文及时间戳。默认允许 5 分钟时钟偏差，时间校验先于缓存查询。重复请求缓存默认保留 10 分钟，最多 100,000 条。回执默认保留 1 小时。摘要按提交者隔离，最多 8,192 条，随回执过期或因容量淘汰，查询不可用时返回 `null`。服务重启会清空内存缓存。没有增加数据库、外部转发或远程控制入口。
