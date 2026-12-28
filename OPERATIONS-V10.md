# V10 具名管理员、操作审计与启发式分析

V10 增加 15 个 C 接口，共 67 个云端函数。原有命令和评分逻辑保留。新增服务端模块分别处理具名权限与审批、短时页统计和启发式分析视图。参考环境为 Windows x64、Node.js 24.22.3 和 Visual Studio 2022。

## 身份与权限

在服务端把 `EG_CLOUD_STAFF` 配置为 JSON 数组。每项包含 `id`、`role` 和 `token`，可以用非空的 `players` 数组限制可处理的账号。省略 `players` 意味着可处理所有配置账号。每名人员应有独立 ID 和令牌。操作和复核应由不同人员承担。

以下模板仅演示结构。`<…>` 代表需要从受保护配置注入的独立随机令牌。模板没有可用凭据。

```json
[
  {"id":"operator-01","role":"operator","token":"<operator-token>","players":["player-01"]},
  {"id":"supervisor-01","role":"supervisor","token":"<supervisor-token>","players":["player-01"]},
  {"id":"analyst-01","role":"analyst","token":"<analyst-token>","players":["player-01"]},
  {"id":"auditor-01","role":"auditor","token":"<auditor-token>","players":["player-01"]}
]
```

- 支持最多 128 个具名身份。ID 由 2 至 48 个 ASCII 字母、数字、点、下划线或连字符组成，首位为字母，忽略大小写判重。系统保留 `system`、`unknown` 及 `legacy.` 前缀。
- 每个令牌为 32 至 256 个可打印、非空格 ASCII 字符。拒绝与其他人员、旧管理员、遥测凭据或已配置玩家密码重复的值。配置错误会阻止启动。变更配置须重启参考服务。
- `players` 最多指定 512 个已配置的 `player_id`。范围同时用于账号查询、分析、提议、审批、撤销、队列和审计。范围受限的审计员看不到未关联账号的全局事件。
- 没有配置具名身份时，具名接口拒绝访问。原有管理令牌、普通玩家和静态遥测令牌都不会自动取得新权限。

| 权限 | 操作员 operator | 分析员 analyst | 审计员 auditor | 主管 supervisor |
| --- | --- | --- | --- | --- |
| 查看本人权限和角色目录 | 是 | 是 | 是 | 是 |
| 查看账号状态和观察计数 | 是 | 是 | 是 | 是 |
| 查看完整动作号、原因和最近 20 条账号历史 | 否 | 否 | 是 | 是 |
| 查看启发式上下文 | 否 | 是 | 否 | 是 |
| 查看提议队列 | 仅本人 | 否 | 是 | 是 |
| 发起提议及取消本人提议 | 是 | 否 | 否 | 是 |
| 批准或驳回他人提议 | 否 | 否 | 否 | 是 |
| 撤销已生效的 V9 管控动作 | 否 | 否 | 否 | 是 |
| 查询操作审计 | 否 | 否 | 是 | 是 |

### 与 V9 的关系

新流程由操作员或主管提交，另一名主管复核。主管不能批准或驳回自己提交的提议。同一账号允许多个提议并存，批准时重新校验当前有效规则，重复生效的同类同范围动作会被拒绝。

**双人审批仅覆盖新的提议流程。** 为兼容 V9，原 `EG_CLOUD_MODERATOR_TOKEN` 可直接调用旧管理写接口。旧 `EG_CLOUD_ADMIN_TOKEN` 仍可执行旧封禁、解封和任务命令。部署时如果需要所有新规则都走复核流程，可不提供 V9 直接写令牌，并在受控管理入口限制旧路由。具名主管可以按动作 ID 直接终止其范围内的有效 V9 规则。V9 之前的封禁仍由原解封命令管理。

新流程使用 [V9 动作和范围定义](MODERATION-V9.md)，包括观察、单项限制、停权、封禁、指定会话要求。强制要求仅在原有服务端检查范围内执行。没有添加客户端远程执行能力。

## 命令行

云端包内运行 `node .\tools\operations.mjs`。先通过受控环境注入服务根地址 `EG_MODERATION_URL` 和当前人员的单个 `EG_CLOUD_STAFF_TOKEN`。不要给客户端分发人员配置和管理凭据。远程连接使用 HTTPS，明文 HTTP 仅允许本机回环。管理写入不会跟随重定向或自动重试。

以下 PowerShell 示例以已配置的测试账号和不同人员的独立终端为前提。每个写操作生成一个新请求 ID。对同一写操作重试时保留相同参数和 ID。

```powershell
$tool = '.\tools\operations.mjs'
node $tool me
node $tool roles
node $tool account player-01
$id = node $tool request-id
node $tool propose player-01 observe 600000 CASE_REVIEW $id
```

提议只进入待审队列。主管通过 `queue` 查看目标、原因、时长和范围。在另一身份下按实际返回的提议号执行复核。

```powershell
$tool = '.\tools\operations.mjs'
node $tool queue
node $tool context player-01
$review = node $tool request-id
node $tool approve $proposalId REVIEW_ACCEPTED $review
node $tool audit
```

`reject` 驳回他人的提议，`cancel` 取消自己的提议，参数与 `approve` 相同。撤销生效的动作使用 `revoke <player> <action_id> <reason_code> <request_id>`。

## HTTP 与 SDK 对照

前 11 个管理函数以 `/v1/admin/ops/` 为统一路径前缀。所有查询携带当前人员的 Bearer 令牌。玩家接口使用本人的会话访问令牌。

| SDK | HTTP | 返回或参数 |
| --- | --- | --- |
| `EgCloudAdminWhoAmI` | GET `me` | 本人 ID、角色、账号范围和权限 |
| `EgCloudAdminListRoles` | GET `roles` | 权限矩阵与提议有效期 |
| `EgCloudAdminListAudit` | GET `audit` | 最近审计记录 |
| `EgCloudAdminQueryAudit` | GET `audit` 带筛选参数 | 操作人、账号、操作、游标和条数 |
| `EgCloudAdminListProposals` | GET `queue` | 当前权限内的待审提议 |
| `EgCloudAdminGetAccount` | GET `account?player_id=…` | 规则、观察统计以及按角色开放的近期历史 |
| `EgCloudAdminGetHeuristicContext` | GET `context?player_id=…` | 最新有效分析，无有效数据返回 `context=null` |
| `EgCloudAdminProposeAction` | POST `propose` | 沿用 `EG_CLOUD_MODERATION_ACTION`，返回 `proposal.proposal_id` |
| `EgCloudAdminApproveProposal` | POST `approve` | 批准并返回 `action.action_id` |
| `EgCloudAdminRejectProposal` | POST `reject` | 驳回他人提议 |
| `EgCloudAdminCancelProposal` | POST `cancel` | 取消自己的提议 |
| `EgCloudReadPageMetrics` | 仅本地 | 调用时读取系统页面统计 |
| `EgCloudSendPageMetrics` | POST `/v1/session/page-metrics` | 封装调用者提供的五个数值，单次加密提交 |
| `EgCloudGetPageMetrics` | GET `/v1/session/page-metrics?session_id=…` | 查看本人当前有效的采样 |
| `EgCloudDeletePageMetrics` | POST `/v1/session/page-metrics/delete` | 请求仅含 `session_id`，移除采样及分析视图中的内存统计 |

已有 `EgCloudAdminRevokeAction` 可使用主管令牌。服务同时支持 `POST /v1/admin/ops/revoke` 和原 `POST /v1/admin/moderation/revoke`。管理请求使用扁平 UTF-8 JSON，最大 4096 字节。复核体仅有 `proposal_id`、`reason_code`、`request_id`。提议号以 `pr_` 开头，随后为 24 个小写十六进制字符。请求号沿用 V9 的 32 位小写十六进制格式。原生返回缓冲区使用 `EgCloudFree` 释放。

## 操作审计

审计流包含服务端递增的 `seq`、时间、操作人、角色、动作、结果，以及适用时的目标账号、原因码、提议人、提议号、请求号和动作号。访问分析上下文和查询审计本身也会留痕。拒绝、失败、重复请求和到期有独立结果。未识别的访问尝试按 10 秒窗口合并，限制无身份流量占用审计容量。权限检查失败的事件可能不含目标账号。

配置具名身份后，成功执行的旧封禁、解封、硬件封禁查询、任务入队记录为 `legacy.admin`，成功的新建或撤销 V9 规则记录为 `legacy.moderator`。共享凭据无法还原个人身份。旧版读取和失败场景没有全部追溯到具名人员。审计流不保存令牌、硬件指纹、原始页统计、证明正文或任务参数。日志字段选择可参考 [OWASP 日志指南](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)。

| 查询参数 | 用法 |
| --- | --- |
| `actor_id` | 精确筛选操作人员 |
| `player_id` | 按当前人员有权限查看的账号筛选 |
| `operation` | 例如 `approve`、`reject`、`context`、`v9_revoke` 或 `legacy_ban` |
| `limit` | 1 到 100，缺省为 100 |
| `before` | 上一页响应的 `next_before`，严格返回更早的事件 |

例如 `GET /v1/admin/ops/audit?operation=approve&limit=20`。下一页带上相同条件及 `before`，直到 `events` 为空。SDK 调用需要设置 `EG_CLOUD_AUDIT_QUERY.Size`，空字符串、空指针和数值零表示省略对应筛选条件。先按权限和条件筛选，再计算页长。

- 全局保留最近 4096 条操作审计。此前 V9 的账号动作历史照常使用原容量。需要长期留存时，应在独立管理系统中归档审计流。本地表不提供防篡改存档。
- 同时最多 256 条待审提议，10 分钟内有效。提议尚未获批时不限制玩家。执行时按当前时刻开始计算动作有效期。不同审批者同时处理一个提议，只有一个决策可以生效。
- 进程内按人员和请求号保存最多 4096 条回执，最长 10 分钟。重复发送相同内容返回 `duplicate=true`，改变内容返回 409。到期或重启后先查队列、账号和操作记录再决定是否重提。
- 可选 `EG_CLOUD_MODERATION_DB` 沿用 V9 单进程 SQLite 文件。启动时增加 `staff_audit` 表。批准或撤销时，规则变更、账号历史、底层去重记录和相应人员审计共用事务。配置数据库后可恢复已生效规则及人员审计。待审提议和上层操作回执保存在内存，进程重启后需重新提交待审项。缺省无数据库时所有状态在重启后清空。
- 数据库按明文保存账号、管理员 ID 和原因码。使用服务账号专用目录，维护备份。不要把数据库、密钥或真实环境变量打包给客户端。

## 实时页统计

采样和提交分离。`EgCloudReadPageMetrics` 使用 Windows [GetPerformanceInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getperformanceinfo) 获取系统计数。原始计量单位见 [PERFORMANCE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-performance_information)。调用方明确选择是否提交。普通采集命令、云端任务和管理规则不会自动触发该项上报。

| C 字段 | JSON 字段 | 含义 |
| --- | --- | --- |
| `PageSize` | `page_size` | 单页字节数，4096 至 65536 的 2 次幂 |
| `TotalPages` | `total_pages` | 物理内存总页数 |
| `AvailablePages` | `available_pages` | 可用物理页数 |
| `CommitPages` | `commit_pages` | 系统已提交页数 |
| `CommitLimitPages` | `commit_limit_pages` | 系统提交上限页数 |

页数上限为 2^40。总页数和提交上限须为正，可用页数不超过总数，提交页数不超过上限。容量字节数等于相应页数乘以 `page_size`。这些计数描述系统内存使用情况，不包含页表项、物理页框编号、虚拟地址或内存字节。

提交体额外包含 `session_id`、`request_id` 和 `sent_at_ms`。使用原有 EGC1 加密封装，最大 4096 字节，拒绝明文、额外字段、重复键、静态令牌、跨账号会话和时钟偏差超过 5 分钟的样本。会话必须有效。封禁、停权或禁止证据上报时不能提交。相同请求号和计数的重发不延长时限，改变数据或倒序提交返回 409。

每个会话仅保留最新一组五个数值，服务接收后有效 5 分钟。缓存最多覆盖 1024 个会话，每个会话最多保存 128 条约 10 分钟的重放记录，容量满时返回 429。主动删除会清空对应分析视图中的内存信息，并在重放窗口内阻止已删除的样本通过同一请求号重新写入。会话结束时清除采样与会话密钥。

## 启发式引擎可以复核哪些信息

引擎继续根据原有证据和策略计算 V9 判定。配置具名身份后，玩家令牌提交一份与本人有效会话绑定且通过校验的新证据时，同步产生独立的分析视图。每账号保留最近一份，最长 5 分钟，最多 1024 个账号。重复的证据回执不会刷新视图。先上传页统计再提交证据，统计值才会出现在这次分析中。新样本不会回写以往的评分。

| 视图 | 内容和解释 |
| --- | --- |
| `hardware` | 从现有非零 HWID 指纹生成 24 位十六进制会话码。同一会话连续有效报告可以比较 `changed`。首份、缺失、全零或跨会话时无法比较，显示 null。还包括安全启动、TPM、VBS、HVCI、DMA 保护和 PCIe 数量等 |
| `memory` | 同一会话最新且仍有效的五个原始计数。未提交、已删除或过期时为 null |
| `raw` | 原有六组数值字段，包含驱动状态、自检状态、DMA、TPM、捕获和扫描计数。另含八类列表的行数、去重和丢弃统计，扫描结束标记、诊断计数与 DMA 检查时间差。缺失值为 null，避免当成零 |
| `sources` 与 `quality` | 十类来源状态、缺失项、字段冲突、样本年龄和省略数量。可信度描述数据完整程度，不代表是否作弊 |
| `signals` | 按检测类型与严重度汇总次数，最多检查前 128 条发现，输出最多 64 组，额外数量计入省略项 |
| `scoring` | 实际策略版本、灰度命中、各信号类别最高分、强弱类别、交叉印证加分、封顶前分数、弱信号封顶和判定阈值 |

硬件短码通过每个会话独立的随机密钥计算，不能用于跨会话追踪。分析接口不返回硬件序列号、MAC 地址、原始 HWID 指纹、进程 ID、模块路径、内存内容或自由文本。仍然沿用 V9 的原始证据接收和封禁匹配逻辑。新增硬件变化、页统计与数据完整度只用于分析，不单独加分或自动封禁。

## 构建和验证

SDK 包提供 `examples/operations_example.cpp`，演示本地页计数和管理端查询。MSVC 链接云端和本地 SDK 时使用 `winhttp.lib`、`bcrypt.lib`、`crypt32.lib` 和 `psapi.lib`。使用 SDK 成功响应后请释放缓冲区。云端包提供 `cloud/server.mjs` 与两个管理命令行，仍需单独配置原有上传、签名密钥和正式服务凭据。发行包不含这些秘密。

完整工作副本可运行 `.\tests\verify_sdk.cmd` 进行组件测试，或运行 `.\verify.ps1` 进行含历史版本对比的全量检查。本次联调仅使用合成账号、临时密钥及回环服务，不涉及真实玩家数据或生产服务器。
