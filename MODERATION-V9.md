# V9 账号管控与会话要求

V9 保留 V8 云 SDK 的 42 个原有函数，新增 10 个 C 函数和 9 条 HTTP 路由。旧代理命令、评分策略、驱动和客户端均保持原样。新管理操作仅针对服务中已配置的单个 `player_id`。同一 ID 下的多个会话和用户名共用规则。先确认账号映射，避免复用尚有规则或审计记录的 ID。

## 接入与权限

使用 Node.js 24，验证环境为 Windows x64 和 Node 24.22.3。云端包从根目录运行 `node .\cloud\server.mjs`。沿用原服务端的匹配密钥，放在 `cloud\keys\upload_private.pem` 和 `cloud\keys\policy_private.pem`。客户端内置的公钥需要与它们匹配。发行包不包含私钥、账号配置或数据库。详细配置见云端包 `cloud/README.md`。

| 环境变量 | 生效位置和用途 |
| --- | --- |
| `EG_CLOUD_MODERATOR_TOKEN` | 后端服务与受信任的管理工具。可以查询、预览、执行和撤销。缺省关闭新管理写入 |
| `EG_CLOUD_AUDITOR_TOKEN` | 后端服务与只读工具。仅允许查询目录、状态、历史和观察计数 |
| `EG_MODERATION_URL` | 管理命令行使用的服务根地址。外部地址必须为 HTTPS。本机开发可用 `http://127.0.0.1:8765` |
| `EG_CLOUD_MODERATION_DB` | 服务端可选的专用 SQLite 文件绝对路径，父目录须已存在并允许服务账号写入。启用时必须配置管理令牌 |
| `EG_CLOUD_USERS` | 沿用原服务的用户配置。建议每个账号使用唯一且稳定的 `player_id` |

两种新令牌各自使用独立的高熵随机值，长度 32 到 256 个可打印 ASCII 字符，不能带空格或与旧管理员、静态遥测凭据重用。通过受控环境注入。不要把管理令牌放进玩家客户端、URL、命令行参数或日志。旧管理员仍可调用原有接口。玩家的访问令牌只能查询本人状态和请求本人会话挑战。所有新 HTTP 请求均使用 `Authorization: Bearer <token>`。权限按请求校验，参考 [OWASP 授权指南](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)。

非回环服务还要求配置 `EG_TLS_CERT`、`EG_TLS_KEY`、`EG_CLOUD_TOKENS`、`EG_CLOUD_ADMIN_TOKEN` 和 `EG_CLOUD_USERS`。正式使用前请替换原有开发凭据，确保部署侧保护管理入口。共享管理令牌只区分角色，无法识别具体操作人员。需要个人问责时，在管理入口接入独立身份认证，按请求号关联人员审计。

## 管理命令

以下 PowerShell 示例在云端包根目录执行。假设本机验证服务和管理角色已配置。`example-player` 代表服务中已配置的测试账号。示例先生成请求号并预览 15 分钟的心跳要求，预览不会改变状态。

```powershell
$env:EG_MODERATION_URL = 'http://127.0.0.1:8765'
$tool = '.\tools\moderation.mjs'
$player = 'example-player'
node $tool catalog
$id = node $tool request-id
node $tool preview $player require_feature 900000 SESSION_REVIEW $id heartbeat_challenge
```

确认预览的账号、动作、范围和时间符合预期后，以下示例实际执行同一动作，验证状态，再按返回的动作号撤销。写入结果不明时，保存原请求号并查询状态与审计记录。避免给相同操作重新生成请求号。

```powershell
$reply = node $tool apply $player require_feature 900000 SESSION_REVIEW $id heartbeat_challenge
if ($LASTEXITCODE -ne 0) { throw 'Apply failed' }
$action = ($reply | ConvertFrom-Json).action.action_id
node $tool state $player
$undo = node $tool request-id
node $tool revoke $player $action REVIEW_COMPLETE $undo
node $tool history $player
```

`preview` 和 `apply` 的参数顺序为 `<player> <kind> <duration_ms> <reason_code> <request_id> [scope]`。`observation <player>` 读取观察计数。两种令牌都存在时，命令行优先使用审计令牌查询。CLI 不跟随重定向，单次请求超时 15 秒，响应上限 256 KiB，写入不会自动重试。

## 动作和实际效果

| kind | scope | 生效方式 |
| --- | --- | --- |
| `observe` | 省略 | 记录成功创建会话、成功心跳、实际下发任务、首次接收证据报告和规则拦截次数 |
| `restrict` | `new_sessions` | 拒绝新建会话，已有会话可继续心跳 |
| `restrict` | `task_delivery` | 主动轮询返回 403，合法心跳仍可用且返回空任务列表。有效任务保留至解除或任务自身到期 |
| `restrict` | `evidence_upload` | 拒绝该账号的证据上报，包括重复提交旧请求。V8 独立诊断通道不属于证据报告 |
| `suspend` | 省略 | 保留登录、刷新和只读自查。暂停新会话、心跳、任务领取与排队、证明和账号关联上报 |
| `ban` | 省略 | 在停权基础上拒绝登录与刷新。已签发令牌不能继续上述业务，仍可在有效期内查看状态和结束会话 |
| `require_feature` | `heartbeat_challenge` | 每次心跳都要回应本会话的有效挑战。缺少证明返回 403，错误应答会消耗挑战，保留上次成功的序号 |
| `require_feature` | `bound_session` | 证据须由玩家访问令牌提交，且会话存在、属于该账号、未结束且未过期 |
| `require_feature` | `versioned_reports` | 证据须包含 `collection.version = 1`，并通过既有来源字段与数据校验 |

规则从下一次对应请求开始执行。服务端不会执行任意命令、启动本地扫描或打开客户端采集开关。旧客户端如果没有实现必需的检查，会收到拒绝响应。启用前应通过测试账号验证客户端支持程度。心跳挑战沿用已有协议，仅验证本次挑战应答。

主状态优先级为 `ban > suspend > restrict > observe > none`。同时存在的限制逐项生效。独立的功能要求见 `required_features`，主状态为 `none` 也可能有必需项。`state` 仅列出 V9 规则。旧版 `ban/unban` 与 V9 的 `apply/revoke` 独立，原判定接口 `/v1/verdict` 会合并封禁结果。旧解封不会删除 V9 动作，V9 撤销也不删除旧封禁。到期或撤销仅解除相应规则，已过期会话和令牌仍按原规则处理。

观察不记录设备明细或报告内容。`counts` 只返回 `since_ms`、`expires_at_ms`、`sessions_created`、`heartbeats`、`tasks_delivered`、`reports` 和 `blocked`。计数从观察生效或本次服务启动中较晚的时点开始，撤销或过期后查询返回 `active=false` 和 `counts=null`。匿名静态遥测令牌没有账号归属，仅能对能关联到账号的请求执行账号管控。需要账号级保障时使用玩家令牌，避免向玩家分发共享静态凭据。

## HTTP 与 C SDK

管理路由统一以 `/v1/admin/moderation/` 开头。表中后三条完整路径或本地操作不加此前缀。

| 方法与路径 | C 函数 | 输入或关键返回值 |
| --- | --- | --- |
| GET `catalog` | `EgCloudAdminModerationCatalog` | 动作、范围、时限和标识格式 |
| GET `state?player_id=…` | `EgCloudAdminGetModerationState` | 当前有效动作、限制和功能要求 |
| GET `history?player_id=…` | `EgCloudAdminGetModerationHistory` | 近期事件，最新在前 |
| GET `observation?player_id=…` | `EgCloudAdminGetObservation` | `active` 和 `counts` |
| POST `preview` | `EgCloudAdminPreviewAction` | 无写入校验。新动作的 `action_id` 为 null，不预留容量 |
| POST `apply` | `EgCloudAdminApplyAction` | 返回 `action.action_id`、生效和到期时间及 `duplicate` |
| POST `revoke` | `EgCloudAdminRevokeAction` | 账号、动作号、撤销原因和新的请求号 |
| GET `/v1/moderation/me` | `EgCloudGetMyModeration` | 本人可见状态，省略管理原因、请求号和动作号 |
| POST `/v1/session/heartbeat-challenge` | `EgCloudRequestHeartbeatChallenge` | 提交 `session_id`，返回 `challenge` 和 `last_sequence`，有效的未使用挑战可重复获取 |
| 本地生成请求号 | `EgCloudCreateActionRequestId` | 至少 33 字节，含结尾 NUL |

管理写请求采用扁平 UTF-8 JSON，最多 4096 字节。预览和生效共用请求体。一个有效的预览示例如下。

```json
{
  "player_id": "example-player",
  "kind": "restrict",
  "scope": "task_delivery",
  "duration_ms": 600000,
  "reason_code": "SESSION_REVIEW",
  "request_id": "095a12fb32a7eeaf5b2136032273a003"
}
```

- `player_id` 为已配置的账号 ID，最多 128 个 UTF-16 代码单元。查询参数必须 URL 编码。`duration_ms` 为 1000 至 2592000000 的整数，即 1 秒至 30 天。
- `reason_code` 由 2 至 48 个大写 ASCII 字母、数字和下划线组成。`request_id` 为 32 位小写十六进制。`action_id` 为 `act_` 后接 24 位小写十六进制。撤销体仅含 `player_id`、`action_id`、`reason_code` 和 `request_id`。
- SDK 调用设置 `EG_CLOUD_MODERATION_ACTION.Size = sizeof(EG_CLOUD_MODERATION_ACTION)`，无需范围时传 `nullptr`。成功响应使用 `EgCloudFree` 释放。SDK 包中的 `examples/moderation_preview.cpp` 给出了自动管理响应生命周期的示例。
- 401 表示缺少或无效身份，403 表示无权限或规则拦截，404 表示目标不存在，409 表示请求内容冲突或同类同范围已生效，410 表示过期，413 表示超限，503 表示容量或存储不可用。SDK 沿用授权、未找到、冲突、过期、格式等错误码。失败后应先查状态。

## 持久性与容量

缺省在进程内保存规则，重启后清空。设置 `EG_CLOUD_MODERATION_DB` 后，服务使用 [Node.js SQLite 接口](https://nodejs.org/api/sqlite.html) 和 [SQLite 独占锁](https://www.sqlite.org/pragma.html#pragma_locking_mode)。规则、审计事件、重试回执同事务写入。新进程恢复原到期时间，并在监听前处理过期项。文件损坏、格式不符或被另一实例占用时，启动会报错。运行中写入失败返回 503。观察计数、既有令牌、会话与 V8 缓存仍在内存中。

数据库仅适合单进程参考服务，使用同步事务。请选择专用本地路径并设置目录权限，避免数据库进入代码库、公开目录和分发包。SQLite 文件中的账号标识、动作和原因码以明文保存。按部署环境保护磁盘和备份。此版本未提供多节点复制或个人级审批流程。

最多 4096 个同时有效的动作，容量满时拒绝新动作。历史全局保留最近 8192 条，每账号查询最多 100 条。重试回执最多 8192 条，最长 10 分钟，容量压力下可提前淘汰。回执命中返回原动作并标记 `duplicate=true`，不延长时限，不恢复已撤销的动作。回执代表历史写入结果，当前是否有效以 `state` 为准。超出窗口后请先查询，避免再次施加已结束的规则。
