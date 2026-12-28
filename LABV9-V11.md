# V11 关系模型接入说明

## 功能与适用范围

原有 `POST /v1/telemetry` 继续同步生成规则分数、动作、签名回执和账号状态。另一个可选请求提交 LabV9 的关系观测。云端以登录会话对象和同一 `request_id` 关联两份报告，先后顺序均可。每个会话保留最新关系结果，每个玩家保留最新审核上下文。新遥测覆盖旧上下文后，迟到的结果无法修改新报告。旧客户端无需更改。

LabV9 估计末端节点属于哪个起点。它没有可信的玩家凭据，也没有提供作弊概率。任何模型结果都无权创建、解除或改变账号处置。V10 的提议、双人审批、审计和角色范围仍然适用。云端只对开启 `EG_CLOUD_STAFF` 且符合原账号范围规则的登录玩家生成审核上下文。旧静态上传凭据不能调用玩家关系接口。

## 运行

使用 Node.js 24、Python 3.11 或更新版本，以及能运行原实验的 CUDA 和 BF16 环境。本次使用本地 PyTorch 2.11.0+cu128。保持经过核对的 Lab 目录树、Python 模块和元数据可读。运行时从指定目录导入 Python 代码，该目录和解释器应由部署者管理。五个检查点独立校验 SHA-256，权重沿用原实验的 `weights_only=True` 加载方式。

| 必要文件 | 用途 |
| --- | --- |
| `EacGuardLabV3/out/run02/shadow.pt` | 基础主干 |
| `EacGuardLabV7/out/run02b/dual.pt` | 双路事件处理 |
| `EacGuardLabV8/out/local01/local.pt` | 局部窗口适配 |
| `EacGuardLabV9/out/a01/local.pt` | V9 直接关系支持度 |
| `EacGuardLabV9/out/m01/match.pt` | 两视图匹配及关系传播 |

在 V11 根目录运行下列命令。当前工作区可以沿用同级 Lab 目录和现有 Python 安装。其他机器可为脚本指定 `-LabRoot`、`-Python` 和 `-Deps`。云端包不含训练环境、权重、业务数据库和密钥。服务沿用 V10 的密钥、账号及具名员工配置，需先按 `cloud/README.md` 和 `OPERATIONS-V10.md` 配置。

```powershell
& .\tools\enable_labv9.ps1
node .\cloud\server.mjs
```

脚本只设置当前 PowerShell 进程的 `EG_LABV9_ROOT`、`EG_LABV9_PYTHON` 和可选 `EG_LABV9_DEPS`。参数均使用绝对路径，Root 指各 Lab 文件夹的父目录。未设置时保留纯规则模式。要恢复纯规则模式，在未设置上述变量的新终端启动服务即可。服务器首次收到合法图时启动本地推理进程，后续请求复用已加载的模型。`enabled` 表示路径已配置，需结合 `state=ready` 和 `predictions` 增长核实实际推理。

## 数据契约

| SDK 入口 | HTTP 接口 | 调用者 |
| --- | --- | --- |
| `EgCloudSubmitRelations` | `POST /v1/session/relations`，EGC1 加密 | 会话所属玩家 |
| `EgCloudGetRelations` | `GET /v1/session/relations?session_id=…` | 会话所属玩家 |
| `EgCloudDeleteRelations` | `POST /v1/session/relations/delete`，JSON 仅含 `session_id` | 会话所属玩家 |
| `EgCloudAdminGetEngineStatus` | `GET /v1/admin/ops/engine` | 分析员、主管 |
| `EgCloudAdminGetHeuristicContext` | `GET /v1/admin/ops/context?player_id=…` | 原账号范围内的分析员、主管 |

建议先核对 `EgCloudVerifyEvidenceAck`，再用已验证回执中的 `request_id` 提交同一份证据的关系图。SDK 结果使用 `EgCloudFree` 释放。示例见 `examples/relations_example.cpp`。SDK 的 `EG_CLOUD_RELATIONS.Layers` 指针在调用结束前必须有效。当前 SDK 没有经过真实环境校准的活动向量采集器。未取得符合定义的观测时跳过关系请求，避免以页数、随机数或补零冒充有效观测。

| 字段 | 约束 |
| --- | --- |
| `schema`、`session_id`、`request_id` | `eacguard.labv9.v1`，有效会话，32 位小写十六进制请求编号 |
| `sent_at_ms`、`query` | 与服务器时钟相差至多 300 秒，末层节点从 0 开始计数 |
| `epoch_sec` | 可选合成时钟偏移 10000000 至 29999999 秒。省略时取 20000000，C++ 以 0 表示省略。与设备时间无关 |
| `layers` | 1 至 16 层，每层有 `dt`、`tx`、`nodes`。`dt` 取 1 至 604800 秒 |
| `tx` | 首层 3 至 6 个起点，以后与上一层节点数相等。每行 32 个整数，范围 −120 至 120 |
| `nodes` | 每层从起点数到 9 个节点，末层等于起点数。每个节点有 1 至 2 个入口 |
| `mode`、`rx` | 每入口模式 0 至 2，32 个整数，范围 −95 至 95。收发向量均按两组 16 维排列，除以 40 还原。全零接收向量表示不可见 |
| `window` | 4 个严格递增的秒偏移 `times` 取 0 至 39，4 个 `severity` 取 0 至 3。`candidate` 与 `owner` 为本层发送端下标，未知 owner 为 −1。`thread` 为合成别名 1000 至 7999，`tail` 取 42、45 或 48 |

输入只接受上述字段。禁止夹带标签、预测结果、凭据、真实 PID、硬件原值、内存地址或页内容。服务端用实验编码器重建四条事件的数值与 JSON 视图，使用合成占位地址。张量顺序为 `tx, rx, mode, mask, active, hint`。时间间隔经过 `log1p(dt)/13` 变换，`hint` 来自真实主干。配置点为 16 轮传播、初始相似度倍率 8，输出融合与两个单独视图。

## 协同与降级

玩家只收到状态和回执。匹配成功后，具名审核人员可在 `context.cooperation` 看到 `rule_action`、`status`、`reason`、`confidence`、`review_required`、`new_review`、`route` 和可选 `review_id`。`confidence` 是三路最大归属概率的最小值。`enforce` 恒为 false。

- 三路必须一致、起点有效、最小置信度至少 0.98。存在直接链时，还要逐段得到主干至少 0.98 的支持。低置信、未知、多视图分歧和直接链冲突不合并。规则原本仅观察时，模型不会新增处罚或复核任务。
- 只有规则为 `review`、全是弱信号、数据完整、硬件未报告变化且直接链成立时，才允许相同会话、关系图和规则证据的重复上报共用复核编号。首份保留人工复核。重复项 `route=attach_to_review`、`new_review=false`，仍保留 `review_required=true`。首次复核有效期不会因重复上报延长。强信号、证据变化、纯推断关系均不享受合并。
- 该结果供审核界面按编号归组。它不会自动创建外部工单、修改 V10 审批队列或把玩家提供的起点声明视为可信正常凭据。
- 请求体最多 192 KiB。保留 5 分钟或至会话失效，删除后保留限时重放标记。相同请求与相同内容幂等，不同内容返回 409。每会话最多 64 个限时记录，最多 1024 个有关系数据的会话。推理中删除、会话结束、凭据过期均不能回写结果。
- 每服务一个常驻进程，一次一个推理请求，不堆积图。启动超时 60 秒，推理超时 15 秒，异常后冷却 30 秒。繁忙或冷却返回 503，同一会话正推理时返回 409。原遥测请求不等待 GPU。客户端冷启动若先超时，可先查同会话回执，再用原编号和相同内容重试。未配置、加载失败、无输入或结果不可信时，规则继续独立工作。

## 验证

在源码目录执行 `.\verify.ps1`，再执行 `.\tests\verify_labv9.ps1`。后者需要完整实验目录及 GPU，运行原始窗口重建、锁定权重回放和一次性密钥的本机回环测试。结果见 `lab-replay.json` 与 `gpu-loopback.txt`。

| 合成场景 | 查询 | 归属正确 | 仅直接链复核 | 三路协同复核 | 错误正常关联 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 主留出集 | 912 | 899 | 912 | 328 | 0 |
| 额外压力集 | 480 | 480 | 296 | 161 | 0 |
| 总数 | 1392 | 1379 | 1208 | 489 | 0 |

离线回放固定同一组模拟凭据，两组均只允许有正常凭据的关联自动通过。直接链对照只认逐段明确的来源，三路组另允许高置信度且无冲突的推断。其余全部复核。13 个归属错误和 224 个按标签必须复核的样本均留在复核内，968 个模拟正常查询有 65 个复核。离线指标不等同于在线审核策略。线上未接收这些模拟凭据，也没有自动放行权限。每个场景的变体相关，不能由此估计真实玩家误封率、工单节省比例或生产吞吐量。
