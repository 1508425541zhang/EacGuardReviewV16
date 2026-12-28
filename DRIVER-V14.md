# V14 驱动状态判断

`game/driver_status.hpp` 用于玩家同意本局遥测并启用 `EG_GAME_DRIVER=1` 之后的故障诊断。它不安装、启动、停止或更新服务，不申请提升权限，也不打开第二个设备句柄。无内核数据时，在线状态和驱动保护状态应分别展示。

## 判断顺序

1. 沿用宿主原有的 `EgLocalOpen`。如果调用失败，立即保存 `GetLastError()`，交给 `eg14::driver::onOpenFailure`。打开失败时若有明确的共享冲突或访问拒绝，直接返回诊断。其他错误只查询本机名为 `EacGuard` 的服务，区分未注册、未运行、正在转换、服务类型不符、服务查询权限不足和设备不可用。
2. 成功打开后使用原有 `EgLocalStatus`。查询失败时调用 `onQueryFailure`。SDK 已校验响应长度、版本、魔数和字符串，并在无效时清空输出，因此 `ERROR_INVALID_DATA` 不能证明一定是版本不匹配。
3. 申请保护前使用 `assess(status,GetCurrentProcessId(),false)`。驱动必须处于运行态，当前进程是唯一控制者，尚无保护目标或自动跟随任务，授权未被撤销，且驱动报告安全启动可用。
4. 仅在宿主自己的保护请求成功后使用 `assess(status,GetCurrentProcessId(),true)`。确认目标 PID 与保护标志一致。清理时应单独检查宿主所有权，不因状态检查失败而忽略资源回收，也不能替其他控制者解除保护。

`Status::ready` 仅描述当前检查阶段。只有完成第四步才可显示本局保护已确认。服务管理器的运行状态不能证明设备可访问，也不证明驱动签名、来源或内核完整性。如果最后一次服务启动失败返回映像哈希错误，可显示“驱动映像校验失败”。服务采用其他名称时，找不到 `EacGuard` 只表示该名称未注册。

## 审查依据

| 当前源码 | 影响 |
| --- | --- |
| `sdk/local/eac_guard_local_sdk.cpp` 第 15–23 行 | 控制设备以读写、零共享方式打开。单独探测开关会消耗控制权。 |
| `src/EacGuard.cpp` 第 619–654、1081–1093、1654–1657 行 | 默认设备描述符授予系统和管理员，控制命令校验调用者 PID。拒绝访问也可能表示其他控制者已占用或驱动正在卸载。 |
| `src/EacGuard.cpp` 第 1256–1294、7515–7553 行 | 允许以当前游戏进程为保护目标。使用默认标志时要求安全启动可确认，不改动原有系统安全设置。 |
| `src/EacGuard.cpp` 第 32–36、1335–1343、6896–6908 行 | 驱动运行态值为 2。最后一次关闭设备释放控制 PID，目标退出时由进程回调清理保护状态。 |
| `src/EacGuard.cpp` 第 187–197、8406–8416 行 | 驱动自身完整性校验出现关键失败时会撤销保护授权。 |

本地服务查询仅请求 `SC_MANAGER_CONNECT` 和 `SERVICE_QUERY_STATUS`。权限和返回值参考 Microsoft 的 [OpenSCManagerW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw)、[OpenServiceW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openservicew) 和 [QueryServiceStatus](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatus) 文档。

## 验证范围

`tests/driver_status.cpp` 通过编译时替身模拟服务管理器，覆盖 49 个离线用例，包括最小查询权限、各阶段失败后释放句柄、设备占用、协议响应不兼容、目标归属、授权撤销与保护状态丢失。未在真实驱动上验证签名、加载、保护效果或卸载行为。
