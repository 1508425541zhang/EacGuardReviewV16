# EacGuard V16 · 指定游戏保护、PCI 稳定性与映像校验

> GitHub 源码版包含源码、测试和部分脱敏报告。下文的二进制、符号、驱动包和完整报告位于本地交付目录，未随源码提交。

本工程从原始 EacGuardReviewV14 建立。V14 的源码、客户端、工程和既有驱动留在原处。比对清单见 [baseline.txt](reports/baseline.txt)。[移植记录](reports/stability-port.txt) 列出从 V15 选择的 46 段稳定性修改。没有使用 EacGuardReleaseV14/project 作为基础。

**这是未签名的 x64 工程验证版本。没有在本机安装、加载或卸载驱动。** 驱动、SDK 和完整工程分包交付。部分旧说明、脚本及测试名称沿用历史版本号，V16 接口范围以本文、当前头文件与功能目录中的 implemented 为准。

## 获取构建结果

| 项目 | 文件 |
|---|---|
| 原生驱动和私有符号 | out/x64/Release/EacGuard.sys、EacGuard.pdb |
| 驱动包 | package/Win11-23H2-x64 和 package/Win11-24H2-x64，使用对应的实例注册表布局。INF 和目录成员校验通过，SYS 与 CAT 未签名 |
| 命令行工具 | out/eac_guard_client.exe |
| 游戏及清单 | out/eac_guard_range.exe 和同目录的 game-integrity.sha256 |
| 本地 SDK、云 SDK、游戏会话库 | out/eac_guard_local_sdk.lib、out/eac_guard_cloud_sdk.lib、out/eac_guard_session.lib |
| 云端采集工具 | out/eac_guard_cloud_agent.exe |

SDK 压缩包中的游戏和清单放在 bin，库放在 lib，完整性模块在 src 与 include。驱动压缩包只含驱动相关内容。完整工程的 SHA256SUMS.txt 可用于核对该包中的文件。

## 命令兼容性

V14 的 14 个 IOCTL 号、16 个客户端命令名称、15 个本地 API 和 74 个云 API 名称保留。**有 11 个驱动命令、12 个客户端命令可实际使用。** 旧版本号保留用于解析既有结构，不能单凭握手成功推断所有命令可用。V16 在 PING 和 STATUS 中增加 TARGET_PID 与 RESTRICTED_IO 能力位。

| 命令组 | V16 行为 |
|---|---|
| protect | 允许独立控制器绑定有权限管理的游戏 PID、解除绑定和跟随首个符合条件的子进程。保留原应用的安全启动策略选项及 TPM 选项。系统启动配置没有改变 |
| scan、pmodules、threads | 可以选择不同于控制器、也不同于受保护游戏的有权访问目标。指定 PID 触发专项检查。PID 0 走全局检查。沿用 V14 的 DEEP 行为，额外将物理内存句柄检查预算由 5,000 提至 50,000。SCAN_ALL 控制全进程模块遍历 |
| procs、modules、ping、status、hwid、screen、dma、filter | 原有查询与过滤器通信入口保留，进程列表支持普通分页、IOCP 和共享内存。过滤器端口增加访问控制 |
| read、phys、enforce、kill | 仅保留兼容名称，客户端在打开设备前返回不支持。READ_PROCESS、PHYS_RW、ENFORCE 在驱动中明确返回 STATUS_NOT_SUPPORTED。EgLocalEnforce 返回 FALSE 和 ERROR_NOT_SUPPORTED。没有通用读取指定地址原始数据、读写物理内存、强制挂起／恢复／终止其他进程的实现 |

[目标授权](src/target_guard.inl) 在请求者上下文中申请并检查操作系统实际授予的权限。绑定其他进程需要查询和设置信息权限，专项扫描和模块查询需要查询与读取权限，线程列表需要查询权限。系统保留 PID、已经退出和授权不足的目标会被拒绝。原来的设备 ACL 仍限制 SYSTEM 和管理员，仍是单一控制进程。排队的扫描持有进程对象引用。目标退出或退出同步失败时跳过相应检查并标记采集不完整。

### 启动器与游戏的交接

1. 独立控制程序可以选择游戏作为保护目标，同时选择另一个获准检查的进程作为扫描目标。已绑定目标在启动器关闭最后一个句柄之后仍受保护。尚未绑定子进程的自动跟随随最后一次关闭取消，避免传给下一个控制器。
2. 若希望游戏本身接手驱动采集，启动器需要先释放设备控制权。游戏首次打开失败时不会自动抢占或重试。游戏接入仍需开启原有驱动选项并满足权限、设备运行及安全启动等要求。
3. 游戏会核对本进程、保护目标、句柄数、版本和授权状态。游戏接手启动器的绑定时不会主动清除它。游戏自行创建的保护在结束时复核后解除。目标退出、主动解除、驱动撤销或卸载仍会清除绑定。
4. 云端自动处置仍沿用原证据归属条件。扫描其他 PID 的诊断结果不会作为游戏本人的处罚凭据。默认靶场回环测试关闭驱动，和实机驱动功能验证分开记录。

## 游戏和 DLL 的完整性

[完整性模块](game/integrity16.cpp) 在游戏自身进程中运行。正常靶场启动后在后台执行，上一轮完成约 60 秒后复核，窗口标题显示状态。它不修改游戏内容，不上传原始内存，不触发自动处罚。外部游戏需把该模块接入其自身进程，单独使用 SYS 并不会给其他游戏增加这项校验。

* 对清单里全部文件核对 SHA-256，包括未加载的游戏 DLL。对已加载的主程序和清单中位于游戏目录内的 DLL，按实际映射布局处理支持的 x64 重定位，核对可执行节的 SHA-256。
* 映像不受支持、采样中模块发生变化、缺少清单、文件不可读或发现未登记的游戏目录 DLL 时报告校验不完整。哈希不符另行报告。游戏目录外模块及没有文件对应的私有可执行区域不包含在这项文件校验内。原有内核内存映射、线程和模块异常检查继续独立运行。
* 当前靶场没有随包游戏 DLL，默认清单仅包含游戏 EXE。游戏 DLL 用真实编译的独立测试宿主验证。清单最大 256 KiB 和 512 项，单文件最多 512 MiB，文件合计最多 2 GiB，单代码节上限 64 MiB。
* 没有单独提供预期清单摘要时，结果只能说明本地一致。正式验证需要由受信任的构建或部署系统独立提供 EG_GAME_MANIFEST_SHA256。该值在首次验证时固定，是整个 UTF-8 清单原始字节的 64 位十六进制 SHA-256。不可在每次游戏启动时用待校验目录重新计算并信任。环境变量本身不能抵抗完全控制游戏进程的攻击者。

在受信任的发布目录中，完成链接和文件签名后，使用 PowerShell 7.2 或更新版本指定需要校验的相对 DLL 路径。以下名称仅为发布示例。

~~~powershell
.\tools\New-GameManifest.ps1 -GameExe .\release\MyGame.exe -Dll @('GameCore.dll','plugins\Renderer.dll')
~~~

离线检查已构建的靶场无需连接驱动或网络。退出码 0 表示校验一致，2 表示无法完成，3 表示摘要不符。其他非零值应视为程序错误。测试脚本会在独立目录验证失败路径。

~~~powershell
.\tests\Test-GameBinary16.ps1
~~~

## 验证范围与剩余风险

| 验证 | 结果 |
|---|---|
| [驱动检查](reports/driver-verification.txt) | WDK 10.0.26100.0、MSVC x64 Release，警告视为错误，PDB 匹配，168 个直接导入已核对 |
| [PCI 模拟](reports/pci-request.txt) | 两种编译配置各通过 111 个用例、10,000 轮压力模拟。复现控制设备混入枚举时跳过请求，正常设备保留 256 和 4096 字节读取 |
| [目标扫描](reports/target16.txt) 与 [交接](reports/handoff16.txt) | 控制器 1000、游戏 3000、扫描目标 4000 的模拟。覆盖权限、退出、PID 复用、绑定交接和资源平衡 |
| [客户端](reports/client16.txt) 与 [游戏 SDK](reports/user-tests.txt) | 3 种分页各 129 条模拟记录，57 个状态用例及保护响应校验 |
| [游戏文件](reports/game-binary16.txt) 与 [DLL 宿主](reports/integrity16-tests.txt) | 发布 EXE 通过本地和固定清单校验，测试含重定位、代码节单字节变化、DLL 和清单同时替换 |
| SDK 回归 与 [本地靶场](reports/loopback.txt) | 603 项本地 HTTP 测试通过，独立游戏构建及加密回环通过。使用模拟设备，未重新评估 LabV9 模型 |

PCI 读取前验证总线、物理设备标志、设备栈和启动状态，跳过导致本次蓝屏的控制对象。实现依据见 [Microsoft 的 PDO 标志说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object) 和 [配置读取请求说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/irp-mn-read-config)。对象引用无法消除检查后设备恰好被热拔出的窗口。下层驱动若不完成同步请求，工作项和卸载仍可能等待。真实设备属性可用性、端点覆盖和驱动卸载需要在隔离测试机验证。

内核静态分析 仍有 2 条 C28175，涉及 EgCheckDriverObjects 读取其他驱动的 MajorFunction 和 DriverStart。用户态 SDK 分析在系统 wincrypt.h 中另有两条 C28285。原 NMI 回调的高 IRQL 回溯和中断处理行为未实机验证。INF 中的 389200 为沿用的实验高度，未核实正式分配。没有进行内核签名、Driver Verifier、内核加载、热插拔、真实并发或卸载测试。

驱动工程使用 EacGuard.vcxproj 的 Release 和 x64 配置。build_sdk.cmd 构建原生 SDK、游戏、采集代理及默认单 EXE 清单。tests 目录保留 V14 原测试并增加 V16 的 PCI、目标、客户端、交接、文件与 DLL 测试。重新构建会改变文件哈希和清单，交付摘要仅适用于本次产物。
