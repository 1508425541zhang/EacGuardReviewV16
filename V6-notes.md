# EacGuard V6 进程列表与双缓冲

[驱动源文件](src/EacGuard.cpp) · [客户端](client/eac_guard_client.cpp) · [六文件补丁](../EacGuardReviewV6/V5-to-V6.diff) · [补丁验证](../EacGuardReviewV6/patch-check.txt) · [完整验证记录](../EacGuardReviewV6/verification.txt) · [重复测试](../EacGuardReviewV6/stress-runs.txt)

V6 使用 V5 的驱动代码和原工程的客户端副本。V5 目录原先只包含驱动及测试。原始驱动、原始客户端以及 V1 至 V5 均保留。真实驱动和客户端均已编译为对象文件，本轮没有链接、安装或运行驱动。分页测试使用合成进程记录，交换测试实际使用 Windows 的完成端口、事件、文件映射和子进程。

## 选择模式

| 客户端参数 | 使用场景 | 处理方式 |
| --- | --- | --- |
| `procs` | 单次查询、数据少或输出很快 | 默认同步查询和打印，保留原函数 |
| `procs --iocp` | 查询和输出均有等待，希望在进程内重叠工作 | 主线程同步获取分页，已完成的页通过 IOCP 交给一个输出线程 |
| `procs --shared` | 需要进程隔离的输出端 | 客户端启动同一可执行文件的只读子进程。父进程查询，子进程从匿名共享区读取、校验并输出 |

把“ITOP”暂解释为 [IOCP（I/O 完成端口）](https://learn.microsoft.com/zh-cn/windows/win32/fileio/i-o-completion-ports)。共享映射属于 [IPC（进程间通信）](https://learn.microsoft.com/zh-cn/windows/win32/ipc/interprocess-communications)。如果指的是驱动请求，[IOCTL 由 IRP 承载](https://learn.microsoft.com/zh-cn/windows-hardware/drivers/kernel/introduction-to-i-o-control-codes)。本版沿用同步设备句柄和原有的 METHOD_BUFFERED 接口，通过 [PostQueuedCompletionStatus](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-postqueuedcompletionstatus) 交接已经写完的槽位。没有并行向驱动提交多条设备请求。

## 进程数据处理

- [分页转换](src/EacGuard.cpp#L2085)保留起始位置、分页上限、状态与返回长度。只解码请求范围内的记录，同时统计总数。每页继续取新快照，不在请求间缓存旧进程数据。翻页期间进程列表变化仍可能造成重叠或遗漏。
- [完整列表](src/EacGuard.cpp#L2104)先统计可见记录，再按需分配，保留 1,024 条上限。只复制快照内已验证的定长数据，校验名称的指针范围、长度和对齐。未向用户态映射内核缓冲区。
- [进程索引](src/EacGuard.cpp#L2201)用 32 位乘积高 9 位分桶。更新命中时直接覆盖元数据。未命中才在锁外分配，重新持锁后再次确认 PID 和索引代号。该代号区分清理前后的索引实例，不代表单个进程的生存期。清理时按桶拼接私有待释放链表，再在锁外释放节点。
- 仍有 14 个 IOCTL。版本对照仅允许进程分页分支中指定的临时变量和结果构造代码变化。其他分支、扫描顺序、线程红黑树、回调主体和共享头文件维持基线。为通过客户端严格编译，将一个遮蔽句柄参数的局部变量改名为 `boundValue`，脚本复核改名之外的函数体完全一致。

## 交换区和回收

[本地交换区](client/local_pages.hpp)与[共享区](client/shared_pages.hpp)均为两个独立槽，每槽 34,848 字节，合计 69,696 字节。两种模式择一运行。写入方等待槽位空闲，读取方确认消费完成后才允许覆写。两边都使用[分页校验](client/pages.hpp)，检查协议版本、长度、状态、数量、顺序和字符串终止符。

共享模式使用[由系统分页文件支持的匿名映射](https://learn.microsoft.com/zh-cn/windows/win32/memory/sharing-files-and-memory)，未修改 Windows 分页文件大小、注册表或系统虚拟内存策略。父进程可写，子进程仅继承[只读映射句柄](https://learn.microsoft.com/en-us/windows/win32/memory/file-mapping-security-and-access-rights)、必要同步句柄和受限标准流。通过[显式句柄名单](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)排除驱动句柄。子进程在打开设备的代码之前进入独立分支，验证写映射被拒，把当前页复制到私有缓冲区后再校验和输出。69,696 字节只统计双槽，未包含私有页、线程栈和子进程。

槽位和完成通知默认每次等待最多 15 秒。共享模式出错时先通知退出，若宽限期内仍无法退出，仅回收本次启动的读进程。已经开始的同步设备调用、本地回调及终端写操作可能超过等待时限，整个命令没有固定耗时上限。失败前已经打印的行可能保留。

## 实测结果

下表取自[本轮日志](../EacGuardReviewV6/verification.txt)。驱动函数由验证脚本从两版源码中提取，在用户态配合相同的合成系统快照和模拟锁运行。

| 项目 | V5 | V6 |
| --- | ---: | ---: |
| 255 条记录的完整结果数组 | 557,056 字节 | 138,720 字节 |
| 8 轮刷新，每轮 1,024 个已有 PID，临时索引节点分配 | 8,192 次 | 0 次 |
| 刷新已有的 1,024 个 PID，65 轮中位数 | 50.1 微秒 | 17.3 微秒 |
| 1,024 条分 16 页，含合成快照的分配次数 | 32 次 | 16 次 |
| 读完 16 页，含快照生成，11 轮中位数 | 4.8762 毫秒 | 4.4581 毫秒 |
| 1,024 个步长为 4 的合成 PID，使用的桶数 | 128 | 512 |
| 同一组 PID 的最长链 | 8 | 4 |

高位散列的效果取决于 PID 分布。步长为 1 的对照组中两版均使用 512 个桶，最长链从 2 增至 3。仍为每页查询一次系统快照，16 页时系统查询次数维持 16 次。分配统计针对合成快照和临时结果数组，不代表 Windows 系统级分配总数。

| 1,024 条记录的用户态交换，每组 5 轮取中位数 | 同步 | IOCP | 共享映射 |
| --- | ---: | ---: | ---: |
| 无人为等待 | 0.105 毫秒 | 0.214 毫秒 | 7.954 毫秒 |
| 每次取页和消费均调用 Sleep(1) | 502.572 毫秒 | 266.400 毫秒 | 269.268 毫秒 |

后一个场景用于检查等待能否重叠。Sleep(1) 的实际时间受系统调度和计时精度影响。共享模式计时包含启动和回收子进程。轻量任务仍建议保留默认同步模式。以上数字不代表真实内核延迟、驱动吞吐量或整机性能。

## 验证范围

- [进程测试](process_tests.cpp)逐字节比较 275 组有效请求，并校验 7 组异常输入与失败路径。涵盖超大起始位置、空页、坏头、截断长度、分配失败、名称边界、重入清理和 6 个线程并发写入。
- [交换测试](exchange_tests.cpp)核对三种模式的 129 行进程输出与表头，文件 SHA-256 完全相同。覆盖慢消费者、读进程提前退出、只读权限、等待超时和重复回收。额外 8 轮进程测试共 195,890 次计入统计的模拟分配，释放次数相同。8 轮交换测试中额外执行 160 次双缓冲传输，父进程句柄数逐轮前后相等。
- [验证脚本](verify.ps1)在本机目录结构下从 V6 目录执行 `.\verify.ps1`，依赖原项目、V1 至 V5、Visual Studio 2022 及 Windows SDK 和 WDK。可执行的测试程序放在忽略的 `.verify` 目录中。沿用的用户态网卡检查只报告数量。
- WDK Release x64 ClCompile 及客户端 /W4 /WX 对象编译通过。交换代码静态分析未报告问题。[驱动分析记录](../EacGuardReviewV6/analysis.txt)保留共享头文件第 106 和 110 行的两条 C28251 声明注解警告。未运行真实设备端到端测试、Driver Verifier 或内核池跟踪，不能据此保证驱动无蓝屏或泄漏。
- [补丁](../EacGuardReviewV6/V5-to-V6.diff)适用于包含 V5 的 `src/EacGuard.cpp` 和原项目 `client/eac_guard_client.cpp` 的目录，另含 4 个新客户端头文件。已在临时副本实际应用，6 个文件均与本目录逐字节相同。可直接使用本目录的源码，不需要修改 V5。
