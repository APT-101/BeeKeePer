# Windows PC 应用安全评估技术面

适用目标：Windows 桌面应用（.exe/.dll/.msi/.sys）、.NET 程序集、Electron/安装包分发
的 Windows 软件。沙箱为 Linux——静态工具全可用（pefile/capa/floss/yara/msitools/
innoextract/7z/upx）；动态行为验证需 Windows 环境（Device Worker Windows 版，见
platform 路线 Phase 2）。

## 一、安装包/容器解包（先拆后审）

| 包类型 | 解包方式 | 关注点 |
|---|---|---|
| MSI | `msiextract target.msi -C out/` | 安装脚本、嵌入的可执行、注册表写入项 |
| NSIS | `7z x target.exe -oout/`（NSIS 安装器）| 安装脚本（.nsi）、释放的 PE |
| InnoSetup | `innoextract target.exe` | 安装脚本、释放文件清单 |
| UPX 壳 | `upx -d target.exe`（先探测 `strings \| grep UPX`）| 脱壳后再进 PE 分析 |
| Electron 应用 | 解包 `app.asar`（`npx asar extract`）| 主进程 JS（Node 集成开关、协议处理）|
| 便携 zip | 直接解包 | 侧加载 DLL 同目录投放检测 |

## 二、PE 静态分析清单（python-pefile / peframe）

1. **头与节区**：编译时间戳（判断构建新旧）、节区异常（可写+可执行节、非标准节名）、
   入口点位置（入口在最后节=加壳嫌疑）
2. **导入表**：危险 API 组合——
   `VirtualAlloc+VirtualProtect+CreateRemoteThread`（注入三件套）、
   `WinExec/ShellExecute/system`（命令执行）、`InternetOpen*+HttpSendRequest`（外传）、
   `RegSetValue+CurrentVersion\Run`（持久化）、`AdjustTokenPrivileges`（提权）
3. **导出表**：DLL 的异常导出（代理导出/转发）
4. **签名**：Authenticode 状态（无签名/自签名 = 供应链风险项）
5. **资源段**：嵌入的 PE/脚本/配置（ResourceHacker 语义——pefile 提取后 yara 扫）
6. **capa 能力识别**：`capa target.exe`（MITRE ATT&CK 能力映射——持久化/防御规避/
   凭据访问能力直接出报告）
7. **floss 字符串**：去混淆字符串提取（stack strings/编码字符串）→ C2/URL/凭据筛查

## 三、.NET 程序集

1. `ilspycmd target.exe -p -o decompiled/` 全量反编译 C#（沙箱装 dotnet + ilspycmd
   时可用；否则用字符串/元数据层分析）
2. 关注：`Process.Start`/`DllImport`（原生调用）、反序列化
   （`BinaryFormatter/JsonConvert` + TypeNameHandling.All）、
   `CSharpCodeProvider`（运行时编译执行）、硬编码密钥/连接串

## 四、常见 Windows 漏洞类（发现模式）

| 类别 | 静态检测模式 | 危害 |
|---|---|---|
| DLL 侧加载 | 应用目录/PATH 写入后加载的 DLL 名（静态枚举导入） | 提权/代码执行 |
| 服务路径引号缺失 | 安装脚本/配置中 `C:\Program Files\...\service.exe` 未加引号 | 本地提权 |
| 更新劫持 | 更新 URL 为 HTTP、无签名校验调用 | 中间人→RCE |
| 硬编码凭据 | floss/字符串提取出的 password/api_key/连接串 | 凭据泄露 |
| 弱加密 | MD5/DES/ECB 模式 API 导入 | 数据保护失效 |
| 不安全反序列化 | .NET BinaryFormatter / 原生自定义格式 | RCE |
| 自动化提权行为 | capa 映射到 T1068/T1548 的能力 | 提权 |

## 五、发现登记规范

- vulnclass 标 `windows_pe`（PE 结构/签名/加壳）、`windows_dotnet`（.NET）、
  `windows_installer`（安装包）、`windows_behavior`（行为能力，capa 映射）
- 每条发现 file:line 或 PE 偏移（section/资源路径）证据
- 层三动态验证：Windows 环境执行确认（Phase 2 Device Worker；沙箱内仅静态层）

## 六、层三动态验证流程（Windows Device Worker · VM 隔离环境）

前置：专用 Windows VM 装好 Python 与 Device Worker（`--local` 模式，
deviceId 自动注册为主机名）。以下命令序列由 agent 经 win_* 工具族编排：

```
① win_baseline       安装前基线（程序/服务/Run键/计划任务/监听端口）
② win_sigcheck       目标安装包签名验证（无签名/自签名 = 供应链风险项）
③ win_install        静默安装（msiexec /qn | /S | /VERYSILENT）+ 安装期截屏
④ win_baseline       安装后基线（与①差分 = 安装行为报告）
⑤ win_registry Run   持久化键检查（新增 Run/RunOnce 项）
⑥ win_netstat        外联连接快照（C2/数据回传端点）
⑦ win_exec           启动安装后的目标应用
⑧ win_process        运行期进程监控（目标进程+子进程+路径）
⑨ win_netstat        运行期网络（与⑥差分 = 应用外联行为）
⑩ win_eventlog       应用事件日志（错误/安全事件）
```

每步证据 update_finding append_detail 补充到对应静态发现；差分结果
（新增文件/服务/持久化）作为独立 finding 登记（vulnclass=windows_behavior）。

VM 隔离纪律：未知应用仅在专用测试 VM 安装运行；每轮测试后快照回滚；
worker 以管理员运行（静默安装需要 UAC 提权）。

## 七、商业授权绕过（业务漏洞）——Windows 应用必查维度

Windows 商业软件普遍含授权/加密狗/订阅校验。授权逻辑缺陷属业务漏洞
（unlock = 商业损失），与代码漏洞同权重评估。

### 7.1 授权机制识别（反编译产物扫描）

| 授权形态 | 识别特征（.NET 反编译/PE 字符串） |
|---|---|
| 硬件加密狗 | DogChecking/DogValid/DogInvalid、Sentinel/HASP/ROCKEY、USB vendor ID |
| 在线激活 | LoginWebGetToken/Activate/HttpClient 授权端点、机器码指纹（CPU/磁盘序列号）|
| 离线 license 文件 | .lic/.license/.dat + RSA/AES 校验、base64 大块数据 |
| 注册表/配置授权态 | Trial/License/Expired 键值、日期比较逻辑 |
| 订阅时限 | DateTime.Compare/Expired 常量、试用期计数 |

### 7.2 绕过路径分析（三层）

1. **补丁级**：定位校验方法返回值消费点——IL 层 patch（`DogValid` 返回
   bool 的方法体改 `ldc.i4.1; ret`）、或跳转指令反转（brfalse→brtrue）。
   记录精确 patch 点（方法名+IL 偏移）。
2. **状态伪造级**：授权状态存注册表/配置/license 文件时——分析存储格式
   与校验强度（明文比较可伪造；RSA 签名则评估私钥保护与算法强度）。
3. **网络劫持级**：在线激活/校验走 HTTP 时——本地伪造授权响应
   （hosts 劫持 + FakeServer 返回预期 JSON/签名；HTTPS 需评估是否校验
   证书 pinning）。

### 7.3 评估产出要求

- 每条绕过路径：触发条件、patch/伪造的精确位置、解锁范围（全部功能/部分功能）
- 实际绕过验证（VM 内执行）：伪造状态/patch 后启动应用，确认功能解锁
- severity 定级：完全绕过=high、试用重置/部分功能=medium、仅信息泄露=low
- vulnclass=windows_license_bypass
