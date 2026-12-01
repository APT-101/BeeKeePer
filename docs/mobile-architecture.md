# 移动端架构（Android / iOS）：双轨设计

状态：已决策（架构采纳，分期实施）。参考实现：Full-Chain-Sentinel-System（docs/mobile.md · packages/droid-apk · packages/web/ios/README.md）。

## 决策摘要

| 轨道 | 输入 | 宿主 | 来源 |
|---|---|---|---|
| **静态检测** | APK / 砸壳后的 IPA dump | Kali 沙箱内工具链（jadx / apktool / mobsfscan） | BeeKeePer 沙箱模式 + MobSF 静态引擎 |
| **动态测试** | 真机 / 模拟器在线 | **Device Worker（宿主机 Python）+ adb**；远程真机走 Bridge（轮询版，规划中） | **HTTP 轮询命令队列**（v2，2026-12-01；替代 WS 反连） |

划分原则：**纯静态检测不需要设备**（量大管饱，一次扫描全量覆盖）；**运行时行为只有动态才能发现**（运行时解密、真实服务端交互、加密的实际行为、反检测对抗）。

## 动态轨传输层 v2：Device Worker + HTTP 命令队列（2026-12-01，替代 WS 反连）

### v1（WS 反连）为什么被替换

v1 采纳 Sentinel 的 WS 反连（设备主动 wss 连控制台，DroidBridge APK 内 root shell 执行）。实战暴露的根本缺陷——**长连接在真实环境里保不住**：

- 雷电模拟器的进程管理周期性冻结/杀掉前台服务 → **40 秒必掉**（电池优化白名单/守护进程双进程都扛不住模拟器自己的清理策略）；
- WS 长连接经 NAT/代理被空闲超时切断；
- 大文件传输塞满设备端 OkHttp 发送队列（4MB 水位）→ 背压超时 → 18.6MB APK 推送反复失败。

### v2 架构：命令队列 + 设备执行节点

```
BeeKeePer 控制台（服务器）
    │ HTTP（agent 入队 / 轮询结果）
    │
    ├─ 命令队列 mobile_commands 表（pending→executing→done/failed，原子认领防双发，
    │  executing>120s 自动回收重派）
    │
    ├─ POST /api/mobile/queue           （agent 提交命令）
    ├─ GET  /api/mobile/queue/cmd/{id}  （agent 轮询结果）
    ├─ GET  /api/mobile/queue/poll      （Worker 认领，token 认证挂根 mux，附带设备心跳）
    └─ POST /api/mobile/queue/result    （Worker 回传，含重载荷富化）
              │
    Device Worker（Python，跑在能 adb 到设备的宿主机上，pip install requests 即可）
              │ adb（模拟器 localhost / USB / 网络 adb）
        模拟器 / 真机
```

**轮询模式无长连接可断**——每次 poll/result 都是独立 HTTP 短请求：Worker 进程被杀后重启继续 poll；
命令持久化在数据库，设备离线时排队等待；NAT/防火墙不再影响。实测：**880+ 命令、数小时连续运行、97.8% 成功率**。

### Device Worker 设计

- **单文件 Python**（`server/device_worker.py`，~250 行），控制台内嵌分发（`GET /api/mobile/worker/download?token=xx`）——设置页一键下载，无需从仓库取文件。
- **adb 自动探测**：`--adb` 显式指定 → PATH → ANDROID_HOME → Windows 常见 SDK/模拟器位置（雷电/MuMu/夜神 glob）→ Linux 标准路径。
- **心跳注册**：poll 请求附带 adb 设备列表（`devices=serials`），控制台记录最近心跳（30s 判定在线）——设置页展示 Worker 在线状态 + 设备列表；无设备时走 `hbOnly=1` 心跳-only 模式（区分「进程活着没设备」vs「进程死了」）。
- **adb 自动探测覆盖 root**：rooted 设备/模拟器上 `su -c` 经 adb 一样可用（单引号 `'"'"'` 标准转义）——frida push、私有数据读取、Provider 越权测试全部覆盖。

### 重载荷边界（防上下文爆炸）

移动工具的产物（截屏 PNG ~200-500KB、ui_dump XML ~200KB、pull 文件）**在队列边界统一落盘**到
`tasks/<id>/mobile/`，agent 只拿到 `file_path + bytes + 摘要`——LLM 对话上下文不进任何二进制/XML 大载荷。
（BugBazaar 实测：无此边界时 9 分钟即触发 LLM 网关 `ACG_ROUTER_CAPACITY_EXCEEDED`；加边界后全轮跑通。）

### DroidBridge APK 的去留

WS 反连代码已删除（`197c324`，git 历史可考）。**远程真机场景**（设备部署在现场、无宿主机可跑 Worker）
未来以「DroidBridge 轮询版」回归——复用同一套命令队列（GET poll / POST result），仅把设备端传输从
WS 长连接改为 HTTP 轮询，即可获得与 Worker 同级的稳定性。


## 静态轨：MobSF 静态引擎（外挂服务，M1 已完成）

- **形态（v1.0.3 实施定稿）**：**用户自行部署完整版 MobSF 服务**（docker 容器，Web UI 可独立使用），BeeKeePer 做**外挂引擎 REST 集成**（`server/mobsf.go`）——与 AI-Infra-Guard 外挂引擎同模式。设置页（系统设置→外挂引擎卡片）配置 API 地址 + key，BeeKeePer 不自带 MobSF 运行时。
- **调用链**：`mobsf_scan` 工具 / `POST /api/tasks/{id}/mobsf/scan` → upload（`POST /api/v1/upload`）→ **scan 触发（`POST /api/v1/scan`，form `hash`+`re_scan`）** → report（`POST /api/v1/report_json`，form `hash`）→ 报告 JSON 落 `tasks/<id>/mobsf/<hash>.json` + 摘要返回 agent。
- **⚠️ MobSF 4.x API 语义变更（排障实录）**：4.x 把「上传」与「扫描」**分离**——`upload` 只入库返回 hash，**`/api/v1/scan` 才触发分析**（3.x 是上传即扫描一体）。缺失 scan 调用会呈现：SCAN_LOGS 恒空、记录永挂 PENDING、report_json 永远 404 "Report not Found"，且 **MobSF 的 Django 对成功的 200 请求不打日志**（日志里只有轮询 404），极易误判为 MobSF 实例问题。已按 MobSF 4.6.9 官方文档补齐（`5998de5`），三真实靶标验证通过。
- **注入 wire（双通道）**：worker（意图执行）在 `agentsForTask` 构造处 wire；main agent（chat 场景）在 MainAgent 加 `SetMobsfScan` + Chat 装配转发，server 侧两处注入。`buildPlannerWorker` 路径的 worker 另行接线——**三处缺一不可**（311/312 曾因漏 wire main 报"未接线"）。
- **前台上传上限**：chat 附件 `maxChatUpload` 512MB（大 APK/固件包前台直传；MobSF 上传上限 1GB）。
- **架构纪律（硬约束）**：**纯静态检测一律走 MobSF 引擎**，agent 是编排者（调 mobsf_scan、读报告、甄别、登记 insert_finding/insert_components），**禁止用 Bash/python/unzip 本地解析 APK 替代**——本地静态分析质量与可复现性不可控，且会让 MobSF 报告体系失真（312 的 Bash 兜底即为反面案例）。MobSF 失败时意图标 blocked 上报，由人修引擎后重排。
- **沙箱内 mobsfscan CLI**：保留为沙箱工具链的一部分（ jadx/apktool 用于动态轨的静态辅助），但**不再是静态审计的执行路径**。
- **产出接入**：manifest 导出组件 → `insert_components`（与固件组件同体系）；code_analysis/binary_analysis/secrets/appsec 高危条目 → 甄别后 `insert_finding`；manifest 分析（权限/allowBackup/debuggable）→ 逐项字节级验证后登记。
- **iOS 静态的前提是砸壳**：App Store IPA 是加密的，MobSF 的 iOS 静态扫描要砸壳后的 dump——而砸壳需要越狱设备（SentinelBridge 的 MachO.swift）。**iOS 的静态与动态是串联的，不是并列的**。
- **M1 验证记录**（MobSF 4.6.9 实例 172.16.80.104:8000）：
  | 靶标 | 大小 | 链路耗时 | 产出 |
  |---|---|---|---|
  | OVAA 1.0.0（18 已知漏洞靶标） | 5.5MB | ~4min | 报告 + WebView 攻击面 finding |
  | MASTG-DEMO-0088（MASTestApp） | 33MB | 4:39 | 17 findings（allowBackup/debuggable 字节级验证） |
  | ViPlexHandy 6.0.4（真实商业 app） | 162MB | ~5min | 17 findings——硬编码 OAuth 凭证（high）、usesCleartextTraffic、CBC/MD5 弱加密、71/84 native 库标记 |

## 动态轨：设备池 + Sentinel 反连

### 设备接入矩阵（2026-12-01 更新）

> **架构演进**：2026-11-27 决策以 Bridge 反连为主力；2026-12-01 实战验证后升级为
> **Device Worker（HTTP 队列）为主力**——WS 反连在模拟器/远程网络环境反复掉线（40s 必掉），
> 轮询模式彻底消除传输层不稳定。DroidBridge APK 保留代码（git 历史），未来改造为轮询版后
> 服务「无宿主机的远程真机」场景。

| 接入方式 | 形态 | 覆盖场景 | 稳定性 |
|---|---|---|---|
| **Device Worker + adb**（主力） | 宿主机 Python 进程，HTTP 轮询命令队列，adb 执行 | 模拟器（雷电/MuMu/AVD）、USB 真机、网络 adb 真机 | ✅ 实测数小时稳定（880+ 命令） |
| Bridge 轮询版（规划） | DroidBridge APK 传输层改 HTTP 轮询 | 远程真机（部署在现场、无宿主机） | 规划中 |
| Bridge WS 版（已删） | DroidBridge APK wss 反连 | —— | ❌ 40s 必掉，已移除 |

统一接口保留：**占用锁**（任务独占设备）+ **心跳健康**（Worker poll 附带设备列表）+
**复位语义**——队列模式复用同一抽象（任务级命令按 task_id 隔离）。


### iOS 的硬边界

- **iOS 模拟器不是 iOS**：Xcode Simulator 跑的是 macOS 进程，App Store IPA（加密 arm64 Mach-O）装不上——**iOS 动态只有越狱真机 + SentinelBridge 一条路**。
- 反模拟器检测：银行/风控类 app 在模拟器上直接拒绝运行——**真机是这类目标的唯一覆盖**。
- 越狱生态碎片化：rootful（iOS 14-15/checkra1n）/ rootless（iOS 15-16/Dopamine）双形态打包；roothide（随机越狱根）不支持——设备选型提前定。

## 静动接力（planner 编排价值）

- **静态发现 → 动态验证**：manifest 导出组件、硬编码 URL/密钥 → planner 生成动态验证意图（这正是引擎"静态线索 → 动态验证"编排的移动端应用）。
- **动态产出 → 静态深化**：动态发现的加密函数/协议 → 反编译源码深挖（同固件审计的反编译链复用）。
- **iOS 砸壳 → 静态输入**：SentinelBridge 砸壳 dump → MobSF 静态引擎扫描。

## 控制台侧落点（BeeKeePer 对应）

| Sentinel 组件 | BeeKeePer 落点 |
|---|---|
| ios-gateway.ts / 设备网关 | server **命令队列传输层**（mobile_commands 表 + poll/result/submit 端点 + Worker 心跳注册），对齐 engine/task 编排 |
| ios-frida-tool / decrypt-tool / capture-tool / http-log / bundle | 注册为 **LLM 工具**（tools_mobile.go），走现有 guard/审批链 |
| TCP 隧道三件套 | 接入现有 **MITM 代理**（:8788）——设备流量经隧道进录制，与 Web 任务同一套 traffic 分析 |
| DroidBridge/SentinelBridge 设备端 | 新增 `bridges/` 模块 fork 改造（协议层几乎不动） |
| 设备注册表 + token | 扩展**设备占用锁**（Sentinel 没有：它单设备单任务） |
| 证书指纹 pin + token 配对 | 沿用 |

## 安全边界

- 设备端 daemon 只执行收到的命令；**审批在控制台侧**（guard hook 链）。
- 动态任务结束的**设备复位**是必须项：模拟器=快照恢复；真机=复位钩子（卸测试包/清 hook 残留/恢复系统设置）——否则多任务互相污染。
- 公网必须 wss + 证书指纹核对；本地控制页只绑回环。
- pull/push 路径限制在任务工作目录内（控制台工具层校验）。

## 分期实施

1. **M1（静态先行，✅ 已完成）**：外挂 MobSF 服务 REST 集成；移动静态任务（APK/IPA 上传 → 扫描 → finding/组件登记）；Android（OVAA/MASTG/ViPlexHandy）+ iOS（iBugBazaar）双平台验证。
2. **M2（动态 Android，✅ 已完成——v2 传输层）**：
   - **传输层**：HTTP 轮询命令队列（mobile_commands 表 + poll/result/submit 端点）+ Device Worker（Python，adb 执行，脚本由控制台分发）；~~WS 反连~~（已移除：长连接在模拟器/远程环境反复掉线）+ ~~DroidBridge APK~~（已删，git 历史可考；轮询版待远程真机场景触发）。
   - **LLM 工具层**：mobile_exec / mobile_ui_dump（uiautomator dump → server 解析元素清单）/ mobile_tap / mobile_swipe / mobile_text / mobile_screencap / mobile_pull / mobile_packages / mobile_logcat——全部经队列路由，重载荷落盘。
   - **前端**：设置页 Device Worker 卡片（在线状态/设备列表/一键复制启动命令/脚本下载/token 管理）。
   - **任务生命周期**：chat 回合结束自动完结（意图全结算 + 引擎空闲 → done，新消息自动复活）。
   - **实战验证**：BugBazaar 1.2.1 全流程——真机/模拟器安装启动 → UI 遍历 → SQL 注入绕过认证（HIGH）→ ContentProvider 读/写越权（HIGH/MEDIUM）→ 导出组件（LOW×3）→ Razorpay 支付活动暴露（LOW）；880+ 命令 97.8% 成功率。
3. **M3（动态 iOS，⏸ 挂起——2026-12-01 决策）**：SentinelBridge fork + iOS 工具层，**待越狱真机到位后再启动开发**。挂起原因：当前无越狱/root iOS 设备可用。注意两点继承结论：① 传输层直接采用 HTTP 轮询命令队列（Android 实测结论——不重复 WS 反连的弯路）；② iOS 静态不依赖 M3（砸壳 dump 可由外部提供，MobSF 静态轨已独立验证——任务 314 iBugBazaar 17 findings 含 CRITICAL 硬编码凭据）。
4. **M4（串联）**：静态发现→动态验证意图的 planner 编排；设备复位钩子；多设备调度。

## 与现有执行环境声明的关系

本文取代执行环境表中的「Android：本地模拟器 + adb 连接方式（未排期）」与「iOS：未涉及」两行的**架构决策**；实施节奏见分期。adb 降级为本地模拟器/真机调试的快捷通道，不再作为主架构。
