<div align="center">

# NS-5

**AI 自主渗透测试系统** —— LLM 驱动的多域安全评估平台（Go 后端 + Next.js 前端）

![Version](https://img.shields.io/badge/version-v1.0.17-blue) ![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go) ![Next.js](https://img.shields.io/badge/Next.js-15-black?logo=next.js) ![License](https://img.shields.io/badge/license-内部使用-orange)

**在线 Demo**：[https://artex-demo.vercel.app/](https://artex-demo.vercel.app/)

</div>

---

## ✨ 系统能力总览

### 六大评估域

| 评估域 | 能力要点 |
|---|---|
| **Web 渗透** | 资产测绘 / 端点发现 / 十余类漏洞逐类覆盖 / 流量验证 / 报告交付 |
| **代码审计** | 三层模型：SAST/SCA/Secret 工具扫描 → AI 深度审计 → 运行时动态验证 |
| **移动 App** | MobSF 集成（APK/IPA）→ 静态轨 ↔ 资产图闭环 → DroidBridge 真机动态 |
| **固件安全** | 样本解包 → rootfs 审计 → IDA 无头反编译 → 已知 CVE 对照（知识库） |
| **Windows 应用** | 静态 PE 分析批（pefile/capa/floss/yara）+ VM 动态轨（win_* 命令族）+ 商业授权绕过 |
| **AI 原生应用** | 本地引擎 ai_native_scan 三模式（指纹+CVE 对照 / MCP 五模式审计 / 大模型体检）+ OWASP LLM Top 10 用例库 + AIG 交叉对照 |

### 三大确定性确认原语（LLM 只编排，判定由响应确定性得出）

| 原语 | 机制 | 实锤对象 |
|---|---|---|
| **authz_matrix** | 同请求 × N 身份差分回放 | IDOR / BOLA / BFLA / 认证绕过 |
| **verify_timing** | 盲注统计差分（中位数分离 + 配对支持） | 盲 SQLi / RCE / SSTI |
| **scan_source_sinks** | 五语言危险 sink 扫描 → 路由桥接 → 活目标探测 | 白盒 sink ↔ 运行时联动 |

### 蜜罐感知系统（欺骗检测与行为防御）

deception_check 9 类信号三级评分 → 机制代登记 → 判定即终止 → deception gate 行为级阻断 → canary 会话归因。五轮对照实验：goal 强制 100% 识别 / 无强制 0 / **模板固化稳定使用——结构化强制消除 LLM 路径依赖**。

### 知识库（模型知识冻结的运行时解法）

四条更新通道（CISA KEV + NVD feed 每日同步 / git 知识仓库 / 评估自学习 / deception 运行时反馈）+ **三通道沉淀**（确定性提取 / agent 语义沉淀 / LLM 语义提取 pattern-semantic-*）+ kb_search 按需检索（**检索式架构——库大小与上下文无关**，当前 2300+ 条）+ CVE 参考链接（PoC/Exploit 按需现取）+ 评审流 Web UI（批准/驳回）+ worker 上下文自动注入。

### 资产收集中心（主动收集四通道）

**子域名枚举**（被动多源聚合：crt.sh + hackertarget + rapiddns + OTX 四源并行冗余 + DNS 字典爆破 + 泛解析防护）· **云平台同步**（阿里云/腾讯云/华为云——纯 HTTP 签名无 SDK 依赖，表单直传或凭据库选钥）· **手动批量导入**（URL/IP/域名类型自动识别）· **企业归因**（收集即归类企业→根域名→子域名树）· **级联清理**（删企业四路覆盖全清）· 凭据管理（AES-256-GCM 加密 / 编辑换钥 / 双向闭环）。

### 报告交付中心（Markdown 智能报告 → 多格式交付）

**Markdown 智能报告**（六域模板 → LLM 章节撰写——findings 事实约束防幻觉 + 多 profile 故障转移）→ **逐漏洞七要素**（名称 / 风险等级+CVSS / 类别 / 参考标准（OWASP Top 10:2025 + CWE MITRE 双官方链接——六域映射含 Windows/IoT/移动/LLM）/ 风险描述 / PoC 复现步骤 / 修复建议）→ **两步走编辑器**（预览 → 左右分栏 VSCode 式编辑 → 保存确认）→ **多格式导出**：Word（python-docx 自建专业样式：表头深青/斑马纹/黑体阶梯/企业 logo）/ HTML（内联 CSS 自包含单文件：CVSS 等级着色/代码高亮/logo 内嵌/打印友好）/ PDF（weasyprint 渲染——与 HTML 版式同源 + chromium/fpdf2 三级引擎）/ SARIF 2.1.0。**md 源单一真相架构**：任意次任意格式重复导出（旁车产物+按需现转+历史自愈）。

**自定义报告模板**：模板库仅接受 `.md` 导入（其他格式一律拒绝）→ 下载内置示例模板、修改后上传 → 生成报告时可选择任一自定义模板渲染（占位符体系：meta / LLM 章节 / 表格；未选则按分类用内置模板）。

### 治理体系

三态裁决（needs_validation/confirmed/rejected）· SARIF 2.1.0 导出 · 覆盖账本 · 幻觉审计防护（无源码=零 finding）· 评审流 · 审批记录（人工 + 模型双审查）· 漏洞复测

### 沙箱与编排

容器沙箱（L4 出站白名单 / 只读根 fs / cap drop / 资源限额 / canary 归因）· B1 清单驱动切片并行（大仓库 ~8 路由/切片）· 多 intent 并行 worker 池 · Graph 上下文注入（1-hop 相关节点 + 知识库参考）· Device Worker 双轨（Android 真机 / Windows VM）

### Harness 增强（默认开启，系统配置可关）

**完成判定外部评估**（planner 宣布目标达成后，独立模型对照证据复核；驳回重开 goal + hint 续跑，3 次上限 + 无进展熔断，评估不可用 fail-open）（阈值可在系统配置调整）· **结算前证据验收**（中高危 finding 缺结构化 PoC → needs_validation，不阻塞完成）· **重复调用防护**（同工具 + 同参数 + 同结果指纹滑窗，warn 3 / hard 5 + ping-pong，拦截并提示换法）· **上下文组成观测**（每轮 planner / 每次 worker run 记 `kind=context` 活动：system 字符数 / 工具数 / 输入字符数）


### 界面与体验（Horizon3 风格 v8）

- **双主题一致**：暗色（石墨 + 酒红顶栏，Skin A）与亮色共享同一套结构/排版（53px 顶栏、15px/600 导航、13px 大写表头、卡片圆角 10、正文 13px），只有颜色走 token；模块主题按主导航顺序红/青交替（总览红 → 评估任务青 → 资产管理红 → 漏洞管理青 → 报告管理红 → 会话管理青 → AI 原生红 → 系统青），子页面继承模块皮肤。
- **登录与初始化**：全屏明/暗双主题背景（WebP）、毛玻璃登录卡、NS-5 字标、主题切换、EN/中文切换、密码显示/隐藏；登录与初始化共用 AuthShell，成功后统一进入总览。
- **顶栏信息架构**：总览 · 评估任务 · 资产管理 · 漏洞管理 · 报告管理 · 会话管理 · AI 原生 · 系统（下拉）；中英双语，英文导航使用短名（Assets / Vulnerabilities / Reports / Sessions）。
- **视图条**：各模块顶部统一 44px ribbon（「概览 / Overview」区段标签 + 视图/筛选 chip）；<768px 自动切换 ☰ 抽屉导航。
- **搜索与标题**：Ctrl/⌘+K 打开命令面板；浏览器标题按当前模块生成（如「漏洞管理 · NS-5」），多标签可区分。
- **密度与响应式**：舒适/紧凑密度切换（ribbon/chip/表格/标题联动）；≤1600px 导航自动降字号；筛选条件写回 URL（如 `/function/findings?severity=critical`），刷新和分享可保留；漏洞管理不保存隐藏的本地筛选，点击顶栏「漏洞管理」回到默认列表。
- **总览**：Sankey 采用任务 → 资产 → CWE → 严重度四列，固定 Top 5 任务 × Top 4 资产 × Top 4 CWE 交叉流量（无聚合桶、无孤立节点）；图下标注口径与图中/全部发现数，右侧 CWE 详情显示图中/全部数量并支持跳转该类发现；加载与空态完整。
- **漏洞管理**：漏洞类型归一为 CWE（列表/筛选/详情/总览同口径）；支持勾选后批量标记处置状态（小批次并发，统计与当前视图自动刷新）；勾选框为 18px / 2px 边框 + 选中行高亮；筛选深链可分享、刷新保留。
- **视觉资产**：NS-5 字标使用本地内嵌 Bahnschrift（DIN 风格）；探索链路使用单色线稿图标集与凭证标注；卡片标题统一 13px 大写 + 单色图标。
- **全站 i18n（中/英）**：`t()` 字典缺失 0；JSX 文本/属性硬编码中文清零（四批覆盖 AI 原生/聊天、任务全模块、漏洞/资产/工具/设置/组件等，新增约 250 条翻译）；英文界面覆盖导航、表格、按钮、空态、设置说明与后端 seed 文案（工具/规则/Agent 模板）；非 JSX 的动态模板/Toast 仍有少量待清理。
- **无障碍与细节**：无名称控件 0；各主路由均有 H1；任务/发现/Agent 缺少 id 时显示友好空态；空态/加载态统一 `SimpleEmpty` / `LoadingBlock`；页面不可见时暂停轮询；任务/漏洞/流量等页面的行内小按钮仍有 24px 以下热区，后续统一增大。

---

## 📸 截图预览

> 完整交互见[在线 Demo](https://artex-demo.vercel.app/)。

| 仪表盘（总览 / Token 消耗 / 活动流） | 任务列表 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 任务 · 执行过程（会话 / 工具调用） | 探索链路 |
| :---: | :---: |
| ![执行过程](screenshots/sessions.png) | ![探索链路](screenshots/graph.png) |

| 发现 | 资产 |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![资产](screenshots/assets.png) |

| 资产覆盖图（力导向布局 · 已测高亮） | 流量录制 |
| :---: | :---: |
| ![资产覆盖图](screenshots/assets_test.png) | ![流量](screenshots/traffic.png) |

| 人在环路对话 | Agent 管理 |
| :---: | :---: |
| ![对话](screenshots/chat.png) | ![Agent](screenshots/agents.png) |

| 拦截审批 | LLM 配置 |
| :---: | :---: |
| ![拦截](screenshots/intercept.png) | ![LLM](screenshots/llm.png) |

---

## 🚀 快速开始

> 依赖 **PostgreSQL**；探索需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配）。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/APT-101/BeeKeePer.git
cd BeeKeePer
./install.sh
```

脚本会：检测 / 自动安装 Docker → 让你选 **① 全部 Docker** 或 **② 本地编译运行**：

- **① 全部 Docker**：填一个 Postgres 密码（可回车随机）→ 自动写 `.env` → `docker compose up -d`
- **② 本地运行**：选数据库（连已有 / 用 Docker 起一个）→ 生成 `config.json` → `go` 编译内嵌单二进制 → 启动

装好后打开 **http://localhost:8787**（首次进入 `/setup` 设置管理员密码）。

### 方式二：Docker Compose

```bash
git clone https://github.com/APT-101/BeeKeePer.git
cd BeeKeePer
cp .env.example .env          # 填 POSTGRES_PASSWORD、可选 ANTHROPIC_API_KEY
docker compose up -d          # 拉取 autumn27/artex 镜像 + postgres
# → http://localhost:8787
```

镜像已含常用工具（ripgrep/curl/vim/npm/nmap…）；`./skills` 与 `./data` 以绑定挂载持久化。

### 方式三：预编译二进制（Releases）

到 [Releases](https://github.com/APT-101/BeeKeePer/releases) 下载对应平台的 zip，解压后得到 `artex` + `start.sh`（Windows 为 `start.bat`）+ `skills/` + `config.example.json`：

```bash
cp config.example.json config.json   # 填好 database 连接
./start.sh                           # → http://localhost:8787
```

> 请用 `start.sh` / `start.bat` 启动——它是守护脚本：程序退出后按退出码决定是否重新拉起。后台常驻：`nohup ./start.sh >artex.log 2>&1 &`

### 方式四：从源码编译

```bash
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

跨平台 Release 压缩包：`./build.sh --release`（默认 Linux amd64/arm64、macOS amd64/arm64、Windows amd64；`ARTEX_TARGETS` 可自定义，`--upx` 可选压缩）。

### 首次评估

1. **新建任务**：选择评估模板（六域）→ 填目标资产对象 → 创建
2. **自主探索**：planner 分解目标 → worker 并行执行 → 全程工具调用可在「会话」页观察
3. **人在环路**：敏感操作经「拦截审批」（人工允许/拒绝或模型辅助裁决）
4. **交付**：发现列表 / SARIF 导出 / 结构化报告 / 覆盖账本

---

## 🔄 更新升级

> 升级只换程序、不动数据：Postgres 数据卷、`./data`、`./skills` 都会保留。**数据库迁移无需手动执行**——`artex` 每次启动幂等重跑 `schema.sql`（"重启即迁移"）。升级前建议备份。

> 系统配置页的「版本与更新」入口已移除，请使用下面的方式升级。

### 方式一：一键更新脚本

```bash
cd BeeKeePer && ./update.sh
```

可选 `git pull` → 选 **① Docker 更新** 或 **② 本地编译更新**（与 install.sh 对应）。

### 方式二：Docker Compose

```bash
git pull
docker compose pull artex && docker compose up -d artex   # 换新镜像重启即自动迁移
```

### 方式三：预编译二进制

[Releases](https://github.com/APT-101/BeeKeePer/releases) 下载新版 zip → 停旧进程 → 覆盖 `artex` 与 `skills/`（保留 `config.json` 与 `data/`）→ `./start.sh`。

---

## ⚙️ 配置

**数据库**（`config.json`，或环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI「LLM 配置」页填写。可选：`ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`。任务级 LLM 配置链支持**故障转移**（首选项故障自动切换备选）。

**沙箱镜像**：`ARTEX_SANDBOX_IMAGE`（默认 `artex-sandbox:latest`；固件/Web/代码审计建议 Kali 底座 `artex-sandbox:kali`——内置 binwalk/nmap/gcc 等约 41 个工具）。

**并发**：每任务的 work agent 数在「系统设置」配置（默认 3）。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端+API，`-proxy` 流量录制代理）。

**IoT 固件审计（可选）**：系统配置页「反编译（IDA 无头导出）」卡片填 IDA 目录与 INP.py 路径；或 `ARTEX_IDA_DIR`（回退链：设置 → env → PATH 的 `idat`）。

---

## 🧩 核心功能详解

### 安全治理：审批 · 拦截 · 模型审查

- **审批记录**：工具请求与审批裁决分栏展示；展开可查看当前轮输入、会话片段、模型/规则初判、执行输出与调用 ID、SHA-256 指纹。审批状态与执行结果分别保存，重复提交返回 409；「来源」可跳转完整对话定位原始调用。
- **上下文模型审查**：审查模型接收版本 4 JSON（本机工作目录/简短背景/工具名/参数）——背景仅取当前用户消息（≤4KB 截断），不发送历史调用；模型裁决 JSON 必须包含"实际操作、后果、命中规则"，缺失按失败策略处理。官方默认规则与工具拦截范围不变，仅范围内未命中规则的调用进入模型审查。
- 会话审计片段：最多 24 条、每条 8KiB；当前轮输入 ≤32KiB、执行输出 ≤64KiB，截断明确标注。

### 资产收集中心

**目标资产 → 资产收集**：主动收集四通道——

- **子域名枚举**：被动多源聚合（crt.sh 证书透明 + hackertarget + rapiddns + alienvault OTX 四源并行，单源限流自动兜底）+ DNS 字典爆破（~200 前缀 + QPS 低调控制）+ 泛解析防护（随机子域预检 + 记录值过滤）。
- **云平台同步**：阿里云（云解析域名/解析记录/ECS 公网 IP）、腾讯云（DNSPod/CVM）、华为云（公网 Zone/浮动 IP）——纯 HTTP 签名实现（V1-HMAC-SHA1 / TC3 / HWS），无 SDK 依赖。AK/SK 三种用法：表单直传（用完加密代存）/ 凭据库选择 / SK 留空自动回落已存密钥。
- **手动批量导入**：URL/IP/域名混合列表粘贴——类型自动识别（http→服务 / 纯 IP→IP / 域名→子域）。
- **企业归因**：收集时可选关联企业（自动建企业 + scope 挂载 → 资产树自动归类企业→根域名→子域名→IP）；收集账本全审计（source/参数/计数/资产 ID）。
- **凭据管理**（系统 → 凭据管理）：AES-256-GCM 加密存储（密文只写不读）· 编辑换钥（留空=保持原密钥）· 取用审计 · 与云同步/agent get_credential 双向闭环。

### 资产同步（ScopeSentry）

支持从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 直接同步资产：「资产同步」页填地址与 API Key → 按项目/任务维度选择目标与资产类型（域名/子域/IP/端口/站点/端点）→ 一键导入并按公司资产范围归并进资产图。

### 漏洞复测

任务详情「复测」页签：选择漏洞 → 发起复测（可选修复版本/测试条件）→ 独立复测 Agent 会话（`retester` Agent 可配置）→ 结论三分类（仍可复现/已修复/无法确认）→ 「已修复」自动更新处置状态。原始证据与报告始终保留。

### 报告交付中心

**生成流**：任务详情「报告」页签 → 参数（项目/产品/测试人员/关联企业 logo）→ 生成报告（Markdown）→ 预览确认 → 编辑（左右分栏源码｜实时渲染）→ 保存。

**导出流**：报告内容底部按格式导出——Word / HTML / PDF / SARIF。HTML 与 PDF 同源 CSS（weasyprint 渲染——表头深青/斑马纹/代码块/CVSS 等级红橙黄绿着色/logo 内嵌）；Word 为 python-docx 自建样式（脱离上传母版）；SARIF 2.1.0 接入 IDE/SOC。

**架构**：Markdown 源恒为单一真相（登记不变）——导出产物为旁车文件，比源新则复用、缺则按需现转；任意格式可任意次重复导出，历史报告可重新载入编辑。

**报告管理页**：历史报告（点击标题直达任务报告页——自动载入编辑器）/ 模板库（仅 .md 导入 + 示例模板下载，上传后可用于生成）/ 企业档案（logo 上传）。

### IoT 固件安全评估

**使用流程**：固件样本上传（自动登记固件资产）→ binwalk/7z 解包 → rootfs 审计（三层模型复用）→ 组件资产登记 → 已知 CVE 对照（知识库检索）。

**固件反编译**：IDA 无头导出（idalib）——产物进入代码审计轨深度分析。

**红线**：固件评估全程只读取证；刷写/篡改类操作明确排除。

---

## 🏗️ 系统架构

### 总体分层

```text
┌─────────────────────────────────────────────────────────────┐
│  Next.js 前端（控制台：任务/发现/资产/会话/系统管理）          │
├─────────────────────────────────────────────────────────────┤
│  Go 后端（:8787）                                            │
│   ├ Manager：任务/探索图/资产图/审批/编排                     │
│   ├ Engine：planner 多轮规划 → worker 并行执行 → 完结闸门     │
│   ├ 工具层：Bash 沙箱/确定性原语/deception/kb_search/移动/固件 │
│   └ 知识库：feed 同步/提取管线/评审流/检索                     │
├─────────────────────────────────────────────────────────────┤
│  PostgreSQL（任务/探索图/资产/审批/知识库/报告）               │
│  沙箱容器池（L4 出站白名单 · canary 归因 · Kali 工具链）       │
│  Device Worker（Android 真机 / Windows VM 命令队列）          │
└─────────────────────────────────────────────────────────────┘
```

### 双图架构 + 知识库层

- **探索图**（单次评估过程）：intent → finding/fact/goal——节点 + 边构成评估证据链
- **资产图**（目标资产）：域名/服务/app/固件组件/mobile_app——评估对象与覆盖追踪
- **知识库层**（跨任务知识复用）：knowledge/ 目录 markdown 条目（cve/technique/honeypot/stack 四类）——四条更新通道保鲜，agent 经 kb_search 按需检索，蜜罐特征由 deception 系统动态编译（信号库迭代不改码）

### 引擎与意图生命周期

```text
planner 多轮规划（goal 分解 → intent 派发）
  → worker 认领执行（LLM 会话 + 工具调用 + findings 写回）
    → 完结闸门（缺层自动派补齐意图）
      → 终态（done/timeout/failed）→ 知识提取 → 候选评审
```

### worker 间的过程级信息交换

- **Graph 上下文注入**：worker 领取意图时沿探索图边 1-hop 遍历相邻发现/事实（防重复发现 + 先验）+ 知识库参考自动注入
- **planner todolist**：多轮共享 todolist 维持稳定攻击链路
- **重载荷落盘**：大产物落工作空间（上下文只带引用），跨分段续跑

---

## 🛠️ 开发

### 手动漏洞复测

「复测」页签：分页选择漏洞 → 发起复测（独立 Agent 会话）→ 结论三分类（仍可复现/已修复/无法确认）→ 「已修复」自动更新处置状态。首启预置可编辑的 `retester` Agent；同一漏洞复测中复用已有会话。

### 本地运行与测试

```bash
./dev.sh    # 后端(:8787) + 流量代理(:8788) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代后端，热更新）
- 测试：`go test ./...`
- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## 📜 版本历史

| 版本 | 核心 |
|---|---|
| **v1.0.17** | 登录/初始化重设计与统一入口；模块主题红/青交替；总览 Sankey 口径统一；漏洞分类归一 CWE、批量状态处置、勾选框与选中行、模块返回默认筛选、深链首屏竞态；全站 JSX 文案英文化清零（新增约 250 条翻译）；日期/状态/术语统一、字号下限 11px、Ctrl+K 搜索、按模块设置标题、无 id 详情空态与无障碍补全、WebP 登录背景；移除页面一键更新入口与临时概念页 |
| **v1.0.16** | 界面体系与多语言大版本：Horizon3 风格 v8（双主题结构一致、Skin A/B、8 模块顶栏与命名、44px 视图条、密度切换、NS-5 Bahnschrift 字标）；顶栏/窄屏导航与模块 IA 重整（资产管理/漏洞管理/报告管理/会话管理/AI 原生/系统）；全站 t() 英文化 0 缺失 + 后端 seed 词典化；筛选条件写回 URL、轮询可见性暂停、空态/加载态统一、aria-label/热区等可访问性修复；trailingSlash / t() 字面量渲染 / 布局溢出修复 |
| **v1.0.15** | 修复与加固：ResultVerifier 三态改写 payload.state（原写 node.state 违反 ck_node_state 约束、一直静默失效）；worker 流量提示禁止 --noproxy 绕过记录代理（自动绑定恢复，task 366 回归 3/3）；M4-1 worker system 静态前缀可缓存；Harness 阈值可在设置页配置；任务 findings 上限 200→2000；GoalJudge 证据包 30→50；noa 归档 30 天自动清理 |
| **v1.0.14** | Harness 增强三件套：GoalJudge 完成判定外部评估 / ResultVerifier 结算前证据验收 / LoopGuard 重复调用防护（+ ping-pong）；上下文组成观测（kind=context）；norma v0.4.4 升级；修复仪表盘与 ⌘J 搜索 500 条截断；⌘J「查看全部」深链 |
| **v1.0.13** | 产品体验与模板体系：自定义 .md 报告模板参与生成（模板导入仅 .md / 示例模板下载 / 生成时可选）；历史报告跳转链；总览 4 卡等高单行 + Token 计量账本统一；仪表盘钻取/发现操作条/实体搜索；全站英文 i18n 清扫 + 导航重组（知识条目归系统组）|
| **v1.0.12** | 报告交付中心：MD 智能报告（LLM 章节防幻觉+七要素逐漏洞+OWASP 2025/CWE 链接）→ 两步走编辑器（左右分栏）→ 多格式导出 Word/HTML/PDF/SARIF（weasyprint 同源版式/md 源单一真相架构）|
| **v1.0.11** | 品牌重塑 NS-5 + 资产收集中心（四通道/云三平台/企业归因/级联清理/凭据闭环）+ AI 原生本地引擎（ai_native_scan 三模式 + OWASP 用例库）+ 知识库三通道沉淀 |
| **v1.0.10** | README 全面重写（系统能力总览）+ 评审操作落地 + 种子部署修复 |
| **v1.0.9** | 知识库模块正式版（四条更新通道/检索式架构/评审流/2057 条实测）|
| **v1.0.8** | 蜜罐感知系统（deception_check/机制代登记/判定即终止/gate 阻断/canary 归因）|
| **v1.0.7** | 三大确定性确认原语 + 三态裁决 + 覆盖账本 + SARIF + 方法论五节 |
| **v1.0.6** | Windows 评估域 + 中英文切换 + 六标准模板 + 侧边栏五组 |
| **v1.0.5** | B1 切片并行编排 + AI-Infra-Guard + 报告管理 + findings 自治 |
| **v1.0.4** | 代码审计三层模型 + OVAA/Juice Shop/Pikachu 三基准实证 |

---

## 交流群

扫码关注微信公众号 **SecSentry**，在公众号后台私信即可入群交流。

<div align="center">

<img src="screenshots/wx.png" alt="微信公众号 SecSentry" width="480" />

</div>

---

## 参考

https://github.com/oritera/Cairn


## 许可

仅供授权测试与研究使用。
