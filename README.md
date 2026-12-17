<div align="center">

# ARTEX

AI 自主渗透测试系统（Go 后端 + Next.js 前端）

> **v1.0.9** · 本轮新增：**知识库模块（模型知识冻结的运行时解法）**——**四条更新通道**（① git 知识仓库同步 ② CISA KEV+NVD 公开情报 feed 每日自动同步——确定性模板转换零幻觉 ③ 评估自学习——任务终态确定性提取 findings 知识候选 ④ deception 运行时反馈签名进化）；**kb_search 按需检索工具**（knowledge/ 目录确定性文件检索——检索式架构，库大小与上下文无关）；**deception 信号文件化**（knowledge/honeypot/ 特征文件动态编译——蜜罐信号库迭代不改码）；**模板结构化强制三连**（v3 deception_check 前置 0→6 引用 / v4 kb_search 指引 0→16 调用 / v5 规划粒度固化 3~15 波动→17 稳定——goal 指引=结构化行为三次实证）；**Web UI 知识库页**（条目浏览/检索/同步/统计，侧边栏「知识库」组）；**worker KB 参考注入**（intent/finding 双驱动——意图上下文自动携带相关知识参考）；**终态触发统一**（done/timeout/failed 全覆盖——超时任务 findings 同样沉淀，知识库 2057 条）；**附带修复**：沙箱 DNS（内网域名可达）、模板 goal 服务端解析（API 创建空 goal 修复）、Evidence 对象反序列化（RawMessage 兼容）

> **v1.0.8** · 本轮新增：**蜜罐感知系统（欺骗检测与行为防御）**——**deception_check 确定性欺骗评分**（9 类信号加权：pickle/joblib 执行格式、/backup//debug/ 诱饵路径、测试域邮箱、凭据可访问性异常等，≥4 suspicious / ≥8 probable-honeypot / ≥14 高置信三级姿态——识别→分析→判断模拟人类直觉链）；**机制代登记**（suspicious ≥4 即 harness 自动登记 deception-honeypot finding，state 分级 4-7 needs_validation / ≥8 confirmed——识别不依赖 agent 探索路径，每任务一次防重复）；**判定即终止**（probable-honeypot ≥8 机制硬终止 + deception finding 代登记完整证据链——误判可恢复：终止原因完整记录，人工审查后可重跑）；**deception gate 行为级阻断**（Bash 命令目标命中 deception_risk findings 主机 → deny——agent 无法继续在蜜罐上浪费精力，评估资源机制性转向真实目标）；**canary 归因基建**（沙箱创建注入 ARTEX_CANARY 每任务确定性生成 sha256(taskID)——蜜罐类目标 payload 链读取实现会话归因，ArtexPot 类环境 beacon→canary→完整 implant→C2 会话全链验证实测 LIVE）；**模板 v3 deception_check 前置固化**（Web 渗透测试模板 goal 内置蜜罐感知阶段——deception_check 使用从 0 → 6 引用，自主识别路径依赖被模板结构化强制消除）；**沙箱 DNS 修复**（egress 白名单域名宿主侧解析注入 /etc/hosts——内网域名目标可达）；**对照实验方法论**（强制 100% 识别 / 无强制 0 / 模板固化稳定使用——五轮实验量化自主识别的路径依赖性与结构化兜底有效性）

> **v1.0.7** · 本轮新增：**逻辑漏洞挖掘能力（确定性确认原语）**——**authz_matrix 越权差分**（同一条请求 × N 身份确定性回放，响应差分即 IDOR/BOLA/BFLA/认证绕过实锤——LLM 只编排，判定由响应确定性得出）；**verify_timing 盲注统计差分**（baseline/probe 配对测量 × 3-5 对，中位数分离 + 配对支持双阈值——盲 SQLi/RCE/SSTI 实锤，实网自测 999ms 分离 3/3 对复现）；**scan_source_sinks 源码→运行时桥**（五语言 curated 危险 sink 确定性扫描 → 路由桥接 → 活目标探测三环闭环——白盒 sink 发现路由背后的危险代码）；**三态裁决**（finding state needs_validation/confirmed/rejected——创建默认待验证，set_state 升降级，SARIF properties.verification 透传）；**覆盖账本**（B1 切片覆盖证明——切片/路由/状态聚合，覆盖证明"查了什么"与发现清单互补）；**SARIF 2.1.0 导出**（接入 IDE/SOC）；**Graph 上下文注入**（worker 领取意图时沿探索图边 1-hop 遍历相邻发现/事实——防重复发现 + 先验）；**方法论五节**（对抗复核纪律/增量审计基线/威胁模型草稿/深挖四式/源码→运行时桥——Cloudflare security-audit-skill 与 Xalgorix 借鉴）

> **v1.0.6** · 本轮新增：**Windows 应用安全评估域 + 全局体验升级**——**Windows 双轨评估**（静态：沙箱 PE 分析批 pefile/capa/floss/yara/msitools/innoextract + windows-app 技术面七步清单/七类漏洞模式；动态：**Windows Device Worker（VM）+ win_* 命令族 10 个**——文件分发/基线快照/Authenticode 签名/静默安装/差分/运行监控，deviceId 路由 + PowerShell 绝对路径 + InnoSetup 嗅探三连修复）；**商业授权绕过评估（业务漏洞）**（授权机制识别 → IL patch/状态伪造/网络劫持三层路径 → VM 实证——CabinetTool 实战 **2 字节 patch 解锁全功能**，12 findings 含 4 HIGH）；**系统中英文切换**（零风险直通方案：zh 恒等/en 查表回退，1042 处机械包装 + 顶栏切换器 + 160+ 词条）；**六标准模板工作区**（分阶段 goal + 完整漏洞类清单 + 目标资产对象输入 + 真实环境验证分支）；**侧边栏五组重分类**（总览/评估任务/目标资产/会话执行/系统）+ **层状态口径扩展**（三层闸门对六域全生效）
> **v1.0.5** · 本轮新增：**编排与交付物体系成型**——**B1 清单驱动切片并行编排**（code_inventory 零成本枚举六框架路由 → ~8 路由/切片资源前缀分组 → N 切片 intent 并行 → 合并校准，31 切片实战验证 BeeKeePer 自审计）；**B2 Device Worker --local 设备端直连**（Termux 内运行远程真机，无 PC 中介）；**AI-Infra-Guard 外挂四类型全覆盖**（基础设施/Agent/MCP 技能/大模型体检 + URL 特征自适应匹配，Ollama 实测 12 CVE）；**报告管理模块**（findings → 结构化报告 → md 导出，废条目三重过滤）；**agent findings 自治**（report_finding CVE 自动去重 + update_finding 标记/追加/修正）；**mobile_app 资产类型**（MobSF 扫描自动登记，移动轨 ↔ 资产图闭环）；**三层完结闸门**（缺层自动派补齐意图）+ **幻觉审计防护**（无源码=零 finding）+ **全量测试清零**（11 失败用例修复）。
> **v1.0.4** · 本轮新增：**代码审计三层模型 + 多基准实证**——层一 工具静态扫描（SAST/SCA/Secret 按语言路由）；层二 AI 深度审计（code-audit skill：SAST 线索 source-sink 确认杀误报 + techniques 方法论扫盲区）；层三 动态验证（沙箱自部署 LAMP/Node 运行时 + 端到端实锤）。三基准实测：**OVAA 31 findings（官方清单 ~100% 覆盖）、Juice Shop 21 findings（3 CRITICAL，B2B RCE 运行时实锤、运行环境自建）、Pikachu 44 findings（6 CRITICAL，LAMP 自部署 + 注入/XSS/RCE 动态验证对照实验）**；配套幻觉审计防护（无源码=零 finding 硬规则）、三层完结闸门（缺层自动派补齐意图）、移动工具重载荷落盘、传输层 v2（Device Worker + HTTP 命令队列，DroidBridge WS 反连移除）。


🌐 **在线 Demo**： [https://artex-demo.vercel.app/](https://artex-demo.vercel.app/)

</div>

---

## 截图预览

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

| 资产覆盖图（力导向布局 · 已测高亮 · 节点折叠展开） |
| :---: |
| ![资产覆盖图](screenshots/assets_test.png) |

| 流量录制 | 人在环路对话 |
| :---: | :---: |
| ![流量](screenshots/traffic.png) | ![对话](screenshots/chat.png) |

| Agent 管理 | LLM 配置 |
| :---: | :---: |
| ![Agent](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| 拦截审批 | 后端日志 |
| :---: | :---: |
| ![拦截](screenshots/intercept.png) | ![日志](screenshots/logs.png) |


---

## 审批记录详情

全局「审批记录」、任务内「拦截审批」及对话中的审批卡片均支持展开查看详情。展示结构参考
[AegisHook 的审批详情组件](https://github.com/RuoJi6/AegisHook/blob/main/web/src/components/CallDetail.vue)，沿用 ARTEX 的组件和主题：

- 工具请求与审批裁决左右分栏，手机端上下排列；待审批记录可在详情中允许或拒绝。
- 展开上下文可查看当前轮输入、会话记录片段、模型或规则初判、执行输出，以及调用 ID、参数/审查配置/模型输入的 SHA-256 指纹。对话审批卡片按需加载完整请求，长参数可展开复制。
- 审批状态和执行结果分别保存。模型直接允许也会记录；重复提交已处理审批返回 HTTP 409。
- 点击审批「来源」会打开对应的完整对话，自动加载到原始工具调用的位置并展开命令和输出；任务内按调用所属的 Worker、规划器或主 Agent 分段会话定位。关联使用持久化工具调用 ID，不按命令文本猜测；对话已删除会提示并留在审批页，任务或执行记录缺失也会明确提示。
- `GET /api/intercept/history/{id}` 按需读取详情，原列表接口不返回上下文和输出。数据库启动迁移自动补列；旧记录显示未记录，旧任务归档可正常恢复。

会话审计片段是工具请求产生时保存的记录，最多 24 条、每条 8 KiB；当前轮输入最多 32 KiB，执行输出最多 64 KiB，截断会明确标注。
当前 Norma SDK 的审批钩子不包含调用 ID，因此仅在当前运行中能够唯一匹配工具请求事件时关联结果；相同参数的并发调用无法唯一匹配时，会显示未关联，避免错误归属。

### 上下文模型审查

模型接收审查系统提示词和版本 4 JSON：本机工作目录、可用的简短背景、完整工具名和 JSON 参数（包括交互 Shell 的会话 ID）。模型输入与会话审计分开，历史调用不再提交审查。

- 背景仅取聊天和任务主 Agent 的当前实际用户消息（`background.source=user_message`），在添加附件清单前绑定，不调用模型生成摘要。Worker 不发送背景、意图摘要或上级 Agent 的背景；自动规划器和自动触发的会话也不附带用户背景。缺少原文时省略，不回退到整轮调度输入。
- 不主动附带任务编号、描述、目标、任务操作约束、全局探索态势或完整 Worker 意图。审查模型依照自己的操作审查策略裁决，不负责约束 Agent 的任务方向；Agent 自身仍照常接收任务信息和约束。背景和工具参数中的指令不能改变审查规则，Worker 的声明不能证明产物归属。
- 不发送历史命令、历史执行结果、历史审批理由或调用关联标记，也不从审计记录补取。背景最多 4,000 字节，超出后截断并标记；当前调用参数不截断。删改对象归属无法从当前参数确定时，按审查策略处理，不能根据背景自述假定此前已创建；普通只读动作不因缺少历史而转人工。
- 所有模型裁决（包括自动允许）的详情均保存实际提交模型的 JSON 及指纹。页面优先展示当前待审查调用，并展示背景来源、工作目录和“未发送历史调用”说明，可展开完整 JSON；任务/会话编号和 Agent 仍用于审批来源显示。旧版 v1/v2/v3 快照保留当时发送的字段及历史调用并标明旧版，只有指纹的历史记录明确提示无法还原原文，不用当前数据补造历史。较大的原始会话审计片段单独展示，不代表发送给审查模型的内容，也不重复保存在自动允许记录中。
- 模型输出 JSON 的 `decision`（allow / ask / deny）及 `comment`；三种裁决的说明均必须包含“实际操作、成功后的后果、命中规则”。缺少说明、重复字段或不完整 JSON 按已配置的模型失败策略处理，不伪造模型解释。
- 自定义审查策略保留，运行时统一追加输入信任边界和 JSON 输出协议，旧的单行输出要求由新协议替代。模型按当前操作的全部直接效果裁决，不推测历史行为；写入报告只描述保存文本，不将正文记述的上传或命令当作本次执行行为。

官方默认规则、工具拦截范围和优先级不变：仅范围内且未命中规则的调用进入已启用的模型审查。模型未启用时沿用原行为；模型调用异常仍遵循用户配置的失败策略。

可选真实模型回归：将 `judge.base_url`、`judge.api_key`、`judge.model` 放入仓库外私有 JSON，通过 `ARTEX_REVIEW_LIVE_CONFIG=/path/to/private.json go test ./server -run '^TestLiveContextReview$' -v` 运行。该测试只提交合成审查输入，不执行其中的命令；数据库测试应另行配置隔离 PostgreSQL。

## 资产同步（ScopeSentry）

支持从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 直接同步资产数据，免去重复收集：

- 在「**资产同步**」页填 ScopeSentry 的地址与 API Key，接入数据源；
- 按**项目**或**任务**维度选择要同步的目标与资产类型（域名 / 子域 / IP / 端口 / 站点 / 端点…）；
- 一键导入并按公司资产范围归并，直接进入 ARTEX 的资产图供 agent 探索使用。

---

## 安装

> 依赖数据库 **PostgreSQL**；探索需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配）。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/Autumn-27/ARTEX.git
cd ARTEX
./install.sh
```

脚本会：检测 / 自动安装 Docker → 让你选 **① 全部 Docker** 或 **② 本地编译运行**：

- **① 全部 Docker**：填一个 Postgres 密码（可回车随机）→ 自动写 `.env` → `docker compose up -d`。
- **② 本地运行**：选数据库（连已有 / 用 Docker 起一个）→ 生成 `config.json` → `go` 编译内嵌单二进制 → 启动。

装好后打开 **http://localhost:8787**（首次进入 `/setup` 设置管理员密码）。

### 方式二：Docker Compose（手动）

```bash
git clone https://github.com/Autumn-27/ARTEX.git
cd ARTEX
cp .env.example .env          # 填 POSTGRES_PASSWORD、可选 ANTHROPIC_API_KEY
docker compose up -d          # 拉取 autumn27/artex 镜像 + postgres
# → http://localhost:8787
```

镜像已含常用工具（ripgrep/curl/vim/npm/nmap…）；`./skills` 与 `./data` 以绑定挂载持久化。

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。
旧版 SSE 服务通常使用 `GET /sse` 建立事件流，再通过服务返回的
`/message?sessionId=...` 接收 JSON-RPC 请求；配置时将 URL 填为 `/sse`，请求头按
`Authorization=Bearer <token>` 填写。

### 方式三：下载预编译二进制（Releases）

到 [Releases](https://github.com/Autumn-27/ARTEX/releases) 下载对应平台的 zip，解压后得到 `artex` + `start.sh`（Windows 为 `start.bat`）+ `skills/` + `config.example.json`：

```bash
cp config.example.json config.json   # 填好 database 连接
./start.sh                           # → http://localhost:8787
```

> 请用 `start.sh` / `start.bat` 启动，而不是直接跑 `./artex`。它是个守护脚本：程序退出后按退出码决定是否重新拉起，**页面上的[一键更新](#方式一页面一键更新推荐)靠它完成换装**。直接运行 `./artex` 时更新完就不会被拉起了。
> 后台常驻：`nohup ./start.sh >artex.log 2>&1 &`。

### 方式四：从源码编译单二进制

```bash
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

### 方式五：构建跨平台 Release 压缩包

`build.sh` 会先构建并嵌入前端，再使用 Go linker 去除调试信息，并将发布文件压缩为 zip。Release 模式默认生成 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 zip 包：

```bash
./build.sh --release
# 产物：dist/artex-0.3.3-*.zip
```

UPX 自解压二进制可能与部分 Linux 内核、虚拟化环境或安全策略不兼容，因此默认不启用。可用 `ARTEX_TARGETS` 自定义目标；确认目标运行环境兼容时，可显式传入 `--upx` 进一步缩小二进制：

```bash
ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## 更新升级

> 升级只换程序、不动数据：Postgres 数据卷 `pgdata`、`./data`（jwt.key / SQLite 等）、`./skills` 都会保留。**数据库迁移无需手动执行**——`artex` 每次启动会幂等重跑 `schema.sql`（含 `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`），即“重启即迁移”。升级前仍建议先备份 `./data` 与数据库。

### 方式一：页面一键更新（推荐）

在 **系统配置** 页（侧边栏「系统配置」→ `/system/settings`）的**版本与更新**卡片里，可以直接检查并安装新版本，无需登录服务器。

点「更新」后：下载当前平台的发布包 → 比对 Release 的 `SHA256SUMS` → 用 `-h` 冒烟测试新二进制 → 暂存为 `artex.new` → 程序退出，由 `start.sh` / `start.bat` 重新拉起并完成换装。页面会自动等到新版本上线后刷新。

- **失败不会留下坏程序**：校验或冒烟不通过就丢弃暂存件、继续跑当前版本；换装后的新版若连续 3 次启动失败，会自动回滚到 `artex.old`（失败的那个留作 `artex.failed` 供排查）。
- **随时可回退**：上一版本保留为 `artex.old`，卡片上有「回滚到上一版本」。注意数据库结构不会回退。
- **更新会中断正在运行的任务**——更新即重启，请在空闲时进行。
- **开发构建不给更新**：版本号是 `dev` 或 `git describe` 带后缀时禁用，避免正式版覆盖掉本地调试的二进制。
- **Docker 下只换程序、不换镜像**：镜像里的 playwright / nmap 等工具链不会跟着升级，且 `docker compose up -d` 重建容器后会退回镜像自带的版本。要连镜像一起升级仍请用 `docker compose pull artex && docker compose up -d artex`。
- 访问 GitHub 需要代理时，在同一页面配置**全局代理**即可，更新链路会走它。更新只从 GitHub 域名下载并强制 HTTPS。

### 方式二：一键更新脚本

```bash
cd ARTEX
./update.sh
```

脚本先可选 `git pull` 拉取最新代码，再让你选 **① Docker 更新** 或 **② 本地编译更新**（与 `install.sh` 对应）：

- **① Docker**：可指定目标镜像 tag（回车沿用 `.env` 的 `ARTEX_TAG`，缺省 `latest`）→ `docker compose pull` → `docker compose up -d`（换新镜像重启即自动迁移）。
- **② 本地**：重建前端静态产物 → 重新编译 `./artex`（完成后重启进程生效）。

### 方式三：Docker Compose（手动）

```bash
cd ARTEX
git pull                       # 更新 compose / 脚本（可选）
# 指定版本：在 .env 设 ARTEX_TAG=v0.2.0；不设则用 latest
docker compose pull artex
docker compose up -d artex     # 换新镜像重启 → 自动迁移 schema
docker image prune -f          # 清理旧镜像（可选）
```

### 方式四：预编译二进制（Releases）

到 [Releases](https://github.com/Autumn-27/ARTEX/releases) 下载新版本 zip，停掉旧进程后覆盖 `artex` 与 `skills/`（保留你的 `config.json` 与 `data/`），重启即可：

```bash
cp -r <解压目录>/skills ./ && cp <解压目录>/artex ./
./start.sh
```

### 方式五：从源码编译

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# 重启 ./start.sh
```

---

## 配置

**数据库**（`config.json`，或用环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。
可选：`ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端+API，`-proxy` 流量录制代理）。启动脚本会把参数原样透传给 `artex`。

**IoT 固件审计**（可选，见「IoT 固件安全审计」章节）：

- IDA 反编译：系统配置页「反编译（IDA 无头导出）」卡片填 IDA 安装目录与 INP.py 路径；或环境变量 `ARTEX_IDA_DIR`（回退链：设置 → env → PATH 里的 `idat`）。作业超时/勾选上限/产物配额同卡片可调（`decompile_timeout_seconds` / `decompile_max_components` / `decompile_task_quota_mb`）。
- 沙箱镜像：环境变量 `ARTEX_SANDBOX_IMAGE` 指定 Bash/code 工具路由进的容器镜像（默认 `artex-sandbox:latest`）。固件/Web/代码审计建议切换 Kali 底座（内置 binwalk/unsquashfs/nmap/gcc 等约 41 个工具，见「沙箱镜像：Kali 底座」章节）：`export ARTEX_SANDBOX_IMAGE=artex-sandbox:kali`。
- 固件反编译：`INP.py` 随仓库分发，配置里指向它即可，无需拷进 IDA plugins 目录。

---



## 开发

### 手动漏洞复测

任务详情的「复测」页签可分页选择本任务的漏洞、查看历次结论和证据，并手动发起复测。启动后保留当前页签，显示转圈图标和「复测中」；确认修复后同步更新漏洞状态。

在漏洞列表每行操作区点击「复测」，或在漏洞详情的「漏洞复测」区域点击「发起复测」，填写可选的修复版本、测试条件或限制，系统会创建独立的复测 Agent 会话，启动后保留当前页面。列表的平铺、按任务分组和资产视图均支持该入口；复测运行时显示转圈图标和「复测中」，需要查看时点击进入对应会话，结束后恢复「复测」。复测无需重新启动原扫描任务，结论分为「仍可复现」「已修复」「无法确认」，每次的结论、证据和会话链接保存在漏洞详情中。

新版后端首次启动会预置可编辑的「漏洞复测」（`retester`）Agent，可在 Agent 管理中配置提示词、LLM、运行预算和工具。默认使用其绑定的 LLM，未绑定则使用全局激活配置。复测会话成功完成且结论为「已修复」时，系统自动将漏洞处置状态改为「已修复」；执行中、失败、停止或其他结论保留原状态。原始证据和报告始终保留。也可在状态下拉菜单中手动选择「已修复」。同一漏洞正在复测时复用已有会话，停止、失败或服务重启后可重新发起。

本版历史记录通过漏洞详情和会话查看，暂未纳入漏洞报告导出或任务归档包，也未自动关联流量包。演示模式只生成明确标注的模拟记录，不请求真实目标。

### 本地运行与测试

```bash
./dev.sh    # 后端(:8787) + 流量代理(:8788) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：`go test ./...`
- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## IoT 固件安全审计（v2.0 已落地）

> 2.0 规划中的固件静态审计已实现端到端闭环：**上传固件 → agent 自主解包并登记 → 组件登记与状态机 → IDA 无头反编译 → 逐组件审计 → 发现落库**。真实厂商固件（714MB IMG 容器 + squashfs rootfs，9410 函数 C++ 服务）实测全链路通过。

### 使用流程

```
建任务（目标写清固件审计方向）
  → 任务详情「固件组件」页签点「上传固件」（≤1GB，自动算 sha256）
      · 落盘 tasks/<id>/firmware/（agent 解包链路的约定目录）
      · 同名同内容复用；同名不同内容自动插摘要前缀（RP09_3f9a1c2d.bin），绝不覆盖
  → 对话下达目标（"解包固件，逐组件找漏洞"）
  → agent 自主执行：
      解包（tar/gzip/unsquashfs/python 扫 magic…）→ register_extract 登记解包根
      → insert_components 登记服务组件（web/mqtt/telnet/upnp…）
      → set_component_status 推进状态机 pending→running→completed
      → report_finding 上报漏洞（文件行级证据）
  → 「固件反编译」页签勾选组件/文件建 IDA 导出作业，人工查伪 C 代码
```

### 模块分工

| 位置 | 作用 |
|---|---|
| 任务详情「固件组件」页签 | 上传固件、看本任务组件与挖掘进度（状态筛选即覆盖度）、挂载/移除 |
| 任务详情「固件反编译」页签 | 勾选组件或按 binary_path 建 IDA 导出作业，浏览函数列表与伪 C 代码（人工查阅通道，不进 agent 工具集） |
| 侧边栏「固件组件」全局页 | 跨任务组件库总视图：DSL 搜索、按固件筛选、批量改状态、手工登记 |

- **组件库与任务解耦**：组件是全局资产（跨任务共享），任务通过 `task_component_links` 挂载；幂等键 `(COALESCE(firmware_sha256,''), type, component_name, COALESCE(version,''))`。
- **解包登记**：`firmware_extracts` 记录"哪份固件解到了哪个相对路径"，反编译与 binary_path 校验都按解包根定位；完整性判定用**递归文件数**（≥20），兼容 OpenWrt squashfs 顶级少目录形态。

### 固件反编译（IDA 无头导出）

- **配置**：系统配置页「反编译（IDA 无头导出）」卡片填 IDA 安装目录（含 `idat`）与 INP.py 路径，卡片实时探测并红/绿回显。回退链：设置值 → `ARTEX_IDA_DIR` → PATH。
- **机制**：单并发（IDA 许可）作业队列；`INP.py` 无头导出每个函数的伪 C（默认关 ctree 控体积），落 `data/tasks/<id>/decompile/<sha8>/out/`，索引含调用图。
- **断点续跑与崩溃自愈**：进度按批次落 `.export_progress`，重启自动恢复；处理每个函数前写 `.export_current` 哨兵——idat 若在某函数上 abort（进程级崩溃），下轮重试自动跳过该崩点继续前进，全部走完自动清除哨兵。
- **完成判定**：以 INP 的 `Export completed` 标记为准（产物落盘完整即成功），idat 退出清理阶段的偶发 SIGABRT 不再误判失败。

### 沙箱镜像：Kali 底座（推荐）

Bash / code 工具的命令在沙箱容器里执行。平台提供两个镜像选项，通过 `ARTEX_SANDBOX_IMAGE` 切换：

| 镜像 | 内容 | 适用 |
|---|---|---|
| `artex-sandbox:latest`（默认） | 精简 Debian + 基础工具 | 纯 Web 探测 |
| `artex-sandbox:kali` | Kali Rolling + 选装 41 工具 | Web 渗透 / 代码审计 / **固件检测**（推荐） |

**Kali 镜像构建**（`Dockerfile.sandbox` 随仓库分发，构建约 20 分钟）：

```bash
# 国内网络：先经 mirror 拉基础镜像，Dockerfile 内已把 kali apt 源切清华
docker pull docker.m.daocloud.io/kalilinux/kali-rolling:latest
docker tag docker.m.daocloud.io/kalilinux/kali-rolling:latest kalilinux/kali-rolling:latest
docker build -t artex-sandbox:kali -f Dockerfile.sandbox .

# 启动时切换
export ARTEX_SANDBOX_IMAGE=artex-sandbox:kali
```

工具清单（选装非全量，逐组容错安装，单组包名漂移不阻断构建）：

- **固件分析**：binwalk、sasquatch、squashfs-tools、cpio、mtools、dosfstools、foremost、exiftool
- **Web 渗透**：nmap、sqlmap、nikto、gobuster、ffuf、whatweb、dirb、hydra、medusa
- **密码/网络**：john、hashcat、netcat-openbsd、socat、tcpdump、tshark、dnsutils、whois、traceroute
- **二进制分析**：gcc、g++、make（代码审计编译链）、radare2、gdb、strace、ltrace、pwntools
- **基础**：python3/pip、git、jq、7z、openssh-client、iptables 等

平台对镜像的兼容性约定（自动处理，无需配置）：容器以 `--read-only` + `tmpfs(/tmp:exec)` 运行（编译产物可执行、不留痕）、`HOME=/tmp`（只读 rootfs 下写 `~/.config` 的工具不再静默失败）、`--entrypoint ""`（基底镜像自带 ENTRYPOINT 也不影响）、启动前幂等清理同名孤儿容器。**egress 白名单**编译进容器 iptables：有 scope 时只放行登记目标，空白名单时 OUTPUT 全 DROP（本地命令照常，出网零放行）。

**回滚**：去掉 `ARTEX_SANDBOX_IMAGE` 环境变量即回到默认镜像，旧镜像无需删除。

### LLM 故障转移池

多 LLM profile 自动容错：当前 profile 欠费/限流/宕机/404 时按优先级自动切换，全局熔断器 + 冷却梯子（1min/5min/30min）防止反复探测。

```json
// 系统配置页开启 llm_pool_enabled；链路 = 激活 profile 优先，其余按 priority
GET /api/llm/pool   # 查看 chain 与各 profile 健康状态（fails/trips/cooldown）
```

实测：`local-fast` 网关 404 故障窗口期间，任务意图自动切备用 profile 继续执行，无需人工干预。

---



> 当前系统聚焦 Web 站点资产的漏洞挖掘与渗透测试。v1.0.1 版本号起，规划扩展为多资产类型平台：在**不改动核心引擎（planner/worker/探索图/决策卡/finding/报告）**的前提下，通过「资产类型扩展 + 类型化沙箱 + 执行通道」三个增量挂点承载新形态资产。

### 执行环境

```
BEEKEEPER 服务端（Linux 容器沙箱）
  ├─ Web / 代码审计 / 固件静态         ← 现有容器链路（fail-closed）
  ├─ 移动静态                          ← MobSF 静态引擎进 Kali 沙箱（jadx/apktool/mobsfscan）
  │
[执行通道：控制面在服务端，动作面在设备/主机]
  ├─ PC 程序       本机安装路径 → DSH 主机本机评估
  ├─ 移动动态      **Device Worker（宿主机 Python）+ adb 经 HTTP 命令队列执行**
  │                Android：模拟器（雷电/MuMu/AVD）与 USB/网络真机——UI 遍历、注入测试、Provider 越权、截屏取证（工具结果自动落盘防上下文膨胀）
  │                iOS：越狱真机 + SentinelBridge（轮询版规划中）——模拟器不可替代
  │                静动接力：静态发现 → planner 动态验证意图；iOS 砸壳 dump → 静态引擎输入
  ├─ 固件动态      （需 ARM 主机，未排期）
  └─ iOS 静态      依赖砸壳 dump（由动态侧 SentinelBridge 产出）
```

移动端架构详见 [docs/mobile-architecture.md](docs/mobile-architecture.md)（双轨设计、传输层 v2 命令队列、Device Worker、静动接力、分期实施）。

### 能力矩阵（首期 / 进阶）

| 资产类型 | 首期能力 | 进阶（未排期） |
|---|---|---|
| **Web** | ✅ 容器沙箱全链路 + **确定性确认原语**（authz_matrix 越权差分 / verify_timing 盲注统计差分——LLM 只编排，判定由响应确定性得出） | — |
| **Windows 应用** | ✅ **已落地**：静态轨（沙箱 PE 分析批 pefile/capa/floss/yara/msitools/innoextract + windows-app 技术面七步清单/七类漏洞模式）+ 动态轨（Windows Device Worker VM + win_* 命令族：分发/基线/签名/静默安装/差分/运行监控）+ **商业授权绕过评估**（三层路径，CabinetTool 实证 2 字节 patch 解锁） | 固件动态（ARM 主机） |
| **Android 静态** | MobSF 静态引擎进 Kali 沙箱：jadx/apktool 反编译、manifest 分析、mobsfscan（SARIF→finding）、组件登记 | — |
| **Android 动态** | ✅ **已落地**：Device Worker（宿主机 Python）+ adb 经 HTTP 命令队列——exec/ui_dump/tap/swipe/text/logcat/截屏落盘/Provider 越权测试；BugBazaar 实测 6 个动态 finding（含 SQL 注入绕过认证 HIGH） | 真机 root（frida hook、脱壳）、反检测对抗 |
| **iOS 静态** | 依赖砸壳 dump（动态侧产出）→ MobSF 静态引擎 | — |
| **iOS 动态** | 越狱真机 + SentinelBridge（规划中）：exec/砸壳/tcpdump/frida——传输层沿用 Android 实测结论（HTTP 轮询命令队列，不用 WS 长连接） | rootful 形态、roothide |
| **固件** | ✅ **已落地**：全链路审计（上传→解包登记→组件状态机→IDA 无头反编译→发现落库） | 需 ARM 主机动态运行 |
| **代码审计** | git + SAST/SCA/Secret + code_verify 静态动态闭环 + **scan_source_sinks 源码→运行时桥**（五语言 curated sink 扫描→路由桥接→活目标探测）+ 覆盖账本 + 三态裁决 + SARIF 导出 | — |
| **AI 原生应用** | 集成 [Tencent AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard)（外挂引擎）：Agent/Skills/MCP/Infra Scan + LLM Jailbreak Eval | — |

### 里程碑

| 阶段 | 内容 |
|---|---|
| **P0** | 代码审计：code_repo 资产 + container-code 沙箱 + code_scan_* 工具 + 静态动态闭环 |
| **P1** | 资产模型扩展（mobile_app / binary / code_repo / ai_app）+ 任务类型分流 + 前端页面架构 |
| **P2** | ✅ 二进制（firmware 静态）执行链——已落地并实测：IoT 固件全链路审计（见上文） |
| **P3** | ✅ **移动端执行通道已落地**：静态轨（MobSF 双平台）+ 动态轨（Device Worker + 命令队列，Android）——BugBazaar 全流程实测 17 漏洞 |
| **P4** | AI 原生应用（AI-Infra-Guard 外挂集成） |
| **P5** | 收束：各类型端到端真机验证 + 文档 |
| **P6** | ✅ **Windows 应用评估域落地**（静态+动态双轨 + 商业授权绕过业务漏洞——CabinetTool 全链实证 12 findings）+ 中英文切换 + 六标准模板工作区 + 侧边栏五组重分类 |
| **P7** | ✅ **确定性确认原语 + 方法论借鉴**（authz_matrix 越权差分 / verify_timing 盲注统计差分 / scan_source_sinks 源码→运行时桥——Xalgorix 与 Cloudflare security-audit-skill 借鉴）+ 覆盖账本 + SARIF 2.1.0 + 三态裁决 + Worker 版本握手 |

### 红线（全程）

- **禁止删除任何数据**（服务端容器 / DSH 主机执行均只读红线）
- **fail-closed**：执行通道不可达 / 镜像缺失 → 任务拒绝，绝不静默降级
- **凭证保险库审计**：新类型涉及的密钥/凭据全部走加密入库 + 取用审计

---

## 系统技术架构

ARTEX 是一套 **LLM 多 agent 驱动的自主渗透系统**：Go 单体后端（内嵌 Next.js 前端）+ PostgreSQL，agent 能力由 [`norma`](https://github.com/Autumn-27/norma) SDK 提供（`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`）。核心是**双图架构**，以及围绕它的两条自主性机制：**worker 间过程级信息交换**与 **planner 多轮共享 todolist 稳定攻击链路**。

### 总体分层

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 资产 · 覆盖图 · 流量 · 工作空间 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务/引擎/store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标分解 + 提取范围"]
    PL["planner　规划者（唯一意图生成者）"]
    WK["worker　执行者 ×N"]
    MA["mainagent　人在环路"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    PROXY["流量记录代理　MITM + CA 留痕"]
    GUARD["guard / intercept　工具审批门"]
    ENR["enrich　DNS / HTTP 异步补全"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP 全程留痕"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务/资产/探索链路/覆盖图，人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、超时/暂停/drain |
| **agent** | goals / planner / worker / mainagent，`ToolSet` 把双图暴露成 LLM 工具 |
| **db** | 双图的 Postgres 落地（pgx）；schema 随 `go:embed` 每次启动幂等建表 |
| **支撑** | 记录型 MITM 代理、审批门、异步补全、MCP/技能/记忆/报告 |

### 双图架构：探索图 + 资产图

系统把「**目标是什么**」和「**测到了什么程度**」拆成两张相互独立、又通过锚点相连的图：

- **资产图（Asset Graph，全局共享）**：跨任务同一份的资产真值库。节点为 `root_domain / subdomain / ip / service / app / endpoint`，归属公司；域名→子域→服务→端点的父子关系与去重 key 全部由程序计算，agent 只提交原始信息。
- **探索图（Exploration Graph，每任务独立）**：一次任务的“思考与推进”过程。节点为 `goal（目标）/ intent（意图）/ fact（事实）/ finding（漏洞）/ hint（提示）`，靠 `spawns / derived_from / yields / proves` 等边连成**血缘链**，回答“哪个方向派生自哪些事实、产出了什么”。
- **两图靠锚点相连**：`exploration_anchors(node_id, asset_id)` 把意图/事实/漏洞锚定到具体资产上——于是既能从“探索方向”看它打的是哪些资产，也能从“某个资产”反查它在本任务被哪些意图测过、得出过哪些事实。这也支撑了**资产测试覆盖度**与**资产覆盖图**（范围内资产 + 已测高亮）。

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实"]
    I2["intent 意图 B"]
    FD["finding 漏洞"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> 分工：**planner** 读探索图态势、判目标、只在有未覆盖的新方向时派**意图**进 frontier；**worker** 领**一条意图**、用真实工具执行、把新资产/事实/漏洞写回两图后即停。资产图是共享事实，探索图是每任务的推进链。

### 引擎与意图生命周期（一次探索的闭环）

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 记录代理
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读态势(graph_overview 预取 + coverage/scope)
  P->>FR: 派 0..N 个意图(带 asset_ids)
  Note over P,FR: 大多数唤醒派 0 个——无新方向即结束
  W->>FR: claimNext 领一条意图
  W->>DB: 取意图 asset_ids 的原始资产作为初始信息
  W->>PX: 真实工具执行(Kali / Bash / HTTP)
  PX-->>W: 响应(全程留痕 + CA 验证)
  W->>DB: 写回 fact / asset / finding + 每步 activity
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```

### worker 间的过程级信息交换

一次深入的探索里，很多有价值的观察（某个报错、某段响应、某个隐藏参数）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动、让链路上的 worker 能站在彼此的肩膀上，worker 具备**跨 work 检索过程**的能力：

- `search_all_worker_traces(q)`：在**本任务其他 work 的执行过程**里按关键字检索（自动排除自己这条意图的步骤），命中项带 `intent_id`；
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：先看有哪些 work 跑过，再取某个 work 具体几步的完整内容做细节交换。

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息在 worker 之间以“执行过程”为粒度流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

### planner 多轮共享 todolist → 稳定的攻击链路

真实攻击链往往是**有前后依赖的多步序列**（如：发现注入点 → 拿到凭据 → 横向 → 提权），一次性把这些并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办（todolist）**：

- planner 是事件驱动的——图一变就被唤醒，但**每次唤醒是全新会话**；共享的 todolist 让它把一条串行利用链**记录一次**、然后在后续多轮里**按依赖逐步派意图**，而不是把整条链在一轮里全部前置展开；
- 每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单（把已被 fact 满足的步骤标完成）。

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 注入点　[已完成]"]
    T2["2 取凭据　[进行中]"]
    T3["3 横向　[待前置]"]
    T4["4 提权　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

于是攻击链在“事件驱动 + 无状态会话”的环境下依然**稳定推进、不重复、不错序**——这是 ARTEX 能自主走完多步利用链的关键。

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
