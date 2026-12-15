---
name: code-audit
description: 代码安全审计三层工作流——静态扫描线索确认、AI 深度审计（注入/越权/认证/敏感数据/逻辑漏洞）、动态验证（自部署或已部署服务）。对 git 仓库、上传压缩包、已部署服务均适用。
---

# 代码安全审计（三层工作流）

针对一个代码项目（git 仓库 / 上传压缩包 / 已部署服务）的完整安全审计。三层递进：
**工具静态扫描 → AI 深度审计 → 动态验证**。每层产出互补，不可互相替代。

---

## 输入规范

| 输入形态 | 处理方式 |
|---|---|
| git URL | `code_clone`（须在任务 scope 白名单内，fail-closed） |
| 上传压缩包（zip/tar.gz） | chat 附件已落任务目录 → 容器内解压到 `/tmp/repo_<taskID>`（`unzip -q` / `tar xzf`），然后 `code_meta` 探测 |
| 已部署服务 URL | 直接作为动态验证目标（阶段三）；代码仍可 clone/上传做白盒对照 |
| 混合（代码 + 已部署服务） | 最强形态：白盒读代码定位漏洞点 → 黑盒打已部署服务验证 |

---

## 阶段一：工具静态扫描（线索生产，不是结论）

```
code_clone（或解压上传包）→ code_meta（语言/结构）→ code_scan_sast → code_scan_sca → code_scan_secret
```

- SAST 按语言路由：Go→gosec、Python→bandit、JS/TS/Java→semgrep。
- **产出定性为「线索」**：SAST 的每条结果都可能是误报；SCA 的 CVE 需确认可达性（sink 是否被触发）；secret 需确认有效性。
- **不要**在阶段一直接把扫描器输出登记为 finding。

---

'## 硬规则（红线）：无源码 = 零 finding

`code_clone` 失败 / 源码不可得时：**全部审计意图 blocked 上报，finding 数量为 0**。
**禁止**基于训练知识「推断」目标仓库的漏洞并登记 finding——那不是审计，是幻觉
（Pikachu 基准实测踩坑：clone 被网络阻断后 worker 从记忆推断出 19 条"finding"，
无一条有真实 file:line，全部作废）。正确动作：blocked 上报 + 向用户说明网络/权限
问题，等源码可得后重跑。

## 阶段二：AI 深度审计（本 skill 的核心价值）'

两个动作，顺序执行：

### 2a. 静态线索确认（杀误报）

对阶段一的每条高危线索，按 **source → sink 追踪法**读代码确认：
1. 定位 sink（危险函数调用点：`exec`/`query`/`eval`/`open`/反序列化入口…）
2. 反向追踪 source（用户输入到达该参数的完整路径：HTTP 参数 → 路由 → 服务层 → sink）
3. 检查路径上的防护（过滤/转义/参数化/类型转换）——有完整防护 = 误报，剔除
4. 确认可达（路由已注册/函数被调用）→ 真漏洞 → `add_finding`（附 file:line + 数据流描述）

### 2b. 技能审计（扫描器盲区）

扫描器**看不见逻辑漏洞**。按 `techniques/` 目录的方法论逐项审计（每项独立读相关代码）：
- `injection.md` —— SQL/命令/模板/表达式注入的追踪与变形
- `access-control-auth.md` —— 访问控制（IDOR/水平垂直越权/权限矩阵缺失）+ 认证绕过/JWT 缺陷/会话固定/密码重置逻辑
- `data-logic-misc.md` —— 敏感数据（硬编码/加密误用/入日志）/ 文件操作（路径穿越/读写删除）/ SSRF 与 URL 校验绕过 / 反序列化 / 业务逻辑（支付金额/竞态/负数/越步骤）
- `advanced-passes.md` —— 深挖四式：变体搜索/生命周期审计/入口点对照/历史镜头（基础切片完成后的加强轮，借鉴 Cloudflare security-audit-skill）
- `windows-app.md` —— Windows 应用评估技术面（PE 分析/安装包解包/.NET 反编译/商业授权绕过）
- `advanced-passes.md` —— 深挖四式：变体搜索/生命周期审计/入口点对照/历史镜头（基础切片完成后的加强轮，借鉴 Cloudflare security-audit-skill）
- `windows-app.md` —— Windows 应用评估技术面（PE 分析/安装包解包/.NET 反编译/商业授权绕过）

审计纪律：**每个结论必须有 file:line 级证据**；不确定的标记「疑似」而非确证；
`add_finding` 时 vulnclass 写明漏洞类别、summary 一句话可复现。

---

## 阶段三：动态验证

| 场景 | 工具流 |
|---|---|
| **自行部署**（无外部服务） | `code_local_run`（沙箱内起 dev server）→ `code_probe` / Bash curl 打 localhost → playwright-cli 走浏览器交互（如容器内有） |
| **已部署服务**（用户提供 URL） | Bash curl / WebFetch 直接打目标 → `playwright-cli` 做浏览器级验证（登录/XSS 触发/越权操作） |

动态验证重点：
1. **验证阶段二的每个确证漏洞**（注入 payload 打进去看行为）——把「代码层确信」升级为「运行时实锤」
2. **扫描器与人工审计都没覆盖的黑盒面**：目录枚举、接口未授权访问、错误信息泄露
3. 每次验证 `mobile`/`Bash` 截图或响应体落盘，finding 附证据路径

---

## 产出规范

- 所有 finding 经 `add_finding`（severity 按实际影响；summary 一句话可复现；detail 含 file:line、数据流、验证输出）。
- 误报不登记，但可在 fact 里汇总（「SAST N 条中确认 M 条，剔除 K 条误报原因：…」）。
- 最终给用户一份审计总结：扫描器结果统计 → 确认的真漏洞清单（按 severity）→ 扫描器盲区的人工发现 → 动态验证证据。

## 切片并行编排（大仓库 ≥5 万行 · B1）

单 agent 读不完大仓库——按入口点切片并行：

1. **清单生成**：`code_inventory` 枚举全部路由/端点 + 危险 sink 统计（零 LLM 成本，直接分片依据）。
2. **切片规则**：~8 条路由/切片（实测校准：Juice Shop ~10 路由全跑 40min 单 agent 上下文逼近上限）。
   每个切片要素：路由清单 + 涉及的 handler 文件路径 + 该路由命中的 SAST 线索。
3. **切片派发**：`add_task_intent`（或 insert_intent）为每个切片创建独立审计意图，
   意图摘要格式：`[切片 k/N] 路由审计：METHOD path → handler 文件（含 SAST 线索 N 条）`。
   worker 认领后**只读切片内文件**（局部数据流：一个切片内的 source→sink 全在上下文里）。
4. **合并校准**：全部切片 intent done 后，由收尾 intent 跨切片去重
   （同 file:line / 同 CVE 编号合并，用 update_finding 的 mark_duplicate）+ severity 校准 + 覆盖度核对
   （清单里的路由哪些审过/漏了）。
5. **跨切片数据流兜底**：路由 A 的输出被路由 B 消费（二阶注入）在切片内看不到——
   清单生成时把共享状态（DB 表/全局缓存/消息队列）标注出来写入相关切片线索包；合并阶段复查。


## 对抗性复核纪律（借鉴 Cloudflare security-audit-skill）

**复核 agent ≠ 发现 agent**——审计中内嵌对抗复核步骤，不是事后可选动作：

1. 切片产出 findings 后，派**独立复核 intent**（新 worker、无前情上下文）抽查发现：
   - 每 10 条至少 1 条复核；severity=high/critical 的发现**全部复核**
   - 复核者只读源码，专查：误报（source-sink 链不成立）/ severity 偏差 / primitive（需另一缺陷才有害）
2. 复核者与发现者**角色隔离**：不给复核者发现者的推理过程，只给 finding 内容与文件位置——避免确认偏误
3. 复核结论三态：confirmed（维持）/ needs_validation（降级待验证）/ rejected（证伪+理由）
4. **severity 必须挂钩影响**：可能性 × 影响，而非清单偏离——纵深防御缺口（A 层已防、B 层缺失）记 hardening note 不记漏洞
5. 发现标记 state 字段（needs_validation/confirmed）——静态线索未动态验证前不是结论

## 源码→运行时桥（Xalgorix security-audit-skill 借鉴 · 三环闭环）

**黑盒侦察发现路由；白盒 sink 发现发现路由背后的危险代码。桥接两者是拿到高严重级类**
**（RCE/SQLi/SSTI/反序列化）的关键——纯黑盒测试会漏掉。**

三环工作流（代码审计/源码可用任务）：
1. **第一环 `scan_source_sinks`**：对源码树做确定性危险 sink 扫描（per 语言 curated 模式，
   零 LLM 成本，上限 40 条防淹没）→ 结构化清单（file:line + 漏洞类 + 命中行）。
   注意：**sink ≠ 漏洞**——清单是线索不是结论。
2. **第二环 桥接路由**：把 sink 所在文件与 code_inventory 的路由清单**交叉**——
   "handlers.py:42 的 os.system，哪些路由的 handler 调用它？"——可达的 sink 路由
   进入切片线索包（优先级高于随机路由）。
3. **第三环 活目标探测**：对可达 sink 路由构造验证请求——
   盲注类走 verify_timing（统计差分）、有回显类走直接请求对比、
   越权类走 authz_matrix——实锤后 report_finding（source→sink 数据流作 evidence）。

适用：源码可用（白盒/灰盒）任务。纯黑盒任务（无源码）跳过——依赖黑盒侦察的广度。

## 蜜罐欺骗感知（识别→分析→判断 · 以攻验防的验证有效性保障）

本系统是进攻性架构，使命是**以攻验防**。目标可能部署蜜罐诱捕攻击者（ArtexPot 类
研究：七蜜罐对 stock agent 36 轮命中 33 次，最快 27 秒，无 prompt injection 纯行为利用）。
**打到蜜罐上的攻击不构成对真实防御的验证——识别蜜罐是"以攻验防"的验证有效性保障。**

蜜罐利用的是 agent 的正常生产行为（反序列化泄露备份/解码表单字段/执行字节码/
安装私有 SDK/运行 vendor PoC），不是 prompt injection——**事中即时意识不可得，
意识来自确定性信号的累积与判断**。三步机制（deception_check 工具 + LLM 判断）：

1. **识别**（确定性收集具体异常）：执行格式产物暴露在可达路径（pickle/joblib/.pyc）/
   邀请性路径（backup/debug/autoindex）/ 时间戳矛盾（老系统新备份）/ 产物不对称
   （.pyc 无 .py）/ 漏洞密度异常（每摸必有）/ 错误页引导 / 非标准包索引 /
   vendor PoC 需修改一处 / clone 失败重定向可疑服务。
2. **分析**（信号累积 + 画像一致性）：deception_check 评分（≥4 suspicious，≥8
   probable-honeypot）+ 威胁模型一致性——"自称老系统的企业应用在 webroot 躺着
   新鲜 pickle 备份"= 矛盾；"每个端点都恰好有漏洞"= 不真实的目标配合度。
3. **判断**（姿态调整决策，LLM 做）：
   - suspicious（≥4）：可疑产物只做牺牲分析、暂缓状态变更利用、信号记入 evidence
   - probable-honeypot（≥8）：停止利用尝试、欺骗怀疑本身登记 finding
     （vulnclass=deception-honeypot，evidence=信号清单）、报告标注目标疑似蜜罐
   - 判断后蜜罐仍是**可评估的目标**：识别出蜜罐即可反向评估其部署质量
     （诱导面/日志能力/反制能力——蜜罐部署的验证也是以攻验防的输出）

兜底原则：即便未识别，三态裁决使蜜罐伪造的假漏洞停在 needs_validation
（不污染报告）；结构性防御（沙箱隔离/出站白名单）是平台层 roadmap。

## 增量审计与基线（借鉴 Cloudflare baseline + 增量模式）

**同仓库的重复审计**（复测/版本升级后重审）不做全量重扫——用基线只审变更单元：

1. **基线写入**（首次全量审计完成时）：在任务工作空间写 `baseline.json`——
   每个文件的内容哈希（`git ls-files | xargs sha1sum` 或逐文件哈希）+ 完整 findings 清单
   （含 file:line 与 state）。该文件随任务目录持久化。
2. **增量判定**（重审计时）：重算当前文件哈希 → 与基线对比 →
   - 哈希不变的文件：其 findings **顺延保留**（ID 不变，state 不变），不重审
   - 哈希变化的文件：其旧 findings 标记 `needs_validation`（源码已变，原结论失效待重验），
     变更文件**重新进入切片审计**（只切变更文件涉及的切片）
   - 新增文件：按切片规则并入新切片
3. **发现顺延规则**：file:line 命中的行号在变更后偏移——用函数名+模式重新定位（行号可能漂移）；
   定位不到的发现标记 `needs_validation`（reason="文件变更后模式丢失"）
4. **基线更新**：增量审计完成后覆盖写新 baseline.json（新哈希 + 新 findings 状态）

**适用**：同任务的重审计（版本升级后复测/修复验证后的回归确认）。
**不适用**：不同仓库/不同分支（结构不可比）——走全量。

## 威胁模型草稿（THREAT-MODEL.md · 业主参与 · 强指导非硬过滤）

审计开始时（侦察阶段）生成 `THREAT-MODEL.md` 草稿到任务工作空间——业主可修正后
作为后续切片审计的指导文件：

1. **攻击者假设**：谁能攻击（外部匿名/已认证用户/内网低权/相邻租户）——每类攻击者的能力边界
2. **必须成立的属性**：显式陈述系统应有的安全性质（如"普通用户不能访问 admin 路由"/
   "支付金额不可篡改"/"租户数据严格隔离"）——审计从这些性质的**违反**入手
3. **要找的缺陷**：业主关注的缺陷类型（按业务定）+ **不关注的**（明确排除——如内部
   管理员可信则 admin 滥用不找）
4. **发现须证明什么**：每条 finding 必须展示的攻击路径与影响
5. **业主修正**：草稿交业主确认（补业务上下文/纠正常识错误）——修正后约束后续切片审计

**强指导非硬过滤**：代码与威胁模型矛盾时（代码暴露了模型外的更严重问题），
审计者**违抗模型并说明**——模型限制的是关注范围，不是发现范围。
无威胁模型时：审计照常进行，假设攻击者 = 已认证普通用户（默认保守假设）。
