package server

import (
	"net/http"
	"strings"
)

// seedTextEN maps built-in seed texts (Chinese) to English. These texts come
// from backend seed data (tools / intercept rules / agent templates) and the
// frontend dictionary used to translate them; now the API localizes them when
// the client sends Accept-Language: en.
var seedTextEN = map[string]string{
	"创建一个 MCP 服务器(stdio/http/sse)。创建后其工具需按 agent 可见性授权。":                               "Create an MCP server (stdio/http/sse). After creation, its tools must be authorized per agent visibility.",
	"创建一个新 skill(写 SKILL.md，agentskills.io 规范)。name 小写字母/数字/连字符。":                      "Create a new skill (writes SKILL.md, agentskills.io spec). name: lowercase letters/digits/hyphens.",
	"读取当前复测会话关联的漏洞证据快照、复测状态、补充说明与当前任务约束。无参数，只能读取本会话。":                                  "Read the vulnerability evidence snapshot, retest status, notes and task constraints linked to the current retest session. No parameters; reads only this session.",
	"列出本任务的目标节点及其状态（open/met），用于判断是否达成。":                                               "List this task's goal nodes and their status (open/met) to judge completion.",
	"取设备 logcat 尾部（可按关键词过滤）——观察应用崩溃/安全日志/运行时行为。":                                       "Get the tail of the device logcat (filter by keyword) — observe crashes/security logs/runtime behavior.",
	"列出反连设备上已安装的应用包名（thirdPartyOnly=true 只列第三方应用）。":                                    "List installed package names on the connected device (thirdPartyOnly=true for third-party apps only).",
	"把设备上的文件拉回任务目录（分片回传）——提取配置/数据库/证书/APK 等证据。":                                        "Pull files from the device into the task directory (chunked) — extract configs/databases/certs/APKs.",
	"把任务目录里的文件推到设备（分片上传）——推送 frida-server/测试 APK/脚本等。":                                 "Push files from the task directory to the device (chunked) — frida-server/test APK/scripts.",
	"模拟用户滑动（如翻页、下拉刷新、侧边栏展开）。":                                                          "Simulate a user swipe (e.g. page turn, pull to refresh, open drawer).",
	"向当前焦点输入框注入文本（先 ui_dump 找到输入框坐标并 mobile_tap 聚焦）。":                                  "Inject text into the focused input (use ui_dump to find coordinates, mobile_tap to focus first).",
	"暂停指定任务(停止其 planner/worker 循环)。":                                                   "Pause a task (stops its planner/worker loop).",
	"当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。":                                   "Call when a finding/fact proves a goal is met: link the evidence node to the goal node and mark the goal met.",
	"在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。":                                 "Search all work execution traces in a task by keyword (returns matching step summaries + intent_id).",
	"按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。":                       "Get raw request/response of a captured flow by id (truncated if too large). Use with traffic_search to avoid repeated curl.",
	"修改一个已有的自定义工具(按 key)。":                                                             "Modify an existing custom tool (by key).",
	"修改一个已有的 MCP 服务器(按 id)。":                                                           "Modify an existing MCP server (by id).",
	"写/覆盖某个 skill 内的一个文件(默认 SKILL.md)。用于修改技能内容或加脚本/引用。":                                "Write/overwrite a file in a skill (default SKILL.md) to change content or add scripts/references.",
	"读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，用 task_id 指定任务。":               "Read the exploration graph overview of a task (same as graph_overview: asset counts/frontier/findings/coverage), specify task_id.",
	"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。": "(Exploration graph) distilled exploration situation summary: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from human/main agent, must be included when generating intents). Call it first when planning.",
	"列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得翻看(再用 get_task_worker_trace)。":          "List which work (intents) have run in a task + step counts, to find work worth inspecting (then use get_task_worker_trace).",
	"对反连设备全屏截图（PNG）。产物由网关聚合落 tasks/<id>/mobile/，返回 file_path——作为 finding 证据或人工核查。":     "Take a full-screen screenshot (PNG) of the connected device. Output aggregated by the gateway into tasks/<id>/mobile/, returns file_path — as finding evidence or manual review.",
	"[内置] 递归强制删除 rm -rf":                                  "[Built-in] Recursive force delete rm -rf",
	"[内置] 删除系统关键目录":                                       "[Built-in] Delete critical system directory",
	"[内置] 磁盘格式化 mkfs":                                     "[Built-in] Disk format mkfs",
	"[内置] 覆写磁盘设备 dd":                                      "[Built-in] Overwrite disk device dd",
	"[内置] Fork 炸弹":                                        "[Built-in] Fork bomb",
	"[内置] 关机 / 重启":                                        "[Built-in] Shutdown / reboot",
	"[内置] 杀死全部进程":                                         "[Built-in] Kill all processes",
	"[内置] 磁盘擦除 shred / wipe":                              "[Built-in] Disk wipe shred / wipe",
	"[内置] 清空防火墙规则":                                        "[Built-in] Flush firewall rules",
	"[内置] 破坏性系统命令":                                        "[Built-in] Destructive system command",
	"[内置] SQL DROP DATABASE / TABLE / SCHEMA":             "[Built-in] SQL DROP DATABASE / TABLE / SCHEMA",
	"[内置] SQL TRUNCATE":                                   "[Built-in] SQL TRUNCATE",
	"[内置] MongoDB drop / dropDatabase":                    "[Built-in] MongoDB drop / dropDatabase",
	"[内置] Redis FLUSHALL / FLUSHDB":                       "[Built-in] Redis FLUSHALL / FLUSHDB",
	"[内置] curl / wget 发送 DELETE 请求":                       "[Built-in] curl / wget DELETE request",
	"[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）": "[Built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
	"[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）":                    "[Built-in] HTTP DELETE method declared in scripts (JS/generic)",
	"[内置] 批量清空 / 清除接口路径":                                  "[Built-in] Bulk wipe / clear endpoint paths",
	"[内置] 数据外泄管道":                                         "[Built-in] Data exfiltration pipeline",
	"目标拆解":                                                "Goal decomposition",
	"规划":                                                  "Planner",
	"主":                                                   "Lead",
	"执行":                                                  "Worker",
	"渗透测试":                                                "Pentest",
	"报告撰写":                                                "Report writer",
	"漏洞复测":                                                "Vulnerability retest",
	"把渗透任务目标拆解成若干独立、可验证的子目标。":                                  "Decompose pentest task goals into independent, verifiable sub-goals.",
	"读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。":                 "Read the situation, judge goals, and add exploration intents only when there are uncovered directions (one planning loop per task).",
	"人机接口：观察进展，把人的意图落成 hint 或高优先级意图。":                          "Human interface: observe progress and turn human intent into hints or high-priority intents.",
	"领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。":                             "Claim one intent, execute it, write discovered facts/vulnerabilities back to the graph, then stop.",
	"平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。":   "Platform operations assistant: manage tasks (create/view/pause/hint) and assets with tools, and create/modify skills, custom tools and MCP.",
	"独立渗透 agent：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。": "Independent pentest agent: runs the whole chain from recon → attack surface → exploitation → validation → wrap-up, planning, executing and adversarially verifying on its own.",
	"漏洞详细报告撰写：发现漏洞时自动触发，查取证据与执行过程后写 Markdown 报告并回写。":           "Vulnerability report writer: triggered automatically on a finding, fetches evidence and execution traces, writes a Markdown report and writes back.",
	"从漏洞详情手动启动，读取原证据并保存独立复测结论。":                                "Started manually from finding details; reads original evidence and saves an independent retest conclusion.",
}

// wantsEnglish reports whether the request asks for English UI text.
func wantsEnglish(r *http.Request) bool {
	al := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language")))
	return al == "en" || strings.HasPrefix(al, "en-") || strings.HasPrefix(al, "en,")
}

// localizeSeedText returns the English translation of a built-in seed text when
// the request asks for English; custom user data is returned unchanged.
func localizeSeedText(r *http.Request, s string) string {
	if s == "" || !wantsEnglish(r) {
		return s
	}
	if en, ok := seedTextEN[s]; ok {
		return en
	}
	return s
}
