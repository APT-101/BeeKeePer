// BeeKeePer i18n：中英文切换（零风险直通方案）
// 设计：中文原文为键的运行时字典——zh 模式 t() 恒等（零回归），
// en 模式查表、未命中回退中文（优雅降级）。语言偏好存 localStorage，
// 切换后整页刷新（语言切换低频操作，重载最简单可靠）。

export type Lang = "zh" | "en";

let currentLang: Lang = "zh";
if (typeof window !== "undefined") {
  const saved = window.localStorage.getItem("bk-lang");
  if (saved === "en" || saved === "zh") currentLang = saved;
}
if (typeof window !== "undefined" && window.location.search.includes("_lang=")) {
  // 清理 switchLang 的缓存穿透参数（避免后续导航携带）
  const u = new URL(window.location.href);
  u.searchParams.delete("_lang");
  window.history.replaceState(null, "", u.toString());
}

export function getLang(): Lang {
  return currentLang;
}

/** 翻译：zh 模式恒等返回原文；en 模式查字典，未命中回退原文。 */
export function t(s: string): string {
  if (currentLang !== "en") return s;
  return EN_DICT[s] ?? s;
}

/** 切换语言并整页刷新。 */
export function switchLang(): void {
  const next: Lang = currentLang === "zh" ? "en" : "zh";
  window.localStorage.setItem("bk-lang", next);
  // 带时间戳导航穿透 HTTP 缓存（reload 可能命中缓存的旧 HTML）
  const u = new URL(window.location.href);
  u.searchParams.set("_lang", String(Date.now()));
  window.location.replace(u.toString());
}

const EN_DICT: Record<string, string> = {
  // ---- 通用操作 ----
  "取消": "Cancel",
  "删除": "Delete",
  "保存": "Save",
  "刷新": "Refresh",
  "添加": "Add",
  "编辑": "Edit",
  "关闭": "Close",
  "复制": "Copy",
  "下载": "Download",
  "导出": "Export",
  "创建": "Create",
  "移除": "Remove",
  "重试": "Retry",
  "清空": "Clear",
  "确认": "Confirm",
  "允许": "Allow",
  "禁止": "Deny",
  "放行": "Pass",
  "拦截": "Intercept",
  "启用": "Enable",
  "恢复默认": "Restore default",
  "重命名": "Rename",
  "退出登录": "Sign out",
  "拒绝": "Reject",
  "触发": "Trigger",
  "全选本页": "Select all on page",
  "改状态为…": "Set status to…",
  "发送消息": "Send message",
  "上传文件": "Upload file",
  "新建文件夹": "New folder",
  "新建文件": "New file",
  // ---- 状态与提示 ----
  "状态": "Status",
  "加载中…": "Loading…",
  "加载…": "Loading…",
  "已保存": "Saved",
  "已删除": "Deleted",
  "已停用": "Disabled",
  "已置顶": "Pinned",
  "已复制": "Copied",
  "已配置": "Configured",
  "失败": "Failed",
  "成功": "Success",
  "实时": "Live",
  "当前": "Current",
  "处理状态": "Processing status",
  "已请求取消": "Cancellation requested",
  "已重新排队（已导出的函数会跳过，续跑）": "Re-queued (exported functions skipped, resumed)",
  "复测中": "Retesting",
  "运行中 Worker": "Running worker",
  "不参与轮询": "Not polling",
  "自定义": "Custom",
  "全部": "All",
  "全部状态": "All statuses",
  "全部类型": "All types",
  "全部任务": "All tasks",
  "全部资产": "All assets",
  "全部 Agent": "All agents",
  "全部方法": "All methods",
  "全部固件": "All firmware",
  "未分类": "Uncategorized",
  // ---- 页面与模块 ----
  "任务": "Task",
  "暂无任务": "No tasks",
  "新建任务": "New task",
  "任务分类": "Task category",
  "查看任务详情": "View task details",
  "还原任务": "Restore task",
  "关联任务": "Related tasks",
  "所属任务": "Parent task",
  "发现": "Findings",
  "暂无发现": "No findings",
  "确认发现": "Confirm finding",
  "资产": "Assets",
  "资产数": "Asset count",
  "新增测试资产": "Add test asset",
  "新增企业": "Add company",
  "新增组件": "Add component",
  "过滤资产": "Filter assets",
  "刷新资产树": "Refresh asset tree",
  "根域名": "Root domain",
  "组件名": "Component name",
  "工具": "Tools",
  "系统工具": "System tools",
  "自定义工具": "Custom tools",
  "流量": "Traffic",
  "流量捕获": "Traffic capture",
  "绑定流量": "Bind traffic",
  "关联到漏洞": "Link to finding",
  "拦截范围": "Intercept scope",
  "模型配置": "Model configuration",
  "网络搜索": "Web search",
  "新建 Skill": "New skill",
  "修改密码": "Change password",
  // ---- 表格与字段 ----
  "名称": "Name",
  "时间": "Time",
  "类型": "Type",
  "描述": "Description",
  "目标": "Target",
  "输入": "Input",
  "输出": "Output",
  "来源": "Source",
  "操作": "Actions",
  "属性": "Properties",
  "原始数据": "Raw data",
  "状态码": "Status code",
  "厂商": "Vendor",
  "版本": "Version",
  "固件版本": "Firmware version",
  "启动脚本": "Start script",
  "备注": "Notes",
  "优先级": "Priority",
  "模式": "Mode",
  "关键词": "Keyword",
  "二进制": "Binary",
  "方法": "Method",
  "模型": "Model",
  "缓存读": "Cache reads",
  "缓存命中率": "Cache hit rate",
  "上一页": "Previous page",
  "下一页": "Next page",
  "共": "Total",
  "已选": "Selected",
  "项": "items",
  "条": "items",
  "拖动调整列宽": "Drag to resize column",
  "拖动调整栏宽": "Drag to resize panel",
  // ---- 发现/漏洞 ----
  "漏洞名称": "Vulnerability name",
  "漏洞类型": "Vulnerability type",
  "漏洞类(可选)": "Vulnclass (optional)",
  "严重等级": "Severity",
  "发现时间": "Discovered at",
  "证据 / PoC": "Evidence / PoC",
  "详细报告": "Detailed report",
  "暂无详细报告。": "No detailed report.",
  "没有匹配的发现。": "No matching findings.",
  "检索漏洞内容": "Search vulnerability content",
  // ---- 拦截/旁路 ----
  "发送旁路问题": "Send bypass question",
  "旁路提问": "Bypass question",
  "独立问答 · 无工具执行": "Standalone Q&A · no tool execution",
  "暂停当前 Worker": "Pause current worker",
  "停止当前执行": "Stop current execution",
  // ---- 错误/确认消息（含冒号变体）----
  "保存失败：": "Save failed: ",
  "保存失败:": "Save failed: ",
  "删除失败：": "Delete failed: ",
  "更新失败：": "Update failed: ",
  "操作失败：": "Operation failed: ",
  "上传失败：": "Upload failed: ",
  "已上传：": "Uploaded: ",
  "创建失败：": "Create failed: ",
  "恢复失败：": "Restore failed: ",
  "发送失败：": "Send failed: ",
  "搜索测试失败：": "Search test failed: ",
  "检查更新失败：": "Check update failed: ",
  "复制失败": "Copy failed",
  "请修正无效的资产范围": "Please fix the invalid asset scope",
  "将永久删除": "will be permanently deleted",
  "删除该意图（需填写原因，保留数据）": "Delete this intent (reason required, data preserved)",
  "headers JSON 格式错误": "Invalid headers JSON",
  "API 地址必须以 http:// 或 https:// 开头": "API address must start with http:// or https://",
  // ---- 拦截模式/请求响应 ----
  "请求 Request": "Request",
  "响应 Response": "Response",
  "（暂无 Agent）": "(No agent)",
  "加载报文…": "Loading packets…",
  "在": "in",
  // ---- 设置/授权 ----
  "配置": "Configuration",
  "归属依据（可选）": "Attribution basis (optional)",
  "如 证书 / whois / ASN 佐证": "e.g. certificate / whois / ASN evidence",
  "可见性（按 Agent 授权）": "Visibility (by agent authorization)",
  "API 地址": "API address",
  "使用内置默认": "Use built-in default",
  "内置默认（只读，供参考）": "Built-in default (read-only, reference)",
  "已恢复为内置默认": "Restored to built-in default",
  "模型审查上下文": "Model review context",
  "申请时间": "Requested at",
  "决定时间": "Decided at",
  "重试详情": "Retry details",
  // ---- 语言切换器 ----
  "语言": "Language",
  "中文": "中文",
  "English": "English",
  "切换语言": "Switch language",
  // ---- 导航标签（sidebar-items）----
    "功能": "Functions",
"扩展能力总览": "Extension Overview",
  "仪表盘": "Dashboard",
  "对话": "Chat",
  "工具执行": "Tool Execution",
  "LLM 录制": "LLM Recording",
  "固件组件": "Firmware Components",
  "固件反编译": "Firmware Decompile",
  "资产同步": "Asset Sync",
  "工作空间": "Workspace",
  "系统": "System",
  "拦截规则": "Intercept Rules",
  "审批记录": "Approval Records",
  "日志": "Logs",
  "系统配置": "System Config",
  "版本 · ": "Version · ",
  // ---- 任务页高频 ----
  "并发设置": "Concurrency Settings",
  "分类管理": "Category Management",
  "暂无任务，点击右上角「新建任务」开始。": "No tasks yet. Click \"New Task\" (top-right) to start.",
  "当前任务": "Current Tasks",
  "已归档": "Archived",
  "26/26 条": "",
  "全部企业": "All companies",
  "企业": "Company",
  "归档": "Archive",
  "置顶": "Pin",
  "取消置顶": "Unpin",
  "运行中": "Running",
  "已排队": "Queued",
  "已暂停": "Paused",
  "超时": "Timeout",
  "继续": "Resume",
  "停止": "Stop",
  "归档选中": "Archive selected",
  "删除选中": "Delete selected",
  "搜索任务…": "Search tasks…",
  "确认识别": "Confirm identification",

  "总览": "Overview",
  "评估任务": "Assessment",
  "目标资产": "Targets & Assets",
  "会话执行": "Sessions & Execution",
};
