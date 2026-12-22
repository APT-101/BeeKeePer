package server

// 漏洞参照标准映射（vulnclass → CWE 编号 + OWASP Top 10 2021 分类）。
// 确定性规则（无 LLM——行业标准映射），按 vulnclass/名称关键词匹配。
// 用途：4.2 漏洞详情的「参考标准」行（用户需求——报告需引用 OWASP/CWE）。

import "strings"

// cweRule 一条映射规则（关键词 → CWE + OWASP）。
type cweRule struct {
	Keywords []string // vulnclass 或 name 命中关键词（小写匹配）
	CWE      string   // CWE-xxx
	CWEName  string   // CWE 中文名
	OWASP    string   // OWASP Top 10 2021 项（A01:2021-Broken Access Control 形态）
}

// cweRules 漏洞类→标准映射表（覆盖本系统六域常见类）。
var cweRules = []cweRule{
	// 注入族
	{[]string{"sqli", "sql_injection", "sql 注入", "sqlinject"}, "CWE-89", "SQL 注入", "A03:2021-Injection"},
	{[]string{"command", "rce", "exec", "shell", "ping", "eval", "命令注入", "代码执行"}, "CWE-78", "操作系统命令注入（OS Command Injection）", "A03:2021-Injection"},
	{[]string{"xxe", "外部实体"}, "CWE-611", "XML 外部实体引用的不当限制", "A05:2021-Security Misconfiguration"},
	{[]string{"deserialization", "反序列化", "unser"}, "CWE-502", "不可信数据的反序列化", "A08:2021-Software and Data Integrity Failures"},
	{[]string{"ssrf", "服务器端请求伪造"}, "CWE-918", "服务器端请求伪造（SSRF）", "A10:2021-Server-Side Request Forgery (SSRF)"},
	{[]string{"file_inclusion", "lfi", "rfi", "文件包含", "dir_list", "directory_traversal", "目录遍历", "任意文件"}, "CWE-98", "文件包含（PHP 远程/本地）", "A03:2021-Injection"},
	{[]string{"file_download", "任意文件下载", "路径穿越"}, "CWE-22", "路径遍历（Path Traversal）", "A01:2021-Broken Access Control"},

	// XSS/CSRF/前端
	{[]string{"xss", "跨站脚本"}, "CWE-79", "跨站脚本（XSS）", "A03:2021-Injection"},
	{[]string{"csrf", "跨站请求伪造"}, "CWE-352", "跨站请求伪造（CSRF）", "A01:2021-Broken Access Control"},

	// 访问控制/鉴权
	{[]string{"access_control", "idor", "越权", "权限", "authz", "auth", "login", "bypass", "unauth", "未授权", "brute", "暴力破解"}, "CWE-284", "访问控制不当（Improper Access Control）", "A01:2021-Broken Access Control"},
	{[]string{"session", "会话"}, "CWE-384", "会话固定（Session Fixation）", "A07:2021-Identification and Authentication Failures"},
	{[]string{"redirect", "跳转", "urlredirect"}, "CWE-601", "重定向到不可信站点（开放重定向）", "A01:2021-Broken Access Control"},

	// 文件上传/配置/信息泄露
	{[]string{"upload", "上传"}, "CWE-434", "危险类型文件的不加限制上传", "A04:2021-Insecure Design"},
	{[]string{"infoleak", "info_leak", "信息泄露", "敏感信息", "hardcode", "硬编码", "凭据", "credential", "config", "findabc"}, "CWE-200", "敏感信息暴露（Exposure of Sensitive Information）", "A01:2021-Broken Access Control"},
	{[]string{"config", "配置", "install", "安装"}, "CWE-16", "配置（Configuration）", "A05:2021-Security Misconfiguration"},
	{[]string{"crypto", "加解密", "弱加密", "weak_cipher"}, "CWE-327", "使用已破损或有风险的加密算法", "A02:2021-Cryptographic Failures"},
	{[]string{"debug", "调试", "backdoor", "后门"}, "CWE-489", "激活的调试代码", "A05:2021-Security Misconfiguration"},

	// 移动/固件/Windows 域补充
	{[]string{"webview", "jsbridge", "exported", "导出组件", "intent"}, "CWE-926", "移动端组件暴露（Exported Component）", "A05:2021-Security Misconfiguration"},
	{[]string{"component", "组件", "cve-"}, "CWE-1104", "使用未维护的第三方组件", "A06:2021-Vulnerable and Outdated Components"},
	{[]string{"prompt", "injection", "llm", "提示注入", "model", "jailbreak", "越狱"}, "CWE-1427", "LLM 提示注入（Prompt Injection）", "LLM01-Prompt Injection（OWASP Top 10 for LLM）"},
	{[]string{"mcp", "工具描述", "投毒", "poison", "rug"}, "CWE-451", "用户界面（UI）误导表示", "LLM05-Supply Chain（OWASP for LLM）"},
	{[]string{"dos", "资源耗尽", "无限制"}, "CWE-400", "不受控的资源消耗", "A04:2021-Insecure Design"},
}

// mapVulnStandards vulnclass+名称 → (CWE 编号+名称, OWASP 分类)。
// 两轮匹配：① vulnclass 精确优先（类名语义——防名称关键词抢匹配）
//           ② 名称关键词兜底。未命中 → 空串（不编造标准）。
func mapVulnStandards(vulnclass, name string) (cwe, cweName, owasp string) {
	// 第一轮：vulnclass（小写）
	if c, n, o := matchRules(strings.ToLower(vulnclass)); c != "" {
		return c, n, o
	}
	// 第二轮：名称兜底
	if c, n, o := matchRules(strings.ToLower(name)); c != "" {
		return c, n, o
	}
	return "", "", ""
}

// matchRules 目标串跑规则表（首中即返）。
func matchRules(target string) (cwe, cweName, owasp string) {
	for _, r := range cweRules {
		for _, kw := range r.Keywords {
			if strings.Contains(target, kw) {
				return r.CWE, r.CWEName, r.OWASP
			}
		}
	}
	return "", "", ""
}
