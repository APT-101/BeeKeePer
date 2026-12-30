package server

// 漏洞参照标准映射（vulnclass → CWE 编号 + OWASP Top 10 2025 分类 + 官方链接）。
// 确定性规则（无 LLM——行业标准映射），按 vulnclass/名称关键词匹配。
// OWASP Top 10:2025 已发布（top10.owasp.org/2025 实抓确认）——全量更新到 2025 版。
// 用途：4.2 漏洞详情的「参考标准」行（用户需求——OWASP/CWE + 参考链接）。

import (
	"regexp"
	"strings"
)

// 标准链接常量（官方权威源——渲染时拼进参考标准行）。
const (
	owaspBase2025 = "https://top10.owasp.org/2025/"
	cweBaseURL    = "https://cwe.mitre.org/data/definitions/"
	llmTop10URL   = "https://genai.owasp.org/llm-top-10/"
)

// cweRule 一条映射规则（关键词 → CWE + OWASP）。
type cweRule struct {
	Keywords []string // vulnclass 或 name 命中关键词（小写匹配）
	CWE      string   // CWE-xxx
	CWEName  string   // CWE 中文名
	OWASP    string   // OWASP Top 10:2025 项（A05:2025-Injection 形态）
	OWASPKey string   // OWASP 页面 slug（拼链接用——空则无链接）
}

// cweRules 漏洞类→标准映射表（OWASP 2025 版——覆盖六域常见类）。
var cweRules = []cweRule{
	// 注入族（2025 版 A05:Injection）
	{[]string{"sqli", "sql_injection", "sql 注入", "sqlinject"}, "CWE-89", "SQL 注入", "A05:2025-Injection", "A05_2025-Injection"},
	{[]string{"command", "rce", "exec", "shell", "ping", "eval", "命令注入", "命令执行", "代码执行"}, "CWE-78", "操作系统命令注入", "A05:2025-Injection", "A05_2025-Injection"},
	{[]string{"xxe", "外部实体"}, "CWE-611", "XML 外部实体引用的不当限制", "A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration"},
	{[]string{"deserialization", "反序列化", "unser"}, "CWE-502", "不可信数据的反序列化", "A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"},
	{[]string{"ssrf", "服务器端请求伪造"}, "CWE-918", "服务器端请求伪造（SSRF）", "A06:2025-Insecure Design", "A06_2025-Insecure_Design"},
	{[]string{"file_inclusion", "lfi", "rfi", "文件包含", "dir_list", "directory_traversal", "目录遍历"}, "CWE-98", "文件包含（PHP 远程/本地）", "A05:2025-Injection", "A05_2025-Injection"},
	{[]string{"file_download", "任意文件下载", "路径穿越", "path_traversal", "path traversal"}, "CWE-22", "路径遍历", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},

	// XSS/CSRF/前端
	{[]string{"xss", "跨站脚本"}, "CWE-79", "跨站脚本（XSS）", "A05:2025-Injection", "A05_2025-Injection"},
	{[]string{"csrf", "跨站请求伪造"}, "CWE-352", "跨站请求伪造（CSRF）", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},

	// 频率限制 / 枚举 / 批量赋值 / 弱口令（常见但原先缺映射）
	{[]string{"missing_rate_limiting", "missing rate limiting", "rate_limit", "rate limiting", "限速", "频控"}, "CWE-307", "认证尝试限制不足", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	{[]string{"user_enumeration", "user enumeration", "用户枚举"}, "CWE-204", "可观察到的响应差异", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"mass_assignment", "mass assignment", "批量赋值"}, "CWE-915", "动态确定对象属性的不当控制", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"weak_password", "weak password", "弱口令", "弱密码"}, "CWE-521", "弱密码要求", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	// 访问控制/鉴权（2025 版 A01/A07）
	{[]string{"access_control", "accesscontrol", "idor", "越权", "权限", "authz", "bypass", "unauth", "未授权", "暴力破解"}, "CWE-284", "访问控制不当", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"auth", "login", "session", "会话"}, "CWE-384", "会话固定", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	{[]string{"redirect", "跳转", "urlredirect"}, "CWE-601", "重定向到不可信站点", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},

	// 上传/配置/信息泄露（2025 版 A02 配置/A03 供应链）
	{[]string{"upload", "上传"}, "CWE-434", "危险类型文件的不加限制上传", "A06:2025-Insecure Design", "A06_2025-Insecure_Design"},
	{[]string{"infoleak", "info_leak", "info_disclosure", "信息泄露", "敏感信息", "敏感数据", "hardcode", "硬编码", "凭据", "credential", "findabc", "information_disclosure", "information disclosure", "sensitive_data_exposure", "sensitive data exposure", "sensitive_information_disclosure", "sensitive_info_disclosure"}, "CWE-200", "敏感信息暴露", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"config", "配置", "install", "安装", "debug", "调试", "backdoor", "后门"}, "CWE-16", "配置不当", "A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration"},
	{[]string{"crypto", "加解密", "弱加密", "weak_cipher"}, "CWE-327", "使用已破损或有风险的加密算法", "A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures"},

	// 供应链/组件（2025 版 A03 新增——供应链失败）
	{[]string{"component", "组件", "cve-", "outdated"}, "CWE-1104", "使用未维护的第三方组件", "A03:2025-Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"},

	// 移动端
	{[]string{"webview", "jsbridge", "exported", "导出组件", "intent"}, "CWE-926", "移动端组件暴露", "A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration"},

	// 日志/告警（2025 版 A09 新增）
	{[]string{"logging", "日志", "审计缺失"}, "CWE-778", "审计日志不足", "A09:2025-Security Logging and Alerting Failures", "A09_2025-Security_Logging_and_Alerting_Failures"},

	// 异常处理（2025 版 A10 新增）
	{[]string{"exception", "异常处理", "mishandling"}, "CWE-755", "异常条件处理不当", "A10:2025-Mishandling of Exceptional Conditions", "A10_2025-Mishandling_of_Exceptional_Conditions"},

	// 弱哈希算法（移动/固件常见）
	{[]string{"weak_hash", "weak-hash", "weak hash", "weak-hash-algorithm", "弱哈希"}, "CWE-916", "使用弱密码哈希", "A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures"},
	// 资源耗尽
	{[]string{"dos", "资源耗尽", "无限制"}, "CWE-400", "不受控的资源消耗", "A06:2025-Insecure Design", "A06_2025-Insecure_Design"},

	// 供应商组件 CVE（AI 基础设施 CVE 类）
	{[]string{"ai基础设施cve", "ai-infra-cve", "ai infra cve", "基础设施cve"}, "CWE-1395", "依赖存在漏洞的第三方组件", "A03:2025-Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"},
	// LLM 域（OWASP Top 10 for LLM Applications 2025）
	{[]string{"prompt", "llm", "提示注入", "jailbreak", "越狱"}, "CWE-1427", "LLM 提示注入", "LLM01-Prompt Injection（OWASP for LLM 2025）", ""},
	{[]string{"mcp", "工具描述", "投毒", "poison", "rug"}, "CWE-451", "用户界面误导表示", "LLM05-Supply Chain（OWASP for LLM 2025）", ""},

	// Windows 桌面应用域（PE 分析/授权绕过/侧加载）
	{[]string{"dll", "sideload", "侧加载", "hijack", "劫持"}, "CWE-426", "不可信搜索路径（DLL 劫持/侧加载）", "A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration"},
	{[]string{"signature", "签名", "authenticode", "证书校验"}, "CWE-347", "密码签名验证不当", "A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"},
	{[]string{"license", "授权", "激活", "bypass_license", "patch"}, "CWE-451", "用户界面误导表示（授权状态伪造）", "A06:2025-Insecure Design", "A06_2025-Insecure_Design"},
	{[]string{"registry", "注册表", "uac", "提权", "privilege_escalation"}, "CWE-269", "权限管理不当（提权）", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"service", "服务", "insecure_permission", "文件权限"}, "CWE-732", "关键资源权限分配不当", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"hardcoded", "秘钥", "secret", "api_key", "密钥硬编码"}, "CWE-798", "硬编码凭据", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	{[]string{"ole", "com", "office", "宏", "macro"}, "CWE-96", "钓鱼邮件相关宏（Improper Neutralization of Directives）", "A05:2025-Injection", "A05_2025-Injection"},
	{[]string{"update", "更新机制", "升级劫持"}, "CWE-494", "更新下载未校验（完整性）", "A03:2025-Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"},
	{[]string{"buffer", "溢出", "overflow", "栈溢出", "heap"}, "CWE-120", "缓冲区溢出（传统内存破坏）", "A06:2025-Insecure Design", "A06_2025-Insecure_Design"},

	// IoT 固件域（解包/rootfs/硬件接口）
	{[]string{"default_password", "默认密码", "默认凭据", "空密码"}, "CWE-798", "硬编码凭据（默认口令）", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	{[]string{"telnet", "ssh_open", "调试接口", "uart", "jtag", "串口", "调试串口"}, "CWE-306", "关键功能缺少认证（调试接口暴露）", "A07:2025-Authentication Failures", "A07_2025-Authentication_Failures"},
	{[]string{"firmware_update", "固件更新", "ota"}, "CWE-345", "数据真实性验证不足（OTA 未签名）", "A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"},
	{[]string{"upnp", "ssdp", "mdns", "网络服务暴露", "port_open", "端口暴露"}, "CWE-284", "访问控制不当（服务暴露）", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"sensitive_data", "敏感数据", "存储明文", "明文存储", "credentials_file"}, "CWE-312", "敏感信息明文存储", "A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures"},
	{[]string{"busybox", "旧版本内核", "kernel_old", "组件过时", "cpe"}, "CWE-1104", "使用未维护的第三方组件", "A03:2025-Software Supply Chain Failures", "A03_2025-Software_Supply_Chain_Failures"},
	{[]string{"web_interface", "管理后台", "web管理"}, "CWE-79", "跨站脚本（设备 Web 管理面）", "A05:2025-Injection", "A05_2025-Injection"},

	// 移动 APK/IPA 域（MobSF/DroidBridge）
	{[]string{"manifest", "android:debuggable", "allowbackup", "allow_backup", "清单配置"}, "CWE-927", "Intent 权限广播泄露（Manifest 配置不当）", "A02:2025-Security Misconfiguration", "A02_2025-Security_Misconfiguration"},
	{[]string{"insecure_storage", "insecure_data_storage", "insecure data storage", "external_storage", "external storage", "本地存储", "sharedpreferences", "keychain", "sqlite_plaintext", "明文数据库"}, "CWE-312", "敏感信息明文存储（本地）", "A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures"},
	{[]string{"certificate_pinning", "ssl_pinning", "https", "tls", "明文传输", "http_url", "cleartext"}, "CWE-319", "敏感信息明文传输", "A04:2025-Cryptographic Failures", "A04_2025-Cryptographic_Failures"},
	{[]string{"root_detect", "frida", "反调试", "完整性校验", "tamper"}, "CWE-353", "完整性校验缺失（逆向防护）", "A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"},
	{[]string{"deeplink", "deep_link", "scheme", "url_scheme", "intent_redirection"}, "CWE-940", "软件源使用不当（Deep link 劫持）", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"clipboard", "剪贴板", "日志泄露", "log_leak"}, "CWE-532", "日志文件敏感信息泄露", "A09:2025-Security Logging and Alerting Failures", "A09_2025-Security_Logging_and_Alerting_Failures"},
	{[]string{"ipc", "binder", "provider", "content_provider"}, "CWE-926", "移动端组件暴露（IPC/Provider）", "A01:2025-Broken Access Control", "A01_2025-Broken_Access_Control"},
	{[]string{"apk_sign", "签名校验", "v1签名", "弱签名"}, "CWE-347", "密码签名验证不当（APK 签名）", "A08:2025-Software or Data Integrity Failures", "A08_2025-Software_or_Data_Integrity_Failures"},
}

// vulnStandard 渲染视图（编号+名称+链接三件套）。
type vulnStandard struct {
	CWE      string
	CWEName  string
	CWEURL   string // https://cwe.mitre.org/data/definitions/89.html
	OWASP    string
	OWASPURL string // https://top10.owasp.org/2025/A05_2025-Injection/（LLM 域用 genai.owasp.org）
}

// mapVulnStandards vulnclass+名称 → 标准视图。
// 两轮匹配：① vulnclass 精确优先 ② 名称关键词兜底。未命中 → nil（不编造）。
var cweRefRe = regexp.MustCompile(`(?i)cwe-(\d+)`)

// cweQueryRe matches a whole q value that is a CWE code (e.g. "CWE-89").
var cweQueryRe = regexp.MustCompile(`(?i)^\s*cwe-(\d+)\s*$`)

// cweKeywords returns the vulnclass/name keywords of a CWE code, or nil when
// the code has no mapping rule.
func cweKeywords(cwe string) []string {
	for i := range cweRules {
		if strings.EqualFold(cweRules[i].CWE, cwe) {
			return cweRules[i].Keywords
		}
	}
	return nil
}

func mapVulnStandards(vulnclass, name string) *vulnStandard {
	// 显式 CWE 引用（如 "Android-Insecure-Data-Storage / CWE-312"）优先直取。
	if m := cweRefRe.FindStringSubmatch(vulnclass); len(m) == 2 {
		return cweFromNumber(m[1])
	}
	if r := matchRules(strings.ToLower(vulnclass)); r != nil {
		return ruleToStandard(r)
	}
	if m := cweRefRe.FindStringSubmatch(name); len(m) == 2 {
		return cweFromNumber(m[1])
	}
	if r := matchRules(strings.ToLower(name)); r != nil {
		return ruleToStandard(r)
	}
	return nil
}

// cweFromNumber builds a minimal standard view for an explicit CWE reference.
func cweFromNumber(num string) *vulnStandard {
	return &vulnStandard{CWE: "CWE-" + num, CWEURL: cweBaseURL + num + ".html"}
}

// matchRules 目标串跑规则表（首中即返 *cweRule）。
func matchRules(target string) *cweRule {
	// vulnclass 里的 "-" 与 "_" 混用（sql-injection / sql_injection / sqli）：
	// 原串与 "连字符→下划线" 规范串任一命中即可，避免因分隔符漏匹配落到泛化规则。
	normalized := strings.ReplaceAll(target, "-", "_")
	for i := range cweRules {
		for _, kw := range cweRules[i].Keywords {
			if strings.Contains(target, kw) || strings.Contains(normalized, kw) {
				return &cweRules[i]
			}
		}
	}
	return nil
}

// ruleToStandard 规则 → 渲染视图（拼官方链接）。
func ruleToStandard(r *cweRule) *vulnStandard {
	if r == nil {
		return nil
	}
	s := &vulnStandard{CWE: r.CWE, CWEName: r.CWEName, OWASP: r.OWASP}
	// CWE 链接：CWE-89 → https://cwe.mitre.org/data/definitions/89.html
	num := strings.TrimPrefix(r.CWE, "CWE-")
	s.CWEURL = cweBaseURL + num + ".html"
	// OWASP 链接
	if r.OWASPKey != "" {
		s.OWASPURL = owaspBase2025 + r.OWASPKey + "/"
	} else if strings.Contains(r.OWASP, "LLM") {
		s.OWASPURL = llmTop10URL
	}
	return s
}
