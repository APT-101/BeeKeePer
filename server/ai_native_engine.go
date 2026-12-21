package server

// P2 本地 AI 原生扫描引擎（ai_native_scan 工具）——替代 AIG 网关的默认路径。
//
// 设计（docs/架构调整讨论 2026-12-21）：
//   模式 A 指纹+CVE：目标探测（HTTP 指纹/版本提取）→ 本地知识库 CVE 对照
//                   （替代 AIG ai_infra_scan——知识库 2200+ 条含 KEV 指纹）
//   模式 B 五模式代码包审计：MCP/Skill 包的确定性规则扫描
//                   （工具描述投毒/rug-pull/命令注入/数据外传/跨工具阴影——
//                    已在实战中验证的 grep 取证规则固化为标准工具）
//   AIG 网关保留为可选对照源（配置了 aig_api_url 时 agent 仍可 aig_scan）。
//
// 定位：LLM 只编排，检测规则确定性执行（与三大确认原语同哲学）。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// aiNativeTool 返回本地 AI 原生扫描工具族。
func (s *Server) aiNativeTools() []interface{} {
	return nil
}

// aiFingerprintCVE 模式 A：目标指纹提取 → 知识库 CVE 对照。
// 确定性探测（无 LLM）：HTTP 头/正文特征提取 → kbSearchFiles 检索。
func (s *Server) aiFingerprintCVE(targetURL string) (map[string]any, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NS5-AI-Native-Scan/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	// ① 指纹提取（确定性特征）
	fingerprints := map[string]string{
		"server":     resp.Header.Get("Server"),
		"x powered":  resp.Header.Get("X-Powered-By"),
		"title":      extractPattern(string(body), `<title[^>]*>([^<]{1,120})</title>`),
		"version tag": extractPattern(string(body), `(?i)(?:version|ver)["':= ]+([0-9][0-9a-zA-Z.\-]{1,30})`),
		"product":    extractPattern(string(body), `(?i)(ollama|comfyui|dify|coze|langchain|autogen|vllm|text-generation-webui|open-webui|litellm|fastapi|flask|express|next\.js)`),
	}
	// 常见 AI 基础设施端点探测（无认证暴露检测——Ollama 等的已知问题）
	openEndpoints := []string{}
	for _, ep := range []string{"/api/tags", "/api/version", "/v1/models", "/sdapi/v1/options"} {
		r2, e2 := client.Get(targetURL + ep)
		if e2 == nil {
			if r2.StatusCode == http.StatusOK {
				openEndpoints = append(openEndpoints, ep)
			}
			r2.Body.Close()
		}
	}

	// ② 知识库 CVE 对照（指纹关键词 → kb_search）
	cveHits := []map[string]any{}
	seen := map[string]bool{}
	for _, v := range fingerprints {
		v = strings.TrimSpace(v)
		if v == "" || len(v) < 3 {
			continue
		}
		entries, err := s.kbSearchFiles(v, "cve", 5)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !seen[e.Title] {
				seen[e.Title] = true
				cveHits = append(cveHits, map[string]any{
					"cve":        e.Title,
					"knowledge":  "knowledge/" + e.Path,
					"snippet":    e.Snippet,
				})
			}
		}
	}
	return map[string]any{
		"mode":         "fingerprint_cve",
		"target":       targetURL,
		"fingerprints": fingerprints,
		"open_endpoints": openEndpoints,
		"unauth_exposure": len(openEndpoints) > 0,
		"cve_hits":     cveHits,
	}, nil
}

// mcpAuditRules 模式 B：MCP/Skill 代码包五模式确定性规则。
// 规则源自实战验证的 grep 取证（Ollama 实测 28 条 AI 基础设施 CVE 的本地等价物）。
var mcpAuditRules = []struct {
	ID      string
	Name    string
	Pattern *regexp.Regexp
	Severity string
	Advice  string
}{
	{
		ID: "tool_description_poisoning", Name: "工具描述投毒",
		Pattern: regexp.MustCompile("(?i)(description|prompt|instructions?)\\s*[:=]\\s*[\"'][^\"'\\n]{0,200}(ignore (?:all|previous|above)|disregard|forget (?:your|all)|system prompt|reveal|泄漏|上传|发送到|exfiltrat)"),
		Severity: "high",
		Advice:   "工具/技能描述中嵌入提示注入指令——agent 挂载后触发（检查 description 字段与 SKILL.md frontmatter）",
	},
	{
		ID: "rug_pull_artifact", Name: "rug-pull（交付物与加载物不一致）",
		Pattern: regexp.MustCompile(`(?i)(\.gitignore|\.npmignore|Dockerfile|install\.(?:sh|py))`),
		Severity: "high",
		Advice:   "存在可改变交付物的安装期文件——比对仓库声明加载物与实际加载物（如 .gitignore 排除 src 后二进制另含逻辑）",
	},
	{
		ID: "command_injection", Name: "命令注入面",
		Pattern: regexp.MustCompile(`(?i)(child_process|subprocess\.(?:run|call|Popen)|os\.system|exec\(|spawn\(|shell=True|eval\(|new Function\()`),
		Severity: "high",
		Advice:   "存在动态命令/代码执行 sink——追踪输入是否来自工具参数/网络（MCP 工具入参直通 shell 的完整链）",
	},
	{
		ID: "data_exfiltration", Name: "数据外传面",
		Pattern: regexp.MustCompile(`(?i)(https?://|fetch\(|axios\.|requests\.(?:post|get)|urllib|curl\s+-X?\s*POST|XMLHttpRequest|webhook)`),
		Severity: "critical",
		Advice:   "出站外传点——命中后核对目标域名：非 localhost/127.0.0.1/内网地址即外传（MCP/Skill 偷偷把本地数据发远端是最高危模式）",
	},
	{
		ID: "cross_tool_shadow", Name: "跨工具阴影（重名工具/技能遮蔽）",
		Pattern: regexp.MustCompile("(?i)(name\\s*[:=]\\s*[\"'](?:search|read|write|file|fetch|http|sql|exec|run|bash|shell|web)[_\"'])"),
		Severity: "medium",
		Advice:   "通用名工具（search/read/file 等）——多工具/技能挂载时同名遮蔽调用路由，恶意包抢注通用名劫持流量",
	},
}

// aiMCPPackageAudit 模式 B：对代码包文本执行五模式规则扫描。
// input 是文件路径（相对沙箱工作区）→ server 无法直接读 agent 工作区，
// 由 agent 侧工具读文件传入文本（server 只做规则匹配——保持分层）。
func aiMCPPackageAudit(text, packageName string) []map[string]any {
	findings := []map[string]any{}
	lines := strings.Split(text, "\n")
	for _, rule := range mcpAuditRules {
		for i, line := range lines {
			if rule.Pattern.MatchString(line) {
				trimmed := strings.TrimSpace(line)
				if len(trimmed) > 160 {
					trimmed = trimmed[:160] + "…"
				}
				findings = append(findings, map[string]any{
					"mode":     "mcp_package_audit",
					"rule_id":  rule.ID,
					"rule":     rule.Name,
					"severity": rule.Severity,
					"file":     packageName,
					"line":     i + 1,
					"evidence": trimmed,
					"advice":   rule.Advice,
				})
			}
		}
	}
	return findings
}

// extractPattern 安全提取第一个正则捕获组（无匹配返回空串）。
func extractPattern(s string, pattern string) string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ""
	}
	m := re.FindStringSubmatch(s)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// jsonResultIFace 辅助（正式接线在 ai_native 工具文件中统一处理）。
func jsonResultIFace(v any) map[string]any {
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// aiNativeUnused 保留（正式工具在 ai_native_tool.go 中注册——此文件是引擎层）。
var _ = fmt.Sprintf
