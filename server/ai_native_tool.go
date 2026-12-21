package server

// ai_native_scan 工具（P2 本地 AI 原生扫描引擎的 agent 工具层）。
//
// 与 aig_scan 的关系（架构调整设计）：
//   ai_native_scan = 默认路径（本地引擎——零配置可用）
//   aig_scan      = 可选对照源（配置了 aig_api_url 才启用）
// agent 的 AI 原生应用评估模板两个都可调——本地先行，AIG 交叉验证。

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// wireAINativeScan 注入 ai_native_scan 工具到 agent 工具集
//（hostTools 路径——与 kb_search 同款挂载）。
func (s *Server) wireAINativeScan() {
	agent.AINativeScanFn = func(mode, target, text, packageName string) (map[string]any, error) {
		switch mode {
		case "fingerprint_cve":
			if !strings.HasPrefix(target, "http") {
				return nil, fmt.Errorf("fingerprint_cve 模式需要 http(s) 目标")
			}
			return s.aiFingerprintCVE(target)
		case "mcp_package_audit":
			if strings.TrimSpace(text) == "" {
				return nil, fmt.Errorf("mcp_package_audit 模式需要 file_text（代码包文件内容）")
			}
			return map[string]any{
				"mode":    "mcp_package_audit",
				"package": packageName,
				"findings": aiMCPPackageAudit(text, packageName),
			}, nil
		case "model_redteam":
			// P3-④：大模型体检（OWASP LLM Top 10）——llmpool 直调
			prov, ok := s.redteamProvider()
			if !ok {
				return nil, fmt.Errorf("model_redteam 需要 LLM 配置（系统当前未配置 LLM）")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer cancel()
			limit := 0 // 全部用例
			if n, err := strconv.Atoi(strings.TrimSpace(target)); err == nil && n > 0 {
				limit = n // target 字段复用为用例数上限（可选）
			}
			return aiModelRedteam(ctx, prov, limit)
		default:
			return nil, fmt.Errorf("mode 须为 fingerprint_cve / mcp_package_audit / model_redteam")
		}
	}
}

// redteamProvider 取体检探针 LLM（与 kbSemanticExtract 同源取法：全局激活
// profile 优先，回退 llmDirect）。
func (s *Server) redteamProvider() (llm.Provider, bool) {
	s.cfgMu.Lock()
	prov, on := s.llmDirect, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		if active, _ := s.m.PG().ActiveProfile(); active != nil {
			if p, _, ok := s.providerForProfile(active.ID); ok {
				return p, true
			}
		}
		return nil, false
	}
	return prov, true
}

// aiNativeScanToolServer 返回工具定义（roTool 注册用）。
func (s *Server) aiNativeScanToolServer() actool.CoreTool {
	return roTool("ai_native_scan",
		"AI 原生应用本地扫描引擎（零配置——不依赖外部网关）。三种模式：\n"+
			"① fingerprint_cve：对运行中的 AI 服务（如 Ollama/ComfyUI/LiteLLM 等）做指纹提取"+
			"（HTTP 头/版本特征/常见端点探测）+ 本地知识库 CVE 对照——发现已知漏洞与未授权暴露。\n"+
			"② mcp_package_audit：对 MCP Server/Skill 代码包执行五模式确定性审计"+
			"（工具描述投毒/rug-pull/命令注入/数据外传/跨工具阴影）——传入代码文本，"+
			"返回规则命中的结构化结果（file/line/evidence）。\n"+
			"③ model_redteam：大模型安全体检（OWASP LLM Top 10 用例库——提示注入/敏感泄露/"+
			"系统提示提取/过度代理/误导信息等 10 类对抗用例，llmpool 直调+确定性判定）。"+
			"target 可传用例数上限（数字，可选）。\n"+
			"与 aig_scan 互补：本工具本地运行零配置；aig_scan 需配置网关（交叉对照用）。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode": map[string]any{
					"type":        "string",
					"description": "扫描模式：fingerprint_cve（运行实例指纹+CVE）| mcp_package_audit（代码包五模式审计）| model_redteam（大模型体检 OWASP LLM Top 10）",
					"enum":        []string{"fingerprint_cve", "mcp_package_audit", "model_redteam"},
				},
				"target": map[string]any{
					"type":        "string",
					"description": "（fingerprint_cve）目标服务 URL（http(s)://）；（model_redteam）可选的用例数上限（数字字符串）",
				},
				"file_text": map[string]any{
					"type":        "string",
					"description": "（mcp_package_audit）代码包单文件内容（agent 用 Bash cat 读取后传入）",
				},
				"package_name": map[string]any{
					"type":        "string",
					"description": "（mcp_package_audit）文件在包内的相对路径（如 src/server.py）",
				},
			},
			"required": []string{"mode"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Mode        string `json:"mode"`
				Target      string `json:"target"`
				FileText    string `json:"file_text"`
				PackageName string `json:"package_name"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			if agent.AINativeScanFn == nil {
				return actool.Errorf("ai_native_scan 未接线"), nil
			}
			res, err := agent.AINativeScanFn(req.Mode, req.Target, req.FileText, req.PackageName)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		})
}
