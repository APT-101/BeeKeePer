package agent

// AIG（AI-Infra-Guard）外挂引擎工具（P4 · AI 原生应用审计）。
//
// 层级与 mobsfScan 同款：server 注入 aigScanFn（runAIGTask 全流程封装），
// 工具做参数校验 + 自适应类型匹配后调用。未配置/未 wire 时返回"未配置"提示。

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// autoDetectAIGType 从目标 URL 和上下文线索自适应匹配 AIG 扫描类型。
// 匹配优先级：agent 平台关键词 > MCP 标识 > LLM API 端点 > 默认基础设施扫描。
func autoDetectAIGType(urls []string) string {
	combined := strings.ToLower(strings.Join(urls, " "))
	switch {
	case containsAny(combined,
		"/mcp", "mcp-server", "mcp_server", "mcp://", "skill", "plugin/agent",
		"tool-poison", "/skills/", "skill-marketplace"):
		return "mcp_scan"
	case containsAny(combined,
		"/v1/chat", "/v1/completions", "/openai", "/v1/messages",
		"model-api", "llm-api", "/completions", "/chat/completions",
		"openrouter", "deepseek", "zhipu", "qianwen"):
		return "model_redteam_report"
	case containsAny(combined,
		"dify", "coze", "langchain", "autogen", "workflow-agent",
		"/agent/", "agent-platform", "/bots/", "/assistants/",
		"taiji", "venus", "knot"):
		return "agent_scan"
	default:
		return "ai_infra_scan"
	}
}

func containsAny(s string, keywords ...string) bool {
	for _, kw := range keywords {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// aigScanTool AI 原生应用安全扫描（自适应类型匹配）。
// agent 提供目标 URL 列表即可——系统根据 URL 特征自动选择最适合的扫描类型；
// 也可通过 type 参数显式指定（覆盖自动匹配）。
func (t *ToolSet) aigScanTool() actool.CoreTool {
	return writeTool(
		"aig_scan",
		"AI 原生应用安全扫描（AI-Infra-Guard 外挂引擎）：对目标 AI 服务执行安全评估，"+
			"自适应匹配扫描类型（Agent 安全评估 / MCP 技能扫描 / 大模型安全体检 / AI 基础设施扫描）。"+
			"urls 为目标服务地址数组。返回指纹与漏洞结构化结果，发现由 add_finding 登记。"+
			"可用 type 参数覆盖自动匹配（ai_infra_scan / agent_scan / mcp_scan / model_redteam_report）。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"description": "目标 AI 服务地址数组（如 https://xxx.com/ai-server 或 LLM API endpoint）",
				"items":       map[string]any{"type": "string"},
			},
			"type": map[string]any{
				"type":        "string",
				"description": "（可选）显式指定扫描类型，不传则自动匹配。枚举：ai_infra_scan / agent_scan / mcp_scan / model_redteam_report",
				"enum":        []string{"ai_infra_scan", "agent_scan", "mcp_scan", "model_redteam_report"},
			},
		}, "urls"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.aigScanFn == nil {
				return actool.Errorf("aig_scan 未启用：AIG API 未配置或未接线"), nil
			}
			var a struct {
				Type  string   `json:"type"`
				URLs  []string `json:"urls"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(a.URLs) == 0 {
				return actool.Errorf("urls 不能为空"), nil
			}
			for _, u := range a.URLs {
				if !strings.HasPrefix(u, "http") {
					return actool.Errorf("URL 必须以 http(s):// 开头: " + u), nil
				}
			}
			// 自适应类型匹配：agent 未显式指定时按 URL 特征自动选择
			taskType := a.Type
			if taskType == "" {
				taskType = autoDetectAIGType(a.URLs)
			}
			content := map[string]any{"target": a.URLs}
			res, err := t.aigScanFn(t.taskID, taskType, content)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

// aigTools 返回 AIG 工具集（挂载到主 agent/worker 工具列表）。
func (t *ToolSet) aigTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.aigScanTool(),
	}
}
