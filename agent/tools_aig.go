package agent

// AIG（AI-Infra-Guard）外挂引擎工具（P4 · AI 原生应用审计）。
//
// 层级与 mobsfScan 同款：server 注入 aigScanFn（runAIGScan 全流程封装），
// 工具仅做参数校验与调用。未配置/未 wire 时返回"未配置"提示。

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// aigScanTool AI 基础设施安全扫描：对目标服务 URL 列表执行指纹识别与漏洞检测。
func (t *ToolSet) aigScanTool() actool.CoreTool {
	return writeTool(
		"aig_scan",
		"AI 基础设施安全扫描（AI-Infra-Guard 外挂引擎）：对目标 AI 服务 URL 列表执行"+
			"指纹识别与漏洞检测（Agent/Skills/MCP/模型服务基础设施）。urls 为目标服务地址数组"+
			"（如 https://xxx.com/ai-server）。返回指纹与漏洞结构化结果，发现由 add_finding 登记。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"description": "目标 AI 服务地址数组",
				"items":       map[string]any{"type": "string"},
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
			if a.Type == "" {
				a.Type = "ai_infra_scan"
			}
			if len(a.URLs) == 0 && a.Type != "agent_scan" {
				return actool.Errorf("urls 不能为空"), nil
			}
			for _, u := range a.URLs {
				if !strings.HasPrefix(u, "http") {
					return actool.Errorf("URL 必须以 http(s):// 开头: " + u), nil
				}
			}
			content := map[string]any{"urls": a.URLs}
			res, err := t.aigScanFn(t.taskID, a.Type, content)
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
