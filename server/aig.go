package server

// =====================================================================
// AI-Infra-Guard 外挂引擎集成（P4 · AI 原生应用安全审计）
//
// AI-Infra-Guard 由用户自行部署（Tencent AI-Infra-Guard，默认 :8088），
// BeeKeePer 只做 REST API 客户端：上传/建任务 → 轮询 status → result
// （AI 基础设施指纹 + 漏洞）→ 结构化摘要返回给 agent。server 直连、
// 不走沙箱（与 MobSF 集成同模式——外部引擎在宿主/局域网）。
//
// 协议（实弹探测确认，2026-12-02）：
//   POST /api/v1/app/taskapi/tasks
//        body {"type":"ai_infra_scan","title":"...","content":{"target":["..."]}}
//        → {"data":{"session_id":"uuid"},"message":"...","status":0}
//   GET  /api/v1/app/taskapi/status/{session_id} → 运行状态
//   GET  /api/v1/app/taskapi/result/{session_id} → {"data":{total,results:[...]}}
//   响应统一格式 {"data":..., "message":"...", "status":0=ok/1=err}；无鉴权。
//   有效 type：ai_infra_scan / agent_scan / mcp_scan /
//              model_redteam_report / model_jailbreak。
//
// 配置存 settings 表：aig_api_url。未配置时 aig_scan 工具返回"未配置"提示，
// 不影响其它功能。
// =====================================================================

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"net/http"
	"strings"
	"time"
)

const (
	aigAPIURLSetting = "aig_api_url"
	aigTimeout       = 20 * time.Minute
	aigPollInterval  = 10 * time.Second
)

// aigConfig reads the AIG base URL setting; ok=false means not configured.
func (m *Manager) aigConfig() (baseURL string, ok bool) {
	u, okU, _ := m.pg.GetSetting(aigAPIURLSetting)
	baseURL = strings.TrimRight(strings.TrimSpace(u), "/")
	ok = okU && baseURL != ""
	return
}

// aigEnvelope 是 AIG 统一响应外壳 {data, message, status}。
type aigEnvelope struct {
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
	Status  int             `json:"status"`
}

// aigPost 向 AIG 发 JSON 请求并解包 envelope（data 填入 out，out 可为 nil）。
func aigPost(baseURL, path string, body any, out any, timeout time.Duration) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Post(baseURL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	var env aigEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("AIG 响应解析失败 (HTTP %d): %s", resp.StatusCode, previewAIG(raw, 120))
	}
	if env.Status != 0 {
		return fmt.Errorf("AIG 错误: %s", env.Message)
	}
	if out != nil && len(env.Data) > 0 {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

// aigGet 向 AIG 发 GET 请求并解包 envelope。
func aigGet(baseURL, path string, out any, timeout time.Duration) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(baseURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	var env aigEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("AIG 响应解析失败 (HTTP %d): %s", resp.StatusCode, previewAIG(raw, 120))
	}
	if env.Status != 0 {
		return fmt.Errorf("AIG 错误: %s", env.Message)
	}
	if out != nil && len(env.Data) > 0 {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

func previewAIG(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

// AIG 有效任务类型（实弹探测确认 2026-12-02）。
const (
	AIGTypeInfraScan       = "ai_infra_scan"        // AI 基础设施扫描（urls）
	AIGTypeAgentScan       = "agent_scan"            // Agent 安全评估（agent_id/agent_config）
	AIGTypeMCPScan         = "mcp_scan"              // AI 工具技能扫描（urls）
	AIGTypeModelRedteam    = "model_redteam_report"  // 大模型安全体检（urls）
)

// runAIGTask 执行一次 AIG 扫描全流程（通用四类型版本）：
// taskType ∈ 上述枚举；content 按类型组装：
//   ai_infra_scan / mcp_scan / model_redteam_report → {"target": [...]}
//   agent_scan → {"agent_id": "..."} 或 {"agent_config": "..."}
// 建任务 → 轮询 status → 拉取 result → 返回结构化结果。
func runAIGTask(baseURL string, taskType string, title string, content map[string]any, timeout time.Duration) (map[string]any, error) {
	// ① 建任务
	var created struct {
		SessionID string `json:"session_id"`
	}
	body := map[string]any{
		"type":   taskType,
		"title":  title,
		"content": content,
	}
	if err := aigPost(baseURL, "/api/v1/app/taskapi/tasks", body, &created, 30*time.Second); err != nil {
		return nil, fmt.Errorf("建任务失败: %v", err)
	}
	sid := created.SessionID
	if sid == "" {
		return nil, fmt.Errorf("AIG 未返回 session_id")
	}
	// ② 轮询 status 直到 completed/failed/done
	deadline := time.Now().Add(timeout)
	status := ""
	for time.Now().Before(deadline) {
		time.Sleep(aigPollInterval)
		var st struct {
			Status string `json:"status"`
		}
		if err := aigGet(baseURL, "/api/v1/app/taskapi/status/"+sid, &st, 20*time.Second); err != nil {
			continue // 瞬时网络错误继续轮询
		}
		status = strings.ToLower(st.Status)
		if status == "completed" || status == "done" || status == "failed" {
			break
		}
	}
	if status != "completed" && status != "done" {
		return nil, fmt.Errorf("AIG 任务 %s 未完成（status=%s，超时 %v）", sid, status, timeout)
	}
	// ③ 拉取结果
	var result map[string]any
	if err := aigGet(baseURL, "/api/v1/app/taskapi/result/"+sid, &result, 60*time.Second); err != nil {
		return nil, err
	}
	result["session_id"] = sid
	return result, nil
}

// GET/POST /api/aig/config —— 设置页的 AIG 接入配置读写。
func (s *Server) aigConfigHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			APIURL *string `json:"api_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if req.APIURL != nil {
			u := strings.TrimRight(strings.TrimSpace(*req.APIURL), "/")
			if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				writeErr(w, 400, "api_url 必须以 http(s):// 开头")
				return
			}
			if err := pg.SetSetting(aigAPIURLSetting, u); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	u, ok := s.m.aigConfig()
	writeJSON(w, 200, map[string]any{"api_url": u, "configured": ok})
}

// POST /api/aig/test —— 测试连接：GET /api/v1/app/taskapi/status/probe（AIG 无鉴权，连通即可）。
func (s *Server) aigTestHTTP(w http.ResponseWriter, r *http.Request) {
	baseURL, ok := s.m.aigConfig()
	if !ok {
		writeJSON(w, 200, map[string]any{"ok": false, "reason": "AIG API 地址未配置"})
		return
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(baseURL + "/api/v1/app/taskapi/status/__probe__")
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "reason": err.Error()})
		return
	}
	resp.Body.Close()
	// 404 = task not found = 服务可达且 API 正常（伪 id 必然 404）
	okConn := resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound
	writeJSON(w, 200, map[string]any{"ok": okConn, "reason": fmt.Sprintf("HTTP %d", resp.StatusCode)})
}

// POST /api/tasks/{id}/aig/scan —— GUI/agent 触发 AIG 扫描（通用四类型）。
// body: {"type":"ai_infra_scan","target":["..."],"agent_id":"..."}——type 决定 content 结构。
func (s *Server) aigScanHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	baseURL, ok := s.m.aigConfig()
	if !ok {
		writeErr(w, 503, "AIG API 地址未配置（系统设置→外挂引擎）")
		return
	}
	var req struct {
		Type        string         `json:"type"`
		URLs        []string       `json:"target"`
		AgentID     string         `json:"agent_id"`
		AgentConfig string         `json:"agent_config"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	taskType := req.Type
	if taskType == "" {
		taskType = AIGTypeInfraScan
	}
	var content map[string]any
	switch taskType {
	case AIGTypeInfraScan, AIGTypeMCPScan, AIGTypeModelRedteam:
		if len(req.URLs) == 0 {
			writeErr(w, 400, "urls 不能为空")
			return
		}
		content = map[string]any{"target": req.URLs}
	case AIGTypeAgentScan:
		if req.AgentID == "" && req.AgentConfig == "" {
			writeErr(w, 400, "agent_id 或 agent_config 必须提供其一")
			return
		}
		content = map[string]any{}
		if req.AgentID != "" {
			content["agent_id"] = req.AgentID
		}
		if req.AgentConfig != "" {
			content["agent_config"] = req.AgentConfig
		}
	default:
		writeErr(w, 400, "不支持的 type: "+taskType)
		return
	}
	timeout := 20 * time.Minute
	if v, ok := r.URL.Query()["timeoutMin"]; ok {
		if n, err := strconv.Atoi(v[0]); err == nil && n > 0 && n <= 120 {
			timeout = time.Duration(n) * time.Minute
		}
	}
	title := fmt.Sprintf("BeeKeePer %s %s", taskType, time.Now().Format("0102-1504"))
	result, err := runAIGTask(baseURL, taskType, title, content, timeout)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, result)
}