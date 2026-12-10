// Mobile 动态轨传输层：HTTP 轮询命令队列 + Device Worker 注册。
//
// 架构（v2，替代已删除的 DroidBridge WS 反连）：
//
//	agent 工具(mobile_* ) → POST /api/mobile/queue（入队）
//	                       → GET  /api/mobile/queue/cmd/{id}（轮询结果）
//	Device Worker(宿主机 Python) → GET /api/mobile/queue/poll（认领，token 认证）
//	                             → adb 在设备上执行
//	                             → POST /api/mobile/queue/result（回传）
//
// 为什么轮询：WS 长连接在远程设备上反复被设备 OS/网络中间层切断（40s 空闲
// 超时/背压/模拟器进程管理）。轮询模式无长连接可断——每次请求独立，
// Worker 掉线后命令排队等待其恢复，不丢不重。
//
// DroidBridge APK 的 WS 反连代码已于 v2 移除（git 历史 6b8132b..0ba5902
// 可考）。远程真机（无宿主机可跑 Worker）场景未来以「DroidBridge 轮询版」
// 形式回归——复用同一套命令队列，仅改设备端传输为 HTTP 轮询。
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// deviceWorkerScript 是 Device Worker 的完整 Python 源码（go:embed 内嵌），
// 通过 /api/mobile/worker/download 分发给宿主机——用户无需从仓库单独取文件。
//
//go:embed device_worker.py
var deviceWorkerScript string

// mobileBridgeTokenSetting：设置页配置的 Worker 认证令牌（零硬编码）。
const mobileBridgeTokenSetting = "mobile_bridge_token"

func (s *Server) mobileBridgeToken() string {
	if s.m == nil || s.m.PG() == nil {
		return ""
	}
	v, _, err := s.m.PG().GetSetting(mobileBridgeTokenSetting)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// ---- Worker 心跳注册 ----
// Device Worker 每次 poll 时附带 adb 设备列表；server 记录最近一次心跳，
// 设置页据此展示「Worker 在线/离线 + 可用设备」。内存态即可——Worker 掉线
// 后心跳停止，30s 内自动判定离线；恢复后下一个 poll 自动刷新。

type workerRegistry struct {
	mu        sync.Mutex
	lastSeen  time.Time
	devices   []string // adb serials
	scriptSha string   // Worker 上报的脚本内容哈希（版本握手）
}

var mobWorkers = &workerRegistry{}

// embeddedScriptSHA：内嵌 device_worker.py 的内容哈希——与 Worker 上报比对判定是否需要更新。
var embeddedScriptSHA = func() string {
	h := sha256.Sum256([]byte(deviceWorkerScript))
	return hex.EncodeToString(h[:])[:16]
}()

func (w *workerRegistry) heartbeat(devices []string, scriptSha string) {
	w.mu.Lock()
	w.lastSeen = time.Now()
	w.devices = devices
	w.scriptSha = scriptSha
	w.mu.Unlock()
}

func (w *workerRegistry) snapshot() (online bool, devices []string, lastSeen time.Time, scriptSha string, needsUpdate bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	online = !w.lastSeen.IsZero() && time.Since(w.lastSeen) < 30*time.Second
	needsUpdate = scriptSha != "" && scriptSha != embeddedScriptSHA
	return online, append([]string(nil), w.devices...), w.lastSeen, w.scriptSha, needsUpdate
}

// ---- UI dump 解析（Worker 回传原始 XML → 结构化元素清单）----
// uiautomator dump 的 node 是多层嵌套；递归展平收集全部可交互元素，
// bounds 中心点坐标直接可喂给 input tap。

type uiDumpNode struct {
	Text      string       `xml:"text,attr"`
	ResID     string       `xml:"resource-id,attr"`
	Class     string       `xml:"class,attr"`
	Bounds    string       `xml:"bounds,attr"`
	Desc      string       `xml:"content-desc,attr"`
	Clickable bool         `xml:"clickable,attr"`
	Enabled   bool         `xml:"enabled,attr"`
	Children  []uiDumpNode `xml:"node"`
}

func parseUIDumpElements(xmlText string) (elements []map[string]any, count int, err error) {
	var root struct {
		Nodes []uiDumpNode `xml:"node"`
	}
	if err := xml.Unmarshal([]byte(xmlText), &root); err != nil {
		return nil, 0, fmt.Errorf("UI XML 解析失败: %v", err)
	}
	centerRe := regexp.MustCompile(`\[(\d+),(\d+)\]\[(\d+),(\d+)\]`)
	center := func(b string) string {
		m := centerRe.FindStringSubmatch(b)
		if m == nil {
			return ""
		}
		v := func(i int) int { n, _ := strconv.Atoi(m[i]); return n }
		return fmt.Sprintf("%d,%d", (v(1)+v(3))/2, (v(2)+v(4))/2)
	}
	var walk func(nodes []uiDumpNode)
	walk = func(nodes []uiDumpNode) {
		for _, nd := range nodes {
			if nd.Enabled && (nd.Clickable || nd.Text != "" || nd.ResID != "" || nd.Desc != "") {
				count++
				elements = append(elements, map[string]any{
					"n":         count,
					"text":      nd.Text,
					"resource_id": nd.ResID,
					"class":     nd.Class,
					"bounds":    nd.Bounds,
					"center":    center(nd.Bounds),
					"clickable": nd.Clickable,
				})
			}
			walk(nd.Children)
		}
	}
	walk(root.Nodes)
	return elements, count, nil
}

// enrichUIDumpResult 把 Worker 回传的 ui_dump 原始 XML 解析为结构化元素
// 清单（agent 直接可读），代替让 agent 自己啃原始 XML。
func enrichUIDumpResult(result map[string]any) map[string]any {
	if result == nil {
		return result
	}
	xmlText, _ := result["xml"].(string)
	if xmlText == "" {
		return result
	}
	elements, count, err := parseUIDumpElements(xmlText)
	if err != nil {
		result["parse_error"] = err.Error()
		return result
	}
	if len(elements) > 30 {
		elements = elements[:30]
	}
	result["elementCount"] = count
	result["summary"] = fmt.Sprintf("界面元素 %d 个（可点击优先展示）", count)
	result["elements"] = elements
	return result
}

// ---- 设置页配置端点 ----

// GET/POST /api/mobile/config —— Worker 认证令牌读写 + Worker 在线状态。
// POST regenerate=true 生成新 token（旧 token 立即失效，Worker 需重启）。
func (s *Server) mobileConfigHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Regenerate bool `json:"regenerate"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, "bad json: "+err.Error())
			return
		}
		if req.Regenerate {
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			newTok := hex.EncodeToString(b)
			if err := pg.SetSetting(mobileBridgeTokenSetting, newTok); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	tok := s.mobileBridgeToken()
	masked := ""
	if tok != "" && len(tok) > 6 {
		masked = tok[:3] + "…" + tok[len(tok)-3:]
	}
	online, devices, lastSeen, workerSha, workerNeedsUpdate := mobWorkers.snapshot()
	lastSeenStr := ""
	if !lastSeen.IsZero() {
		lastSeenStr = lastSeen.Format("15:04:05")
	}
	writeJSON(w, 200, map[string]any{
		"configured":    tok != "",
		"token":         tok, // 明文：admin JWT 保护下的配置下发场景，Worker 需要完整值
		"token_masked":  masked,
		"worker_online": online,
		"worker_devices": devices,
		"worker_script_sha": workerSha,
		"worker_needs_update": workerNeedsUpdate,
		"worker_last_seen": lastSeenStr,
	})
}

// ---- 命令队列端点 ----

// POST /api/mobile/queue —— agent 提交一条命令到队列（返回 id，供轮询结果）。
// device_id 为空 = 任何 Worker 均可认领（单设备场景简化）。
func (s *Server) mobileQueueSubmitHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		DeviceID string         `json:"device_id"`
		TaskID   int64          `json:"task_id"`
		Cmd      map[string]any `json:"cmd"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Cmd == nil || req.Cmd["t"] == nil {
		writeErr(w, 400, "缺少 cmd.t")
		return
	}
	id, err := pg.InsertMobileCommand(req.DeviceID, req.TaskID, req.Cmd)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "device_id": req.DeviceID, "status": "pending"})
}

// GET /api/mobile/queue/cmd/{id} —— agent 轮询命令执行结果。
func (s *Server) mobileQueueStatusHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad id")
		return
	}
	mc, err := pg.GetMobileCommand(id)
	if err != nil {
		writeErr(w, 404, "command not found")
		return
	}
	writeJSON(w, 200, mc)
}

// GET /api/mobile/worker/download?token=xx —— 分发 device_worker.py 脚本
// （token 认证，与 poll/result 同源）。响应头带文件名方便浏览器直接保存。
func (s *Server) mobileWorkerDownloadHTTP(w http.ResponseWriter, r *http.Request) {
	token := s.mobileBridgeToken()
	if token == "" || strings.TrimSpace(r.URL.Query().Get("token")) != token {
		writeErr(w, 401, "token 不匹配")
		return
	}
	w.Header().Set("Content-Type", "text/x-python; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="device_worker.py"`)
	_, _ = io.WriteString(w, deviceWorkerScript)
}

// GET /api/mobile/queue/poll —— Device Worker 认领待执行命令（token 认证，
// 挂根 mux）。请求附带 devices=<serials> 作为心跳，server 记录用于设置页
// 的 Worker 在线状态展示。
func (s *Server) mobileQueuePollHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	token := s.mobileBridgeToken()
	if token == "" || strings.TrimSpace(r.URL.Query().Get("token")) != token {
		writeErr(w, 401, "token 不匹配")
		return
	}
	// Worker 心跳：记录 adb 设备列表（设置页展示用）。
	var hbDevices []string
	if dv := strings.TrimSpace(r.URL.Query().Get("devices")); dv != "" {
		for _, d := range strings.Split(dv, ",") {
			if d = strings.TrimSpace(d); d != "" {
				hbDevices = append(hbDevices, d)
			}
		}
	}
	scriptSha := strings.TrimSpace(r.URL.Query().Get("script_sha"))

	mobWorkers.heartbeat(hbDevices, scriptSha)
	deviceID := strings.TrimSpace(r.URL.Query().Get("deviceId"))
	limit := 8
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 32 {
		limit = v
	}
	// 周期性回收超时命令（每次 poll 顺带触发，幂等）。
	_, _ = pg.RequeueStaleMobileCommands(120)
	// hbOnly=1：Worker 无设备时的心跳-only 模式——只上报状态不认领命令，
	// 避免无设备时把队列命令领走又执行失败。
	if r.URL.Query().Get("hbOnly") == "1" {
		writeJSON(w, 200, map[string]any{"commands": []any{}, "count": 0})
		return
	}
	cmds, err := pg.ClaimMobileCommands(deviceID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"commands": cmds, "count": len(cmds)})
}

// POST /api/mobile/queue/result —— Device Worker 回传执行结果（token 认证）。
func (s *Server) mobileQueueResultHTTP(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	token := s.mobileBridgeToken()
	if token == "" {
		writeErr(w, 503, "mobile bridge 未启用")
		return
	}
	if strings.TrimSpace(r.URL.Query().Get("token")) != token {
		writeErr(w, 401, "token 不匹配")
		return
	}
	var req struct {
		ID     int64          `json:"id"`
		OK     bool           `json:"ok"`
		Result map[string]any `json:"result"`
		Error  string         `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	// ui_dump 结果富化：原始 XML → 结构化元素清单（agent 直接可读）。
	if req.Result != nil {
		if t, _ := req.Result["type"].(string); t == "ui_dump" || req.Result["xml"] != nil {
			req.Result = enrichUIDumpResult(req.Result)
		}
	}
	if err := pg.FinishMobileCommand(req.ID, req.OK, req.Result, req.Error); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// stripMobileHeavyFields 把队列结果里的重载荷（b64 截图/拉取文件、ui_dump
// 原始 XML）落盘到任务目录并从结果中移除——防止大载荷进入 LLM 上下文
// （ACG_ROUTER_CAPACITY_EXCEEDED：截屏 b64 ~200KB/次，几轮即超限）。
// agent 只拿到 file_path + 摘要，证据文件留在任务目录供 GUI 查看。
func (s *Server) stripMobileHeavyFields(taskID int64, res map[string]any, kind string) map[string]any {
	if res == nil {
		return res
	}
	// ① b64（screencap 截图 / pull 拉取文件）→ 落盘
	if b64, ok := res["b64"].(string); ok && b64 != "" {
		if data, err := base64.StdEncoding.DecodeString(b64); err == nil && len(data) > 0 {
			dir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "mobile")
			_ = os.MkdirAll(dir, 0o755)
			ext := ".bin"
			if kind == "screencap" {
				ext = ".png"
			} else if p, _ := res["path"].(string); p != "" {
				if e := filepath.Ext(p); e != "" {
					ext = e
				}
			}
			name := fmt.Sprintf("req-%d-%s%s", time.Now().UnixMilli(), kind, ext)
			fp := filepath.Join(dir, name)
			if err := os.WriteFile(fp, data, 0o644); err == nil {
				res["file_path"] = fp
				res["bytes"] = len(data)
				res["summary"] = fmt.Sprintf("%s 已保存: %s (%d bytes)", kind, fp, len(data))
			}
		}
		delete(res, "b64")
	}
	// ② ui_dump XML → 结构化元素（截断到 30 条防上下文膨胀）
	if xmlText, ok := res["xml"].(string); ok && xmlText != "" {
		if elements, count, err := parseUIDumpElements(xmlText); err == nil {
			if len(elements) > 30 {
				elements = elements[:30]
			}
			res["elementCount"] = count
			res["elements"] = elements
			res["summary"] = fmt.Sprintf("界面元素 %d 个（展示前 %d）", count, len(elements))
		}
		delete(res, "xml")
	}
	return res
}

// mobileQueueToolCall —— agent 工具层的队列执行入口。
// 入队 → 周期轮询 mobile_commands 状态 → done/failed 后返回结果。
// 无长连接可断：Worker 掉线后命令排队等待其恢复，不丢不重。
func (s *Server) mobileQueueToolCall(taskID int64, frame map[string]any) (map[string]any, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	deviceID, _ := frame["deviceId"].(string)
	id, err := pg.InsertMobileCommand(deviceID, taskID, frame)
	if err != nil {
		return nil, fmt.Errorf("入队失败: %v", err)
	}
	// 轮询结果（最长 timeoutMs + 30s 缓冲；poll 间隔 2s）。
	timeoutMs := 60000
	if v, ok := frame["timeoutMs"].(float64); ok && v > 0 {
		timeoutMs = int(v) + 30000
	}
	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		mc, err := pg.GetMobileCommand(id)
		if err != nil {
			return nil, fmt.Errorf("查询命令 %d 失败: %v", id, err)
		}
		switch mc.Status {
		case "done":
			if mc.Result != nil {
				kind := ""
				if tv, ok := frame["t"].(string); ok {
					kind = tv
				}
				return s.stripMobileHeavyFields(taskID, mc.Result, kind), nil
			}
			return map[string]any{"ok": true, "id": id}, nil
		case "failed":
			return nil, fmt.Errorf("设备执行失败: %s", mc.Error)
		}
	}
	return nil, fmt.Errorf("命令 %d 超时（%dms）——Device Worker 可能离线，命令保留在队列中待重派", id, timeoutMs)
}
