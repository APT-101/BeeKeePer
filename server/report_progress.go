package server

// 报告生成进度（P0-B——产品审计「黑盒等待」痛点）。
// 生成是同步 handler（LLM 章节撰写 30~90s）——期间用户只能看按钮转圈。
// 本文件提供内存阶段进度表：generate handler 各阶段 setReportProgress，
// 前端在生成期间轮询 GET /api/report/md/progress?task_id=N 拉阶段文案。

import (
	"net/http"
	"strings"
	"strconv"
	"sync"
	"time"
)

// reportProgress 单次生成的阶段进度。
type reportProgress struct {
	Stage     string `json:"stage"`      // 阶段 key（collect/llm/vuln/render/done/error）
	StageText string `json:"stage_text"` // 用户可读文案
	Pct       int    `json:"pct"`        // 0-100 估算进度
	Ts        int64  `json:"ts"`         // 更新时间
}

// 全局进度表（task_id → 进度——同任务并发生成以后者覆盖，符合直觉）。
var (
	reportProgressMu sync.RWMutex
	reportProgresses = map[int64]*reportProgress{}
)

// 阶段定义（文案面向用户——不暴露内部术语）。
var reportStages = map[string]struct {
	Text string
	Pct  int
}{
	"collect": {"正在收集评估数据（发现/资产/时间线）", 10},
	"tables":  {"正在汇总统计与表格", 25},
	"llm":     {"AI 正在撰写报告章节（这一步最耗时，通常 20~60 秒）", 45},
	"vuln":    {"正在生成漏洞详情与修复建议", 70},
	"render":  {"正在排版报告内容", 90},
	"done":    {"完成", 100},
	"error":   {"生成失败", 0},
}

// setReportProgress 上报阶段（task 维度——过期条目由查询侧惰性清理）。
func setReportProgress(taskID int64, stage string) {
	st, ok := reportStages[stage]
	if !ok {
		return
	}
	reportProgressMu.Lock()
	defer reportProgressMu.Unlock()
	reportProgresses[taskID] = &reportProgress{
		Stage: stage, StageText: st.Text, Pct: st.Pct, Ts: time.Now().Unix(),
	}
}

// handleMDReportProgress GET /api/report/md/progress?task_id=N
//（生成期间前端 2s 轮询——3 分钟无更新返回 idle 态）。
func (s *Server) handleMDReportProgress(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task_id")
		return
	}
	reportProgressMu.RLock()
	p, ok := reportProgresses[taskID]
	reportProgressMu.RUnlock()
	if !ok || time.Now().Unix()-p.Ts > 180 {
		writeJSON(w, 200, map[string]any{
			"stage": "idle", "stage_text": "未在生成", "pct": 0,
		})
		return
	}
	writeJSON(w, 200, p)
}


// friendlyReportError 报告生成错误用户语言化（P2——产品审计 #12）。
// 技术细节保留在原文后半（供排查）——用户先看到可行动的指引。
func friendlyReportError(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "403") && strings.Contains(lower, "无权"):
		return "LLM 密钥无权访问该模型——请到「LLM 配置」页检查 profile 的模型名或换用其它 profile（技术详情：" + msg + "）"
	case strings.Contains(lower, "insufficient_quota"), strings.Contains(lower, "quota"):
		return "LLM 额度已耗尽——请到「LLM 配置」页更换密钥或充值（技术详情：" + msg + "）"
	case strings.Contains(lower, "401"), strings.Contains(lower, "unauthorized"):
		return "LLM 密钥无效——请到「LLM 配置」页核对 API Key（技术详情：" + msg + "）"
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "context deadline"):
		return "LLM 响应超时——报告章节已自动降级为占位文字，可稍后重新生成（技术详情：" + msg + "）"
	default:
		return msg
	}
}
