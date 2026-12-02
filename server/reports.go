package server

// =====================================================================
// 报告生成引擎（A1）——从探索图 findings 生成结构化安全报告。
//
// 数据流：exploration_nodes(kind=finding) → 严重度分组 → markdown 渲染
// → reports 表持久化。报告章节：执行摘要 / 发现清单 / 详细漏洞 / 附录。
// 导出：markdown 原生（前端预览 + 下载共用）。
// =====================================================================

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// reportFinding 是渲染用的单条发现视图。
type reportFinding struct {
	ID        int64  `json:"id"`
	Severity  string `json:"severity"`
	VulnClass string `json:"vulnclass,omitempty"`
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
}

// reportSeverityOrder 排序权重（critical 最前）。
var reportSeverityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

// gatherReportFindings 从探索图拉取 findings 并解析为渲染视图。
func gatherReportFindings(t *Task) ([]*reportFinding, error) {
	nodes, err := t.Store.ListByKind(db.KindFinding, 100000)
	if err != nil {
		return nil, err
	}
	out := make([]*reportFinding, 0, len(nodes))
	for _, n := range nodes {
		var p struct {
			Severity  string `json:"severity"`
			VulnClass string `json:"vulnclass"`
			Summary   string `json:"summary"`
			Name      string `json:"name"`
			Detail    string `json:"detail"`
			// 过滤标记（幻觉防护/去重产生的废条目不进报告）
			AuditDuplicateOf int64  `json:"audit_duplicate_of"`
			AuditInvalid     bool   `json:"audit_invalid"`
			AuditInferred    bool   `json:"audit_inferred_no_source"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if p.AuditInvalid || p.AuditInferred || p.AuditDuplicateOf != 0 {
			continue // 无效/推断/重复条目不进正式报告
		}
		summary := p.Summary
		if summary == "" {
			summary = p.Name
		}
		out = append(out, &reportFinding{
			ID:        n.ID,
			Severity:  strings.ToLower(p.Severity),
			VulnClass: p.VulnClass,
			Summary:   summary,
			Detail:    p.Detail,
		})
	}
	// 严重度降序 + id 稳定排序
	sort.Slice(out, func(i, j int) bool {
		oi, oj := reportSeverityOrder[out[i].Severity], reportSeverityOrder[out[j].Severity]
		if oi != oj {
			return oi < oj
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// buildReportMarkdown 渲染完整 markdown 报告。
func buildReportMarkdown(t *Task, reportType string, findings []*reportFinding) (string, map[string]any) {
	sevCount := map[string]int{}
	for _, f := range findings {
		sevCount[f.Severity]++
	}
	sevLine := func(k, label string) string {
		if sevCount[k] == 0 {
			return ""
		}
		return fmt.Sprintf("| %s | %d |\n", label, sevCount[k])
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# %s — 安全评估报告\n\n", t.Name))
	b.WriteString(fmt.Sprintf("- **任务**：#%s\n- **类型**：%s\n- **生成时间**：%s\n- **发现总数**：%d\n\n",
		t.ID, reportType, time.Now().Format("2006-01-02 15:04"), len(findings)))

	b.WriteString("## 一、执行摘要\n\n")
	b.WriteString("| 严重度 | 数量 |\n|---|---|\n")
	b.WriteString(sevLine("critical", "Critical 严重"))
	b.WriteString(sevLine("high", "High 高"))
	b.WriteString(sevLine("medium", "Medium 中"))
	b.WriteString(sevLine("low", "Low 低"))
	b.WriteString(sevLine("info", "Info 信息"))
	b.WriteString("\n")

	b.WriteString("## 二、发现清单\n\n")
	b.WriteString("| ID | 严重度 | 摘要 |\n|---|---|---|\n")
	for _, f := range findings {
		b.WriteString(fmt.Sprintf("| #%d | %s | %s |\n", f.ID, strings.ToUpper(f.Severity), f.Summary))
	}
	b.WriteString("\n## 三、详细发现\n\n")
	for _, f := range findings {
		b.WriteString(fmt.Sprintf("### [#%d] %s — %s\n\n", f.ID, strings.ToUpper(f.Severity), f.Summary))
		if f.VulnClass != "" {
			b.WriteString(fmt.Sprintf("- **类别**：%s\n", f.VulnClass))
		}
		if f.Detail != "" {
			b.WriteString(fmt.Sprintf("\n%s\n", f.Detail))
		}
		b.WriteString("\n")
	}
	b.WriteString("---\n\n*本报告由 BeeKeePer 自动生成，数据来源任务探索图 findings。*\n")

	meta := map[string]any{
		"total":        len(findings),
		"severity":     sevCount,
		"report_type":  reportType,
		"generated_at": time.Now().Format(time.RFC3339),
	}
	return b.String(), meta
}

// reportGenerateHTTP POST /api/tasks/{id}/reports —— 生成并持久化报告。
func (s *Server) reportGenerateHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		ReportType string `json:"report_type"`
		Title      string `json:"title"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req) // 空 body 允许
	reportType := req.ReportType
	if reportType == "" {
		reportType = "pentest"
	}
	findings, err := gatherReportFindings(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	title := req.Title
	if title == "" {
		title = fmt.Sprintf("%s 安全评估报告", t.Name)
	}
	md, meta := buildReportMarkdown(t, reportType, findings)
	metaJSON, _ := json.Marshal(meta)
	rep := &db.Report{
		TaskID:        tID64(t.ID),
		ExplorationID: t.Store.ID(),
		ReportType:    reportType,
		Title:         title,
		Status:        "ready",
		Content:       metaJSON,
		Markdown:      md,
	}
	id, err := s.m.PG().CreateReport(rep)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "title": title, "findings": len(findings), "meta": meta})
}

// reportsListHTTP GET /api/tasks/{id}/reports —— 报告列表。
func (s *Server) reportsListHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	reps, err := s.m.PG().ListReportsByTask(tID64(t.ID))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, reps)
}

// reportGetHTTP GET /api/reports/{id} —— 报告详情（含 markdown）。
func (s *Server) reportGetHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep, err := s.m.PG().GetReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	writeJSON(w, 200, rep)
}

// reportDeleteHTTP DELETE /api/reports/{id} —— 删除报告。
func (s *Server) reportDeleteHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.PG().DeleteReport(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// reportExportHTTP GET /api/reports/{id}/export?format=md —— 导出下载。
func (s *Server) reportExportHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep, err := s.m.PG().GetReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"report-%d.md\"", rep.ID))
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Write([]byte(rep.Markdown)) //nolint:errcheck
}


// tID64 把任务字符串 ID 转成 int64（任务 id 为数字字符串）。
func tID64(id string) int64 {
	v, _ := strconv.ParseInt(id, 10, 64)
	return v
}
