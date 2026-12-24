package server

// MD 路线报告生成（P3）：MD 模板 + LLM 叙述章节 + 双导出（MD 预览 + Word 下载）。
// 与 docx 母版路线并存（template category 同库——md 模板内置于 server/report_md_templates/）。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// mdReportTemplatePath MD 模板路径（六域——web.md/code.md/...，未派生的域回落 web）。
func (s *Server) mdReportTemplatePath(category string) string {
	p := filepath.Join(s.dataDir(), "report-md-templates", category+".md")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return filepath.Join(s.dataDir(), "report-md-templates", "web.md")
}

// generateLLMSections LLM 叙述章节生成（5 slots——产品介绍/环境/分析/专项/总结）。
// 输入=任务事实（findings 摘要/资产/参数），输出=专业叙述段落。
// LLM 未配置/失败 → 空sections（渲染脚本降级为引导占位文字）。
// 多 profile 回退：激活 profile 403/失败 → 依次试其它 profile（报告生成
// 不被单一失效 key 卡死——实测 local-fast key 无权被网关拒）。
func (s *Server) generateLLMSections(ctx context.Context, taskID int64, findings []map[string]string, p reportDataParams) map[string]string {
	// 候选 provider 列表：激活优先 + 全部其它 profile 兜底
	type cand struct {
		prov llm.Provider
		name string
	}
	var cands []cand
	if prov, ok := s.redteamProvider(); ok && prov != nil {
		cands = append(cands, cand{prov, "active"})
	}
	if profiles, err := s.m.PG().ListProfiles(); err == nil {
		for _, pf := range profiles {
			if prov, _, ok := s.providerForProfile(pf.ID); ok && prov != nil {
				// 去重（激活 profile 可能已在首位）
				dup := false
				for _, c := range cands {
					if c.prov == prov {
						dup = true
						break
					}
				}
				if !dup {
					cands = append(cands, cand{prov, pf.Name})
				}
			}
		}
	}
	if len(cands) == 0 {
		return map[string]string{}
	}

	// findings 摘要（供 LLM 撰写的事实约束——防幻觉）
	var fSummaries []string
	for i, f := range findings {
		if i >= 20 {
			break
		}
		fSummaries = append(fSummaries, fmt.Sprintf("- [%s][%s] %s: %s", f["severity"], f["vulnclass"], f["name"], f["summary"]))
	}
	findingFacts := strings.Join(fSummaries, "\n")
	if len(findingFacts) > 4000 {
		findingFacts = findingFacts[:4000]
	}

	prompt := fmt.Sprintf(`你是资深安全测试报告撰写专家。基于以下测试事实，撰写中文安全测试报告的五个章节段落。要求专业、客观、基于事实（不编造未提及的漏洞），每段 80-200 字。

项目: %s
产品: %s
测试时间: 至今
发现清单（%d 项）:
%s

请严格按 JSON 输出（五个字段对应五章）：
{"product_intro": "1.1 产品介绍段落", "test_env": "1.3 测试环境段落", "test_analysis": "2.1 安全测试分析段落", "special_analysis": "3.1 安全专项测试分析段落", "summary": "5 整体总结段落"}`,
		p.Project, p.Product, len(findings), findingFacts)

	var lastErr error
	for _, c := range cands {
		cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		msg, _, _, err := c.prov.Complete(cctx, llm.CompletionRequest{
			System:   []string{"你是安全报告撰写专家，只输出 JSON。"},
			Thinking: "disabled",
			Messages: []llm.Message{llm.UserText(prompt)},
		})
		cancel()
		if err != nil {
			lastErr = err
			log.Printf("[md-report] LLM %s 失败（试下一候选）: %v", c.name, err)
			continue
		}
		text := strings.TrimSpace(msg.Text())
		// JSON 提取（容错——可能带 markdown code fence）
		text = strings.TrimPrefix(text, "```json")
		text = strings.TrimPrefix(text, "```")
		text = strings.TrimSuffix(text, "```")
		var sections map[string]string
		if jerr := json.Unmarshal([]byte(text), &sections); jerr != nil {
			lastErr = jerr
			log.Printf("[md-report] LLM %s 返回非 JSON（试下一候选）: %s", c.name, truncateStr(text, 120))
			continue
		}
		if len(sections) > 0 {
			log.Printf("[md-report] LLM %s 章节生成成功（%d slots）", c.name, len(sections))
			return sections
		}
	}
	log.Printf("[md-report] 全部 LLM 候选失败（降级占位文字）: %v", lastErr)
	return map[string]string{}
}

// handleMDReportGenerate POST /api/report/md/generate
// body: 同 docx（task_id/template_id 非必——MD 路线用内置模板+任务分类）
// 返回: {report_id, title, markdown, download}
func (s *Server) handleMDReportGenerate(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		TaskID     int64            `json:"task_id"`
		TemplateID int64            `json:"template_id"`
		Category   string           `json:"category"`
		CompanyID  int64            `json:"company_id"`
		Params     reportDataParams `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TaskID <= 0 {
		writeErr(w, 400, "task_id 必填")
		return
	}
	category := req.Category
	if category == "" {
		// 任务分类推断模板域
		var taskCategory string
		s.m.pg.QueryRow(`SELECT COALESCE(category_id::text,'') FROM tasks WHERE id=$1`, req.TaskID).Scan(&taskCategory)
		category = "web" // 默认（任务分类→模板域映射后续细化）
	}
	// 模板：显式 template_id → 模板库的自定义 .md 模板；否则按分类用内置模板。
	tmplPath := ""
	if req.TemplateID > 0 {
		tpl, terr := rs.GetReportTemplate(r.Context(), req.TemplateID)
		if terr != nil {
			writeErr(w, 404, "模板不存在: "+terr.Error())
			return
		}
		if !strings.HasSuffix(strings.ToLower(tpl.FilePath), ".md") {
			writeErr(w, 400, "模板须为 .md（Markdown）文件")
			return
		}
		if _, serr := os.Stat(tpl.FilePath); serr != nil {
			writeErr(w, 404, "模板文件缺失: "+tpl.FilePath)
			return
		}
		tmplPath = tpl.FilePath
	} else {
		tmplPath = s.mdReportTemplatePath(category)
	}
	setReportProgress(req.TaskID, "collect")

	// ① 收集数据（复用 docx 收集逻辑——findings/资产/时间线）
	data, err := s.collectTaskReportData(req.TaskID, req.Params)
	if err != nil {
		writeErr(w, 400, friendlyReportError(err.Error()))
		return
	}
	// meta 转 map[string]string（collectTaskReportData 返回 map[string]any）
	metaAny, _ := data["meta"].(map[string]string)
	meta := map[string]string{}
	for k, v := range metaAny {
		meta[k] = v
	}

	// findings 提取（叙述生成用）
	findingsRaw, _ := data["_findings"].([]map[string]string)
	_ = findingsRaw
	fs := findingsList(s.m, req.TaskID)

	// MD 路线命名表补全（模板 {{TABLE:name}}——从 findings 全量派生）
	mdTables, _ := data["tables"].(map[string]interface{})
	if mdTables == nil {
		mdTables = map[string]interface{}{}
	}
	// targets（1.2 测试对象——docx 路线的表3 是编号键——MD 模板要命名键）
	if t3, ok := mdTables["3"].([]interface{}); ok && len(t3) > 0 {
		mdTables["targets"] = t3
	} else if t3b, ok := data["tables"].(map[string]interface{})["3"]; ok {
		mdTables["targets"] = t3b
	}
	// issues（4.1 遗留问题——同上迁移）
	if t8, ok := mdTables["8"].([]interface{}); ok && len(t8) > 0 {
		mdTables["issues"] = t8
	} else if t8b, ok := data["tables"].(map[string]interface{})["8"]; ok {
		mdTables["issues"] = t8b
	}

	// severity_stats（3.2 严重程度分布——findings 计数）
	sevCount := map[string]int{}
	for _, f := range fs {
		sev := f["severity"]
		if sev == "" {
			sev = "中"
		}
		sevCount[sev]++
	}
	sevRows := []interface{}{
		[]string{"等级", "数量", "占比"},
	}
	total := len(fs)
	if total > 0 {
		for _, level := range []string{"critical", "high", "medium", "中", "low", "info", "低", "信息"} {
			if c, ok := sevCount[level]; ok && c > 0 {
				sevRows = append(sevRows, []string{level, fmt.Sprintf("%d", c), fmt.Sprintf("%.0f%%", float64(c)*100/float64(total))})
			}
		}
		// 未识别等级兜底
		known := map[string]bool{"critical": true, "high": true, "medium": true, "中": true, "low": true, "info": true, "低": true, "信息": true}
		for k, c := range sevCount {
			if !known[k] && c > 0 {
				sevRows = append(sevRows, []string{k, fmt.Sprintf("%d", c), fmt.Sprintf("%.0f%%", float64(c)*100/float64(total))})
			}
		}
	}
	mdTables["severity_stats"] = sevRows

	// cases（2.2 用例覆盖矩阵——findings 的 vulnclass 归类）
	clsCount := map[string][]string{}
	var clsOrder []string
	for _, f := range fs {
		cls := f["vulnclass"]
		if cls == "" {
			cls = "通用"
		}
		if _, ok := clsCount[cls]; !ok {
			clsOrder = append(clsOrder, cls)
		}
		clsCount[cls] = append(clsCount[cls], f["name"])
	}
	caseRows := []interface{}{
		[]string{"用例分类", "发现数", "代表问题"},
	}
	for _, cls := range clsOrder {
		names := clsCount[cls]
		rep := names[0]
		if len(names) > 1 {
			rep = fmt.Sprintf("%s 等 %d 项", names[0], len(names))
		}
		caseRows = append(caseRows, []string{cls, fmt.Sprintf("%d", len(names)), rep})
	}
	mdTables["cases"] = caseRows

	// conclusions（3.2 各专项结论——按分类状态汇总）
	conclRows := []interface{}{
		[]string{"序号", "专项", "发现数", "结论"},
	}
	for i, cls := range clsOrder {
		n := len(clsCount[cls])
		verdict := "通过"
		if n > 0 {
			verdict = "不通过（存在风险项）"
		}
		conclRows = append(conclRows, []string{fmt.Sprintf("%d", i+1), cls, fmt.Sprintf("%d", n), verdict})
	}
	mdTables["conclusions"] = conclRows

	// appendix_scan（6.1 应用扫描——发现概览）
	apxRows := []interface{}{
		[]string{"序号", "扫描项", "结果", "说明"},
	}
	apxRows = append(apxRows, []string{"1", "应用漏洞扫描", fmt.Sprintf("%d 项发现（详见表 4.1）", total), "涵盖全部测试模块"})
	mdTables["appendix_scan"] = apxRows

	// 重建 data.tables（MD 命名表 + 原 docx 编号表并存）
	data["tables"] = mdTables

	setReportProgress(req.TaskID, "llm")
	// ② LLM 叙述章节
	sections := s.generateLLMSections(r.Context(), req.TaskID, findingsList(s.m, req.TaskID), req.Params)
	data["llm_sections"] = sections
	if len(sections) > 0 {
		data["finding_count"] = findingsCount(s.m, req.TaskID)
	} else {
		data["finding_count"] = findingsCount(s.m, req.TaskID)
	}

	setReportProgress(req.TaskID, "vuln")
	// ②-b 漏洞详情章节（4.2——逐漏洞五要素：名称/描述/CVSS/修复建议/PoC）
	fs2 := findingsList(s.m, req.TaskID)
	if vulnMd, ok := s.buildVulnDetails(r.Context(), req.TaskID, fs2); ok {
		if sections == nil {
			sections = map[string]string{}
		}
		sections["vuln_details"] = vulnMd
		data["llm_sections"] = sections
	}

	// ③ MD 渲染
	setReportProgress(req.TaskID, "render")
	reportDir := filepath.Join(s.dataDir(), "reports")
	os.MkdirAll(reportDir, 0o755)
	dataPath := filepath.Join(reportDir, fmt.Sprintf("task-%d-md-data.json", req.TaskID))
	dj, _ := json.MarshalIndent(data, "", "  ")
	os.WriteFile(dataPath, dj, 0o644)
	mdPath := filepath.Join(reportDir, fmt.Sprintf("task-%d-%d.md", req.TaskID, time.Now().Unix()))
	if err := s.runMDRender(r.Context(), tmplPath, dataPath, mdPath); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mdContent, _ := os.ReadFile(mdPath)

	// ④ 暂不转 Word（用户决策：先验收 MD 内容质量——Word 导出后置）
	outPath := mdPath // 登记路径=MD（Word 导出启用后改为 docx）

	// ⑤ 登记
	title := fmt.Sprintf("%s-%s-安全测试报告", req.Params.Project, req.Params.Product)
	if req.Params.Project == "" {
		title = fmt.Sprintf("任务#%d-安全测试报告", req.TaskID)
	}
	paramsSnap, _ := json.Marshal(req.Params)
	rep := &db.ReportDocx{
		TaskID: &req.TaskID, Title: title,
		FilePath: outPath, Params: paramsSnap, CreatedBy: actorName(r),
	}
	if req.CompanyID > 0 {
		cid := req.CompanyID // 局部拷贝（取地址安全）
		rep.CompanyID = &cid
	}
	rid, err := rs.CreateReportDocx(r.Context(), rep)
	_ = err
	setReportProgress(req.TaskID, "done")
	writeJSON(w, 200, map[string]any{
		"report_id": rid, "title": title,
		"markdown":  string(mdContent),
		"download":  fmt.Sprintf("/api/report/md/%d/file", rid),
	})
}

// handleMDReportFile GET /api/report/md/{id}/file —— 下载 .md 源文件（内容验收期）。
func (s *Server) handleMDReportFile(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	id, err := parseInt64(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	rep, err := rs.GetReportDocx(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	// 源路径自愈（旧版导出可能改写 file_path——.md 在盘则回滚后再编辑）
	srcPath, serr := s.mdSourcePath(rep)
	if serr != nil {
		writeErr(w, 400, serr.Error())
		return
	}
	f, err := os.Open(srcPath)
	if err != nil {
		writeErr(w, 404, "报告文件缺失")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=report-%d.md; filename*=UTF-8''%s",
			id, urlQueryEscape(rep.Title+".md")))
	io.Copy(w, f)
}

// handleMDReportUpdate PUT /api/report/md/{id} —— 保存编辑后的 Markdown（两步走第一步）。
func (s *Server) handleMDReportUpdate(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	id, err := parseInt64(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Markdown string `json:"markdown"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Markdown) == "" {
		writeErr(w, 400, "markdown 不能为空")
		return
	}
	rep, err := rs.GetReportDocx(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	// 源路径自愈（旧版导出可能改写 file_path——.md 在盘则回滚后再保存）
	srcPath, serr := s.mdSourcePath(rep)
	if serr != nil {
		writeErr(w, 400, serr.Error())
		return
	}
	if err := os.WriteFile(srcPath, []byte(req.Markdown), 0o644); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "size": len(req.Markdown)})
}

// handleMDReportDelete DELETE /api/report/md/{id} —— 删报告（DB+文件）。
func (s *Server) handleMDReportDelete(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	id, err := parseInt64(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	rep, err := rs.GetReportDocx(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	os.Remove(rep.FilePath) // 文件尽力删
	if _, err := rs.DeleteReportDocx(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleMDReportToWord POST /api/report/md/{id}/word —— Markdown → Word
//（两步走第二步——确认后转 docx 下载）。
func (s *Server) handleMDReportToWord(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	id, err := parseInt64(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	rep, err := rs.GetReportDocx(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	if _, serr := s.mdSourcePath(rep); serr != nil {
		writeErr(w, 400, serr.Error())
		return
	}
	if _, err := s.exportReportFormat(r.Context(), rep, "word"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"download": fmt.Sprintf("/api/report/docx/%d/download?format=word", id),
	})
}

// handleMDReportExport POST /api/report/md/{id}/export —— 统一格式导出
//（用户需求：右下角导出按钮选格式——word / html / pdf）。
// body: {"format": "word"|"html"|"pdf"}
// 转换后登记 file_path 并返回 download URL（各格式下载走 docx 下载通道——
// Content-Type 按 file_path 后缀判定）。
func (s *Server) handleMDReportExport(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	id, err := parseInt64(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Format string `json:"format"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	switch format {
	case "word", "docx":
		format = "word"
	case "html":
	case "pdf":
	default:
		writeErr(w, 400, "不支持的格式（word|html|pdf）")
		return
	}
	rep, err := rs.GetReportDocx(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	if _, serr := s.mdSourcePath(rep); serr != nil {
		writeErr(w, 400, serr.Error())
		return
	}
	outPath, err := s.exportReportFormat(r.Context(), rep, format)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"format":   format,
		"file":     outPath,
		"download": fmt.Sprintf("/api/report/docx/%d/download?format=%s", id, format),
	})
}

// mdSourcePath 报告的 Markdown 源路径（file_path 恒为 .md——导出不再改写登记）。
// 历史自愈：旧版导出曾把 file_path 改写成格式文件（.docx/.html/.pdf）——
// 若同基名 .md 源仍在盘上则回滚登记，返回源路径。
func (s *Server) mdSourcePath(rep *db.ReportDocx) (string, error) {
	if strings.HasSuffix(rep.FilePath, ".md") {
		return rep.FilePath, nil
	}
	mdPath := strings.TrimSuffix(rep.FilePath, filepath.Ext(rep.FilePath)) + ".md"
	if _, err := os.Stat(mdPath); err == nil {
		// 自愈回滚（导出产物是旁车文件——源从未被删）
		if _, uerr := s.m.pg.Exec(`UPDATE report_docx SET file_path=$2 WHERE id=$1`, rep.ID, mdPath); uerr == nil {
			rep.FilePath = mdPath
		}
		return mdPath, nil
	}
	return "", fmt.Errorf("该报告登记为 %s 形态且 .md 源缺失——请重新生成报告", filepath.Ext(rep.FilePath))
}

// exportReportFormat 报告格式导出核心（word/html/pdf——logo 一并注入）。
// 产物写为旁车文件（同基名 .docx/.html/.pdf）；**不更新 file_path 登记**
//（.md 恒为源——可任意次重复导出任意格式，下载按 ?format= 取旁车文件）。
func (s *Server) exportReportFormat(ctx context.Context, rep *db.ReportDocx, format string) (string, error) {
	mdPath, err := s.mdSourcePath(rep)
	if err != nil {
		return "", err
	}
	// logo 路径（企业）
	logoPath := ""
	if rep.CompanyID != nil && *rep.CompanyID > 0 {
		if c, cerr := s.companyStore().GetCompany(*rep.CompanyID); cerr == nil && c != nil && c.Logo != nil && *c.Logo != "" {
			lp := *c.Logo
			if !strings.HasPrefix(lp, "http") {
				if _, serr := os.Stat(lp); serr == nil {
					logoPath = lp
				}
			}
		}
	}
	var outPath string
	script := ""
	var args []string
	switch format {
	case "word":
		outPath = strings.TrimSuffix(mdPath, ".md") + ".docx"
		script = filepath.Join(s.dataDir(), "scripts", "md_to_docx.py")
		args = []string{mdPath, outPath}
	case "html":
		outPath = strings.TrimSuffix(mdPath, ".md") + ".html"
		script = filepath.Join(s.dataDir(), "scripts", "md_to_html.py")
		args = []string{mdPath, outPath}
	case "pdf":
		outPath = strings.TrimSuffix(mdPath, ".md") + ".pdf"
		script = filepath.Join(s.dataDir(), "scripts", "md_to_pdf.py")
		args = []string{mdPath, outPath}
	default:
		return "", fmt.Errorf("未知格式 %s", format)
	}
	// 旁车文件已存在且比 .md 新——直接复用（免重复转换）
	if fi, ferr := os.Stat(outPath); ferr == nil {
		if mi, merr := os.Stat(mdPath); merr == nil && fi.ModTime().After(mi.ModTime()) {
			return outPath, nil
		}
	}
	if logoPath != "" {
		args = append(args, logoPath)
	}
	cmd := exec.CommandContext(ctx, "python3", append([]string{script}, args...)...)
	o, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s 导出失败: %v: %s", format, err, truncateStr(string(o), 300))
	}
	return outPath, nil
}

// runMDRender MD 渲染子进程。
func (s *Server) runMDRender(ctx context.Context, tmpl, data, out string) error {
	script := filepath.Join(s.dataDir(), "scripts", "render_md_report.py")
	cmd := exec.CommandContext(ctx, "python3", script, tmpl, data, out)
	o, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("MD 渲染失败: %v: %s", err, truncateStr(string(o), 300))
	}
	return nil
}

// runMDToDocx MD→Word 子进程（新签名：md out [logo]——自建样式无 ref）。
func (s *Server) runMDToDocx(ctx context.Context, md, out, logo string) error {
	script := filepath.Join(s.dataDir(), "scripts", "md_to_docx.py")
	args := []string{script, md, out}
	if logo != "" {
		args = append(args, logo)
	}
	cmd := exec.CommandContext(ctx, "python3", args...)
	o, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Word 导出失败: %v: %s", err, truncateStr(string(o), 300))
	}
	return nil
}

// findingsList / findingsCount 辅助（MD 生成用——从 exploration_nodes 拉取）。
func findingsList(m *Manager, taskID int64) []map[string]string {
	var explorationID int64
	if err := m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil {
		return nil
	}
	rows, err := m.pg.Query(`
SELECT COALESCE(n.payload->>'name',''), COALESCE(n.payload->>'summary',''),
       COALESCE(n.payload->>'severity','中'), COALESCE(n.payload->>'vulnclass','通用')
FROM exploration_nodes n WHERE n.kind='finding' AND n.exploration_id=$1 ORDER BY n.id`, explorationID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var name, summary, severity, vulnclass string
		if err := rows.Scan(&name, &summary, &severity, &vulnclass); err == nil {
			out = append(out, map[string]string{
				"name": name, "summary": summary, "severity": severity, "vulnclass": vulnclass,
			})
		}
	}
	return out
}

func findingsCount(m *Manager, taskID int64) int {
	return len(findingsList(m, taskID))
}

// suppress unused（agent 包引用占位——LLM provider 由 redteamProvider 提供）。
var _ = agent.RunInfoFrom
var _ = sort.Strings
