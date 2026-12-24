package server

// 报告生成编排（P2）：任务数据收集 → render_report.py 子进程 → docx 落盘 → 下载。
// 渲染脚本随二进制内嵌（scripts 目录 embed）——服务器无需单独部署。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// reportDataParams 生成请求参数（前端向导收集）。
type reportDataParams struct {
	Project   string `json:"project"`   // 项目名（XX项目）
	Product   string `json:"product"`   // 产品名（XX产品）
	Version   string `json:"version"`   // 报告版本
	Tester    string `json:"tester"`    // 测试人员（默认 NS-5）
	Reviewer  string `json:"reviewer"`  // 评审人
	CompanyID int64  `json:"company_id"` // 企业（logo+名称注入）
}

// collectTaskReportData 任务数据 → 渲染 data.json（findings 分级/资产范围/时间线）。
func (s *Server) collectTaskReportData(taskID int64, p reportDataParams) (map[string]any, error) {
	rs := s.m.pg.Reports()
	_ = rs

	// 任务基本信息（时间范围/名称 + exploration_id——findings 关联键）
	var taskName string
	var createdAt time.Time
	var explorationID int64
	err := s.m.pg.QueryRow(`
SELECT COALESCE(name, description), created_at, exploration_id FROM tasks WHERE id=$1`, taskID).
		Scan(&taskName, &createdAt, &explorationID)
	if err != nil {
		return nil, fmt.Errorf("任务不存在: %w", err)
	}

	// findings（确认态优先——三态裁决里 confirmed 是交付级）
	// 关联链：tasks.exploration_id → exploration_nodes.exploration_id
	type findingRow struct {
		Name      string
		Summary   string
		Severity  string
		Vulnclass string
		Status    string
	}
	rows, err := s.m.pg.Query(`
SELECT n.payload->>'name', COALESCE(n.payload->>'summary',''), COALESCE(n.payload->>'severity','中'),
       COALESCE(n.payload->>'vulnclass','通用'), n.state
FROM exploration_nodes n WHERE n.kind='finding' AND n.exploration_id=$1 ORDER BY n.id`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var confirmed, pending []interface{}
	for rows.Next() {
		f := findingRow{}
		if err := rows.Scan(&f.Name, &f.Summary, &f.Severity, &f.Vulnclass, &f.Status); err != nil {
			continue
		}
		row := []string{f.Name, f.Vulnclass, f.Severity, "待整改复测"}
		if f.Status == "confirmed" {
			confirmed = append(confirmed, row)
		} else {
			pending = append(pending, []string{f.Name, f.Vulnclass, f.Severity, "待验证"})
		}
	}
	// 遗留问题表：确认在前待验证在后（nil 兜底——空任务渲染容错）
	issues := append(confirmed, pending...)
	if issues == nil {
		issues = []interface{}{}
	}

	// 资产范围（测试对象表）
	assetRows, err := s.m.pg.Query(`
SELECT type, COALESCE(url, COALESCE(domain, COALESCE(ip, ''))), COALESCE(root_domain,'')
FROM assets WHERE $1 = ANY(task_ids) ORDER BY type LIMIT 50`, taskID)
	if err == nil {
		defer assetRows.Close()
	}
	var targets []interface{} = []interface{}{} // 空 slice 兜底（nil → JSON null 渲染崩）
	seen := map[string]bool{}
	if assetRows != nil {
		for assetRows.Next() {
			var typ, ident, root string
			if err := assetRows.Scan(&typ, &ident, &root); err != nil || ident == "" {
				continue
			}
			label := ident
			if root != "" && typ == "subdomain" {
				label = fmt.Sprintf("%s（%s）", ident, root)
			}
			if !seen[label] {
				seen[label] = true
				targets = append(targets, []string{label, "-", ident, "见报告正文"})
			}
		}
	}

	// 企业注入（logo 路径 + 名称）
	companyName, logoPath := "", ""
	if p.CompanyID > 0 {
		if c, err := s.companyStore().GetCompany(p.CompanyID); err == nil && c != nil {
			companyName = c.Name
			if c.Logo != nil && *c.Logo != "" {
				// logo 存 dataDir 相对路径或 URL——本地文件才注入
				lp := *c.Logo
				if !strings.HasPrefix(lp, "http") {
					logoPath = lp
				}
			}
		}
	}

	meta := map[string]string{
		"project": p.Project, "product": p.Product, "company": companyName,
		"version": p.Version, "date": time.Now().Format("2006-01-02"),
		"testers": p.Tester, "reviewer": p.Reviewer,
		"start_time": createdAt.Format("2006.01.02"),
		"end_time":   time.Now().Format("2006.01.02"),
	}
	if meta["project"] == "" {
		meta["project"] = taskName
	}
	if meta["testers"] == "" {
		meta["testers"] = "NS-5 自主测试系统"
	}

	data := map[string]any{
		"meta": meta,
		"tables": map[string]interface{}{
			"3": targets, // 测试对象
			"5": []interface{}{ // 测试工具
				[]string{"NS-5 内核", "自主渗透编排", "自研", "v1.0.11"},
				[]string{"Nmap", "端口扫描", "开源", "7.94"},
			},
			"6": []interface{}{ // 测试执行
				[]string{createdAt.Format("2006.01.02"), time.Now().Format("2006.01.02"), "全流程自主安全评估", "NS-5"},
			},
			"8": issues,  // 遗留问题
			"9": []interface{}{ // 附件结论
				[]string{"1", "应用扫描", fmt.Sprintf("%d 项发现", len(issues)), "见正文", "详见 6.5"},
			},
		},
	}
	if logoPath != "" {
		data["logo"] = logoPath
	}
	return data, nil
}

// renderReportDocx 调渲染子进程（python3 render_report.py）。
func (s *Server) renderReportDocx(ctx context.Context, templatePath, dataPath, outputPath string) error {
	script := filepath.Join(s.dataDir(), "scripts", "render_report.py")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("渲染脚本缺失: %s（部署时随 dataDir/scripts 分发）", script)
	}
	cmd := exec.CommandContext(ctx, "python3", script, templatePath, dataPath, outputPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("渲染失败: %v: %s", err, truncateStr(string(out), 300))
	}
	return nil
}

// ---------- HTTP handlers ----------

// handleReportGenerate POST /api/reports/generate
// body: {"task_id":1, "template_id":1, "company_id":2, "project":"...", "product":"..."}
func (s *Server) handleReportGenerate(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	if rs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		TaskID     int64              `json:"task_id"`
		TemplateID int64              `json:"template_id"`
		CompanyID  int64              `json:"company_id"`
		Params     reportDataParams   `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if req.TaskID <= 0 || req.TemplateID <= 0 {
		writeErr(w, 400, "task_id 与 template_id 必填")
		return
	}
	// 前端平铺参数兼容（向导可能直接平铺）
	if req.Params.Project == "" {
		json.NewDecoder(r.Body).Decode(&req.Params)
	}

	tmpl, err := rs.GetReportTemplate(r.Context(), req.TemplateID)
	if err != nil {
		writeErr(w, 404, "模板不存在: "+err.Error())
		return
	}
	if _, err := os.Stat(tmpl.FilePath); err != nil {
		writeErr(w, 404, "模板文件缺失: "+tmpl.FilePath)
		return
	}

	// ① 收集任务数据
	data, err := s.collectTaskReportData(req.TaskID, req.Params)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// ② 落 data.json（reports 工作目录）
	reportDir := filepath.Join(s.dataDir(), "reports")
	os.MkdirAll(reportDir, 0o755)
	dataPath := filepath.Join(reportDir, fmt.Sprintf("task-%d-data.json", req.TaskID))
	dj, _ := json.MarshalIndent(data, "", "  ")
	if err := os.WriteFile(dataPath, dj, 0o644); err != nil {
		writeErr(w, 500, "数据文件写入失败: "+err.Error())
		return
	}

	// ③ 渲染（子进程——超时 120s）
	outputPath := filepath.Join(reportDir, fmt.Sprintf("%s-%d-%d.docx",
		strings.ReplaceAll(tmpl.Category, "/", "-"), req.TaskID, time.Now().Unix()))
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if err := s.renderReportDocx(ctx, tmpl.FilePath, dataPath, outputPath); err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// ④ 登记报告实例
	title := fmt.Sprintf("%s-%s-安全测试报告", req.Params.Project, req.Params.Product)
	if req.Params.Project == "" {
		title = fmt.Sprintf("任务#%d-安全测试报告", req.TaskID)
	}
	paramsSnap, _ := json.Marshal(req.Params)
	rep := &db.ReportDocx{
		TaskID: &req.TaskID, TemplateID: &req.TemplateID,
		Title: title, FilePath: outputPath,
		Params: paramsSnap, CreatedBy: actorName(r),
	}
	if req.CompanyID > 0 {
		rep.CompanyID = &req.CompanyID
	}
	rid, err := rs.CreateReportDocx(r.Context(), rep)
	if err != nil {
		// 登记失败不阻塞交付（文件已生成——报告列表缺这条）
		_ = err
	}
	writeJSON(w, 200, map[string]any{
		"report_id": rid, "title": title,
		"download":  fmt.Sprintf("/api/reports/%d/download", rid),
	})
}

// handleReportDownload GET /api/reports/{id}/download
func (s *Server) handleReportDownload(w http.ResponseWriter, r *http.Request) {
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
	fetchPath := rep.FilePath
	// 格式导出下载（?format=word|html|pdf——旁车文件：file_path 恒为 .md 源，
	// 产物为同基名 .docx/.html/.pdf；不存在则现转（同步秒级））
	if fmtParam := strings.ToLower(r.URL.Query().Get("format")); fmtParam != "" {
		switch fmtParam {
		case "word", "docx":
			fmtParam = "word"
		case "md", "":
			// .md 源——走原路径
		default:
			if fmtParam != "html" && fmtParam != "pdf" {
				writeErr(w, 400, "不支持的格式（word|html|pdf）")
				return
			}
		}
		if fmtParam == "word" || fmtParam == "html" || fmtParam == "pdf" {
			fp, ferr := s.exportReportFormat(r.Context(), rep, fmtParam)
			if ferr != nil {
				writeErr(w, 500, ferr.Error())
				return
			}
			fetchPath = fp
		}
	}
	f, err := os.Open(fetchPath)
	if err != nil {
		writeErr(w, 404, "报告文件缺失（dataDir 变更？）")
		return
	}
	defer f.Close()
	// 按实际取用文件后缀出 MIME + 文件名（fetchPath=旁车格式文件或 .md 源）
	ext := ".docx"
	mime := "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	switch {
	case strings.HasSuffix(fetchPath, ".html"):
		ext, mime = ".html", "text/html; charset=utf-8"
	case strings.HasSuffix(fetchPath, ".pdf"):
		ext, mime = ".pdf", "application/pdf"
	case strings.HasSuffix(fetchPath, ".md"):
		ext, mime = ".md", "text/markdown; charset=utf-8"
	}
	w.Header().Set("Content-Type", mime)
	// RFC 5987：ASCII fallback + UTF-8 filename* 双形态（中文文件名浏览器兼容）
	asciiName := "report-" + strconv.FormatInt(id, 10) + ext
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%s; filename*=UTF-8''%s", asciiName, urlQueryEscape(rep.Title+ext)))
	io.Copy(w, f)
}

// handleReportList GET /api/reports?task_id=&limit=
func (s *Server) handleReportList(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	taskID, _ := parseInt64(r.URL.Query().Get("task_id"))
	limit, _ := parseInt64(r.URL.Query().Get("limit"))
	items, err := rs.ListReportDocx(r.Context(), taskID, int(limit))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"reports": items})
}

// handleReportTemplateList GET /api/report/templates?category=
func (s *Server) handleReportTemplateList(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	items, err := rs.ListReportTemplates(r.Context(), r.URL.Query().Get("category"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"templates": items})
}

// handleReportTemplateUpload POST /api/report/templates（multipart: file + meta）
func (s *Server) handleReportTemplateUpload(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	name := r.FormValue("name")
	category := r.FormValue("category")
	desc := r.FormValue("description")
	if name == "" || category == "" {
		writeErr(w, 400, "name 与 category 必填")
		return
	}
	if !oneOf(category, "web", "code", "mobile", "firmware", "ai", "windows", "other") {
		writeErr(w, 400, "category 须是 web/code/mobile/firmware/ai/windows/other")
		return
	}
	f, fh, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file 必填（.md 模板）")
		return
	}
	defer f.Close()
	// 模板导入仅接受 Markdown（.md）——其他格式一律拒绝。
	if strings.ToLower(filepath.Ext(fh.Filename)) != ".md" {
		writeErr(w, 400, "仅支持 .md 模板文件，其他格式不接受")
		return
	}

	// 落盘
	tmplDir := filepath.Join(s.dataDir(), "report-templates")
	os.MkdirAll(tmplDir, 0o755)
	safeName := strings.ReplaceAll(strings.ReplaceAll(name, "/", "-"), "\\", "-")
	fpath := filepath.Join(tmplDir, fmt.Sprintf("%s-%s.md", category, safeName))
	out, err := os.Create(fpath)
	if err != nil {
		writeErr(w, 500, "模板文件写入失败: "+err.Error())
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, f); err != nil {
		writeErr(w, 500, "模板文件保存失败: "+err.Error())
		return
	}

	t := &db.ReportTemplate{
		Name: name, Category: category, Description: desc,
		FilePath: fpath, CreatedBy: actorName(r),
	}
	if len(t.Placeholders) == 0 {
		t.Placeholders = json.RawMessage(`{}`) // NOT NULL 列兜底
	}
	tid, err := rs.CreateReportTemplate(r.Context(), t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"template_id": tid, "file_path": fpath})
}

// handleReportTemplateSample GET /api/report/templates/sample
// 下载内置报告模板样例（.md）——用户可基于它修改后上传为自定义模板。
func (s *Server) handleReportTemplateSample(w http.ResponseWriter, r *http.Request) {
	p := s.mdReportTemplatePath("web")
	b, err := os.ReadFile(p)
	if err != nil {
		writeErr(w, 404, "示例模板缺失: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="report-template-sample.md"`)
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

// handleReportCompanyMeta PUT /api/report/company-meta（企业报告元信息+logo 路径）
func (s *Server) handleReportCompanyMeta(w http.ResponseWriter, r *http.Request) {
	rs := s.m.pg.Reports()
	var req struct {
		CompanyID int64            `json:"company_id"`
		Meta      json.RawMessage  `json:"meta"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CompanyID <= 0 {
		writeErr(w, 400, "company_id 与 meta 必填")
		return
	}
	if err := rs.SetCompanyReportMeta(r.Context(), req.CompanyID, req.Meta); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleCompanyLogoUpload POST /api/report/company-logo（multipart: file + company_id）
// logo 落盘 dataDir/logos/<company_id>.<ext> → companies.logo 存路径（报告生成注入）。
func (s *Server) handleCompanyLogoUpload(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	companyID, err := parseInt64(r.FormValue("company_id"))
	if err != nil || companyID <= 0 {
		writeErr(w, 400, "company_id 必填")
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file 必填（png/jpg/svg）")
		return
	}
	defer f.Close()
	// 2MB 上限 + 扩展白名单
	if hdr.Size > 2<<20 {
		writeErr(w, 413, "logo 过大（>2MB）")
		return
	}
	ext := strings.ToLower(filepath.Ext(hdr.Filename))
	if !oneOf(ext, ".png", ".jpg", ".jpeg", ".svg") {
		writeErr(w, 400, "仅支持 png/jpg/svg")
		return
	}
	logoDir := filepath.Join(s.dataDir(), "logos")
	os.MkdirAll(logoDir, 0o755)
	fpath := filepath.Join(logoDir, fmt.Sprintf("company-%d%s", companyID, ext))
	out, err := os.Create(fpath)
	if err != nil {
		writeErr(w, 500, "logo 保存失败: "+err.Error())
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, f); err != nil {
		writeErr(w, 500, "logo 写入失败: "+err.Error())
		return
	}
	if err := cs.SetCompanyLogo(companyID, fpath); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "logo_path": fpath})
}

// dataDir 返回数据根目录。
func (s *Server) dataDir() string { return s.dataDirField }

// parseInt64 / urlEncode 辅助。
func parseInt64(s string) (int64, error) {
	var v int64
	_, err := fmt.Sscanf(s, "%d", &v)
	return v, err
}

func urlEncode(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\"", "")
}

// urlQueryEscape RFC 5987 UTF-8 转义（Content-Disposition filename* 用）。
func urlQueryEscape(s string) string {
	return (&url.URL{Path: s}).EscapedPath()
}
