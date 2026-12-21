package server

// 知识库 P1：公开情报 feed 同步——知识保鲜（定期更新通道②）。
// 设计：docs/plans/知识库架构设计_v0.1.md §4 通道② / §8 P1。
// 数据源（全部公开免费、确定性 JSON，转换无 LLM 零幻觉）：
//   1. CISA KEV（Known Exploited Vulnerabilities）——被积极利用漏洞目录，
//      评估优先级最高（全量收录，~1200 条，新增每日）
//   2. NVD recent CVEs（按发布日期窗口）——相关组件过滤后收录
// 转换：确定性模板（ID/描述/CVSS/受影响组件 → markdown 条目），写 knowledge/cve/。
// 去重：文件名含 CVE 编号（已存在跳过）。
// 调度：Server 启动 goroutine ticker（默认每日 04:30；配置 kb_feed_interval_hours
// 可调；同步失败静默重试下次——状态经 /api/kb/sync 查询）。
// 离线部署：手动下载 feed JSON → kb_import 上传导入（传统扫描器离线升级模式）。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// kbFeedState 同步状态（进程内——重启后重新同步幂等）。
type kbFeedState struct {
	mu          sync.Mutex
	lastRun     time.Time
	lastResult  string
	lastError   string
	kevWritten  int
	nvdWritten  int
	running     bool
	kevURL      string
	nvdURL      string
	intervalHrs int
}

var feedState = &kbFeedState{
	kevURL:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	nvdURL:      "https://services.nvd.nist.gov/rest/json/cves/2.0",
	intervalHrs: 24,
}

// relevanceKeywords 相关组件过滤（NVD 海量条目只收录评估域相关的）：
// Web 服务/框架/CMS/数据库/语言运行时——与 BeeKeePer 评估域对齐。
var relevanceKeywords = []string{
	"nginx", "apache", "tomcat", "iis", "wordpress", "drupal", "joomla",
	"django", "flask", "spring", "laravel", "php", "node", "express",
	"react", "vue", "angular", "next.js", "struts", "weblogic", "jenkins",
	"gitlab", "jira", "confluence", "elasticsearch", "redis", "mysql",
	"postgres", "mongodb", "rabbitmq", "docker", "kubernetes", "grafana",
	"prometheus", "minio", "vscode", "ollama", "comfyui", "dify", "n8n",
}

// StartKBFeedScheduler 启动 feed 同步调度（每日 ticker；立即跑一次首刷）。
func (s *Server) StartKBFeedScheduler(ctx context.Context) {
	go func() {
		defer func() { _ = recover() }()
		// 首刷延迟 2min（等服务就绪），之后按间隔
		time.Sleep(2 * time.Minute)
		_, _, _ = s.kbFeedSync(ctx)
		t := time.NewTicker(time.Duration(feedState.intervalHrs) * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _, _ = s.kbFeedSync(ctx)
			}
		}
	}()
}

// kbFeedSync 执行一轮同步：KEV 全量（新增去重）+ NVD 近 7 天（过滤）。
// 返回 (kev 新增, nvd 新增, error)。
func (s *Server) kbFeedSync(ctx context.Context) (int, int, error) {
	feedState.mu.Lock()
	if feedState.running {
		feedState.mu.Unlock()
		return 0, 0, fmt.Errorf("同步进行中")
	}
	feedState.running = true
	feedState.mu.Unlock()
	defer func() {
		feedState.mu.Lock()
		feedState.running = false
		feedState.lastRun = time.Now()
		feedState.mu.Unlock()
	}()

	kevN, kevErr := s.syncKEV(ctx)
	nvdN, nvdErr := s.syncNVDRecent(ctx, 7)

	feedState.mu.Lock()
	feedState.kevWritten, feedState.nvdWritten = kevN, nvdN
	feedState.lastError = strings.TrimSpace(fmt.Sprint(kevErr) + " " + fmt.Sprint(nvdErr))
	if kevErr == nil && nvdErr == nil {
		feedState.lastError = ""
	}
	feedState.lastResult = fmt.Sprintf("KEV 新增 %d / NVD 新增 %d", kevN, nvdN)
	feedState.mu.Unlock()
	log.Printf("[kb-feed] 同步完成: %s (err: kev=%v nvd=%v)", feedState.lastResult, kevErr, nvdErr)
	return kevN, nvdN, nil
}

// syncKEV 拉取 CISA KEV 目录 → 每条被积极利用的 CVE 生成知识条目。
func (s *Server) syncKEV(ctx context.Context) (int, error) {
	body, err := httpFetchJSON(ctx, feedState.kevURL, 60*time.Second)
	if err != nil {
		return 0, err
	}
	var feed struct {
		Vulns []struct {
			CVEID        string `json:"cveID"`
			Vendor       string `json:"vendorProject"`
			Product      string `json:"product"`
			Name         string `json:"vulnerabilityName"`
			Desc         string `json:"shortDescription"`
			Required     string `json:"requiredAction"`
			DateAdded    string `json:"dateAdded"`
			Ransomware   string `json:"knownRansomwareCampaignUse"`
			DueDate      string `json:"dueDate"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &feed); err != nil {
		return 0, err
	}
	written := 0
	dir := filepath.Join(s.knowledgeDir, "cve")
	_ = os.MkdirAll(dir, 0o755)
	for _, v := range feed.Vulns {
		id := strings.TrimSpace(v.CVEID)
		if id == "" {
			continue
		}
		slug := fmt.Sprintf("%s-%s-%s.md", id, kbSanitizeFilename(v.Vendor+"-"+v.Product), "KEV")
		path := filepath.Join(dir, slug)
		if _, err := os.Stat(path); err == nil {
			continue // 已存在——去重
		}
		md := fmt.Sprintf(`# %s %s %s（CISA KEV 被积极利用）

## 适用条件
- 受影响产品：%s %s
- 利用前提：%s
- 勒索软件关联：%s

## 漏洞机理
%s

## 验证方法
被 CISA KEV 收录 = 存在真实在野利用。验证思路：按产品版本对照确认目标是否在受影响范围；
利用细节参考 KEV 条目的 requiredAction 与公开 PoC（检索前先 kb_search 组件名）。

## 参考链接
- 官方通告（KEV 条目）：https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD 详情页（含参考链接与 CVSS）：https://nvd.nist.gov/vuln/detail/%s
- 需要公开 PoC/利用分析时：用 WebFetch 访问 NVD 详情页现取参考链接
 （mitre.org/GitHub Advisory 的条目通常含 PoC 仓库地址）。

## 修复确认
%s

---
来源：CISA KEV feed 同步（dateAdded %s，sync %s）
`, id, v.Vendor, v.Product, v.Vendor, v.Product, orDash(v.Required), orDash(v.Ransomware), orDash(v.Desc), id, orDash(v.Required), v.DateAdded, time.Now().Format("2006-01-02"))
		if werr := os.WriteFile(path, []byte(md), 0o644); werr == nil {
			written++
		}
	}
	return written, nil
}

// syncNVDRecent 拉取 NVD 近 days 天新发布 CVE → 相关组件过滤 → 条目生成。
func (s *Server) syncNVDRecent(ctx context.Context, days int) (int, error) {
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -days)
	url := fmt.Sprintf("%s?pubStartDate=%s&pubEndDate=%s&resultsPerPage=200",
		feedState.nvdURL,
		start.Format("2006-01-02T15:04:05.000"),
		end.Format("2006-01-02T15:04:05.000"))
	body, err := httpFetchJSON(ctx, url, 60*time.Second)
	if err != nil {
		return 0, err
	}
	var feed struct {
		Vulns []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				References []struct {
					URL    string `json:"url"`
					Source string `json:"source"`
					Tags   []string `json:"tags"`
				} `json:"references"`
				Metrics struct {
					CVSS31 []struct {
						Data struct {
							BaseScore  float64 `json:"baseScore"`
							BaseSeverity string `json:"baseSeverity"`
						} `json:"cvssV3_1"`
					} `json:"cvssMetricV31"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &feed); err != nil {
		return 0, err
	}
	written := 0
	dir := filepath.Join(s.knowledgeDir, "cve")
	_ = os.MkdirAll(dir, 0o755)
	for _, item := range feed.Vulns {
		id := strings.TrimSpace(item.CVE.ID)
		desc := ""
		for _, d := range item.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		lower := strings.ToLower(desc + " " + id)
		relevant := false
		for _, kw := range relevanceKeywords {
			if strings.Contains(lower, kw) {
				relevant = true
				break
			}
		}
		if !relevant {
			continue
		}
		sev := ""
		score := ""
		if len(item.CVE.Metrics.CVSS31) > 0 {
			sev = item.CVE.Metrics.CVSS31[0].Data.BaseSeverity
			score = fmt.Sprintf("%.1f", item.CVE.Metrics.CVSS31[0].Data.BaseScore)
		}
		slug := fmt.Sprintf("%s-NVD.md", id)
		path := filepath.Join(dir, slug)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		// references 渲染：优先 PoC/Exploit/Technical 标签，其次 Advisory/GitHub
		// 官方源，上限 6 条（防条目膨胀——agent 用 WebFetch 按需现取全文）。
		refs := nvdRefLinks(item.CVE.References, 6)
		md := fmt.Sprintf(`# %s 相关组件 CVE（NVD 同步%s）

## 漏洞描述
%s

## 评估要点
- CVSS: %s %s
- 验证思路：确认目标组件与版本是否在受影响范围（kb_search 组件名查画像），
  按漏洞类型（查 CWE）套用对应 technique 的验证方法。
- 需要利用细节/公开 PoC 时：用 WebFetch 访问下方参考链接现取（带
  Exploit/PoC 标签的优先）。

## 参考链接
%s
---
来源：NVD feed 同步（sync %s）
`, id, time.Now().Format("2006-01-02"), orDash(desc), orDash(score), orDash(sev), refs, time.Now().Format("2006-01-02"))
		if werr := os.WriteFile(path, []byte(md), 0o644); werr == nil {
			written++
		}
	}
	return written, nil
}

// nvdRefLinks 渲染 NVD references 为 markdown 链接列表：PoC/Exploit 标签
// 优先排前，其余保序，上限 limit 条（防条目膨胀——agent 用 WebFetch 按需取）。
func nvdRefLinks(refs []struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}, limit int) string {
	type ref struct {
		url, source string
		poc         bool
	}
	var out []ref
	for _, r := range refs {
		u := strings.TrimSpace(r.URL)
		if u == "" || !strings.HasPrefix(u, "http") {
			continue
		}
		poc := false
		for _, t := range r.Tags {
			lt := strings.ToLower(t)
			if strings.Contains(lt, "exploit") || strings.Contains(lt, "poc") || strings.Contains(lt, "technical") {
				poc = true
				break
			}
		}
		out = append(out, ref{url: u, source: strings.TrimSpace(r.Source), poc: poc})
	}
	// PoC 优先稳定排序（保原序的同类型次序）。
	sort.SliceStable(out, func(i, j int) bool { return out[i].poc && !out[j].poc })
	if len(out) > limit {
		out = out[:limit]
	}
	var b strings.Builder
	for _, r := range out {
		label := r.url
		if r.source != "" {
			label = fmt.Sprintf("%s — %s", r.url, r.source)
		}
		if r.poc {
			label += "（含 PoC/利用）"
		}
		b.WriteString("- " + label + "\n")
	}
	if b.Len() == 0 {
		return "- （feed 无参考链接——可 WebFetch https://nvd.nist.gov/vuln/detail 查询）\n"
	}
	return b.String()
}

// httpFetchJSON GET JSON feed（超时 + 大小上限 16MB）。
func httpFetchJSON(ctx context.Context, url string, timeout time.Duration) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "BeeKeePer-KB-Feed/1.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// kbSanitizeFilename 文件名安全化（空格/斜杠 → 连字符）。
func kbSanitizeFilename(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '/', '\\', ':', '*', '?', '"', '<', '>', '|':
			return '-'
		}
		return r
	}, s)
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// orDash 空串返回占位。
func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// kbFeedSyncHandler POST /api/kb/sync —— 手动触发同步。
func (s *Server) kbFeedSyncHandler(w http.ResponseWriter, r *http.Request) {
	kev, nvd, err := s.kbFeedSync(r.Context())
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"kev_new": kev, "nvd_new": nvd, "last_result": feedState.lastResult})
}

// kbExtractHandler POST /api/kb/extract {"task_id": 349} —— 手动触发知识提取
//（已完成任务的补提取——评审流重跑/过滤条件更新后重建候选）。
func (s *Server) kbExtractHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID int64 `json:"task_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.TaskID <= 0 {
		writeErr(w, 400, "task_id 无效")
		return
	}
	kbExtractFromTask(s.m.pg, s.knowledgeDir, req.TaskID)
	count := 0
	candDir := filepath.Join(s.knowledgeDir, "candidates", fmt.Sprintf("task-%d", req.TaskID))
	if entries, _ := os.ReadDir(candDir); entries != nil {
		count = len(entries)
	}
	writeJSON(w, 200, map[string]any{"task_id": req.TaskID, "candidates": count, "dir": candDir})
}

// kbFeedStatusHandler GET /api/kb/sync —— 同步状态。
func (s *Server) kbFeedStatusHandler(w http.ResponseWriter, _ *http.Request) {
	feedState.mu.Lock()
	defer feedState.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"last_run":    feedState.lastRun,
		"last_result": feedState.lastResult,
		"last_error":  feedState.lastError,
		"kev_written": feedState.kevWritten,
		"nvd_written": feedState.nvdWritten,
		"running":     feedState.running,
	})
}

// kbStatsHandler GET /api/kb/stats —— 知识库统计（kind 分布）。
func (s *Server) kbStatsHandler(w http.ResponseWriter, _ *http.Request) {
	root := s.knowledgeDir
	stats := map[string]int{}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".md") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		parts := strings.SplitN(rel, string(filepath.Separator), 2)
		if len(parts) == 2 {
			stats[parts[0]]++
		} else {
			stats["(root)"]++
		}
		return nil
	})
	kinds := make([]string, 0, len(stats))
	for k := range stats {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	writeJSON(w, 200, map[string]any{"root": root, "kinds": stats})
}

// kbFileItem 条目列表项（前端浏览器）。
type kbFileItem struct {
	Path  string `json:"path"`  // 相对 knowledge/ 的路径
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Size  int64  `json:"size"`
}

// kbFilesHandler GET /api/kb/files?kind=&q= —— 条目列表（前端浏览器数据源）。
func (s *Server) kbFilesHandler(w http.ResponseWriter, r *http.Request) {
	root := s.knowledgeDir
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := make([]kbFileItem, 0, 64)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".md") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		parts := strings.SplitN(rel, "/", 2)
		if len(parts) != 2 {
			return nil
		}
		if kind != "" && !strings.EqualFold(parts[0], kind) {
			return nil
		}
		info, serr := d.Info()
		size := int64(0)
		if serr == nil {
			size = info.Size()
		}
		title := strings.TrimSuffix(parts[1], ".md")
		if q != "" {
			data, _ := os.ReadFile(path)
			lower := strings.ToLower(title + " " + string(data))
			if !strings.Contains(lower, strings.ToLower(q)) {
				return nil
			}
		}
		out = append(out, kbFileItem{Path: rel, Kind: parts[0], Title: title, Size: size})
		return nil
	})
	// 新的在前（文件名含日期的排序近似）
	sort.Slice(out, func(i, j int) bool { return out[i].Path > out[j].Path })
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

// kbFileContentHandler GET /api/kb/file?path=cve/xxx.md —— 单条内容（防路径穿越）。
func (s *Server) kbFileContentHandler(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimSpace(r.URL.Query().Get("path"))
	if rel == "" || strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") {
		writeErr(w, 400, "path 无效")
		return
	}
	path := filepath.Join(s.knowledgeDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(path, s.knowledgeDir) {
		writeErr(w, 400, "path 越界")
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		writeErr(w, 404, "条目不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"path": rel, "content": string(data)})
}

// kbReviewHandler POST /api/kb/review —— 候选条目评审（批准/驳回）。
// 请求：{path: "candidates/task-349/xxx.md", action: "approve"|"reject",
//        target_kind: "technique"（approve 必填——移入的 kind 目录）,
//        new_title: "语义化标题"（可选——默认原文件名）}
// approve：候选文件移入 target_kind/ 目录（重命名）→ 进入检索面
// reject：候选文件删除（draft 语义——无效候选直接清理）
func (s *Server) kbReviewHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path       string `json:"path"`
		Action     string `json:"action"`
		TargetKind string `json:"target_kind"`
		NewTitle   string `json:"new_title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rel := strings.TrimSpace(req.Path)
	if rel == "" || strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") ||
		!strings.HasPrefix(rel, "candidates/") {
		writeErr(w, 400, "path 无效（仅 candidates/ 下条目可评审）")
		return
	}
	src := filepath.Join(s.knowledgeDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(src, s.knowledgeDir) {
		writeErr(w, 400, "path 越界")
		return
	}
	if _, err := os.Stat(src); err != nil {
		writeErr(w, 404, "候选条目不存在")
		return
	}
	switch req.Action {
	case "approve":
		kind := strings.TrimSpace(req.TargetKind)
		if kind == "" || kind == "candidates" || strings.Contains(kind, "/") ||
			strings.Contains(kind, "..") {
			writeErr(w, 400, "target_kind 无效（technique/honeypot/stack/cve）")
			return
		}
		title := strings.TrimSpace(req.NewTitle)
		if title == "" {
			title = strings.TrimSuffix(filepath.Base(rel), ".md")
		}
		dstDir := filepath.Join(s.knowledgeDir, kind)
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		dst := filepath.Join(dstDir, kbSanitizeFilename(title)+".md")
		if err := os.Rename(src, dst); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"action": "approve", "moved_to": filepath.ToSlash(filepath.Join(kind, filepath.Base(dst)))})
	case "reject":
		if err := os.Remove(src); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"action": "reject", "removed": rel})
	default:
		writeErr(w, 400, "action 须为 approve 或 reject")
	}
}
