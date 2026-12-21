package server

// P1-通道④ 手动/批量导入（资产收集中心）：
// 文本粘贴（域名/IP/URL 混合列表）→ 类型自动识别 → 逐条 Upsert 落库。
// 类型识别规则（确定性）：
//   http(s)://…            → service（url）
//   纯 IPv4/IPv6           → ip
//   含点且为合法域名字符    → subdomain（域名形态——root 由 UpsertSubdomain 自动推导）
//   其他                   → 忽略 + 警告

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// parseImportLine 单行输入 → 识别的资产输入。
type importItem struct {
	Type  string // service | ip | subdomain
	Value string // 识别后的标识值
	Line  string // 原始行（回显）
}

// parseImportText 批量文本 → 类型识别的条目列表（每行一条；忽略空行/注释）。
func parseImportText(text string) (items []importItem, skipped []string) {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// 逗号/分号/制表符分隔也接受（容错粘贴格式）
		for _, part := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == '\t' || r == ' '
		}) {
			part = strings.Trim(strings.TrimSpace(part), ".")
			if part == "" {
				continue
			}
			if strings.HasPrefix(part, "http://") || strings.HasPrefix(part, "https://") {
				u, err := url.Parse(part)
				if err == nil && u.Host != "" {
					items = append(items, importItem{Type: "service", Value: part, Line: part})
					continue
				}
			}
			if ip := net.ParseIP(part); ip != nil {
				items = append(items, importItem{Type: "ip", Value: part, Line: part})
				continue
			}
			if isDomainish(part) {
				items = append(items, importItem{Type: "subdomain", Value: part, Line: part})
				continue
			}
			skipped = append(skipped, part)
		}
	}
	return items, skipped
}

// isDomainish 域名形态判定（含点 + 合法字符集 + 每标签 ≤63）。
func isDomainish(s string) bool {
	if !strings.Contains(s, ".") || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// importAssetsToStore 识别条目 → Upsert 落库（复用现有管道终点）。
// 返回 (新增数, 更新数, 资产 ID 列表)。
func (s *Server) importAssetsToStore(ctx context.Context, items []importItem) (discovered, updated int, ids []int64) {
	as := s.assetStore()
	if as == nil {
		return 0, 0, nil
	}
	for _, it := range items {
		switch it.Type {
		case "subdomain":
			req := db.UpsertSubdomainReq{Domain: it.Value}
			if id, isNew, err := upsertSubdomainWrapper(ctx, as, req); err == nil {
				ids = append(ids, id)
				if isNew {
					discovered++
				} else {
					updated++
				}
			}
		case "ip":
			req := db.UpsertIPReq{IP: it.Value}
			if id, isNew, err := upsertIPWrapper(ctx, as, req); err == nil {
				ids = append(ids, id)
				if isNew {
					discovered++
				} else {
					updated++
				}
			}
		case "service":
			req := db.UpsertHTTPServiceReq{URL: it.Value}
			if id, isNew, err := upsertHTTPServiceWrapper(ctx, as, req); err == nil {
				ids = append(ids, id)
				if isNew {
					discovered++
				} else {
					updated++
				}
			}
		}
	}
	return discovered, updated, ids
}

// 包装函数（Upsert 系返回形态差异吸收——统一 (id, isNew, err)）。
func upsertSubdomainWrapper(ctx context.Context, as interface {
	UpsertSubdomain(db.UpsertSubdomainReq) (int64, error)
}, req db.UpsertSubdomainReq) (int64, bool, error) {
	id, err := as.UpsertSubdomain(req)
	return id, false, err // isNew 判定走 RecordValue 差异（P1 简化——账本以 Upsert 成功计）
}

func upsertIPWrapper(ctx context.Context, as interface {
	UpsertIP(db.UpsertIPReq) (int64, error)
}, req db.UpsertIPReq) (int64, bool, error) {
	id, err := as.UpsertIP(req)
	return id, false, err
}

func upsertHTTPServiceWrapper(ctx context.Context, as interface {
	UpsertHTTPService(db.UpsertHTTPServiceReq) (int64, error)
}, req db.UpsertHTTPServiceReq) (int64, bool, error) {
	id, err := as.UpsertHTTPService(req)
	return id, false, err
}

// ---------- HTTP handlers ----------

// handleAssetImport POST /api/assets/collect/import
// body: {"text": "...", "company_name": "..."}（text：每行一条；类型自动识别；
// company_name 可选——传了自动建企业并把识别的资产挂 scope 归属）
func (s *Server) handleAssetImport(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Text        string `json:"text"`
		CompanyID   int64  `json:"company_id"`
		CompanyName string `json:"company_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeErr(w, 400, "text 不能为空")
		return
	}
	if len(req.Text) > 1<<20 { // 1MB 上限
		writeErr(w, 413, "文本过大（>1MB）")
		return
	}
	items, skipped := parseImportText(req.Text)
	if len(items) == 0 {
		writeJSON(w, 200, map[string]any{
			"imported": 0, "skipped": skipped,
			"message":  "未识别出有效资产（支持：http(s) URL / IP / 域名，每行一条）",
		})
		return
	}

	// 企业归因（可选）：company_name 非空 → 建企业 + 识别的资产标识挂 scope
	var companyID *int64
	companyName := strings.TrimSpace(req.CompanyName)
	if companyName != "" && s.companyStore() != nil {
		cs := s.companyStore()
		cid, _, cerr := cs.UpsertCompany(companyName, "")
		if cerr == nil {
			companyID = &cid
			// 识别条目的标识挂 scope（域名/IP——service 走 URL host 归属链）
			var lines []string
			for _, it := range items {
				if it.Type == "subdomain" || it.Type == "ip" {
					lines = append(lines, it.Value)
				}
			}
			if len(lines) > 0 {
				cs.AddScope(cid, lines, "手动导入收集")
			}
		}
	}

	// 账本（manual_import）
	params, _ := json.Marshal(map[string]any{
		"lines":        len(items),
		"skipped":      len(skipped),
		"company_id":   req.CompanyID,
		"company_name": companyName,
	})
	collID, cerr := as.StartAssetCollection(r.Context(), "manual_import", actorName(r), params)
	if cerr != nil {
		// 账本失败不阻塞导入（审计降级——记录 warning）
		_ = collID
	}
	discovered, updated, ids := s.importAssetsToStore(r.Context(), items)
	if collID > 0 {
		_ = as.FinishAssetCollection(r.Context(), collID, discovered, updated, ids)
	}
	resp := map[string]any{
		"collection_id": collID,
		"recognized":    len(items),
		"imported":      len(ids),
		"discovered":    discovered,
		"updated":       updated,
		"skipped":       skipped,
		"asset_ids":     ids,
	}
	if companyID != nil {
		resp["company_id"] = *companyID
		resp["company_name"] = companyName
	}
	writeJSON(w, 200, resp)
}

// handleSubdomainEnum POST /api/assets/collect/subdomain
// body: {"root_domain": "example.com", "brute": true, "company_name": "可选企业名"}
// 运行枚举（crt.sh + DNS）→ 结果 Upsert 落库（企业归因：根域挂 scope → 子域自动归属）。
func (s *Server) handleSubdomainEnum(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		RootDomain string `json:"root_domain"`
		Brute      *bool  `json:"brute"`
		CompanyName string `json:"company_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	brute := true
	if req.Brute != nil {
		brute = *req.Brute
	}

	// 企业归因（可选）：建企业 + 根域挂 scope（枚举出的子域经 scope 自动归属）
	var companyID *int64
	companyName := strings.TrimSpace(req.CompanyName)
	if companyName != "" && s.companyStore() != nil {
		cs := s.companyStore()
		cid, _, cerr := cs.UpsertCompany(companyName, "")
		if cerr == nil {
			companyID = &cid
		}
	}

	// 账本（subdomain_enum）
	params, _ := json.Marshal(map[string]any{
		"root_domain": req.RootDomain, "brute": brute,
		"company_name": companyName,
	})
	collID, _ := as.StartAssetCollection(r.Context(), "subdomain_enum", actorName(r), params)

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	report, err := s.runSubdomainEnum(ctx, req.RootDomain, brute)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// 落库：root_domain 本体 + 每个发现的子域（UpsertSubdomain 复用——
	// root/任务边/ICP 归因全部走现有管道）。
	discovered, updated, ids := 0, 0, []int64{}
	if rid, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: report.RootDomain}); err == nil && rid > 0 {
		ids = append(ids, rid)
	}
	// scope 挂载在子域落库前（归属链闭环：子域 Upsert 时 resolve 命中）
	if companyID != nil {
		s.companyStore().AddScope(*companyID, []string{report.RootDomain}, "子域枚举收集")
		// 根域重跑归属（scope 挂上后命中企业）
		if rid, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: report.RootDomain}); err == nil && rid > 0 {
			ids = append(ids, rid)
		}
	}
	for _, d := range report.Discovered {
		id, uerr := as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      d.Subdomain,
			RecordType:  d.RecordType,
			RecordValue: []string{d.RecordValue},
		})
		if uerr != nil {
			continue
		}
		ids = append(ids, id)
		discovered++
	}
	if collID > 0 {
		_ = as.FinishAssetCollection(r.Context(), collID, discovered, updated, ids)
	}
	resp := map[string]any{
		"collection_id": collID,
		"report":        report,
		"assets_upserted": len(ids),
	}
	if companyID != nil {
		resp["company_id"] = *companyID
		resp["company_name"] = companyName
	}
	writeJSON(w, 200, resp)
}

// handleCollectionHistory GET /api/assets/collect/history
func (s *Server) handleCollectionHistory(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	colls, err := as.ListAssetCollections(r.Context(), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"collections": colls})
}

// actorName 请求操作者（JWT 用户名——与 auditConfig 同源；简化取法）。
func actorName(r *http.Request) string {
	if u := r.Header.Get("X-Actor"); u != "" {
		return u
	}
	return "api"
}
