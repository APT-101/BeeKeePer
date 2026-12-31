package server

import (
	"net/http"
	"sort"
)

// findingsSummary GET /api/exploration/findings/summary —— 仪表盘聚合摘要：
// 总数 / 严重度分布 / 近 30 天每日新增 / 最近 8 条。
//
// 背景：仪表盘原来拿裸数组 GET /api/exploration/findings（ListFindings(500)）自己数
// findings.length/严重度/趋势；发现数越过 500 后计数与分布被硬截断，不再随新增更新。
// 本端点用 SQL 聚合（无上限）+ 最近 8 条 DTO，仪表盘改用它。
func (s *Server) findingsSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.m.pg.FindingSummary(30)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	fs, _ := s.m.pg.ListFindings(8)
	assets := s.resolveFindingAssets(fs)
	recent := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		recent = append(recent, findingFromDB(f, assets))
	}
	// CWE classification for each flow (Weaknesses column; deterministic mapping).
	for i := range sum.Flows {
		if st := mapVulnStandards(sum.Flows[i].VulnClass, ""); st != nil {
			sum.Flows[i].CWE = st.CWE
			sum.Flows[i].CWEName = st.CWEName
		}
	}
	// Canonical CWE categories for the findings filter (raw vulnclass aliases like
	// sqli / sql-injection merge into CWE-89 instead of becoming separate options).
	type cweCategory struct {
		CWE   string `json:"cwe"`
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	byCWEMap := map[string]*cweCategory{}
	for _, flow := range sum.Flows {
		if flow.CWE == "" {
			continue
		}
		item := byCWEMap[flow.CWE]
		if item == nil {
			item = &cweCategory{CWE: flow.CWE, Name: flow.CWEName}
			byCWEMap[flow.CWE] = item
		}
		item.Count += flow.Count
	}
	byCWE := make([]*cweCategory, 0, len(byCWEMap))
	for _, item := range byCWEMap {
		byCWE = append(byCWE, item)
	}
	sort.Slice(byCWE, func(i, j int) bool {
		if byCWE[i].Count != byCWE[j].Count {
			return byCWE[i].Count > byCWE[j].Count
		}
		return byCWE[i].CWE < byCWE[j].CWE
	})
	// Resolve the primary asset label for each flow (Sankey 4th column).
	var flowAssetIDs []int64
	for _, f := range sum.Flows {
		if f.AssetID > 0 {
			flowAssetIDs = append(flowAssetIDs, f.AssetID)
		}
	}
	if len(flowAssetIDs) > 0 {
		assets := s.resolveAssetIDs(flowAssetIDs)
		for i := range sum.Flows {
			if a := assets[sum.Flows[i].AssetID]; a != nil {
				sum.Flows[i].Asset = assetLabel(a)
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"total":       sum.Total,
		"by_severity": sum.BySeverity,
		"by_category": sum.ByCategory,
		"by_cwe":      byCWE,
		"by_state":    sum.ByState,
		"flows":       sum.Flows,
		"trend":       sum.Trend,
		"recent":      recent,
	})
}
