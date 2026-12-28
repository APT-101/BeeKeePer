package server

import "net/http"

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
	writeJSON(w, 200, map[string]any{
		"total":       sum.Total,
		"by_severity": sum.BySeverity,
		"by_category": sum.ByCategory,
		"by_state":    sum.ByState,
		"flows":       sum.Flows,
		"trend":       sum.Trend,
		"recent":      recent,
	})
}
