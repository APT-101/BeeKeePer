package db

// finding 去重与更新（325 教训：agent 多轮扫描重复登记、且无法自行去重）

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// UpdateNodePayload 把 merge 键值合并进指定节点的 payload（JSONB 原子合并）。
// 用于 update_finding 工具（agent 标记重复/补充证据）与去重流程。
func (s *ExplorationStore) UpdateNodePayload(id int64, merge map[string]any) error {
	raw, err := json.Marshal(merge)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(
		`UPDATE exploration_nodes SET payload = payload || $1::jsonb WHERE id=$2 AND exploration_id=$3 AND kind='finding'`,
		raw, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("finding #%d 不存在于当前探索图", id)
	}
	return nil
}

// FindFindingBySignature 按 CVE 编号或摘要签名查找既有 finding（去重键）。
// 返回 (-1, false) 表示无重复。
func (s *ExplorationStore) FindFindingBySignature(cveKey, sigKey string) (int64, bool, error) {
	rows, err := s.db.Query(
		`SELECT id, payload FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding' ORDER BY id`,
		s.expID)
	if err != nil {
		return -1, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var payload sql.RawBytes
		if err := rows.Scan(&id, &payload); err != nil {
			return -1, false, err
		}
		var p struct {
			Summary string `json:"summary"`
			Name    string `json:"name"`
		}
		_ = json.Unmarshal(payload, &p)
		text := p.Summary + " " + p.Name
		if cveKey != "" && containsCVE(text, cveKey) {
			return id, true, nil
		}
		if cveKey == "" && sigKey != "" && containsFold(text, sigKey) {
			return id, true, nil
		}
	}
	return -1, false, rows.Err()
}

func containsCVE(text, cve string) bool {
	// cve 形如 "CVE-2026-7482"（大写规范形式）；文本中大小写不敏感匹配
	lt := toLowerFold(text)
	return containsFold(lt, cve)
}

func toLowerFold(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func containsFold(text, sub string) bool {
	return len(sub) > 0 && len(text) >= len(sub) && indexOfFold(text, sub) >= 0
}

func indexOfFold(text, sub string) int {
	lt, ls := toLowerFold(text), toLowerFold(sub)
	for i := 0; i+len(ls) <= len(lt); i++ {
		if lt[i:i+len(ls)] == ls {
			return i
		}
	}
	return -1
}
