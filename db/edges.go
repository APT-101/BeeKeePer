package db

// ConnectedNode 沿边 1-hop 的相邻节点（Graph 上下文注入数据源）。
type ConnectedNode struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"`
	Rel     string `json:"rel"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

// ListConnected 沿 exploration_edges 遍历指定节点的 1-hop 相邻节点。
// 返回按 created_at 降序（最新的先出现）。
func (s *ExplorationStore) ListConnected(nodeID int64, limit int) []ConnectedNode {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.db.Query(`
		SELECT n.id, n.kind, n.state,
		       e.rel,
		       COALESCE(n.payload->>'summary', n.payload->>'name', '') AS summary
		FROM exploration_edges e
		JOIN exploration_nodes n
		  ON n.id = CASE WHEN e.src_id = $2 THEN e.dst_id ELSE e.src_id END
		WHERE e.exploration_id = $1
		  AND (e.src_id = $2 OR e.dst_id = $2)
		  AND n.id != $2
		ORDER BY n.created_at DESC
		LIMIT $3
	`, s.expID, nodeID, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := make([]ConnectedNode, 0, limit)
	for rows.Next() {
		var c ConnectedNode
		if err := rows.Scan(&c.ID, &c.Kind, &c.State, &c.Rel, &c.Summary); err != nil {
			continue
		}
		out = append(out, c)
	}
	return out
}
