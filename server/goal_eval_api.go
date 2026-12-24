package server

// GoalJudge 判定记录查询（task_goal_evals）——任务总览页"完成评估"卡片用。

import (
	"encoding/json"
	"net/http"
	"time"
)

// handleTaskGoalEvals GET /api/tasks/{id}/goal-evals —— 返回本任务全部完成评估记录（新→旧）。
func (s *Server) handleTaskGoalEvals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{"evals": []any{}})
		return
	}
	rows, err := pg.Query(`SELECT id, round, satisfied, blocker, reason, missing, evidence_digest, source, created_at
FROM task_goal_evals WHERE task_id=$1 ORDER BY id DESC LIMIT 50`, t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var (
			id       int64
			round    int
			sat      bool
			blocker  string
			reason   string
			missing  []byte
			digest   string
			source   string
			createdT time.Time
		)
		if err := rows.Scan(&id, &round, &sat, &blocker, &reason, &missing, &digest, &source, &createdT); err != nil {
			continue
		}
		var missingList []string
		_ = json.Unmarshal(missing, &missingList)
		out = append(out, map[string]any{
			"id": id, "round": round, "satisfied": sat, "blocker": blocker,
			"reason": reason, "missing": missingList, "source": source,
			"created_at": createdT,
		})
	}
	writeJSON(w, 200, map[string]any{"evals": out})
}
