package server

// 覆盖账本（Cloudflare coverage-ledger 借鉴）：B1 切片并行审计的覆盖证明。
//
// 数据源：探索图的 B1-S* 切片 intent（summary 结构化头可解析：
// [B1-S{n}/{total} 切片并行审计 | {N} 路由 | 资源前缀: {list}]）。
// 账本回答：切了哪些片、每片多少路由、执行状态、资源前缀分布——
// 证明"审计覆盖了什么"，与发现清单（证明了"发现了什么"）互补。

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

var b1SliceRe = regexp.MustCompile(
	`\[B1-S(\d+)/(\d+) 切片并行审计 \| (\d+) 路由 \| 资源前缀: ([^\]]+)\]`)

type covSlice struct {
	SliceNo  int    `json:"slice_no"`
	Total    int    `json:"total_slices"`
	Routes   int    `json:"routes"`
	Prefixes string `json:"prefixes"`
	State    string `json:"state"`
	IntentID int64  `json:"intent_id"`
}

type coverageLedger struct {
	Slicing       bool       `json:"slicing"` // true = B1 切片任务
	TotalSlices   int        `json:"total_slices"`
	DoneSlices    int        `json:"done_slices"`
	PendingSlices int        `json:"pending_slices"`
	RoutesTotal   int        `json:"routes_total"`
	Slices        []covSlice `json:"slices"`
}

// taskCoverageLedger 从探索图聚合覆盖账本。
func taskCoverageLedger(t *Task) *coverageLedger {
	led := &coverageLedger{Slices: []covSlice{}}
	intents, err := t.Store.ListByKind(db.KindIntent, 100000)
	if err != nil {
		return led
	}
	for _, n := range intents {
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		m := b1SliceRe.FindStringSubmatch(p.Summary)
		if m == nil {
			continue
		}
		sn, _ := strconv.Atoi(m[1])
		tt, _ := strconv.Atoi(m[2])
		rt, _ := strconv.Atoi(m[3])
		led.Slicing = true
		if tt > led.TotalSlices {
			led.TotalSlices = tt
		}
		led.RoutesTotal += rt
		st := n.State
		if st == "" {
			st = "pending"
		}
		if st == "done" || st == "completed" {
			led.DoneSlices++
		} else {
			led.PendingSlices++
		}
		led.Slices = append(led.Slices, covSlice{
			SliceNo: sn, Total: tt, Routes: rt,
			Prefixes: m[4], State: st, IntentID: n.ID,
		})
	}
	sort.Slice(led.Slices, func(i, j int) bool {
		return led.Slices[i].SliceNo < led.Slices[j].SliceNo
	})
	return led
}

// taskCoverageHTTP GET /api/tasks/{id}/coverage —— 覆盖账本（JSON）。
func (s *Server) taskCoverageHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":  t.ID,
		"coverage": taskCoverageLedger(t),
	})
}
