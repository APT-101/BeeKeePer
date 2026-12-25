package server

// ResultVerifier —— 任务结算前的确定性验收。
//
// 用代码验，不让子代理自述通过：NS-5 的 worker 直接写探索图，所以验收对象是 finding 节点的证据。
// v1 只做可判定的 C1：中危及以上的 finding 必须有结构化 evidence.poc；不达标 →
// 将该 finding 的三态（payload.state）置 needs_validation（不阻塞任务终态——与三态裁决模型一致）。
//
// 注意：finding 的三态（needs_validation/confirmed/rejected）存在 payload.state 里；节点
// exploration_nodes.state 受 ck_node_state 约束（finding 只能是 confirmed/dismissed），
// 不能写 needs_validation。

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const settingResultVerifyEnabled = "result_verify_enabled"

// resultVerifyAtDone 对任务全部 finding 做确定性验收；返回被标记 needs_validation 的数量。
func (s *Server) resultVerifyAtDone(t *Task) int {
	if s == nil || s.m == nil || t == nil || t.Store == nil {
		return 0
	}
	pg := s.m.PG()
	if pg == nil {
		return 0
	}
	if !pg.GetBool(settingResultVerifyEnabled, true) {
		return 0
	}
	nodes, err := t.Store.ListByKind(db.KindFinding, 5000)
	if err != nil || len(nodes) == 0 {
		return 0
	}
	flagged := 0
	for _, n := range nodes {
		if n.State == "dismissed" {
			continue
		}
		st := findingPayloadState(n.Payload)
		if st == "rejected" || st == "needs_validation" {
			continue
		}
		if !findingNeedsEvidence(n.Payload) {
			continue
		}
		if err := t.Store.UpdateNodePayload(n.ID, map[string]any{
			"state":        "needs_validation",
			"state_reason": "结算前证据验收：缺结构化 evidence.poc（ResultVerifier）",
		}); err == nil {
			flagged++
		}
	}
	if flagged > 0 {
		log.Printf("[result-verify] task %s：%d 条 finding 缺结构化 PoC 证据 → needs_validation", t.ID, flagged)
		if s.engine != nil {
			s.engine.emitActivity(t, db.Activity{
				Worker: "result_verify", Kind: "decision",
				Summary: fmt.Sprintf("证据验收：%d 条 finding 缺结构化 PoC → needs_validation（不阻塞完成）", flagged),
			})
		}
	}
	return flagged
}

// findingPayloadState 读取 finding 三态（needs_validation/confirmed/rejected；旧记录可能为空）。
func findingPayloadState(payload []byte) string {
	var p struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(payload, &p)
	return strings.ToLower(strings.TrimSpace(p.State))
}

// findingNeedsEvidence 可判定的 C1：中危及以上 finding 必须有结构化 evidence.poc 文本。
// 低危/info 不强制（例如"能力受限声明"类 finding 本就没有 PoC）。返回 true = 缺证据需标记。
func findingNeedsEvidence(payload []byte) bool {
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		return false
	}
	sev := strings.ToLower(stringOf(p["severity"]))
	switch sev {
	case "info", "low", "信息", "低危":
		return false
	}
	ev, ok := p["evidence"].(map[string]any)
	if !ok {
		return true // evidence 为纯字符串（旧格式/无结构）→ 缺结构化 PoC
	}
	poc, _ := ev["poc"].(string)
	return strings.TrimSpace(poc) == ""
}
