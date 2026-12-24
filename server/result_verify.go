package server

// ResultVerifier —— 任务结算前的确定性验收（DeerFlow 借鉴 P1-1）。
//
// 与 DeerFlow acceptance_checks（文件存在/JSON 合法/CSV 列头…用代码验，不让子代理
// 自述通过）等价：NS-5 的 worker 直接写探索图，所以验收对象是 finding 节点的证据。
// v1 只做可判定的 C1：中危及以上的 finding 必须有结构化 evidence.poc；不达标 →
// 将节点 state 置 needs_validation（不阻塞任务终态——与三态裁决模型一致）。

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
		if n.State == "rejected" || n.State == "needs_validation" {
			continue
		}
		if !findingNeedsEvidence(n.Payload) {
			continue
		}
		if err := t.Store.SetNodeState(n.ID, "needs_validation"); err == nil {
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
