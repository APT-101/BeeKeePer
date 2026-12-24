package server

// GoalJudge —— 任务完成的外部评估（DeerFlow 借鉴 P0-2）。
//
// 现状：planner 通过 prove_goal 自己把 goal 标 met，全部 met 即由引擎落 done
// （server/engine.go:944-953）；另一条 done 路径是 maybeAutoCompleteTask
// （server/server.go:4007）——意图清空即落 done。两条路都缺少外部核对。
//
// 本文件在两条 done 出口前加一道旁路：拼装证据包（goal/目标/发现/计数/意图/
// 最近活动）→ 独立低配 LLM（thinking disabled）判 satisfied + typed blocker →
// 通过才允许 done；驳回则重开 goal、写一条 hint、唤醒 planner 继续（受续跑
// 次数与无进展熔断约束）；评估器不可用时 fail-open（不阻塞任务完成）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

const (
	settingGoalJudgeEnabled  = "goal_judge_enabled"
	settingGoalJudgeMaxCont  = "goal_judge_max_continue"
	settingGoalJudgeNoProg   = "goal_judge_no_progress_stop"
	goalJudgeMaxEvidenceSize = 14000
)

// goalJudgeVerdict 是评估模型返回的结构化判定（typed blocker）。
type goalJudgeVerdict struct {
	Satisfied bool     `json:"satisfied"`
	Blocker   string   `json:"blocker"`
	Reason    string   `json:"reason"`
	Missing   []string `json:"missing,omitempty"`
}

var goalJudgeBlockers = map[string]bool{
	"none": true, "missing_evidence": true, "needs_user_input": true,
	"run_failed": true, "external_wait": true, "goal_not_met_yet": true,
}

const goalJudgeSystemPrompt = `你是资深安全测试质量审核员。你只依据给定证据判断任务目标是否真正达成；证据不足时判未达成。只输出 JSON，不要解释、不要 markdown 代码块。`

const goalJudgePromptTail = `输出 JSON（仅此对象）：{"satisfied": true|false, "blocker": "none|missing_evidence|needs_user_input|run_failed|external_wait|goal_not_met_yet", "reason": "简短原因", "missing": ["缺口1", "缺口2"]}

判定规则：
- 证据可能是 findings（漏洞）或 facts（事实：探测结果/测得的字段值等）；按目标判断该看哪类——目标要"记录事实"时 facts 就够了，不要求 findings。
- satisfied=true 必须能从 findings/facts（及 goals 状态）看到目标所需的有力证据：关键条目的 summary 应体现"实测到的结果"，而不是计划/猜测。
- 目标含可量化条件（覆盖度、数量、获得某权限等）时，必须用 counts/intents 等客观值核对，未达标禁止 satisfied=true。
- 不能因为"证据里没有反证"或"agent 自称完成"就判达成。
- 只有目标确实依赖用户输入或外部条件不可得时，才用 needs_user_input / external_wait。
- blocker=goal_not_met_yet 表示还可以继续探索来补；missing_evidence 表示目标陈述需要证据但证据不足。`

func (s *Server) goalJudgeIntSetting(key string, def int) int {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return def
	}
	v := strings.TrimSpace(s.m.PG().GetString(key, ""))
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	return def
}

// goalJudgeGate 在任务落 done 前执行外部完成评估。返回 true=允许落 done；
// false=已驳回（重开 goal + 写 hint + 唤醒 planner）。任何自身错误都 fail-open。
func (s *Server) goalJudgeGate(ctx context.Context, t *Task, source string) bool {
	if s == nil || s.m == nil || t == nil || t.Store == nil {
		return true
	}
	pg := s.m.PG()
	if pg == nil {
		return true
	}
	if !pg.GetBool(settingGoalJudgeEnabled, true) {
		return true
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 200)
	if err != nil || len(goals) == 0 {
		return true // 无 goal（goalless 直投 / 测试任务）→ 不适用
	}
	maxContinue := s.goalJudgeIntSetting(settingGoalJudgeMaxCont, 3)

	raw, digest := s.goalJudgeEvidence(t, goals)
	verdict, modelName, verr := s.goalJudgeEvaluate(ctx, raw)
	if verr != nil {
		log.Printf("[goal-judge] task %s 评估调用失败（fail-open 允许完成）: %v", t.ID, verr)
		return true
	}

	var round, rejects int
	_ = pg.QueryRow(`SELECT count(*) FROM task_goal_evals WHERE task_id=$1`, t.ID).Scan(&round)
	_ = pg.QueryRow(`SELECT count(*) FROM task_goal_evals WHERE task_id=$1 AND satisfied=false`, t.ID).Scan(&rejects)
	round++

	missingRaw, _ := json.Marshal(verdict.Missing)
	payloadJSON, _ := json.Marshal(map[string]any{
		"model": modelName, "source": source, "digest": digest, "verdict": verdict,
	})
	_, _ = pg.Exec(`INSERT INTO task_goal_evals
(task_id, round, satisfied, blocker, reason, missing, evidence_digest, source, payload)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		t.ID, round, verdict.Satisfied, verdict.Blocker, verdict.Reason, string(missingRaw), digest, source, string(payloadJSON))

	if verdict.Satisfied {
		s.goalJudgeActivity(t, fmt.Sprintf("完成判定通过（%s，第 %d 次）：%s", modelName, round, truncateStr(verdict.Reason, 120)))
		return true
	}

	// 无进展熔断：本次证据摘要与上一次驳回完全相同 → 探索没有再产生新东西，接受完成。
	var prevDigest string
	_ = pg.QueryRow(`SELECT COALESCE(evidence_digest,'') FROM task_goal_evals
WHERE task_id=$1 ORDER BY id DESC OFFSET 1 LIMIT 1`, t.ID).Scan(&prevDigest)
	noProgress := prevDigest != "" && prevDigest == digest
	if rejects >= maxContinue || noProgress {
		why := fmt.Sprintf("已连续驳回 %d 次", rejects)
		if noProgress {
			why = "证据无变化（无进展熔断）"
		}
		log.Printf("[goal-judge] task %s 完成判定驳回但 %s → 兜底允许完成", t.ID, why)
		s.goalJudgeActivity(t, "完成判定被驳回，但"+why+"——按兜底允许结束；评估意见："+truncateStr(verdict.Reason, 120))
		return true
	}

	// 重开 goal（met → open），让 planner 下一轮看到未达成目标并继续补证据。
	reopened := 0
	for _, g := range goals {
		if g.State == "met" {
			if err := t.Store.SetNodeState(g.ID, "open"); err == nil {
				reopened++
			}
		}
	}
	// 写一条 hint（planner 下一轮读图可见）。
	hintText := "【外部完成评估·驳回】任务目标尚未被证据充分证明：" + truncateStr(verdict.Reason, 400)
	if len(verdict.Missing) > 0 {
		hintText += "\n证据缺口：" + strings.Join(verdict.Missing, "；")
	}
	hintText += "\n请补做证据（实测响应/复现步骤/更明确的 finding），或改用更直接的方法把目标打成可验证结论。"
	_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": hintText}, 0, "active", "goal_judge", nil)

	s.goalJudgeActivity(t, fmt.Sprintf("完成判定被驳回（%s，第 %d 次）：%s", modelName, round, truncateStr(verdict.Reason, 120)))
	log.Printf("[goal-judge] task %s 完成判定驳回（blocker=%s，重开 goal %d 个）：%s", t.ID, verdict.Blocker, reopened, truncateStr(verdict.Reason, 160))
	return false
}

// goalJudgeActivity 记录一条 goal_judge 活动（best-effort）。
func (s *Server) goalJudgeActivity(t *Task, summary string) {
	if s.engine == nil || t == nil {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "goal_judge", Kind: "decision", Summary: summary})
}

// goalJudgeEvidence 拼装有界证据包并返回其 SHA-256 摘要。
func (s *Server) goalJudgeEvidence(t *Task, goals []*db.Node) ([]byte, string) {
	type goalItem struct {
		ID    int64  `json:"id"`
		Text  string `json:"text"`
		State string `json:"state"`
	}
	gs := make([]goalItem, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gs = append(gs, goalItem{ID: g.ID, Text: stringOf(p["text"]), State: g.State})
	}

	sevRank := map[string]int{"critical": 6, "严重": 6, "high": 5, "高危": 5, "medium": 4, "中危": 4, "low": 3, "低危": 3, "info": 2, "信息": 2}
	type findItem struct {
		ID        int64  `json:"id"`
		Name      string `json:"name,omitempty"`
		Severity  string `json:"severity,omitempty"`
		VulnClass string `json:"vulnclass,omitempty"`
		State     string `json:"state,omitempty"`
		Summary   string `json:"summary,omitempty"`
	}
	fNodes, _ := t.Store.ListByKind(db.KindFinding, 2000)
	fs := make([]findItem, 0, len(fNodes))
	counts := map[string]int{"total": len(fNodes)}
	for _, n := range fNodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		sev := stringOf(p["severity"])
		fs = append(fs, findItem{
			ID: n.ID, Name: truncateStr(stringOf(p["name"]), 160), Severity: sev,
			VulnClass: stringOf(p["vulnclass"]), State: n.State,
			Summary: truncateStr(stringOf(p["summary"]), 260),
		})
		if n.State != "" {
			counts[n.State]++
		}
	}
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[strings.ToLower(fs[i].Severity)], sevRank[strings.ToLower(fs[j].Severity)]
		if ri != rj {
			return ri > rj
		}
		return fs[i].ID > fs[j].ID
	})
	if len(fs) > 30 {
		fs = fs[:30]
	}

	// facts：证明 goal 的证据不一定是 finding（prove_goal 接受 fact 或 finding）。
	// 缺了 facts 会让"只取证不产漏洞"的目标被误判 missing_evidence。
	type factItem struct {
		ID      int64  `json:"id"`
		State   string `json:"state,omitempty"`
		Summary string `json:"summary,omitempty"`
	}
	factNodes, _ := t.Store.ListByKind(db.KindFact, 2000)
	facts := make([]factItem, 0, len(factNodes))
	for _, n := range factNodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		facts = append(facts, factItem{ID: n.ID, State: n.State,
			Summary: truncateStr(stringOf(p["summary"]), 220)})
	}
	if len(facts) > 30 {
		facts = facts[len(facts)-30:] // 最近的 facts
	}
	counts["facts"] = len(factNodes)

	intentNodes, _ := t.Store.ListByKind(db.KindIntent, 5000)
	intents := map[string]int{}
	for _, n := range intentNodes {
		intents[n.State]++
	}

	// 最近活动摘要（最近 15 条）。
	var recent []string
	if pg := s.m.PG(); pg != nil {
		if rows, err := pg.Query(`SELECT COALESCE(worker,'') || ':' || COALESCE(kind,'') || ' ' || left(COALESCE(summary,''),150)
FROM activity WHERE exploration_id=$1 ORDER BY id DESC LIMIT 15`, t.Store.ID()); err == nil {
			for rows.Next() {
				var sline string
				if rows.Scan(&sline) == nil {
					recent = append(recent, sline)
				}
			}
			rows.Close()
		}
	}

	ev := map[string]any{
		"task": map[string]any{
			"name": truncateStr(t.Name, 200),
			"goal": truncateStr(t.Goal, 1500),
		},
		"goals":           gs,
		"findings":        fs,
		"facts":           facts,
		"counts":          counts,
		"intents":         intents,
		"recent_activity": recent,
	}
	raw, _ := json.Marshal(ev)
	if len(raw) > goalJudgeMaxEvidenceSize {
		ev["recent_activity"] = []string{}
		raw, _ = json.Marshal(ev)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func stringOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

type goalJudgeCand struct {
	prov llm.Provider
	name string
}

// goalJudgeProviders 候选 LLM（活跃 profile 优先，与 generateLLMSections 同款回退链）。
func (s *Server) goalJudgeProviders() []goalJudgeCand {
	var out []goalJudgeCand
	if p, ok := s.redteamProvider(); ok && p != nil {
		out = append(out, goalJudgeCand{p, "active"})
	}
	if s.m != nil && s.m.PG() != nil {
		if profiles, err := s.m.PG().ListProfiles(); err == nil {
			for _, pf := range profiles {
				if p, _, ok := s.providerForProfile(pf.ID); ok && p != nil {
					dup := false
					for _, c := range out {
						if c.prov == p {
							dup = true
							break
						}
					}
					if !dup {
						out = append(out, goalJudgeCand{p, pf.Name})
					}
				}
			}
		}
	}
	return out
}

// goalJudgeEvaluate 调独立低配模型做完成判定（thinking disabled，严格 JSON）。
func (s *Server) goalJudgeEvaluate(ctx context.Context, evidence []byte) (*goalJudgeVerdict, string, error) {
	cands := s.goalJudgeProviders()
	if len(cands) == 0 {
		return nil, "", fmt.Errorf("无可用 LLM profile")
	}
	prompt := "任务目标与证据（JSON）：\n" + string(evidence) + "\n\n" + goalJudgePromptTail
	var lastErr error
	for _, c := range cands {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		msg, _, _, err := c.prov.Complete(cctx, llm.CompletionRequest{
			System:   []string{goalJudgeSystemPrompt},
			Thinking: "disabled",
			Messages: []llm.Message{llm.UserText(prompt)},
		})
		cancel()
		if err != nil {
			lastErr = err
			log.Printf("[goal-judge] %s 失败（试下一候选）: %v", c.name, err)
			continue
		}
		v, perr := parseGoalJudgeVerdict(msg.Text())
		if perr != nil {
			lastErr = perr
			log.Printf("[goal-judge] %s 返回非 JSON（试下一候选）: %v", c.name, perr)
			continue
		}
		return v, c.name, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("全部候选失败")
	}
	return nil, "", lastErr
}

// parseGoalJudgeVerdict 容错解析（去 code fence / 取首个 JSON 对象）。
func parseGoalJudgeVerdict(text string) (*goalJudgeVerdict, error) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	if i := strings.Index(text, "{"); i >= 0 {
		if j := strings.LastIndex(text, "}"); j > i {
			text = text[i : j+1]
		}
	}
	var v goalJudgeVerdict
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return nil, fmt.Errorf("判定 JSON 解析失败: %w", err)
	}
	v.Blocker = strings.ToLower(strings.TrimSpace(v.Blocker))
	if v.Satisfied {
		v.Blocker = "none"
	} else if !goalJudgeBlockers[v.Blocker] || v.Blocker == "none" {
		v.Blocker = "goal_not_met_yet"
	}
	if v.Reason == "" {
		v.Reason = "（无原因）"
	}
	return &v, nil
}
