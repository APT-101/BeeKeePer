package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/policy"
	"github.com/Autumn-27/artex/roe"
)

// m1PolicyLevel resolves the current run's operation-policy tier from the
// hook context. Chat / non-task runs, unknown tasks, DB read failures, and
// the full tier all yield ok=false — the M1 gate is then disabled and the
// pre-M1 path runs unchanged (fail-open by design; hard enforcement belongs
// to the sandbox/egress layer, not the in-hook gate).
func (m *Manager) m1PolicyLevel(ctx context.Context) (policy.Level, bool) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || m.pg == nil {
		return "", false
	}
	lvl, err := m.pg.GetTaskPolicy(ri.TaskID)
	if err != nil || !policy.IsValid(lvl) || lvl == string(policy.Full) {
		return "", false
	}
	return policy.Level(lvl), true
}

// m1EgressCheck is the guard's egress gate (docs §3.3) bound to this manager:
// extracts network targets from the tool call, matches them against the task's
// compiled egress policy (task_egress) and — on an out-of-scope hit — persists
// an egress_violations row, then reports deny/observe for the guard to enforce.
// Non-network calls, missing/uncompiled policy and DB errors fail open here
// (hard containment belongs to the container layer; this boundary is the
// host-mode defense-in-depth).
func (m *Manager) m1EgressCheck(ctx context.Context, tool string, input json.RawMessage) (bool, bool, string) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || m.pg == nil {
		return false, false, ""
	}
	targets := roe.ExtractTargets(tool, input)
	if len(targets) == 0 {
		return false, false, ""
	}
	// 蜜罐阻断检查（deception gate）：命令目标命中 deception_risk=true findings
	// 的主机特征 → deny（行为级强制——agent 无法继续在蜜罐上浪费精力，
	// 评估资源自然转向真实目标；对照实验 331/332 实证的缺口修复）。
	if blocked, reason := m.deceptionBlockCheck(ri.TaskID, targets); blocked {
		return true, false, reason
	}
	// scope 登记即时生效：add_task_scope 只写 task_scope 行，重编译挂在沙箱
	// 执行层（Bash/code 前 refresh），而 guard 拦截发生在更早的工具入口——
	// 登记后的第一次网络调用仍会被旧白名单拦住，且永远走不到 refresh
	// （实测任务 kali-web-verify 登记后三次重试全部死于此）。guard 读前
	// 先重编译：变化感知使未变时零开销（不写库、不拆容器）。
	if rerr := m.refreshTaskEgress(ctx, ri.TaskID); rerr != nil {
		log.Printf("[egress] guard 前置重编译失败 task %d: %v", ri.TaskID, rerr)
	}
	e, err := m.pg.GetTaskEgress(ri.TaskID)
	if err != nil || e == nil {
		return false, false, "" // 未编译/读取失败 → 放行（观察期）
	}
	// 匹配层恒严格（DenyDefault=true）：Allow 只回答"是否命中白名单"；
	// 是否阻断由本调用方按任务档位 deny_default 决定（观察模式放行但仍记录）。
	compiled := &roe.Compiled{
		DenyDefault: true,
		Rules:       []roe.EgressRule{{Domains: e.AllowDomains, IPs: e.AllowIPs, CIDRs: e.AllowCIDRs, Ports: intsToUint16(e.AllowPorts)}},
	}
	for _, tgt := range targets {
		allowed, reason := roe.Allow(tgt, compiled)
		if allowed {
			continue
		}
		_, lerr := m.pg.LogEgressViolation(&db.EgressViolation{
			TaskID: ri.TaskID, IntentID: ri.IntentID,
			Tool: tool, Target: tgt, Reason: reason, Blocked: e.DenyDefault,
		})
		if lerr != nil {
			// 落库失败不改变判定（guard 侧事件照发）
			return e.DenyDefault, !e.DenyDefault, reason
		}
		return e.DenyDefault, !e.DenyDefault, reason
	}
	return false, false, ""
}

// refreshTaskEgress (re)compiles a task's egress policy from its current scope
// + company assets and persists it into task_egress (docs §3.3). Called on
// task start and after scope changes; safe to call repeatedly (version bumps).
func (m *Manager) refreshTaskEgress(ctx context.Context, taskID int64) error {
	if m.pg == nil {
		return nil
	}
	store := m.pg.Assets()
	if store == nil {
		return nil
	}
	scope, err := store.ListTaskScope(taskID)
	if err != nil {
		return err
	}
	var assets []db.Asset
	companyIDs := map[int64]bool{}
	for _, s := range scope {
		if s.Kind == "company" && s.CompanyID != nil {
			companyIDs[*s.CompanyID] = true
		}
	}
	for cid := range companyIDs {
		rows, qerr := store.QueryByCompany(cid, "", 0, 0)
		if qerr != nil {
			continue // 公司资产缺失不阻断编译
		}
		for _, a := range rows {
			if a != nil {
				assets = append(assets, *a)
			}
		}
	}
	compiled, _ := roe.Compile(scope, assets)
	rule := roe.EgressRule{}
	if len(compiled.Rules) > 0 {
		rule = compiled.Rules[0]
	}
	// 变化感知：与 task_egress 现有编译结果相同 → 无事可做（不写库、不拆容器）。
	// 幂等高频调用（Bash 前每次 refresh）因此零开销；scope 变化才重编译 + 拆除
	// 已缓存容器（63d9014 的 L4 重建语义），保证"模型 add_task_scope 后下一条
	// Bash 即用新白名单重建"。
	if e, eerr := m.pg.GetTaskEgress(taskID); eerr == nil && e != nil && egressSame(e, rule) {
		return nil
	}
	if err := m.pg.UpsertTaskEgress(&db.TaskEgress{
		TaskID: taskID, CompiledFrom: "scope", DenyDefault: true, Version: compiled.Version,
		AllowDomains: rule.Domains, AllowIPs: rule.IPs, AllowCIDRs: rule.CIDRs, AllowPorts: uint16ToInts(rule.Ports),
	}); err != nil {
		return err
	}
	// L4 一致性：策略已变更 → 拆除已缓存的沙箱容器，下次 Bash 调用用新规则重建
	// （幂等；未建容器的任务无操作）。
	m.CloseTaskSandbox(context.Background(), strconv.FormatInt(taskID, 10))
	return nil
}

// egressSame reports whether the persisted task_egress row equals what a fresh
// compile of the given rule would write (DenyDefault fixed true; four allow
// lists compared in order — roe.Compile emits deterministic order for the same
// scope, so a recompile of an unchanged scope lands identical).
func egressSame(e *db.TaskEgress, rule roe.EgressRule) bool {
	if e == nil || !e.DenyDefault {
		return false
	}
	return slices.Equal(e.AllowDomains, rule.Domains) &&
		slices.Equal(e.AllowIPs, rule.IPs) &&
		slices.Equal(e.AllowCIDRs, rule.CIDRs) &&
		slices.Equal(e.AllowPorts, uint16ToInts(rule.Ports))
}

// intsToUint16 converts a port slice for roe matching.
func intsToUint16(in []int) []uint16 {
	out := make([]uint16, len(in))
	for i, p := range in {
		out[i] = uint16(p)
	}
	return out
}

// uint16ToInts converts a port slice back for persistence.
func uint16ToInts(in []uint16) []int {
	out := make([]int, len(in))
	for i, p := range in {
		out[i] = int(p)
	}
	return out
}

// getTaskPolicy reports a task's operation-policy tier (M1).
func (s *Server) getTaskPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	level, err := s.m.pg.GetTaskPolicy(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"op_policy": level})
}

// setTaskPolicy updates a task's operation-policy tier. The change is written
// to the M0 config audit log (before/after). Egress re-compilation for the new
// tier happens on the next task start / scope change (roe.Compile).
func (s *Server) setTaskPolicy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		OpPolicy string `json:"op_policy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	before, _ := s.m.pg.GetTaskPolicy(id)
	changed, err := s.m.pg.SetTaskPolicy(id, req.OpPolicy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !changed {
		writeErr(w, 404, "task not found")
		return
	}
	s.auditConfig("task.policy_update", "task", t.ID,
		map[string]any{"op_policy": before}, map[string]any{"op_policy": req.OpPolicy})
	writeJSON(w, 200, map[string]any{"op_policy": req.OpPolicy})
}

// deceptionBlockCheck 蜜罐阻断检查：命令目标命中 deception_risk=true findings
// 的主机特征 → 阻断（行为级强制——agent 无法继续在蜜罐上浪费精力）。
// 匹配方式：目标字符串出现在任一 flagged finding 的 name/evidence 文本中 → 命中。
func (m *Manager) deceptionBlockCheck(taskID int64, targets []string) (bool, string) {
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil || t.Store == nil {
		return false, ""
	}
	nodes, nerr := t.Store.ListByKind(db.KindFinding, 100000)
	if nerr != nil {
		return false, ""
	}
	var flaggedText strings.Builder
	for _, n := range nodes {
		var p struct {
			DeceptionRisk bool   `json:"deception_risk"`
			Name          string `json:"name"`
			Evidence      string `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if !p.DeceptionRisk {
			continue
		}
		flaggedText.WriteString(p.Name)
		flaggedText.WriteString(" ")
		flaggedText.WriteString(p.Evidence)
		flaggedText.WriteString("\n")
	}
	text := flaggedText.String()
	if text == "" {
		return false, ""
	}
	for _, tgt := range targets {
		if tgt != "" && strings.Contains(text, tgt) {
			return true, "denied: 蜜罐感知判定阻断该目标（deception_risk findings 命中）——" +
				"评估资源已转向其他目标；如确认误判请在任务详情解除 deception 标记"
		}
	}
	return false, ""
}
