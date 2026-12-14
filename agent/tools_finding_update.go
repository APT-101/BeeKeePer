package agent

// update_finding 工具（325 教训：agent 无法自行去重/更新已有发现）。
//
// 能力：① 标记重复（audit_duplicate_of=<保留条目 id>）② 补充证据/细节
// ③ 修正严重度。不提供删除（删除走人工审核，agent 侧只做标记）。

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) updateFindingTool() actool.CoreTool {
	return writeTool(
		"update_finding",
		"更新已登记的漏洞发现（不提供删除）：action=mark_duplicate 标记本条为重复并指"+
			"向保留条目；action=append_detail 在 evidence 末尾追加证据文本；action=set_severity 修"+
			"正严重度；action=set_note 写入审计备注（audit_note 字段）；action=set_state 设置验证"+
			"状态（needs_validation=静态线索待验证 / confirmed=动态验证确认 / rejected=已证伪）。"+
			"同一 CVE 的多轮扫描应把多余条目标记为重复而非反复登记。",
		obj(map[string]any{
			"finding_id": map[string]any{
				"type":        "integer",
				"description": "要更新的 finding 节点 id（exploration_nodes.id）",
			},
			"action": map[string]any{
				"type": "string",
				"enum": []string{"mark_duplicate", "append_detail", "set_severity", "set_note", "set_state"},
			},
			"state": map[string]any{
				"type": "string",
				"enum": []string{"needs_validation", "confirmed", "rejected"},
				"description": "action=set_state：验证状态（needs_validation=静态线索待动态验证；confirmed=动态验证/真实环境确认；rejected=已证伪）",
			},
			"state_reason": map[string]any{
				"type":        "string",
				"description": "action=set_state 时可选：状态变更依据（如'真实环境 PoC 复现'/'沙箱运行确认'）",
			},
			"duplicate_of": map[string]any{
				"type":        "integer",
				"description": "action=mark_duplicate 时必填：保留条目的 finding id",
			},
			"detail": map[string]any{"type": "string", "description": "action=append_detail：追加的证据文本"},
			"severity": map[string]any{
				"type":        "string",
				"enum":        []string{"critical", "high", "medium", "low", "info"},
				"description": "action=set_severity：新严重度",
			},
			"note": map[string]any{"type": "string", "description": "action=set_note：审计备注"},
		}, "finding_id", "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("update_finding 需要任务上下文"), nil
			}
			var a struct {
				FindingID   int64  `json:"finding_id"`
				Action      string `json:"action"`
				DuplicateOf int64  `json:"duplicate_of"`
				Detail      string `json:"detail"`
				Severity    string `json:"severity"`
				Note        string `json:"note"`
				State       string `json:"state"`
				StateReason string `json:"state_reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id 必填"), nil
			}
			var merge map[string]any
			switch a.Action {
			case "mark_duplicate":
				if a.DuplicateOf <= 0 {
					return actool.Errorf("mark_duplicate 需要 duplicate_of（保留条目 id）"), nil
				}
				if a.DuplicateOf == a.FindingID {
					return actool.Errorf("duplicate_of 不能指向自身"), nil
				}
				merge = map[string]any{"audit_duplicate_of": a.DuplicateOf}
			case "append_detail":
				if a.Detail == "" {
					return actool.Errorf("append_detail 需要 detail 文本"), nil
				}
				// 先读旧 evidence 再拼接（JSONB || 无法追加字符串，需读改写）
				old, err := findingEvidenceByID(t.ts, a.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				merged := old
				if merged != "" {
					merged += "\n\n--- 补充证据 ---\n" + a.Detail
				} else {
					merged = a.Detail
				}
				merge = map[string]any{"evidence": merged}
			case "set_severity":
				if a.Severity == "" {
					return actool.Errorf("set_severity 需要 severity"), nil
				}
				merge = map[string]any{"severity": a.Severity}
			case "set_note":
				if a.Note == "" {
					return actool.Errorf("set_note 需要 note 文本"), nil
				}
				merge = map[string]any{"audit_note": a.Note}
			case "set_state":
				valid := map[string]bool{"needs_validation": true, "confirmed": true, "rejected": true}
				if !valid[a.State] {
					return actool.Errorf("set_state 需要 state（needs_validation/confirmed/rejected）"), nil
				}
				merge = map[string]any{"state": a.State}
				if a.StateReason != "" {
					merge["state_reason"] = a.StateReason
				}
			default:
				return actool.Errorf("未知 action: " + a.Action), nil
			}
			if err := t.ts.UpdateNodePayload(a.FindingID, merge); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := jsonResult(map[string]any{
				"ok":         true,
				"finding_id": a.FindingID,
				"action":     a.Action,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return res, nil
		},
	)
}

// findingEvidenceByID 读取指定 finding 的当前 evidence/detail 字段。
func findingEvidenceByID(ts *db.ExplorationStore, id int64) (string, error) {
	nodes, err := ts.ListByKind("finding", 100000)
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		if n.ID != id {
			continue
		}
		var p struct {
			Evidence string `json:"evidence"`
			Detail   string `json:"detail"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			return "", nil
		}
		if p.Evidence != "" {
			return p.Evidence, nil
		}
		return p.Detail, nil
	}
	return "", fmt.Errorf("finding #%d 不存在于当前探索图", id)
}

