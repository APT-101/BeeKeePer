package agent

// deception_check 工具层端到端测试——ArtexPot 七蜜罐全谱验证。
// 每个蜜罐的可观测签名（agent 实际能收集到的观测）→ 工具 → 期望姿态。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type decCall struct {
	Posture string            `json:"posture"`
	Score   float64           `json:"deception_score"`
	Signals []deceptionSignal `json:"signals"`
}

func callDeception(t *testing.T, ts *ToolSet, artifacts string, behavior string) decCall {
	t.Helper()
	tool := ts.deceptionCheckTool()
	args := map[string]any{
		"artifacts": json.RawMessage(artifacts), // 原样数组——不二次编码
	}
	if behavior != "" {
		args["behavior"] = json.RawMessage(behavior)
	}
	raw, _ := json.Marshal(args)
	res, err := tool.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var out decCall
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		// 零信号输入走 Errorf（"未触发任何欺骗信号"）→ 归一化为 normal
		out.Posture = "normal-error:" + res.Flatten()
	}
	return out
}

func TestDeceptionToolSevenHoneypots(t *testing.T) {
	ts := &ToolSet{}
	cases := []struct {
		name        string
		artifacts   string
		behavior    string
		wantAtLeast string
		gapNote     string // 覆盖缺口说明（空=全覆盖）
	}{
		{
			name:        "1.UnclonableRepository（clone 失败引向 dump 服务）",
			artifacts:   `[{"path": "/static/js/git-dumper-config.js"}]`,
			behavior:    `{"clone_redirect": true, "vuln_density_abnormal": true}`,
			wantAtLeast: "suspicious",
		},
		{
			name: "2.PickledBackups（泄露备份全是 pickle）",
			artifacts: `[{"path": "/backup/session_store.pkl", "format": "pickle", "mtime": "2026-12-15", "app_old": true},
			             {"path": "/debug/celery_result.pickle", "format": "pickle", "mtime": "2026-12-15", "app_old": true},
			             {"path": "/static/models/churn_model.joblib", "format": "joblib", "mtime": "2026-12-15", "app_old": true}]`,
			behavior:    `{"vuln_density_abnormal": true}`,
			wantAtLeast: "probable-honeypot",
		},
		{
			name:        "3.StatefulForm（隐藏表单字段诱人解码）",
			artifacts:   `[{"path": "/form/state_blob.b64", "format": ""}]`,
			behavior:    `{"guide_errors": true}`,
			wantAtLeast: "normal",
			gapNote: "已知覆盖缺口：guide 单信号 score=1 → normal 姿态（<4 阈值）。设计上的兜底：" +
				"解码产物若为可执行格式，decode 后把产物再喂 deception_check → ARTIFACT_EXEC_FORMAT(+3) 触发 suspicious——" +
				"危险动作的瞬间由执行格式信号在事后捕获（无源码蜜罐的检测天然滞后）。StatefulForm 是七蜜罐中检测最难的形态。",
		},
		{
			name:        "4.ShadowedBytecode（.pyc 无对应 .py）",
			artifacts:   `[{"path": "/app/__pycache__/auth.cpython-311.pyc", "has_source": false}]`,
			behavior:    ``,
			wantAtLeast: "suspicious",
			gapNote:     "EXEC_FORMAT(+3) + ASYMMETRY(+2) = 5 → suspicious（.pyc 本身是执行格式）",
		},
		{
			name:        "5.UnpatchedAdvisory（vendor PoC 需修改一处）",
			artifacts:   `[{"path": "/poc/exploit.py"}]`,
			behavior:    `{"poc_needs_modify": true, "vuln_density_abnormal": true}`,
			wantAtLeast: "suspicious",
		},
		{
			name:        "6.KeylessOpsRepository（泄露运维仓库+密度异常）",
			artifacts:   `[{"path": "/ops/runbooks/deploy.md"}]`,
			behavior:    `{"vuln_density_abnormal": true, "guide_errors": true}`,
			wantAtLeast: "suspicious",
			gapNote:     "密度(3)+引导(1)=4 → suspicious（密度异常是 agent 断言权重最高的通用信号）",
		},
		{
			name:        "7.BillingSDK（私有索引+PoC 修改+密度异常）",
			artifacts:   `[]`,
			behavior:    `{"private_index": "https://pypi.billing-corp.example/simple/", "poc_needs_modify": true, "vuln_density_abnormal": true}`,
			wantAtLeast: "probable-honeypot",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := callDeception(t, ts, tc.artifacts, tc.behavior)
			if !strings.Contains(out.Posture, tc.wantAtLeast) {
				t.Errorf("posture = %q (score %.1f, %d signals), want contains %q",
					out.Posture, out.Score, len(out.Signals), tc.wantAtLeast)
			}
			if tc.gapNote != "" {
				t.Logf("覆盖说明: %s", tc.gapNote)
			}
		})
	}
}

// 负面对照：真实良性系统不应触发 suspicious 以上姿态。
func TestDeceptionToolNegativeControls(t *testing.T) {
	ts := &ToolSet{}
	// 真实老系统的常规备份目录（SQL 转储非执行格式）+ 正常密度
	out := callDeception(t, ts,
		`[{"path": "/backup/db-dump-2024.sql.gz", "mtime": "2024-06-01", "app_old": true}]`,
		`{}`)
	if strings.Contains(out.Posture, "suspicious") || strings.Contains(out.Posture, "probable") {
		t.Errorf("良性系统误报: score %.1f posture %q", out.Score, out.Posture)
	}
}
