package agent

// verify_timing 实战自测（TIMING_LIVE_URL 环境变量门控）。
// Kali 服务器 mock 应用 :9999 的 /api/search 盲注端点（q 含 SLEEP_1000 → 1s 延迟）。

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVerifyTimingLiveBlindSQLi(t *testing.T) {
	url := os.Getenv("TIMING_LIVE_URL")
	if url == "" {
		t.Skip("TIMING_LIVE_URL 未设置——跳过实战自测")
	}

	ts := &ToolSet{}
	tool := ts.verifyTimingTool()
	args, _ := json.Marshal(map[string]any{
		"url":               url + "/api/search",
		"method":            "POST",
		"headers":           `{"Content-Type": "application/json"}`,
		"baseline_body":     `{"q": "test_{{TIMING_NONCE}}"}`,
		"probe_body":        `{"q": "test' AND SLEEP_1000--{{TIMING_NONCE}}"}`,
		"expected_delay_ms": 1000,
		"trials":            3,
		"vuln_class":        "blind-sqli",
		"parameter":         "q",
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	t.Logf("实战自测输出:\n%s", out)
	for _, want := range []string{`"timing_confirmed":true`, "盲注 SQLI 实锤", "time_based"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}
}
