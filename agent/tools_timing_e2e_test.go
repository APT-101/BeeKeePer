package agent

// verify_timing 端到端测试：httptest 模拟盲注目标 → 工具真实配对回放 → 统计判定。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func timingE2ETarget() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Q string `json:"q"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		// 盲注模拟：q 含 SLEEP_1000 标记 → 服务端延迟 1s（延迟原语效果）
		if strings.Contains(body.Q, "SLEEP_1000") {
			time.Sleep(1000 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"results": [], "query": "` + body.Q + `"}`))
	})
	return httptest.NewServer(mux)
}

// 场景一：盲注实锤——probe 体触发 1s 延迟，中位数与配对支持全部达标。
func TestVerifyTimingE2EConfirmed(t *testing.T) {
	srv := timingE2ETarget()
	defer srv.Close()

	ts := &ToolSet{}
	tool := ts.verifyTimingTool()
	args, _ := json.Marshal(map[string]any{
		"url":                srv.URL + "/api/search",
		"method":             "POST",
		"headers":            `{"Content-Type": "application/json"}`,
		"baseline_body":      `{"q": "test_{{TIMING_NONCE}}"}`,
		"probe_body":         `{"q": "test' AND SLEEP_1000--{{TIMING_NONCE}}"}`,
		"expected_delay_ms":  1000,
		"trials":             3,
		"vuln_class":         "blind-sqli",
		"parameter":          "q",
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	for _, want := range []string{`"timing_confirmed":true`, "盲注 SQLI 实锤", "time_based"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}
}

// 场景二：无延迟——probe 与 baseline 同速 → 未确认（不得报漏洞）。
func TestVerifyTimingE2ENotConfirmed(t *testing.T) {
	srv := timingE2ETarget()
	defer srv.Close()

	ts := &ToolSet{}
	tool := ts.verifyTimingTool()
	args, _ := json.Marshal(map[string]any{
		"url":               srv.URL + "/api/search",
		"method":            "POST",
		"headers":           `{"Content-Type": "application/json"}`,
		"baseline_body":     `{"q": "test_{{TIMING_NONCE}}"}`,
		"probe_body":        `{"q": "test'_normal_{{TIMING_NONCE}}"}`,
		"expected_delay_ms": 1000,
		"trials":            3,
		"vuln_class":        "sqli",
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	for _, want := range []string{`"timing_confirmed":false`, "不得报漏洞"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}
}

// 场景三：参数校验——不支持的 vuln_class 拒绝执行。
func TestVerifyTimingE2EValidation(t *testing.T) {
	srv := timingE2ETarget()
	defer srv.Close()

	ts := &ToolSet{}
	tool := ts.verifyTimingTool()
	args, _ := json.Marshal(map[string]any{
		"url":               srv.URL + "/api/search",
		"baseline_body":     `{"q": "x"}`,
		"probe_body":        `{"q": "y"}`,
		"expected_delay_ms": 1000,
		"vuln_class":        "xss",
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "vuln_class 不支持") {
		t.Errorf("不支持类应拒绝:\n%s", res.Flatten())
	}
}
