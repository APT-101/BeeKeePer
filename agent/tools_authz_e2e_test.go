package agent

// authz_matrix 端到端测试：httptest 模拟目标 → 工具真实回放 HTTP → 差分判定输出。
// 验证完整链路：请求发出 → 响应收集 → 差分计算 → 判定文本。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func authzE2ETarget() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/orders/123", func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Role")
		switch role {
		case "":
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error": "unauthorized"}`))
		case "user", "admin":
			// 微小差异（role 标记）模拟真实响应——长度比在 0.85-1.18 内
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"order": {"id": 123, "item": "widget", "total": 99.5, "owner": "` + role + `", "pad": "0000000000000000000000000000000000000000"}}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error": "forbidden"}`))
		}
	})
	mux.HandleFunc("/api/admin/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Role") == "admin" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"settings": {"maintenance": false, "allowSignup": true}}`))
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error": "forbidden"}`))
	})
	return httptest.NewServer(mux)
}

func callAuthz(t *testing.T, tool interface {
	Call(context.Context, json.RawMessage, interface{}) (interface{ Flatten() string }, error)
}, args string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return res.Flatten()
}

// 场景一：BOLA 实锤——role B 与 anonymous 都能拿到 role A 的订单数据。
func TestAuthzMatrixE2EBOLABreak(t *testing.T) {
	srv := authzE2ETarget()
	defer srv.Close()

	ts := &ToolSet{}
	tool := ts.authzMatrixTool()
	args, _ := json.Marshal(map[string]any{
		"url":            srv.URL + "/api/orders/123",
		"method":         "GET",
		"parameter":      "order_id",
		"role_a_headers": `{"X-Role": "admin"}`,
		"role_b_headers": `{"X-Role": "user"}`,
		"anonymous":      true,
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	for _, want := range []string{"越权实锤", "role B", "anonymous", "bola"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "访问控制正常") {
		t.Errorf("BOLA 场景误判为正常:\n%s", out)
	}
}

// 场景二：访问控制正常——role B 与 anonymous 都被 403 拒绝。
func TestAuthzMatrixE2EIntact(t *testing.T) {
	srv := authzE2ETarget()
	defer srv.Close()

	ts := &ToolSet{}
	tool := ts.authzMatrixTool()
	args, _ := json.Marshal(map[string]any{
		"url":            srv.URL + "/api/admin/settings",
		"method":         "GET",
		"role_a_headers": `{"X-Role": "admin"}`,
		"role_b_headers": `{"X-Role": "user"}`,
		"anonymous":      true,
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "访问控制正常") {
		t.Errorf("正常场景误判:\n%s", out)
	}
	if strings.Contains(out, "越权实锤") {
		t.Errorf("正常场景误报越权:\n%s", out)
	}
	// 差分表应有三次回放记录（role A/B/anonymous 各自 403）
	if got := strings.Count(out, "403"); got < 2 {
		t.Errorf("差分表缺低权身份的 403 记录（got %d）:\n%s", got, out)
	}
}

// 场景三：参数校验——缺 role_a_headers 应报错而非静默失败。
func TestAuthzMatrixE2EValidation(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.authzMatrixTool()
	args, _ := json.Marshal(map[string]any{"url": "http://example.com/api"})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "role_a_headers") {
		t.Errorf("缺 role_a_headers 应提示必填:\n%s", res.Flatten())
	}
	_ = fmt.Sprint() // keep fmt import
}
