package agent

// authz_matrix 实战自测（构建标签 authzlive 门控——常规 go test 不跑）。
// AUTHZ_LIVE_URL 环境变量指定真实网络目标（如 http://192.168.8.192:9999）。
// 走真实网络往返（非 httptest 进程内）——最接近实战的工具执行路径。

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestAuthzMatrixLiveBOLA(t *testing.T) {
	url := os.Getenv("AUTHZ_LIVE_URL")
	if url == "" {
		t.Skip("AUTHZ_LIVE_URL 未设置——跳过实战自测")
	}

	ts := &ToolSet{}
	tool := ts.authzMatrixTool()

	// 场景 1：BOLA——user 身份应能越权读 admin 订单
	args, _ := json.Marshal(map[string]any{
		"url":            url + "/api/orders/123",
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
	t.Logf("BOLA 场景输出:\n%s", out)
	for _, want := range []string{"越权实锤", "role B", "anonymous"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}

	// 场景 2：访问控制正常——settings 端点低权全拒
	args2, _ := json.Marshal(map[string]any{
		"url":            url + "/api/admin/settings",
		"method":         "GET",
		"role_a_headers": `{"X-Role": "admin"}`,
		"role_b_headers": `{"X-Role": "user"}`,
		"anonymous":      true,
	})
	res2, err := tool.Call(context.Background(), json.RawMessage(args2), nil)
	if err != nil {
		t.Fatalf("tool call 2: %v", err)
	}
	out2 := res2.Flatten()
	t.Logf("正常场景输出:\n%s", out2)
	if !strings.Contains(out2, "访问控制正常") {
		t.Errorf("正常场景误判:\n%s", out2)
	}
	if strings.Contains(out2, "越权实锤") {
		t.Errorf("正常场景误报:\n%s", out2)
	}
}
