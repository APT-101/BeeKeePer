package agent

// authz_matrix 实战自测 v2（完整真实流程）：
// 登录拿双身份 token → authz_matrix 确定性回放 → 差分判定。
// TIMING/AUTHZ_LIVE_URL 环境变量门控。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// authzLogin 模拟真实登录（POST /api/login → token）。
func authzLogin(t *testing.T, base, user string) string {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/api/login", strings.NewReader(
		fmt.Sprintf(`{"username": %q, "password": "pass123"}`, user)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&out)
	if out.Token == "" {
		t.Fatalf("login %s 未获得 token（HTTP %d）", user, resp.StatusCode)
	}
	return out.Token
}

// 场景：admin 拥有订单 101；user 身份用 authz_matrix 回放读同一订单 → BOLA 实锤。
func TestAuthzMatrixLiveBOLAv2(t *testing.T) {
	base := os.Getenv("AUTHZ_LIVE_URL")
	if base == "" {
		t.Skip("AUTHZ_LIVE_URL 未设置——跳过实战自测")
	}

	adminTok := authzLogin(t, base, "admin")
	userTok := authzLogin(t, base, "user")

	ts := &ToolSet{}
	tool := ts.authzMatrixTool()
	args, _ := json.Marshal(map[string]any{
		"url":            base + "/api/orders/101",
		"method":         "GET",
		"parameter":      "order_id",
		"role_a_headers": fmt.Sprintf(`{"Authorization": "Bearer %s"}`, adminTok),
		"role_b_headers": fmt.Sprintf(`{"Authorization": "Bearer %s"}`, userTok),
		"anonymous":      true,
		"expect":         "订单数据（owner=admin）",
	})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	out := res.Flatten()
	t.Logf("v2 实战自测输出:\n%s", out)
	for _, want := range []string{"越权实锤", "role B", "anonymous", "bola"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺 %q:\n%s", want, out)
		}
	}
}
