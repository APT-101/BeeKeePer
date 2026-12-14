package agent

// authz_matrix 差分判定逻辑的单元测试——确定性越权判定的核心规则。

import "testing"

func mkOutcome(status int, bodyLen int, hash string) authzOutcome {
	return authzOutcome{status: status, bodyLen: bodyLen, bodyHash: hash}
}

func TestAuthzSameAs(t *testing.T) {
	base := mkOutcome(200, 1000, "aaa")
	cases := []struct {
		name string
		o    authzOutcome
		want bool
	}{
		{"同哈希同长度→同等成功", mkOutcome(200, 1000, "aaa"), true},
		{"长度比 0.95（内容微差）→同等成功", mkOutcome(200, 950, "bbb"), true},
		{"长度比 1.10（内容微差）→同等成功", mkOutcome(200, 1100, "bbb"), true},
		{"403 拒绝→非同等", mkOutcome(403, 120, "ccc"), false},
		{"401 拒绝→非同等", mkOutcome(401, 100, "ccc"), false},
		{"302 重定向→非同等", mkOutcome(302, 0, ""), false},
		{"500 服务端错误→非同等", mkOutcome(500, 800, "ccc"), false},
		{"长度比 0.5（内容完全不同）→非同等", mkOutcome(200, 500, "bbb"), false},
		{"长度比 2.0（内容翻倍）→非同等", mkOutcome(200, 2000, "bbb"), false},
		{"空 body 基线→非同等", mkOutcome(200, 0, "aaa"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.o.sameAs(base); got != c.want {
				t.Errorf("sameAs(%d,%d) = %v, want %v", c.o.status, c.o.bodyLen, got, c.want)
			}
		})
	}
}

func TestAuthzDenied(t *testing.T) {
	cases := []struct {
		name string
		o    authzOutcome
		want bool
	}{
		{"401→拒绝", mkOutcome(401, 100, "x"), true},
		{"403→拒绝", mkOutcome(403, 100, "x"), true},
		{"302→/login→拒绝", authzOutcome{status: 302, location: "/login", bodyLen: 0}, true},
		{"302→/dashboard→非拒绝", authzOutcome{status: 302, location: "/dashboard"}, false},
		{"200 成功→非拒绝", mkOutcome(200, 1000, "x"), false},
		{"404→非拒绝（存在性差异另判）", mkOutcome(404, 100, "x"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.o.denied(); got != c.want {
				t.Errorf("denied(%d,%s) = %v, want %v", c.o.status, c.o.location, got, c.want)
			}
		})
	}
}

func TestAuthzSuccessful(t *testing.T) {
	if !mkOutcome(200, 0, "").successful() {
		t.Error("200 should be successful")
	}
	if mkOutcome(302, 0, "").successful() {
		t.Error("302 should not be successful")
	}
	if mkOutcome(500, 0, "").successful() {
		t.Error("500 should not be successful")
	}
}
