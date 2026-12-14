package agent

// authz_matrix —— 确定性差分测试（Xalgorix security-audit-skill 方法论借鉴）。
//
// 自主扫描器最弱类别的核心原语：IDOR/BOLA（水平越权）、BFLA（垂直越权）、认证绕过。
// 不让模型目测"请求看起来是否越权"，而是把同一条请求以每个配置身份**确定性回放**，
// 比较响应差分：低权身份得到与授权者相同的成功响应、而该资源本应受限——即为越权实锤。
//
// LLM 的职责是编排（选目标请求、提供凭据头、解读差分并登记 finding）；
// 越权判定本身由响应差分确定性得出——不依赖模型主观判断。
//
// 差分实锤不自动落 finding：工具返回差分表与判定，agent 按发现治理流程
// report_finding（差分表作为 evidence 主体）——与三态裁决体系衔接
// （差分实锤可直接 set_state=confirmed，理由="authz_matrix 确定性差分"）。

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const authzHTTPTimeout = 30 * time.Second

// authzIdentity 一个回放身份（凭据头 + 标签）。
type authzIdentity struct {
	label   string
	headers map[string]string
}

// authzOutcome 单身份回放结果。
type authzOutcome struct {
	identity authzIdentity
	status   int
	location string // 3xx 重定向目标
	bodyLen  int
	bodyHash string
	err      error
}

// denied 判定该次响应是否"被拒绝"（401/403 或重定向到登录页）。
func (o authzOutcome) denied() bool {
	if o.status == 401 || o.status == 403 {
		return true
	}
	if o.status >= 300 && o.status < 400 {
		loc := strings.ToLower(o.location)
		if strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "auth") {
			return true
		}
	}
	return false
}

// successful 2xx 成功响应。
func (o authzOutcome) successful() bool { return o.status >= 200 && o.status < 300 }

// sameAs 判定另一身份的响应与基线是否"同等成功"（同 2xx + 长度比 0.85-1.18 或哈希一致）。
func (o authzOutcome) sameAs(base authzOutcome) bool {
	if !base.successful() || !o.successful() {
		return false
	}
	if o.bodyHash == base.bodyHash && o.bodyLen == base.bodyLen {
		return true
	}
	if base.bodyLen == 0 || o.bodyLen == 0 {
		return false
	}
	ratio := float64(o.bodyLen) / float64(base.bodyLen)
	return ratio > 0.85 && ratio < 1.18
}

func (t *ToolSet) authzMatrixTool() actool.CoreTool {
	return writeTool(
		"authz_matrix",
		"确定性越权差分测试（IDOR/BOLA/垂直越权/认证绕过的核心原语）：把同一条请求以每个"+
			"身份（role_a 主身份 / role_b 第二账号 / anonymous 匿名）**确定性回放**并比较响应差分——"+
			"低权身份得到与授权者相同的成功响应即为越权实锤（LLM 不做目测判断，判定由差分确定性得出）。"+
			"用法：对「业务对象资源」（带对象 id 的接口，如 /api/orders/123）回放；"+
			"差分实锤后用 report_finding 登记（vulnclass=bola 或 broken-access-control，差分表作 evidence，"+
			"并 update_finding set_state=confirmed 理由='authz_matrix 确定性差分'）。"+
			"注意：POST/PUT/PATCH 回放会真的执行动作（最多 3 次），状态变更类接口慎用或用 GET 等价端点。",
		obj(map[string]any{
			"url":     map[string]any{"type": "string", "description": "目标资源 URL（理想为 role A 拥有/有权访问的对象/操作，如 /api/orders/123）"},
			"method":  map[string]any{"type": "string", "description": "HTTP 方法（默认 GET）"},
			"body":    map[string]any{"type": "string", "description": "POST/PUT/PATCH 请求体"},
			"headers": map[string]any{"type": "string", "description": "可选 JSON 对象：所有身份共用的额外头（如 {\"Content-Type\":\"application/json\"}）"},
			"role_a_headers": map[string]any{
				"type":        "string",
				"description": "必填 JSON 对象：主身份（role A）凭据头，如 {\"Cookie\":\"session=abc\"} 或 {\"Authorization\":\"Bearer xxx\"}——来自已建立的登录态",
			},
			"role_b_headers": map[string]any{
				"type":        "string",
				"description": "可选 JSON 对象：第二身份（role B，如普通用户 vs 管理员）凭据头——水平/垂直越权对比",
			},
			"anonymous": map[string]any{
				"type":        "boolean",
				"description": "是否测匿名身份（默认 true——无任何凭据头直接请求）",
			},
			"parameter": map[string]any{"type": "string", "description": "可选：被测对象标识参数名（如 id/order_id），用于报告标注"},
			"expect":    map[string]any{"type": "string", "description": "可选：授权响应应包含的内容描述（辅助人工确认）"},
		}, "url", "role_a_headers"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL          string `json:"url"`
				Method       string `json:"method"`
				Body         string `json:"body"`
				Headers      string `json:"headers"`
				RoleAHeaders string `json:"role_a_headers"`
				RoleBHeaders string `json:"role_b_headers"`
				Anonymous    *bool  `json:"anonymous"`
				Parameter    string `json:"parameter"`
				Expect       string `json:"expect"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.URL == "" {
				return actool.Errorf("url 必填"), nil
			}
			parseHeaders := func(raw string) (map[string]string, error) {
				out := map[string]string{}
				if strings.TrimSpace(raw) == "" {
					return out, nil
				}
				if err := json.Unmarshal([]byte(raw), &out); err != nil {
					return nil, fmt.Errorf("headers JSON 解析失败: %v", err)
				}
				return out, nil
			}
			common, err := parseHeaders(a.Headers)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			roleA, err := parseHeaders(a.RoleAHeaders)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(roleA) == 0 {
				return actool.Errorf("role_a_headers 必填（主身份凭据头，如 {\"Cookie\":\"...\"}）"), nil
			}
			roleB, err := parseHeaders(a.RoleBHeaders)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			anon := true
			if a.Anonymous != nil {
				anon = *a.Anonymous
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "GET"
			}

			client := &http.Client{
				Timeout: authzHTTPTimeout,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse // 不跟随重定向——3xx→login 是"已拒绝"信号
				},
				Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // 渗透目标常带自签证书
			}
			replay := func(label string, cred map[string]string) authzOutcome {
				o := authzOutcome{identity: authzIdentity{label: label, headers: cred}}
				req, err := http.NewRequest(method, a.URL, strings.NewReader(a.Body))
				if err != nil {
					o.err = err
					return o
				}
				for k, v := range common {
					req.Header.Set(k, v)
				}
				for k, v := range cred {
					req.Header.Set(k, v)
				}
				if a.Body != "" && req.Header.Get("Content-Type") == "" {
					req.Header.Set("Content-Type", "application/json")
				}
				resp, err := client.Do(req)
				if err != nil {
					o.err = err
					return o
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				o.status = resp.StatusCode
				o.location = resp.Header.Get("Location")
				o.bodyLen = len(body)
				sum := sha256.Sum256(body)
				o.bodyHash = hex.EncodeToString(sum[:8])
				return o
			}

			base := replay("role A（主身份）", roleA)
			if base.err != nil {
				return actool.Errorf("role A 请求失败: " + base.err.Error()), nil
			}
			type diffRow struct {
				Label   string `json:"identity"`
				Status  int    `json:"status"`
				Loc     string `json:"location,omitempty"`
				BodyLen int    `json:"body_len"`
				Verdict string `json:"verdict"`
			}
			rows := []diffRow{{
				Label: base.identity.label, Status: base.status,
				Loc: base.location, BodyLen: base.bodyLen,
				Verdict: "基线（授权身份）",
			}}
			broken := []string{}
			check := func(o authzOutcome) {
				v := "已拒绝（差分正常）"
				switch {
				case o.err != nil:
					v = "请求失败: " + o.err.Error()
				case base.successful() && o.sameAs(base):
					v = "⚠️ 与基线同等成功 → 越权实锤（BOLA/越权）"
					broken = append(broken, o.identity.label)
				case o.denied():
					v = "已拒绝（差分正常）"
				case base.successful() && o.successful():
					v = "同 2xx 但响应不同——疑似部分越权（人工确认响应内容差异）"
				default:
					v = "其他（见状态码）"
				}
				rows = append(rows, diffRow{
					Label: o.identity.label, Status: o.status,
					Loc: o.location, BodyLen: o.bodyLen, Verdict: v,
				})
			}
			if len(roleB) > 0 {
				check(replay("role B（第二身份）", roleB))
			}
			if anon {
				check(replay("anonymous（匿名）", map[string]string{}))
			}

			verdict := "访问控制正常（所有低权身份被拒绝）"
			if len(broken) > 0 {
				verdict = "🚨 越权实锤：" + strings.Join(broken, ", ") +
					" 可访问 role A 的受保护资源——建议 report_finding（vulnclass=bola/broken-access-control，" +
					"state=confirmed，理由='authz_matrix 确定性差分'）"
			}
			res := map[string]any{
				"url":       a.URL,
				"method":    method,
				"parameter": a.Parameter,
				"matrix":    rows,
				"verdict":   verdict,
				"note":      "差分判定由响应确定性得出（状态码+长度比+哈希）；报告前建议人工查看 role A 与越权身份的响应体内容差异（expect=" + a.Expect + "）",
			}
			out, err := jsonResult(res)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out, nil
		},
	)
}
