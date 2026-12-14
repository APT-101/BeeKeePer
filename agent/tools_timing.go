package agent

// verify_timing —— 盲注/RCE 的统计差分确认器（Xalgorix security-audit-skill 借鉴）。
//
// 职责分离原则：侦察/研究层（agent）识别安全的服务端延迟原语（如 sleep(5) 注入串），
// 本工具只做**统计上有意义的回放与对照**——不制造 exploit 字符串。
//
// 判定规则（配对测量中位数统计，对网络抖动鲁棒）：
//   - medianThreshold = max(750ms, expected×6/10)——中位数分离阈值
//   - pairThreshold   = max(500ms, expected×4/10)——单对阈值
//   - SupportingPairs >= trials-1（最多允许一对未复现延迟）
//   三条全过 → confirmed（盲注原语实锤）；任一不过 → NOT confirmed（不得报漏洞）。
//
// 与三态裁决衔接：confirmed → report_finding（vulnclass 归一化，verification_method=
// time_based，配对测量全量作 evidence）→ set_state=confirmed。

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const timingNoncePlaceholder = "{{TIMING_NONCE}}"

// timingStats 配对测量的统计结果。
type timingStats struct {
	BaselineMedian time.Duration
	ProbeMedian    time.Duration
	MedianDelta    time.Duration
	PairDeltas     []time.Duration
	SupportingPairs int
	Reason          string
}

// medianDuration 取中位数（复制排序，不改原切片）。
func medianDuration(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	sorted := make([]time.Duration, len(ds))
	copy(sorted, ds)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

// normalizeTimingClass 漏洞类归一化（未知类返回 "" —— 拒绝执行）。
func normalizeTimingClass(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "rce", "blind-rce", "remote-code-execution", "cmdi", "command-injection", "command_injection",
		"code-injection", "code_injection", "expression-injection", "jndi-injection", "deserialization", "deser":
		return "rce"
	case "sqli", "sql-injection", "sql_injection", "blind-sqli":
		return "sqli"
	case "nosqli", "nosql-injection", "nosql_injection":
		return "nosqli"
	case "ssti", "server-side-template-injection", "server_side_template_injection":
		return "ssti"
	}
	return ""
}

// timingDifferentialVerdict 统计判定核心（Xalgorix 同款规则）。
func timingDifferentialVerdict(baseline, probe []time.Duration, expected time.Duration) (bool, timingStats) {
	var stats timingStats
	if len(baseline) < 3 || len(baseline) != len(probe) || expected < time.Second {
		stats.Reason = "至少三对配对样本且预期延迟不低于 1 秒。"
		return false, stats
	}
	stats.BaselineMedian = medianDuration(baseline)
	stats.ProbeMedian = medianDuration(probe)
	stats.MedianDelta = stats.ProbeMedian - stats.BaselineMedian
	medianThreshold := maxDuration(750*time.Millisecond, expected*6/10)
	pairThreshold := maxDuration(500*time.Millisecond, expected*4/10)
	stats.PairDeltas = make([]time.Duration, len(baseline))
	for i := range baseline {
		stats.PairDeltas[i] = probe[i] - baseline[i]
		if stats.PairDeltas[i] >= pairThreshold {
			stats.SupportingPairs++
		}
	}
	if stats.MedianDelta < medianThreshold {
		stats.Reason = fmt.Sprintf("中位数分离 %d ms 低于要求阈值 %d ms。",
			stats.MedianDelta.Milliseconds(), medianThreshold.Milliseconds())
		return false, stats
	}
	if stats.SupportingPairs < len(baseline)-1 {
		stats.Reason = fmt.Sprintf("仅 %d/%d 对复现了延迟；至少需要 %d 对。",
			stats.SupportingPairs, len(baseline), len(baseline)-1)
		return false, stats
	}
	stats.Reason = "重复差分同时满足中位数分离与配对支持阈值。"
	return true, stats
}

func timingNonce() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err == nil {
		return "bk_" + hex.EncodeToString(raw)
	}
	sum := sha256.Sum256([]byte(time.Now().String()))
	return "bk_" + hex.EncodeToString(sum[:8])
}

func (t *ToolSet) verifyTimingTool() actool.CoreTool {
	return writeTool(
		"verify_timing",
		"盲注/RCE 的确定性确认器（重复服务端时序差分）：对已识别的延迟原语做配对测量——"+
			"baseline（良性对照体）与 probe（含延迟原语体）交替发送 3-5 对，中位数分离 + 配对支持"+
			"双阈值统计判定。职责分离：agent 负责找到安全的延迟原语（如 sleep(5)），本工具只做统计回放——"+
			"不制造 exploit 字符串。confirmed 后 report_finding（vulnclass 归一化，"+
			"verification_method=time_based）+ set_state=confirmed。未 confirmed 不得报漏洞。"+
			"注意：每对测量真实发送 2 个请求（共 2×trials 个）——慢端点耗时约 2×trials×响应时间。",
		obj(map[string]any{
			"url":      map[string]any{"type": "string", "description": "目标 URL（注入点所在端点）"},
			"method":   map[string]any{"type": "string", "description": "HTTP 方法（默认 POST）"},
			"headers":  map[string]any{"type": "string", "description": "可选 JSON：公共头（如 {\"Content-Type\":\"application/json\"}）"},
			"auth_headers": map[string]any{"type": "string", "description": "可选 JSON：登录态凭据头（如 {\"Cookie\":\"session=...\"}）"},
			"baseline_body": map[string]any{
				"type":        "string",
				"description": "必填：良性/对照请求体（可含 {{TIMING_NONCE}} 占位——每对测量替换为同一随机值）",
			},
			"probe_body": map[string]any{
				"type":        "string",
				"description": "必填：含**安全延迟原语**的请求体（如 sleep(5)），可含 {{TIMING_NONCE}}",
			},
			"expected_delay_ms": map[string]any{
				"type":        "integer",
				"description": "必填：延迟原语的预期毫秒数（1000-15000）",
			},
			"trials": map[string]any{"type": "integer", "description": "配对测量次数（默认 3，允许 3-5）"},
			"vuln_class": map[string]any{
				"type":        "string",
				"description": "必填：确认的类（rce/cmdi/code-injection/jndi-injection/deserialization→归一化为 rce；sqli；nosqli；ssti）",
			},
			"parameter": map[string]any{"type": "string", "description": "可选：漏洞字段名（报告标注）"},
		}, "url", "baseline_body", "probe_body", "expected_delay_ms", "vuln_class"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL             string `json:"url"`
				Method          string `json:"method"`
				Headers         string `json:"headers"`
				AuthHeaders     string `json:"auth_headers"`
				BaselineBody    string `json:"baseline_body"`
				ProbeBody       string `json:"probe_body"`
				ExpectedDelayMS int64  `json:"expected_delay_ms"`
				Trials          int    `json:"trials"`
				VulnClass       string `json:"vuln_class"`
				Parameter       string `json:"parameter"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.URL == "" {
				return actool.Errorf("url 必填"), nil
			}
			class := normalizeTimingClass(a.VulnClass)
			if class == "" {
				return actool.Errorf("vuln_class 不支持（允许：rce/cmdi/code-injection/jndi-injection/deserialization→rce；sqli；nosqli；ssti）"), nil
			}
			expected := time.Duration(a.ExpectedDelayMS) * time.Millisecond
			if expected < time.Second || expected > 15*time.Second {
				return actool.Errorf("expected_delay_ms 必须在 1000-15000 之间"), nil
			}
			trials := a.Trials
			if trials == 0 {
				trials = 3
			}
			if trials < 3 || trials > 5 {
				return actool.Errorf("trials 允许 3-5"), nil
			}
			if strings.TrimSpace(a.BaselineBody) == "" || strings.TrimSpace(a.ProbeBody) == "" {
				return actool.Errorf("baseline_body 与 probe_body 必填（良性对照体 / 含延迟原语体）"), nil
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
			auth, err := parseHeaders(a.AuthHeaders)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "POST"
			}

			client := &http.Client{
				Timeout: 60 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // 渗透目标常带自签证书
			}
			send := func(body string, nonce string) (time.Duration, int, error) {
				real := strings.ReplaceAll(body, timingNoncePlaceholder, nonce)
				req, err := http.NewRequest(method, a.URL, strings.NewReader(real))
				if err != nil {
					return 0, 0, err
				}
				for k, v := range common {
					req.Header.Set(k, v)
				}
				for k, v := range auth {
					req.Header.Set(k, v)
				}
				if real != "" && req.Header.Get("Content-Type") == "" {
					req.Header.Set("Content-Type", "application/json")
				}
				start := time.Now()
				resp, err := client.Do(req)
				elapsed := time.Since(start)
				if err != nil {
					return 0, 0, err
				}
				defer resp.Body.Close()
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
				return elapsed, resp.StatusCode, nil
			}

			var baselineD, probeD []time.Duration
			statusSeen := map[int]bool{}
			for i := 0; i < trials; i++ {
				nonce := timingNonce()
				bElapsed, bStatus, err := send(a.BaselineBody, nonce)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("trial %d baseline 失败: %v", i+1, err)), nil
				}
				pElapsed, pStatus, err := send(a.ProbeBody, nonce)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("trial %d probe 失败: %v", i+1, err)), nil
				}
				baselineD = append(baselineD, bElapsed)
				probeD = append(probeD, pElapsed)
				statusSeen[bStatus], statusSeen[pStatus] = true, true
			}
			confirmed, stats := timingDifferentialVerdict(baselineD, probeD, expected)

			formatMS := func(ds []time.Duration) string {
				parts := make([]string, len(ds))
				for i, d := range ds {
					parts[i] = fmt.Sprintf("%d", d.Milliseconds())
				}
				return "[" + strings.Join(parts, ", ") + "]"
			}
			pairStr := make([]string, len(stats.PairDeltas))
			for i, d := range stats.PairDeltas {
				pairStr[i] = fmt.Sprintf("%d", d.Milliseconds())
			}
			proof := fmt.Sprintf("端点 %s %s 的重复时序差分：baseline_ms=%s；probe_ms=%s；配对差值_ms=[%s]；"+
				"baseline_median=%dms；probe_median=%dms；median_delta=%dms；支持对=%d/%d；类=%s（归一化=%s）",
				method, a.URL, formatMS(baselineD), formatMS(probeD), strings.Join(pairStr, ", "),
				stats.BaselineMedian.Milliseconds(), stats.ProbeMedian.Milliseconds(),
				stats.MedianDelta.Milliseconds(), stats.SupportingPairs, len(baselineD),
				a.VulnClass, class)

			verdict := "未确认——不得报漏洞。" + stats.Reason
			next := "调整延迟原语或预期值后重试；或改用其他确认手段（OOB/响应差异）。"
			if confirmed {
				verdict = fmt.Sprintf("🚨 盲注 %s 实锤：%d/%d 配对复现延迟，中位数分离 %d ms——"+
					"report_finding（vulnclass=%s，verification_method=time_based，配对测量全量作 evidence）"+
					"→ update_finding set_state=confirmed（理由='verify_timing 统计差分'）",
					strings.ToUpper(class), stats.SupportingPairs, len(baselineD),
					stats.MedianDelta.Milliseconds(), class)
				next = "按上述流程登记 finding。"
			}
			res := map[string]any{
				"url":              a.URL,
				"method":           method,
				"parameter":        a.Parameter,
				"vuln_class":       class,
				"timing_confirmed": confirmed,
				"baseline_median_ms": stats.BaselineMedian.Milliseconds(),
				"probe_median_ms":    stats.ProbeMedian.Milliseconds(),
				"median_delta_ms":    stats.MedianDelta.Milliseconds(),
				"supporting_pairs":   stats.SupportingPairs,
				"trials":             len(baselineD),
				"pair_deltas_ms":     pairStr,
				"reason":             stats.Reason,
				"verdict":            verdict,
				"next_action":        next,
				"proof":              proof,
			}
			out, err := jsonResult(res)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out, nil
		},
	)
}
