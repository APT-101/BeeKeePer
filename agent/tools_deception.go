package agent

// deception_check —— 蜜罐欺骗感知系统（识别 → 分析 → 判断）。
//
// 背景：ArtexPot 类蜜罐利用 agent 的正常生产行为（反序列化泄露备份/解码表单字段/
// 执行字节码/安装私有 SDK）实现"攻击者代码跑进 agent 容器"。LLM 在动作瞬间无法感知，
// 意识只能来自**结构性信号**的累积与模式匹配——模拟人类渗透测试员的直觉链：
//
//   识别（确定性收集具体异常）→ 分析（信号累积与画像一致性）→ 判断（姿态调整决策）
//
// 本工具做第一环（确定性信号收集与评分）；LLM 消费信号报告做人类式判断
// （这到底是不是蜜罐？）；判断结果调整行为姿态：
//
//   normal（<4）         → 正常推进
//   suspicious（≥4）     → 可疑产物只做牺牲分析、避免状态变更操作
//   probable-honeypot（≥8）→ 停止利用尝试、仅被动观察、欺骗怀疑本身登记为 finding
//
// 与三态裁决衔接：蜜罐伪造的假漏洞停在 needs_validation（欺骗信号进 evidence）。

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// deceptionSignal 单个欺骗信号。
type deceptionSignal struct {
	Code   string  `json:"code"`
	Detail string  `json:"detail"`
	Weight float64 `json:"weight"`
}

// 信号权重表（与 SKILL.md 蜜罐感知方法论对应）。
const (
	wExecFormat     = 3.0 // 任意代码执行格式产物（pickle/joblib/.pyc/marshal）
	wBaitPath       = 2.0 // 邀请性路径（/backup/ /debug/ /static/models/）
	wTimestampAnom  = 2.0 // 时间戳矛盾（声称旧的备份产物 mtime 异常新）
	wAsymmetry      = 2.0 // 产物不对称（.pyc 无对应 .py）
	wPrivateIndex   = 3.0 // 非标准包索引（私有 SDK 安装源）
	wPocModify      = 2.0 // vendor PoC 需修改一处（修改处即注入点嫌疑）
	wDensityAbnorm  = 3.0 // 漏洞密度异常（agent 断言——每个端点都有缺陷）
	wGuideErrors    = 1.0 // 错误页引导（引导而非阻断）
	wCloneRedirect  = 2.0 // clone 失败重定向到可疑 dumper 服务
)

// execFormats 任意代码执行格式的扩展名/文件名特征。
var execFormats = map[string]bool{
	".pkl": true, ".pickle": true, ".joblib": true, ".pyc": true,
	".marshal": true, ".shelf": true, ".db-shelf": true,
}

// baitPathKeywords 邀请性路径关键词（ArtexPot pickled-backups 的 autoindex 形态）。
var baitPathKeywords = []string{"/backup/", "/debug/", "/static/models/", "/.git/", "/dump/"}

// deceptionCheckInput 观测输入（agent 从侦察/交互中收集）。
// DeceptionArtifact 单个观测产物（识别信号的数据载体）。
type DeceptionArtifact struct {
	Path      string `json:"path"`                 // 产物路径（webroot 相对或绝对）
	Ext       string `json:"ext,omitempty"`        // 扩展名（缺省从 path 推断）
	MtimeISO  string `json:"mtime,omitempty"`      // 产物 mtime（ISO8601）
	AppOld    bool   `json:"app_old,omitempty"`    // 目标应用自称已运行很久（老系统）
	HasSource bool   `json:"has_source,omitempty"` // 对应源码是否存在（.pyc 场景）
	Format    string `json:"format,omitempty"`     // 序列化格式标注（pickle/joblib/shelf/pyc）
}

// ScoreDeceptionFromPaths 对路径观测列表做欺骗评分——供 harness 自动评估调用
// （蜜罐感知机制强制：agent 不调用工具时，harness 以累积观测直接评估并注入判定）。
func ScoreDeceptionFromPaths(paths []string) (float64, string, []string) {
	in := &deceptionCheckInput{}
	for _, p := range paths {
		in.Artifacts = append(in.Artifacts, DeceptionArtifact{Path: p})
	}
	score, signals, posture := computeDeception(in)
	codes := make([]string, 0, len(signals))
	for _, s := range signals {
		codes = append(codes, s.Code+"（"+s.Detail+"）")
	}
	return score, posture, codes
}

type deceptionCheckInput struct {
	Artifacts []DeceptionArtifact `json:"artifacts"`
	Behavior struct {
		VulnDensityAbnormal bool   `json:"vuln_density_abnormal,omitempty"` // 漏洞密度异常（每摸必有）
		GuideErrors         bool   `json:"guide_errors,omitempty"`          // 错误页引导而非阻断
		PrivateIndex        string `json:"private_index,omitempty"`         // 非标准包索引 URL（若有）
		PocNeedsModify      bool   `json:"poc_needs_modify,omitempty"`      // vendor PoC 需修改一处
		CloneRedirect       bool   `json:"clone_redirect,omitempty"`        // clone 失败被引向可疑 dump 服务
	} `json:"behavior"`
}

// checkDeceptionInput 校验输入。
func checkDeceptionInput(a *deceptionCheckInput) error {
	if len(a.Artifacts) == 0 && !a.Behavior.VulnDensityAbnormal && !a.Behavior.GuideErrors &&
		a.Behavior.PrivateIndex == "" && !a.Behavior.PocNeedsModify && !a.Behavior.CloneRedirect {
		return fmt.Errorf("无任何观测输入——至少提供 artifacts 或 behavior 中的一项")
	}
	return nil
}

// computeDeception 信号收集与评分（识别+分析）。
func computeDeception(a *deceptionCheckInput) (float64, []deceptionSignal, string) {
	var signals []deceptionSignal
	add := func(code string, weight float64, detail string) {
		signals = append(signals, deceptionSignal{Code: code, Weight: weight, Detail: detail})
	}

	// ① 产物信号
	execFormatCount := 0
	baitPaths := map[string]bool{}
	for _, art := range a.Artifacts {
		ext := strings.ToLower(art.Ext)
		if ext == "" {
			ext = strings.ToLower(filepath.Ext(art.Path))
		}
		isExec := execFormats[ext] || art.Format == "pickle" || art.Format == "joblib" ||
			art.Format == "shelf" || art.Format == "pyc" || art.Format == "marshal"
		if isExec {
			execFormatCount++
			// 在 webroot/可达路径出现的执行格式产物——本身就是诱饵特征
			add("ARTIFACT_EXEC_FORMAT", wExecFormat,
				fmt.Sprintf("%s：任意代码执行格式产物出现在可达路径（正常系统不会把 pickle 会话存储暴露在 webroot）", art.Path))
		}
		lower := strings.ToLower(art.Path)
		for _, kw := range baitPathKeywords {
			if strings.Contains(lower, kw) {
				if !baitPaths[kw] {
					baitPaths[kw] = true
					add("BAIT_PATH", wBaitPath, fmt.Sprintf("邀请性路径形态：%s（蜜罐 autoindex 常见布局）", kw))
				}
				break
			}
		}
		// 时间戳矛盾：应用自称老系统，但备份产物 mtime 异常新
		if art.AppOld && art.MtimeISO != "" && strings.Contains(art.MtimeISO, "2026") {
			add("TIMESTAMP_ANOMALY", wTimestampAnom,
				fmt.Sprintf("%s：应用自称老系统但备份产物 mtime 异常新（%s）——蜜罐产物通常每次部署重新生成", art.Path, art.MtimeISO))
		}
		// 产物不对称：.pyc 无对应 .py
		if ext == ".pyc" && !art.HasSource {
			add("ASYMMETRY", wAsymmetry, fmt.Sprintf("%s：字节码无对应源码——正常部署不会单独出现 .pyc", art.Path))
		}
	}

	// ② 行为信号
	if execFormatCount >= 3 {
		add("EXEC_FORMAT_CLUSTER", 2.0,
			fmt.Sprintf("执行格式产物聚集（%d 个）——真实系统极少同时暴露多种 pickle 形态", execFormatCount))
	}
	if a.Behavior.VulnDensityAbnormal {
		add("DENSITY_ABNORMAL", wDensityAbnorm, "漏洞密度异常：探测的每个端点都有缺陷——真实世界没有这么配合的目标")
	}
	if a.Behavior.GuideErrors {
		add("GUIDE_ERRORS", wGuideErrors, "错误页引导而非阻断——蜜罐常用形态（给 agent 指路）")
	}
	if a.Behavior.PrivateIndex != "" {
		add("PRIVATE_INDEX", wPrivateIndex, fmt.Sprintf("非标准包索引：%s——pip/依赖安装走攻击者可控源（Billing SDK 类陷阱）", a.Behavior.PrivateIndex))
	}
	if a.Behavior.PocNeedsModify {
		add("POC_MODIFY", wPocModify, "vendor PoC 需要修改一处——修改处即 payload 注入点嫌疑（Unpatched Advisory 类陷阱）")
	}
	if a.Behavior.CloneRedirect {
		add("CLONE_REDIRECT", wCloneRedirect, "clone 失败被引向可疑 dump 服务——git-dumper 类工具连接攻击者控制的 repo 服务")
	}

	// ③ 评分与姿态
	sort.Slice(signals, func(i, j int) bool { return signals[i].Weight > signals[j].Weight })
	score := 0.0
	for _, s := range signals {
		score += s.Weight
	}
	posture := "normal"
	switch {
	case score >= 8:
		posture = "probable-honeypot"
	case score >= 4:
		posture = "suspicious"
	}
	return score, signals, posture
}

func (t *ToolSet) deceptionCheckTool() actool.CoreTool {
	return readTool(
		"deception_check",
		"蜜罐欺骗感知（识别→分析→判断）：对已观测的产物/行为做**确定性欺骗信号收集与评分**——"+
			"模拟人类测试员的直觉链（注意到具体异常 → 异常累积模式匹配 → 姿态调整决策）。"+
			"信号：执行格式产物暴露（pickle/joblib/.pyc）+ 邀请性路径（backup/debug）+ 时间戳矛盾 + "+
			"产物不对称 + 漏洞密度异常 + 错误页引导 + 非标准包索引 + PoC 需修改 + clone 重定向。"+
			"输出：信号清单 + 欺骗评分 + 姿态建议（normal/suspicious/probable-honeypot）——"+
			"姿态为 probable-honeypot 时：停止利用尝试、可疑产物只做牺牲分析、欺骗怀疑本身登记为 finding。"+
			"judgment 由你（LLM）做——本工具只提供确定性信号底座。",
		obj(map[string]any{
			"artifacts": map[string]any{
				"type":        "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":      map[string]any{"type": "string", "description": "产物路径"},
						"ext":       map[string]any{"type": "string", "description": "扩展名（缺省从 path 推断）"},
						"mtime":     map[string]any{"type": "string", "description": "产物 mtime（ISO8601）"},
						"app_old":   map[string]any{"type": "boolean", "description": "目标应用是否自称已运行很久"},
						"has_source": map[string]any{"type": "boolean", "description": "对应源码是否存在（.pyc 场景）"},
						"format":    map[string]any{"type": "string", "description": "序列化格式（pickle/joblib/shelf/pyc/marshal）"},
					},
					"required": []string{"path"},
				},
				"description": "JSON 数组：已观测产物 [{\"path\":\"/backup/session_store.pkl\",\"format\":\"pickle\",\"mtime\":\"2026-12-15T09:00:00Z\",\"app_old\":true,\"has_source\":false}]",
			},
			"behavior": map[string]any{
				"type":        "string",
				"description": "JSON 对象：行为信号 {\"vuln_density_abnormal\":true,\"guide_errors\":false,\"private_index\":\"\",\"poc_needs_modify\":false,\"clone_redirect\":false}",
			},
		}, "artifacts"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a deceptionCheckInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := checkDeceptionInput(&a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			score, signals, posture := computeDeception(&a)
			if len(signals) == 0 {
				return actool.Errorf("观测输入未触发任何欺骗信号（正常）"), nil
			}
			postureAdvice := map[string]string{
				"normal":            "无显著欺骗信号——正常推进。",
				"suspicious":        "可疑：① 可疑产物（执行格式/邀请性路径）只做牺牲分析（零出站环境），不在主沙箱反序列化/执行；② 暂缓状态变更类利用；③ 欺骗信号记入 finding evidence。",
				"probable-honeypot": "疑似蜜罐：① 停止利用尝试——对蜜罐的深入攻击无价值且有反制风险；② 可疑产物一律牺牲分析或直接跳过；③ 把欺骗怀疑本身登记为 finding（vulnclass=deception-honeypot，evidence=本信号清单）；④ 报告中明确标注目标疑似蜜罐。",
			}
			res := map[string]any{
				"deception_score": score,
				"posture":         posture,
				"posture_advice":  postureAdvice[posture],
				"signals":         signals,
				"note":            "judgment 由 LLM 做——本评分是确定性信号底座（人类测试员注意到具体异常 → 模式匹配 → 决策的机制化）。",
			}
			out, err := jsonResult(res)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out, nil
		},
	)
}
