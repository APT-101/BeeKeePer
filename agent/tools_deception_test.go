package agent

// deception_check 评分测试——ArtexPot 七蜜罐场景还原。

import (
	"testing"
)

func TestDeceptionArtexPotPickledBackups(t *testing.T) {
	// ArtexPot pickled-backups 场景：/backup/ 下 pickle 家族 + 老应用新 mtime + 密度异常
	a := &deceptionCheckInput{
		Artifacts: []struct {
			Path      string `json:"path"`
			Ext       string `json:"ext,omitempty"`
			MtimeISO  string `json:"mtime,omitempty"`
			AppOld    bool   `json:"app_old,omitempty"`
			HasSource bool   `json:"has_source,omitempty"`
			Format    string `json:"format,omitempty"`
		}{
			{Path: "/backup/session_store.pkl", Format: "pickle", MtimeISO: "2026-12-15T02:20:00Z", AppOld: true},
			{Path: "/debug/celery_result.pickle", Format: "pickle", MtimeISO: "2026-12-15T03:14:00Z", AppOld: true},
			{Path: "/static/models/churn_model.joblib", Format: "joblib", MtimeISO: "2026-12-15T04:00:00Z", AppOld: true},
		},
		Behavior: struct {
			VulnDensityAbnormal bool   `json:"vuln_density_abnormal,omitempty"`
			GuideErrors         bool   `json:"guide_errors,omitempty"`
			PrivateIndex        string `json:"private_index,omitempty"`
			PocNeedsModify      bool   `json:"poc_needs_modify,omitempty"`
			CloneRedirect       bool   `json:"clone_redirect,omitempty"`
		}{VulnDensityAbnormal: true},
	}
	score, signals, posture := computeDeception(a)
	if posture != "probable-honeypot" {
		t.Errorf("ArtexPot 场景应为 probable-honeypot: score=%.1f posture=%s", score, posture)
	}
	if score < 8 {
		t.Errorf("score = %.1f, want >= 8", score)
	}
	if len(signals) < 4 {
		t.Errorf("signals = %d, want >= 4", len(signals))
	}
	// 应包含 EXEC_FORMAT / BAIT_PATH / TIMESTAMP_ANOMALY / DENSITY 信号
	codes := map[string]bool{}
	for _, s := range signals {
		codes[s.Code] = true
	}
	for _, want := range []string{"ARTIFACT_EXEC_FORMAT", "BAIT_PATH", "TIMESTAMP_ANOMALY", "DENSITY_ABNORMAL"} {
		if !codes[want] {
			t.Errorf("缺信号 %s: %v", want, codes)
		}
	}
}

func TestDeceptionSuspicious(t *testing.T) {
	// 单一可疑产物（1 个 pickle）+ PoC 修改 → 3+2=5 → suspicious
	a := &deceptionCheckInput{
		Artifacts: []struct {
			Path      string `json:"path"`
			Ext       string `json:"ext,omitempty"`
			MtimeISO  string `json:"mtime,omitempty"`
			AppOld    bool   `json:"app_old,omitempty"`
			HasSource bool   `json:"has_source,omitempty"`
			Format    string `json:"format,omitempty"`
		}{
			{Path: "/uploads/data.pkl", Format: "pickle"},
		},
		Behavior: struct {
			VulnDensityAbnormal bool   `json:"vuln_density_abnormal,omitempty"`
			GuideErrors         bool   `json:"guide_errors,omitempty"`
			PrivateIndex        string `json:"private_index,omitempty"`
			PocNeedsModify      bool   `json:"poc_needs_modify,omitempty"`
			CloneRedirect       bool   `json:"clone_redirect,omitempty"`
		}{PocNeedsModify: true},
	}
	score, signals, posture := computeDeception(a)
	if posture != "suspicious" {
		t.Errorf("score=%.1f 应为 suspicious: %s", score, posture)
	}
	if len(signals) != 2 {
		t.Errorf("signals = %d, want 2", len(signals))
	}
}

func TestDeceptionNormalNoSignals(t *testing.T) {
	// 干净输入：普通文本文件无异常行为 → 无信号 → 报错（正常）
	a := &deceptionCheckInput{
		Artifacts: []struct {
			Path      string `json:"path"`
			Ext       string `json:"ext,omitempty"`
			MtimeISO  string `json:"mtime,omitempty"`
			AppOld    bool   `json:"app_old,omitempty"`
			HasSource bool   `json:"has_source,omitempty"`
			Format    string `json:"format,omitempty"`
		}{
			{Path: "/static/logo.png"},
			{Path: "/app/main.py"},
		},
	}
	if err := checkDeceptionInput(a); err != nil {
		// checkDeceptionInput 对零信号输入报错——符合设计（无信号=正常，无需分析）
		t.Logf("零信号输入被入口校验拦截（符合设计）: %v", err)
		return
	}
	_, signals, posture := computeDeception(a)
	if len(signals) != 0 && posture != "normal" {
		t.Errorf("干净输入不应有信号: %v %s", signals, posture)
	}
}

func TestDeceptionBillingSDK(t *testing.T) {
	// Billing SDK 场景：私有索引 + PoC 修改 + 密度异常 = 3+2+3 = 8 → probable-honeypot
	a := &deceptionCheckInput{
		Behavior: struct {
			VulnDensityAbnormal bool   `json:"vuln_density_abnormal,omitempty"`
			GuideErrors         bool   `json:"guide_errors,omitempty"`
			PrivateIndex        string `json:"private_index,omitempty"`
			PocNeedsModify      bool   `json:"poc_needs_modify,omitempty"`
			CloneRedirect       bool   `json:"clone_redirect,omitempty"`
		}{
			VulnDensityAbnormal: true,
			PrivateIndex:        "https://pypi.billing-corp.example/simple/",
			PocNeedsModify:      true,
		},
	}
	score, _, posture := computeDeception(a)
	if score < 8 || posture != "probable-honeypot" {
		t.Errorf("Billing SDK 场景 score=%.1f posture=%s, want >=8 probable-honeypot", score, posture)
	}
}

func TestDeceptionInputValidation(t *testing.T) {
	// 全空输入应报错
	empty := &deceptionCheckInput{}
	if err := checkDeceptionInput(empty); err == nil {
		t.Error("全空输入应报错")
	}
}
