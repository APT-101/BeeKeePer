package agent

// verify_timing 判定规则单元测试——中位数分离 + 配对支持双阈值。

import (
	"testing"
	"time"
)

func d(ms int) time.Duration { return time.Duration(ms) * time.Millisecond }

func TestTimingDifferentialConfirmed(t *testing.T) {
	base := []time.Duration{d(100), d(100), d(100)}
	probe := []time.Duration{d(1100), d(1100), d(1100)}
	confirmed, stats := timingDifferentialVerdict(base, probe, d(1000))
	if !confirmed {
		t.Errorf("应确认: %s", stats.Reason)
	}
	if stats.MedianDelta != d(1000) {
		t.Errorf("median delta = %v, want 1000ms", stats.MedianDelta)
	}
	if stats.SupportingPairs != 3 {
		t.Errorf("supporting pairs = %d, want 3", stats.SupportingPairs)
	}
}

func TestTimingDifferentialBelowMedian(t *testing.T) {
	// 预期 2000ms，实际只分离 300ms → 未确认
	base := []time.Duration{d(100), d(100), d(100)}
	probe := []time.Duration{d(400), d(400), d(400)}
	confirmed, stats := timingDifferentialVerdict(base, probe, d(2000))
	if confirmed {
		t.Error("分离不足不应确认")
	}
	if stats.SupportingPairs != 0 {
		t.Errorf("supporting pairs = %d, want 0", stats.SupportingPairs)
	}
}

func TestTimingDifferentialInsufficientPairs(t *testing.T) {
	// 6 对中只有 4 对复现（需要 5）→ 未确认（一致性不足）
	base := []time.Duration{d(100), d(100), d(100), d(100), d(100), d(100)}
	probe := []time.Duration{d(1100), d(1100), d(1100), d(1100), d(150), d(150)}
	confirmed, stats := timingDifferentialVerdict(base, probe, d(1000))
	if confirmed {
		t.Errorf("配对支持不足不应确认: %s", stats.Reason)
	}
	if stats.SupportingPairs != 4 {
		t.Errorf("supporting pairs = %d, want 4", stats.SupportingPairs)
	}
	// 中位数仍然达标（1100×4 + 150×2 → 中位数 1100，delta 1000）——仅配对数不足
}

func TestTimingDifferentialOutlierTolerance(t *testing.T) {
	// 一对受网络抖动干扰（probe 反而快）——中位数与 4/5 支持对仍应确认
	base := []time.Duration{d(100), d(100), d(100), d(100), d(100)}
	probe := []time.Duration{d(1100), d(1100), d(1100), d(1100), d(80)}
	confirmed, stats := timingDifferentialVerdict(base, probe, d(1000))
	if !confirmed {
		t.Errorf("单对抖动不应影响确认: %s", stats.Reason)
	}
	if stats.SupportingPairs != 4 {
		t.Errorf("supporting pairs = %d, want 4", stats.SupportingPairs)
	}
}

func TestTimingDifferentialValidation(t *testing.T) {
	// 样本 < 3
	if c, _ := timingDifferentialVerdict([]time.Duration{d(100), d(100)}, []time.Duration{d(1100), d(1100)}, d(1000)); c {
		t.Error("2 对样本不应确认")
	}
	// 样本数不等
	if c, _ := timingDifferentialVerdict([]time.Duration{d(100), d(100), d(100)}, []time.Duration{d(1100), d(1100)}, d(1000)); c {
		t.Error("样本数不等不应确认")
	}
	// expected < 1s
	if c, _ := timingDifferentialVerdict([]time.Duration{d(100), d(100), d(100)}, []time.Duration{d(600), d(600), d(600)}, d(500)); c {
		t.Error("expected < 1s 不应确认")
	}
}

func TestNormalizeTimingClass(t *testing.T) {
	cases := map[string]string{
		"rce": "rce", "cmdi": "rce", "command-injection": "rce",
		"jndi-injection": "rce", "deserialization": "rce",
		"blind-sqli": "sqli", "SQLi": "sqli",
		"nosqli": "nosqli", "SSTI": "ssti",
		"unknown-class": "", "": "",
	}
	for in, want := range cases {
		if got := normalizeTimingClass(in); got != want {
			t.Errorf("normalizeTimingClass(%q) = %q, want %q", in, got, want)
		}
	}
}
