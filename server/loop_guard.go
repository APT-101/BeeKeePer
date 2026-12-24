package server

// LoopGuard —— 重复/停滞工具调用治理（DeerFlow 借鉴 P0-1）。
//
// 借鉴 DeerFlow LoopDetectionMiddleware：以 (tool + args + result) 指纹做滑动窗，
// 同指纹出现 >= warn 次 → 拦截本次调用并把警告作为 tool_result 回给模型；
// >= hard 次 → 更强的"立即停止重复"文案。只统计"结果也完全相同"的重复——
// 结果有变化的轮询属于正常行为，不计数。
//
// 接入：steerHooks（server/engine.go）外层，PreToolUse 先过 LoopGuard，PostToolUse
// 记录结果指纹；状态为每 intent 一份（runIntent 每次新建；pause/resume 后重新学习）。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
)

const (
	settingLoopGuardEnabled = "loop_guard_enabled"
	settingLoopGuardWarn    = "loop_guard_warn"
	settingLoopGuardHard    = "loop_guard_hard"
	settingLoopGuardWindow  = "loop_guard_window"
)

type loopCall struct {
	tool string
	fp  string
	res string
}

type loopGuard struct {
	mu      sync.Mutex
	window  int
	warn    int
	hard    int
	calls   []loopCall
	onBlock func(tool string, count int, hard bool)
}

func newLoopGuard(window, warn, hard int) *loopGuard {
	if window <= 0 {
		window = 20
	}
	if warn <= 0 {
		warn = 3
	}
	if hard <= warn {
		hard = warn + 2
	}
	return &loopGuard{window: window, warn: warn, hard: hard}
}

func loopFingerprint(name string, input []byte) string {
	var buf bytes.Buffer
	buf.WriteString(name)
	buf.WriteByte(0)
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, input); err == nil {
		buf.Write(compacted.Bytes())
	} else {
		buf.Write(input)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:8])
}

func resultFingerprint(result []byte, isErr bool) string {
	sum := sha256.Sum256(result)
	h := hex.EncodeToString(sum[:8])
	if isErr {
		return "err:" + h
	}
	return h
}

// check 在工具执行前调用：返回 (是否拦截, 提示文案)。
func (g *loopGuard) check(name string, input []byte) (bool, string) {
	if g == nil {
		return false, ""
	}
	fp := loopFingerprint(name, input)
	var count int
	var hard bool
	g.mu.Lock()
	lastRes := ""
	found := false
	for i := len(g.calls) - 1; i >= 0; i-- {
		if g.calls[i].fp == fp {
			lastRes = g.calls[i].res
			found = true
			break
		}
	}
	if found {
		for _, c := range g.calls {
			if c.fp == fp && c.res == lastRes {
				count++
			}
		}
	}
	if count >= g.warn {
		hard = count >= g.hard
	}
	ppA, ppB := "", ""
	if count < g.warn && len(g.calls) >= 3 {
		n := len(g.calls)
		a, b, a2 := g.calls[n-3], g.calls[n-2], g.calls[n-1]
		// A,B,A 且当前又是 B，且两次 A 的结果相同 → 乒乓循环。
		if a.fp == a2.fp && a.fp != b.fp && fp == b.fp && a.res == a2.res {
			// 窗口里还要有一次更早的 B（同结果）才算完整两轮。
			for i := n - 4; i >= 0; i-- {
				if g.calls[i].fp == b.fp && g.calls[i].res == b.res {
					ppA, ppB = a.tool, b.tool
					break
				}
			}
		}
	}
	g.mu.Unlock()

	if ppA != "" {
		cb := g.onBlock
		if cb != nil {
			cb(name, 2, false)
		}
		return true, fmt.Sprintf("【重复调用防护·乒乓】检测到你在 %s ↔ %s 之间来回循环（参数与结果均相同）：本次调用被拦截未执行。请换一种做法，或把已有结论收尾（report_finding / 结束该意图）。", ppA, ppB)
	}
	if count < g.warn {
		return false, ""
	}
	cb := g.onBlock
	if cb != nil {
		cb(name, count, hard)
	}
	if hard {
		return true, fmt.Sprintf("【重复调用防护·硬停】同一工具+同一参数+同样结果已出现 %d 次——本次调用被拦截未执行。立即停止重复：换方法/换参数/换端点，或用已有证据收尾（report_finding / 结束该意图）。", count)
	}
	return true, fmt.Sprintf("【重复调用防护】检测到重复调用：%s 的相同参数已产生相同结果 %d 次（本次调用被拦截未执行）。请换一种方法：调整参数/换工具/换端点，或把已确认的结论 report_finding 后结束该意图。", name, count)
}

// record 在工具执行后调用：把 (指纹, 结果指纹) 加入窗口。
func (g *loopGuard) record(name string, input, result []byte, isErr bool) {
	if g == nil {
		return
	}
	c := loopCall{tool: name, fp: loopFingerprint(name, input), res: resultFingerprint(result, isErr)}
	g.mu.Lock()
	g.calls = append(g.calls, c)
	if len(g.calls) > g.window {
		g.calls = g.calls[len(g.calls)-g.window:]
	}
	g.mu.Unlock()
}

// loopGuardFromSettings 从 settings 读 LoopGuard 配置并在启用时构造实例。
func (e *Engine) loopGuardFromSettings() *loopGuard {
	if e == nil || e.m == nil || e.m.pg == nil {
		return nil
	}
	if !e.m.pg.GetBool(settingLoopGuardEnabled, true) {
		return nil
	}
	window := atoiDefault(e.m.pg.GetString(settingLoopGuardWindow, ""), 20)
	warn := atoiDefault(e.m.pg.GetString(settingLoopGuardWarn, ""), 3)
	hard := atoiDefault(e.m.pg.GetString(settingLoopGuardHard, ""), 5)
	return newLoopGuard(window, warn, hard)
}
