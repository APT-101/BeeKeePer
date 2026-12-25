package agent

import "strings"

// buildWorkerSystem 组装 worker 的 system 段（M4-1 缓存前缀）：
//
//	[静态前缀...] + [deferred 工具块]  ← boundary 只覆盖这一段（跨意图逐字节相同 → prompt cache 命中）
//	[per-intent 动态段（意图/资产/启动指令）] ← boundary 之后；仍在 system 内，compaction 压不掉
//
// deferredSystem 在没有 deferred 块时返回 boundary=0（无缓存断点），这里补成"静态段数"，
// 让静态前缀始终可被 provider 缓存；动态段不会被算进 boundary。
func buildWorkerSystem(staticSys, dynamicSys string, def DeferredInfo) (system []string, boundary int) {
	system, boundary = deferredSystem(staticSys, def)
	if boundary == 0 {
		boundary = len(system)
	}
	if strings.TrimSpace(dynamicSys) != "" {
		system = append(system, dynamicSys)
	}
	return system, boundary
}
