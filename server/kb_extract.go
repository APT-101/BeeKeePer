package server

// 知识库 P3 提取管线（轻量版——确定性提取，无 LLM）。
// 设计：docs/plans/知识库架构设计_v0.1.md §4.5（评估归档提取管线）。
// 流程：任务 done → findings → knowledge/candidates/task-<id>/ 候选条目
// （git 评审流——人工审阅后移入对应 kind 目录即生效）。
// 防幻觉：只提取真实 findings（refs=task/finding id 溯源），deception 类
// 不进候选（与 draft 治理同哲学）。
// 注意：探索图 Store 必须从 pg 按 exploration_id 现取（任务句柄的 Store
// 在重启后可能指向旧 expID——349 教训：扫描 1 条而非 12 的根因）。
// LLM 语义提取（模式/技术泛化）为 P3-full 增强——当前确定性版本零成本零幻觉。

import (
	"encoding/json"
	"strconv"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// kbExtractFromTask 任务完成时的知识提取：findings → 候选条目。
// store 从 pg 按 tasks.exploration_id 现取（绕开任务句柄缓存的 expID）。
func kbExtractFromTask(d *db.DB, kbDir string, taskID int64) {
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		log.Printf("[kb-extract] task %d 探索图解析失败: %v", taskID, err)
		return
	}
	store := d.Exploration(expID)
	// 决定性诊断：同一连接跑原始 count——区分「数据不存在」vs「扫描丢弃」。
	var rawCnt int
	kindVal := db.KindFinding
	if qerr := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, expID, kindVal).Scan(&rawCnt); qerr != nil {
		log.Printf("[kb-extract] task %d exp %d raw count 查询失败: %v", taskID, expID, qerr)
	} else {
		log.Printf("[kb-extract] task %d exp %d kind=%q raw count=%d", taskID, expID, kindVal, rawCnt)
	}
	nodes, err := store.ListByKind(db.KindFinding, 100000)
	log.Printf("[kb-extract] task %d exp %d ListByKind err=%v nodes=%d", taskID, expID, err, len(nodes))
	if err != nil {
		log.Printf("[kb-extract] task %d findings 列举失败: %v", taskID, err)
		return
	}
	candDir := filepath.Join(kbDir, "candidates", fmt.Sprintf("task-%d", taskID))
	written := 0
	scanned, skippedDeception, skippedEmpty := 0, 0, 0
	for _, n := range nodes {
		var p struct {
			State         string          `json:"state"`
			Vulnclass     string          `json:"vulnclass"`
			DeceptionRisk bool            `json:"deception_risk"`
			Name          string          `json:"name"`
			Severity      string          `json:"severity"`
			Summary       string          `json:"summary"`
			Evidence      json.RawMessage `json:"evidence"` // 对象/字符串兼容（349 教训：对象 evidence 用 string 反序列化全挂）
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		scanned++
		// 过滤：deception 类不进候选（环境信号不是漏洞知识）；
		// confirmed 与 needs_validation 都进候选——候选本身是 draft 语义
		// （评审流处理），与三态裁决不冲突（needs_validation 的发现仍是
		// 真实评估产出——评审时一并核实）。
		if p.Vulnclass == "deception-honeypot" || p.DeceptionRisk {
			skippedDeception++
			continue
		}
		if strings.TrimSpace(p.Name) == "" {
			skippedEmpty++
			continue
		}
		cls := sanitizeKBSlug(p.Vulnclass)
		if cls == "" {
			cls = "uncategorized"
		}
		slug := fmt.Sprintf("%s-finding-%d.md", cls, n.ID)
		md := fmt.Sprintf(`# %s

## 发现
- 严重度：%s
- 漏洞类：%s
- 状态：%s
- 摘要：%s

## 验证证据
%s

## 评审指引
确认有效后：将本文件移入 knowledge/ 对应 kind 目录（technique/ 或 vuln_class/
语义化重命名）即进入检索面；无效则删除。候选不入检索面（draft 语义）。

---
来源：task %d / finding %d（kb_extract 确定性提取 %s）
`, p.Name, orDash(p.Severity), orDash(p.Vulnclass), orDash(p.State), orDash(p.Summary), orDash(strings.TrimSpace(string(p.Evidence))), taskID, n.ID, nowDate())
		path := filepath.Join(candDir, slug)
		if werr := os.MkdirAll(candDir, 0o755); werr == nil {
			if werr2 := os.WriteFile(path, []byte(md), 0o644); werr2 == nil {
				written++
			}
		}
	}
	log.Printf("[kb-extract] task %d (exp %d) 扫描 %d 条（deception 跳过 %d / 空名跳过 %d）→ 提取 %d 条知识候选 → %s",
		taskID, expID, scanned, skippedDeception, skippedEmpty, written, candDir)
}

// collectWorkspaceCandidates 收集 agent 沉淀的知识候选（P3-full——agent 驱动
// 语义提取）：工作空间 kb-candidates/*.md（agent 按【知识沉淀】指引写的可
// 泛化模式）→ knowledge/candidates/task-<id>/pattern-*.md（评审流同款）。
// agent 具有完整评估上下文——语义提取质量优于 harness 侧有限提取。
func collectWorkspaceCandidates(dataDir, kbDir string, taskID int64) {
	ws := filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10), "kb-candidates")
	entries, err := os.ReadDir(ws)
	if err != nil {
		return // 无候选（agent 未沉淀）——静默
	}
	dst := filepath.Join(kbDir, "candidates", fmt.Sprintf("task-%d", taskID))
	_ = os.MkdirAll(dst, 0o755)
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(ws, e.Name()))
		if rerr != nil {
			continue
		}
		dstName := fmt.Sprintf("pattern-%s", e.Name())
		if werr := os.WriteFile(filepath.Join(dst, dstName), data, 0o644); werr == nil {
			n++
		}
	}
	if n > 0 {
		log.Printf("[kb-extract] task %d 收集 agent 沉淀候选 %d 条（pattern-*）", taskID, n)
	}
}

// sanitizeKBSlug 漏洞类转文件名安全片段。
func sanitizeKBSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '/', '\\', ':', '*', '?', '"', '<', '>', '|', '（', '）', '(', ')':
			return '-'
		}
		return r
	}, s)
	s = strings.Trim(s, "-")
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// nowDate 当前日期（条目溯源）。
func nowDate() string {
	return time.Now().Format("2006-01-02")
}
