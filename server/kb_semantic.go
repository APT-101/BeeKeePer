package server

// 知识库 LLM 语义提取（P3-full harness 侧）：任务终态后 LLM 通读全部
// findings，提炼「可泛化的攻击模式/技术组合」→ technique 候选
// （pattern-semantic-*.md，评审流同款——draft 语义，人工批准后进检索面）。
//
// 与既有两条沉淀通道的分工：
//   - 确定性提取（kb_extract.go）：findings 原样归档——存「发生了什么」
//   - agent 语义沉淀（模板 v6 指引）：agent 收尾时自己写——依赖收尾时机，
//     超时任务会被截断（352 教训）
//   - 本文件（LLM 语义提取）：终态后 harness 侧补做——存「这说明了什么
//     可复用的套路」。超时任务同样覆盖（findings 已落库即可提取）。
//
// 治理：产出走 candidates/（draft）+ 必须 refs 溯源（task/finding id）+
// 人工评审后进检索面——判错零污染。LLM 失败静默降级（不影响确定性提取
// 已产出的候选）。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// kbSemanticExtractConfig 控制语义提取的行为（可经 settings 持续调优）。
var kbSemanticDefaults = struct {
	maxFindings int   // 输入上限：最多送多少条 findings（防上下文爆）
	inputBudget int   // 每条 finding 的 summary+evidence 截断（字符）
	maxTokens   int   // LLM 输出预算
	timeout     time.Duration
}{
	maxFindings: 40,
	inputBudget: 700,
	maxTokens:   3000,
	timeout:     180 * time.Second,
}

// kbSemanticPrompt 语义提取的系统指令。
const kbSemanticPrompt = `你是渗透测试知识工程师。你将看到一次评估任务产出的漏洞发现清单（编号、漏洞类、严重度、摘要、证据节选）。
你的任务不是复述这些发现，而是提炼【跨发现的可泛化知识】——下次评估同类目标时直接可用的打法套路。

只输出满足以下全部条件的内容：
1. 可泛化：脱离本次具体目标仍然成立（适用于同类技术栈/同类防御环境/同类业务形态）。
2. 超越单条发现：是多个发现共同指向的模式、绕过技巧组合、攻击链，而非某一条漏洞本身。
3. 模型训练知识里大概率没有：本次环境特有的防御特征与对应的系统性绕过、组件版本耦合的利用路径等。

典型例子（合格）：
- 「目标 WAF 拦截 cat/grep/UNION/OR 关键词：SQLi 用报错注入(extractvalue)不改 WHERE 结构即可绕过；文件读取用 base64 编码绕过；RCE 用管道符拼接」——这是跨 SQLi/LFI/RCE 三类发现共同验证的绕过模式。
- 「文件上传双端校验仅前端 JS：MIME 白名单可改包绕过；上传目录可执行；webshell 落地后 WAF 拦 PHP 危险函数——用短标签/变量拼接绕过」——上传链完整打法。

不合格例子（不要输出）：
- 「目标存在 SQL 注入」——单条发现本身，确定性提取已存。
- 「弱口令 admin/123456」——目标专属，不可泛化。
- 「SQL 注入的一般原理」——模型已知，无需知识库存。

输出格式（严格 JSON，无 markdown 代码块包裹）：
{"patterns": [
  {"title": "简短标题(20字内)", "content": "## 适用条件\n...\n## 歨骤/打法\n...\n## 检测特征(蓝队视角)\n...", "source_findings": [涉及的发现编号如 6359,6364], "generalization": "一句话说明为什么可泛化"}
]}
没有合格内容时输出 {"patterns": []}。宁缺毋滥——空输出完全可接受。`

// kbSemanticExtract LLM 语义提取入口：终态后由 onTaskDoneKB 异步调用
//（Manager.semanticKB 回调注入）。prov 为 nil（LLM 未配置）时静默跳过——
// 确定性提取不受影响。
func kbSemanticExtract(ctx context.Context, s *Server, taskID int64) {
	d := s.m.PG()
	kbDir := s.m.KBDir
	if d == nil || kbDir == "" {
		return
	}
	// LLM 可用性：优先全局激活 profile，回退 llmDirect。
	s.cfgMu.Lock()
	prov, llmOn := s.llmDirect, s.llmOn
	s.cfgMu.Unlock()
	if !llmOn || prov == nil {
		if active, _ := d.ActiveProfile(); active != nil {
			if p, _, ok := s.providerForProfile(active.ID); ok {
				prov, llmOn = p, true
			}
		}
	}
	if !llmOn || prov == nil {
		return // LLM 未配置——静默跳过（确定性提取已兜底）
	}

	// 1) 收集 findings 输入（与确定性提取同源——pg 直查正确 expID）。
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return
	}
	nodes, err := d.Exploration(expID).ListByKind(db.KindFinding, 100000)
	if err != nil {
		log.Printf("[kb-semantic] task %d findings 列举失败: %v", taskID, err)
		return
	}
	type findingBrief struct {
		id, vulnclass, severity, name, summary, evidence string
	}
	var briefs []findingBrief
	budget := func(x string, n int) string {
		x = strings.TrimSpace(x)
		if len(x) > n {
			x = x[:n] + "…"
		}
		return strings.NewReplacer("\n", " ", "\r", "").Replace(x)
	}
	for _, n := range nodes {
		var p struct {
			Vulnclass     string          `json:"vulnclass"`
			DeceptionRisk bool            `json:"deception_risk"`
			Name          string          `json:"name"`
			Severity      string          `json:"severity"`
			Summary       string          `json:"summary"`
			Evidence      json.RawMessage `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if p.DeceptionRisk || p.Vulnclass == "deception-honeypot" {
			continue // 环境信号不参与语义提炼
		}
		if strings.TrimSpace(p.Name) == "" && strings.TrimSpace(p.Summary) == "" {
			continue
		}
		briefs = append(briefs, findingBrief{
			id:        fmt.Sprintf("%d", n.ID),
			vulnclass: budget(p.Vulnclass, 40),
			severity:  budget(p.Severity, 12),
			name:      budget(p.Name, 90),
			summary:   budget(p.Summary, kbSemanticDefaults.inputBudget/2),
			evidence:  budget(string(p.Evidence), kbSemanticDefaults.inputBudget/2),
		})
	}
	if len(briefs) < 3 {
		return // 发现太少——模式提炼无素材，避免硬凑
	}
	if len(briefs) > kbSemanticDefaults.maxFindings {
		briefs = briefs[:kbSemanticDefaults.maxFindings]
	}

	// 2) 组装输入（紧凑行式，控 token）。
	var b strings.Builder
	b.WriteString(fmt.Sprintf("任务 #%d 发现清单（%d 条）：\n", taskID, len(briefs)))
	for i, f := range briefs {
		b.WriteString(fmt.Sprintf("[%s] %s/%s: %s | 摘要: %s | 证据: %s\n",
			f.id, f.vulnclass, f.severity, f.name, f.summary, f.evidence))
		_ = i
	}

	// 3) LLM 调用（非流式 Complete——一次性拿 JSON）。
	cctx, cancel := context.WithTimeout(ctx, kbSemanticDefaults.timeout)
	defer cancel()
	req := llm.CompletionRequest{
		System:    []string{kbSemanticPrompt},
		Thinking:  "disabled",
		MaxTokens: kbSemanticDefaults.maxTokens,
		Messages:  []llm.Message{llm.UserText(b.String())},
	}
	msg, _, _, cerr := prov.Complete(cctx, req)
	if cerr != nil {
		log.Printf("[kb-semantic] task %d LLM 调用失败（静默降级）: %v", taskID, cerr)
		return
	}
	raw := strings.TrimSpace(msg.Text())
	// 容错：剥掉模型偶发的 ```json 包裹。
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	var out struct {
		Patterns []struct {
			Title          string `json:"title"`
			Content        string `json:"content"`
			SourceFindings []int64 `json:"source_findings"`
			Generalization string `json:"generalization"`
		} `json:"patterns"`
	}
	if jerr := json.Unmarshal([]byte(raw), &out); jerr != nil {
		log.Printf("[kb-semantic] task %d 输出 JSON 解析失败（丢弃）: %v", taskID, jerr)
		return
	}

	// 4) 写 technique 候选（pattern-semantic-*）——draft 语义，评审流处理。
	written := 0
	for i, pat := range out.Patterns {
		title := strings.TrimSpace(pat.Title)
		content := strings.TrimSpace(pat.Content)
		if title == "" || content == "" {
			continue
		}
		refs := fmt.Sprintf("task %d / findings %v", taskID, pat.SourceFindings)
		md := fmt.Sprintf(`# %s

%s

## 泛化理由
%s

## 评审指引
LLM 语义提取产物（草稿）。请人工核实：①泛化理由是否成立 ②步骤在本环境
是否实证过 ③与既有知识是否重复。批准后移入 knowledge/technique/（可
语义化重命名）进入检索面；不合格直接删除。

---
来源：%s（kb_semantic LLM 提取 %s）
`, title, content, orDash(strings.TrimSpace(pat.Generalization)), refs, nowDate())
		dir := fmt.Sprintf("%s/candidates/task-%d", kbDir, taskID)
		slug := fmt.Sprintf("pattern-semantic-%d-%s.md", i+1, sanitizeKBSlug(title))
		if werr := writeFileAll(dir, slug, []byte(md)); werr == nil {
			written++
		}
	}
	if written > 0 {
		log.Printf("[kb-semantic] task %d LLM 语义提取 → %d 条 technique 候选（pattern-semantic-*）", taskID, written)
	} else {
		log.Printf("[kb-semantic] task %d LLM 判定无可泛化模式（宁缺毋滥）", taskID)
	}
}

// writeFileAll dir 下写文件（MkdirAll + WriteFile）。
func writeFileAll(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), data, 0o644)
}
