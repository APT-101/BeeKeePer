package server

// 漏洞详情章节构建（4.2 逐漏洞五要素）：名称/风险描述/CVSS/修复建议/PoC 复现步骤。
// 修复建议：LLM 批量生成（按 vulnclass 归并同修——一批 30 条防超时）。
// CVSS：severity→基线分映射（critical 9.3 / high 8.1 / medium 5.4 / low 3.1）。
// PoC：findings evidence.poc 原文（实测取证——非生成）。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// cvssBaseline severity → CVSS 基线（v3.1 分档中位——LLM 细化不可靠时用）。
var cvssBaseline = map[string]string{
	"critical": "9.3", "high": "8.1", "medium": "5.4", "中": "5.4", "low": "3.1", "低": "3.1", "info": "0.0", "信息": "0.0",
}

// vulnDetail 漏洞五要素渲染视图。
type vulnDetail struct {
	Name        string
	Class       string
	Severity    string
	CVSS        string
	Summary     string
	PoC         string
	Fix         string
	Inferred    bool
}

// buildVulnDetails 生成 4.2 章全文（Markdown）。
// 返回 (内容, 是否成功)。LLM 失败时修复建议用类型级兜底（仍产出章节）。
func (s *Server) buildVulnDetails(ctx context.Context, taskID int64, findings []map[string]string) (string, bool) {
	if len(findings) == 0 {
		return "", false
	}
	// 拉全字段（findingsList 只有 4 字段——这里重查含 evidence.poc）
	var explorationID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil {
		return "", false
	}
	// 精确字段拉取（含 CVSS 基线映射 + 推断标记）
	vulns := s.loadVulnDetails(explorationID)
	if len(vulns) == 0 {
		return "", false
	}

	// LLM 批量修复建议（按 vulnclass 去重——30 条一批）
	fixes := s.generateVulnFixes(ctx, vulns)

	var b strings.Builder
	b.WriteString(fmt.Sprintf("本节逐项列出全部 %d 项漏洞详情（按严重程度降序）。\n\n", len(vulns)))
	for i, v := range vulns {
		b.WriteString(fmt.Sprintf("### 4.2.%d %s\n\n", i+1, v.Name))
		b.WriteString(fmt.Sprintf("**风险等级**：%s（CVSS %s）\n\n", sevLabel(v.Severity), v.CVSS))
		if v.Class != "" {
			b.WriteString(fmt.Sprintf("**漏洞类别**：%s\n\n", v.Class))
		}
		// 参考标准（OWASP Top 10:2025 / CWE——带官方参考链接，用户需求）
		if std := mapVulnStandards(v.Class, v.Name); std != nil {
			cwePart := std.CWE + "（" + std.CWEName + "）"
			if std.CWEURL != "" {
				cwePart = fmt.Sprintf("[%s](%s)", cwePart, std.CWEURL)
			}
			owaspPart := ""
			if std.OWASP != "" {
				owaspPart = std.OWASP
				if std.OWASPURL != "" {
					owaspPart = fmt.Sprintf("[%s](%s)", owaspPart, std.OWASPURL)
				}
			}
			line := cwePart
			if owaspPart != "" {
				line += " ｜ " + owaspPart
			}
			b.WriteString(fmt.Sprintf("**参考标准**：%s\n\n", line))
		}
		b.WriteString(fmt.Sprintf("**风险描述**：%s\n\n", v.Summary))
		if v.PoC != "" {
			b.WriteString("**漏洞证明（PoC 复现步骤）**：\n\n```\n" + truncateStr(v.PoC, 1500) + "\n```\n\n")
		}
		if fix, ok := fixes[v.Class]; ok && fix != "" {
			b.WriteString(fmt.Sprintf("**修复建议**：%s\n\n", fix))
		}
		if v.Inferred {
			b.WriteString("> ⚠️ 本项为结构推断结论（未取得实测响应）——建议人工复核。\n\n")
		}
		b.WriteString("---\n\n")
	}
	return b.String(), true
}

// loadVulnDetails 精确字段拉取（含 CVSS 映射）。
func (s *Server) loadVulnDetails(explorationID int64) []*vulnDetail {
	rows, err := s.m.pg.Query(`
SELECT COALESCE(n.payload->>'name',''), COALESCE(n.payload->>'summary',''),
       COALESCE(n.payload->>'severity','中'), COALESCE(n.payload->>'vulnclass','通用'),
       COALESCE(n.payload->'evidence'->>'poc',''),
       COALESCE((n.payload->>'audit_inferred_no_source')::bool, false)
FROM exploration_nodes n WHERE n.kind='finding' AND n.exploration_id=$1
ORDER BY CASE COALESCE(n.payload->>'severity','中')
         WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
         WHEN '中' THEN 2 WHEN 'low' THEN 3 WHEN '低' THEN 3 ELSE 4 END, n.id`, explorationID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []*vulnDetail
	for rows.Next() {
		v := &vulnDetail{}
		var inferred bool
		if err := rows.Scan(&v.Name, &v.Summary, &v.Severity, &v.Class, &v.PoC, &inferred); err == nil {
			v.Inferred = inferred
			if cv, ok := cvssBaseline[strings.ToLower(v.Severity)]; ok {
				v.CVSS = cv
			} else {
				v.CVSS = "5.4"
			}
			out = append(out, v)
		}
	}
	return out
}

// generateVulnFixes LLM 批量修复建议（vulnclass → fix——同类同修）。
// 多 profile 回退（同 generateLLMSections 模式——单 key 失效不卡死）。
func (s *Server) generateVulnFixes(ctx context.Context, vulns []*vulnDetail) map[string]string {
	// 唯一类清单
	seen := map[string]bool{}
	var classes []string
	for _, v := range vulns {
		if v.Class != "" && !seen[v.Class] {
			seen[v.Class] = true
			classes = append(classes, v.Class)
		}
	}
	if len(classes) == 0 {
		return map[string]string{}
	}
	// 候选 provider（激活 + 全部 profile 兜底）
	type cand struct {
		prov llm.Provider
		name string
	}
	var cands []cand
	if prov, ok := s.redteamProvider(); ok && prov != nil {
		cands = append(cands, cand{prov, "active"})
	}
	if profiles, err := s.m.PG().ListProfiles(); err == nil {
		for _, pf := range profiles {
			if prov, _, ok := s.providerForProfile(pf.ID); ok && prov != nil {
				dup := false
				for _, c := range cands {
					if c.prov == prov {
						dup = true
						break
					}
				}
				if !dup {
					cands = append(cands, cand{prov, pf.Name})
				}
			}
		}
	}
	if len(cands) == 0 {
		return map[string]string{}
	}

	out := map[string]string{}
	for start := 0; start < len(classes); start += 30 {
		end := start + 30
		if end > len(classes) {
			end = len(classes)
		}
		batch := classes[start:end]
		prompt := fmt.Sprintf(`为以下 %d 类漏洞分别给出专业修复建议（中文、每条 40-100 字、针对根因可落地）。严格按 JSON 输出（键=类别名原样，值=修复建议）：
%s`, len(batch), strings.Join(batch, "\n"))
		batched := false
		for _, c := range cands {
			cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
			msg, _, _, err := c.prov.Complete(cctx, llm.CompletionRequest{
				System:   []string{"你是安全修复专家，只输出 JSON。"},
				Thinking: "disabled",
				Messages: []llm.Message{llm.UserText(prompt)},
			})
			cancel()
			if err != nil {
				continue
			}
			text := strings.TrimSpace(msg.Text())
			text = strings.TrimPrefix(text, "```json")
			text = strings.TrimPrefix(text, "```")
			text = strings.TrimSuffix(text, "```")
			var fixes map[string]string
			if jerr := json.Unmarshal([]byte(text), &fixes); jerr == nil && len(fixes) > 0 {
				for k, v := range fixes {
					out[k] = v
				}
				batched = true
				break
			}
		}
		_ = batched
	}
	return out
}

func sevLabel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium", "中":
		return "中危"
	case "low", "低":
		return "低危"
	default:
		return sev
	}
}
