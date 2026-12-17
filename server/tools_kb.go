package server

// 知识库检索（P0 文件版）：knowledge/ 目录 markdown 的确定性检索。
// 设计：docs/plans/知识库架构设计_v0.1.md §3（P0 轻量版——skills/ 模式泛化）。
// 目录结构：knowledge/{cve,technique,honeypot,stack}/<标题>.md——子目录即 kind，
// 文件名即标题。检索：关键词命中文件名/正文，按命中数排序返回 top-N 摘要。
// 更新通道：① git 仓库同步（knowledge/ 即 git 管理）② 人工直接编辑（P0 无 DB 治理流）。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// wireKBSearchHook 设置 agent 的 KB 参考注入钩子（P4 深度集成）：intent 摘要
// 关键词 → 本地知识库检索 → 相关条目参考文本（有界 ~1KB——标题+路径，详情
// 由 agent 按需 kb_search）。worker 领取意图时自动携带相关知识参考。
func (s *Server) wireKBSearchHook() {
	agent.KBSearchHook = func(query string) string {
		entries, err := s.kbSearchFiles(query, "", 3)
		if err != nil || len(entries) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteString("【知识库参考（与本意图相关的已知知识——详情 kb_search 检索）】\n")
		for _, e := range entries {
			b.WriteString(fmt.Sprintf("- [%s] %s (knowledge/%s)\n", e.Kind, e.Title, e.Path))
		}
		return b.String()
	}
}

// kbDir 返回知识库根目录（knowledgeDir——部署侧 git 管理）。
func (s *Server) kbDir() string {
	return s.knowledgeDir
}

// kbEntry 是一条知识文件检索结果。
type kbEntry struct {
	Path    string `json:"path"`    // 相对 knowledge/ 的路径（cve/xxx.md）
	Kind    string `json:"kind"`    // 子目录名：cve|technique|honeypot|stack
	Title   string `json:"title"`   // 文件名（去 .md）
	Snippet string `json:"snippet"` // 正文前 400 字符（检索摘要）
	Score   int    `json:"score"`   // 命中数（文件名命中 ×3 + 正文命中）
}

// kbTools 返回知识库工具族（hostTools 注入，默认对 planner/worker 可见）。
func (s *Server) kbTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolKBSearch()}
}

// toolKBSearch 知识检索工具——确定性文件检索（非 LLM 生成）。
func (s *Server) toolKBSearch() actool.CoreTool {
	return roTool("kb_search", "检索本地知识库（knowledge/ 目录：cve/technique/honeypot/stack 分类 markdown）。遇到新技术栈、新漏洞类、未知组件、CVE 编号或疑似蜜罐特征时先检索已知知识——命中则按条目的验证方法与已知弱点推进评估；未命中再按常规方法评估。query 为空格分隔关键词（支持 CVE 编号/组件名/技术栈名/中文）。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "空格分隔的检索关键词，如 'django 任意文件读取' 或 'CVE-2026-1234'"},
				"kind":  map[string]any{"type": "string", "description": "可选过滤：cve|technique|honeypot|stack"},
				"limit": map[string]any{"type": "integer", "description": "返回条数上限，默认 5"},
			},
			"required": []string{"query"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Query string `json:"query"`
				Kind  string `json:"kind"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			req.Query = strings.TrimSpace(req.Query)
			if req.Query == "" {
				return actool.Errorf("query 不能为空"), nil
			}
			if req.Limit <= 0 || req.Limit > 10 {
				req.Limit = 5
			}
			entries, err := s.kbSearchFiles(req.Query, req.Kind, req.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("检索失败: %v", err)), nil
			}
			if len(entries) == 0 {
				return actool.Text("知识库未命中。该情境按常规方法评估（结果即实战知识——评估完成后可沉淀为知识条目）。"), nil
			}
			var b strings.Builder
			b.WriteString(fmt.Sprintf("知识库命中 %d 条：\n\n", len(entries)))
			for _, e := range entries {
				b.WriteString(fmt.Sprintf("### [%s] %s\n路径: knowledge/%s\n%s\n\n", e.Kind, e.Title, e.Path, e.Snippet))
			}
			return actool.Text(b.String()), nil
		})
}

// kbSearchFiles 扫描 knowledge/ 目录：关键词命中文件名（×3 权重）与正文，排序取 top-N。
func (s *Server) kbSearchFiles(query, kind string, limit int) ([]kbEntry, error) {
	root := s.kbDir()
	if _, err := os.Stat(root); err != nil {
		return nil, nil // 目录不存在 = 空知识库（首次部署未同步）
	}
	keywords := strings.Fields(strings.ToLower(query))
	var entries []kbEntry
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".md") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		parts := strings.SplitN(rel, string(filepath.Separator), 2)
		if len(parts) != 2 {
			return nil // 顶层散文件跳过（约定必须子目录分类）
		}
		k := parts[0]
		if kind != "" && !strings.EqualFold(k, kind) {
			return nil
		}
		title := strings.TrimSuffix(parts[1], ".md")
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		content := strings.ToLower(string(data))
		score := 0
		for _, kw := range keywords {
			if strings.Contains(strings.ToLower(title), kw) {
				score += 3
			}
			if strings.Contains(content, kw) {
				score += 1
			}
		}
		if score == 0 {
			return nil
		}
		snippet := string(data)
		snippet = strings.ReplaceAll(snippet, "\r", "")
		if len(snippet) > 400 {
			snippet = snippet[:400] + "…"
		}
		entries = append(entries, kbEntry{
			Path:    filepath.ToSlash(rel),
			Kind:    k,
			Title:   title,
			Snippet: snippet,
			Score:   score,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Score > entries[j].Score })
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}

// kbLineMatch KB 蜜罐特征对单行的命中判定（deception 观测累积用——KB 特征
// 命中的行与内置正则命中的行同为诱饵证据）。
func kbLineMatch(patterns []string, line string) bool {
	for _, pat := range patterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// kbHoneypotPatterns 加载 knowledge/honeypot/*.md 中的诱饵特征行（deception 信号文件化）。
// 约定：正文以 `- ` 开头且含正则语法的行视为特征模式（每行一条）；
// 文件其余内容为给 agent 看的说明（不参与编译）。
// 信号库迭代：新增特征 = 编辑 markdown 文件加一行（不迭代代码）。
func (s *Server) kbHoneypotPatterns() []string {
	var patterns []string
	root := filepath.Join(s.kbDir(), "honeypot")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(root, e.Name()))
		if rerr != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
			if !strings.HasPrefix(line, "`") || !strings.HasSuffix(line, "`") || len(line) < 3 {
				continue // 只取反引号包裹的行（显式声明为模式，避免误编译说明文字）
			}
			pat := strings.Trim(line, "`")
			if pat == "" {
				continue
			}
			if _, err := regexp.Compile("(?i)" + pat); err != nil {
				continue // 不可编译的模式跳过（不 fail 整体）
			}
			patterns = append(patterns, "(?i)"+pat)
		}
	}
	return patterns
}
