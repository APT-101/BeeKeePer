package agent

// scan_source_sinks —— 源码→运行时桥第一环（Xalgorix security-audit-skill 借鉴）。
//
// 确定性扫描源码树的危险 sink（per 语言 curated 模式），输出结构化 sink 清单
// （file:line + 漏洞类 + 命中代码行）。为什么重要：黑盒侦察发现路由；白盒 sink
// 发现路由背后的**危险代码**。桥接两者——"handlers.py:42 有 os.system 调用；
// 找到到达它的路由并在活目标上证明 RCE"——是拿到高严重级类（RCE/SQLi/SSTI/
// 反序列化）的关键，纯黑盒测试会漏掉。
//
// 输出为结构化清单（agent 据此建 fact/切片线索/桥接路由发现）——不自动落 finding
// （sink ≠ 漏洞；需要 agent 做可达性与可达路由分析）。
// maxSinkSeed 上限防止大代码库淹没账本。

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// SinkPattern 一个危险 sink 模式（漏洞类 + 编译好的正则）。
type SinkPattern struct {
	Class string
	Re    *regexp.Regexp
}

// sinkPatterns 按语言的 curated 危险 sink 模式（与 injection.md 技术面对应）。
var sinkPatterns = map[string][]SinkPattern{
	"python": {
		{Class: "rce", Re: regexp.MustCompile(`os\.system\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`os\.popen\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`subprocess\.(run|call|Popen|check_output|check_call)\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`\beval\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`\bexec\s*\(`)},
		{Class: "deserialization", Re: regexp.MustCompile(`pickle\.loads?\s*\(`)},
		{Class: "deserialization", Re: regexp.MustCompile(`yaml\.load\s*\(`)},
		{Class: "ssti", Re: regexp.MustCompile(`render_template_string\s*\(`)},
		{Class: "sqli", Re: regexp.MustCompile(`\.(execute|executemany)\s*\(\s*f?["'][^"']*(SELECT|INSERT|UPDATE|DELETE)`)},
		{Class: "sqli", Re: regexp.MustCompile(`\.(execute|executemany)\s*\([^,)]*[%+]`)},
		{Class: "ssrf", Re: regexp.MustCompile(`requests\.(get|post|put|delete)\s*\(\s*(f["']|[^,)]*\+)`)},
	},
	"go": {
		{Class: "rce", Re: regexp.MustCompile(`exec\.Command\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`exec\.CommandContext\s*\(`)},
		{Class: "ssti", Re: regexp.MustCompile(`template\.New\s*\([^)]*\)\.(Parse|Funcs)\s*\(`)},
		{Class: "sqli", Re: regexp.MustCompile(`\.(Query|QueryRow|Exec)\s*\(\s*(fmt\.Sprintf|[^,)]*\+)`)},
		{Class: "ssrf", Re: regexp.MustCompile(`http\.(NewRequest|Get|Post)\s*\(\s*[^,)]*\+`)},
	},
	"java": {
		{Class: "rce", Re: regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`new\s+ProcessBuilder\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`ScriptEngine\w*\.eval\s*\(`)},
		{Class: "deserialization", Re: regexp.MustCompile(`ObjectInputStream\s*\(`)},
		{Class: "sqli", Re: regexp.MustCompile(`(createStatement|prepareStatement)\s*\(\s*[^)]*(\+|format|MessageFormat)`)},
	},
	"php": {
		{Class: "rce", Re: regexp.MustCompile(`\b(eval|assert)\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(`)},
		{Class: "deserialization", Re: regexp.MustCompile(`\bunserialize\s*\(`)},
		{Class: "sqli", Re: regexp.MustCompile(`mysqli_query\s*\(\s*[^,]*(\.\s*\$|\$\w+\s*\.)`)},
		{Class: "ssti", Re: regexp.MustCompile(`\bcreate_function\s*\(`)},
	},
	"javascript": {
		{Class: "rce", Re: regexp.MustCompile(`child_process\.(exec|execSync|spawn|spawnSync)\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`\beval\s*\(`)},
		{Class: "rce", Re: regexp.MustCompile(`new\s+Function\s*\(`)},
		{Class: "ssti", Re: regexp.MustCompile(`vm\.(runIn\w+Context|compileFunction)\s*\(`)},
	},
}

// extLanguage 文件扩展名 → 语言。
func extLanguage(ext string) string {
	switch strings.ToLower(ext) {
	case ".py":
		return "python"
	case ".go":
		return "go"
	case ".java":
		return "java"
	case ".php":
		return "php"
	case ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs":
		return "javascript"
	}
	return ""
}

// skipDirsSink 排除的目录（依赖/产物——不扫）。
var skipDirsSink = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "dist": true,
	"build": true, "__pycache__": true, ".venv": true, "venv": true,
	"target": true, ".next": true, "out": true, "webui": true,
}

// SinkHit 一个 sink 命中。
type SinkHit struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Class    string `json:"class"`
	Lang     string `json:"lang"`
	CodeLine string `json:"code_line"`
}

func (t *ToolSet) scanSourceSinksTool() actool.CoreTool {
	return readTool(
		"scan_source_sinks",
		"源码→运行时桥第一环：对源码树做**确定性危险 sink 扫描**（per 语言 curated 模式，零 LLM 成本）——"+
			"输出结构化 sink 清单（file:line + 漏洞类 + 命中行）。用途：与 code_inventory 的路由清单桥接"+
			"（sink 所在文件 ↔ 哪些路由可达它），桥接后对可达 sink 的路由做深挖切片——"+
			"高严重级类（RCE/SQLi/SSTI/反序列化）的确定性入口。源码树路径来自本任务的克隆"+
			"（如任务数据目录）。上限 40 条防淹没。",
		obj(map[string]any{
			"source_dir": map[string]any{
				"type":        "string",
				"description": "源码树根目录（本任务克隆的位置——如任务数据目录下的仓库路径）",
			},
			"lang": map[string]any{
				"type":        "string",
				"description": "可选：只扫指定语言（python/go/java/php/javascript）——缺省扫全部支持语言",
			},
			"limit": map[string]any{"type": "integer", "description": "可选：最多返回条数（默认 40）"},
		}, "source_dir"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SourceDir string `json:"source_dir"`
				Lang      string `json:"lang"`
				Limit     int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			root := strings.TrimSpace(a.SourceDir)
			if root == "" {
				return actool.Errorf("source_dir 必填（源码树根目录）"), nil
			}
			info, err := os.Stat(root)
			if err != nil || !info.IsDir() {
				return actool.Errorf("source_dir 不是可访问目录: " + root), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 40
			}
			if limit > 200 {
				limit = 200
			}
			langFilter := strings.ToLower(strings.TrimSpace(a.Lang))
			if langFilter != "" && sinkPatterns[langFilter] == nil {
				return actool.Errorf("lang 不支持（允许：python/go/java/php/javascript）"), nil
			}

			hits := []SinkHit{}
			scannedFiles := 0
			err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil // 跳过不可访问的子树
				}
				name := d.Name()
				if d.IsDir() {
					if skipDirsSink[name] || strings.HasPrefix(name, ".") {
						if path != root {
							return filepath.SkipDir
						}
					}
					return nil
				}
				ext := filepath.Ext(name)
				lang := extLanguage(ext)
				if lang == "" {
					return nil
				}
				if langFilter != "" && lang != langFilter {
					return nil
				}
				if info2, err2 := d.Info(); err2 != nil || info2.Size() > 2*1024*1024 {
					return nil // 跳过超大文件
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				scannedFiles++
				rel, relErr := filepath.Rel(root, path)
				if relErr != nil {
					rel = path
				}
				langPats := sinkPatterns[lang]
				for ln, line := range strings.Split(string(data), "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
						continue // 注释行不报
					}
					for _, p := range langPats {
						if p.Re.MatchString(line) {
							code := line
							if len(code) > 160 {
								code = code[:160]
							}
							hits = append(hits, SinkHit{
								File: filepath.ToSlash(rel), Line: ln + 1,
								Class: p.Class, Lang: lang, CodeLine: strings.TrimSpace(code),
							})
							break // 一行一个命中即可（避免同行多模式重复计数）
						}
					}
					if len(hits) >= limit {
						return filepath.SkipAll
					}
				}
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sort.Slice(hits, func(i, j int) bool {
				if hits[i].Class != hits[j].Class {
					return hits[i].Class < hits[j].Class
				}
				return hits[i].File < hits[j].File
			})
			byClass := map[string]int{}
			for _, h := range hits {
				byClass[h.Class]++
			}
			res := map[string]any{
				"source_dir":    root,
				"scanned_files": scannedFiles,
				"total_hits":    len(hits),
				"by_class":      byClass,
				"sinks":         hits,
				"note": "sink ≠ 漏洞——需要桥接路由可达性（code_inventory 路由 ↔ sink 所在文件）与人工/动态确认。" +
					"建议：对可达 sink 的路由创建深挖切片；每个确认的 sink 链路 report_finding（file:line + source→sink 数据流作 evidence）。",
			}
			out, err := jsonResult(res)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out, nil
		},
	)
}
