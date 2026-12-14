package agent

// scan_source_sinks 端到端测试：
// ① 固定 fixture（已知 sink 的构造文件）→ 确定性断言
// ② 自指扫描（BeeKeePer 自己的 agent 源码）→ 真实效能验证

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceSinksFixture(t *testing.T) {
	dir := t.TempDir()
	// Python 文件：三个已知 sink + 一个注释行（不报）+ 干净行
	py := `import os
import pickle
# os.system("注释里的 sink 不应命中")
def run(cmd):
    os.system(cmd)
def load(data):
    return pickle.loads(data)
def render(name):
    from flask import render_template_string
    return render_template_string(name)
def safe():
    return "clean"
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(py), 0644); err != nil {
		t.Fatal(err)
	}
	// Go 文件：exec.Command
	goSrc := `package main
import "os/exec"
func runIt() {
	exec.Command("sh", "-c", "ls")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goSrc), 0644); err != nil {
		t.Fatal(err)
	}
	// node_modules 内的文件（应跳过）
	nm := filepath.Join(dir, "node_modules", "pkg")
	if err := os.MkdirAll(nm, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nm, "evil.js"), []byte("eval(input)"), 0644); err != nil {
		t.Fatal(err)
	}

	ts := &ToolSet{}
	tool := ts.scanSourceSinksTool()
	args, _ := json.Marshal(map[string]any{"source_dir": dir})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var out struct {
		TotalHits    int             `json:"total_hits"`
		ScannedFiles int             `json:"scanned_files"`
		ByClass      map[string]int  `json:"by_class"`
		Sinks        []SinkHit       `json:"sinks"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v; raw=%s", err, res.Flatten())
	}
	if out.ScannedFiles != 2 {
		t.Errorf("scanned_files = %d, want 2（node_modules 跳过）", out.ScannedFiles)
	}
	// 期望命中：os.system(rce) / pickle.loads(deser) / render_template_string(ssti) / exec.Command(rce) = 4
	if out.TotalHits != 4 {
		t.Errorf("total_hits = %d, want 4:\n", out.TotalHits)
		for _, s := range out.Sinks {
			t.Errorf("  %s:%d [%s]", s.File, s.Line, s.Class)
		}
	}
	if out.ByClass["rce"] != 2 {
		t.Errorf("by_class[rce] = %d, want 2（os.system + exec.Command）", out.ByClass["rce"])
	}
	if out.ByClass["deserialization"] != 1 {
		t.Errorf("by_class[deserialization] = %d, want 1", out.ByClass["deserialization"])
	}
	if out.ByClass["ssti"] != 1 {
		t.Errorf("by_class[ssti] = %d, want 1", out.ByClass["ssti"])
	}
	// 注释行不应命中（os.system 在注释里）
	for _, s := range out.Sinks {
		if s.Line == 3 {
			t.Errorf("注释行被误命中: %+v", s)
		}
	}
}

func TestSourceSinksValidation(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.scanSourceSinksTool()
	// 缺 source_dir
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "source_dir 必填") {
		t.Errorf("缺 source_dir 应提示:\n%s", res.Flatten())
	}
	// 不存在的目录
	res2, err := tool.Call(context.Background(), json.RawMessage(`{"source_dir": "/nonexistent/xyz"}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(res2.Flatten(), "不是可访问目录") {
		t.Errorf("不存在目录应提示:\n%s", res2.Flatten())
	}
	// 不支持的语言
	res3, err := tool.Call(context.Background(), json.RawMessage(`{"source_dir": ".", "lang": "ruby"}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(res3.Flatten(), "lang 不支持") {
		t.Errorf("不支持语言应提示:\n%s", res3.Flatten())
	}
}

// 自指扫描：BeeKeePer 自己的 agent 源码——真实代码库的效能验证。
func TestSourceSinksSelfScan(t *testing.T) {
	dir := `D:\Tools\ARTEX-main\agent`
	if _, err := os.Stat(dir); err != nil {
		t.Skip("本机源码树不存在")
	}
	ts := &ToolSet{}
	tool := ts.scanSourceSinksTool()
	args, _ := json.Marshal(map[string]any{"source_dir": dir, "lang": "go"})
	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	var out struct {
		TotalHits    int            `json:"total_hits"`
		ScannedFiles int            `json:"scanned_files"`
		ByClass      map[string]int `json:"by_class"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.ScannedFiles < 20 {
		t.Errorf("扫描文件数异常少: %d", out.ScannedFiles)
	}
	// BeeKeePer 的 agent 代码有 os/exec.Command（win_exec 等工具真实调用）
	if out.ByClass["rce"] < 1 {
		t.Errorf("自扫应命中 rce 类（exec.Command 等）: %v", out.ByClass)
	}
	t.Logf("自扫结果: files=%d hits=%d by_class=%v", out.ScannedFiles, out.TotalHits, out.ByClass)
}
