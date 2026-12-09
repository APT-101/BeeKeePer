package server

// Windows 动态轨文件分发：worker 经 token 认证从控制台下载目标文件
// （任务上传的 exe/安装包）到 Windows 机器本地——静态分析完成后的
// 层三动态验证前置（目标程序先到位才能安装运行）。

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// GET /api/mobile/file?token=xx&path=tasks/329/uploads/CabinetTool.exe
// path 相对数据目录（必须以 tasks/ 开头，防穿越）；token 与队列端点同机制。
func (s *Server) mobileFileHTTP(w http.ResponseWriter, r *http.Request) {
	if s.mobileBridgeToken() == "" || r.URL.Query().Get("token") != s.mobileBridgeToken() {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rel := filepath.Clean(strings.TrimPrefix(filepath.ToSlash(r.URL.Query().Get("path")), "/"))
	if rel == "." || strings.HasPrefix(rel, "..") || !strings.HasPrefix(rel, "tasks/") {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	abs := filepath.Join(s.m.dir, filepath.FromSlash(rel))
	f, err := os.Open(abs)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.Error(w, "not a file", http.StatusBadRequest)
		return
	}
	name := filepath.Base(abs)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, st.ModTime(), f)
}
