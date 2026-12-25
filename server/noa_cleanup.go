package server

// noa 压缩归档清理（M4 收尾小账）：
//
// noa 开启时每个 worker/planner 会话会把被压缩的原文归档到
// <dataDir>/noa/<sessionID>/tierN/*.md + state.json，长期运行会持续累积。
// 这里在启动时 + 每日一次，删除「最近 noaArchiveRetention 天没有任何写入」的会话目录；
// 仍在跑 / 近期用过的会话（目录内文件有近期 mtime）不受影响。

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"time"
)

const noaArchiveRetention = 30 * 24 * time.Hour

// StartNoaArchiveCleanup 启动后台清理（启动即扫一次，之后每 24h 一次；ctx 取消即退出）。
func (s *Server) StartNoaArchiveCleanup(ctx context.Context) {
	if s == nil || s.dataDir() == "" {
		return
	}
	root := filepath.Join(s.dataDir(), "noa")
	if _, err := os.Stat(root); err != nil {
		return // 从未启用过 noa —— 不建目录
	}
	go func() {
		if n := cleanupNoaRoot(root, noaArchiveRetention, time.Now()); n > 0 {
			log.Printf("[noa-cleanup] 启动清理：删除 %d 个过期会话归档", n)
		}
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n := cleanupNoaRoot(root, noaArchiveRetention, time.Now()); n > 0 {
					log.Printf("[noa-cleanup] 每日清理：删除 %d 个过期会话归档", n)
				}
			}
		}
	}()
}

// cleanupNoaRoot 删除 root 下「最近一次写入早于 now-olderThan」的会话目录，返回删除个数。
// 任何 IO 错误都只会跳过该目录（best-effort，绝不 panic/中断）。
func cleanupNoaRoot(root string, olderThan time.Duration, now time.Time) int {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		newest := dirNewestModTime(dir)
		if newest.IsZero() || now.Sub(newest) < olderThan {
			continue
		}
		if err := os.RemoveAll(dir); err == nil {
			removed++
			log.Printf("[noa-cleanup] removed %s (last write %s)", dir, newest.Format(time.RFC3339))
		} else {
			log.Printf("[noa-cleanup] remove %s: %v", dir, err)
		}
	}
	return removed
}

// dirNewestModTime 返回目录树（含文件）里最新的 mtime；读不到时返回零值。
func dirNewestModTime(dir string) time.Time {
	var newest time.Time
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, ierr := d.Info()
		if ierr == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest
}
