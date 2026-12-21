package db

// asset_collections 账本（资产收集中心 P1）：
// 每次收集运行的审计——source 归因 / 参数 / 产出计数 / 资产 ID 列表。
// 启动迁移由 schema.sql 幂等执行（CREATE IF NOT EXISTS）。

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// AssetCollection 是一次收集运行的账本行。
type AssetCollection struct {
	ID         int64
	Source     string // cloud_aliyun|cloud_tencent|subdomain_enum|manual_import|connector:*
	Params     json.RawMessage
	CreatedBy  string
	Discovered int
	Updated    int
	AssetIDs   []int64
	StartedAt  time.Time
	FinishedAt *time.Time
}

// StartAssetCollection 登记收集开始（返回账本 ID）。
func (s *AssetStore) StartAssetCollection(ctx context.Context, source, createdBy string, params json.RawMessage) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO asset_collections (source, params, created_by) VALUES ($1, $2, $3) RETURNING id`,
		source, params, createdBy).Scan(&id)
	return id, err
}

// FinishAssetCollection 写回收集结果（结束时间 + 计数 + 资产 ID）。
func (s *AssetStore) FinishAssetCollection(ctx context.Context, id int64, discovered, updated int, assetIDs []int64) error {
	if assetIDs == nil {
		assetIDs = []int64{}
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE asset_collections SET discovered=$2, updated=$3, asset_ids=$4, finished_at=now() WHERE id=$1`,
		id, discovered, updated, assetIDs)
	return err
}

// ListAssetCollections 账本列表（近 limit 条，新在前）。
func (s *AssetStore) ListAssetCollections(ctx context.Context, limit int) ([]*AssetCollection, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source, params, created_by, discovered, updated, asset_ids, started_at, finished_at
		FROM asset_collections ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AssetCollection
	for rows.Next() {
		c := &AssetCollection{}
		var params []byte
		var ids string // Postgres BIGINT[] 以 "{1,2}" 文本返回——pq 驱动无数组绑定
		if err := rows.Scan(&c.ID, &c.Source, &params, &c.CreatedBy, &c.Discovered, &c.Updated, &ids, &c.StartedAt, &c.FinishedAt); err != nil {
			return nil, err
		}
		c.Params = json.RawMessage(params)
		c.AssetIDs = parseBigIntArray(ids)
		out = append(out, c)
	}
	return out, rows.Err()
}

// parseBigIntArray "{1,2,3}" → []int64（Postgres 数组文本形态解析）。
func parseBigIntArray(s string) []int64 {
	s = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(s), "}"), "{")
	if s == "" || s == "NULL" {
		return []int64{}
	}
	parts := strings.Split(s, ",")
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
			out = append(out, n)
		}
	}
	return out
}
