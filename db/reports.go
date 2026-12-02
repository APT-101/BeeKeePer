package db

// =====================================================================
// 报告管理（A1 · 审计能力 → 平台交付物）
//
// 从探索图（findings/facts）生成结构化安全报告并持久化。报告类型：
// pentest（渗透测试）/ code_audit（代码审计）/ infra_scan（AI 基础设施）/
// summary（任务总结）。markdown 为原生格式（导出/预览共用），content
// 存结构化元数据（严重度分布/来源统计/生成参数）。
// =====================================================================

import (
	"database/sql"
	"encoding/json"
	"time"
)

const reportsSchema = `
CREATE TABLE IF NOT EXISTS reports (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL,
    exploration_id  BIGINT NOT NULL,
    report_type     TEXT NOT NULL DEFAULT 'pentest',
    title           TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'ready',
    content         JSONB,
    markdown        TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reports_task ON reports(task_id);
CREATE INDEX IF NOT EXISTS idx_reports_exploration ON reports(exploration_id);
`

// EnsureReportsTable creates the reports table if absent.
func (d *DB) EnsureReportsTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(reportsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// Report is one generated deliverable document.
type Report struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	ExplorationID int64           `json:"exploration_id"`
	ReportType    string          `json:"report_type"`
	Title         string          `json:"title"`
	Status        string          `json:"status"`
	Content       json.RawMessage `json:"content,omitempty"`
	Markdown      string          `json:"markdown,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// CreateReport persists a generated report; returns the new id.
func (d *DB) CreateReport(r *Report) (int64, error) {
	var id int64
	err := d.QueryRow(
		`INSERT INTO reports (task_id, exploration_id, report_type, title, status, content, markdown)
		 VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		r.TaskID, r.ExplorationID, r.ReportType, r.Title, r.Status, r.Content, r.Markdown,
	).Scan(&id)
	return id, err
}

// ListReportsByTask returns reports for a task (newest first).
func (d *DB) ListReportsByTask(taskID int64) ([]*Report, error) {
	rows, err := d.Query(
		`SELECT id, task_id, exploration_id, report_type, title, status, content, created_at, updated_at
		 FROM reports WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Report
	for rows.Next() {
		r := &Report{}
		var content sql.RawBytes
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ExplorationID, &r.ReportType, &r.Title,
			&r.Status, &content, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if content != nil {
			r.Content = json.RawMessage(content)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetReport loads one report (full row incl. markdown).
func (d *DB) GetReport(id int64) (*Report, error) {
	r := &Report{}
	err := d.QueryRow(
		`SELECT id, task_id, exploration_id, report_type, title, status, content, markdown, created_at, updated_at
		 FROM reports WHERE id=$1`, id).
		Scan(&r.ID, &r.TaskID, &r.ExplorationID, &r.ReportType, &r.Title,
			&r.Status, &r.Content, &r.Markdown, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// DeleteReport removes one report.
func (d *DB) DeleteReport(id int64) error {
	_, err := d.Exec(`DELETE FROM reports WHERE id=$1`, id)
	return err
}
