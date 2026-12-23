package db

// 报告交付模块（P2 新增）：docx 模板库 + 报告实例。
// 与 db/reports.go（旧 markdown 在线报告 Report）并存——
// 本文件是 docx 交付物域：ReportTemplate（母版）/ ReportDocx（生成实例）。

import (
	"context"
	"encoding/json"
	"time"
)

// ReportTemplate docx 母版模板。
type ReportTemplate struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Category     string          `json:"category"`
	Description  string          `json:"description"`
	FilePath     string          `json:"file_path"`
	Placeholders json.RawMessage `json:"placeholders,omitempty"`
	CreatedBy    string          `json:"created_by,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// ReportDocx docx 报告实例（区别于旧 markdown Report）。
// TaskName/TaskGoal 由 ListReportDocx LEFT JOIN tasks 填充（全局归档视图用）。
type ReportDocx struct {
	ID         int64           `json:"id"`
	TaskID     *int64          `json:"task_id,omitempty"`
	TemplateID *int64          `json:"template_id,omitempty"`
	CompanyID  *int64          `json:"company_id,omitempty"`
	Title      string          `json:"title"`
	FilePath   string          `json:"file_path"`
	Params     json.RawMessage `json:"params,omitempty"`
	CreatedBy  string          `json:"created_by,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	TaskName   string          `json:"task_name,omitempty"`
	TaskGoal   string          `json:"task_goal,omitempty"`
}

// ReportStore docx 交付域 Store。
type ReportStore struct {
	db *DB
}

// Reports 返回 ReportStore。
func (d *DB) Reports() *ReportStore { return &ReportStore{db: d} }

// CreateReportTemplate 插入模板元数据（file_path 由调用方先落盘后传入）。
func (s *ReportStore) CreateReportTemplate(ctx context.Context, t *ReportTemplate) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO report_templates (name, category, description, file_path, placeholders, created_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (category, name) DO UPDATE SET
    description = EXCLUDED.description,
    file_path = EXCLUDED.file_path,
    placeholders = EXCLUDED.placeholders,
    updated_at = now()
RETURNING id`,
		t.Name, t.Category, t.Description, t.FilePath, t.Placeholders, t.CreatedBy).Scan(&id)
	return id, err
}

// ListReportTemplates 模板列表（category 可空=全部）。
func (s *ReportStore) ListReportTemplates(ctx context.Context, category string) ([]*ReportTemplate, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, category, description, file_path, placeholders, created_by, created_at, updated_at
FROM report_templates
WHERE ($1 = '' OR category = $1)
ORDER BY category, id`, category)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ReportTemplate
	for rows.Next() {
		t := &ReportTemplate{}
		var ph []byte
		if err := rows.Scan(&t.ID, &t.Name, &t.Category, &t.Description, &t.FilePath, &ph, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		if ph != nil {
			t.Placeholders = json.RawMessage(ph)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetReportTemplate 按 id 取模板。
func (s *ReportStore) GetReportTemplate(ctx context.Context, id int64) (*ReportTemplate, error) {
	t := &ReportTemplate{}
	var ph []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, name, category, description, file_path, placeholders, created_by, created_at, updated_at
FROM report_templates WHERE id = $1`, id).Scan(
		&t.ID, &t.Name, &t.Category, &t.Description, &t.FilePath, &ph, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if ph != nil {
		t.Placeholders = json.RawMessage(ph)
	}
	return t, nil
}

// DeleteReportTemplate 删模板（文件由调用方删）。
func (s *ReportStore) DeleteReportTemplate(ctx context.Context, id int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM report_templates WHERE id = $1`, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateReportDocx 插入报告实例。
func (s *ReportStore) CreateReportDocx(ctx context.Context, r *ReportDocx) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO report_docx (task_id, template_id, company_id, title, file_path, params, created_by)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		r.TaskID, r.TemplateID, r.CompanyID, r.Title, r.FilePath, r.Params, r.CreatedBy).Scan(&id)
	return id, err
}

// ListReportDocx 报告列表（taskID 0=全部；limit 新在前）。
// LEFT JOIN tasks 带任务名/目标（报告管理页全局归档视图——用户可读的任务标识）。
func (s *ReportStore) ListReportDocx(ctx context.Context, taskID int64, limit int) ([]*ReportDocx, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.task_id, r.template_id, r.company_id, r.title, r.file_path, r.params, r.created_by, r.created_at,
       COALESCE(t.name, ''), COALESCE(t.goal, '')
FROM report_docx r
LEFT JOIN tasks t ON t.id = r.task_id
WHERE ($1 = 0 OR r.task_id = $1)
ORDER BY r.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ReportDocx
	for rows.Next() {
		r := &ReportDocx{}
		var params []byte
		if err := rows.Scan(&r.ID, &r.TaskID, &r.TemplateID, &r.CompanyID, &r.Title, &r.FilePath, &params, &r.CreatedBy, &r.CreatedAt, &r.TaskName, &r.TaskGoal); err != nil {
			return nil, err
		}
		if params != nil {
			r.Params = json.RawMessage(params)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetReportDocx 按 id 取报告。
func (s *ReportStore) GetReportDocx(ctx context.Context, id int64) (*ReportDocx, error) {
	r := &ReportDocx{}
	var params []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, task_id, template_id, company_id, title, file_path, params, created_by, created_at
FROM report_docx WHERE id = $1`, id).Scan(
		&r.ID, &r.TaskID, &r.TemplateID, &r.CompanyID, &r.Title, &r.FilePath, &params, &r.CreatedBy, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	if params != nil {
		r.Params = json.RawMessage(params)
	}
	return r, nil
}

// DeleteReportDocx 删报告（文件由调用方删）。
func (s *ReportStore) DeleteReportDocx(ctx context.Context, id int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM report_docx WHERE id = $1`, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CompanyReportMeta 企业报告扩展元信息读写。
func (s *ReportStore) SetCompanyReportMeta(ctx context.Context, companyID int64, meta json.RawMessage) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE companies SET report_meta = $2, updated_at = now() WHERE id = $1`, companyID, meta)
	return err
}

// CompanyReportMeta 读取（空对象=未配置）。
func (s *ReportStore) CompanyReportMeta(ctx context.Context, companyID int64) (json.RawMessage, error) {
	var meta []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT report_meta FROM companies WHERE id = $1`, companyID).Scan(&meta)
	if err != nil {
		return nil, err
	}
	if meta == nil {
		meta = []byte(`{}`)
	}
	return json.RawMessage(meta), nil
}
