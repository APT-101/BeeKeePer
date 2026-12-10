package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxTaskTemplateNameRunes = 120
	MaxTaskTemplateTextRunes = 16000
)

var (
	ErrTaskTemplateInvalid      = errors.New("invalid task template")
	ErrTaskTemplateNameConflict = errors.New("task template name already exists")
	ErrTaskTemplateNotFound     = errors.New("task template not found")
)

// TaskTemplate is a reusable task workspace preset: description/goal preset
// plus the category binding, default tool preset and asset-input hint that
// make "选模板 = 工作区就位" work (B 系列产品化：分类/工具/输入形态一键预置).
type TaskTemplate struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	NKey        string    `json:"-"`
	Description string    `json:"description"`
	Goal        string    `json:"goal"`
	CategoryID  *int64    `json:"category_id,omitempty"` // 模板绑定的任务分类（创建时自动带出）
	ToolsPreset []string  `json:"tools_preset,omitempty"` // 建议工具集（分类驱动的默认绑定）
	AssetHint   string    `json:"asset_hint,omitempty"`   // 资产输入形态引导（前端按模板渲染输入区）
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TaskTemplateInput is the create/update payload after normalization.
type TaskTemplateInput struct {
	Name        string
	Description string
	Goal        string
	CategoryID  *int64
	ToolsPreset []string
	AssetHint   string
}

// TaskTemplatePatch changes only fields whose pointers are non-nil.
type TaskTemplatePatch struct {
	Name        *string
	Description *string
	Goal        *string
	CategoryID  **int64
	ToolsPreset *[]string
	AssetHint   *string
}

const taskTemplateCols = `id, name, nkey, description, goal, category_id, tools_preset, asset_hint, created_at, updated_at`

func scanTaskTemplate(row interface{ Scan(...any) error }) (TaskTemplate, error) {
	var t TaskTemplate
	var categoryID sql.NullInt64
	var toolsPreset []byte
	err := row.Scan(&t.ID, &t.Name, &t.NKey, &t.Description, &t.Goal, &categoryID,
		&toolsPreset, &t.AssetHint, &t.CreatedAt, &t.UpdatedAt)
	if categoryID.Valid {
		v := categoryID.Int64
		t.CategoryID = &v
	}
	if len(toolsPreset) > 0 {
		_ = json.Unmarshal(toolsPreset, &t.ToolsPreset)
	}
	return t, err
}

// taskTemplateName normalizes display whitespace while preserving the user's case.
func taskTemplateName(name string) string { return strings.Join(strings.Fields(name), " ") }

// taskTemplateNKey is the case-insensitive identity used by the unique index.
func taskTemplateNKey(name string) string { return strings.ToLower(taskTemplateName(name)) }

func normalizeTaskTemplateInput(in TaskTemplateInput) (TaskTemplateInput, string, error) {
	in.Name = taskTemplateName(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Goal = strings.TrimSpace(in.Goal)
	switch {
	case in.Name == "":
		return in, "", fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Name) > MaxTaskTemplateNameRunes:
		return in, "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
	case in.Description == "":
		return in, "", fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Description) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	case in.Goal == "":
		return in, "", fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
	case utf8.RuneCountInString(in.Goal) > MaxTaskTemplateTextRunes:
		return in, "", fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
	}
	in.AssetHint = strings.TrimSpace(in.AssetHint)
	if in.AssetHint == "" && len(in.ToolsPreset) > 0 {
		in.AssetHint = "按模板建议的工具集准备目标输入"
	}
	return in, taskTemplateNKey(in.Name), nil
}

func normalizeTaskTemplatePatch(patch TaskTemplatePatch) (TaskTemplatePatch, *string, error) {
	if patch.Name == nil && patch.Description == nil && patch.Goal == nil {
		return patch, nil, fmt.Errorf("%w: no fields supplied", ErrTaskTemplateInvalid)
	}
	var nkey *string
	if patch.Name != nil {
		name := taskTemplateName(*patch.Name)
		if name == "" {
			return patch, nil, fmt.Errorf("%w: name is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(name) > MaxTaskTemplateNameRunes {
			return patch, nil, fmt.Errorf("%w: name exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateNameRunes)
		}
		key := taskTemplateNKey(name)
		patch.Name = &name
		nkey = &key
	}
	if patch.Description != nil {
		description := strings.TrimSpace(*patch.Description)
		if description == "" {
			return patch, nil, fmt.Errorf("%w: description is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(description) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: description exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Description = &description
	}
	if patch.Goal != nil {
		goal := strings.TrimSpace(*patch.Goal)
		if goal == "" {
			return patch, nil, fmt.Errorf("%w: goal is required", ErrTaskTemplateInvalid)
		}
		if utf8.RuneCountInString(goal) > MaxTaskTemplateTextRunes {
			return patch, nil, fmt.Errorf("%w: goal exceeds %d characters", ErrTaskTemplateInvalid, MaxTaskTemplateTextRunes)
		}
		patch.Goal = &goal
	}
	return patch, nkey, nil
}

func taskTemplateUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreateTaskTemplate inserts one globally reusable preset.
func (d *DB) CreateTaskTemplate(in TaskTemplateInput) (*TaskTemplate, error) {
	in, nkey, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	var catVal any
	if in.CategoryID != nil {
		catVal = *in.CategoryID
	}
	presetJSON, _ := json.Marshal(in.ToolsPreset)
	if len(in.ToolsPreset) == 0 {
		presetJSON = []byte("[]")
	}
	t, err := scanTaskTemplate(d.QueryRow(`
INSERT INTO task_templates(name, nkey, description, goal, category_id, tools_preset, asset_hint)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+taskTemplateCols, in.Name, nkey, in.Description, in.Goal, catVal, presetJSON, in.AssetHint))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskTemplates returns the most recently maintained templates first.
func (d *DB) ListTaskTemplates() ([]*TaskTemplate, error) {
	rows, err := d.Query(`SELECT ` + taskTemplateCols + ` FROM task_templates ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskTemplate{}
	for rows.Next() {
		t, err := scanTaskTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// GetTaskTemplate returns nil when id does not exist.
func (d *DB) GetTaskTemplate(id int64) (*TaskTemplate, error) {
	t, err := scanTaskTemplate(d.QueryRow(`SELECT `+taskTemplateCols+` FROM task_templates WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// UpdateTaskTemplate replaces the editable fields of one preset.
func (d *DB) UpdateTaskTemplate(id int64, in TaskTemplateInput) (*TaskTemplate, error) {
	in, _, err := normalizeTaskTemplateInput(in)
	if err != nil {
		return nil, err
	}
	return d.PatchTaskTemplate(id, TaskTemplatePatch{
		Name: &in.Name, Description: &in.Description, Goal: &in.Goal,
		CategoryID: &in.CategoryID, ToolsPreset: &in.ToolsPreset, AssetHint: &in.AssetHint,
	})
}

// PatchTaskTemplate atomically changes only the supplied fields. Keeping the
// merge in one UPDATE prevents concurrent disjoint PATCH requests from losing
// each other's changes.
func (d *DB) PatchTaskTemplate(id int64, patch TaskTemplatePatch) (*TaskTemplate, error) {
	patch, nkey, err := normalizeTaskTemplatePatch(patch)
	if err != nil {
		return nil, err
	}
	var catVal any
	if patch.CategoryID != nil && *patch.CategoryID != nil {
		catVal = **patch.CategoryID
	}
	var presetVal any
	if patch.ToolsPreset != nil && *patch.ToolsPreset != nil {
		b, _ := json.Marshal(*patch.ToolsPreset)
		presetVal = string(b)
	}
	t, err := scanTaskTemplate(d.QueryRow(`UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    category_id=CASE WHEN $9 THEN $10::bigint ELSE category_id END,
    tools_preset=CASE WHEN $11 THEN $12::jsonb ELSE tools_preset END,
    asset_hint=CASE WHEN $13 THEN $14::text ELSE asset_hint END
WHERE id=$1
RETURNING `+taskTemplateCols,
		id,
		patch.Name != nil, patch.Name, nkey,
		patch.Description != nil, patch.Description,
		patch.Goal != nil, patch.Goal,
		patch.CategoryID != nil, catVal,
		patch.ToolsPreset != nil, presetVal,
		patch.AssetHint != nil, patch.AssetHint,
	))
	if err == sql.ErrNoRows {
		return nil, ErrTaskTemplateNotFound
	}
	if taskTemplateUniqueViolation(err) {
		return nil, ErrTaskTemplateNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// DeleteTaskTemplate deletes one preset and reports whether it existed.
func (d *DB) DeleteTaskTemplate(id int64) (bool, error) {
	result, err := d.Exec(`DELETE FROM task_templates WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}


// EnsureTaskTemplateColumns 迁移：老表补三列（模板=工作区预设 A 系列产品化）。
func (d *DB) EnsureTaskTemplateColumns() error {
	for _, col := range []string{
		`ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS category_id BIGINT`,
		`ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS tools_preset JSONB`,
		`ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS asset_hint TEXT DEFAULT ''`,
	} {
		if _, err := d.Exec(col); err != nil {
			return err
		}
	}
	return nil
}

// standardTaskTemplates 五个标准工作区模板（分类不存在则先建）。
type standardTaskTemplate struct {
	Name        string
	Description string
	Goal        string
	Category    string
	ToolsPreset []string
	AssetHint   string
}

// EnsureStandardTaskTemplates 幂等种子：五标准模板 + 绑定分类。
func (d *DB) EnsureStandardTaskTemplates() error {
	standards := []standardTaskTemplate{
		{
			Name: "Web 渗透测试", Category: "Web 渗透",
			Description: "对 Web 应用/接口执行渗透测试：资产测绘、漏洞发现、流量验证与报告。",
			Goal:        "对目标 Web 应用执行渗透测试：先登记目标资产（root_domain/service），进行资产测绘与端点发现，逐项检测注入/越权/认证缺陷/SSRF/敏感信息泄露，发现经流量证据核实后 report_finding 登记。",
			ToolsPreset: []string{"traffic_search", "bind_finding_traffic", "add_task_hint"},
			AssetHint:   "目标 URL 或根域名（如 https://target.example.com）",
		},
		{
			Name: "代码审计", Category: "代码审计",
			Description: "对代码仓库执行三层安全审计：静态扫描 → AI 深度审计 → 动态验证。",
			Goal:        "对目标代码仓库执行三层安全审计：code_clone 拉取仓库 → code_meta + code_inventory 枚举入口点 → code_scan_sast/sca/secret 静态扫描 → AI 深度审计（source-sink 确认 + 技术面覆盖）→ 动态验证 → report_finding 登记。",
			ToolsPreset: []string{"code_clone", "code_meta", "code_inventory", "code_scan_sast", "code_scan_sca", "code_scan_secret", "code_local_run", "code_probe"},
			AssetHint:   "代码仓库 git 地址或源码压缩包（zip 上传）",
		},
		{
			Name: "移动 App 安全检测", Category: "移动 App 安全",
			Description: "对 APK/IPA 执行双轨检测：MobSF 静态扫描 + Device Worker 动态分析。",
			Goal:        "对目标移动应用执行双轨安全检测：mobsf_scan 静态全量扫描（manifest/代码规则/硬编码密钥）→ Device Worker 动态分析（UI 遍历/注入测试/Provider 越权/截屏取证）→ report_finding 登记并关联 mobile_app 资产。",
			ToolsPreset: []string{"mobsf_scan", "mobile_exec", "mobile_ui_dump", "mobile_tap", "mobile_text", "mobile_screencap", "mobile_logcat", "mobile_packages"},
			AssetHint:   "APK/IPA 安装包上传（自动登记 mobile_app 资产）",
		},
		{
			Name: "固件安全审计", Category: "固件安全",
			Description: "对固件镜像执行解包、组件识别与漏洞分析。",
			Goal:        "对目标固件镜像执行安全审计：binwalk/sasquatch 解包 → 组件与依赖识别 → 硬编码凭据/已知 CVE/配置缺陷分析 → report_finding 登记。",
			ToolsPreset: []string{},
			AssetHint:   "固件镜像文件上传（bin/zip/img 等）",
		},
		{
			Name: "Windows 应用安全评估", Category: "Windows 应用安全",
			Description: "对 Windows PC 应用（exe/msi/.NET）执行静态安全评估：PE 分析、签名验证、安装包解包、能力识别与漏洞挖掘。",
			Goal:        "对目标 Windows 应用执行安全评估：解包安装包（MSI/NSIS/InnoSetup）→ PE 静态分析（导入表危险 API/节区异常/签名状态/capa 能力识别）→ floss 字符串提取（硬编码凭据/C2）→ .NET 反编译（如适用）→ 按 windows-app 技术面漏洞类排查（DLL 侧加载/更新劫持/弱加密/反序列化）→ report_finding 登记。",
			ToolsPreset: []string{"code_clone", "code_meta", "code_scan_sast", "code_scan_secret"},
			AssetHint:   "Windows 应用文件上传（exe/msi/zip；Linux 沙箱静态分析，动态验证走 Windows Worker）",
		},
		{
			Name: "AI 原生应用安全检测", Category: "AI 原生应用安全",
			Description: "对 AI 原生应用（Agent/Skill/MCP/LLM 服务）执行安全检测。",
			Goal:        "对目标 AI 原生应用执行安全检测：运行实例走 aig_scan（基础设施 CVE/Agent 评估/MCP 运行时）自适应匹配；代码包（MCP Server/Skills）走三层审计（工具描述投毒/rug pull/命令注入/数据外传/跨工具阴影五模式）→ report_finding 登记。",
			ToolsPreset: []string{"aig_scan", "code_clone", "code_meta", "code_scan_sast", "code_scan_secret"},
			AssetHint:   "运行中服务 URL（AIG 扫描）或 MCP/Skills 代码包上传（三层审计）",
		},
	}
	for _, st := range standards {
		// 分类确保存在
		var catID int64
		err := d.QueryRow(`INSERT INTO task_categories(name, nkey) VALUES ($1, lower($1))
			ON CONFLICT (nkey) DO UPDATE SET updated_at = now() RETURNING id`, st.Category).Scan(&catID)
		if err != nil {
			// nkey 冲突回退查询
			if e2 := d.QueryRow(`SELECT id FROM task_categories WHERE nkey = lower($1)`, st.Category).Scan(&catID); e2 != nil {
				continue
			}
		}
		presetJSON, _ := json.Marshal(st.ToolsPreset)
		hint := st.AssetHint
		_, _ = d.Exec(`INSERT INTO task_templates(name, nkey, description, goal, category_id, tools_preset, asset_hint)
			VALUES ($1, lower($2), $3, $4, $5, $6::jsonb, $7)
			ON CONFLICT (nkey) DO UPDATE SET description=EXCLUDED.description, goal=EXCLUDED.goal,
				category_id=EXCLUDED.category_id, tools_preset=EXCLUDED.tools_preset,
				asset_hint=EXCLUDED.asset_hint, updated_at=now()`,
			st.Name, st.Name, st.Description, st.Goal, catID, presetJSON, hint)
	}
	return nil
}
