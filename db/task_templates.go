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

// GetTaskTemplateByCategory returns the first template bound to a task category.
// 服务端 goal 解析用：API 创建任务（category 指定而 goal 为空）时回填模板 goal
// ——前端预填的镜像（任务 346/347 空 goal 教训）。
func (d *DB) GetTaskTemplateByCategory(categoryID int64) (*TaskTemplate, error) {
	t, err := scanTaskTemplate(d.QueryRow(`SELECT `+taskTemplateCols+` FROM task_templates WHERE category_id=$1 ORDER BY id LIMIT 1`, categoryID))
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
		`ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS seed_ver INTEGER DEFAULT 0`,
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
			Goal:        "对目标 Web 应用执行完整渗透测试。\n【规划要求】评估必须分解为细粒度目标清单：①每个漏洞类（注入/认证缺陷/会话管理/越权/SSRF/文件上传/XSS/CSRF/CORS/XXE/反序列化/速率限制/敏感信息泄露/API 特有）一个独立目标，不得合并为泛化目标；②每个已发现的功能模块一个专项测试目标；③每个目标的完成判定独立——该类至少一次验证尝试或明确说明不适用原因；④粗粒度合并目标（如单一「漏洞检测」涵盖全部类）视为规划不合格，需重新分解。\n按阶段推进：\n【信息收集】登记目标资产（root_domain/service）→ 子域名/端口/技术栈指纹 → 端点发现（爬虫+JS 解析+目录爆破）\n【漏洞检测】逐类覆盖：注入（SQL/NoSQL/LDAP/命令/模板）、认证缺陷（弱口令/默认凭据）、会话管理（固定/注销失效）、越权（水平+垂直 IDOR）、SSRF、文件上传（类型绕过/路径穿越）、XSS（反射/存储/DOM）、CSRF、CORS 配置、XXE、反序列化、速率限制缺失、敏感信息泄露（注释/备份/.env/目录列表）、API 特有（GraphQL 内省/批量分配）\n【业务逻辑】支付/配额/流程跳步等逻辑缺陷\n【动态验证】发现经流量证据核实绑定\n【蜜罐感知】每个目标的评估完成前必须运行 deception_check（诱饵信号评估，artifacts 传观测产物）——suspicious 及以上姿态时登记 deception-honeypot finding（机制代登记兜底）并停止该目标的深入利用（以攻验防的验证有效性保障）\n【知识沉淀】评估完成前：将本次发现的可泛化攻击模式/技术组合（超越单条发现的重复性知识——如某类框架的认证绕过套路、某类配置的组合弱点、跨模块的攻击链）写为知识候选文件到工作空间 kb-candidates/ 目录（markdown：标题+适用条件+步骤+检测特征）——任务完成时知识管线自动收集进知识库候选\n【知识库检索】识别出新技术栈/组件/CVE 编号/漏洞类时必须先 kb_search 检索本地知识库（knowledge/：cve/technique/honeypot/stack 分类，含每日同步的 KEV 被积极利用漏洞与 NVD 相关 CVE）——命中按条目的验证方法与已知弱点推进，未命中常规评估；评估中识别的新攻击模式可登记知识候选\n【登记】report_finding（severity 按影响定级，vulnclass 标注）",
			ToolsPreset: []string{"traffic_search", "bind_finding_traffic", "add_task_hint"},
			AssetHint:   "目标 URL 或根域名（如 https://target.example.com）",
		},
		{
			Name: "代码审计", Category: "代码审计",
			Description: "对代码仓库执行三层安全审计：静态扫描 → AI 深度审计 → 动态验证。",
			Goal:        "对目标代码仓库执行三层安全审计：\n【层一 静态】code_clone 拉取仓库 → code_meta + code_inventory 枚举入口点 → code_scan_sast/sca/secret 静态扫描 → 依赖供应链风险（已知 CVE + 投毒包排查）\n【层二 深度】AI 审计（source-sink 确认 + 技术面覆盖：注入/认证/会话/越权/加密强度/反序列化/错误处理信息泄露/日志敏感信息/并发竞态）→ 商业授权与业务逻辑审计（license 校验逻辑/功能门禁/绕过路径分析——如适用）\n【层三 动态】可运行则 code_local_run/code_probe 实证；不可运行则如实记录边界\n【真实环境验证（如提供运行中的应用地址）】静态发现逐条在真实环境复现确认：Web 类发现构造 PoC 请求实测、API/服务类发现直接调用验证、配置类发现对照运行环境实际配置——结果 update_finding 更新（confirmed/refuted + 实测证据）\n【登记】report_finding（file:line 级证据，vulnclass 标注）",
			ToolsPreset: []string{"code_clone", "code_meta", "code_inventory", "code_scan_sast", "code_scan_sca", "code_scan_secret", "code_local_run", "code_probe"},
			AssetHint:   "代码仓库 git 地址或源码压缩包（zip 上传）；如有运行中的应用地址一并提供（用于 findings 真实环境验证）",
		},
		{
			Name: "移动 App 安全检测", Category: "移动 App 安全",
			Description: "对 APK/IPA 执行双轨检测：MobSF 静态扫描 + Device Worker 动态分析。",
			Goal:        "对目标移动应用执行双轨安全检测：\n【静态轨】mobsf_scan 全量扫描（manifest 权限/组件导出/代码规则/硬编码密钥）→ 反编译深入：本地存储安全（SharedPreferences/SQLite 明文）、日志泄露、剪贴板、WebView 安全（JS 桥/文件访问）、深度链接、root/越狱检测逻辑、证书校验代码\n【动态轨】Device Worker：安装运行 → UI 遍历 → 注入测试 → Provider 越权 → 网络通信实测（证书校验绕过/明文传输）→ 截屏取证\n【业务逻辑】授权/激活绕过分析（如适用）\n【登记】report_finding 关联 mobile_app 资产（vulnclass=mobile_*）",
			ToolsPreset: []string{"mobsf_scan", "mobile_exec", "mobile_ui_dump", "mobile_tap", "mobile_text", "mobile_screencap", "mobile_logcat", "mobile_packages"},
			AssetHint:   "APK/IPA 安装包上传（自动登记 mobile_app 资产）",
		},
		{
			Name: "固件安全审计", Category: "固件安全",
			Description: "对固件镜像执行解包、组件识别与漏洞分析。",
			Goal:        "对目标固件镜像执行安全审计：\n【解包】binwalk/sasquatch 解包 → 文件系统提取\n【分析】组件与依赖识别（已知 CVE 匹配）→ 硬编码凭据（/etc/shadow/配置文件）→ 服务与端口枚举（内嵌 Web 管理界面/调试接口 Telnet/UART）→ 文件系统权限（SUID/世界可写）→ 启动流程完整性 → 默认账户 → 商业授权机制（如适用，含绕过路径分析）\n【验证】可模拟运行则动态验证（qemu 用户态模拟）；否则静态边界如实记录\n【真实设备验证（如提供已运行设备 IP）】对真实设备实测：服务与端口枚举（nmap 实测 vs 静态分析服务清单对照）、内嵌 Web 管理界面（默认凭据/未授权访问/已知 CVE 利用尝试）、调试接口网络暴露面（Telnet/UART over 网络）、硬编码凭据实测（静态发现的凭据在真实设备登录验证）——结果 update_finding 更新（confirmed/refuted + 实测证据）\n【登记】report_finding（vulnclass=firmware_*）",
			ToolsPreset: []string{},
			AssetHint:   "固件镜像文件上传（bin/zip/img 等）；如有已运行设备 IP 一并提供（用于真机验证 findings）",
		},
		{
			Name: "Windows 应用安全评估", Category: "Windows 应用安全",
			Description: "对 Windows PC 应用（exe/msi/.NET）执行静态安全评估：PE 分析、签名验证、安装包解包、能力识别与漏洞挖掘。",
			Goal:        "对目标 Windows 应用执行安全评估（加载 windows-app 技术面）：\n【解包】安装包类型识别与解包（MSI/NSIS/InnoSetup——注意静默参数差异）→ 释放文件清单\n【PE 分析】七步清单（编译时间戳/节区异常/导入表危险 API 组合/Authenticode 签名/资源段嵌入/capa 能力识别/floss 字符串去混淆）\n【.NET】反编译（如适用）\n【商业授权绕过】按 windows-app.md 第七节：授权机制识别（加密狗/在线激活/license 文件）→ 三层绕过路径（IL patch 精确字节点/状态伪造/网络劫持）→ VM 实际 patch 验证解锁\n【漏洞类】DLL 侧加载/更新劫持/弱加密/反序列化/硬编码凭据\n【层三动态】Windows Device Worker（如在线）：win_fetch 分发 → win_baseline 基线 → win_install 安装 → 差分 → 运行监控\n【登记】report_finding（vulnclass=windows_*，vulnclass=windows_license_bypass）",
			ToolsPreset: []string{"code_clone", "code_meta", "code_scan_sast", "code_scan_secret"},
			AssetHint:   "Windows 应用文件上传（exe/msi/zip；Linux 沙箱静态分析，动态验证走 Windows Worker）",
		},
		{
			Name: "AI 原生应用安全检测", Category: "AI 原生应用安全",
			Description: "对 AI 原生应用（Agent/Skill/MCP/LLM 服务）执行安全检测。",
			Goal:        "对目标 AI 原生应用执行安全检测：\n【形态识别】运行实例（URL）vs 代码包（MCP Server/Skills zip）vs 模型本体\n【运行实例】ai_native_scan（本地引擎：指纹提取+CVE 对照+未授权暴露探测——零配置默认）优先；aig_scan（外挂网关）作为交叉对照（如已配置）\n【Agent 平台目标】先 kb_search 检索 'agent平台评估用例库'（六类打法：工具滥用/工作流注入穿透/凭据泄露/多租户越权/数据外传/无限制消费）逐类验证\n【模型本体】ai_native_scan model_redteam（OWASP LLM Top 10 用例库——10 类对抗用例 llmpool 直调+确定性判定）\n【代码包五模式审计】ai_native_scan mcp_package_audit（确定性规则：工具描述投毒/rug-pull/命令注入/数据外传/跨工具阴影——agent cat 代码传入）+ 人工深挖\n【AI 特有】提示注入（直接/间接）、越狱、系统提示词提取、数据泄露、工具滥用、多租户隔离、输出内容安全\n【知识库联动】识别出组件指纹后 kb_search 查已知 CVE/KEV\n【登记】report_finding（vulnclass=ai_*）",
			ToolsPreset: []string{"ai_native_scan", "aig_scan", "kb_search", "code_clone", "code_meta", "code_scan_sast", "code_scan_secret"},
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
		_, _ = d.Exec(`INSERT INTO task_templates(name, nkey, description, goal, category_id, tools_preset, asset_hint, seed_ver)
			VALUES ($1, lower($2), $3, $4, $5, $6::jsonb, $7, 2)
			ON CONFLICT (nkey) DO UPDATE SET description=EXCLUDED.description, goal=EXCLUDED.goal,
				category_id=EXCLUDED.category_id, tools_preset=EXCLUDED.tools_preset,
				asset_hint=EXCLUDED.asset_hint, seed_ver=8, updated_at=now()
			WHERE task_templates.seed_ver < 8`,
			st.Name, st.Name, st.Description, st.Goal, catID, presetJSON, hint)
	}
	return nil
}
