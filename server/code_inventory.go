package server

// =====================================================================
// code_inventory —— B1 清单驱动切片并行编排的确定性入口（零 LLM 成本）。
//
// 大仓库（10 万行+）单 agent 审计的上下文爆炸问题解法：
//   阶段 0  code_inventory 枚举全部入口点（路由/端点）与危险 sink → 结构化清单
//   阶段 1  清单按 ~8 条路由/切片分组 → planner 派 N 个切片 intent 并行
//   阶段 2  各 worker 只审计自己切片内的路由（局部数据流全在上下文里）
//   阶段 3  合并校准（report_finding 的 CVE 去重自动合并跨切片重复）
//
// 本工具是阶段 0：grep 多框架路由注册模式，输出 `METHOD PATH file:line`
// 行式清单（前端可渲染 / agent 可直接分片）+ 危险 sink 统计。
// =====================================================================

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) codeInventory() actool.CoreTool {
	return roTool(
		"code_inventory",
		"入口点清单枚举（B1 切片并行审计的阶段 0）：grep 多框架路由注册模式"+
			"（Express/Gin/Flask/FastAPI/Django/Spring/Laravel/PHP），输出 METHOD|PATH|file:line"+
			" 行式清单 + 危险 sink（exec/eval/SQL 拼接）统计。大仓库先跑本工具拿清单，"+
			"再按 ~8 条路由/切片分片派发并行审计（见 code-audit skill 的切片编排节）。",
		objSchema(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("code_inventory 仅限任务运行上下文中使用"), nil
			}
			dir := repoDir(ri.TaskID)
			cmd := fmt.Sprintf(`cd %s 2>/dev/null || { echo 'repo 不存在：先 code_clone'; exit 2; }
echo '== ROUTES =='
# Node/Express + Fastify
grep -rnoE "(app|router|fastify)\.(get|post|put|delete|patch|all|use)\(\s*['\"][^'\"]+['\"]" --include='*.js' --include='*.ts' --include='*.mjs' . 2>/dev/null | grep -v node_modules | sed -E 's/:(get|post|put|delete|patch|all|use)\(\s*["'"'"']([^"'"'"']+)["'"'"'].*/ \U\1\E \2/' | head -120
# Python/Flask + FastAPI
grep -rnoE "@(app|bp|blueprint|router)\.(route|get|post|put|delete|api_route)\(" --include='*.py' . 2>/dev/null | grep -v '.venv' | sed -E 's/@(app|bp|blueprint|router)\.(route|get|post|put|delete|api_route)\(\s*["'"'"']?([^"'"'"')]+)["'"'"']?.*/ \U\2\E \3/' | head -80
# Go/Gin/Echo/Chi + net/http
grep -rnoE "\.(GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc)\(\s*\"[^\"]+\"" --include='*.go' . 2>/dev/null | sed -E 's/\.(GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc)\(\s*"([^"]+)".*/ \U\1\E \2/' | head -100
# Java/Spring
grep -rnoE "@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)\(([^)]*)\)" --include='*.java' . 2>/dev/null | sed -E 's/@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)/ \1 /' | head -80
# PHP/Laravel + Slim
grep -rnoE "Route::(get|post|put|delete|resource)\(\s*['\"][^'\"]+['\"]" --include='*.php' . 2>/dev/null | sed -E 's/Route::(get|post|put|delete|resource)\(\s*["'"'"']([^"'"'"']+)["'"'"'].*/ \U\1\E \2/' | head -60
echo '== SINKS =='
# 危险 sink 统计（命令执行/求值/SQL 拼接/反序列化）
grep -rnoE "(execSync|child_process|os\.system|subprocess\.(call|run)|eval\(|exec\(|system\(|passthru\(|\.Query\(|rawQuery|unserialize|yaml\.load\(|pickle\.loads)" --include='*.js' --include='*.ts' --include='*.py' --include='*.go' --include='*.php' --include='*.java' . 2>/dev/null | grep -v node_modules | wc -l | xargs echo "  危险 sink 命中总数:"
grep -rnoE "(execSync|child_process|os\.system|subprocess\.(call|run)|eval\(|system\(|unserialize|pickle\.loads)" --include='*.js' --include='*.ts' --include='*.py' --include='*.php' . 2>/dev/null | grep -v node_modules | head -25
echo '== FILES(热点) =='
# 被路由引用最多的文件（切片局部性提示）
grep -rnoE "(require|import|from)\s+\(?[\"'][^\"']+[\"']" --include='*.js' --include='*.ts' --include='*.py' . 2>/dev/null | grep -v node_modules | sed -E 's/:.*(["'"'"']).*/ \1/' | sort | uniq -c | sort -rn | head -12`, dir)
			out, err := s.codeRun(ctx, ri.TaskID, cmd, 180*time.Second)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(out), nil
		},
	)
}
