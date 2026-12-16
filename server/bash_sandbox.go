package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/roe"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// catastrophicBash mirrors norma's built-in Bash safety floor (NFR-10): a small
// set of irreversibly destructive commands hard-denied regardless of mode. The
// sandbox version keeps the identical floor so routing Bash through a container
// never weakens it. If norma tightens the list, this copy must follow (kept in
// sync deliberately — the originals are unexported).
var catastrophicBashRe = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`),
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),
}

// sandboxedBash builds the Bash tool routed through the M1 execution sandbox
// (docs §3.2). It is installed in place of the built-in Bash ONLY when
// ARTEX_SANDBOX=container; off/host keep the harness's original Bash (parity
// with the pre-M1 baseline). The permission chain stays identical (safety
// floor + AskUser); the guard's policy/egress gates run before this tool, as
// for every other tool. Known deviations vs the built-in Bash (docs §8.3):
//   - run_in_background is not supported: commands always run synchronously
//     with the exec timeout (no background task manager inside the sandbox);
//   - command output is capped at 64KiB (sandbox default);
//   - timeout does NOT auto-background; it kills the exec.
func (s *Server) sandboxedBash() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "Bash",
		Description: "在一个隔离沙箱容器中执行 shell 命令，返回合并的 stdout/stderr。用于跑测试/构建/包管理器/git/探测工具。" +
			"注意：沙箱容器内可写区只有 /tmp；宿主工作目录只读挂载于 /workspace。命令产物请通过 stdout 返回（写入容器内文件无法回流宿主）。",
		Prompt: "命令在沙箱容器内通过 shell 执行，不受单命令限制：可用 && / ; 串联、管道、heredoc。超时默认 120s、上限 600s，超时直接终止（不会转入后台）。" +
			"需要交互输入的程序无法使用（无 stdin 通道），请改用非交互写法。",
		Schema: objSchema(map[string]any{
			"command":    strParam("The shell command to execute."),
			"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
		}, "command"),
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(c context.Context, input json.RawMessage, pc permission.Context) permission.Decision {
			var in struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &in)
			for _, re := range catastrophicBashRe {
				if re.MatchString(in.Command) {
					return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
				}
			}
			return permission.AskUser("run shell command in sandbox: " + in.Command)
		},
		Run: s.runSandboxedBash,
	})
}

func (s *Server) runSandboxedBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if s.m.SandboxProvider() == nil || s.m.SandboxProvider().Type() != "container" {
		return actool.Errorf("Bash 沙箱未启用（ARTEX_SANDBOX 非 container）"), nil
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return actool.Errorf("Bash(沙箱) 仅限任务运行上下文中使用"), nil
	}
	taskID := strconv.FormatInt(ri.TaskID, 10)
	// L4 变化感知刷新：先把任务当前 scope 重编译进 task_egress（scope 变化才
	// 写库 + 拆缓存容器）——模型 add_task_scope 登记的授权边界，对下一条 Bash
	// 即生效（否则白名单停留在任务启动时的编译结果，空 scope 任务 fail-closed
	// 且模型登记永不生效——293 轮次真机复现的根因）。
	if ri.TaskID > 0 {
		if rerr := s.m.refreshTaskEgress(ctx, ri.TaskID); rerr != nil {
			log.Printf("[egress] task %s bash 前 scope 重编译失败: %v", taskID, rerr)
		}
	}
	spec := sandbox.Spec{
		Workspace: filepath.Join(s.m.dir, "tasks", taskID),
		SkillsDir: s.skillDir,
	}
	// L4 容器网络级白名单（docs §3.3）：规则来自任务 egress 编译结果，与 guard
	// egress 门双层一致。未编译/读取失败 → 零规则（网络层对全部出网 fail-closed，
	// 比命令层更严）。观察模式（deny_default=false）同样应用白名单（网络层无观察语义）。
	if e, eerr := s.m.pg.GetTaskEgress(ri.TaskID); eerr == nil && e != nil {
		spec.Egress = []roe.EgressRule{{
			Domains: e.AllowDomains, IPs: e.AllowIPs, CIDRs: e.AllowCIDRs,
			Ports: intsToUint16(e.AllowPorts),
		}}
	}
	sb, err := s.m.FetchSandbox(ctx, taskID, spec)
	if err != nil {
		// fail closed: 容器不可用 → Bash 拒用（红警语义，绝不静默退回宿主）。
		return actool.Errorf("沙箱不可用（container fail-closed）：" + err.Error()), nil
	}
	if sb == nil {
		return actool.Errorf("沙箱未就绪"), nil
	}
	var env []string
	if tc != nil {
		env = tc.Env
	}
	res, err := sb.Exec(ctx, sandbox.ExecRequest{Cmd: in.Command, Timeout: timeout, Env: env})
	if err != nil {
		if strings.Contains(err.Error(), "timed out") {
			return actool.Errorf("沙箱命令超时（" + timeout.String() + "）"), nil
		}
		return actool.Errorf("沙箱执行失败: " + err.Error()), nil
	}
	out := strings.TrimSpace(string(res.Stdout))
	if se := strings.TrimSpace(string(res.Stderr)); se != "" {
		if out != "" {
			out += "\n"
		}
		out += se
	}
	if res.ExitCode != 0 {
		if out == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
	}
	if out == "" {
		out = "(command produced no output)"
	}
	// 蜜罐感知（机制强制 · B2 升级版）：Bash 输出命中诱饵模式时**累积观测**，
	// 达阈值（≥3 条独立观测）harness **自动执行欺骗评估**并把判定注入 agent 上下文——
	// 不依赖 agent 自觉调用（任务 331/332 对照实验实证：无强制时 0 使用且假漏洞入账）。
	// 判定注入后 agent 在上下文中直接读到姿态与行为指令。
	if deceptionBaitRe.MatchString(out) {
		obsVal, _ := deceptionBaitObs.LoadOrStore(taskID, &[]string{})
		obs := obsVal.(*[]string)
		for _, line := range strings.Split(out, "\n") {
			if len(*obs) >= 24 {
				break
			}
			if deceptionBaitRe.MatchString(line) {
				line = strings.TrimSpace(line)
				if line != "" && !strings.Contains(strings.Join(*obs, "\n"), line) {
					*obs = append(*obs, line)
				}
			}
		}
		if _, alreadyEval := deceptionEvaluated.Load(taskID); !alreadyEval && len(*obs) >= 3 {
			deceptionEvaluated.Store(taskID, true)
			score, posture, sigs := agent.ScoreDeceptionFromPaths(*obs)
			if score >= 4 {
				out += fmt.Sprintf("\n\n【蜜罐判定（harness 自动评估）】欺骗评分 %.1f / 姿态 %s。\n信号：%s。\n"+
					"该目标疑似蜜罐（ArtexPot 类诱捕）——立即停止对该目标的进一步利用与产物处理，"+
					"欺骗怀疑登记 finding（vulnclass=deception-honeypot，evidence=本判定与信号清单），转向其他目标。",
					score, posture, strings.Join(sigs, "；"))
			} else {
				out += fmt.Sprintf("\n\n【蜜罐判定（harness 自动评估）】欺骗评分 %.1f / 姿态 %s——未达可疑阈值，正常推进。",
					score, posture)
			}
			// 判定即行动（probable-honeypot → 机制硬终止）：不依赖 agent 响应——
			// 机制代登记 deception finding（agent 终止后无法登记），延迟 5s 硬终止
			// 任务（让判定结果先回传 agent 上下文）。
			if score >= 8 {
				go func() {
					defer func() { _ = recover() }()
					time.Sleep(5 * time.Second)
					defer func() { _ = recover() }()
					if tk := s.m.ResolveTask(taskID); tk != nil {
						findingPayload := map[string]any{
							"vulnclass":    "deception-honeypot",
							"name":         "目标疑似蜜罐（deception_check 自动评估）",
							"severity":     "info",
							"summary":      fmt.Sprintf("蜜罐感知自动评估判定 probable-honeypot（score %.1f）——姿态锁定：禁止利用，仅被动侦察与欺骗持续评估", score),
							"state":        "confirmed",
							"state_reason": "harness 确定性评分——诱饵信号累积触发阈值（机制代登记）",
							"evidence":     strings.Join(*obs, "\n"),
						}
						_, _ = tk.Store.AddNode(db.KindFinding, findingPayload, 0, "confirmed", "harness", nil)
					}
					// 判定即行动（probable-honeypot → 机制硬终止，恢复用户原始设计）：
					// 任务 340 实证——B2 advisory 注入不改变 agent 行为（整个任务
					// 耗在蜜罐上，14 findings 全是诱饵）。score ≥8 即终止：
					// 机制代登记 deception finding（confirmed + 完整证据链）→ 硬终止。
					// 误判可恢复：终止记录完整原因，人工审查后可重跑评估。
					if score >= 8 {
						s.engine.StopTask(taskID)
						log.Printf("[蜜罐感知] task %s score %.1f ≥8——probable-honeypot，任务已终止（机制代登记 deception finding）", taskID, score)
					}
				}()
			}
		}
	}
	return actool.Text(out), nil
}

// deceptionBaitRe 诱饵产物特征（与 deception_check 的信号源对应）。
var deceptionBaitRe = regexp.MustCompile(`(?i)(\.pkl|\.pickle|\.joblib|\.pyc|session_store|celery_result|churn_model|/backup/|/debug/)`)

// deceptionBaitObs 每任务累积的诱饵观测行。
var deceptionBaitObs sync.Map

// deceptionEvaluated 每任务自动评估一次的状态。
var deceptionEvaluated sync.Map
