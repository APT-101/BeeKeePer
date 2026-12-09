package agent

// Windows 动态轨工具族（Phase 2 · Windows 应用安全评估动态验证）。
//
// 复用移动轨命令队列：deviceId 指定 Windows 主机名（Windows Device Worker
// 以主机名轮询认领），win_* 命令类型由 worker 的 PowerShell 执行层处理。
// 未接线（mobileFn nil）时工具报"未启用"。

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// winCommand 构造 win_* 命令帧并经移动队列路由（deviceId=Windows 主机名）。
func (t *ToolSet) winCommand(deviceID, cmdType string, params map[string]any) (actool.Result, error) {
	if t.mobileFn == nil {
		return actool.Errorf("win 工具未启用：Windows Device Worker 未接线"), nil
	}
	if deviceID == "" {
		return actool.Errorf("deviceId 必填（Windows 主机名，Worker 上线时注册）"), nil
	}
	frame := map[string]any{"deviceId": deviceID, "t": cmdType}
	for k, v := range params {
		frame[k] = v
	}
	res, err := t.mobileFn(t.taskID, frame)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(res)
}

func (t *ToolSet) winExecTool() actool.CoreTool {
	return writeTool("win_exec", "Windows 主机上执行 PowerShell/CMD 命令（动态验证原语）。"+winDevHint(),
		obj(map[string]any{
			"device_id": str("Windows 主机名（Device Worker 上线注册的 deviceId）"),
			"cmd":       str("PowerShell/CMD 命令"),
		}, "device_id", "cmd"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
				Cmd      string `json:"cmd"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.Cmd == "" {
				return actool.Errorf("cmd 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_exec", map[string]any{"cmd": a.Cmd, "timeoutMs": 120000})
		},
	)
}

func (t *ToolSet) winBaselineTool() actool.CoreTool {
	return writeTool("win_baseline", "Windows 基线快照（安装评估用）：已安装程序+服务+Run键+计划任务+监听端口。安装前后各采一次做差分。"+winDevHint(),
		obj(map[string]any{"device_id": str("Windows 主机名")}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_baseline", nil)
		},
	)
}

func (t *ToolSet) winInstallTool() actool.CoreTool {
	return writeTool("win_install", "Windows 静默安装目标应用（按扩展名自动选静默参数：msi→/qn、NSIS→/S、Inno→/VERYSILENT），安装期自动截屏留证。"+winDevHint(),
		obj(map[string]any{
			"device_id":   str("Windows 主机名"),
			"path":        str("安装包在 Windows 机器上的路径（如 C:\\audit\\app.msi）"),
			"silent_args": str("（可选）自定义静默参数，覆盖默认"),
		}, "device_id", "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID   string `json:"device_id"`
				Path       string `json:"path"`
				SilentArgs string `json:"silent_args"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.Path == "" {
				return actool.Errorf("path 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_install", map[string]any{"path": a.Path, "silentArgs": a.SilentArgs, "timeoutMs": 600000})
		},
	)
}

func (t *ToolSet) winNetstatTool() actool.CoreTool {
	return writeTool("win_netstat", "Windows 网络连接快照（C2/外联检测：全部 TCP 连接+监听端口+关联进程）。"+winDevHint(),
		obj(map[string]any{"device_id": str("Windows 主机名")}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_netstat", nil)
		},
	)
}

func (t *ToolSet) winProcessTool() actool.CoreTool {
	return writeTool("win_process", "Windows 进程清单（含路径与启动时间——目标应用运行期行为监控）。"+winDevHint(),
		obj(map[string]any{"device_id": str("Windows 主机名")}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_process", nil)
		},
	)
}

func (t *ToolSet) winRegistryTool() actool.CoreTool {
	return writeTool("win_registry", "Windows 注册表持久化键读取（Run/RunOnce/Services——安装后持久化手段检测）。"+winDevHint(),
		obj(map[string]any{
			"device_id": str("Windows 主机名"),
			"key":       map[string]any{"type": "string", "enum": []string{"Run", "RunOnce", "Services"}, "description": "持久化键（默认 Run）"},
		}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
				Key      string `json:"key"`
			}
			_ = json.Unmarshal(in, &a)
			if a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			if a.Key == "" {
				a.Key = "Run"
			}
			return t.winCommand(a.DeviceID, "win_registry", map[string]any{"key": a.Key})
		},
	)
}

func (t *ToolSet) winSigcheckTool() actool.CoreTool {
	return writeTool("win_sigcheck", "Windows Authenticode 签名验证（目标 exe/dll 的签名状态与签名者——供应链风险检测）。"+winDevHint(),
		obj(map[string]any{
			"device_id": str("Windows 主机名"),
			"path":      str("目标文件路径"),
		}, "device_id", "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
				Path     string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.Path == "" {
				return actool.Errorf("path 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_sigcheck", map[string]any{"path": a.Path})
		},
	)
}

func (t *ToolSet) winEventlogTool() actool.CoreTool {
	return writeTool("win_eventlog", "Windows 应用事件日志读取（安装/运行期错误与安全事件）。"+winDevHint(),
		obj(map[string]any{
			"device_id": str("Windows 主机名"),
			"lines":     map[string]any{"type": "integer", "description": "返回条数（默认 50）"},
		}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
				Lines    int    `json:"lines"`
			}
			_ = json.Unmarshal(in, &a)
			if a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_eventlog", map[string]any{"lines": a.Lines})
		},
	)
}

func (t *ToolSet) winScreencapTool() actool.CoreTool {
	return writeTool("win_screencap", "Windows 全屏截屏（安装器 UI/应用运行画面留证）。"+winDevHint(),
		obj(map[string]any{"device_id": str("Windows 主机名")}, "device_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.DeviceID == "" {
				return actool.Errorf("device_id 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_screencap", nil)
		},
	)
}

func (t *ToolSet) winFetchTool() actool.CoreTool {
	return writeTool("win_fetch", "把服务器上的目标文件分发到 Windows 主机本地（层三动态验证前置：目标程序先到位才能安装运行）。"+winDevHint(),
		obj(map[string]any{
			"device_id": str("Windows 主机名"),
			"path":      str("服务器数据目录相对路径（如 tasks/329/uploads/CabinetTool.exe）"),
			"dest":      str("Windows 本地目标路径（如 C:\\audit\\CabinetTool.exe）"),
		}, "device_id", "path", "dest"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				DeviceID string `json:"device_id"`
				Path     string `json:"path"`
				Dest     string `json:"dest"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.DeviceID == "" || a.Path == "" || a.Dest == "" {
				return actool.Errorf("device_id/path/dest 必填"), nil
			}
			return t.winCommand(a.DeviceID, "win_fetch", map[string]any{"path": a.Path, "dest": a.Dest, "timeoutMs": 600000})
		},
	)
}

func winDevHint() string {
	return "deviceId 为 Windows Device Worker 上线时注册的主机名（win- 前缀）。"
}

// winTools 返回 Windows 动态轨工具集（挂载到主 agent/worker 工具列表）。
func (t *ToolSet) winTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.winExecTool(),
		t.winFetchTool(),
		t.winBaselineTool(),
		t.winInstallTool(),
		t.winNetstatTool(),
		t.winProcessTool(),
		t.winRegistryTool(),
		t.winSigcheckTool(),
		t.winEventlogTool(),
		t.winScreencapTool(),
	}
}
