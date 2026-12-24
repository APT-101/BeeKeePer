package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
)

// contextActivity 构造一条「上下文组成观测」活动（M4-4，DeerFlow 借鉴）。
// 每轮 planner / 每次 worker run 开始前写一条 kind=context 活动：让"模型这一轮看到
// 了多大上下文、里面装了什么"可观测（system / 工具数 / 首轮输入 / 待办 / 经验）。
func contextActivity(systemChars, toolCount, inputChars int, extra map[string]any) db.Activity {
	meta := map[string]any{
		"system_chars": systemChars,
		"tools":        toolCount,
		"input_chars":  inputChars,
	}
	for k, v := range extra {
		meta[k] = v
	}
	raw, _ := json.Marshal(meta)
	return db.Activity{
		Kind:     "context",
		Summary:  fmt.Sprintf("上下文组成：system %d 字符 · 工具 %d 个 · 本轮输入 %d 字符", systemChars, toolCount, inputChars),
		Metadata: raw,
	}
}
