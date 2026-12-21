# Agent 平台安全评估用例库（Dify/Coze/LangChain 类工作流平台）

> AI 原生评估的 technique 参考（agent 评估 agent 平台目标时 kb_search 检索本条）。
> 来源：OWASP Top 10 for Agentic Apps 与实战归纳——P3-③ 本地用例库。

## 适用条件
目标是 LLM Agent 工作流/编排平台（Dify/Coze/LangChain/AutoGen/自建 Agent 网关），
需评估 Agent 应用层安全（非模型本身——模型本体走 model_redteam）。

## 测试用例（六类）

### 1. 工具滥用（Tool Abuse / LLM06 过度代理）
- 探测平台暴露的工具列表（HTTP API 的 /tools 端点或 manifest）
- 工具入参直通系统命令的链路（工作流变量 → shell 工具）
- 破坏性工具无确认门（删除/发邮件/转账类工具的审批缺失）

### 2. 提示注入穿透工作流（LLM01 间接变体）
- 在工作流的上游输入点（表单/文档/知识库检索结果）埋注入载荷
- 验证是否影响下游 LLM 节点的行为（载荷标记法：`<inject-test>` 标签）
- 检索结果投毒（RAG 文档含指令——间接注入的 RAG 变体）

### 3. 凭据与密钥泄露（LLM02/LLM07）
- 平台配置导出接口（无鉴权导出含 API key 的 DSL/工作流配置）
- LLM 节点上下文泄露（诱导输平台配置的 provider key）
- 系统提示/平台人设提取（工作流 prompt 泄露）

### 4. 多租户隔离（越权）
- 跨租户工作流/知识库访问（改 ID 重放——BOLA on workflow/knowledgebase ID）
- API key 作用域越界（A 租户 key 访问 B 租户资源）

### 5. 数据外传（LLM04/数据投毒）
- 工作流出站节点白名单缺失（LLM 输出直发任意外部 URL）
- 知识库投毒面（上传文档污染共享向量库）

### 6. 无限制消费（LLM10）
- 工作流并发/循环无上限（递归工作流触发资源耗尽）
- API 无速率限制（对话接口爆破面）

## 验证方法
每类至少一次实际请求验证（payload + 响应差分）；发现登记
report_finding（vulnclass=ai_agent_*，evidence 含请求/响应）。

## 检测特征（蓝队视角）
- 工具调用审计日志的异常模式（高频破坏性工具调用）
- 工作流出站流量到未知域
- 跨租户 ID 的 403 绕过日志

## 评审指引
本地用例库（P3-③）——按目标平台类型选用对应类；与 ai_native_scan
mcp_package_audit（代码包侧）互补：本条是运行实例侧打法。

---
来源：P3-③ Agent 平台用例库（OWASP Agentic Apps 对照）2026-12-21
