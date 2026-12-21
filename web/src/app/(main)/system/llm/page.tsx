import { redirect } from "next/navigation";

// 兼容重定向：/system/llm → /agentic/llm（Agentic AI 分类迁移）
export default function SystemLLMRedirect() {
  redirect("/agentic/llm");
}
