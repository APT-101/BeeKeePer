import { redirect } from "next/navigation";

// 兼容重定向：/system/mcp → /agentic/mcp（Agentic AI 分类迁移）
export default function SystemMCPRedirect() {
  redirect("/agentic/mcp");
}
