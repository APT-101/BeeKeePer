import { redirect } from "next/navigation";

// 兼容重定向：/system/agents/detail → /agentic/agents/detail（Agentic AI 分类迁移）
export default function SystemAgentsDetailRedirect() {
  redirect("/agentic/agents/detail");
}
