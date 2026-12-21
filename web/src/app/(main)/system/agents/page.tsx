import { redirect } from "next/navigation";

// 兼容重定向：/system/agents → /agentic/agents（Agentic AI 分类迁移）
export default function SystemAgentsRedirect() {
  redirect("/agentic/agents");
}
