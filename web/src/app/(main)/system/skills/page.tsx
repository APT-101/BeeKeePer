import { redirect } from "next/navigation";

// 兼容重定向：/system/skills → /agentic/skills（Agentic AI 分类迁移）
export default function SystemSkillsRedirect() {
  redirect("/agentic/skills");
}
