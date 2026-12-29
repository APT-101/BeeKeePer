import {
  Activity,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FileText,
  FolderOpen,
  FolderSync,
  Globe,
  Binary,
  KeyRound,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Terminal,
  Target,
  BookOpen,
  Wrench,
} from "lucide-react";

import { t } from "@/lib/i18n";

export interface TopNavItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  /** custom active matcher (default: exact or prefix) */
  match?: (path: string) => boolean;
}

const starts = (path: string, base: string) => path === base || path.startsWith(base + "/");

export const TOP_NAV: TopNavItem[] = [
  {
    id: "dashboard",
    title: t("总览"),
    url: "/dashboard",
    icon: LayoutDashboard,
    match: (p) => p === "/" || starts(p, "/dashboard"),
  },
  {
    id: "tasks",
    title: t("评估任务"),
    url: "/function/tasks",
    icon: Target,
    match: (p) => starts(p, "/function/tasks") || starts(p, "/system/intercept/approvals"),
  },
  {
    id: "assets",
    title: t("资产管理"),
    url: "/function/assets",
    icon: Network,
    match: (p) =>
      starts(p, "/function/assets") || starts(p, "/function/sync") || starts(p, "/function/firmware"),
  },
  { id: "findings", title: t("漏洞管理"), url: "/function/findings", icon: Bug, match: (p) => starts(p, "/function/findings") },
  { id: "reports", title: t("报告管理"), url: "/function/reports", icon: FileText, match: (p) => starts(p, "/function/reports") },
  {
    id: "system",
    title: t("系统设置"),
    url: "/system/settings",
    icon: Settings2,
    match: (p) => starts(p, "/system") && !starts(p, "/system/intercept/approvals"),
  },
];

export interface MoreGroup {
  id: string;
  label: string;
  items: { id: string; title: string; url: string; icon: LucideIcon }[];
}

export const MORE_GROUPS: MoreGroup[] = [
  {
    id: "exec",
    label: t("会话管理"),
    items: [
      { id: "chat", title: t("对话"), url: "/chat", icon: MessageSquare },
      { id: "commands", title: t("工具执行"), url: "/function/commands", icon: Terminal },
      { id: "traffic", title: t("流量"), url: "/function/traffic", icon: Activity },
      { id: "llm-records", title: t("LLM 录制"), url: "/function/llm-records", icon: Radio },
      { id: "workspace", title: t("工作空间"), url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: "ai",
    label: t("AI 原生"),
    items: [
      { id: "llm", title: "LLM", url: "/agentic/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/agentic/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/agentic/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/agentic/skills", icon: Sparkles },
    ],
  },
];

export const MORE_MATCH = (path: string) =>
  MORE_GROUPS.some((g) => g.items.some((it) => starts(path, it.url)));

export interface SubNavItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
}

export interface SubNavArea {
  id: string;
  match: (path: string) => boolean;
  items: SubNavItem[];
}

export const SUBNAV_AREAS: SubNavArea[] = [
  {
    id: "tasks",
    match: (p) => p === "/function/tasks" || starts(p, "/system/intercept/approvals"),
    items: [
      { id: "tasks", title: t("任务"), url: "/function/tasks", icon: Target },
      { id: "approvals", title: t("审批记录"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: "assets",
    match: (p) =>
      starts(p, "/function/assets") || starts(p, "/function/sync") || starts(p, "/function/firmware"),
    items: [
      { id: "assets", title: t("资产"), url: "/function/assets", icon: Network },
      { id: "collect", title: t("资产收集"), url: "/function/assets/collect", icon: Globe },
      { id: "sync", title: t("资产同步"), url: "/function/sync", icon: FolderSync },
      { id: "firmware", title: t("固件安全"), url: "/function/firmware", icon: Binary },
    ],
  },
  {
    id: "system",
    match: (p) => starts(p, "/system") && !starts(p, "/system/intercept/approvals"),
    items: [
      { id: "settings", title: t("系统配置"), url: "/system/settings", icon: Settings2 },
      { id: "tools", title: t("工具"), url: "/system/tools", icon: Wrench },
      { id: "kb", title: t("知识条目"), url: "/system/kb", icon: BookOpen },
      { id: "vault", title: t("凭据管理"), url: "/system/vault", icon: KeyRound },
      { id: "intercept", title: t("拦截规则"), url: "/system/intercept", icon: ShieldAlert },
      { id: "logs", title: t("日志"), url: "/system/logs", icon: ScrollText },
    ],
  },
];

export const SHELL_STORAGE_KEY = "ns5-ui-shell";
export const SHELL_EVENT = "ns5-shell-change";
export const DENSITY_STORAGE_KEY = "ns5_density";
