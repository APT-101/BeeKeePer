import {
  Activity,
  Binary,
  BookOpen,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FileText,
  FolderOpen,
  FolderSync,
  Globe,
  KeyRound,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Package,
  Plug,
  Radio,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";
import { t } from "@/lib/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("总览"),
    items: [
      { id: "dashboard", title: t("仪表盘"), url: "/dashboard", icon: LayoutDashboard },
    ],
  },
  {
    id: 2,
    label: t("评估任务"),
    items: [
      { id: "tasks", title: t("任务"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("发现"), url: "/function/findings", icon: Bug },
      { id: "reports", title: t("报告管理"), url: "/function/reports", icon: FileText, badge: "new" },
      { id: "approvals", title: t("审批记录"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: 3,
    label: t("目标资产"),
    items: [
      { id: "assets", title: t("资产"), url: "/function/assets", icon: Network },
      { id: "assets-collect", title: t("资产收集"), url: "/function/assets/collect", icon: Globe, badge: "new" },
      // 固件三项折叠（P2 导航重组保守版——降低一级条目密度）：
      // 资产同步/固件组件/固件反编译 → 固件安全父项子菜单
      {
        id: "firmware",
        title: t("固件安全"),
        icon: Binary,
        subItems: [
          { id: "sync", title: t("资产同步"), url: "/function/sync", icon: FolderSync },
          { id: "components", title: t("固件组件"), url: "/function/components", icon: Package, badge: "new" },
          { id: "decompile", title: t("固件反编译"), url: "/function/decompile", icon: Binary, badge: "new" },
        ],
      },
    ],
  },
  {
    id: 4,
    label: t("知识库"),
    items: [
      { id: "kb", title: t("知识条目"), url: "/function/kb", icon: BookOpen, badge: "new" },
    ],
  },
  {
    id: 5,
    label: t("会话执行"),
    items: [
      { id: "chat", title: t("对话"), url: "/chat", icon: MessageSquare },
      { id: "commands", title: t("工具执行"), url: "/function/commands", icon: Terminal },
      { id: "traffic", title: t("流量"), url: "/function/traffic", icon: Activity },
      { id: "llm-records", title: t("LLM 录制"), url: "/function/llm-records", icon: Radio },
      { id: "workspace", title: t("工作空间"), url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 6,
    label: t("AI 原生"),
    items: [
      { id: "llm", title: "LLM", url: "/agentic/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/agentic/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/agentic/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/agentic/skills", icon: Sparkles },
    ],
  },
  {
    id: 7,
    label: t("系统"),
    items: [
      { id: "tools", title: t("工具"), url: "/system/tools", icon: Wrench },
      { id: "vault", title: t("凭据管理"), url: "/system/vault", icon: KeyRound },
      { id: "intercept", title: t("拦截规则"), url: "/system/intercept", icon: ShieldAlert },
      { id: "logs", title: t("日志"), url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("系统配置"), url: "/system/settings", icon: Settings2 },
    ],
  },
];
