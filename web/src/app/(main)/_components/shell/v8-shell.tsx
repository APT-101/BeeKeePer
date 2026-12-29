"use client";

import { t } from "@/lib/i18n";

import type { ReactNode } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { cn } from "@/lib/utils";

import { TopNav } from "./top-nav";

// 「更多」里的分组（会话执行 / AI 原生）也走同一套子模块 ribbon，和总览模块对齐。
const GROUP_RIBBONS: {
  match: (p: string) => boolean;
  items: { title: string; url: string }[];
}[] = [
  {
    match: (p) =>
      p === "/chat" ||
      ["/function/commands", "/function/traffic", "/function/llm-records", "/function/workspace"].some(
        (u) => p === u || p.startsWith(`${u}/`),
      ),
    items: [
      { title: t("对话"), url: "/chat" },
      { title: t("工具执行"), url: "/function/commands" },
      { title: t("流量"), url: "/function/traffic" },
      { title: t("LLM 录制"), url: "/function/llm-records" },
      { title: t("工作空间"), url: "/function/workspace" },
    ],
  },
  {
    match: (p) =>
      ["/function/assets", "/function/sync", "/function/firmware"].some(
        (u) => p === u || p.startsWith(`${u}/`),
      ),
    items: [
      { title: t("资产"), url: "/function/assets" },
      { title: t("资产收集"), url: "/function/assets/collect" },
      { title: t("资产同步"), url: "/function/sync" },
      { title: t("固件安全"), url: "/function/firmware" },
    ],
  },
  {
    match: (p) => p.startsWith("/agentic/"),
    items: [
      { title: "LLM", url: "/agentic/llm" },
      { title: "Agent", url: "/agentic/agents" },
      { title: "MCP", url: "/agentic/mcp" },
      { title: "Skill", url: "/agentic/skills" },
    ],
  },
];

// 任务详情页自带头部/Tabs 与内边距，不叠加全局 padding（与旧 MainContent 行为一致）。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  return p.startsWith("/function/tasks/");
}

export function V8Shell({ children }: { children: ReactNode }) {
  // trailingSlash: true 时 usePathname 会带尾部斜杠（/function/tasks/），先归一化再匹配，
  // 否则 isFullBleed/分组匹配会误判（任务列表会被当成详情页整页无内边距 → 布局溢出）。
  const rawPath = usePathname() || "";
  const pathname = rawPath.length > 1 ? rawPath.replace(/\/+$/, "") : rawPath || "/";
  const full = isFullBleed(pathname);
  const group = GROUP_RIBBONS.find((g) => g.match(pathname));
  // 弱点/发现模块暗色下走 Horizon3 皮肤 B（深海蓝）
  const skinB = pathname === "/function/findings" || pathname.startsWith("/function/findings/");
  return (
    <div className={cn("flex min-h-svh flex-col bg-background text-foreground", skinB && "hz-skin-b")}>
      <TopNav />
      <div
        className={cn(
          "min-h-0 min-w-0 flex-1 overflow-x-hidden",
          full ? "" : "mx-auto w-full max-w-[1720px] p-4 md:p-6",
        )}
      >
        {group && (
          <div className="hz-ribbon -mx-4 mb-4 md:-mx-6 md:px-6">
          <span className="hz-ribbon-label">{t("概览")}</span>
            {group.items.map((it) => (
              <Link
                key={it.url}
                prefetch={false}
                href={it.url}
                className={cn("hz-chip", pathname === it.url && "on")}
              >
                {it.title}
              </Link>
            ))}
          </div>
        )}
        {children}
      </div>
    </div>
  );
}
