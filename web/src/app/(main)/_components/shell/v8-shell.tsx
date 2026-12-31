"use client";

import { t } from "@/lib/i18n";

import { type ReactNode, useEffect } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { cn } from "@/lib/utils";

import { MORE_GROUPS, TOP_NAV } from "./nav-config";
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
  // 皮肤按“主导航顺序”循环取色（Skin A 酒红 ↔ Skin B 深海蓝）：
  // 不再逐条写死路径列表 —— 从 TOP_NAV + MORE_GROUPS 的实际展示顺序
  // 求出当前模块的序号，偶数=红、奇数=青（后续新增模块会自动接上循环）。
  // 同一模块的子页面继承模块颜色；匹配不到的路径回退红色。
  const starts = (base: string) => pathname === base || pathname.startsWith(`${base}/`);
  const moduleOrder = [
    ...TOP_NAV.filter((item) => item.id !== "system"),
    ...MORE_GROUPS,
    ...TOP_NAV.filter((item) => item.id === "system"),
  ];
  const moduleIndex = moduleOrder.findIndex((item) => {
    if ("items" in item) return item.items.some((it) => starts(it.url));
    return item.match ? item.match(pathname) : starts(item.url);
  });
  const skinB = moduleIndex >= 0 && moduleIndex % 2 === 1;
  // Per-route document title: makes multiple tabs distinguishable.
  const activeModule = moduleIndex >= 0 ? moduleOrder[moduleIndex] : null;
  const moduleTitle = activeModule && ("title" in activeModule ? activeModule.title : activeModule.label) || "";
  useEffect(() => {
    // Next's metadata manager writes the root title shortly after hydration;
    // apply ours just after that so the per-module title sticks.
    const timer = window.setTimeout(() => {
      document.title = moduleTitle ? `${moduleTitle} · NS-5` : "NS-5 — 自主渗透测试系统";
    }, 100);
    return () => window.clearTimeout(timer);
  }, [moduleTitle]);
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
