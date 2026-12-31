"use client";

import { t } from "@/lib/i18n";

import type { ReactNode } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { cn } from "@/lib/utils";

const ITEMS = [
  { id: "settings", title: t("系统配置"), url: "/system/settings" },
  { id: "tools", title: t("工具"), url: "/system/tools" },
  { id: "kb", title: t("知识条目"), url: "/system/kb" },
  { id: "vault", title: t("凭据管理"), url: "/system/vault" },
  { id: "intercept", title: t("拦截规则"), url: "/system/intercept" },
  { id: "logs", title: t("日志"), url: "/system/logs" },
];

export default function SystemLayout({ children }: { children: ReactNode }) {
  const raw = usePathname() || "";
  const path = raw.length > 1 ? raw.replace(/\/+$/, "") : raw;
  // 审批记录在导航上归「评估任务」：保留评估任务的子导航条（任务 ↔ 审批记录），
  // 否则从任务页进入审批记录后没有返回任务概览的入口，只能再点一次顶部大模块。
  if (path.startsWith("/system/intercept/approvals")) {
    return (
      <>
        <div className="hz-ribbon -mx-4 mb-4 md:-mx-6">
          <span className="hz-ribbon-label">{t("概览")}</span>
          <Link prefetch={false} href="/function/tasks" className="hz-chip">
            {t("任务")}
          </Link>
          <Link prefetch={false} href="/system/intercept/approvals" className="hz-chip on">
            {t("审批记录")}
          </Link>
        </div>
        {children}
      </>
    );
  }
  const active = [...ITEMS]
    .sort((a, b) => b.url.length - a.url.length)
    .find((it) => path === it.url || path.startsWith(`${it.url}/`));
  return (
    <>
      <div className="hz-ribbon -mx-4 mb-4 md:-mx-6">
          <span className="hz-ribbon-label">{t("概览")}</span>
        {ITEMS.map((it) => (
          <Link
            key={it.id}
            prefetch={false}
            href={it.url}
            className={cn("hz-chip", active?.id === it.id && "on")}
          >
            {it.title}
          </Link>
        ))}
      </div>
      {children}
    </>
  );
}
