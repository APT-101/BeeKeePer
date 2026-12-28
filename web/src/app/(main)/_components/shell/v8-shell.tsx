"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { cn } from "@/lib/utils";

import { SubNav, TopNav } from "./top-nav";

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
  const pathname = usePathname() || "";
  const full = isFullBleed(pathname);
  return (
    <div className="flex min-h-svh flex-col bg-background text-foreground">
      <TopNav />
      <SubNav />
      <div
        className={cn(
          "min-h-0 min-w-0 flex-1 overflow-x-hidden",
          full ? "" : "mx-auto w-full max-w-[1720px] p-4 md:p-6",
        )}
      >
        {children}
      </div>
    </div>
  );
}
