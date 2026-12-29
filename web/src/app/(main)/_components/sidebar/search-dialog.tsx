"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import type { NavMainItem } from "@/navigation/sidebar/sidebar-items";
import { api } from "@/lib/api";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

type SearchItem = {
  id: string;
  group: string;
  label: string;
  url: string;
  icon?: NavMainItem["icon"];
  disabled?: boolean;
  newTab?: boolean;
};

const sidebarGroupLabels = new Set(sidebarItems.flatMap((group) => (group.label ? [group.label] : [])));

function getSubItemGroup(groupLabel: string | undefined, itemTitle: string) {
  return sidebarGroupLabels.has(itemTitle) ? (groupLabel ?? "Other") : itemTitle;
}

const searchItems: SearchItem[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.map((sub) => ({
        id: sub.id,
        group: getSubItemGroup(group.label, item.title),
        label: sub.title,
        url: sub.url,
        icon: item.icon,
        disabled: sub.disabled,
        newTab: sub.newTab,
      }));
    }
    return [
      {
        id: item.id,
        group: group.label ?? "Other",
        label: item.title,
        url: item.url,
        icon: item.icon,
        disabled: item.disabled,
        newTab: item.newTab,
      },
    ];
  }),
);

function getAvailableItems(items: SearchItem[]) {
  return items.filter((item) => !item.disabled && !item.url.includes("coming-soon"));
}

const recommendations = getAvailableItems(searchItems);

function groupBy(items: SearchItem[]) {
  const groups = [...new Set(items.map((item) => item.group))];
  return groups.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  }));
}

export function SearchDialog() {
  const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const router = useRouter();
  // P2-⑤ 实体搜索：查询 ≥2 字符时拉任务/发现（与导航组并行——真搜索需求）
  const [entityItems, setEntityItems] = React.useState<SearchItem[]>([]);
  const q = query.trim();
  React.useEffect(() => {
    if (!open || q.length < 2) {
      setEntityItems([]);
      return;
    }
    let alive = true;
    const timer = window.setTimeout(async () => {
      try {
        // 发现走服务端分页搜索（按 q 过滤）——裸数组只返回最新 500 条，会漏掉更早的发现。
        const [tasks, findingsPage] = await Promise.all([
          api.tasks().catch(() => ({ tasks: [], active: "" })),
          api.findingsPage({ page: 1, pageSize: 20, query: q, sort: "time" }).catch(() => ({
            items: [],
            total: 0,
            page: 1,
            page_size: 0,
          })),
        ]);
        if (!alive) return;
        const taskArr = (Array.isArray(tasks) ? tasks : (tasks as { tasks?: unknown[] }).tasks ?? []) as { id: number; name?: string; description?: string }[];
        const findArr = findingsPage.items as { finding_id?: number; name?: string; vulnclass?: string; summary?: string }[];
        const ql = q.toLowerCase();
        const items: SearchItem[] = [];
        for (const t of taskArr) {
          const hay = `${t.name || ""} ${t.description || ""} ${t.id}`.toLowerCase();
          if (hay.includes(ql)) {
            items.push({ id: `task-${t.id}`, group: "任务", label: `${t.name || `任务#${t.id}`}`, url: `/function/tasks/detail/?id=${t.id}` });
          }
          if (items.length >= 6) break;
        }
        for (const f of findArr) {
          const hay = `${f.name || ""} ${f.vulnclass || ""} ${f.summary || ""}`.toLowerCase();
          if (hay.includes(ql) && f.finding_id) {
            items.push({ id: `finding-${f.finding_id}`, group: "发现", label: `${f.name || f.vulnclass || `发现#${f.finding_id}`}`, url: `/function/findings/detail?id=${f.finding_id}` });
          }
          if (items.length >= 12) break;
        }
        // 搜索结果超过当前展示条数时给一个"查看全部"入口（发现页支持 ?q= 检索词）。
        if (findingsPage.total > 0) {
          const shown = items.filter((it) => it.id.startsWith("finding-")).length;
          if (findingsPage.total > shown) {
            items.push({
              id: "findings-more",
              group: "发现",
              // 标签里带检索词——cmdk 会按 label 二次过滤，不带 q 会被过滤掉不显示
              label: `查看全部 ${findingsPage.total} 条发现 · ${q}`,
              url: `/function/findings?q=${encodeURIComponent(q)}`,
            });
          }
        }
        setEntityItems(items);
      } catch {
        // 实体搜索尽力而为——失败不影响导航组
      }
    }, 300);
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [q, open]);

  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "j" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  const handleOpenChange = (value: boolean) => {
    setOpen(value);
    if (!value) setQuery("");
  };

  const handleSelect = (item: SearchItem) => {
    if (item.disabled) return;
    handleOpenChange(false);
    if (item.newTab) {
      window.open(item.url, "_blank", "noopener,noreferrer");
    } else {
      router.push(item.url);
    }
  };

  const renderGroups = (items: SearchItem[]) =>
    groupBy(items).map(({ group, items: groupItems }, index) => (
      <React.Fragment key={group}>
        {index > 0 && <CommandSeparator />}
        <CommandGroup heading={group}>
          {groupItems.map((item) => (
            <CommandItem
              disabled={item.disabled}
              key={`${group}-${item.id}`}
              value={`${item.group} ${item.label}`}
              onSelect={() => handleSelect(item)}
            >
              <span className="flex min-w-0 items-center gap-2">
                {item.icon && <item.icon />}
                <span className="truncate">{item.label}</span>
              </span>
            </CommandItem>
          ))}
        </CommandGroup>
      </React.Fragment>
    ));

  return (
    <>
      <Button
        onClick={() => handleOpenChange(true)}
        variant="outline"
        size="sm"
        className="gap-2 text-muted-foreground"
      >
        <Search className="size-3.5" />
        <span className="hidden sm:inline">Search</span>
        <kbd className="ml-1 hidden h-5 select-none items-center gap-1 rounded border bg-muted px-1.5 font-medium text-[10px] sm:inline-flex">
          <span className="text-xs">{isMac ? "⌘" : "Ctrl+"}</span>J
        </kbd>
      </Button>
      <CommandDialog open={open} onOpenChange={handleOpenChange}>
        <Command>
          <CommandInput placeholder="Search dashboards, users, and more…" value={query} onValueChange={setQuery} />
          <CommandList>
            <CommandEmpty>No results found.</CommandEmpty>
            {renderGroups(entityItems)}
            {query ? renderGroups(searchItems) : renderGroups(recommendations)}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
