"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronDown, Maximize2, Minimize2, PanelLeft } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { LangSwitch } from "@/components/lang-switch";
import { useCurrentUser } from "@/hooks/use-current-user";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "../sidebar/account-switcher";
import { SearchDialog } from "../sidebar/search-dialog";
import { ThemeSwitcher } from "../sidebar/theme-switcher";
import { UpdateBadge } from "../update-badge";
import {
  DENSITY_STORAGE_KEY,
  MORE_GROUPS,
  MORE_MATCH,
  SHELL_EVENT,
  SHELL_STORAGE_KEY,
  SUBNAV_AREAS,
  TOP_NAV,
} from "./nav-config";

function decodePath(pathname: string) {
  try {
    return decodeURIComponent(pathname || "");
  } catch {
    return pathname || "";
  }
}

function switchShell(shell: "v8" | "legacy") {
  try {
    window.localStorage.setItem(SHELL_STORAGE_KEY, shell);
  } catch {
    /* ignore */
  }
  window.dispatchEvent(new CustomEvent(SHELL_EVENT, { detail: shell }));
}

export function TopNav() {
  const rawPath = usePathname() || "";
  const path = decodePath(rawPath);
  const currentUser = useCurrentUser();

  // density toggle (comfortable / compact) — persisted in localStorage, applied on <html>
  const [density, setDensity] = React.useState<"comfortable" | "compact">("comfortable");
  React.useEffect(() => {
    try {
      const d = window.localStorage.getItem(DENSITY_STORAGE_KEY);
      if (d === "compact" || d === "comfortable") setDensity(d);
    } catch {
      /* ignore */
    }
  }, []);
  const toggleDensity = () => {
    const next = density === "compact" ? "comfortable" : "compact";
    setDensity(next);
    document.documentElement.setAttribute("data-density", next);
    try {
      window.localStorage.setItem(DENSITY_STORAGE_KEY, next);
    } catch {
      /* ignore */
    }
  };

  return (
    <header className="sticky top-0 z-50 flex h-[52px] shrink-0 items-center gap-2 border-b border-border bg-background/90 px-4 backdrop-blur-xl supports-[backdrop-filter]:bg-background/80 lg:gap-3 lg:px-6">
      <Link prefetch={false} href="/dashboard" className="mr-1 flex shrink-0 items-center gap-2">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo-light.png" alt="NS-5" width={28} height={28} className="size-7 object-contain dark:hidden" />
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo.png" alt="NS-5" width={28} height={28} className="hidden size-7 object-contain dark:block" />
        <span className="text-[15px] font-semibold tracking-[0.12em] text-foreground">NS-5</span>
      </Link>

      <nav className="hidden min-w-0 items-center gap-0.5 md:flex" aria-label="主导航">
        {TOP_NAV.map((item) => {
          const active = item.match ? item.match(path) : path === item.url || path.startsWith(`${item.url}/`);
          return (
            <Link
              key={item.id}
              prefetch={false}
              href={item.url}
              aria-current={active ? "page" : undefined}
              className={cn(
                "inline-flex shrink-0 items-center rounded-full px-3 py-1.5 text-[13px] font-medium transition-colors",
                active
                  ? "bg-primary text-primary-foreground shadow-[0_3px_12px_-8px_var(--primary)]"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground",
              )}
            >
              {item.title}
            </Link>
          );
        })}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className={cn(
                "inline-flex shrink-0 items-center gap-1 rounded-full px-3 py-1.5 text-[13px] font-medium transition-colors",
                MORE_MATCH(path)
                  ? "bg-primary text-primary-foreground shadow-[0_3px_12px_-8px_var(--primary)]"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground",
              )}
            >
              更多
              <ChevronDown className="size-3.5 opacity-70" />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="w-60">
            {MORE_GROUPS.map((group, gi) => (
              <React.Fragment key={group.id}>
                {gi > 0 && <DropdownMenuSeparator />}
                <DropdownMenuLabel className="text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
                  {group.label}
                </DropdownMenuLabel>
                <DropdownMenuGroup>
                  {group.items.map((it) => (
                    <DropdownMenuItem key={it.id} asChild>
                      <Link prefetch={false} href={it.url} className="flex items-center gap-2">
                        <it.icon className="size-4" />
                        {it.title}
                      </Link>
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuGroup>
              </React.Fragment>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </nav>

      <div className="ml-auto flex shrink-0 items-center gap-1.5">
        <SearchDialog />
        <Button
          variant="ghost"
          size="icon"
          onClick={toggleDensity}
          aria-label={density === "compact" ? "切换为舒适密度" : "切换为紧凑密度"}
          title={density === "compact" ? "舒适密度" : "紧凑密度"}
        >
          {density === "compact" ? <Maximize2 className="size-4" /> : <Minimize2 className="size-4" />}
        </Button>
        <ThemeSwitcher />
        <LangSwitch />
        <UpdateBadge />
        <AccountSwitcher users={[currentUser]} />
        <Button
          variant="ghost"
          size="icon"
          onClick={() => switchShell("legacy")}
          aria-label="切换经典侧边栏界面"
          title="经典界面"
        >
          <PanelLeft className="size-4" />
        </Button>
      </div>
    </header>
  );
}

export function SubNav() {
  const rawPath = usePathname() || "";
  const path = decodePath(rawPath);
  const area = SUBNAV_AREAS.find((a) => a.match(path));
  if (!area) return null;

  // longest matching url wins (assets vs assets/collect, system/intercept vs approvals)
  const activeItem = [...area.items]
    .sort((a, b) => b.url.length - a.url.length)
    .find((it) => path === it.url || path.startsWith(`${it.url}/`));

  return (
    <div className="border-b border-border/70 bg-background">
      <div className="mx-auto flex h-10 max-w-[1720px] items-center gap-1 overflow-x-auto px-4 lg:px-6">
        {area.items.map((it) => {
          const active = activeItem?.id === it.id;
          return (
            <Link
              key={it.id}
              prefetch={false}
              href={it.url}
              aria-current={active ? "page" : undefined}
              className={cn(
                "relative inline-flex h-10 shrink-0 items-center gap-1.5 px-2.5 text-[13px] transition-colors",
                active ? "font-medium text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {it.title}
              {active && <span className="absolute inset-x-2.5 bottom-0 h-[2px] rounded-full bg-primary" />}
            </Link>
          );
        })}
      </div>
    </div>
  );
}
