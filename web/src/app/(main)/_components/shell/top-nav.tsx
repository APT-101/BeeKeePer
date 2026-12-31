"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronDown, Maximize2, Menu, Minimize2, PanelLeft } from "lucide-react";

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
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { LangSwitch } from "@/components/lang-switch";
import { useCurrentUser } from "@/hooks/use-current-user";
import { FINDINGS_RESET_EVENT } from "@/lib/finding-events";
import { t } from "@/lib/i18n";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "../sidebar/account-switcher";
import { SearchDialog } from "../sidebar/search-dialog";
import { ThemeSwitcher } from "../sidebar/theme-switcher";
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
  // trailingSlash: true 的导出让 usePathname 可能带尾部斜杠，统一去掉再比较
  const strip = (p: string) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
  try {
    return strip(decodeURIComponent(pathname || ""));
  } catch {
    return strip(pathname || "");
  }
}

export function TopNav() {
  const rawPath = usePathname() || "";
  const path = decodePath(rawPath);
  const currentUser = useCurrentUser();
  const [navOpen, setNavOpen] = React.useState(false);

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
        <img src="/logo-light.png" alt="NS-5" width={25} height={25} className="size-[25px] object-contain dark:hidden" />
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo.png" alt="NS-5" width={25} height={25} className="hidden size-[25px] object-contain dark:block" />
        <span className="ns5-wordmark text-[19px] leading-none text-foreground">NS-5</span>
      </Link>

      <nav className="hidden min-w-0 items-center gap-0.5 md:flex" aria-label={t("主导航")}>
        {([
          ...TOP_NAV.filter((item) => item.id !== "system").map((item) => ({
            id: item.id,
            title: item.title,
            url: item.url,
            match: item.match
              ? item.match
              : (p: string) => p === item.url || p.startsWith(`${item.url}/`),
          })),
          ...MORE_GROUPS.map((group) => ({
            id: group.id,
            title: group.label,
            url: group.items[0].url,
            match: (p: string) => group.items.some((it) => p === it.url || p.startsWith(`${it.url}/`)),
          })),
        ]).map((item) => {
          const active = item.match(path);
          return (
            <Link
              key={item.id}
              prefetch={false}
              href={item.url}
              onClick={item.id === "findings" ? () => window.dispatchEvent(new Event(FINDINGS_RESET_EVENT)) : undefined}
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
        {(() => {
          const sys = TOP_NAV.find((item) => item.id === "system");
          if (!sys) return null;
          const active = sys.match ? sys.match(path) : path === sys.url || path.startsWith(`${sys.url}/`);
          const items = SUBNAV_AREAS.find((a) => a.id === "system")?.items ?? [];
          return (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-1 rounded-full px-3 py-1.5 text-[13px] font-medium transition-colors",
                    active
                      ? "bg-primary text-primary-foreground shadow-[0_3px_12px_-8px_var(--primary)]"
                      : "text-muted-foreground hover:bg-muted hover:text-foreground",
                  )}
                >
                  {sys.title}
                  <ChevronDown className="size-3.5 opacity-70" />
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-60">
                <DropdownMenuGroup>
                  {items.map((it) => (
                    <DropdownMenuItem key={it.id} asChild>
                      <Link prefetch={false} href={it.url} className="flex items-center gap-2">
                        {it.icon && <it.icon className="size-4" />}
                        {it.title}
                      </Link>
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuGroup>
              </DropdownMenuContent>
            </DropdownMenu>
          );
        })()}
      </nav>
      <Sheet open={navOpen} onOpenChange={setNavOpen}>
        <SheetTrigger asChild>
          <Button variant="ghost" size="icon" className="md:hidden" aria-label={t("打开导航")}>
            <Menu className="size-5" />
          </Button>
        </SheetTrigger>
        <SheetContent side="left" className="w-[300px] overflow-y-auto p-4">
          <SheetHeader className="p-0">
            <SheetTitle className="text-left">{t("导航")}</SheetTitle>
          </SheetHeader>
          <div className="mt-3 flex flex-col gap-0.5">
            {TOP_NAV.filter((item) => item.id !== "system").map((item) => (
              <Link
                key={item.id}
                prefetch={false}
                href={item.url}
                onClick={() => {
                  setNavOpen(false);
                  if (item.id === "findings") window.dispatchEvent(new Event(FINDINGS_RESET_EVENT));
                }}
                className="hover:bg-muted rounded-[8px] px-2 py-2 text-[14px] font-medium"
              >
                {item.title}
              </Link>
            ))}
            {MORE_GROUPS.map((group) => (
              <div key={group.id} className="border-border mt-2 border-t pt-2">
                <div className="text-muted-foreground px-2 pb-1 text-[11px] font-semibold uppercase tracking-[0.12em]">
                  {group.label}
                </div>
                {group.items.map((it) => (
                  <Link
                    key={it.id}
                    prefetch={false}
                    href={it.url}
                    onClick={() => setNavOpen(false)}
                    className="hover:bg-muted flex items-center gap-2 rounded-[8px] px-3 py-2 text-[13.5px]"
                  >
                    <it.icon className="size-4 opacity-80" />
                    {it.title}
                  </Link>
                ))}
              </div>
            ))}
            <div className="border-border mt-2 border-t pt-2">
              <div className="text-muted-foreground px-2 pb-1 text-[11px] font-semibold uppercase tracking-[0.12em]">
                {TOP_NAV.find((item) => item.id === "system")?.title}
              </div>
              {(SUBNAV_AREAS.find((a) => a.id === "system")?.items ?? []).map((it) => (
                <Link
                  key={it.id}
                  prefetch={false}
                  href={it.url}
                  onClick={() => setNavOpen(false)}
                  className="hover:bg-muted flex items-center gap-2 rounded-[8px] px-3 py-2 text-[13.5px]"
                >
                  {it.icon && <it.icon className="size-4 opacity-80" />}
                  {it.title}
                </Link>
              ))}
            </div>
          </div>
        </SheetContent>
      </Sheet>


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
          <AccountSwitcher users={[currentUser]} />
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
