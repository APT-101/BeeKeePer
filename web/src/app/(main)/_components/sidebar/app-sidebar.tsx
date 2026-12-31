"use client";

import { t } from "@/lib/i18n";

import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";
import { Button } from "@/components/ui/button";
import { SHELL_STORAGE_KEY } from "@/app/(main)/_components/shell/nav-config";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";
import { SidebarSupportCard } from "./sidebar-support-card";


export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <div className="flex items-center justify-between gap-1 pr-1">
          <SidebarMenu className="min-w-0 flex-1">
            <SidebarMenuItem>
              <SidebarMenuButton asChild>
                <Link prefetch={false} href="/function/tasks">
                {/* 主题感知 logo：浅色主题用浅底版（logo-light），深色主题用深底版（logo.png）。
                    eslint-disable-next-line @next/next/no-img-element */}
                <img src="/logo-light.png" alt="NS-5" width={32} height={32} className="shrink-0 object-contain dark:hidden" />
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src="/logo.png" alt="NS-5" width={32} height={32} className="hidden shrink-0 object-contain dark:block" />
                {/* 字符 logo：短显示名 NS-5（用户钦定，致敬《机械公敌》）。
                    颜色用语义前景色 text-foreground——跟随主题切换自动适配明暗，
                    不再使用固定琥珀渐变。 */}
                <span className="text-base font-bold tracking-[0.12em] text-foreground">
                  {APP_CONFIG.shortName}
                </span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
          <Button
            variant="ghost"
            size="xs"
            className="shrink-0 text-[11px] text-muted-foreground"
            title={t("切换到新版顶部导航（UI v8）")}
            onClick={() => {
              try {
                window.localStorage.setItem(SHELL_STORAGE_KEY, "v8");
              } catch {
                /* ignore */
              }
              window.location.reload();
            }}
          >
            {t("新版 UI")}
</Button>
        </div>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={sidebarItems} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter>
                <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
