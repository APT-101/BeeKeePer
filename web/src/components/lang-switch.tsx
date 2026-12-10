"use client";

import * as React from "react";

import { Languages } from "lucide-react";

import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { getLang, switchLang } from "@/lib/i18n";

/** 侧边栏语言切换器：点击在中文/English 间切换（整页刷新生效）。 */
export function LangSwitch() {
  const lang = getLang();
  const next = lang === "zh" ? "English" : "中文";
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <SidebarMenuButton onClick={switchLang} tooltip={`切换语言 / Switch language → ${next}`}>
          <Languages />
          <span>{next}</span>
        </SidebarMenuButton>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
