"use client";

import * as React from "react";

import { Languages } from "lucide-react";

import { Button } from "@/components/ui/button";
import { getLang, switchLang } from "@/lib/i18n";

/** 顶栏语言切换器：点击在中文/English 间切换（整页刷新生效）。 */
export function LangSwitch() {
  const lang = getLang();
  const next = lang === "zh" ? "English" : "中文";
  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={switchLang}
      title={`切换语言 / Switch language → ${next}`}
    >
      <Languages />
      <span className="sr-only">{next}</span>
    </Button>
  );
}
