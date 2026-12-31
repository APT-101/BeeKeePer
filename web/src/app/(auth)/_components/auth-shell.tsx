"use client";

import * as React from "react";

import { Eye, EyeOff, Moon, Sun } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { getLang, switchLang, t } from "@/lib/i18n";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

const TOOL_BTN =
  "flex size-9 items-center justify-center rounded-full border border-white/50 bg-white/60 text-slate-700 backdrop-blur-md transition-colors hover:bg-white/85 dark:border-white/15 dark:bg-white/10 dark:text-slate-100 dark:hover:bg-white/20";

/** 登录/初始化页共用的背景（明暗双主题）与蒙版。 */
export function AuthBackdrop() {
  return (
    <>
      <div
        aria-hidden="true"
        className="absolute inset-0 bg-[url('/login-bg-light.jpg')] bg-cover bg-center dark:bg-[url('/login-bg-dark.jpg')]"
      />
      <div
        aria-hidden="true"
        className="absolute inset-0 bg-gradient-to-r from-white/90 via-white/60 to-white/10 dark:from-[#050B14]/92 dark:via-[#07101E]/70 dark:to-[#07101E]/10"
      />
    </>
  );
}

/** 背景上的居中提示块（检查登录状态/初始化状态时用）。 */
export function AuthStatus({ children }: { children: React.ReactNode }) {
  return (
    <div className="relative flex min-h-dvh items-center justify-center overflow-hidden bg-background">
      <AuthBackdrop />
      <div
        role="status"
        className="relative z-10 rounded-[16px] border border-white/50 bg-white/75 px-6 py-4 text-sm text-muted-foreground shadow-xl backdrop-blur-xl dark:border-white/10 dark:bg-[#0C1420]/70"
      >
        {children}
      </div>
      <div className="absolute right-5 top-5 z-20">
        <AuthToolbar />
      </div>
    </div>
  );
}

/** 主题 + 语言切换。 */
export function AuthToolbar() {
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const toggleTheme = () => {
    // Flip the *actually visible* theme, not the stored mode. A stored mode of
    // "system" (set from the in-app theme switcher) can resolve to light/dark
    // depending on the OS; deciding from the DOM guarantees that one click
    // changes what the user sees and, more importantly, that the explicit
    // light/dark cookie used after login matches the selected theme.
    const isDark = document.documentElement.classList.contains("dark");
    const next = isDark ? "light" : "dark";
    setThemeMode(next);
    void persistPreference("theme_mode", next);
  };
  return (
    <div className="flex items-center gap-2">
      <Button
        type="button"
        variant="ghost"
        size="icon"
        onClick={switchLang}
        aria-label={t("切换语言")}
        title={t("切换语言")}
        className={cn(TOOL_BTN, "text-[11px] font-semibold")}
      >
        {getLang() === "en" ? "中文" : "EN"}
      </Button>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        onClick={toggleTheme}
        aria-label={t("切换主题")}
        title={t("切换主题")}
        className={TOOL_BTN}
      >
        <Sun className="hidden dark:block" />
        <Moon className="block dark:hidden" />
      </Button>
    </div>
  );
}

/** 登录/初始化页共用的毛玻璃卡片框架（品牌 + 工具栏 + 版本号）。 */
export function AuthShell({ children }: { children: React.ReactNode }) {
  const [version, setVersion] = React.useState("");
  React.useEffect(() => {
    api
      .health()
      .then((h) => setVersion(h.version || ""))
      .catch(() => {});
  }, []);
  return (
    <div className="relative flex min-h-dvh w-full items-center overflow-hidden bg-background">
      <AuthBackdrop />
      <div className="relative z-10 flex w-full items-center justify-center px-5 py-10 sm:px-8 lg:justify-start lg:pl-[7vw]">
        <div className="w-full max-w-[420px] rounded-[20px] border border-white/60 bg-white/80 p-7 shadow-[0_28px_80px_-28px_rgba(15,23,42,0.55)] backdrop-blur-xl sm:p-8 dark:border-white/10 dark:bg-[#0C1420]/72 dark:shadow-[0_28px_90px_-24px_rgba(0,0,0,0.75)]">
          <div className="flex items-center gap-3">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logo.png" alt="NS-5" width={44} height={44} className="size-11 object-contain" />
            <div className="min-w-0">
              <div className="ns5-wordmark text-[20px] leading-none tracking-tight">NS-5</div>
              <div className="mt-1 text-[10.5px] uppercase tracking-[0.14em] text-muted-foreground">
                {t("AI 原生安全评估")}
              </div>
            </div>
            <div className="ml-auto">
              <AuthToolbar />
            </div>
          </div>

          <div className="mt-8">{children}</div>

          <div className="mt-6 flex items-center justify-between border-t border-black/5 pt-4 text-[10.5px] text-muted-foreground dark:border-white/10">
            <span>{t("AI 原生安全评估平台")}</span>
            {version && <span className="font-mono">{version.startsWith("v") ? version : `v${version}`}</span>}
          </div>
        </div>
      </div>
    </div>
  );
}

/** 带显示/隐藏切换的密码输入框。 */
export function PasswordInput({
  id,
  value,
  onChange,
  placeholder,
  autoComplete,
  autoFocus,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  autoComplete?: string;
  autoFocus?: boolean;
}) {
  const [show, setShow] = React.useState(false);
  return (
    <div className="relative">
      <Input
        id={id}
        type={show ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoComplete={autoComplete}
        autoFocus={autoFocus}
        className="bg-white/80 pr-10 backdrop-blur-sm dark:bg-white/5"
      />
      <button
        type="button"
        onClick={() => setShow((s) => !s)}
        aria-label={show ? t("隐藏密码") : t("显示密码")}
        title={show ? t("隐藏密码") : t("显示密码")}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-md text-muted-foreground transition-colors hover:text-foreground"
      >
        {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}
