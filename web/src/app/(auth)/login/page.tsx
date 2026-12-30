"use client";

import { useEffect, useState } from "react";

import { Moon, Sun } from "lucide-react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";
import { t } from "@/lib/i18n";

export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [version, setVersion] = useState("");
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const toggleTheme = () => {
    const next = themeMode === "dark" ? "light" : "dark";
    setThemeMode(next);
    void persistPreference("theme_mode", next);
  };

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion(h.version || ""))
      .catch(() => {});
  }, []);

  useEffect(() => {
    // 已登录直接进主界面（静态导出下无 middleware 代劳这层跳转）。
    const token = auth.getToken();
    if (token) {
      // localStorage 可能仍有凭据但 cookie 已丢失。先同步，再发起全新请求，
      // 避免服务端守卫或路由缓存把跳转送回仍处于 checking 状态的登录页。
      auth.setToken(token);
      window.location.replace("/function/tasks");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError(t("无法连接到后端服务")))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const { token } = await api.login("admin", password);
      auth.setToken(token);
      window.location.replace("/function/tasks");
    } catch {
      setError(t("用户名或密码错误"));
    } finally {
      setLoading(false);
    }
  }

  const backdrop = (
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

  const themeToggle = (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      onClick={toggleTheme}
      aria-label={t("切换主题")}
      title={t("切换主题")}
      className="relative z-20 size-9 rounded-full border border-white/50 bg-white/60 text-slate-700 backdrop-blur-md hover:bg-white/85 dark:border-white/15 dark:bg-white/10 dark:text-slate-100 dark:hover:bg-white/20"
    >
      <Sun className="hidden dark:block" />
      <Moon className="block dark:hidden" />
    </Button>
  );

  if (checking) {
    return (
      <div className="relative flex min-h-dvh items-center justify-center overflow-hidden bg-background">
        {backdrop}
        <div
          role="status"
          className="relative z-10 rounded-[16px] border border-white/50 bg-white/75 px-6 py-4 text-sm text-muted-foreground shadow-xl backdrop-blur-xl dark:border-white/10 dark:bg-[#0C1420]/70"
        >
          {t("正在检查登录状态…")}
        </div>
        <div className="absolute right-5 top-5">{themeToggle}</div>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-dvh w-full items-center overflow-hidden bg-background">
      {backdrop}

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
            <div className="ml-auto">{themeToggle}</div>
          </div>

          <div className="mt-8 space-y-2">
            <h2 className="text-[24px] font-semibold tracking-tight">{t("登录")}</h2>
            <p className="text-[12.5px] leading-relaxed text-muted-foreground">
              {t("欢迎回来，请输入密码以继续使用 NS-5")}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="username">{t("用户名")}</Label>
              <Input
                id="username"
                value="admin"
                readOnly
                className="bg-white/70 text-muted-foreground backdrop-blur-sm dark:bg-white/5"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="password">{t("密码")}</Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t("请输入密码")}
                autoFocus
                autoComplete="current-password"
                className="bg-white/80 backdrop-blur-sm dark:bg-white/5"
              />
            </div>
            {error && <p className="text-[12.5px] font-medium text-destructive">{error}</p>}
            <Button type="submit" className="mt-1 h-10 w-full text-[13px]" disabled={loading || !password}>
              {loading ? t("登录中...") : t("登录")}
            </Button>
          </form>

          <div className="mt-6 flex items-center justify-between border-t border-black/5 pt-4 text-[10.5px] text-muted-foreground dark:border-white/10">
            <span>{t("AI 原生安全评估平台")}</span>
            {version && <span className="font-mono">{version.startsWith("v") ? version : `v${version}`}</span>}
          </div>
        </div>
      </div>
    </div>
  );
}
