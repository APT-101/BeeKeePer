"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { Loader2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { t } from "@/lib/i18n";

import { AuthShell, AuthStatus, PasswordInput } from "../_components/auth-shell";

export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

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

  if (checking) {
    return (
      <AuthStatus>
        <span className="inline-flex items-center gap-2">
          <Loader2Icon className="size-4 animate-spin" />
          {t("正在检查登录状态…")}
        </span>
      </AuthStatus>
    );
  }

  return (
    <AuthShell>
      <div className="space-y-2">
        <h2 className="text-[24px] font-semibold tracking-tight">{t("登录")}</h2>
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          {t("欢迎回来，请输入密码以继续使用 NS-5")}
        </p>
      </div>

      <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="username">{t("用户名")}</Label>
          <input
            id="username"
            value="admin"
            readOnly
            className="flex h-9 w-full rounded-md border border-input bg-white/70 px-3 py-1 text-sm text-muted-foreground shadow-xs backdrop-blur-sm dark:bg-white/5"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="password">{t("密码")}</Label>
          <PasswordInput
            id="password"
            value={password}
            onChange={setPassword}
            placeholder={t("请输入密码")}
            autoFocus
            autoComplete="current-password"
          />
        </div>
        {error && <p className="text-[12.5px] font-medium text-destructive">{error}</p>}
        <Button type="submit" className="mt-1 h-10 w-full text-[13px]" disabled={loading || !password}>
          {loading ? (
            <>
              <Loader2Icon className="size-4 animate-spin" />
              {t("登录中...")}
            </>
          ) : (
            t("登录")
          )}
        </Button>
      </form>
    </AuthShell>
  );
}
