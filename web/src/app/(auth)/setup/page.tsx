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

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch(() => setError(t("无法连接到后端服务")))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("两次输入的密码不一致"));
      return;
    }
    if (password.length < 8) {
      setError(t("密码长度至少 8 位"));
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("初始化失败"));
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <AuthStatus>
        <span className="inline-flex items-center gap-2">
          <Loader2Icon className="size-4 animate-spin" />
          {t("正在检查初始化状态…")}
        </span>
      </AuthStatus>
    );
  }

  return (
    <AuthShell>
      <div className="space-y-2">
        <h2 className="text-[24px] font-semibold tracking-tight">{t("初始化密码")}</h2>
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          {t("首次使用 NS-5，请为账户设置一个登录密码（至少 8 位）")}
        </p>
      </div>

      <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="password">{t("新密码")}</Label>
          <PasswordInput
            id="password"
            value={password}
            onChange={setPassword}
            placeholder={t("至少 8 位")}
            autoFocus
            autoComplete="new-password"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="confirm">{t("确认密码")}</Label>
          <PasswordInput
            id="confirm"
            value={confirm}
            onChange={setConfirm}
            placeholder={t("再次输入密码")}
            autoComplete="new-password"
          />
        </div>
        {error && <p className="text-[12.5px] font-medium text-destructive">{error}</p>}
        <Button type="submit" className="mt-1 h-10 w-full text-[13px]" disabled={loading || !password || !confirm}>
          {loading ? (
            <>
              <Loader2Icon className="size-4 animate-spin" />
              {t("保存中...")}
            </>
          ) : (
            t("设置密码并登录")
          )}
        </Button>
      </form>
    </AuthShell>
  );
}
