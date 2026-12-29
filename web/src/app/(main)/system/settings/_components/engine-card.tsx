"use client";

import * as React from "react";

import { PlugIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { t } from "@/lib/i18n";

type MobsfConfig = {
  api_url: string;
  configured: boolean;
  api_key_masked: string;
};

type ProbeState = { busy: boolean; ok: boolean | null; reason: string };

// 「外挂引擎」卡片：外部引擎（MobSF / AI-Infra-Guard / …）的接入配置统一在此
// 管理。每个引擎一节，结构统一（API 地址 + API Key + 测试连接 + 状态灯）；
// 新引擎接入时往下加一节即可。后端：/api/mobsf/config、/api/mobsf/test。
export function EnginesCard() {
  // MobSF
  const [mobsfUrl, setMobsfUrl] = React.useState("");
  const [mobsfKeyMasked, setMobsfKeyMasked] = React.useState("");
  const [mobsfKeyInput, setMobsfKeyInput] = React.useState("");
  const [mobsfConfigured, setMobsfConfigured] = React.useState(false);
  const [mobsfLoaded, setMobsfLoaded] = React.useState(false);
  const [savingMobsf, setSavingMobsf] = React.useState(false);
  const [mobsfProbe, setMobsfProbe] = React.useState<ProbeState>({ busy: false, ok: null, reason: "" });

  const loadMobsf = React.useCallback(() => {
    api
      .mobsfConfig()
      .then((c) => {
        setMobsfUrl(c.api_url);
        setMobsfKeyMasked(c.api_key_masked);
        setMobsfConfigured(c.configured);
        setMobsfLoaded(true);
      })
      .catch(() => setMobsfLoaded(true));
  }, []);

  React.useEffect(() => {
    loadMobsf();
  }, [loadMobsf]);

  const saveMobsf = () => {
    const url = mobsfUrl.trim();
    const key = mobsfKeyInput.trim();
    if (url && !/^https?:\/\//.test(url)) {
      toast.error(t("API 地址必须以 http:// 或 https:// 开头"));
      return;
    }
    if (!url && !key) {
      toast.error(t("请填写 API 地址或 API Key"));
      return;
    }
    setSavingMobsf(true);
    api
      .saveMobsfConfig(url, key)
      .then((c) => {
        setMobsfUrl(c.api_url);
        setMobsfKeyMasked(c.api_key_masked);
        setMobsfConfigured(c.configured);
        setMobsfKeyInput("");
        setMobsfProbe({ busy: false, ok: null, reason: "" });
        toast.success(t("已保存 MobSF 接入配置"));
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingMobsf(false));
  };

  const testMobsf = () => {
    setMobsfProbe({ busy: true, ok: null, reason: "探测中…" });
    api
      .testMobsf()
      .then((r) => setMobsfProbe({ busy: false, ok: r.ok, reason: r.reason }))
      .catch((e) => setMobsfProbe({ busy: false, ok: false, reason: (e as Error).message }));
  };

  // ---- AI-Infra-Guard（AI 原生应用安全审计 · 无 Key 仅 API 地址）----
  const [aigUrl, setAigUrl] = React.useState("");
  const [aigConfigured, setAigConfigured] = React.useState(false);
  const [aigLoaded, setAigLoaded] = React.useState(false);
  const [savingAig, setSavingAig] = React.useState(false);
  const [aigProbe, setAigProbe] = React.useState<ProbeState>({ busy: false, ok: null, reason: "" });

  const loadAig = React.useCallback(() => {
    api
      .aigConfig()
      .then((c) => {
        setAigUrl(c.api_url);
        setAigConfigured(c.configured);
        setAigLoaded(true);
      })
      .catch(() => setAigLoaded(true));
  }, []);

  React.useEffect(() => {
    loadAig();
  }, [loadAig]);

  const saveAig = () => {
    const url = aigUrl.trim();
    if (url && !/^https?:\/\//.test(url)) {
      toast.error(t("API 地址必须以 http:// 或 https:// 开头"));
      return;
    }
    setSavingAig(true);
    api
      .saveAigConfig(url)
      .then((c) => {
        setAigUrl(c.api_url);
        setAigConfigured(c.configured);
        setAigProbe({ busy: false, ok: null, reason: "" });
        toast.success(t("已保存 AI-Infra-Guard 接入配置"));
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingAig(false));
  };

  const testAig = () => {
    setAigProbe({ busy: true, ok: null, reason: "探测中…" });
    api
      .testAig()
      .then((r) => setAigProbe({ busy: false, ok: r.ok, reason: r.reason }))
      .catch((e) => setAigProbe({ busy: false, ok: false, reason: (e as Error).message }));
  };

  const probeDot = (p: ProbeState) =>
    p.ok === true ? (
      <span className="text-emerald-500">{t("● 已连通")}</span>
    ) : p.ok === false ? (
      <span className="text-red-500">● {p.reason}</span>
    ) : (
      <span className="text-muted-foreground">● {p.reason || "未测试"}</span>
    );

  const consoleUrl = React.useMemo(() => {
    if (typeof window === "undefined") return "";
    return window.location.origin;
  }, []);
  // ---- M2 动态轨：Device Worker（移动动态执行节点，HTTP 轮询命令队列）----
  const [mobileCfg, setMobileCfg] = React.useState<{
    configured: boolean;
    token: string;
    token_masked: string;
    worker_online: boolean;
    worker_devices: string[];
    worker_last_seen: string;
    worker_needs_update?: boolean;
    worker_script_sha?: string;
  } | null>(null);
  const [mobileLoaded, setMobileLoaded] = React.useState(false);
  const [rotating, setRotating] = React.useState(false);

  const workerStartCmd = React.useMemo(() => {
    if (!consoleUrl || !mobileCfg?.token) return "";
    return "python device_worker.py --console " + consoleUrl + " --token " + mobileCfg.token;
  }, [consoleUrl, mobileCfg?.token]);
  const loadMobile = React.useCallback(() => {
    api
      .getMobileConfig()
      .then((c) => {
        setMobileCfg(c);
        setMobileLoaded(true);
      })
      .catch(() => setMobileLoaded(true));
  }, []);

  React.useEffect(() => {
    loadMobile();
    const timer = setInterval(loadMobile, 10000); // Worker 心跳状态 10s 自动刷新
    return () => clearInterval(timer);
  }, [loadMobile]);

  const rotateMobileToken = () => {
    setRotating(true);
    api
      .rotateMobileToken()
      .then((c) => {
        setMobileCfg((prev) =>
          prev
            ? {
                ...prev,
                configured: c.configured,
                token: c.token,
                token_masked: c.token_masked,
              }
            : prev
        );
        toast.success(t("认证 token 已更换——旧 token 立即失效，Device Worker 需重启"));
      })
      .catch((e) => toast.error("更换失败：" + (e as Error).message))
      .finally(() => setRotating(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugIcon className="size-4" />
          外挂引擎
        </CardTitle>
        <CardDescription>
          外部引擎的接入配置统一在此管理：填 API 地址与 Key，保存后用「测试连接」验证连通性与
          Key 有效性。未配置的引擎不影响其它功能——对应能力（如移动静态扫描）以工具形态按需出现。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {/* ---- MobSF（移动静态分析）---- */}
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <Label className="text-sm font-semibold">{t("MobSF（移动静态分析）")}</Label>
            <span
              className={`text-xs ${mobsfConfigured ? "text-emerald-500" : "text-muted-foreground"}`}
            >
              {mobsfConfigured ? `已配置（Key ${mobsfKeyMasked}）` : "未配置"}
            </span>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mobsf-url" className="text-muted-foreground text-sm font-normal">
              API 地址
            </Label>
            <Input
              id="mobsf-url"
              value={mobsfUrl}
              placeholder={t("http://host:8000（docker mobsfsec/mobsf 默认 8000）")}
              disabled={!mobsfLoaded || savingMobsf}
              onChange={(e) => setMobsfUrl(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mobsf-key" className="text-muted-foreground text-sm font-normal">
              API Key {mobsfConfigured && mobsfKeyMasked && (
                <span className="ml-1 text-emerald-500">已配置（{mobsfKeyMasked}）</span>
              )}
            </Label>
            <Input
              id="mobsf-key"
              type="password"
              autoComplete="off"
              value={mobsfKeyInput}
              placeholder={mobsfConfigured ? "已配置（输入新 Key 则覆盖）" : "输入 REST API Key"}
              disabled={!mobsfLoaded || savingMobsf}
              onChange={(e) => setMobsfKeyInput(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={saveMobsf} disabled={!mobsfLoaded || savingMobsf}>
                保存
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={testMobsf}
                disabled={!mobsfLoaded || mobsfProbe.busy}
              >
                {mobsfProbe.busy ? "测试中…" : "测试连接"}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">{probeDot(mobsfProbe)}</p>
          </div>
          <p className="text-muted-foreground text-xs leading-relaxed">
            MobSF 由你自行部署（例如{" "}
            <code className="font-mono">docker run -it --rm -p 8000:8000 mobsfsec/mobsf</code>），
            REST API Key 见部署实例的环境配置。接入后，任务里的 APK/IPA 附件可用
            <b> mobsf_scan</b> 工具交给它做全量静态扫描（manifest 分析 / 代码规则 / 硬编码密钥），
            结果自动落 finding 与组件。
          </p>
        </div>

        {/* ---- M2 动态轨：Device Worker（移动动态执行节点）---- */}
        <div className="border-t pt-4 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <Label className="text-sm font-semibold">{t("Device Worker（移动 / Windows 应用动态分析 · 设备执行节点）")}</Label>
            <span
              className={`text-xs ${
                !mobileCfg?.worker_online
                  ? "text-muted-foreground"
                  : mobileCfg?.worker_needs_update
                    ? "text-amber-500"
                    : "text-emerald-500"
              }`}
            >
              {mobileCfg?.worker_online
                ? `● 在线 · ${mobileCfg.worker_devices?.length ?? 0} 台设备` + (mobileCfg.worker_last_seen ? ` · 最近心跳 ${mobileCfg.worker_last_seen}` : "") + (mobileCfg.worker_needs_update ? ` · ⚠️ ${t("Worker 脚本需更新（重新下载并重启）")}` : "")
                : "● 离线（Worker 未连接）"}
            </span>
          </div>
          <p className="text-muted-foreground text-xs leading-relaxed">
            在<b>{t("能网络直达本控制台")}</b>的机器上运行 Device Worker（Python 轻量进程）——支持两种执行轨：
            移动轨经 adb 在模拟器/真机执行（<b>mobile_exec / mobile_ui_dump / mobile_tap / mobile_text</b> 等工具）；
            Windows 轨在 VM/主机本机执行 PowerShell（<b>win_fetch / win_baseline / win_install / win_netstat / win_sigcheck</b> 命令族——
            文件分发 / 基线快照 / 静默安装 / 运行监控 / 授权组件分析）。
            均经由 HTTP 轮询命令队列路由到 Worker 执行，结果回传自动落 finding；无长连接可断——网络波动、设备重启不影响命令投递。
          </p>
          <div className="flex flex-col gap-1.5">
            <Label className="text-muted-foreground text-sm font-normal">
              Worker 启动命令（在执行目标可达的机器上执行）
            </Label>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded-md border bg-muted/40 px-2 py-1.5 font-mono text-xs">
                {workerStartCmd || "—"}
              </code>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  navigator.clipboard.writeText(workerStartCmd);
                  toast.success(t("启动命令已复制"));
                }}
                disabled={!workerStartCmd}
              >
                复制
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  window.open("/api/mobile/worker/download?token=" + (mobileCfg?.token ?? ""), "_blank");
                }}
                disabled={!mobileCfg?.token}
              >
                下载 device_worker.py
              </Button>
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label className="text-muted-foreground text-sm font-normal">
              认证 Token {mobileCfg?.configured && mobileCfg.token_masked && (
                <span className="ml-1 font-mono text-emerald-500">
                  已配置（{mobileCfg.token_masked}）
                </span>
              )}
            </Label>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded-md border bg-muted/40 px-2 py-1.5 font-mono text-xs">
                {mobileCfg?.token || "—"}
              </code>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  navigator.clipboard.writeText(mobileCfg?.token ?? "");
                  toast.success(t("token 已复制"));
                }}
                disabled={!mobileCfg?.token}
              >
                复制
              </Button>
              <Button size="sm" variant="outline" onClick={rotateMobileToken} disabled={!mobileLoaded || rotating}>
                {rotating ? "更换中…" : "更换 Token"}
              </Button>
              <Button size="sm" variant="ghost" onClick={loadMobile} disabled={!mobileLoaded}>
                刷新状态
              </Button>
            </div>
          </div>
          {mobileCfg?.worker_online && (mobileCfg.worker_devices?.length ?? 0) > 0 && (
            <div className="rounded-md border p-2">
              <div className="text-xs text-muted-foreground mb-1">{t("Worker 可见的 adb 设备：")}</div>
              <div className="flex flex-wrap gap-1.5">
                {mobileCfg!.worker_devices.map((d) => (
                  <span key={d} className="rounded bg-muted/60 px-1.5 py-0.5 font-mono text-xs">
                    {d}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* ---- AI-Infra-Guard（AI 原生应用安全审计）---- */}
        <div className="border-t pt-4 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <Label className="text-sm font-semibold">{t("AI-Infra-Guard（AI 原生应用安全审计）")}</Label>
            <span
              className={`text-xs ${aigConfigured ? "text-emerald-500" : "text-muted-foreground"}`}
            >
              {aigConfigured ? `已配置（${aigUrl}）` : "未配置"}
            </span>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="aig-url" className="text-muted-foreground text-sm font-normal">
              API 地址
            </Label>
            <Input
              id="aig-url"
              value={aigUrl}
              placeholder={t("http://host:8088（Tencent AI-Infra-Guard 默认 8080/8088）")}
              disabled={!aigLoaded || savingAig}
              onChange={(e) => setAigUrl(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={saveAig} disabled={!aigLoaded || savingAig}>
                保存
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={testAig}
                disabled={!aigLoaded || aigProbe.busy}
              >
                {aigProbe.busy ? "测试中…" : "测试连接"}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">{probeDot(aigProbe)}</p>
          </div>
          <p className="text-muted-foreground text-xs leading-relaxed">
            AI-Infra-Guard 由你自行部署（Tencent 开源，REST API 无鉴权，仅内网使用）。
            接入后，任务里的 AI 原生目标可交给它：AI 基础设施实例（Ollama/ComfyUI 等）做
            指纹与 CVE 匹配（<b>aig_scan</b> 工具自适应选择 ai_infra_scan/agent_scan/mcp_scan/
            model_redteam_report 四类型），MCP/Skills 代码包由平台三层审计覆盖（见 code-audit 技能）。
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
