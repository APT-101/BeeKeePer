"use client";

import * as React from "react";

import { BinaryIcon, CpuIcon, FlaskConicalIcon, KeyboardIcon, RadioTowerIcon, SearchIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings } from "@/lib/types";

import { UpdateCard } from "./_components/update-card";
import { EnginesCard } from "./_components/engine-card";
import { t } from "@/lib/i18n";

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // harness 增强（默认开）——完成判定外部评估 / 结算前验收 / 重复调用防护。
  const [goalJudge, setGoalJudge] = React.useState(true);
  const [resultVerify, setResultVerify] = React.useState(true);
  const [loopGuard, setLoopGuard] = React.useState(true);
  // harness 增强阈值（数字，即时生效）
  const [loopGuardWarn, setLoopGuardWarn] = React.useState("3");
  const [loopGuardHard, setLoopGuardHard] = React.useState("5");
  const [loopGuardWindow, setLoopGuardWindow] = React.useState("20");
  const [goalJudgeMaxContinue, setGoalJudgeMaxContinue] = React.useState("3");
  const [goalJudgeNoProgress, setGoalJudgeNoProgress] = React.useState("2");
  const [savingHarness, setSavingHarness] = React.useState(false);
  // IoT 固件反编译（IDA 无头导出）：idat 位置与限额。
  const [decompIdaDir, setDecompIdaDir] = React.useState("");
  const [decompPlugin, setDecompPlugin] = React.useState("");
  const [decompTimeout, setDecompTimeout] = React.useState("1800");
  const [decompMaxComps, setDecompMaxComps] = React.useState("8");
  const [decompQuota, setDecompQuota] = React.useState("2048");
  const [decompStatus, setDecompStatus] = React.useState<Settings["decompile_status"]>(undefined);
  const [savingDecompile, setSavingDecompile] = React.useState(false);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setGoalJudge(s.goal_judge_enabled !== false);
    setResultVerify(s.result_verify_enabled !== false);
    setLoopGuard(s.loop_guard_enabled !== false);
    setLoopGuardWarn(String(s.loop_guard_warn ?? 3));
    setLoopGuardHard(String(s.loop_guard_hard ?? 5));
    setLoopGuardWindow(String(s.loop_guard_window ?? 20));
    setGoalJudgeMaxContinue(String(s.goal_judge_max_continue ?? 3));
    setGoalJudgeNoProgress(String(s.goal_judge_no_progress_stop ?? 2));
    setDecompIdaDir(s.decompile_ida_install_dir ?? "");
    setDecompPlugin(s.decompile_idat_plugin_path ?? "");
    setDecompTimeout(String(s.decompile_status?.timeout_seconds ?? s.decompile_timeout_seconds ?? 1800));
    setDecompMaxComps(String(s.decompile_status?.max_components ?? s.decompile_max_components ?? 8));
    setDecompQuota(String(s.decompile_status?.quota_mb ?? s.decompile_task_quota_mb ?? 2048));
    setDecompStatus(s.decompile_status);
  }, []);

  const saveDecompile = () => {
    const timeout = Number(decompTimeout);
    const maxComps = Number(decompMaxComps);
    const quota = Number(decompQuota);
    if (!Number.isInteger(timeout) || timeout < 60 || timeout > 86400) {
      toast.error(t("超时必须是 60–86400 之间的整数（秒）"));
      return;
    }
    if (!Number.isInteger(maxComps) || maxComps < 1 || maxComps > 32) {
      toast.error(t("单次勾选上限必须是 1–32 之间的整数"));
      return;
    }
    if (!Number.isInteger(quota) || quota < 1 || quota > 102400) {
      toast.error(t("产物配额必须是 1–102400 之间的整数（MB）"));
      return;
    }
    setSavingDecompile(true);
    api
      .setSettings({
        decompile_ida_install_dir: decompIdaDir.trim(),
        decompile_idat_plugin_path: decompPlugin.trim(),
        decompile_timeout_seconds: timeout,
        decompile_max_components: maxComps,
        decompile_task_quota_mb: quota,
      })
      .then((s2) => {
        apply(s2);
        toast.success(t("已保存反编译配置"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingDecompile(false));
  };

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("并发数必须是大于 0 的整数"));
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success(t("已保存并发工作 agent 数（对之后启动的任务生效）"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success(t("已保存 Python 解释器配置"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? t("已开启 Agent 自动绑定流量") : t("已关闭 Agent 自动绑定流量"));
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? t("已开启 noa 上下文压缩（对之后启动的运行生效）") : t("已关闭 noa 上下文压缩（恢复内置压缩）"));
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const toggleGoalJudge = (v: boolean) => {
    setGoalJudge(v);
    api
      .setSettings({ goal_judge_enabled: v })
      .then(apply)
      .catch((e) => {
        setGoalJudge(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const toggleResultVerify = (v: boolean) => {
    setResultVerify(v);
    api
      .setSettings({ result_verify_enabled: v })
      .then(apply)
      .catch((e) => {
        setResultVerify(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const toggleLoopGuard = (v: boolean) => {
    setLoopGuard(v);
    api
      .setSettings({ loop_guard_enabled: v })
      .then(apply)
      .catch((e) => {
        setLoopGuard(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  const saveHarnessThresholds = () => {
    const nums = [loopGuardWarn, loopGuardHard, loopGuardWindow, goalJudgeMaxContinue, goalJudgeNoProgress].map((v) => Number(v));
    if (nums.some((n) => !Number.isInteger(n) || n <= 0)) {
      toast.error(t("阈值必须是正整数"));
      return;
    }
    const [warn, hard, win, maxCont, noProg] = nums;
    if (hard <= warn) {
      toast.error(t("硬停阈值必须大于警告阈值"));
      return;
    }
    if (win < 5 || win > 500) {
      toast.error(t("重复检测窗口需在 5–500 之间"));
      return;
    }
    setSavingHarness(true);
    api
      .setSettings({
        loop_guard_warn: warn,
        loop_guard_hard: hard,
        loop_guard_window: win,
        goal_judge_max_continue: maxCont,
        goal_judge_no_progress_stop: noProg,
      })
      .then((s2) => {
        apply(s2);
        toast.success(t("阈值已保存"));
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingHarness(false));
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success(t("已保存网络搜索配置"));
      })
      .catch((e) => {
        toast.error(t("保存失败：") + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success(t("已保存 Brave API Key"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success(t("已保存 Tavily API Key"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? t("已保存出口代理") : t("已清除出口代理（改为直连）"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? t("已保存全局代理") : t("已清除全局代理（改为直连）"));
      })
      .catch((e) => toast.error(t("保存失败：") + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error(t("搜索测试失败：") + (r.error || t("未知错误")));
      })
      .catch((e) => toast.error(t("搜索测试失败：") + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-[20px] font-semibold tracking-tight">{t("系统配置")}</h1>
        <p className="mt-1 text-[11.5px] text-muted-foreground">{t("全局运行时开关")}</p>
      </div>

      {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
          的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
          多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
          column-gap 只管列间距，行间距要由子元素自己给。 */}
      <div className="grid gap-4 md:gap-6 lg:grid-cols-2 items-start">
        {/* ---- 网络与运行时 ---- */}
        <div className="flex flex-col gap-4 md:gap-6">
        <UpdateCard />
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("流量捕获")}
</CardTitle>
            <CardDescription>
              开启后，所有 Agent 的 HTTP 流量经记录代理全量落库，并向 Agent 注入 traffic_search / traffic_get
              工具与代理配置（提示词含代理说明）。
              <br />
              {t("关闭（默认）时不记录任何流量：Agent")}
<b>{t("不会")}</b>{t("拿到代理配置与流量工具，提示词也")}<b>{t("不含")}</b>代理相关内容。切换后会即时重建 Agent 生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture ? t("已开启 · 正在记录流量并注入代理") : t("已关闭 · 不记录、不注入代理")}
            </Label>
            <Switch
              id="traffic-capture"
              aria-label={t("流量捕获")}
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Agent 自动绑定流量")}
</CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              {t("默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。")}
<b>{t("查阅数据包及额外的工具调用会增加 Token 消耗。")}</b>
              <br />
              TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮 Agent
              生效；关闭后会立即拒绝新的自动绑定。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? t("已开启 · 会增加 Token 消耗") : t("已关闭 · 可继续人工绑定")}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-label={t("Agent 自动绑定流量")}
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("全局代理")}
</CardTitle>
            <CardDescription>
              所有 Agent 的<b>{t("目标流量")}</b>{t("经此代理出网（隐藏源 IP / 走跳板）。支持")} <b>http / https / socks5</b>，可带{" "}
              <code>user:pass</code> 认证。留空=直连。
              <br />
              开启<b>{t("流量捕获")}</b>{t("时，它作为记录代理的")}<b>{t("上游")}</b>（流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入
              Agent 的 bash / WebFetch 出网。与网络搜索代理、LLM 代理相互独立。
              <br />
              <b>{t("提示")}</b>{t("：socks5 在")}<b>{t("关闭捕获")}</b>{t("时依赖各命令行工具对")} <code>ALL_PROXY</code> 的支持（curl
              可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
              亲自拨号，工具无感知、稳定生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              {t("代理地址")}
</Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder={t("socks5://user:pass@host:1080 或 http://host:port（留空=直连）")}
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                {t("保存")}
</Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? t("已配置 · 所有目标流量经此代理出网") : t("未配置 · 目标流量直连出网")}
            </p>
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              {t("网络搜索")}
</CardTitle>
            <CardDescription>
              这是网络搜索的<b>{t("总开关 + 来源配置")}</b>{t("。开启后，才能在")}<b>{t("每个 Agent 的配置")}</b>里单独选择是否启用
              <b>web_search</b>{t("（仅返回标题/链接/摘要，不抓取正文；抓取由 WebFetch 负责）。网络搜索")}<b>{t("不走")}</b>
              {t("记录代理，独立于流量捕获。")}
<br />
              来源可选 <b>DuckDuckGo（ddgs）</b>{t("（无需 Key）、")}<b>{t("Brave（免费版）")}</b>（需填写 Brave API Key）、{" "}
              <b>Tavily</b>{t("（需填写 Tavily API Key）或")} <b>DeepSeek</b>（复用当前 LLM 配置）。总开关关闭时，各
              Agent 的网络搜索开关不可用。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? t("总开关已开启 · 可在各 Agent 配置里单独启用") : t("已关闭 · 各 Agent 无法启用网络搜索")}
              </Label>
              <Switch
                id="web-search"
              aria-label={t("网络搜索")}
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">{t("搜索来源")}</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder={t("选择来源")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">{t("DuckDuckGo（ddgs · 免费无 Key）")}</SelectItem>
                    <SelectItem value="brave-free">{t("Brave（免费版 · 需 Key）")}</SelectItem>
                    <SelectItem value="tavily">{t("Tavily（需 Key）")}</SelectItem>
                    <SelectItem value="deepseek">{t("DeepSeek（官方）")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">{t("DeepSeek 官方联网搜索")}</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  该来源直接复用<b>{t("当前激活的 LLM 配置")}</b>。因此它
                  <b>{t("仅支持 DeepSeek 官方模型")}</b>{t("，且该配置")}<b>{t("必须使用 anthropic 协议")}</b>
                  {t("——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。")}
</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  与其它来源不同，搜索由 <b>{t("DeepSeek 服务端执行")}</b>：每次搜索会额外消耗一次模型调用（产生 Token
                  费用），搜索请求<b>{t("不经过上面的出口代理")}</b>{t("，也")}<b>{t("不计入流量留痕")}</b>{t("；返回结果")}<b>{t("只有标题和链接")}</b>
                  {t("（无摘要），需要正文时由 WebFetch 抓取。")}
</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t("是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。")}
</p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">{t("已配置")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? t("已配置（留空则不变）") : t("输入 Brave API Key")}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    {t("保存")}
</Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    {t("已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。")}
</p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t("免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。")}
</p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">{t("已配置")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? t("已配置（留空则不变）") : t("输入 Tavily API Key（tvly-…）")}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    {t("保存")}
</Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    {t("已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。")}
</p>
                )}
                <p className="text-muted-foreground text-xs">{t("前往 https://tavily.com 注册并获取 API Key。")}</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  {t("出口代理（可选）")}
</Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder={t("http://host:port 或 socks5://host:port（留空=直连）")}
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    {t("保存")}
</Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t("独立出口代理，仅用于访问搜索端点（VPN/SOCKS 等）。与记录流量的 MITM 代理无关；网络不通时经此代理访问。")}
</p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  {t("用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。")}
</p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? t("测试中…") : t("测试搜索")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("自定义脚本 · Python 解释器")}
</CardTitle>
            <CardDescription>
              自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
              特定版本的绝对路径，留空则运行时自动检测。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("/usr/bin/python3（留空=自动检测）")}
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                {t("重新检测")}
</Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                {t("保存")}
</Button>
            </div>
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              {t("工作并发 · Work Agent 数")}
</CardTitle>
            <CardDescription>
              {t("每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后")}
<b>{t("对之后启动的任务生效")}</b>，正在运行的任务不受影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                {t("保存")}
</Button>
            </div>
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              {t("会话输入框发送键位")}
</CardTitle>
            <CardDescription>
              {t("对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。")}
<br />
              该偏好<b>{t("只存在本浏览器")}</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              {t("发送方式")}
</Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
        </div>
        {/* ---- 引擎与高级能力 ---- */}
        <div className="flex flex-col gap-4 md:gap-6">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("操作约束注入")}
</CardTitle>
            <CardDescription>
              开启后，把每个任务的<b>{t("操作约束")}</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
              的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
              <br />
              可分别控制注入到 <b>{t("规划者（planner）")}</b>{t("与")} <b>{t("执行者（worker）")}</b>
              {t("；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。")}
</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                注入规划者（planner）{injectPlanner ? t(" · 已开启") : t(" · 已关闭")}
              </Label>
              <Switch
                id="inject-planner"
              aria-label={t("注入规划者")}
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                注入执行者（worker）{injectWorker ? t(" · 已开启") : t(" · 已关闭")}
              </Label>
              <Switch
                id="inject-worker"
              aria-label={t("注入执行者")}
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <BinaryIcon className="size-4" />
              {t("反编译导出（固件组件伪 C 代码 · IDA 无头模式）")}
</CardTitle>
            <CardDescription>
              在任务详情的<b>{t("固件反编译")}</b>页勾选组件即可导出每个函数的伪 C 代码，产物落在
              <code className="mx-1">data/tasks/&lt;id&gt;/decompile/&lt;sha8&gt;/</code>
              下——导出操作由 UI 触发（不占 Agent 工具集），产物文件可被 Agent 按路径 Read 引用（供后续分析上下文），也可人工查阅。这里配置 idat 的位置与限额：
              安装目录留空时依次回退到环境变量 <code>ARTEX_IDA_DIR</code> {t("和")} <code>PATH</code> 里的
              <code className="mx-1">idat</code>。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="text-xs">
              {decompStatus?.ok ? (
                <span className="text-emerald-500">
                  已检测到：<code>{decompStatus.idat}</code> {t("· 插件")} <code>{decompStatus.plugin}</code>
                </span>
              ) : (
                <span className="text-red-500">
                  不可用：{decompStatus?.error || t("尚未检测")}（建导出任务会直接报错）
                </span>
              )}
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="decomp-ida-dir" className="text-muted-foreground text-sm font-normal">
                  {t("IDA 安装目录")}
</Label>
                <Input
                  id="decomp-ida-dir"
                  value={decompIdaDir}
                  onChange={(e) => setDecompIdaDir(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="decomp-plugin" className="text-muted-foreground text-sm font-normal">
                  {t("INP.py 路径")}
</Label>
                <Input
                  id="decomp-plugin"
                  value={decompPlugin}
                  onChange={(e) => setDecompPlugin(e.target.value)}
                  placeholder={t("留空 = <IDA>/plugins/INP.py")}
                  className="font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="decomp-timeout" className="text-muted-foreground text-sm font-normal">
                  {t("单 job 超时（秒）")}
</Label>
                <Input
                  id="decomp-timeout"
                  value={decompTimeout}
                  onChange={(e) => setDecompTimeout(e.target.value)}
                  inputMode="numeric"
                  placeholder="1800"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="decomp-max" className="text-muted-foreground text-sm font-normal">
                  {t("单次最多勾选组件")}
</Label>
                <Input
                  id="decomp-max"
                  value={decompMaxComps}
                  onChange={(e) => setDecompMaxComps(e.target.value)}
                  inputMode="numeric"
                  placeholder="8"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="decomp-quota" className="text-muted-foreground text-sm font-normal">
                  {t("单任务产物配额（MB）")}
</Label>
                <Input
                  id="decomp-quota"
                  value={decompQuota}
                  onChange={(e) => setDecompQuota(e.target.value)}
                  inputMode="numeric"
                  placeholder="2048"
                />
              </div>
              <div className="flex items-end">
                <span className="text-muted-foreground text-xs">
                  {t("并发固定 1（IDA 许可），不可调")}
</span>
              </div>
            </div>
            <div className="flex justify-end">
              <Button size="sm" disabled={!loaded || savingDecompile} onClick={saveDecompile}>
                {t("保存反编译配置")}
</Button>
            </div>
          </CardContent>
        </Card>
        <EnginesCard />
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              {t("实验功能")}
</CardTitle>
            <CardDescription>
              {t("尚在验证中的机制，默认关闭。可能改变 Agent 行为或影响稳定性，请在了解影响后启用。")}
<br />
              <b>{t("noa 上下文压缩")}</b>：<b>{t("开启")}</b>{t("= Agent 自己决定压哪段历史（模型驱动）；")}<b>{t("关闭（默认）")}</b> = 系统按上下文窗口自动压缩（摘要仍由模型生成）。
              两者互斥。压缩原文归档在 &lt;数据目录&gt;/noa/ 下，对之后启动的运行生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa 上下文压缩{noaCompaction ? t(" · 已开启") : t(" · 已关闭")}
            </Label>
            <Switch
              id="noa-compaction"
              aria-label={t("noa 上下文压缩")}
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Harness 增强")}
</CardTitle>
            <CardDescription>
              {t("为 Agent 循环加确定性兜底（默认开启，即时生效；关闭后行为与旧版一致）：")}
<br />
              <b>{t("完成判定外部评估")}</b>：planner 宣布目标达成后，由独立模型对照证据复核；驳回会重开目标并继续探索。
              <br />
              <b>{t("结算前证据验收")}</b>：任务完成前校验中高危 finding 是否有结构化 PoC；缺证据的标记 needs_validation（不阻塞完成）。
              <br />
              <b>{t("重复调用防护")}</b>：同一工具+参数+相同结果反复出现时拦截并提示换方法（不误伤结果有变化的轮询）。
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="goal-judge" className="text-sm font-normal text-muted-foreground">
                {t("完成判定外部评估")}
                {goalJudge ? t(" · 已开启") : t(" · 已关闭")}
              </Label>
              <Switch id="goal-judge"
              aria-label={t("目标达成复核")} checked={goalJudge} disabled={!loaded} onCheckedChange={toggleGoalJudge} />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="result-verify" className="text-sm font-normal text-muted-foreground">
                {t("结算前证据验收")}
                {resultVerify ? t(" · 已开启") : t(" · 已关闭")}
              </Label>
              <Switch id="result-verify"
              aria-label={t("结果验证")} checked={resultVerify} disabled={!loaded} onCheckedChange={toggleResultVerify} />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="loop-guard" className="text-sm font-normal text-muted-foreground">
                {t("重复调用防护")}
                {loopGuard ? t(" · 已开启") : t(" · 已关闭")}
              </Label>
              <Switch id="loop-guard"
              aria-label={t("循环保护")} checked={loopGuard} disabled={!loaded} onCheckedChange={toggleLoopGuard} />
            </div>
            <div className="mt-2 border-t pt-4">
              <div className="mb-2 text-xs text-muted-foreground">{t("阈值（即时生效）")}</div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                <div>
                  <Label htmlFor="lg-warn" className="text-[11px] font-normal text-muted-foreground">{t("重复警告次数")}</Label>
                  <Input id="lg-warn" type="number" min={2} max={50} value={loopGuardWarn} onChange={(e) => setLoopGuardWarn(e.target.value)} className="mt-1 h-8 text-xs" disabled={!loaded} />
                </div>
                <div>
                  <Label htmlFor="lg-hard" className="text-[11px] font-normal text-muted-foreground">{t("重复硬停次数")}</Label>
                  <Input id="lg-hard" type="number" min={3} max={100} value={loopGuardHard} onChange={(e) => setLoopGuardHard(e.target.value)} className="mt-1 h-8 text-xs" disabled={!loaded} />
                </div>
                <div>
                  <Label htmlFor="lg-window" className="text-[11px] font-normal text-muted-foreground">{t("检测窗口")}</Label>
                  <Input id="lg-window" type="number" min={5} max={500} value={loopGuardWindow} onChange={(e) => setLoopGuardWindow(e.target.value)} className="mt-1 h-8 text-xs" disabled={!loaded} />
                </div>
                <div>
                  <Label htmlFor="gj-max-cont" className="text-[11px] font-normal text-muted-foreground">{t("判定续跑上限")}</Label>
                  <Input id="gj-max-cont" type="number" min={1} max={20} value={goalJudgeMaxContinue} onChange={(e) => setGoalJudgeMaxContinue(e.target.value)} className="mt-1 h-8 text-xs" disabled={!loaded} />
                </div>
                <div>
                  <Label htmlFor="gj-noprog" className="text-[11px] font-normal text-muted-foreground">{t("无进展熔断")}</Label>
                  <Input id="gj-noprog" type="number" min={1} max={20} value={goalJudgeNoProgress} onChange={(e) => setGoalJudgeNoProgress(e.target.value)} className="mt-1 h-8 text-xs" disabled={!loaded} />
                </div>
              </div>
              <div className="mt-2 flex justify-end">
                <Button size="sm" variant="outline" disabled={!loaded || savingHarness} onClick={saveHarnessThresholds}>
                  {t("保存阈值")}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
        </div>
      </div>
  );
}
