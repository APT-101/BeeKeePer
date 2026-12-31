"use client";

import * as React from "react";
import { LoadingBlock, SimpleEmpty } from "@/components/simple-empty";
import Link from "next/link";

import { DownloadIcon, FileTextIcon, PencilIcon, PlusIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api, getToken } from "@/lib/api";
import { copyText } from "@/lib/utils";
import { t } from "@/lib/i18n";

// CATEGORY_LABELS 分类中文名（与报告管理页徽标一致——两处显示对齐）。
const CATEGORY_LABELS: Record<string, string> = {
  web: t("Web 渗透"),
  code: t("代码审计"),
  mobile: t("移动 App"),
  firmware: t("固件安全"),
  ai: t("AI 原生"),
  windows: t("Windows 应用"),
  other: t("其他"),
};

// A1 报告页签：任务探索图的 findings → 结构化报告（生成/列表/预览/导出/删除）。
export function ReportTab({ taskId, initialReportId }: { taskId: string; initialReportId?: number }) {
  const [coverage, setCoverage] = React.useState<import("@/lib/types").CoverageLedger | null>(null);
  const loadCoverage = React.useCallback(() => {
    api
      .getCoverage(taskId)
      .then((c) => setCoverage(c.coverage ?? null))
      .catch(() => setCoverage(null));
  }, [taskId]);
  React.useEffect(() => {
    loadCoverage();
  }, [loadCoverage]);

  // 报告管理页跳转进入（initialReportId）——自动载入该报告进编辑器
  React.useEffect(() => {
    if (!initialReportId) return;
    (async () => {
      try {
        const token = getToken();
        const r = await fetch(`/api/report/md/${initialReportId}/file`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (!r.ok) return; // 静默（列表态兜底——用户可从历史列表手动载入）
        const md = await r.text();
        if (md.startsWith("#") || md.includes("## ")) {
          setMdMode(true);
          setMdPreview(md);
          setMdReportId(initialReportId);
          setEditing(false);
        }
      } catch {
        // 静默
      }
    })();
  }, [initialReportId]);

  // ---- docx 交付报告（P2：模板+参数 → .docx 下载——Word 二次编辑友好）----
  const [docxTemplates, setDocxTemplates] = React.useState<
    { id: number; name: string; category: string; description: string }[]
  >([]);
  const [docxTpl, setDocxTpl] = React.useState<string>("builtin");
  const [docxProject, setDocxProject] = React.useState("");
  const [docxProduct, setDocxProduct] = React.useState("");
  const [docxTester, setDocxTester] = React.useState("");
  const [docxBusy, setDocxBusy] = React.useState(false);
  const [docxCompany, setDocxCompany] = React.useState<string>("");
  const [companies, setCompanies] = React.useState<{ id: number; name: string }[]>([]);
  // MD 智能模式（LLM 叙述章节——当前只出 Markdown 内容验收）
  const [mdMode, setMdMode] = React.useState(true);
  const [coverageOpen, setCoverageOpen] = React.useState(false);
  const [mdPreview, setMdPreview] = React.useState("");
  const [mdReportId, setMdReportId] = React.useState(0);
  const [editing, setEditing] = React.useState(false);
  const [savingMD, setSavingMD] = React.useState(false);
  const [mdBase, setMdBase] = React.useState("");
  const [convertingWord, setConvertingWord] = React.useState(false);
  // 已导出格式徽章（P1-B——旁车产物存在即亮：W/H/P）
  const [fmtFlags, setFmtFlags] = React.useState<Record<number, string[]>>({});
  const refreshFmtFlags = React.useCallback(() => {
    api.reportDocxList(Number(taskId), 50).then((r) => {
      const arr = Array.isArray(r) ? r : (r.reports ?? []);
      // file_path 基名探测：后端 ListReportDocx 返回含 file_path 时按旁车存在标记；
      // 不可得时跳过（徽章是增强信息——不阻塞主流程）
      const flags: Record<number, string[]> = {};
      for (const it of arr) {
        const fp = (it as { file_path?: string }).file_path;
        if (!fp) continue;
        const base = fp.replace(/\.(md|docx|html|pdf)$/, "");
        // 探测旁车文件（后端无批量探测 API——用 export 端点行为不可行，改为
        // 详情态在编辑器载入时探测。此处仅按 file_path 后缀标记主形态）
      }
      setFmtFlags(flags);
    }).catch(() => {});
  }, [taskId]);
  // 生成进度（P0-B——生成期间轮询 /api/report/md/progress 展示阶段）
  const [genProgress, setGenProgress] = React.useState<{ stage_text: string; pct: number } | null>(null);
  React.useEffect(() => {
    if (!docxBusy) {
      setGenProgress(null);
      return;
    }
    let alive = true;
    const poll = async () => {
      try {
        const token = getToken();
        const r = await fetch(`/api/report/md/progress?task_id=${Number(taskId)}`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (r.ok && alive) {
          const p = await r.json();
          if (p && p.stage !== "idle" && p.pct > 0) setGenProgress({ stage_text: p.stage_text, pct: p.pct });
        }
      } catch {
        // 轮询失败静默（进度是尽力而为）
      }
    };
    void poll();
    const timer = setInterval(() => { if (!document.hidden) poll(); }, 2000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [docxBusy, taskId]);
  // 两阶段布局：有内容 → 参数表单收起（内容主导）；重新生成 → 收内容回参数
  const regenerate = () => {
    setMdPreview("");
    setMdReportId(0);
    setEditing(false);
  };
  const cancelEdit = () => {
    setEditing(false);
    // 放弃未保存修改：重新拉服务器版
    if (mdReportId) {
      (async () => {
        const token = getToken();
        const r = await fetch(`/api/report/md/${mdReportId}/file`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (r.ok) setMdPreview(await r.text());
      })();
    }
  };

  const saveMD = async () => {
    setSavingMD(true);
    try {
      await api.reportMDSave(mdReportId, mdPreview);
      toast.success(t("Markdown 已保存"));
      setEditing(false);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingMD(false);
    }
  };

  // exportFormat 统一格式导出（word/html/pdf——导出后自动下载）
  const [exportingFmt, setExportingFmt] = React.useState("");
  const exportFormat = async (fmt: "word" | "html" | "pdf") => {
    if (editing) {
      toast.error(t("请先保存编辑（或取消编辑）后再导出"));
      return;
    }
    setExportingFmt(fmt);
    try {
      await api.reportMDExport(mdReportId, fmt);
      toast.success(t("已生成") + ` ${fmt.toUpperCase()} —— 开始下载`);
      // 点亮该报告的格式徽章
      const tag = fmt === "word" ? "W" : fmt.toUpperCase().slice(0, 1);
      setFmtFlags((cur) => ({ ...cur, [mdReportId]: [...new Set([...(cur[mdReportId] ?? []), tag])] }));
      // blob 下载（带鉴权——?format= 取旁车格式文件：.md 源恒在，任意格式可反复导出）
      const token = getToken();
      const resp = await fetch(`/api/report/docx/${mdReportId}/download?format=${fmt}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (resp.ok) {
        const blob = await resp.blob();
        const cd = resp.headers.get("Content-Disposition") || "";
        const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
        const mA = /filename="?([^";]+)"?/i.exec(cd);
        let name = `report-${mdReportId}.${fmt === "word" ? "docx" : fmt}`;
        if (m8) {
          try { name = decodeURIComponent(m8[1].trim()); } catch { name = m8[1].trim(); }
        } else if (mA) { name = mA[1].trim(); }
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = name;
        a.click();
        URL.revokeObjectURL(a.href);
        // 下载后回到参数态（交付完成——如需再次导出可从历史列表重新载入）
        loadDocxList();
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setExportingFmt("");
    }
  };

  const deleteMD = async () => {
    if (!confirm(t("删除该报告？Markdown 源文件与记录将一并删除。"))) return;
    try {
      await api.reportMDDelete(mdReportId);
      toast.success(t("报告已删除"));
      setMdPreview("");
      setMdReportId(0);
      setEditing(false);
      loadDocxList();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  const downloadMDFile = (rid: number) => {
    // .md 下载（鉴权——fetch blob）
    (async () => {
      const token = getToken();
      const resp = await fetch(`/api/report/md/${rid}/file`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (resp.ok) {
        const blob = await resp.blob();
        const cd = resp.headers.get("Content-Disposition") || "";
        const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
        let name = `report-${rid}.md`;
        if (m8) { try { name = decodeURIComponent(m8[1].trim()); } catch { name = m8[1].trim(); } }
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = name;
        a.click();
        URL.revokeObjectURL(a.href);
      } else {
        toast.error(`下载失败: HTTP ${resp.status}`);
      }
    })();
  };
  const [docxReports, setDocxReports] = React.useState<
    { id: number; title: string; created_at: string; file_path?: string }[]
  >([]);

  React.useEffect(() => {
    api.reportTemplateList().then((r) => {
      const arr = Array.isArray(r) ? r : (r.templates ?? []);
      setDocxTemplates(arr);
    }).catch(() => {});
    api.companies().then((arr) => {
      setCompanies(Array.isArray(arr) ? arr : []);
    }).catch(() => {});
  }, []);
  const [docxListLoading, setDocxListLoading] = React.useState(true);
  const loadDocxList = React.useCallback(() => {
    setDocxListLoading(true);
    api.reportDocxList(Number(taskId), 50).then((r) => {
      const arr = Array.isArray(r) ? r : (r.reports ?? []);
      setDocxReports(arr);
    }).catch(() => setDocxReports([])).finally(() => setDocxListLoading(false));
  }, [taskId]);
  React.useEffect(() => {
    loadDocxList();
  }, [loadDocxList]);

  // downloadAny 历史列表通用下载：.md 形态走 /api/report/md/{id}/file（
  // markdown 原文），.docx 形态走 /api/report/docx/{id}/download（Word）。
  // 此前全部走 docx 通道——md 报告被当 word 下载（内容 md 文件名 .docx）。
  const downloadAny = async (rid: number) => {
    // 先查形态（列表数据里 file_path——reportDocxList 返回带 file_path）
    const item = docxReports.find((x) => x.id === rid);
    const isMD = item?.file_path?.endsWith(".md");
    try {
      const token = getToken();
      const url = isMD ? `/api/report/md/${rid}/file` : `/api/report/docx/${rid}/download`;
      const r = await fetch(url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!r.ok) {
        toast.error(`下载失败: HTTP ${r.status}`);
        return;
      }
      const blob = await r.blob();
      const cd = r.headers.get("Content-Disposition") || "";
      const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
      const mA = /filename="?([^";]+)"?/i.exec(cd);
      let name = `report-${rid}.${isMD ? "md" : "docx"}`;
      if (m8) {
        try { name = decodeURIComponent(m8[1].trim()); } catch { name = m8[1].trim(); }
      } else if (mA) { name = mA[1].trim(); }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  // 历史报告载入编辑器（拉 .md 源 → 预览态——可编辑/删除/转 Word）
  // 注意：强制 mdMode=true——阶段二渲染条件是 !mdMode || !mdPreview，
  // 母版直填模式（mdMode=false）下载入会让阶段二永不显示（用户实测
  // t("无法编辑")的根因——代码审计任务走了直填模式）。
  const loadReportToEditor = async (rid: number) => {
    try {
      const token = getToken();
      const r = await fetch(`/api/report/md/${rid}/file`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!r.ok) {
        // 400=已转 Word 形态（后端形态守卫）；404=文件缺失
        const msg = r.status === 400
          ? t("该报告已转为 Word 形态——请下载 docx（如需重新编辑请重新生成 Markdown）")
          : `加载失败: HTTP ${r.status}`;
        toast.error(msg);
        return;
      }
      const md = await r.text();
      // 内容健全性守卫：非 markdown 开头（如 PK docx zip 头）拒绝载入
      if (!md.startsWith("#") && !md.includes("## ")) {
        toast.error(t("该报告内容非 Markdown 格式（可能已转 Word）"));
        return;
      }
      setMdMode(true); // 强制智能模式（阶段二渲染前提）
      setMdPreview(md);
      setMdReportId(rid);
      setEditing(false);
      toast.success(t("已载入报告——可编辑/确认生成 Word"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  // 历史报告删除（MD 形态走 MD 删除 API；docx 形态直接下载态删除）
  const deleteReportById = async (rid: number) => {
    if (!confirm(t("删除该报告？"))) return;
    try {
      await api.reportMDDelete(rid);
      toast.success(t("报告已删除"));
      if (mdReportId === rid) {
        setMdPreview("");
        setMdReportId(0);
        setEditing(false);
      }
      loadDocxList();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  // 带鉴权的 blob 下载（window.open 无法带 Authorization header——401 被前端
  // 路由兜成 404 页）。复用 api 层 token。
  const downloadDocx = async (reportId: number) => {
    try {
      const token = getToken();
      const r = await fetch(`/api/report/docx/${reportId}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!r.ok) {
        toast.error(`下载失败: HTTP ${r.status}`);
        return;
      }
      const blob = await r.blob();
      const cd = r.headers.get("Content-Disposition") || "";
      // filename*=UTF-8''<escaped> 优先（中文——RFC 5987）；退回 filename= ASCII
      let name = `report-${reportId}.docx`;
      const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
      const mA = /filename="?([^";]+)"?/i.exec(cd);
      if (m8) {
        try {
          name = decodeURIComponent(m8[1].trim());
        } catch {
          name = m8[1].trim();
        }
      } else if (mA) {
        name = mA[1].trim();
      }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  const generateDocx = async () => {
    // 单一智能路线（母版直填已移除——用户决策 2026-12-22）
    setDocxBusy(true);
    try {
      // 单一智能路线（母版直填已移除——用户决策 2026-12-22）
      // QA-P1①：首个请求偶发 fetch 失败（冷启动 CORS preflight）——自动重试一次
      const genOnce = () => api.reportMDGenerate({
        task_id: Number(taskId),
        template_id: docxTpl && docxTpl !== "builtin" ? Number(docxTpl) : undefined,
        company_id: docxCompany ? Number(docxCompany) : undefined,
        params: {
          project: docxProject.trim() || undefined,
          product: docxProduct.trim() || undefined,
          tester: docxTester.trim() || undefined,
        },
      });
      let r;
      try {
        r = await genOnce();
      } catch (firstErr) {
        // 首请求失败（偶发网络/preflight）——静默重试一次
        r = await genOnce().catch(() => {
          throw firstErr;
        });
      }
      setMdPreview(r.markdown || "");
      setMdReportId(r.report_id);
      toast.success(t("Markdown 报告已生成") + `: ${r.title}`);
      loadDocxList();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setDocxBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {coverage?.slicing && (
        <Card className="order-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileTextIcon className="size-4" />  {t("覆盖账本（B1 切片覆盖证明）")}
              <button
                type="button"
                onClick={() => setCoverageOpen((o) => !o)}
                className="ml-auto rounded px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground hover:bg-accent/60 hover:text-foreground"
              >
                {coverageOpen ? t("收起") : t("展开")}
              </button>
            </CardTitle>
            <CardDescription>
              
              {t("切片并行审计的覆盖证明：共")} {coverage.total_slices}  {t("片 / 已完成")}{" "}
              {coverage.done_slices}  {t("片 / 累计审计路由")} {coverage.routes_total}  {t("条—— 与发现清单互补（覆盖证明了")}{t("查了什么")}{t("，发现证明了")}{t("查到什么")}）。
            </CardDescription>
          </CardHeader>
          {coverageOpen && (
          <CardContent>
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-xs">
                <thead className="bg-muted/50">
                  <tr>
                    <th className="px-3 py-1.5 text-left font-medium">{t("切片")}</th>
                    <th className="px-3 py-1.5 text-left font-medium">{t("路由数")}</th>
                    <th className="px-3 py-1.5 text-left font-medium">{t("资源前缀")}</th>
                    <th className="px-3 py-1.5 text-left font-medium">{t("状态")}</th>
                  </tr>
                </thead>
                <tbody>
                  {coverage.slices.map((s) => (
                    <tr key={s.intent_id} className="border-t">
                      <td className="px-3 py-1.5">
                        S{s.slice_no}/{s.total_slices}
                      </td>
                      <td className="px-3 py-1.5">{s.routes}</td>
                      <td className="px-3 py-1.5 font-mono">{s.prefixes}</td>
                      <td className="px-3 py-1.5">
                        <span
                          className={
                            s.state === "done"
                              ? "text-emerald-500"
                              : "text-muted-foreground"
                          }
                        >
                          {s.state}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
          )}
        </Card>
      )}
      <div className="flex items-center justify-end">
        <Button asChild size="sm" variant="outline">
          <Link prefetch={false} href="/function/reports">
            {t("在报告管理中查看全部报告")} ↗
          </Link>
        </Button>
      </div>
    <Card className="order-1">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {t("报告交付")}
        </CardTitle>
        <CardDescription>
          {t("Markdown 内容 → 编辑确认 → Word 交付（自建专业样式/企业 logo 注入）。")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {/* 阶段一：参数表单（有内容时收起——生成后内容主导） */}
        {!mdMode || !mdPreview ? (
          <>
        <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
          <div className="grid gap-1.5">
            <Label>{t("项目名")}</Label>
            <Input value={docxProject} onChange={(e) => setDocxProject(e.target.value)} placeholder={t("XX项目")} />
          </div>
          <div className="grid gap-1.5">
            <Label>{t("产品名")}</Label>
            <Input value={docxProduct} onChange={(e) => setDocxProduct(e.target.value)} placeholder={t("XX产品")} />
          </div>
          <div className="grid gap-1.5">
            <Label>{t("测试人员")}</Label>
            <Input value={docxTester} onChange={(e) => setDocxTester(e.target.value)} placeholder="NS-5" />
          </div>
          <div className="grid gap-1.5">
            <Label>{t("关联企业（logo 注入）")}</Label>
            <Select value={docxCompany} onValueChange={setDocxCompany}>
              <SelectTrigger>
                <SelectValue placeholder={t("不关联")} />
              </SelectTrigger>
              <SelectContent>
                {companies.map((c) => (
                  <SelectItem key={c.id} value={String(c.id)}>
                    {c.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <div className="grid gap-1.5">
          <Label>{t("报告模板")}</Label>
          <Select value={docxTpl} onValueChange={setDocxTpl}>
            <SelectTrigger className="w-full sm:w-96">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="builtin">{t("内置模板（按分类）")}</SelectItem>
              {docxTemplates.map((tpl) => (
                <SelectItem key={tpl.id} value={String(tpl.id)}>
                  {tpl.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">
            {t("自定义模板来自「报告管理 → 模板库」上传的 .md 文件；默认使用内置模板")}
          </p>
        </div>
        <Button onClick={generateDocx} disabled={docxBusy}>
          {docxBusy ? t("生成中…") : t("生成报告（Markdown）")}
        </Button>
        {docxBusy && genProgress && (
          <div className="grid gap-1.5">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>{t(genProgress.stage_text)}</span>
              <span>{genProgress.pct}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-primary transition-all duration-500"
                style={{ width: `${genProgress.pct}%` }}
              />
            </div>
          </div>
        )}
          </>
        ) : (
          <>
        {/* 阶段二：报告内容主导（编辑/删除/确认 Word——两步走第二步） */}
        {/* min-w-0 + overflow-x-hidden：内容超宽（长 PoC 代码块/宽表）不撑破
           页面布局——此前按钮被挤到视口外 7285px（用户t("无法编辑")根因） */}
        <div className="min-w-0 overflow-hidden rounded-lg border bg-muted/10">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
            <span className="truncate font-medium text-sm">{t("报告内容（预览确认）")}</span>
            <div className="flex gap-1.5">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                setMdBase(mdPreview);
                setEditing(true);
              }}
                disabled={editing}
              >
                <PencilIcon className="size-4" /> {t("编辑")}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={deleteMD}
              >
                <TrashIcon className="size-4" />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => downloadMDFile(mdReportId)}
              >
                <DownloadIcon className="size-4" /> .md
              </Button>
            </div>
          </div>
          {editing ? (
            <div className="grid min-w-0 gap-2 p-3">
              <div className="grid min-w-0 grid-cols-1 gap-2 lg:grid-cols-2">
                <textarea
                  className="h-[560px] w-full rounded-md border bg-background p-3 font-mono text-xs leading-relaxed"
                  value={mdPreview}
                  onChange={(e) => setMdPreview(e.target.value)}
                  spellCheck={false}
                />
                <div className="h-[560px] min-w-0 overflow-auto rounded-md border bg-muted/20 p-4">
                  <Markdown text={mdPreview} />
                </div>
              </div>
              <div className="flex items-center justify-end gap-2">
                {mdPreview !== mdBase && (
                  <span className="mr-auto text-xs text-amber-600 dark:text-amber-400">
                    {t("未保存的修改")}
                  </span>
                )}
                <Button variant="outline" size="sm" onClick={cancelEdit}>
                  {t("取消")}
                </Button>
                <Button size="sm" onClick={saveMD} disabled={savingMD || mdPreview === mdBase}>
                  {savingMD ? t("保存中…") : t("保存修改")}
                </Button>
              </div>
            </div>
          ) : (
            <div className="max-h-[520px] overflow-auto p-4">
              <Markdown text={mdPreview} />
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-3">
            <Button variant="ghost" size="sm" onClick={regenerate}>
              ← {t("重新生成（回到参数）")}
            </Button>
            <div className="flex flex-wrap items-center gap-2">
              {mdReportId > 0 && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => window.open(`/api/reports/${mdReportId}/export?format=sarif`, "_blank")}
                  title={t("SARIF 2.1.0（接入 IDE/SOC）")}
                >
                  {t("导出 SARIF")}
                </Button>
              )}
              {(["word", "html", "pdf"] as const).map((fmt) => (
                <Button
                  key={fmt}
                  variant={fmt === "word" ? "default" : "outline"}
                  size="sm"
                  disabled={editing || !!exportingFmt}
                  onClick={() => exportFormat(fmt)}
                >
                  {exportingFmt === fmt
                    ? t("导出中…")
                    : fmt === "word"
                      ? t("导出 Word")
                      : fmt === "html"
                        ? t("导出 HTML")
                        : t("导出 PDF")}
                </Button>
              ))}
            </div>
          </div>
        </div>
          </>
        )}
        {docxListLoading && docxReports.length === 0 && (
          <LoadingBlock label={t("加载中…")} />
        )}
        {!docxListLoading && docxReports.length === 0 && (
          <SimpleEmpty title={t("当前任务还没有历史报告。")} className="py-6" />
        )}
        {docxReports.length > 0 && (
          <div className="grid min-w-0 gap-1">
            <div className="text-[11px] font-bold uppercase tracking-[0.08em] text-muted-foreground">
              {t("历史报告")}
            </div>
            <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 border-b px-3 pb-1 text-[11px] font-medium text-muted-foreground sm:grid-cols-[minmax(0,1fr)_10rem_auto]">
              <span>{t("标题")}</span>
              <span className="hidden sm:block">{t("时间")}</span>
              <span className="text-right">{t("操作")}</span>
            </div>
            {docxReports.map((rp) => (
              <div key={rp.id} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 rounded-md border px-3 py-1.5 text-xs sm:grid-cols-[minmax(0,1fr)_10rem_auto]">
                <span className="truncate">{rp.title}</span>
                <span className="hidden truncate tabular-nums text-muted-foreground sm:block">
                  {rp.created_at ? new Date(rp.created_at).toLocaleString() : ""}
                </span>
                <span className="flex items-center justify-end gap-1 text-muted-foreground">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => loadReportToEditor(rp.id)}
                    aria-label={t("编辑")}
                    title={t("编辑 / 预览")}
                  >
                    <PencilIcon className="size-4" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => deleteReportById(rp.id)}
                    aria-label={t("删除")}
                  >
                    <TrashIcon className="size-4" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => downloadAny(rp.id)}
                  >
                    <DownloadIcon className="size-4" />
                  </Button>
                </span>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
    </div>
  );
}
