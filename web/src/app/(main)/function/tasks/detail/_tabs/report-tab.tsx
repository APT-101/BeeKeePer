"use client";

import * as React from "react";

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

type ReportMeta = {
  id: number;
  report_type: string;
  title: string;
  created_at: string;
};

// CATEGORY_LABELS 分类中文名（与报告管理页徽标一致——两处显示对齐）。
const CATEGORY_LABELS: Record<string, string> = {
  web: "Web 渗透",
  code: "代码审计",
  mobile: "移动 App",
  firmware: "固件安全",
  ai: "AI 原生",
  windows: "Windows 应用",
  other: "其他",
};

// A1 报告页签：任务探索图的 findings → 结构化报告（生成/列表/预览/导出/删除）。
export function ReportTab({ taskId }: { taskId: string }) {
  const [reports, setReports] = React.useState<ReportMeta[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [generating, setGenerating] = React.useState(false);
  const [previewId, setPreviewId] = React.useState<number | null>(null);
  const [previewMd, setPreviewMd] = React.useState("");
  const [previewLoading, setPreviewLoading] = React.useState(false);

  const [coverage, setCoverage] = React.useState<import("@/lib/types").CoverageLedger | null>(null);
  const loadCoverage = React.useCallback(() => {
    api
      .getCoverage(taskId)
      .then((c) => setCoverage(c.coverage ?? null))
      .catch(() => setCoverage(null));
  }, [taskId]);
  const loadList = React.useCallback(() => {
    setLoading(true);
    api
      .reportsList(taskId)
      .then((list) => {
        setReports(list ?? []);
        // 默认预览最新一份
        if (list && list.length > 0) setPreviewId(list[0].id);
      })
      .catch(() => setReports([]))
      .finally(() => setLoading(false));
  }, [taskId]);

  React.useEffect(() => {
    loadList();
    loadCoverage();
  }, [loadList, loadCoverage]);

  // 选中报告变化 → 拉取 markdown 预览
  React.useEffect(() => {
    if (previewId == null) {
      setPreviewMd("");
      return;
    }
    setPreviewLoading(true);
    api
      .reportGet(previewId)
      .then((r) => setPreviewMd(r.markdown ?? ""))
      .catch(() => setPreviewMd(""))
      .finally(() => setPreviewLoading(false));
  }, [previewId]);

  // ---- docx 交付报告（P2：模板+参数 → .docx 下载——Word 二次编辑友好）----
  const [docxTemplates, setDocxTemplates] = React.useState<
    { id: number; name: string; category: string; description: string }[]
  >([]);
  const [docxTpl, setDocxTpl] = React.useState<string>("");
  const [docxProject, setDocxProject] = React.useState("");
  const [docxProduct, setDocxProduct] = React.useState("");
  const [docxTester, setDocxTester] = React.useState("");
  const [docxBusy, setDocxBusy] = React.useState(false);
  const [docxCompany, setDocxCompany] = React.useState<string>("");
  const [companies, setCompanies] = React.useState<{ id: number; name: string }[]>([]);
  // MD 智能模式（LLM 叙述章节——当前只出 Markdown 内容验收）
  const [mdMode, setMdMode] = React.useState(true);
  const [mdPreview, setMdPreview] = React.useState("");
  const [mdReportId, setMdReportId] = React.useState(0);
  const [editing, setEditing] = React.useState(false);
  const [savingMD, setSavingMD] = React.useState(false);
  const [convertingWord, setConvertingWord] = React.useState(false);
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

  const confirmToWord = async () => {
    setConvertingWord(true);
    try {
      const r = await api.reportMDToWord(mdReportId);
      toast.success(t("Word 已生成——开始下载"));
      // blob 下载（带鉴权）
      const token = getToken();
      const resp = await fetch(`/api/report/docx/${mdReportId}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (resp.ok) {
        const blob = await resp.blob();
        const cd = resp.headers.get("Content-Disposition") || "";
        const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
        const mA = /filename="?([^";]+)"?/i.exec(cd);
        let name = `report-${mdReportId}.docx`;
        if (m8) {
          try { name = decodeURIComponent(m8[1].trim()); } catch { name = m8[1].trim(); }
        } else if (mA) { name = mA[1].trim(); }
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = name;
        a.click();
        URL.revokeObjectURL(a.href);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setConvertingWord(false);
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
      if (arr.length > 0) setDocxTpl(String(arr[0].id));
    }).catch(() => {});
    api.companies().then((arr) => {
      setCompanies(Array.isArray(arr) ? arr : []);
    }).catch(() => {});
  }, []);
  const loadDocxList = React.useCallback(() => {
    api.reportDocxList(Number(taskId), 50).then((r) => {
      const arr = Array.isArray(r) ? r : (r.reports ?? []);
      setDocxReports(arr);
    }).catch(() => setDocxReports([]));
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
  // "无法编辑"的根因——代码审计任务走了直填模式）。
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
    // 模板守卫只对母版直填模式生效（智能模式走内置 MD 模板——不依赖上传模板）
    if (!mdMode && !docxTpl) {
      toast.error(t("请先上传报告模板（报告管理页 → 模板库）"));
      return;
    }
    setDocxBusy(true);
    try {
      const r = mdMode
        ? await api.reportMDGenerate({
            task_id: Number(taskId),
            company_id: docxCompany ? Number(docxCompany) : undefined,
            params: {
              project: docxProject.trim() || undefined,
              product: docxProduct.trim() || undefined,
              tester: docxTester.trim() || undefined,
            },
          }).then((rr) => {
            setMdPreview(rr.markdown || "");
            setMdReportId(rr.report_id);
            return rr;
          })
        : await api.reportDocxGenerate({
            task_id: Number(taskId),
            template_id: Number(docxTpl),
            company_id: docxCompany ? Number(docxCompany) : undefined,
            params: {
              project: docxProject.trim() || undefined,
              product: docxProduct.trim() || undefined,
              tester: docxTester.trim() || undefined,
            },
          });
      toast.success((mdMode ? t("Markdown 报告已生成") : t("docx 报告已生成")) + `: ${r.title}`);
      loadDocxList();
      if (!mdMode) downloadDocx(r.report_id);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setDocxBusy(false);
    }
  };

  const generate = () => {
    setGenerating(true);
    api
      .reportGenerate(taskId)
      .then((r) => {
        toast.success(`报告已生成（${r.findings ?? 0} 条发现）`);
        loadList();
      })
      .catch((e) => toast.error("生成失败：" + (e as Error).message))
      .finally(() => setGenerating(false));
  };

  const remove = (id: number) => {
    api
      .reportDelete(id)
      .then(() => {
        toast.success(t("报告已删除"));
        if (previewId === id) setPreviewId(null);
        loadList();
      })
      .catch((e) => toast.error("删除失败：" + (e as Error).message));
  };

  return (
    <div className="flex flex-col gap-4">
      {coverage?.slicing && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileTextIcon className="size-4" /> 覆盖账本（B1 切片覆盖证明）
            </CardTitle>
            <CardDescription>
              切片并行审计的覆盖证明：共 {coverage.total_slices} 片 / 已完成{" "}
              {coverage.done_slices} 片 / 累计审计路由 {coverage.routes_total} 条——
              与发现清单互补（覆盖证明了"查了什么"，发现证明了"查到什么"）。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-xs">
                <thead className="bg-muted/50">
                  <tr>
                    <th className="px-3 py-1.5 text-left font-medium">切片</th>
                    <th className="px-3 py-1.5 text-left font-medium">路由数</th>
                    <th className="px-3 py-1.5 text-left font-medium">资源前缀</th>
                    <th className="px-3 py-1.5 text-left font-medium">状态</th>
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
        </Card>
      )}
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> Word 交付报告（docx）
        </CardTitle>
        <CardDescription>
          {t("专业模板渲染（企业 logo/表格/页眉）——适合交付客户二次编辑。与在线 Markdown 报告并存。")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {/* 诊断浮层（临时——用户环境"无法编辑"问题定位）：实时显示内部状态 */}
        <div
          className="fixed bottom-2 right-2 z-50 rounded-md border bg-black/85 px-3 py-2 font-mono text-[10px] text-lime-300"
          data-diag="report-state"
        >
          mdMode={String(mdMode)} | mdPreview={mdPreview.length}字 | mdReportId={mdReportId} | editing={String(editing)} | 阶段二={String(mdMode && !!mdPreview)} | 模板={docxTpl || "空"}
        </div>
        {/* 阶段一：参数表单（有内容时收起——生成后内容主导） */}
        {!mdMode || !mdPreview ? (
          <>
        <div className="grid gap-1.5">
          <Label>{t("生成模式")}</Label>
          <div className="flex gap-2 text-xs">
            <label className="flex items-center gap-1.5 rounded-md border px-3 py-1.5">
              <input type="radio" checked={mdMode} onChange={() => setMdMode(true)} />
              {t("智能报告（LLM 撰写章节正文）")}
            </label>
            <label className="flex items-center gap-1.5 rounded-md border px-3 py-1.5">
              <input type="radio" checked={!mdMode} onChange={() => setMdMode(false)} />
              {t("母版直填（表格填充）")}
            </label>
          </div>
        </div>
        <div className="grid gap-1.5">
          <Label>{t("报告模板")}</Label>
          <Select value={docxTpl} onValueChange={setDocxTpl}>
            <SelectTrigger>
              <SelectValue placeholder={docxTemplates.length ? t("选择模板") : t("暂无模板（去报告管理页上传）")} />
            </SelectTrigger>
            <SelectContent>
              {docxTemplates.map((tp) => (
                <SelectItem key={tp.id} value={String(tp.id)}>
                  {CATEGORY_LABELS[tp.category] ? `[${CATEGORY_LABELS[tp.category]}] ` : ""}
                  {tp.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid grid-cols-4 gap-2">
          <div className="grid gap-1.5">
            <Label>{t("项目名")}</Label>
            <Input value={docxProject} onChange={(e) => setDocxProject(e.target.value)} placeholder="XX项目" />
          </div>
          <div className="grid gap-1.5">
            <Label>{t("产品名")}</Label>
            <Input value={docxProduct} onChange={(e) => setDocxProduct(e.target.value)} placeholder="XX产品" />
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
        <Button onClick={generateDocx} disabled={docxBusy || (!mdMode && !docxTpl)}>
          {docxBusy ? t("生成中…") : mdMode ? t("生成 Markdown 报告") : t("生成 docx 报告")}
        </Button>
          </>
        ) : (
          <>
        {/* 阶段二：报告内容主导（编辑/删除/确认 Word——两步走第二步） */}
        {/* min-w-0 + overflow-x-hidden：内容超宽（长 PoC 代码块/宽表）不撑破
           页面布局——此前按钮被挤到视口外 7285px（用户"无法编辑"根因） */}
        <div className="min-w-0 overflow-hidden rounded-lg border bg-muted/10">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
            <span className="truncate font-medium text-sm">{t("报告内容（预览确认）")}</span>
            <div className="flex gap-1.5">
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setEditing(true)}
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
              <div className="grid min-w-0 grid-cols-2 gap-2">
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
              <div className="flex justify-end gap-2">
                <Button variant="outline" size="sm" onClick={cancelEdit}>
                  {t("取消")}
                </Button>
                <Button size="sm" onClick={saveMD} disabled={savingMD}>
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
            <Button onClick={confirmToWord} disabled={editing || convertingWord}>
              {convertingWord ? t("转换中…") : t("✅ 确认生成 Word 版本")}
            </Button>
          </div>
        </div>
          </>
        )}
        {docxReports.length > 0 && (
          <div className="grid min-w-0 gap-1">
            {docxReports.map((rp) => (
              <div key={rp.id} className="flex items-center justify-between rounded-md border px-3 py-1.5 text-xs">
                <span className="truncate">{rp.title}</span>
                <span className="flex items-center gap-1 text-muted-foreground">
                  {rp.created_at ? new Date(rp.created_at).toLocaleString() : ""}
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
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> 安全评估报告
        </CardTitle>
        <Button size="sm" onClick={generate} disabled={generating || loading}>
          <PlusIcon className="size-4" />
          {generating ? "生成中…" : "生成报告"}
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {loading ? (
          <div className="rounded-md border border-dashed py-10 text-center text-muted-foreground">
            加载中…
          </div>
        ) : reports.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-10 text-center text-muted-foreground">
            <FileTextIcon className="size-8 opacity-40" />
            暂无报告 — 点击「生成报告」从任务发现清单生成
          </div>
        ) : (
          <>
            {/* 报告列表 */}
            <div className="flex flex-col gap-1.5">
              {reports.map((r) => (
                <div
                  key={r.id}
                  className={`flex items-center justify-between rounded-md border px-3 py-2 ${
                    previewId === r.id ? "border-primary/60 bg-muted/40" : ""
                  }`}
                >
                  <button
                    className="min-w-0 flex-1 text-left"
                    onClick={() => setPreviewId(r.id)}
                  >
                    <div className="truncate text-sm font-medium">#{r.id} {r.title}</div>
                    <div className="text-xs text-muted-foreground">
                      {r.report_type} · {new Date(r.created_at).toLocaleString()}
                    </div>
                  </button>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => window.open(api.reportExportUrl(r.id), "_blank")}
                      title={t("导出 Markdown")}
                    >
                      <DownloadIcon className="size-4" /> 导出
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => remove(r.id)} title={t("删除")}>
                      <TrashIcon className="size-4 text-red-500" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
            {/* Markdown 预览 */}
            {previewId != null && (
              <div className="rounded-md border bg-muted/20 p-4">
                {previewLoading ? (
                  <div className="py-8 text-center text-muted-foreground">{t("预览加载中…")}</div>
                ) : (
                  <div className="max-h-[55vh] overflow-auto">
                    <Markdown text={previewMd} />
                  </div>
                )}
                <div className="mt-3 flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      const ok = await copyText(previewMd);
                      if (ok) toast.success(t("已复制 Markdown"));
                      else toast.error(t("复制失败"));
                    }}
                  >
                    复制 Markdown
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => window.open(api.reportExportUrl(previewId), "_blank")}
                  >
                    导出 .md
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => window.open(api.reportExportUrl(previewId) + "?format=sarif", "_blank")}
                    title="SARIF 2.1.0（接入 IDE/SOC）"
                  >
                    导出 SARIF
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
    </div>
  );
}
