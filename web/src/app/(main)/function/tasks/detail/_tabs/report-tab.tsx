"use client";

import * as React from "react";

import { DownloadIcon, FileTextIcon, PlusIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";
import { t } from "@/lib/i18n";

type ReportMeta = {
  id: number;
  report_type: string;
  title: string;
  created_at: string;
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
