"use client";

import * as React from "react";

import { BookOpenIcon, DatabaseIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { t } from "@/lib/i18n";

type KBFileItem = { path: string; kind: string; title: string; size: number };
type KBSyncStatus = {
  last_run: string;
  last_result: string;
  last_error: string;
  kev_written: number;
  nvd_written: number;
  running: boolean;
};

const KINDS = ["cve", "technique", "honeypot", "stack", "candidates"] as const;
const KIND_LABELS: Record<string, string> = {
  cve: t("CVE 情报"),
  technique: t("攻击技术"),
  honeypot: t("蜜罐特征"),
  stack: t("技术栈画像"),
  candidates: t("评审候选"),
};

export default function KBPage() {
  const [stats, setStats] = React.useState<Record<string, number>>({});
  const [items, setItems] = React.useState<KBFileItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [kind, setKind] = React.useState<string>("");
  const [q, setQ] = React.useState("");
  const [selected, setSelected] = React.useState<{ path: string; content: string } | null>(null);
  const [reviewKind, setReviewKind] = React.useState("technique");
  const [reviewTitle, setReviewTitle] = React.useState("");
  const [reviewing, setReviewing] = React.useState(false);
  const [sync, setSync] = React.useState<KBSyncStatus | null>(null);
  const [syncing, setSyncing] = React.useState(false);
  const [loading, setLoading] = React.useState(false);

  const loadStats = React.useCallback(() => {
    api.kbStats().then((r) => setStats(r.kinds ?? {})).catch(() => {});
  }, []);

  const loadItems = React.useCallback(
    (k: string, query: string) => {
      setLoading(true);
      api
        .kbFiles(k || undefined, query || undefined)
        .then((r) => {
          setItems(r.items ?? []);
          setTotal(r.total ?? 0);
        })
        .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
        .finally(() => setLoading(false));
    },
    [],
  );

  const loadSync = React.useCallback(() => {
    api.kbSyncStatus().then(setSync).catch(() => {});
  }, []);

  React.useEffect(() => {
    loadStats();
    loadSync();
  }, [loadStats, loadSync]);

  React.useEffect(() => {
    loadItems(kind, q);
  }, [kind, q, loadItems]);

  const doSync = async () => {
    setSyncing(true);
    try {
      const r = await api.kbSync();
      toast.success(t("同步完成") + `: ${r.last_result}`);
      loadSync();
      loadStats();
      loadItems(kind, q);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSyncing(false);
    }
  };

  const doReview = async (action: "approve" | "reject") => {
    if (!selected) return;
    setReviewing(true);
    try {
      await api.kbReview(
        selected.path,
        action,
        action === "approve" ? reviewKind : undefined,
        action === "approve" ? reviewTitle || undefined : undefined,
      );
      toast.success(action === "approve" ? t("已批准并移入知识库") : t("已驳回并删除候选"));
      setSelected(null);
      loadStats();
      loadItems(kind, q);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setReviewing(false);
    }
  };

  const openEntry = async (path: string) => {
    try {
      const r = await api.kbFile(path);
      setSelected({ path: r.path, content: r.content });
      setReviewTitle(path.split("/").pop()?.replace(/\.md$/, "") ?? "");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  const totalEntries = Object.values(stats).reduce((a, b) => a + b, 0);

  return (
    <div className="flex flex-col gap-4">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t("知识库")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("agent 检索的知识条目：CVE（每日同步）/ 技术手法 / 蜜罐特征 / 技术栈画像")}
          </p>
        </div>
        <Button onClick={doSync} disabled={syncing}>
          <RefreshCwIcon className={`mr-2 h-4 w-4 ${syncing ? "animate-spin" : ""}`} />
          {syncing ? t("同步中") : t("同步情报")}
        </Button>
      </div>

      <div className="mb-4 grid gap-3 md:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">{t("条目总数")}</CardTitle>
          </CardHeader>
          <CardContent className="text-2xl font-bold">{totalEntries}</CardContent>
        </Card>
        {KINDS.map((k) => (
          <Card key={k}>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm font-medium capitalize">
                <DatabaseIcon className="h-4 w-4" /> {KIND_LABELS[k] ?? k}
                {k === "candidates" && (stats[k] ?? 0) > 0 ? (
                  <Badge variant="secondary">{t("待评审")}</Badge>
                ) : null}
              </CardTitle>
            </CardHeader>
            <CardContent className="text-2xl font-bold">{stats[k] ?? 0}</CardContent>
          </Card>
        ))}
      </div>

      {sync && (
        <Card className="mb-4">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">{t("情报同步状态")}</CardTitle>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            <div>
              {t("上次同步")}: {sync.last_run ? new Date(sync.last_run).toLocaleString() : t("从未")}
              {sync.last_result ? ` · ${sync.last_result}` : ""}
            </div>
            {sync.last_error ? (
              <div className="mt-1 text-destructive">{sync.last_error}</div>
            ) : null}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2">
            <BookOpenIcon className="h-4 w-4" /> {t("知识条目")}
          </CardTitle>
          <div className="flex items-center gap-2 pt-2">
            <div className="relative">
              <SearchIcon className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={t("检索关键词（CVE 编号/组件/技术栈）")}
                className="w-72 pl-8"
              />
            </div>
            <Button variant={kind === "" ? "secondary" : "ghost"} size="sm" onClick={() => setKind("")}>
              {t("全部")}
            </Button>
            {KINDS.map((k) => (
              <Button key={k} variant={kind === k ? "secondary" : "ghost"} size="sm" onClick={() => setKind(k)}>
                {KIND_LABELS[k] ?? k}
              </Button>
            ))}
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("标题")}</TableHead>
                <TableHead className="w-28">{t("分类")}</TableHead>
                <TableHead className="w-24">{t("大小")}</TableHead>
                <TableHead className="w-56">{t("路径")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={4} className="text-center text-muted-foreground">
                    {t("加载中")}
                  </TableCell>
                </TableRow>
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="text-center text-muted-foreground">
                    {t("未命中条目")}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((it) => (
                  <TableRow
                    key={it.path}
                    className="cursor-pointer hover:bg-muted/50"
                    onClick={() => openEntry(it.path)}
                  >
                    <TableCell className="font-medium">{it.title}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{it.kind}</Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{(it.size / 1024).toFixed(1)} KB</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{it.path}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <div className="mt-2 text-xs text-muted-foreground">
            {t("共")} {total} {t("条")}
          </div>
        </CardContent>
      </Card>

      {selected && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          onClick={() => setSelected(null)}
        >
          <div
            className="max-h-[85vh] w-full max-w-3xl overflow-auto rounded-lg border bg-background p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-2 flex items-center justify-between">
              <div className="font-semibold">{selected.path}</div>
              <Button variant="ghost" size="sm" onClick={() => setSelected(null)}>
                {t("关闭")}
              </Button>
            </div>
            <pre className="whitespace-pre-wrap rounded bg-muted p-3 text-sm">{selected.content}</pre>
            {selected.path.startsWith("candidates/") && (
              <div className="mt-3 flex flex-wrap items-center gap-2 border-t pt-3">
                <span className="text-sm font-medium">{t("评审")}:</span>
                <select
                  value={reviewKind}
                  onChange={(e) => setReviewKind(e.target.value)}
                  className="h-9 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {KINDS.filter((k) => k !== "candidates").map((k) => (
                    <option key={k} value={k}>
                      {KIND_LABELS[k] ?? k}
                    </option>
                  ))}
                </select>
                <Input
                  value={reviewTitle}
                  onChange={(e) => setReviewTitle(e.target.value)}
                  placeholder={t("语义化标题（可选）")}
                  className="w-56"
                />
                <Button onClick={() => doReview("approve")} disabled={reviewing}>
                  {t("批准")}
                </Button>
                <Button variant="destructive" onClick={() => doReview("reject")} disabled={reviewing}>
                  {t("驳回")}
                </Button>
                <span className="text-xs text-muted-foreground">
                  {t("批准 = 移入对应分类目录进入检索面；驳回 = 删除候选")}
                </span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
