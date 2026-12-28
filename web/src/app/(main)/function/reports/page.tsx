"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

import { ArrowRightIcon, BuildingIcon, DownloadIcon, FileTextIcon, PlusIcon, TrashIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, getToken } from "@/lib/api";
import { t } from "@/lib/i18n";

type ReportDocx = {
  id: number;
  task_id?: number;
  title: string;
  file_path: string;
  created_at: string;
  task_name?: string;
  task_goal?: string;
};

type ReportTemplate = {
  id: number;
  name: string;
  category: string;
  description: string;
};

const CATEGORIES: { value: string; label: string }[] = [
  { value: "web", label: "Web 渗透" },
  { value: "code", label: "代码审计" },
  { value: "mobile", label: "移动 App" },
  { value: "firmware", label: "固件安全" },
  { value: "ai", label: "AI 原生" },
  { value: "windows", label: "Windows 应用" },
  { value: "other", label: "其他" },
];

export default function ReportManagePage() {
  const [tab, setTab] = React.useState("reports");
  const chips = [
    { key: "reports", label: t("报告") },
    { key: "templates", label: t("模板库") },
    { key: "company", label: t("企业档案") },
  ];
  return (
    <div className="p-4 md:p-6">
      <div className="mb-3 flex items-center gap-1.5 overflow-x-auto border-b border-border pb-3">
        <span className="inline-flex shrink-0 items-center rounded-[6px] px-3 py-1.5 text-[12px] font-medium text-foreground">
          Summary
        </span>
        {chips.map((c) => {
          const active = tab === c.key;
          return (
            <button
              key={c.key}
              type="button"
              onClick={() => setTab(c.key)}
              className={cn(
                "inline-flex shrink-0 items-center rounded-[6px] border px-3 py-1.5 text-[12px] transition-colors",
                active
                  ? "border-primary bg-primary text-primary-foreground"
                  : "border-border bg-card text-muted-foreground hover:border-primary hover:text-foreground",
              )}
            >
              {c.label}
            </button>
          );
        })}
      </div>
      <div className="mb-4">
        <h1 className="font-semibold text-[20px] tracking-tight">{t("报告管理")}</h1>
        <p className="mt-1 text-muted-foreground text-[11.5px]">
          {t("docx 交付报告：模板库（按测试对象分类）· 生成下载（Word 二次编辑友好）")}
        </p>
      </div>
      <Tabs value={tab} onValueChange={setTab}>
        <TabsContent value="reports" className="mt-4">
          <ReportsTab />
        </TabsContent>
        <TabsContent value="templates" className="mt-4">
          <TemplatesTab />
        </TabsContent>
        <TabsContent value="company" className="mt-4">
          <CompanyLogoTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function ReportsTab() {
  const [items, setItems] = React.useState<ReportDocx[]>([]);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(() => {
    setLoading(true);
    api.reportDocxList(undefined, 100).then((r) => {
      const arr = Array.isArray(r) ? r : (r.reports ?? []);
      setItems(arr);
    })
      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  // 按格式下载（blob 鉴权——复用任务报告页的 ?format= 通道）
  const downloadByFormat = async (id: number, fmt: "md" | "word" | "html" | "pdf") => {
    try {
      const token = getToken();
      const url = fmt === "md"
        ? `/api/report/md/${id}/file`
        : `/api/report/docx/${id}/download?format=${fmt}`;
      const r = await fetch(url, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
      if (!r.ok) {
        toast.error(`${t("下载失败")}: HTTP ${r.status}`);
        return;
      }
      const blob = await r.blob();
      const cd = r.headers.get("Content-Disposition") || "";
      const m8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
      const mA = /filename="?([^";]+)"?/i.exec(cd);
      let name = `report-${id}.${fmt === "word" ? "docx" : fmt}`;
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

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <FileTextIcon className="h-4 w-4" /> {t("报告中心 · 历史报告")}
        </CardTitle>
        <CardDescription>
          {t("跨任务报告归档——点击标题跳转任务报告页（编辑/导出 Word / HTML / PDF）")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {loading ? (
          <p className="text-muted-foreground text-sm">{t("加载中")}</p>
        ) : items.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-3 rounded-md border border-dashed py-12 text-center">
            <FileTextIcon className="size-8 text-muted-foreground/40" />
            <div className="text-sm font-medium">{t("暂无报告")}</div>
            <p className="max-w-sm text-xs text-muted-foreground">
              {t("报告从任务生成：打开任意任务的「报告」页，填写项目信息后一键生成 Markdown，确认内容后可导出 Word / HTML / PDF 三种格式。")}
            </p>
            <Button asChild size="sm" variant="outline">
              <a href="/function/tasks">{t("前往任务列表")}<ArrowRightIcon className="size-4" /></a>
            </Button>
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("标题")}</TableHead>
                <TableHead className="w-52">{t("任务")}</TableHead>
                <TableHead className="w-16">{t("格式")}</TableHead>
                <TableHead className="w-40">{t("生成时间")}</TableHead>
                <TableHead className="w-20">{t("操作")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="font-medium">
                    {r.task_id ? (
                      <a
                        href={`/function/tasks/detail/?id=${r.task_id}&tab=report&report_id=${r.id}`}
                        className="hover:text-primary hover:underline"
                        title={t("在任务报告页打开（编辑/导出）")}
                      >
                        {r.title}
                      </a>
                    ) : (
                      r.title
                    )}
                  </TableCell>
                  <TableCell className="max-w-[16rem] text-xs">
                    {r.task_id ? (
                      <a
                        href={`/function/tasks/detail/?id=${r.task_id}`}
                        className="text-muted-foreground hover:text-primary hover:underline"
                        title={r.task_goal || undefined}
                      >
                        <span className="truncate">{r.task_name || `#${r.task_id}`}</span>
                      </a>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="text-[10px]">MD</Badge>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    {r.created_at ? new Date(r.created_at).toLocaleString() : ""}
                  </TableCell>
                  <TableCell>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="sm" aria-label={t("下载")}>
                          <DownloadIcon className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem onClick={() => downloadByFormat(r.id, "md")}>
                          {t("下载 Markdown（.md）")}
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => downloadByFormat(r.id, "word")}>
                          {t("下载 Word（.docx）")}
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => downloadByFormat(r.id, "html")}>
                          {t("下载 HTML")}
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => downloadByFormat(r.id, "pdf")}>
                          {t("下载 PDF")}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function TemplatesTab() {
  const [items, setItems] = React.useState<ReportTemplate[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [catFilter, setCatFilter] = React.useState("all");

  // 上传表单
  const [name, setName] = React.useState("");
  const [category, setCategory] = React.useState("web");
  const [desc, setDesc] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [uploading, setUploading] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    api.reportTemplateList().then((r) => {
      const arr = Array.isArray(r) ? r : (r.templates ?? []);
      setItems(arr);
    })
      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const filtered = React.useMemo(
    () => (catFilter === "all" ? items : items.filter((x) => x.category === catFilter)),
    [items, catFilter],
  );

  // 下载内置模板样例（.md）——用户按需修改后上传为自定义模板
  const downloadSample = async () => {
    try {
      const token = getToken();
      const r = await fetch("/api/report/templates/sample", {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!r.ok) {
        toast.error(`${t("下载失败")}: HTTP ${r.status}`);
        return;
      }
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "report-template-sample.md";
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  const upload = async () => {
    if (!name.trim() || !file) {
      toast.error(t("模板名与 .md 文件必填"));
      return;
    }
    if (!file.name.toLowerCase().endsWith(".md")) {
      toast.error(t("仅支持 .md 模板文件"));
      return;
    }
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("name", name.trim());
      fd.append("category", category);
      fd.append("description", desc.trim());
      const r = await api.reportTemplateUpload(fd);
      if (r.ok) {
        toast.success(t("模板已上传"));
        setName("");
        setDesc("");
        setFile(null);
        if (fileRef.current) fileRef.current.value = "";
        load();
      } else {
        const err = await r.text();
        toast.error(err.slice(0, 150) || `HTTP ${r.status}`);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <PlusIcon className="h-4 w-4" /> {t("上传模板")}
          </CardTitle>
          <CardDescription>
            {t("仅支持 Markdown（.md）模板文件——其他格式一律拒绝")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("可用占位符：{{project}} {{product}} {{version}} {{company}} {{date}} {{testers}} {{reviewer}} {{start_time}} {{end_time}} {{finding_count}}；章节 {{LLM:slot}}（product_intro / test_env / test_analysis / special_analysis / summary / vuln_details）；表格 {{TABLE:name}}（targets / cases / severity_stats / conclusions / issues / appendix_scan）")}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={downloadSample}>
              <DownloadIcon className="h-4 w-4" /> {t("下载示例模板（.md）")}
            </Button>
            <span className="text-xs text-muted-foreground">
              {t("先下载样例，按需修改占位符/结构后再上传")}
            </span>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="tpl-name">{t("模板名")}</Label>
            <Input id="tpl-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Web 渗透测试报告模板" />
          </div>
          <div className="grid gap-1.5">
            <Label>{t("分类")}</Label>
            <Select value={category} onValueChange={setCategory}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CATEGORIES.map((c) => (
                  <SelectItem key={c.value} value={c.value}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="tpl-desc">{t("描述（可选）")}</Label>
            <Input id="tpl-desc" value={desc} onChange={(e) => setDesc(e.target.value)} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="tpl-file">{t("模板文件（.md）")}</Label>
            <input
              ref={fileRef}
              id="tpl-file"
              type="file"
              accept=".md"
              onChange={(e) => {
                const picked = e.target.files?.[0] ?? null;
                if (picked && !picked.name.toLowerCase().endsWith(".md")) {
                  toast.error(t("仅支持 .md 模板文件"));
                  e.target.value = "";
                  setFile(null);
                  return;
                }
                setFile(picked);
              }}
              className="text-sm"
            />
          </div>
          <Button onClick={upload} disabled={uploading}>
            <UploadIcon data-icon="inline-start" />
            {uploading ? t("上传中…") : t("上传模板")}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>
            {t("模板列表")}
            <Select value={catFilter} onValueChange={setCatFilter}>
              <SelectTrigger className="ml-2 inline-flex h-7 w-36 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("全部分类")}</SelectItem>
                {CATEGORIES.map((c) => (
                  <SelectItem key={c.value} value={c.value}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="text-muted-foreground text-sm">{t("加载中")}</p>
          ) : filtered.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("暂无模板")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("模板名")}</TableHead>
                  <TableHead className="w-32">{t("分类")}</TableHead>
                  <TableHead>{t("描述")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((tpl) => (
                  <TableRow key={tpl.id}>
                    <TableCell className="font-medium">{tpl.name}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">
                        {CATEGORIES.find((c) => c.value === tpl.category)?.label ?? tpl.category}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">{tpl.description || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}


// CompanyLogoTab 企业档案：选企业 → 上传 logo（dataDir/logos/ → 报告注入）+ 预览。
function CompanyLogoTab() {
  const [companies, setCompanies] = React.useState<{ id: number; name: string; logo?: string }[]>([]);
  const [companyId, setCompanyId] = React.useState<string>("");
  const [file, setFile] = React.useState<File | null>(null);
  const [preview, setPreview] = React.useState<string>("");
  const [uploading, setUploading] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    api.companies().then((arr) => {
      const list = Array.isArray(arr) ? arr : [];
      setCompanies(list);
    }).catch(() => {});
  }, []);

  const selected = companies.find((c) => String(c.id) === companyId);

  const pickFile = (f: File | null) => {
    setFile(f);
    if (f) {
      const reader = new FileReader();
      reader.onload = (e) => setPreview(e.target?.result as string);
      reader.readAsDataURL(f);
    } else {
      setPreview("");
    }
  };

  const upload = async () => {
    if (!companyId || !file) {
      toast.error(t("请选择企业并选择 logo 文件（png/jpg/svg ≤2MB）"));
      return;
    }
    setUploading(true);
    try {
      const r = await api.companyLogoUpload(Number(companyId), file);
      if (r.ok) {
        toast.success(t("企业 logo 已上传（生成报告时注入封面/页眉）"));
        setFile(null);
        setPreview("");
        if (fileRef.current) fileRef.current.value = "";
      } else {
        const err = await r.text();
        toast.error(err.slice(0, 150) || `HTTP ${r.status}`);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setUploading(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <BuildingIcon className="h-4 w-4" /> {t("企业 Logo")}
        </CardTitle>
        <CardDescription>
          {t("上传企业 logo——生成 docx 报告时注入封面/页眉（companies.logo 加密本地存储）")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="grid gap-1.5">
          <Label>{t("选择企业")}</Label>
          <Select value={companyId} onValueChange={(v) => setCompanyId(v === "__none__" ? "" : v)}>
            <SelectTrigger>
              <SelectValue placeholder={t("选择企业（可选）")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">{t("（不选择）")}</SelectItem>
              {companies.map((c) => (
                <SelectItem key={c.id} value={String(c.id)}>
                  {c.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="logo-file">{t("Logo 文件（png/jpg/svg ≤2MB）")}</Label>
          <input
            ref={fileRef}
            id="logo-file"
            type="file"
            accept=".png,.jpg,.jpeg,.svg"
            onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
            className="text-sm"
          />
        </div>
        {preview && (
          <div className="rounded-md border bg-muted/30 p-3">
            <p className="mb-2 text-xs text-muted-foreground">{t("预览")}：</p>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={preview} alt="logo preview" className="h-16 w-auto object-contain" />
          </div>
        )}
        {selected?.logo && !preview && (
          <p className="text-xs text-muted-foreground">
            {t("已有 logo")}：<span className="font-mono">{selected.logo}</span>
          </p>
        )}
        <Button onClick={upload} disabled={uploading || companies.length === 0}>
          <UploadIcon data-icon="inline-start" />
          {uploading ? t("上传中…") : t("上传 Logo")}
        </Button>
      </CardContent>
    </Card>
  );
}
