"use client";

import * as React from "react";

import { FolderSyncIcon, GlobeIcon, ImportIcon, ListIcon, SearchIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { t } from "@/lib/i18n";
import { ScopeSentryPanel } from "@/app/(main)/function/sync/panel";

type EnumResult = {
  subdomain: string;
  record_type: string;
  record_value: string;
  source: string;
};

type EnumReport = {
  root_domain: string;
  wildcard: boolean;
  wildcard_value: string;
  discovered: EnumResult[];
  from_ctrtsh: number;
  from_brute: number;
  errors?: string[];
};

type ImportResult = {
  collection_id: number;
  recognized: number;
  imported: number;
  discovered: number;
  updated: number;
  skipped: string[];
  message?: string;
};

type CollectionRecord = {
  ID: number;
  Source: string;
  Discovered: number;
  Updated: number;
  StartedAt: string;
  FinishedAt: string | null;
};

type Company = {
  id: number;
  name: string;
};

export default function AssetCollectPage() {
  const [rootDomain, setRootDomain] = React.useState("");
  const [brute, setBrute] = React.useState(true);
  const [enumBusy, setEnumBusy] = React.useState(false);
  const [enumReport, setEnumReport] = React.useState<EnumReport | null>(null);

  const [importText, setImportText] = React.useState("");
  const [importBusy, setImportBusy] = React.useState(false);
  const [importResult, setImportResult] = React.useState<ImportResult | null>(null);

  const [cloudPlatform, setCloudPlatform] = React.useState("aliyun");
  const [accessKeyId, setAccessKeyId] = React.useState("");
  const [accessKeySecret, setAccessKeySecret] = React.useState("");
  // 凭据选择模式：选了已有凭据名则跳过手填（vault 取钥）
  const [selectedCredName, setSelectedCredName] = React.useState("");
  const [cloudCreds, setCloudCreds] = React.useState<{ id: number; name: string; kind: string; username?: string }[]>([]);
  const [cloudBusy, setCloudBusy] = React.useState(false);
  const [cloudResult, setCloudResult] = React.useState<{
    domains: number;
    records: number;
    public_ips: number;
    assets_upserted: number;
    discovered: number;
    warnings?: string[];
  } | null>(null);

  const [history, setHistory] = React.useState<CollectionRecord[]>([]);

  // 企业关联（三个通道共用——可选：传了自动建企业挂 scope 归属）
  const [companyName, setCompanyName] = React.useState("");
  const [companies, setCompanies] = React.useState<Company[]>([]);

  const loadHistory = React.useCallback(() => {
    api.assetCollect
      .history(20)
      .then((r) => setHistory(r.collections ?? []))
      .catch(() => {});
  }, []);

  React.useEffect(() => {
    loadHistory();
    api.companies()
      .then((arr) => setCompanies(Array.isArray(arr) ? arr : []))
      .catch(() => {
        // 企业列表加载失败不阻塞（手输企业名同样可用）
      });
    // 云凭据列表（凭据管理录入的 + 云同步代存的——选择模式用）
    api.vault
      .list()
      .then((arr) => {
        const cloud = (Array.isArray(arr) ? arr : []).filter(
          (c) => c.kind && c.kind.startsWith("cloud_"),
        );
        setCloudCreds(cloud);
      })
      .catch(() => {
        // 凭据列表加载失败不阻塞（手填模式可用）
      });
  }, [loadHistory]);

  const runEnum = async () => {
    const domain = rootDomain.trim();
    if (!domain || !domain.includes(".")) {
      toast.error(t("请输入有效的根域名（如 example.com）"));
      return;
    }
    setEnumBusy(true);
    setEnumReport(null);
    try {
      const r = await api.assetCollect.subdomain(domain, brute, companyName.trim() || undefined);
      setEnumReport(r.report);
      toast.success(t("子域枚举完成") + `: ${r.report?.discovered?.length ?? 0} ${t("条发现")}`);
      loadHistory();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setEnumBusy(false);
    }
  };

  const runCloudSync = async () => {
    // 双模式：选了凭据名走 vault 取钥；否则手填 AK/SK（用完代存）
    const usingCred = selectedCredName.trim() !== "";
    if (!usingCred && (!accessKeyId.trim() || !accessKeySecret.trim())) {
      toast.error(t("请选择已有凭据，或填写 AccessKeyId 与 AccessKeySecret"));
      return;
    }
    setCloudBusy(true);
    setCloudResult(null);
    try {
      const r = usingCred
        ? await api.assetCollect.cloudSyncByCredential(cloudPlatform, selectedCredName.trim(), companyName.trim() || undefined)
        : await api.assetCollect.cloudSyncDirect(
            cloudPlatform,
            accessKeyId.trim(),
            accessKeySecret.trim(),
            companyName.trim() || undefined,
          );
      setCloudResult(r.result);
      toast.success(t("云平台同步完成") + `: ${r.result?.assets_upserted ?? 0} ${t("条资产")}`);
      loadHistory();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setCloudBusy(false);
    }
  };

  const runImport = async () => {
    if (!importText.trim()) {
      toast.error(t("请粘贴资产列表（每行一条：URL / IP / 域名）"));
      return;
    }
    setImportBusy(true);
    setImportResult(null);
    try {
      const r = await api.assetCollect.import(importText, companyName.trim() || undefined);
      setImportResult(r);
      toast.success(t("导入完成") + `: ${r.imported} ${t("条资产")}`);
      loadHistory();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setImportBusy(false);
    }
  };

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4">
        <h1 className="text-xl font-semibold">{t("资产收集")}</h1>
        <p className="text-sm text-muted-foreground">
          {t("主动收集目标资产：子域枚举（证书透明日志 + DNS 字典）/ 手动批量导入 / 云平台同步（规划中）")}
        </p>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* 通道② 子域枚举 */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <SearchIcon className="h-4 w-4" /> {t("子域名枚举")}
            </CardTitle>
            <CardDescription>
              {t("证书透明日志（crt.sh）+ DNS 字典爆破 + 泛解析防护——零凭据被动收集")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex gap-2">
              <Input
                value={rootDomain}
                onChange={(e) => setRootDomain(e.target.value)}
                placeholder="example.com"
                className="flex-1"
                onKeyDown={(e) => {
                  if (e.key === "Enter") runEnum();
                }}
              />
              <Button onClick={runEnum} disabled={enumBusy}>
                {enumBusy ? t("枚举中…") : t("开始枚举")}
              </Button>
            </div>
            <div className="flex items-center gap-2 text-sm">
              <Checkbox id="brute" checked={brute} onCheckedChange={(v) => setBrute(v === true)} />
              <Label htmlFor="brute" className="text-muted-foreground">
                {t("启用 DNS 字典爆破（约 200 常用前缀——补证书日志未收录的内部域）")}
              </Label>
            </div>
            <CompanyPicker companies={companies} value={companyName} onChange={setCompanyName} />

            {enumReport && (
              <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
                <div className="flex flex-wrap gap-2">
                  <Badge variant="secondary">
                    crt.sh: {enumReport.from_ctrtsh}
                  </Badge>
                  <Badge variant="secondary">
                    DNS {t("爆破")}: {enumReport.from_brute}
                  </Badge>
                  {enumReport.wildcard && (
                    <Badge variant="destructive">{t("泛解析域")}</Badge>
                  )}
                </div>
                {(enumReport.errors?.length ?? 0) > 0 && (
                  <p className="text-xs text-muted-foreground">{enumReport.errors?.join("；")}</p>
                )}
                <div className="max-h-64 overflow-y-auto">
                  {enumReport.discovered.map((d) => (
                    <div key={d.subdomain} className="flex items-baseline justify-between gap-2 py-0.5 text-xs">
                      <span className="font-mono">{d.subdomain}</span>
                      <span className="text-muted-foreground">
                        {d.record_type} → {d.record_value}
                        <span className="ml-1 text-[10px]">({d.source})</span>
                      </span>
                    </div>
                  ))}
                  {enumReport.discovered.length === 0 && (
                    <p className="text-muted-foreground">{t("未发现子域")}</p>
                  )}
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* 通道④ 手动导入 */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ImportIcon className="h-4 w-4" /> {t("手动 / 批量导入")}
            </CardTitle>
            <CardDescription>
              {t("每行一条——类型自动识别：http(s) URL → 服务 / 纯 IP → IP / 域名 → 子域")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Textarea
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={"https://api.example.com\n192.168.1.10\ninternal.example.com\n# 注释行忽略"}
              className="min-h-40 font-mono text-sm"
            />
            <CompanyPicker companies={companies} value={companyName} onChange={setCompanyName} />
            <Button onClick={runImport} disabled={importBusy}>
              {importBusy ? t("导入中…") : t("导入资产")}
            </Button>

            {importResult && (
              <div className="space-y-1 rounded-md border bg-muted/30 p-3 text-sm">
                <div className="flex flex-wrap gap-2">
                  <Badge variant="secondary">{t("识别")}: {importResult.recognized}</Badge>
                  <Badge variant="secondary">{t("导入")}: {importResult.imported}</Badge>
                  {(importResult.skipped?.length ?? 0) > 0 && (
                    <Badge variant="destructive">{t("忽略")}: {importResult.skipped.length}</Badge>
                  )}
                </div>
                {(importResult.skipped?.length ?? 0) > 0 && (
                  <p className="text-xs text-muted-foreground">
                    {t("未识别行")}: {importResult.skipped.slice(0, 5).join(", ")}
                    {importResult.skipped.length > 5 ? "…" : ""}
                  </p>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 通道③ 外部平台导入（ScopeSentry——资产同步并入） */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FolderSyncIcon className="h-4 w-4" /> {t("外部平台导入")}
              <Badge variant="outline">ScopeSentry</Badge>
            </CardTitle>
            <CardDescription>
              {t("从 ScopeSentry 资产测绘平台按项目/任务维度导入已收集的资产（子域名/服务/App）")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ScopeSentryPanel embedded />
          </CardContent>
        </Card>

        {/* 通道① 云平台同步——内联三表单（平台/AK/SK）直连 */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GlobeIcon className="h-4 w-4" /> {t("云平台同步")}
            </CardTitle>
            <CardDescription>
              {t("云解析域名 + 解析记录（子域）+ ECS 公网 IP——密钥加密留存，下次免填")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3">
              <div className="grid gap-1.5">
                <Label htmlFor="cloud-platform">{t("平台")}</Label>
                <Select value={cloudPlatform} onValueChange={setCloudPlatform}>
                  <SelectTrigger id="cloud-platform">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="aliyun">阿里云</SelectItem>
                    <SelectItem value="tencent">腾讯云</SelectItem>
                    <SelectItem value="huawei">华为云</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cloud-cred">{t("选择凭据（可选——凭据管理录入的）")}</Label>
                <Input
                  id="cloud-cred"
                  list="cloud-cred-list"
                  value={selectedCredName}
                  onChange={(e) => setSelectedCredName(e.target.value)}
                  placeholder={t("选已有云凭据（留空则手填 AK/SK）")}
                />
                <datalist id="cloud-cred-list">
                  {cloudCreds.map((c) => (
                    <option key={c.id} value={c.name}>
                      {c.username ?? ""}
                    </option>
                  ))}
                </datalist>
              </div>
              <div className="grid gap-1.5 opacity-60 empty:opacity-100">
                <Label htmlFor="cloud-ak">
                  {t("或手填 AccessKeyId / SecretId")}
                  {selectedCredName.trim() ? t("（已选凭据——手填忽略）") : ""}
                </Label>
                <Input
                  id="cloud-ak"
                  value={accessKeyId}
                  onChange={(e) => setAccessKeyId(e.target.value)}
                  placeholder="LTAI5t... / AKID... / HWAK..."
                  className="font-mono text-sm"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cloud-sk">
                  AccessKeySecret{selectedCredName.trim() ? t("（已选凭据时忽略）") : ""}
                </Label>
                <Input
                  id="cloud-sk"
                  type="password"
                  value={accessKeySecret}
                  onChange={(e) => setAccessKeySecret(e.target.value)}
                  placeholder="（加密存储——不回显）"
                  className="font-mono text-sm"
                />
              </div>
            </div>
            <CompanyPicker companies={companies} value={companyName} onChange={setCompanyName} />
            <Button onClick={runCloudSync} disabled={cloudBusy} className="w-full">
              {cloudBusy ? t("同步中…") : t("同步资产")}
            </Button>
            <p className="text-xs text-muted-foreground">
              {t("建议 RAM 子账号最小权限（只读 AliyunDNSReadOnlyAccess + ECS 只读）；密钥经加密库留存（AES-256-GCM），也可在「系统 → 凭据管理」管理")}
            </p>

            {cloudResult && (
              <div className="space-y-1 rounded-md border bg-muted/30 p-3 text-sm">
                <div className="flex flex-wrap gap-2">
                  <Badge variant="secondary">{t("域名")}: {cloudResult.domains}</Badge>
                  <Badge variant="secondary">{t("解析记录")}: {cloudResult.records}</Badge>
                  <Badge variant="secondary">{t("公网 IP")}: {cloudResult.public_ips}</Badge>
                  <Badge variant="secondary">{t("落库")}: {cloudResult.assets_upserted}</Badge>
                </div>
                {(cloudResult.warnings?.length ?? 0) > 0 && (
                  <p className="text-xs text-muted-foreground">
                    {cloudResult.warnings?.slice(0, 3).join("；")}
                  </p>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 收集历史（账本） */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ListIcon className="h-4 w-4" /> {t("收集记录")}
            </CardTitle>
            <CardDescription>{t("最近 20 次收集运行（来源 / 发现数 / 时间）")}</CardDescription>
          </CardHeader>
          <CardContent>
            {history.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("暂无收集记录")}</p>
            ) : (
              <div className="max-h-64 overflow-y-auto text-sm">
                {history.map((c) => (
                  <div key={c.ID} className="flex items-center justify-between gap-2 py-1">
                    <span className="flex items-center gap-1.5">
                      <SparklesIcon className="h-3 w-3 text-muted-foreground" />
                      <span className="font-mono text-xs">{c.Source}</span>
                    </span>
                    <span className="text-xs text-muted-foreground">
                      +{c.Discovered} / ~{c.Updated}
                      <span className="ml-2">
                        {c.StartedAt ? new Date(c.StartedAt).toLocaleString() : ""}
                      </span>
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}


// CompanyPicker 关联企业（可选）：datalist 下拉既有企业 + 自由输入新企业名
//（后端 UpsertCompany 幂等——传新名自动建企业并挂 scope 归属）。
function CompanyPicker({
  companies,
  value,
  onChange,
}: {
  companies: Company[];
  value: string;
  onChange: (v: string) => void;
}) {
  const listId = "collect-company-list";
  return (
    <div className="grid gap-1.5">
      <Label htmlFor="collect-company">{t("关联企业（可选）")}</Label>
      <Input
        id="collect-company"
        list={listId}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={t("选择既有企业或输入新名称（自动创建并归属）")}
      />
      <datalist id={listId}>
        {companies.map((c) => (
          <option key={c.id} value={c.name} />
        ))}
      </datalist>
    </div>
  );
}
