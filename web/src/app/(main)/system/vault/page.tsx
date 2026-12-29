"use client";

import * as React from "react";

import { KeyIcon, PencilIcon, PlusIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { t } from "@/lib/i18n";

type VaultItem = {
  id: number;
  name: string;
  kind: string;
  host?: string;
  username?: string;
  notes?: string;
  created_at: string;
};

const KINDS = [
  { value: "cloud_aliyun", label: t("阿里云 AK"), hint: t("用户名=AccessKeyId 密钥=AccessKeySecret") },
  { value: "cloud_tencent", label: t("腾讯云 AK"), hint: t("用户名=SecretId 密钥=SecretKey") },
  { value: "ssh", label: t("SSH 登录"), hint: t("用户名=登录名 密钥=密码/私钥") },
  { value: "login", label: t("Web/服务登录"), hint: t("用户名=账号 密钥=密码") },
  { value: "api_key", label: t("API 密钥"), hint: t("密钥=API Key") },
  { value: "token", label: t("访问令牌"), hint: t("密钥=Bearer Token") },
  { value: "other", label: t("其他"), hint: "" },
];

export default function VaultPage() {
  const [items, setItems] = React.useState<VaultItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [editTarget, setEditTarget] = React.useState<VaultItem | null>(null); // 编辑态（null=新增）

  // 表单
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState("cloud_aliyun");
  const [username, setUsername] = React.useState("");
  const [secret, setSecret] = React.useState("");
  const [host, setHost] = React.useState("");
  const [notes, setNotes] = React.useState("");

  const load = React.useCallback(() => {
    setLoading(true);
    api.vault
      .list()
      .then((arr) => setItems(Array.isArray(arr) ? arr : []))
      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const kindMeta = KINDS.find((k) => k.value === kind);

  const save = async () => {
    const editing = editTarget != null;
    if (!name.trim()) {
      toast.error(t("名称为必填"));
      return;
    }
    if (!editing && !secret.trim()) {
      toast.error(t("新增时密钥为必填（编辑时留空=保持原密钥）"));
      return;
    }
    setSaving(true);
    try {
      await api.vault.create({
        name: name.trim(),
        kind,
        username: username.trim() || undefined,
        secret: editing && !secret.trim() ? "__KEEP__" : secret,
        host: host.trim() || undefined,
        notes: notes.trim() || undefined,
      });
      toast.success(editing ? t("凭据已更新（密钥留空=保持原密钥）") : t("凭据已加密保存"));
      setOpen(false);
      setEditTarget(null);
      setName("");
      setKind("cloud_aliyun");
      setUsername("");
      setSecret("");
      setHost("");
      setNotes("");
      load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const openEdit = (item: VaultItem) => {
    setEditTarget(item);
    setName(item.name);
    setKind(item.kind);
    setUsername(item.username ?? "");
    setSecret("");
    setHost(item.host ?? "");
    setNotes(item.notes ?? "");
    setOpen(true);
  };

  const remove = async (item: VaultItem) => {
    if (!confirm(t("删除凭据") + `「${item.name}」？` + t("（取用审计记录会一并删除）"))) {
      return;
    }
    try {
      await api.vault.remove(item.id);
      toast.success(t("凭据已删除"));
      load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">{t("凭据管理")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("评估授权凭据与云平台密钥（AES-256-GCM 加密存储——密文只写不读，取用落审计）")}
          </p>
        </div>
        <Sheet open={open} onOpenChange={setOpen}>
          <SheetTrigger asChild>
            <Button size="sm">
              <PlusIcon /> {t("新增凭据")}
            </Button>
          </SheetTrigger>
          <SheetContent side="right" className="w-full! max-w-none! gap-0 p-0 sm:max-w-md!">
            <SheetHeader className="border-b p-6">
              <SheetTitle>{editTarget ? t("编辑凭据") : t("新增凭据")}</SheetTitle>
              <SheetDescription>
                {editTarget
                  ? t("密钥留空=保持原密钥不变；填写新值=覆盖（加密存储）。")
                  : t("密钥加密存储（AES-256-GCM）——保存后不可查看，只能删除重建。")}
              </SheetDescription>
            </SheetHeader>
            <div className="flex-1 overflow-y-auto p-6">
              <div className="grid gap-4">
                <div className="grid gap-2">
                  <Label htmlFor="vault-name">{t("名称")} *</Label>
                  <Input
                    id="vault-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder={t("唯一引用名（如 aliyun-main / ssh-jump-01）")}
                  />
                </div>
                <div className="grid gap-2">
                  <Label>{t("类型")} *</Label>
                  <Select value={kind} onValueChange={setKind}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {KINDS.map((k) => (
                        <SelectItem key={k.value} value={k.value}>
                          {k.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {kindMeta?.hint && (
                    <p className="text-xs text-muted-foreground">{kindMeta.hint}</p>
                  )}
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="vault-username">{t("用户名 / AccessKeyId")}</Label>
                  <Input
                    id="vault-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={kind.startsWith("cloud") ? "LTAI5t..." : "root / admin"}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="vault-secret">
                    {t("密钥 / AccessKeySecret")}
                    {editTarget ? t("（留空=保持原密钥）") : " *"}
                  </Label>
                  <Textarea
                    id="vault-secret"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    className="min-h-20 font-mono text-sm"
                    placeholder={t("（加密存储——保存后不可查看）")}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="vault-host">{t("适用目标（可选）")}</Label>
                  <Input
                    id="vault-host"
                    value={host}
                    onChange={(e) => setHost(e.target.value)}
                    placeholder={t("10.0.0.1 / example.com（空=通用）")}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="vault-notes">{t("备注（可选）")}</Label>
                  <Input
                    id="vault-notes"
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder={t("如：RAM 只读账号 / 跳板机")}
                  />
                </div>
              </div>
            </div>
            <div className="border-t p-6">
              <Button className="w-full" onClick={save} disabled={saving}>
                {saving ? t("保存中…") : editTarget ? t("保存修改") : t("加密保存")}
              </Button>
            </div>
          </SheetContent>
        </Sheet>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyIcon className="h-4 w-4" /> {t("凭据列表")}
          </CardTitle>
          <CardDescription>
            {t("密文永不显示；agent 任务内经 get_credential 取用并落审计。")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="text-sm text-muted-foreground">{t("加载中")}</p>
          ) : items.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("暂无凭据。点击右上角「新增凭据」创建（云同步前需先录入 cloud 类凭据）。")}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("名称")}</TableHead>
                  <TableHead className="w-32">{t("类型")}</TableHead>
                  <TableHead className="w-40">{t("用户名")}</TableHead>
                  <TableHead className="w-36">{t("适用目标")}</TableHead>
                  <TableHead className="w-40">{t("创建时间")}</TableHead>
                  <TableHead className="w-20">{t("操作")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell>
                      <Badge variant={c.kind.startsWith("cloud") ? "default" : "outline"}>
                        {KINDS.find((k) => k.value === c.kind)?.label ?? c.kind}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {c.username || "—"}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {c.host || t("通用")}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {c.created_at ? new Date(c.created_at).toLocaleString() : ""}
                    </TableCell>
                    <TableCell className="flex gap-1">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => openEdit(c)}
                        aria-label={t("编辑")}
                      >
                        <PencilIcon className="h-4 w-4" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => remove(c)}
                        aria-label={t("删除")}
                      >
                        <TrashIcon className="h-4 w-4" />
                      </Button>
                    </TableCell>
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
