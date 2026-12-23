"use client";

import * as React from "react";

import { BinaryIcon, ChevronRightIcon, PackageIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/lib/i18n";

// 固件安全聚合页（P2 导航重组）：固件组件 + 固件反编译 双卡片入口。
// 原两个一级导航项收敛到本页——点击卡片直达原页面（路由不变，收藏/链接不破坏）。
export default function FirmwarePage() {
  const cards = [
    {
      id: "components",
      title: t("固件组件"),
      desc: t(
        "固件解包后的组件资产台账（lighttpd/busybox/dropbear 等）——版本识别、已知 CVE 对照（知识库）、任务关联查看。",
      ),
      icon: PackageIcon,
      href: "/function/components",
      badge: "new",
    },
    {
      id: "decompile",
      title: t("固件反编译"),
      desc: t(
        "IDA 无头反编译导出——固件组件伪 C 代码批量导出，产物进入代码审计轨深度分析（Sink 扫描/危险函数定位）。",
      ),
      icon: BinaryIcon,
      href: "/function/decompile",
      badge: "new",
    },
  ];

  return (
    <div className="flex flex-col gap-6 p-4 lg:p-6">
      <div>
        <h1 className="font-semibold text-xl">{t("固件安全")}</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          {t("IoT 固件评估的两个核心模块——组件资产对照与反编译深度分析。")}
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {cards.map((c) => (
          <a key={c.id} href={c.href} className="group outline-none">
            <Card className="h-full transition-all group-hover:border-primary/50 group-hover:shadow-sm">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <c.icon className="size-5 text-primary" />
                  {c.title}
                  {c.badge === "new" && <Badge variant="secondary">New</Badge>}
                </CardTitle>
                <CardDescription className="leading-relaxed">{c.desc}</CardDescription>
              </CardHeader>
              <CardContent>
                <span className="inline-flex items-center gap-1 text-sm font-medium text-primary">
                  {t("进入模块")}
                  <ChevronRightIcon className="size-4 transition-transform group-hover:translate-x-0.5" />
                </span>
              </CardContent>
            </Card>
          </a>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">{t("固件评估工作流")}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm text-muted-foreground">
          <div>
            ① {t("任务上传固件样本")} → binwalk/7z {t("解包")} → {t("组件资产自动登记")}
          </div>
          <div>
            ② {t("「固件组件」对照已知 CVE（知识库检索）")}
          </div>
          <div>
            ③ {t("「固件反编译」导出伪 C 代码")} → {t("进入代码审计轨（源码→运行时桥）")}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
