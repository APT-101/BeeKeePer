import * as React from "react";
import { InboxIcon, Loader2Icon } from "lucide-react";

import { cn } from "@/lib/utils";

/**
 * 统一的空态块：图标 + 主提示 + 可选补充说明。
 * 用于列表/图表/表格等"暂无数据"场景，视觉与 v8 各模块保持一致。
 */
export function SimpleEmpty({
  title,
  hint,
  icon: Icon = InboxIcon,
  className,
}: {
  title: string;
  hint?: string;
  icon?: React.ComponentType<{ className?: string }>;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-2 py-12 text-center",
        className,
      )}
    >
      <Icon className="size-6 text-muted-foreground/60" />
      <div className="text-sm font-medium text-muted-foreground">{title}</div>
      {hint ? (
        <div className="max-w-md text-xs text-muted-foreground/80">{hint}</div>
      ) : null}
    </div>
  );
}


/** 统一的加载块：旋转指示 + 文案。 */
export function LoadingBlock({
  label,
  className,
}: {
  label?: string;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex items-center justify-center gap-2 py-10 text-sm text-muted-foreground",
        className,
      )}
    >
      <Loader2Icon className="size-4 animate-spin" />
      {label ? <span>{label}</span> : null}
    </div>
  );
}
