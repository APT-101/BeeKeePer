"use client";

import * as React from "react";
import { SimpleEmpty } from "@/components/simple-empty";

import Link from "next/link";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { t } from "@/lib/i18n";
import type { Finding, Task, TrafficResp } from "@/lib/types";
import { cn } from "@/lib/utils";

type Flow = { task_id: number; task: string; vulnclass: string; severity: string; asset_id?: number; asset?: string; cwe?: string; cwe_name?: string; count: number };

type Summary = {
  total: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_state: Record<string, number>;
  flows: Flow[];
  recent: Finding[];
};

const SEV_ORDER = ["critical", "high", "medium", "low"] as const;
const SEV_LABEL: Record<string, string> = { critical: t("严重"), high: t("高危"), medium: t("中危"), low: t("低危") };
const SEV_COLOR: Record<string, string> = {
  critical: "#E02A3C",
  high: "#F97316",
  medium: "#EAB308",
  low: "#38BDF8",
};
// darker fills for Sankey nodes (white text readable in both themes)
const SEV_NODE: Record<string, string> = { critical: "#C11B2E", high: "#B45309", medium: "#8A6E00", low: "#0B6B9E" };

function barStyle(color: string): React.CSSProperties {
  return {
    background: `linear-gradient(90deg, color-mix(in srgb, ${color}, #000 26%), ${color} 60%, color-mix(in srgb, ${color}, #fff 14%))`,
    boxShadow: `0 0 12px -2px ${color}`,
  };
}

const HUE: Record<string, { bar: string; val: string }> = {
  red: { bar: "linear-gradient(90deg,#CB2B33,#E4556A)", val: "var(--hz-val-red)" },
  purple: { bar: "linear-gradient(90deg,#4E0E90,#AF6AF4)", val: "var(--hz-val-purple)" },
  yellow: { bar: "linear-gradient(90deg,#F8D648,#FDF36B)", val: "var(--hz-val-yellow)" },
  blue: { bar: "linear-gradient(90deg,#265DDB,#56BFF9)", val: "var(--hz-val-blue)" },
};

function BarRow({
  label,
  value,
  max,
  hue,
  href,
}: {
  label: string;
  value: number;
  max: number;
  hue: string;
  href?: string;
}) {
  const pct = max > 0 ? Math.max(0, value / max) : 0;
  const h = HUE[hue] ?? HUE.red;
  const inner = (
    <>
      <span className="w-[96px] shrink-0 truncate text-right text-[12.5px] leading-[1.15] hz-stat-label" title={label}>
        {label}
      </span>
      <span className="flex h-full min-w-0 flex-1 items-center gap-2">
        <span className="h-full rounded-[10px]" style={{ width: `calc((100% - 48px) * ${pct})`, background: h.bar }} />
        <span className="shrink-0 text-[18px] font-bold leading-none" style={{ color: h.val }}>
          {value}
        </span>
      </span>
    </>
  );
  const cls = "-mx-1 flex h-[27px] items-center gap-2 rounded-[6px] px-1";
  return href ? (
    <Link href={href} className={cn(cls, "hover:bg-muted/60")}>
      {inner}
    </Link>
  ) : (
    <div className={cls}>{inner}</div>
  );
}

function BarCard({
  title,
  rows,
  hue = "red",
}: {
  title: string;
  rows: { label: string; value: number; color?: string; href?: string }[];
  hue?: string;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="min-w-0 rounded-[10px] bg-card px-4 py-3.5" style={{ boxShadow: "var(--v8-card-shadow)" }}>
      <div className="text-[13px] font-bold uppercase tracking-[.045em] hz-stat-title">{title}</div>
      <div className="mt-3 flex flex-col gap-2">
        {rows.map((r) => (
          <BarRow key={r.label} label={r.label} value={r.value} max={max} hue={hue} href={r.href} />
        ))}
      </div>
    </div>
  );
}

function topEntries(map: Record<string, number>, n: number): [string, number][] {
  return Object.entries(map)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n);
}

function assetLabelOf(f: Flow) {
  return (f.asset && f.asset.trim()) || t("未关联资产");
}

function cweLabelOf(f: Flow) {
  if (!f.cwe) return t("未分类");
  return f.cwe_name ? t(f.cwe_name) : f.cwe;
}

function taskLabelOf(f: Flow) {
  if (f.task) return f.task;
  return f.task_id ? `#${f.task_id}` : t("未归属任务");
}

function fmtTime(ts?: string) {
  if (!ts) return "";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/* ---------------- Sankey ---------------- */

interface SNode {
  key: string;
  label: string;
  value: number;
  y: number;
  h: number;
  x: number;
  w: number;
  fill: string;
  selectable?: boolean;
}
interface SLink {
  from: string;
  to: string;
  value: number;
  fy: number;
  fh: number;
  ty: number;
  th: number;
}

const H = 296;
const NODE_H = 32;
const PAD_Y = 6;
const GAP = 10;

function buildLayout(
  nodes: { key: string; label: string; value: number; fill: string; selectable?: boolean }[],
  x: number,
  w: number,
) {
  const total = nodes.reduce((s, n) => s + n.value, 0) || 1;
  // Fixed modest node height for every node; each column distributes its nodes
  // evenly to span the full chart height (sparse columns get wider gaps, not
  // giant slabs). H is sized to the tallest column, so the card has no dead space.
  const fit = nodes.length > 0 ? (H - PAD_Y * 2 - GAP * (nodes.length - 1)) / nodes.length : 0;
  const uniform = Math.min(NODE_H, fit);
  const spacing = nodes.length > 1 ? (H - PAD_Y * 2 - nodes.length * uniform) / (nodes.length - 1) : 0;
  let y = PAD_Y;
  const out: SNode[] = nodes.map((n) => {
    const node: SNode = { ...n, y, h: uniform, x, w };
    y += uniform + spacing;
    return node;
  });
  return { nodes: out, total };
}

function stackLinks(links: SLink[], nodes: SNode[], side: "from" | "to") {
  const used = new Map<string, number>();
  for (const l of links) {
    const key = side === "from" ? l.from : l.to;
    const node = nodes.find((n) => n.key === key);
    if (!node) continue;
    const h = node.value > 0 ? (node.h * l.value) / node.value : 0;
    const y = node.y + (used.get(key) ?? 0);
    if (side === "from") {
      l.fy = y;
      l.fh = Math.max(1.2, h);
    } else {
      l.ty = y;
      l.th = Math.max(1.2, h);
    }
    used.set(key, (used.get(key) ?? 0) + h);
  }
}

function Sankey({
  flows,
  selected,
  onSelect,
}: {
  flows: Flow[];
  selected: string;
  onSelect: (cls: string) => void;
}) {
  const model = React.useMemo(() => {
    const OTHER = t("其他");
    const UNTASK = t("未归属任务");
    const UNASSET = t("未关联资产");
    const UNCWE = t("未分类");
    // pass 1: raw totals → pick Top 8 normal entities per column
    const rawTask = new Map<string, number>();
    const rawAsset = new Map<string, number>();
    const rawCwe = new Map<string, number>();
    for (const f of flows) {
      const task = taskLabelOf(f);
      const asset = assetLabelOf(f);
      const cwe = cweLabelOf(f);
      rawTask.set(task, (rawTask.get(task) ?? 0) + f.count);
      rawAsset.set(asset, (rawAsset.get(asset) ?? 0) + f.count);
      rawCwe.set(cwe, (rawCwe.get(cwe) ?? 0) + f.count);
    }
    const pickTop = (m: Map<string, number>, special: string) =>
      [...m.entries()]
        .filter(([k]) => k !== special)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([k]) => k);
    const topTaskKeys = pickTop(rawTask, UNTASK);
    const topAssetKeys = pickTop(rawAsset, UNASSET);
    const topCweKeys = pickTop(rawCwe, UNCWE);
    const taskTopSet = new Set(topTaskKeys);
    const assetTopSet = new Set(topAssetKeys);
    const cweTopSet = new Set(topCweKeys);
    const taskKeyOf = (k: string) => (taskTopSet.has(k) ? k : k === UNTASK ? UNTASK : OTHER);
    const assetKeyOf = (k: string) => (assetTopSet.has(k) ? k : k === UNASSET ? UNASSET : OTHER);
    const cweKeyOf = (k: string) => (cweTopSet.has(k) ? k : k === UNCWE ? UNCWE : OTHER);

    // pass 2: aggregate with display keys (Top 8 + Others + pinned unclassified bucket)
    const taskTotals = new Map<string, number>();
    const assetTotals = new Map<string, number>();
    const cweTotals = new Map<string, number>();
    const sevTotals = new Map<string, number>();
    const taskAsset = new Map<string, number>();
    const assetCwe = new Map<string, number>();
    const cweSev = new Map<string, number>();
    for (const f of flows) {
      const task = taskKeyOf(taskLabelOf(f));
      const asset = assetKeyOf(assetLabelOf(f));
      const cwe = cweKeyOf(cweLabelOf(f));
      taskTotals.set(task, (taskTotals.get(task) ?? 0) + f.count);
      assetTotals.set(asset, (assetTotals.get(asset) ?? 0) + f.count);
      cweTotals.set(cwe, (cweTotals.get(cwe) ?? 0) + f.count);
      sevTotals.set(f.severity, (sevTotals.get(f.severity) ?? 0) + f.count);
      const tk = `${task}\u0000${asset}`;
      taskAsset.set(tk, (taskAsset.get(tk) ?? 0) + f.count);
      const ck = `${asset}\u0000${cwe}`;
      assetCwe.set(ck, (assetCwe.get(ck) ?? 0) + f.count);
      const ak = `${cwe}\u0000${f.severity}`;
      cweSev.set(ak, (cweSev.get(ak) ?? 0) + f.count);
    }
    const columnRows = (keys: string[], special: string, totals: Map<string, number>): [string, number][] => {
      const rows: [string, number][] = keys.map((k) => [k, totals.get(k) ?? 0]);
      const other = totals.get(OTHER);
      if (other) rows.push([OTHER, other]);
      const bucket = totals.get(special);
      if (bucket) rows.push([special, bucket]);
      return rows;
    };
    const topTasks = columnRows(topTaskKeys, UNTASK, taskTotals);
    const topAssets = columnRows(topAssetKeys, UNASSET, assetTotals);
    const topCwes = columnRows(topCweKeys, UNCWE, cweTotals);
    const sevs = SEV_ORDER.filter((s) => (sevTotals.get(s) ?? 0) > 0).map((s) => [s, sevTotals.get(s) ?? 0] as [string, number]);
    const fillOf = (label: string, base: string, special: string) =>
      label === OTHER || label === special ? "#6B7280" : base;

    const c1 = buildLayout(
      topTasks.map(([label, value]) => ({ key: label, label, value, fill: fillOf(label, "#2563EB", UNTASK) })),
      85,
      180,
    );
    const c2 = buildLayout(
      topAssets.map(([label, value]) => ({ key: label, label, value, fill: fillOf(label, "#0E7490", UNASSET) })),
      325,
      180,
    );
    const c3 = buildLayout(
      topCwes.map(([label, value]) => ({ key: label, label, value, fill: fillOf(label, "#7C3AED", UNCWE), selectable: true })),
      565,
      140,
    );
    const c4 = buildLayout(
      sevs.map(([sev, value]) => ({ key: sev, label: SEV_LABEL[sev] || sev, value, fill: SEV_NODE[sev] || "#7C3AED" })),
      765,
      110,
    );

    const links12: SLink[] = [];
    for (const [tk, value] of taskAsset) {
      const [task, asset] = tk.split("\u0000");
      if (!c1.nodes.some((n) => n.key === task) || !c2.nodes.some((n) => n.key === asset)) continue;
      links12.push({ from: task, to: asset, value, fy: 0, fh: 0, ty: 0, th: 0 });
    }
    const links23: SLink[] = [];
    for (const [ck, value] of assetCwe) {
      const [asset, cwe] = ck.split("\u0000");
      if (!c2.nodes.some((n) => n.key === asset) || !c3.nodes.some((n) => n.key === cwe)) continue;
      links23.push({ from: asset, to: cwe, value, fy: 0, fh: 0, ty: 0, th: 0 });
    }
    const links34: SLink[] = [];
    for (const [ak, value] of cweSev) {
      const [cwe, sev] = ak.split("\u0000");
      if (!c3.nodes.some((n) => n.key === cwe) || !c4.nodes.some((n) => n.key === sev)) continue;
      links34.push({ from: cwe, to: sev, value, fy: 0, fh: 0, ty: 0, th: 0 });
    }
    stackLinks(links12, c1.nodes, "from");
    stackLinks(links12, c2.nodes, "to");
    stackLinks(links23, c2.nodes, "from");
    stackLinks(links23, c3.nodes, "to");
    stackLinks(links34, c3.nodes, "from");
    stackLinks(links34, c4.nodes, "to");
    return { c1, c2, c3, c4, links12, links23, links34 };
  }, [flows]);

  const ribbon = (l: SLink, x1: number, x2: number) => {
    const y1 = l.fy + l.fh / 2;
    const y2 = l.ty + l.th / 2;
    const mx = (x1 + x2) / 2;
    return (
      <path
        key={`${l.from}-${l.to}`}
        d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
        fill="none"
        stroke="url(#ribbonGrad)"
        strokeWidth={Math.max(1.4, Math.min(l.fh, l.th))}
        opacity={0.5}
      />
    );
  };

  const hasData = model.c2.nodes.length > 0;
  if (!hasData) {
    return (
      <SimpleEmpty
        title={t("暂无发现——运行评估任务后此处展示漏洞与影响流向")}
        className="h-[300px]"
      />
    );
  }

  return (
    <svg viewBox={`0 0 960 ${H}`} className="h-auto w-full" role="img" aria-label={t("任务、资产、CWE、严重度 Top 5")}>
      <defs>
        <linearGradient id="ribbonGrad" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#3E7BD6" stopOpacity="0.55" />
          <stop offset="0.5" stopColor="#7A66F0" stopOpacity="0.5" />
          <stop offset="1" stopColor="#B23A4A" stopOpacity="0.5" />
        </linearGradient>
      </defs>
      {model.links12.map((l) => ribbon(l, 265, 325))}
      {model.links23.map((l) => ribbon(l, 505, 565))}
      {model.links34.map((l) => ribbon(l, 705, 765))}

      {model.c1.nodes.map((n) => (
        <g
          key={`t-${n.key}`}
          onClick={n.label === t("未归属任务") ? () => { window.location.href = `/function/findings?task=__unassigned__`; } : undefined}
          style={n.label === t("未归属任务") ? { cursor: "pointer" } : undefined}
          role={n.label === t("未归属任务") ? "button" : undefined}
          aria-label={n.label === t("未归属任务") ? n.label : undefined}
        >
          <title>{`${n.label} · ${n.value}`}</title>
          <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={8} fill={n.fill} opacity={0.95} />
          <text x={n.x + 7} y={n.y + n.h / 2 + 4} fontSize={11} fontWeight={600} fill="#fff">
            {n.label.length > 14 ? `${n.label.slice(0, 13)}…` : n.label}
          </text>
          <text x={n.x + n.w - 8} y={n.y + n.h / 2 + 4} fontSize={11} fill="#fff" textAnchor="end" fontWeight={700}>
            {n.value}
          </text>
        </g>
      ))}
      {model.c2.nodes.map((n) => (
        <g
          key={`a-${n.key}`}
          onClick={n.label === t("未关联资产") ? () => { window.location.href = `/function/findings?view=asset&asset_scope=__none__`; } : undefined}
          style={n.label === t("未关联资产") ? { cursor: "pointer" } : undefined}
          role={n.label === t("未关联资产") ? "button" : undefined}
          aria-label={n.label === t("未关联资产") ? n.label : undefined}
        >
          <title>{`${n.label} · ${n.value}`}</title>
          <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={8} fill={n.fill} opacity={0.95} />
          <text x={n.x + 7} y={n.y + n.h / 2 + 4} fontSize={11} fontWeight={600} fill="#fff">
            {n.label.length > 14 ? `${n.label.slice(0, 13)}…` : n.label}
          </text>
          <text x={n.x + n.w - 8} y={n.y + n.h / 2 + 4} fontSize={11} fill="#fff" textAnchor="end" fontWeight={700}>
            {n.value}
          </text>
        </g>
      ))}
      {model.c3.nodes.map((n) => {
        const selectable = n.label !== t("其他") && n.label !== t("未分类");
        return (
        <g
          key={`c-${n.key}`}
          onClick={selectable ? () => onSelect(n.label) : undefined}
          style={selectable ? { cursor: "pointer" } : undefined}
          role={selectable ? "button" : undefined}
          aria-label={selectable ? n.label : undefined}
        >
          <title>{`${n.label} · ${n.value}`}</title>
          <rect
            x={n.x}
            y={n.y}
            width={n.w}
            height={n.h}
            rx={6}
            fill={n.fill}
            opacity={selected === n.label ? 1 : 0.88}
            stroke={selected === n.label ? "#fff" : "none"}
            strokeOpacity={0.55}
            strokeWidth={1.5}
          />
          <text x={n.x + 7} y={n.y + n.h / 2 + 4} fontSize={11} fontWeight={600} fill="#fff">
            {n.label.length > 11 ? `${n.label.slice(0, 10)}…` : n.label}
          </text>
          <text x={n.x + n.w - 8} y={n.y + n.h / 2 + 4} fontSize={11} fill="#fff" textAnchor="end" fontWeight={700}>
            {n.value}
          </text>
        </g>
        );
      })}
      {model.c4.nodes.map((n) => (
        <g key={`a-${n.key}`}>
          <title>{`${n.label} · ${n.value}`}</title>
          <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={8} fill={n.fill} opacity={0.95} />
          <text x={n.x + 7} y={n.y + n.h / 2 + 4} fontSize={11} fontWeight={600} fill="#fff">
            {n.label}
          </text>
          <text x={n.x + n.w - 8} y={n.y + n.h / 2 + 4} fontSize={11} fill="#fff" textAnchor="end" fontWeight={700}>
            {n.value}
          </text>
        </g>
      ))}
    </svg>
  );
}

/* ---------------- page ---------------- */

export default function DashboardPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [summary, setSummary] = React.useState<Summary | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficResp | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [updatedAt, setUpdatedAt] = React.useState<Date | null>(null);
  const [selectedClass, setSelectedClass] = React.useState("");

  const load = React.useCallback(async () => {
    setRefreshing(true);
    try {
      const [tr, sm, counts, tv] = await Promise.all([
        api.tasks(),
        api.findingsSummary(),
        api.assetCounts(),
        api.traffic(0, 1).catch(() => ({ enabled: false }) as TrafficResp),
      ]);
      setTasks(tr.tasks);
      setSummary(sm as Summary);
      setAssetCounts(counts);
      setTraffic(tv);
      setUpdatedAt(new Date());
    } catch {
      /* keep previous data */
    } finally {
      setRefreshing(false);
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 5000);
    return () => window.clearInterval(timer);
  }, [load]);

  const byState = summary?.by_state ?? {};
  const flows = summary?.flows ?? [];
  const total = summary?.total ?? 0;

  // default selected weakness = top CWE (from flows; byCategory is the free-form tag)
  const cweTotalsForSelect = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const f of flows) {
      const c = cweLabelOf(f);
      m.set(c, (m.get(c) ?? 0) + f.count);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [flows]);
  React.useEffect(() => {
    if (!selectedClass && cweTotalsForSelect.length) {
      setSelectedClass(cweTotalsForSelect[0][0]);
    }
  }, [cweTotalsForSelect, selectedClass]);

  const topRiskFlow = React.useMemo(() => {
    const ranked = [...flows].sort((a, b) => b.count - a.count);
    return ranked.find((f) => f.severity === "critical" || f.severity === "high") ?? ranked[0];
  }, [flows]);
  const assetTotal = Object.values(assetCounts).reduce((a, b) => a + b, 0);
  const trafficCount = traffic?.count ?? 0;

  const sevRows = SEV_ORDER.map((k) => ({
    key: k,
    label: SEV_LABEL[k],
    value: summary?.by_severity[k] ?? 0,
    color: SEV_COLOR[k],
    href: `/function/findings?severity=${k}`,
  }));

  // 「按类型」条形卡与 Sankey 的 CWE 口径保持一致（Top 4 CWE，点击按 CWE 过滤）
  const cweRowsForCard = (() => {
    const m = new Map<string, { name: string; code: string; n: number }>();
    for (const f of flows) {
      const code = (f.cwe || "").trim();
      if (!code) continue;
      const cur = m.get(code) ?? { name: cweLabelOf(f), code, n: 0 };
      cur.name = cweLabelOf(f);
      cur.n += f.count;
      m.set(code, cur);
    }
    return [...m.values()].sort((a, b) => b.n - a.n).slice(0, 4);
  })();
  const categoryRows = cweRowsForCard.map((r) => ({
    label: r.name,
    value: r.n,
    color: "#7B5CF0",
    href: `/function/findings?q=${encodeURIComponent(r.code)}`,
  }));

  // by task aggregated from flows
  const taskCounts = (() => {
    const m = new Map<string, number>();
    for (const f of flows) {
      const label = taskLabelOf(f);
      m.set(label, (m.get(label) ?? 0) + f.count);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  })();
  const taskRows = taskCounts.map(([name, n]) => ({
    label: name,
    value: n,
    color: "#38BDF8",
    href: "/function/findings",
  }));

  const stateRows = topEntries(byState, 4).map(([name, n]) => ({
    label: name,
    value: n,
    color: "#2FE0C0",
    href: `/function/findings?status=${encodeURIComponent(name)}`,
  }));

  // selected CWE details
  const selectedFlows = flows.filter((f) => cweLabelOf(f) === selectedClass);
  const selectedCount = selectedFlows.reduce((s, f) => s + f.count, 0);
  const selectedTasks = new Set(selectedFlows.map(taskLabelOf)).size;
  const selectedSev = (() => {
    const m: Record<string, number> = {};
    for (const f of selectedFlows) m[f.severity] = (m[f.severity] ?? 0) + f.count;
    return m;
  })();
  const selectedMaxSev = SEV_ORDER.find((s) => (selectedSev[s] ?? 0) > 0) ?? "";
  const selectedCweCode = selectedFlows.find((f) => (f.cwe || "").trim())?.cwe ?? "";
  const selectedTopAsset = (() => {
    const m = new Map<string, number>();
    for (const f of selectedFlows) m.set(assetLabelOf(f), (m.get(assetLabelOf(f)) ?? 0) + f.count);
    return [...m.entries()].sort((a, b) => b[1] - a[1])[0];
  })();
  const selectedTopTask = (() => {
    const m = new Map<string, number>();
    for (const f of selectedFlows) m.set(taskLabelOf(f), (m.get(taskLabelOf(f)) ?? 0) + f.count);
    return [...m.entries()].sort((a, b) => b[1] - a[1])[0];
  })();

  const ribbonChips: { label: string; value?: number; href?: string; active?: boolean }[] = [
    { label: t("发现"), value: total, href: "/function/findings" },
    ...SEV_ORDER.map((k) => ({
      label: SEV_LABEL[k],
      value: summary?.by_severity[k] ?? 0,
      href: `/function/findings?severity=${k}`,
    })),
    { label: t("资产"), value: assetTotal, href: "/function/assets" },
    { label: t("流量"), value: trafficCount, href: "/function/traffic" },
    { label: t("任务"), value: tasks.length, href: "/function/tasks" },
  ];

  const empty = !loading && total === 0 && tasks.length === 0;

  return (
    <div className="mx-auto w-full max-w-[1680px]">
      {/* ribbon */}
      <div className="hz-ribbon -mx-4 mb-4 md:-mx-6">
          <span className="hz-ribbon-label">{t("概览")}</span>
        {ribbonChips.map((c) =>
          c.href ? (
            <Link key={c.label} prefetch={false} href={c.href} className="hz-chip">
              {c.label}
              {typeof c.value === "number" && <em>{c.value}</em>}
            </Link>
          ) : (
            <span key={c.label} className="hz-chip on">
              {c.label}
            </span>
          ),
        )}
      </div>

      {/* page head */}
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight">{t("总览")}</h1>
          <p className="mt-1 text-[11.5px] text-muted-foreground">
            {t("跨任务全局态势 · 每 5 秒刷新 · 所有数字由 SQL 聚合")}
            {updatedAt && (
              <span className="ml-2 font-mono text-[10.5px] text-muted-foreground/80">
                {`${String(updatedAt.getHours()).padStart(2, "0")}:${String(updatedAt.getMinutes()).padStart(2, "0")}:${String(updatedAt.getSeconds()).padStart(2, "0")}`}
              </span>
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="icon" onClick={() => void load()} aria-label={t("刷新")} title={t("刷新")}>
            <RefreshCw className={cn("size-4", refreshing && "animate-spin")} />
          </Button>
          <Button asChild size="sm">
            <Link prefetch={false} href="/function/tasks">
              {t("新建评估")} →
            </Link>
          </Button>
        </div>
      </div>

      {empty ? (
        <div className="rounded-[12px] border border-border bg-card p-8 text-center" style={{ boxShadow: "var(--v8-card-shadow)" }}>
          <div className="text-[15px] font-medium">{t("还没有评估数据")}</div>
          <p className="mx-auto mt-2 max-w-md text-[12px] text-muted-foreground">
            {t("从「评估任务」创建一个新任务：选择模板、填写目标与目标资产，NS-5 会自动规划并执行。完成后这里会出现发现、漏洞与影响流向。")}
          </p>
          <Button asChild size="sm" className="mt-4">
            <Link prefetch={false} href="/function/tasks">
              {t("去创建评估")} →
            </Link>
          </Button>
        </div>
      ) : (
        <>
          {/* stat band：左 2 张纵向统计卡 + 右 4 张单色相分布卡（Horizon3 规范） */}
          <section className="mb-4">
            <div className="flex flex-col gap-[13px] xl:flex-row">
              <div className="flex w-full shrink-0 flex-row gap-[13px] xl:w-[197px] xl:flex-col">
                <div
                  className="flex-1 rounded-[10px] bg-card px-3.5 py-4 xl:h-[115px]"
                  style={{ boxShadow: "var(--v8-card-shadow)" }}
                >
                  <div className="ml-1 text-[13px] font-bold uppercase tracking-[.045em] hz-stat-title">
                    {t("发现")}
                  </div>
                  <div className="mt-3 text-[40px] font-bold leading-none tracking-[-.02em] text-foreground">{total}</div>
                </div>
                <div
                  className="flex-1 rounded-[10px] bg-card px-3.5 py-4 xl:h-[91px]"
                  style={{ boxShadow: "var(--v8-card-shadow)" }}
                >
                  <div className="ml-1 text-[13px] font-bold uppercase tracking-[.045em] hz-stat-title">
                    {t("资产节点")}
                  </div>
                  <div className="mt-2 text-[40px] font-bold leading-none tracking-[-.02em] text-foreground">
                    {assetTotal}
                  </div>
                </div>
              </div>
              <div className="grid flex-1 grid-cols-1 gap-[13px] sm:grid-cols-2 xl:grid-cols-4">
                <BarCard title={t("按严重度")} rows={sevRows.map(({ key, ...r }) => r)} hue="red" />
                <BarCard title={t("按 CWE")} rows={categoryRows} hue="purple" />
                <BarCard title={t("按任务")} rows={taskRows} hue="blue" />
                <BarCard title={t("按状态")} rows={stateRows} hue="yellow" />
              </div>
            </div>
          </section>

          {/* flow band */}
          <section className="mb-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
            <div
              className="rounded-[12px] border border-border bg-card p-4"
              style={{ boxShadow: "var(--v8-card-shadow)" }}
            >
              <div className="mb-1 text-[13px] font-semibold text-foreground">
                {t("任务、资产、CWE、严重度 Top 5")}
              </div>
              <div className="mb-2 text-[11px] text-muted-foreground">
                {t("每列按发现数取 Top 5，其余合并为「其他」；灰色为未归类项")}
              </div>
              {topRiskFlow && (
                <div className="mb-2 text-[11.5px] leading-relaxed text-muted-foreground">
                  <span className="font-semibold text-foreground">{t("主要风险")}：</span>
                  {cweLabelOf(topRiskFlow)} · {assetLabelOf(topRiskFlow)} · {SEV_LABEL[topRiskFlow.severity]}{" "}
                  {topRiskFlow.count} {t("条")}
                </div>
              )}
              <Sankey flows={flows} selected={selectedClass} onSelect={setSelectedClass} />
            </div>
            <div
              className="flex flex-col rounded-[12px] border border-border bg-card p-4"
              style={{ boxShadow: "var(--v8-card-shadow)" }}
            >
              <div className="mb-2 flex h-8 w-8 items-center justify-center rounded-[8px] border border-border bg-muted text-[13px] text-muted-foreground">
                ⚑
              </div>
              {selectedClass ? (
                <>
                  <h3 className="text-[15px] font-semibold">{selectedClass}</h3>
                  {selectedCweCode && (
                    <div className="mt-0.5 text-[11px] text-muted-foreground">{selectedCweCode}</div>
                  )}
                  <p className="mt-2 text-[11.5px] leading-[1.6] text-muted-foreground">
                    {`${t("共")} ${selectedCount} ${t("条发现，涉及")} ${selectedTasks} ${t("个任务。")}`}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
                    {SEV_ORDER.filter((s) => (selectedSev[s] ?? 0) > 0).map((s) => (
                      <span key={s} className="inline-flex items-center gap-1.5 rounded-[6px] border border-border px-2 py-1">
                        <i className="inline-block size-2 rounded-full" style={{ background: SEV_COLOR[s] }} />
                        {SEV_LABEL[s]} <b className="font-semibold">{selectedSev[s]}</b>
                      </span>
                    ))}
                  </div>
                  {selectedMaxSev && (
                    <div className="mt-3 text-[11px] text-muted-foreground">
                      {`${t("最高严重度")}：`}
                      <b style={{ color: SEV_COLOR[selectedMaxSev] }}>{SEV_LABEL[selectedMaxSev]}</b>
                    </div>
                  )}
                  {selectedTopAsset && (
                    <div className="mt-2 truncate text-[11px] text-muted-foreground">
                      {t("主要受影响资产")}：<b className="font-medium text-foreground">{selectedTopAsset[0]}</b>
                    </div>
                  )}
                  {selectedTopTask && (
                    <div className="mt-1 truncate text-[11px] text-muted-foreground">
                      {t("主要涉及任务")}：<b className="font-medium text-foreground">{selectedTopTask[0]}</b>
                    </div>
                  )}
                  {selectedCweCode ? (
                    <div className="mt-auto grid w-full gap-2">
                      <Button asChild size="sm" className="w-full">
                        <Link prefetch={false} href={`/function/findings?q=${encodeURIComponent(selectedCweCode)}`}>
                          {t("查看该类发现")} →
                        </Link>
                      </Button>
                      <Button asChild variant="outline" size="sm" className="w-full">
                        <a
                          href={`https://cwe.mitre.org/data/definitions/${selectedCweCode.slice(4)}.html`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {t("查看 CWE 定义")} ↗
                        </a>
                      </Button>
                    </div>
                  ) : null}
                </>
              ) : (
                <div className="text-[12px] text-muted-foreground">{t("暂无数据")}</div>
              )}
            </div>
          </section>

          {/* recent findings table */}
          <section
            className="overflow-hidden rounded-[12px] border border-border bg-card"
            style={{ boxShadow: "var(--v8-card-shadow)" }}
          >
            <div className="flex items-center gap-3 border-b border-border px-4 py-3">
              <span className="text-[13px] font-medium">{t("最近发现")}</span>
              <span className="text-[11px] text-muted-foreground">{`${t("共")} ${total}`}</span>
              <Link
                prefetch={false}
                href="/function/findings"
                className="ml-auto text-[11.5px] text-primary hover:underline"
              >
                {t("查看全部")} →
              </Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[12.5px]">
                <thead>
                  <tr className="text-[9.5px] uppercase tracking-[0.11em] text-muted-foreground">
                    <th className="px-4 py-2.5 font-medium">{t("严重度")}</th>
                    <th className="px-4 py-2.5 font-medium">ID</th>
                    <th className="px-4 py-2.5 font-medium">{t("名称")}</th>
                    <th className="px-4 py-2.5 font-medium">{t("类别")}</th>
                    <th className="px-4 py-2.5 font-medium">{t("来源任务")}</th>
                    <th className="px-4 py-2.5 font-medium">{t("状态")}</th>
                    <th className="px-4 py-2.5 font-medium">{t("时间")}</th>
                  </tr>
                </thead>
                <tbody>
                  {summary?.recent.slice(0, 8).map((f) => (
                    <tr key={`${f.id}-${f.finding_id ?? ""}`} className="border-t border-border/60 hover:bg-muted/40">
                      <td className="px-4 py-2.5 align-top">
                        <span
                          className="inline-block rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase"
                          style={{ background: SEV_COLOR[f.severity] || "#64748b", color: f.severity === "critical" ? "#fff" : "#0B1220" }}
                        >
                          {f.severity}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 align-top font-mono text-[10.5px] text-muted-foreground">
                        {f.finding_id ?? f.id}
                      </td>
                      <td className="max-w-[420px] px-4 py-2.5 align-top">
                        <Link
                          prefetch={false}
                          href={`/function/findings/detail?id=${encodeURIComponent(f.finding_id ?? f.id)}`}
                          className="text-primary hover:underline"
                        >
                          {f.name || f.vulnclass}
                        </Link>
                        <div className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">{f.summary}</div>
                      </td>
                      <td className="px-4 py-2.5 align-top text-[11.5px] text-muted-foreground">{f.vulnclass}</td>
                      <td className="max-w-[200px] truncate px-4 py-2.5 align-top text-[11px] text-muted-foreground">
                        {f.task_description || (f.task_id ? `#${f.task_id}` : "—")}
                      </td>
                      <td className="px-4 py-2.5 align-top">
                        <span className="inline-block rounded-[4px] border border-border px-1.5 py-0.5 text-[9px] uppercase tracking-wide text-muted-foreground">
                          {f.status || "pending"}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 align-top font-mono text-[10.5px] text-muted-foreground">
                        {fmtTime(f.ts)}
                      </td>
                    </tr>
                  ))}
                  {!summary?.recent.length && (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-[12px] text-muted-foreground">
                        {t("暂无发现")}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-center gap-2 border-t border-border px-4 py-2.5 text-[11px] text-muted-foreground">
              <span>{`${t("Showing")} 1 - ${Math.min(8, summary?.recent.length ?? 0)} ${t("of")} ${total}`}</span>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
