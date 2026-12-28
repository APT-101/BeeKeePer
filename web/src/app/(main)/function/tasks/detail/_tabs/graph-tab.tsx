"use client";

import * as React from "react";

import Link from "next/link";

import { XIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type KindMeta = { label: string; glyph: string; color: string };

const KIND_META: Record<string, KindMeta> = {
  task: { label: "任务", glyph: "◈", color: "#7B5CF0" },
  begin: { label: "起点", glyph: "◉", color: "#7B5CF0" },
  goal: { label: "目标", glyph: "✓", color: "#0E9F8A" },
  hint: { label: "提示", glyph: "!", color: "#B8860B" },
  intent: { label: "意图", glyph: "⌁", color: "#1B7FD6" },
  fact: { label: "事实", glyph: "≡", color: "#64748B" },
  finding: { label: "发现", glyph: "!", color: "#E02A3C" },
  digest: { label: "摘要", glyph: "▤", color: "#64748B" },
};

const KIND_ORDER = ["begin", "task", "goal", "intent", "fact", "finding", "hint", "digest"];

function metaOf(kind: string): KindMeta {
  return KIND_META[kind] ?? { label: kind || "节点", glyph: "•", color: "#64748B" };
}

function parsePayload(n: TaskNode): Record<string, unknown> {
  if (!n.payload) return {};
  try {
    const v = JSON.parse(n.payload);
    return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function textOf(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function titleOf(n: TaskNode): string {
  const p = parsePayload(n);
  if (n.type === "finding") return textOf(p.name) || textOf(p.vulnclass) || "未命名发现";
  if (n.type === "goal") return textOf(p.text) || "（无文本）";
  if (n.type === "intent" || n.type === "fact") return textOf(p.summary) || textOf(p.detail) || "（空）";
  if (n.type === "digest") return textOf(p.body) || "压缩摘要";
  if (n.type === "hint") return textOf(p.text) || "提示";
  return textOf(p.summary) || textOf(p.description) || n.type;
}

function sublineOf(n: TaskNode): string {
  const p = parsePayload(n);
  if (n.type === "finding") {
    const sev = textOf(p.severity).toUpperCase();
    const vc = textOf(p.vulnclass);
    return [sev, vc].filter(Boolean).join(" · ") || "finding";
  }
  if (n.type === "intent" || n.type === "fact") return textOf(p.detail).slice(0, 120);
  return "";
}

function fmtClock(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "";
  const p = (x: number) => String(x).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

const NODE_W = 224;
const GAP_X = 248;
const LANE_H = 118;
const TOP_PAD = 44;

interface Placed {
  node: TaskNode;
  x: number;
  y: number;
}

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [hidden, setHidden] = React.useState<Set<string>>(new Set());
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const sigRef = React.useRef("");

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = "";
    const load = () => {
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig === sigRef.current) return;
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
          setLoaded(true);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const timer = setInterval(load, 20000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  const kindCounts = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const n of nodes) m[n.type] = (m[n.type] ?? 0) + 1;
    return m;
  }, [nodes]);

  const layout = React.useMemo(() => {
    const visible = nodes.filter((n) => !hidden.has(n.type));
    const byLane = new Map<string, TaskNode[]>();
    for (const n of visible) {
      const lane = KIND_ORDER.includes(n.type) ? n.type : "other";
      const arr = byLane.get(lane) ?? [];
      arr.push(n);
      byLane.set(lane, arr);
    }
    const lanes = [...byLane.keys()].sort((a, b) => {
      const ai = KIND_ORDER.indexOf(a);
      const bi = KIND_ORDER.indexOf(b);
      return (ai < 0 ? 99 : ai) - (bi < 0 ? 99 : bi);
    });
    let t0 = Infinity;
    let t1 = -Infinity;
    for (const n of visible) {
      const t = new Date(n.ts).getTime();
      if (!Number.isNaN(t)) {
        if (t < t0) t0 = t;
        if (t > t1) t1 = t;
      }
    }
    if (!Number.isFinite(t0)) {
      t0 = 0;
      t1 = 1;
    }
    const span = Math.max(1, t1 - t0);
    const timeWidth = Math.max(1500, visible.length * 90);
    const placed = new Map<string, Placed>();
    lanes.forEach((lane, li) => {
      const list = [...(byLane.get(lane) ?? [])].sort(
        (a, b) => new Date(a.ts).getTime() - new Date(b.ts).getTime() || Number(a.id) - Number(b.id),
      );
      let lastX = -Infinity;
      for (const n of list) {
        const t = new Date(n.ts).getTime();
        const ratio = Number.isNaN(t) ? 0 : (t - t0) / span;
        let x = 28 + ratio * (timeWidth - NODE_W - 56);
        x = Math.max(x, lastX + GAP_X);
        lastX = x;
        placed.set(n.id, { node: n, x, y: TOP_PAD + li * LANE_H });
      }
    });
    const all = [...placed.values()];
    const maxX = all.length ? Math.max(...all.map((p) => p.x)) : timeWidth - NODE_W;
    const width = Math.max(timeWidth, maxX + NODE_W + 56);
    const height = TOP_PAD + Math.max(1, lanes.length) * LANE_H + 24;
    return { placed, lanes, width, height, t0, t1 };
  }, [nodes, hidden]);

  const linkPaths = React.useMemo(() => {
    const out: { key: string; d: string; hot: boolean }[] = [];
    for (const e of edges) {
      const a = layout.placed.get(e.src);
      const b = layout.placed.get(e.dst);
      if (!a || !b) continue;
      const x1 = a.x + 20;
      const y1 = a.y + 20;
      const x2 = b.x + 20;
      const y2 = b.y + 20;
      const dx = Math.max(40, Math.abs(x2 - x1) / 2);
      out.push({
        key: `${e.src}-${e.rel}-${e.dst}`,
        d: `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`,
        hot: b.node.type === "finding",
      });
    }
    return out;
  }, [edges, layout]);

  const selected = selectedId ? layout.placed.get(selectedId)?.node ?? nodes.find((n) => n.id === selectedId) ?? null : null;
  const selMeta = selected ? metaOf(selected.type) : null;
  const selPayload = selected ? parsePayload(selected) : {};

  const toggleKind = (k: string) => {
    setHidden((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
  };

  const ticks = React.useMemo(() => {
    const out: { frac: number; label: string }[] = [];
    for (let i = 0; i <= 4; i++) {
      const t = layout.t0 + ((layout.t1 - layout.t0) * i) / 4;
      out.push({ frac: i / 4, label: fmtClock(new Date(t).toISOString()) });
    }
    return out;
  }, [layout.t0, layout.t1]);

  return (
    <div className="flex min-h-[560px] flex-col gap-3">
      {/* toolbar: kind filter chips */}
      <div className="flex flex-wrap items-center gap-1.5">
        {KIND_ORDER.filter((k) => (kindCounts[k] ?? 0) > 0).map((k) => {
          const meta = metaOf(k);
          const on = !hidden.has(k);
          return (
            <button
              key={k}
              type="button"
              onClick={() => toggleKind(k)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[11.5px] transition-colors",
                on
                  ? "border-border bg-card text-foreground"
                  : "border-border/60 bg-transparent text-muted-foreground line-through opacity-60",
              )}
            >
              <i className="inline-block size-2 rounded-full" style={{ background: meta.color }} />
              {meta.label}
              <b className="font-semibold">{kindCounts[k]}</b>
            </button>
          );
        })}
        <span className="ml-auto font-mono text-[10px] text-muted-foreground">
          {loaded ? `${nodes.length} 节点 · ${edges.length} 边` : "加载中…"}
        </span>
      </div>

      <div className="flex min-h-0 gap-3">
        {/* canvas */}
        <div
          className="min-w-0 flex-1 overflow-auto rounded-[12px] border border-border bg-card"
          style={{ boxShadow: "var(--v8-card-shadow)" }}
        >
          {nodes.length === 0 ? (
            <div className="flex h-[480px] items-center justify-center text-[12px] text-muted-foreground">
              {loaded ? "暂无探索链路——任务运行后这里会出现意图、事实与发现节点" : "加载中…"}
            </div>
          ) : (
            <div
              className="relative"
              style={{
                width: layout.width,
                height: layout.height,
                backgroundImage: "linear-gradient(to right, var(--border) 1px, transparent 1px)",
                backgroundSize: "213px 100%",
                backgroundPosition: "0 0",
              }}
            >
              {/* time axis */}
              <div className="pointer-events-none absolute inset-x-0 top-1 h-4">
                {ticks.map((tk) => (
                  <span
                    key={tk.label}
                    className="absolute font-mono text-[9.5px] text-muted-foreground"
                    style={{ left: `${tk.frac * 100}%`, transform: tk.frac === 1 ? "translateX(-100%)" : undefined }}
                  >
                    {tk.label}
                  </span>
                ))}
              </div>

              <svg className="pointer-events-none absolute left-0 top-0" width={layout.width} height={layout.height}>
                {linkPaths.map((l) => (
                  <path
                    key={l.key}
                    d={l.d}
                    fill="none"
                    style={{ stroke: l.hot ? "#B24456" : "var(--border)" }}
                    strokeWidth={l.hot ? 1.5 : 1.1}
                    opacity={l.hot ? 0.75 : 0.7}
                  />
                ))}
              </svg>

              {[...layout.placed.values()]
                .sort((a, b) => a.x - b.x)
                .map(({ node: n, x, y }) => {
                  const meta = metaOf(n.type);
                  const isSel = n.id === selectedId;
                  const isFinding = n.type === "finding";
                  return (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => setSelectedId(isSel ? null : n.id)}
                      className="absolute flex w-[224px] items-start gap-2 rounded-[6px] p-1 text-left transition-colors hover:bg-muted/50"
                      style={{ left: x, top: y }}
                      title={titleOf(n)}
                    >
                      <span
                        className="flex size-10 shrink-0 items-center justify-center rounded-full border text-[14px]"
                        style={{
                          color: meta.color,
                          borderColor: isSel ? meta.color : "color-mix(in srgb, var(--border) 80%, transparent)",
                          background: isSel
                            ? `color-mix(in srgb, ${meta.color} 16%, transparent)`
                            : "var(--card)",
                        }}
                      >
                        {isFinding ? "!" : meta.glyph}
                      </span>
                      <span className="min-w-0">
                        <span className="block text-[9.5px] uppercase tracking-[0.08em] text-muted-foreground">
                          {meta.label} #{n.id}
                        </span>
                        <span
                          className={cn(
                            "block truncate text-[11.5px] font-medium text-foreground",
                            isSel && "text-primary",
                          )}
                        >
                          {titleOf(n)}
                        </span>
                        <span className="block font-mono text-[9.5px] text-muted-foreground">{fmtClock(n.ts)}</span>
                      </span>
                    </button>
                  );
                })}
            </div>
          )}
        </div>

        {/* detail panel */}
        {selected && selMeta && (
          <aside
            className="flex w-[280px] shrink-0 flex-col rounded-[12px] border border-border bg-card p-4"
            style={{ boxShadow: "var(--v8-card-shadow)" }}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <span
                  className="flex size-8 shrink-0 items-center justify-center rounded-full border text-[12px]"
                  style={{ color: selMeta.color, borderColor: selMeta.color, background: `color-mix(in srgb, ${selMeta.color} 14%, transparent)` }}
                >
                  {selMeta.glyph}
                </span>
                <div className="min-w-0">
                  <div className="text-[9.5px] uppercase tracking-[0.08em] text-muted-foreground">
                    {selMeta.label} #{selected.id}
                  </div>
                  <div className="truncate text-[12.5px] font-semibold">{titleOf(selected)}</div>
                </div>
              </div>
              <Button variant="ghost" size="icon-xs" onClick={() => setSelectedId(null)} aria-label="关闭节点详情">
                <XIcon className="size-3.5" />
              </Button>
            </div>

            <div className="mt-3 space-y-2 overflow-y-auto text-[11.5px]">
              <div className="flex items-center justify-between text-muted-foreground">
                <span>状态</span>
                <span className="rounded-[4px] border border-border px-1.5 py-0.5 text-[10px]">{selected.state}</span>
              </div>
              <div className="flex items-center justify-between text-muted-foreground">
                <span>时间</span>
                <span className="font-mono text-[10.5px]">{fmtClock(selected.ts)}</span>
              </div>
              {selected.type === "finding" && (
                <>
                  <div className="flex items-center justify-between text-muted-foreground">
                    <span>严重度</span>
                    <span className="font-semibold text-foreground">{textOf(selPayload.severity) || "—"}</span>
                  </div>
                  <div className="flex items-center justify-between text-muted-foreground">
                    <span>类型</span>
                    <span className="font-semibold text-foreground">{textOf(selPayload.vulnclass) || "—"}</span>
                  </div>
                </>
              )}
              {sublineOf(selected) && (
                <p className="whitespace-pre-wrap text-muted-foreground">{sublineOf(selected)}</p>
              )}
              {selected.type === "finding" && textOf(selPayload.vulnclass) && (
                <Button asChild variant="outline" size="sm" className="w-full">
                  <Link
                    prefetch={false}
                    href={`/function/findings?q=${encodeURIComponent(textOf(selPayload.vulnclass))}`}
                  >
                    查看这类发现 →
                  </Link>
                </Button>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
