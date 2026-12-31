/**
 * Shared local date/time formatter used by list surfaces (tasks, findings,
 * reports, logs) so timestamps read the same everywhere: YYYY-MM-DD HH:mm[:ss].
 */
const pad = (n: number) => String(n).padStart(2, "0");

export function formatDateTime(
  value: string | number | Date | null | undefined,
  withSeconds = false,
): string {
  if (value === null || value === undefined || value === "") return "—";
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return typeof value === "string" ? value : "—";
  const base = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return withSeconds ? `${base}:${pad(d.getSeconds())}` : base;
}
