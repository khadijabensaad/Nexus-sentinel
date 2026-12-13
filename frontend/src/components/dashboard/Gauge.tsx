import { useId } from "react";

/**
 * Semicircular gauge (inspired by SOC wall displays). `stops` colour the arc from low to high.
 * `invert` means high values are good (health) — only affects the status word.
 */
export function Gauge({ value, label, sub, stops, ticks, invert }: {
  value: number | null; label: string; sub?: string; stops: string[]; ticks: [string, string, string]; invert?: boolean;
}) {
  const id = useId().replace(/:/g, "");
  const v = Math.max(0, Math.min(100, value ?? 0));
  const R = 74, cx = 130, cy = 98;
  const pt = (pct: number, r: number) => {
    const a = Math.PI * (1 - pct / 100);
    return [cx + r * Math.cos(a), cy - r * Math.sin(a)] as const;
  };
  const arc = (from: number, to: number) => {
    const [x0, y0] = pt(from, R), [x1, y1] = pt(to, R);
    return `M ${x0} ${y0} A ${R} ${R} 0 0 1 ${x1} ${y1}`;
  };
  const [nx, ny] = pt(v, R - 18);
  const word = value == null ? "No data" : invert
    ? v >= 80 ? "Healthy" : v >= 50 ? "Degraded" : "Critical"
    : v >= 75 ? "Critical" : v >= 50 ? "High" : v >= 25 ? "Moderate" : "Low";
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 260 146" className="w-full max-w-[260px]" role="img" aria-label={`${label}: ${value ?? "no data"}`}>
        <defs>
          <linearGradient id={`g${id}`} x1="0" x2="1">
            {stops.map((s, i) => <stop key={i} offset={i / (stops.length - 1)} stopColor={`rgb(var(--${s}))`} />)}
          </linearGradient>
          <filter id={`f${id}`} x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="5" /></filter>
        </defs>
        <path d={arc(0, 100)} stroke="rgb(var(--line) / 0.14)" strokeWidth={14} fill="none" strokeLinecap="round" />
        {value != null && <>
          <path d={arc(0, Math.max(0.5, v))} stroke={`url(#g${id})`} strokeWidth={14} fill="none" strokeLinecap="round" filter={`url(#f${id})`} opacity={0.6} />
          <path d={arc(0, Math.max(0.5, v))} stroke={`url(#g${id})`} strokeWidth={14} fill="none" strokeLinecap="round" />
          <line x1={cx} y1={cy} x2={nx} y2={ny} stroke="rgb(var(--ink))" strokeWidth={3} strokeLinecap="round" />
          <circle cx={cx} cy={cy} r={6} fill="rgb(var(--surface))" stroke="rgb(var(--ink))" strokeWidth={3} />
        </>}
        {/* end labels sit under the arc ends, centre label above the arc: nothing can be clipped */}
        <text x={cx - R} y={cy + 22} fontSize={10} textAnchor="middle" fill="rgb(var(--muted))">{ticks[0]}</text>
        <text x={cx} y={cy - R - 14} fontSize={10} textAnchor="middle" fill="rgb(var(--muted))">{ticks[1]}</text>
        <text x={cx + R} y={cy + 22} fontSize={10} textAnchor="middle" fill="rgb(var(--muted))">{ticks[2]}</text>
        <text x={cx} y={cy + 38} textAnchor="middle" fontSize={28} fontWeight={600} fill="rgb(var(--ink))">{value == null ? "—" : `${Math.round(v)}%`}</text>
      </svg>
      <p className="text-sm font-medium text-ink -mt-1">{word}</p>
      {sub && <p className="text-2xs text-muted text-center max-w-[30ch]">{sub}</p>}
    </div>
  );
}
