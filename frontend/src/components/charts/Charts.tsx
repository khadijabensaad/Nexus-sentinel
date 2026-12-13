import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ReferenceDot, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { clock, num, rate } from "@/utils/format";

const tip = {
  contentStyle: { background: "rgb(var(--surface) / 0.95)", border: "1px solid rgb(var(--line) / 0.2)", borderRadius: 12, fontSize: 12, color: "rgb(var(--ink))" },
  labelStyle: { color: "rgb(var(--muted))" },
  itemStyle: { color: "rgb(var(--ink))" },
};

export function Sparkline({ values, color = "primary", height = 44 }: { values: number[]; color?: string; height?: number }) {
  const data = values.map((v, i) => ({ i, v }));
  const id = `sp-${color}`;
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={`rgb(var(--${color}))`} stopOpacity={0.35} />
            <stop offset="100%" stopColor={`rgb(var(--${color}))`} stopOpacity={0} />
          </linearGradient>
        </defs>
        <Area type="monotone" dataKey="v" stroke={`rgb(var(--${color}))`} strokeWidth={1.8} fill={`url(#${id})`} isAnimationActive={false} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function TrafficChart({ series, height = 220, metric = "pps" }: { series: { ts: string; pps: number; bps: number; anomaly?: boolean }[]; height?: number; metric?: "pps" | "bps" }) {
  const data = series.map((s) => ({ ...s, t: clock(s.ts), normal: s.anomaly ? null : s[metric], anomalyV: s.anomaly ? s[metric] : null }));
  const anomalies = data.filter((d) => d.anomaly);
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 12, right: 8, bottom: 0, left: -12 }}>
        <defs>
          <linearGradient id="tr-n" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="rgb(var(--secondary))" stopOpacity={0.35} /><stop offset="100%" stopColor="rgb(var(--secondary))" stopOpacity={0} /></linearGradient>
        </defs>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="t" tickLine={false} axisLine={false} minTickGap={40} />
        <YAxis tickLine={false} axisLine={false} width={56} tickFormatter={(v) => (metric === "bps" ? rate(v) : num(v))} />
        <Tooltip {...tip} formatter={(v: any, n: any) => [metric === "bps" ? rate(v) : `${num(v)} pkt/s`, n === "anomalyV" ? "Anomalous window" : "Traffic"]} />
        <Area type="monotone" dataKey={metric} stroke="rgb(var(--secondary))" strokeWidth={1.8} fill="url(#tr-n)" isAnimationActive={false} name="Traffic" />
        {anomalies.map((a, i) => (
          <ReferenceDot key={i} x={a.t} y={a[metric]} r={4} fill="rgb(var(--accent))" stroke="rgb(var(--surface))" strokeWidth={2} />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}

const PALETTE = ["primary", "secondary", "accent", "success", "warning", "danger", "muted"];
export function Donut({ data, height = 180 }: { data: { name: string; value: number }[]; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" innerRadius="62%" outerRadius="88%" paddingAngle={2} stroke="none" isAnimationActive={false}>
          {data.map((_, i) => <Cell key={i} fill={`rgb(var(--${PALETTE[i % PALETTE.length]}))`} />)}
        </Pie>
        <Tooltip {...tip} />
      </PieChart>
    </ResponsiveContainer>
  );
}
export const donutColor = (i: number) => `rgb(var(--${PALETTE[i % PALETTE.length]}))`;

export function HBars({ data, height = 200, color = "primary" }: { data: { name: string; value: number }[]; height?: number; color?: string }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 0 }}>
        <XAxis type="number" hide />
        <YAxis type="category" dataKey="name" width={130} tickLine={false} axisLine={false} />
        <Tooltip {...tip} cursor={{ fill: "rgb(var(--primary) / 0.06)" }} />
        <Bar dataKey="value" fill={`rgb(var(--${color}))`} radius={[0, 6, 6, 0]} barSize={12} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function ScoreTimeline({ data, threshold = 0.5, height = 200 }: { data: { t: string; score: number }[]; threshold?: number; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 10, right: 8, bottom: 0, left: -18 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="t" tickLine={false} axisLine={false} minTickGap={36} />
        <YAxis domain={[0, 1]} tickLine={false} axisLine={false} />
        <Tooltip {...tip} />
        <Line type="monotone" dataKey="score" stroke="rgb(var(--accent))" strokeWidth={1.6} dot={(p: any) => (
          <circle key={p.index} cx={p.cx} cy={p.cy} r={p.payload.score >= threshold ? 3.5 : 1.5} fill={p.payload.score >= threshold ? "rgb(var(--danger))" : "rgb(var(--accent))"} />
        )} isAnimationActive={false} />
      </LineChart>
    </ResponsiveContainer>
  );
}
