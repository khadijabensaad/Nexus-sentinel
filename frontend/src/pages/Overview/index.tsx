import { motion } from "framer-motion";
import { ArrowUpRight, BrainCircuit, Bug, FileCheck2, FileText, Fingerprint, Network, Radar, ShieldAlert, ShieldCheck, Siren, TriangleAlert } from "lucide-react";
import { Suspense, lazy, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Sparkline, TrafficChart } from "@/components/charts/Charts";
import { Topology2D } from "@/components/3d/Topology2D";
import { Button, ErrorState, OriginBadge, Panel, PanelHeader, SeverityBadge, Skeleton, Tabs } from "@/components/ui/primitives";
import { Gauge } from "@/components/dashboard/Gauge";
import { IncidentResponse } from "@/components/dashboard/IncidentResponse";
import { ErrorBoundary } from "@/components/ui/ErrorBoundary";
import { systemHealth } from "@/utils/incidentPhases";
import { useApi } from "@/hooks/useApi";
import { hasWebGL } from "@/utils/webgl";
import { useLive } from "@/services/ws";
import { useUI } from "@/stores/ui";
import type { Alert, Topology } from "@/types";
import { cn, MODULE_LABEL, num, rate, timeAgo } from "@/utils/format";
import { layoutTopology } from "@/utils/topologyLayout";

const NetworkScene = lazy(() => import("@/components/3d/NetworkScene").then((m) => ({ default: m.NetworkScene })));

function Stat({ icon, label, value, sub, tone, children }: { icon: React.ReactNode; label: string; value: React.ReactNode; sub?: React.ReactNode; tone: string; children?: React.ReactNode }) {
  return (
    <Panel className="p-4 flex items-center gap-4 min-h-[104px]">
      <div className="h-12 w-12 rounded-2xl flex items-center justify-center shrink-0 text-white"
        style={{ background: `linear-gradient(135deg, rgb(var(--${tone})), rgb(var(--${tone}) / 0.55))`, boxShadow: `0 8px 22px -8px rgb(var(--${tone}) / 0.8), inset 0 1px 0 rgb(255 255 255 / 0.25)` }}>{icon}</div>
      <div className="min-w-0">
        <p className="text-xs text-muted">{label}</p>
        <p className="text-2xl font-semibold text-ink leading-tight tabular-nums">{value}</p>
        {sub && <p className="text-2xs text-muted mt-0.5">{sub}</p>}
      </div>
      <div className="flex-1 min-w-[70px] self-end">{children}</div>
    </Panel>
  );
}

function StatusStack({ byStatus }: { byStatus: Record<string, number> }) {
  const total = Object.values(byStatus).reduce((a, b) => a + b, 0) || 1;
  const order: [string, string][] = [["normal", "success"], ["suspicious", "warning"], ["critical", "danger"], ["unknown", "muted"], ["offline", "muted"]];
  return (
    <div className="flex flex-col gap-1.5 pb-1">
      <div className="flex h-2 rounded-full overflow-hidden bg-primary/10">
        {order.map(([s, c]) => byStatus[s] ? <div key={s} title={`${byStatus[s]} ${s}`} style={{ width: `${(100 * byStatus[s]) / total}%`, background: `rgb(var(--${c}))` }} /> : null)}
      </div>
      <p className="text-2xs text-muted text-right">{byStatus.critical ?? 0} critical · {byStatus.suspicious ?? 0} suspicious</p>
    </div>
  );
}

const MODULES = [
  { key: "discovery", label: "Network mapping", icon: Radar, to: "/assets" },
  { key: "audits", label: "SSL/TLS & headers", icon: ShieldCheck, to: "/audits" },
  { key: "traffic", label: "IDS monitor", icon: ShieldAlert, to: "/traffic" },
  { key: "ai", label: "AI threat detection", icon: BrainCircuit, to: "/ai" },
  { key: "fim", label: "File integrity", icon: FileCheck2, to: "/integrity" },
  { key: "honeypot", label: "Honeypot", icon: Bug, to: "/honeypot" },
];

export default function Overview() {
  const nav = useNavigate();
  const { data: o, error, loading, reload } = useApi<any>("/dashboard/overview", { live: ["alerts", "incidents"], poll: 30000 });
  const { data: topo } = useApi<Topology>("/topology", { live: ["topology"] });
  const { data: status } = useApi<any>("/system/status", { live: ["system"] });
  const mode = useUI((s) => s.mode);
  const live = useLive((s) => (mode ? s.lastSample[mode] : undefined));
  const webgl = hasWebGL();
  const [view, setView] = useState<"3d" | "2d">(webgl ? "3d" : "2d");
  const positions = useMemo(() => layoutTopology(topo?.nodes ?? [], topo?.links ?? []), [topo]);
  const visible = useMemo(() => new Set(topo?.nodes.map((n) => n.id) ?? []), [topo]);

  const series = useMemo(() => {
    const base = (o?.traffic.series ?? []) as any[];
    if (live && mode === o?.origin && (!base.length || base[base.length - 1].ts < live.ts)) return [...base, { ts: live.ts, pps: live.pps, bps: live.bps }].slice(-180);
    return base;
  }, [o, live, mode]);

  if (error) return <ErrorState error={error} onRetry={reload} />;
  const latest = (live && mode === o?.origin ? live : o?.traffic.latest) ?? null;
  const critical = o?.incidents.by_severity?.critical ?? 0;
  const highOpen = o?.incidents.by_severity?.high ?? 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2 px-1">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-ink">Overview</h1>
          <p className="text-sm text-muted">See your network. Understand threats. Stay protected.</p>
        </div>
        <div className="flex items-center gap-2"><OriginBadge origin={o?.origin} />{o && <span className="text-xs text-muted">Generated {timeAgo(o.generated_at)}</span>}</div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        {loading && !o ? Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-[104px] rounded-2xl" />) : o && (
          <>
            <Stat icon={<Network className="h-6 w-6" />} label="Assets" value={num(o.assets.total)} tone="primary"
              sub={o.assets.unauthorized ? <span className="text-warning">{o.assets.unauthorized} unauthorized</span> : "All authorized"}>
              <StatusStack byStatus={o.assets.by_status} />
            </Stat>
            <Stat icon={<TriangleAlert className="h-6 w-6" />} label="Active alerts" value={num(o.alerts.active)} tone="danger"
              sub={`${o.alerts.last_24h} in 24 h · ${o.alerts.previous_24h} the day before`}>
              <Sparkline values={o.alerts.hourly} color="danger" />
            </Stat>
            <Stat icon={<ShieldAlert className="h-6 w-6" />} label="Risk score" value={<>{o.risk.score}<span className="text-base text-muted"> / 100</span></>} tone="warning"
              sub={o.risk.score >= 75 ? "Critical" : o.risk.score >= 50 ? "High" : o.risk.score >= 25 ? "Moderate" : "Low"}>
              <div className="h-2 rounded-full bg-primary/10 overflow-hidden mb-2"><div className="h-full rounded-full bg-gradient-to-r from-warning to-danger" style={{ width: `${o.risk.score}%` }} /></div>
            </Stat>
            <Stat icon={<Radar className="h-6 w-6" />} label="Traffic" value={latest ? rate(latest.bps) : "—"} tone="secondary"
              sub={latest ? `${num(latest.pps)} packets/s${o.traffic.trend_pct != null ? ` · ${o.traffic.trend_pct > 0 ? "+" : ""}${o.traffic.trend_pct}% vs 30 min ago` : ""}` : "No traffic source connected"}>
              <Sparkline values={series.slice(-40).map((s: any) => s.bps)} color="secondary" />
            </Stat>
          </>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1fr_380px] gap-3">
        <Panel className="flex flex-col min-h-[400px] overflow-hidden">
          <PanelHeader title={<span className="flex items-center gap-2"><span className="h-2 w-2 rounded-full bg-accent shadow-[0_0_10px_rgb(var(--accent))]" />Network topology</span>}
            sub={topo ? `${topo.nodes.length} devices · ${topo.links.length} links` : undefined}
            actions={<>
              {webgl ? <Tabs value={view} onChange={setView} items={[{ value: "3d", label: "3D" }, { value: "2d", label: "2D" }]} />
                : <span className="text-2xs text-warning" title="WebGL unavailable: enable hardware acceleration in the browser for 3D">2D (no WebGL)</span>}
              <Link to="/network" aria-label="Open network universe"><Button size="iconSm" variant="ghost"><ArrowUpRight className="h-4 w-4" /></Button></Link>
            </>} />
          <div className="flex-1 relative min-h-[320px]">
            {topo && topo.nodes.length > 0 ? (view === "3d" && webgl ? (
              <ErrorBoundary fallback={() => <Topology2D topology={topo} positions={positions} visible={visible} selected={null} focusSet={null} highlightSuspicious showLabels={false} onSelect={(id) => id && nav(`/network?node=${id}`)} />}>
                <Suspense fallback={<div className="absolute inset-0 flex items-center justify-center text-sm text-muted">Loading 3D engine…</div>}>
                  <NetworkScene topology={topo} positions={positions} visible={visible} selected={null} focusSet={null} highlightSuspicious showLabels={false} zoom={0.84} quality="auto"
                    onSelect={(id) => id && nav(`/network?node=${id}`)} />
                </Suspense>
              </ErrorBoundary>
            ) : <Topology2D topology={topo} positions={positions} visible={visible} selected={null} focusSet={null} highlightSuspicious showLabels={false} onSelect={(id) => id && nav(`/network?node=${id}`)} />
            ) : <div className="absolute inset-0 flex items-center justify-center text-sm text-muted">{topo?.empty_reason ?? "Loading topology…"}</div>}
          </div>
        </Panel>

        <Panel className="flex flex-col">
          <PanelHeader title="Recent security events" actions={<Link to="/incidents" className="text-xs text-primary hover:underline">View all</Link>} />
          <ul className="px-3 pb-3 flex flex-col">
            {o?.recent_events.map((e: Alert) => (
              <li key={e.id}>
                <button onClick={() => nav(e.incident_id ? `/incidents/${e.incident_id}` : "/incidents")} className="w-full flex items-start gap-3 rounded-xl px-2 py-2.5 text-left hover:bg-primary/6">
                  <span className={cn("mt-0.5 h-8 w-8 rounded-full flex items-center justify-center shrink-0",
                    e.severity === "critical" || e.severity === "high" ? "bg-danger/15 text-danger" : e.severity === "medium" ? "bg-warning/15 text-warning" : "bg-secondary/15 text-secondary")}>
                    <Siren className="h-4 w-4" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm text-ink truncate">{e.title}</span>
                    <span className="block text-2xs text-muted truncate">{MODULE_LABEL[e.module] ?? e.module}{e.src_ip ? ` · from ${e.src_ip}` : e.indicator ? ` · ${e.indicator}` : ""}{e.count > 1 ? ` · ×${e.count}` : ""}</span>
                  </span>
                  <span className="text-2xs text-muted whitespace-nowrap">{timeAgo(e.last_seen)}</span>
                </button>
              </li>
            ))}
            {o && !o.recent_events.length && <li className="text-sm text-muted text-center py-10">No security events recorded yet.</li>}
          </ul>
        </Panel>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1fr_1fr_380px] gap-3">
        <Panel>
          <PanelHeader title="Traffic and anomaly detection" sub="Packets per second, last 60 minutes. Pink dots mark windows the AI model flagged."
            actions={<span className="flex items-center gap-3 text-2xs text-muted"><span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-secondary" />Traffic</span><span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-accent" />Anomaly</span></span>} />
          <div className="px-3 pb-3">{series.length ? <TrafficChart series={series} /> : <p className="text-sm text-muted text-center py-16">No traffic samples yet.</p>}</div>
        </Panel>
        <Panel>
          <PanelHeader title="Security modules" sub="State reported by the backend" />
          <div className="grid grid-cols-3 gap-2 px-4 pb-4">
            {MODULES.map(({ key, label, icon: Icon, to }) => {
              const st = status?.modules?.[key];
              const ok = st && ["ready", "running"].includes(st.state);
              return (
                <Link key={key} to={to} title={st?.detail} className="rounded-xl border hairline bg-raised/50 hover:bg-primary/8 p-3 flex flex-col items-center gap-2 text-center">
                  <Icon className="h-6 w-6 text-primary" strokeWidth={1.6} />
                  <span className="text-xs text-ink leading-tight">{label}</span>
                  <span className={cn("text-2xs flex items-center gap-1", ok ? "text-success" : "text-warning")}>
                    <span className={cn("h-1.5 w-1.5 rounded-full", ok ? "bg-success" : "bg-warning")} />{st?.state ?? "…"}
                  </span>
                </Link>
              );
            })}
          </div>
        </Panel>
        <div className="flex flex-col gap-3">
          <motion.div initial={{ opacity: 0, scale: 0.98 }} animate={{ opacity: 1, scale: 1 }}>
            <Panel className={cn("p-5 relative overflow-hidden", critical ? "border-danger/40" : "")}>
              <div className="absolute -right-10 -bottom-16 h-40 w-40 rounded-full blur-3xl" style={{ background: critical ? "rgb(var(--danger) / 0.35)" : "rgb(var(--accent) / 0.3)" }} />
              <svg viewBox="0 0 64 64" className="absolute right-4 top-4 h-16 w-16" aria-hidden>
                <defs><linearGradient id="ps" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor={critical ? "rgb(var(--danger))" : "rgb(var(--primary))"} /><stop offset="1" stopColor={critical ? "rgb(var(--warning))" : "rgb(var(--accent))"} /></linearGradient></defs>
                <path d="M32 4 56 13v18c0 15-10 25-24 29C18 56 8 46 8 31V13z" fill="url(#ps)" opacity={0.9} style={{ filter: `drop-shadow(0 0 10px ${critical ? "rgb(var(--danger))" : "rgb(var(--primary))"})` }} />
                {critical ? <path d="M32 20v16M32 42v2" stroke="white" strokeWidth="5" strokeLinecap="round" /> : <path d="m22 32 7 7 14-15" stroke="white" strokeWidth="5" fill="none" strokeLinecap="round" strokeLinejoin="round" />}
              </svg>
              <p className="text-xs text-muted">Network posture</p>
              <p className="text-xl font-semibold text-ink mt-1 pr-20">
                {critical ? `${critical} critical incident${critical > 1 ? "s need" : " needs"} action` : highOpen ? `${highOpen} high-severity incident${highOpen > 1 ? "s are" : " is"} open` : <>Your network is <span className="text-accent">protected</span></>}
              </p>
              <p className="text-xs text-muted mt-1">
                {o ? `${o.incidents.open} open incident(s) · availability ${o.availability.pct ?? "—"}% (${o.availability.online}/${o.availability.total} devices online)` : ""}
              </p>
              <Link to="/incidents" className="inline-block mt-3"><Button size="sm" variant={critical ? "danger" : "secondary"}>Open incident center</Button></Link>
            </Panel>
          </motion.div>
          <Panel className="p-4">
            <p className="text-xs text-muted mb-2">Quick actions</p>
            <div className="grid grid-cols-2 gap-2">
              <Link to="/assets"><Button size="sm" className="w-full"><Radar className="h-3.5 w-3.5" />Discover</Button></Link>
              <Link to="/audits"><Button size="sm" className="w-full"><ShieldCheck className="h-3.5 w-3.5" />Audit</Button></Link>
              <Link to="/ioc"><Button size="sm" className="w-full"><Fingerprint className="h-3.5 w-3.5" />Extract IoCs</Button></Link>
              <Link to="/reports"><Button size="sm" className="w-full"><FileText className="h-3.5 w-3.5" />Report</Button></Link>
            </div>
          </Panel>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1.4fr_1fr_1fr] gap-3">
        <Panel>
          <PanelHeader title="Incident response" sub="Phases of the most severe active incident, from real status changes" actions={<Link to="/incidents" className="text-xs text-primary hover:underline">Open</Link>} />
          <IncidentResponse />
        </Panel>
        <Panel className="pb-4">
          <PanelHeader title="Threat level" sub="Global risk score from the risk engine" />
          <div className="px-4"><Gauge value={o?.risk.score ?? null} label="Threat level" stops={["success", "warning", "danger"]} ticks={["Low", "High", "Critical"]}
            sub={o?.risk.factors?.[0]?.factor} /></div>
        </Panel>
        <Panel className="pb-4">
          <PanelHeader title="System health" sub="60 % device availability, 40 % module readiness" />
          <div className="px-4"><Gauge value={systemHealth(o?.availability.pct, status?.modules)} label="System health" invert stops={["danger", "warning", "success"]}
            ticks={["Critical", "Degraded", "Healthy"]} sub={o ? `${o.availability.online}/${o.availability.total} devices online` : undefined} /></div>
        </Panel>
      </div>

      {o && o.threat_distribution.length > 0 && (
        <Panel>
          <PanelHeader title="Threat distribution" sub="Alert types in the last 24 hours" />
          <div className="px-5 pb-4 flex flex-wrap gap-2">
            {o.threat_distribution.map((t: any) => (
              <span key={t.type} className="inline-flex items-center gap-2 rounded-xl border hairline bg-raised/50 px-3 py-1.5 text-xs">
                <span className="text-ink">{t.type.replace(/_/g, " ")}</span><span className="data text-primary">{t.count}</span>
              </span>
            ))}
            {Object.entries(o.alerts.by_severity).map(([s, n]) => <span key={s} className="inline-flex items-center gap-1.5"><SeverityBadge severity={s} /><span className="data text-xs text-muted">{n as number}</span></span>)}
          </div>
        </Panel>
      )}
    </div>
  );
}
