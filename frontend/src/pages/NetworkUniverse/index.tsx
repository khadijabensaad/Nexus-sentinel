import { Crosshair, Expand, Gauge, Link2, MessageSquareText, RefreshCw, Shrink, Tag as TagIcon, TriangleAlert } from "lucide-react";
import { Suspense, lazy, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { DEVICE_ICON, Topology2D } from "@/components/3d/Topology2D";
import { Button, EmptyState, ErrorState, OriginBadge, PageHeader, Panel, SeverityBadge, Skeleton, StatusBadge, Tabs } from "@/components/ui/primitives";
import { ErrorBoundary } from "@/components/ui/ErrorBoundary";
import { useApi } from "@/hooks/useApi";
import { hasWebGL, WEBGL_HELP } from "@/utils/webgl";
import { useUI } from "@/stores/ui";
import type { Topology } from "@/types";
import { clock, cn, timeAgo } from "@/utils/format";
import { layoutTopology, neighbors } from "@/utils/topologyLayout";

const NetworkScene = lazy(() => import("@/components/3d/NetworkScene").then((m) => ({ default: m.NetworkScene })));

const TYPES = ["router", "switch", "firewall", "server", "computer", "vm", "iot", "cloud", "unknown"];
const STATUSES = ["normal", "suspicious", "critical", "unknown", "offline"];
const TYPE_LABEL: Record<string, string> = { router: "Routers", switch: "Switches", firewall: "Firewalls", server: "Servers", computer: "Computers",
  vm: "Virtual machines", iot: "IoT", cloud: "Cloud", unknown: "Unknown" };

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button onClick={onClick} aria-pressed={on}
      className={cn("h-7 px-2.5 rounded-lg text-xs border transition-colors inline-flex items-center gap-1.5",
        on ? "bg-primary/15 border-primary/40 text-ink" : "border-transparent text-muted hover:text-ink hover:bg-primary/8")}>
      {children}
    </button>
  );
}

function NodePanel({ id, onClose, showConnections, setShowConnections }: { id: number; onClose: () => void; showConnections: boolean; setShowConnections: (v: boolean) => void }) {
  const { data, error, loading } = useApi<any>(`/topology/node/${id}`, { live: ["alerts"] });
  const setAssistant = useUI((s) => s.setAssistant);
  return (
    <Panel className="absolute right-3 top-3 bottom-3 w-[340px] max-w-[calc(100%-1.5rem)] flex flex-col z-10">
      <div className="flex items-center justify-between px-4 py-3 border-b hairline">
        <span className="text-sm font-medium text-ink">Device details</span>
        <button onClick={onClose} className="text-xs text-muted hover:text-ink">Close</button>
      </div>
      <div className="flex-1 overflow-auto scroll-thin p-4 flex flex-col gap-4 text-sm">
        {loading && <><Skeleton className="h-6 w-2/3" /><Skeleton className="h-24" /><Skeleton className="h-32" /></>}
        <ErrorState error={error} compact />
        {data && (
          <>
            <div>
              <p className="text-lg font-medium text-ink leading-tight">{data.label || data.hostname || "Unidentified device"}</p>
              <div className="mt-1.5 flex items-center gap-2"><StatusBadge status={data.status} />{!data.is_authorized && <span className="text-2xs text-warning">Not in authorized inventory</span>}</div>
            </div>
            <dl className="grid grid-cols-[92px_1fr] gap-y-1.5 text-xs">
              <dt className="text-muted">IP address</dt><dd className="data text-ink">{data.ip}</dd>
              <dt className="text-muted">MAC address</dt><dd className="data text-ink">{data.mac ?? "Not available"}</dd>
              <dt className="text-muted">Hostname</dt><dd className="text-ink break-all">{data.hostname ?? "—"}</dd>
              <dt className="text-muted">Type</dt><dd className="text-ink capitalize">{data.device_type}</dd>
              <dt className="text-muted">Vendor / OS</dt><dd className="text-ink">{[data.vendor, data.os_guess].filter(Boolean).join(" · ") || "—"}</dd>
              <dt className="text-muted">Last seen</dt><dd className="text-ink">{timeAgo(data.last_seen)}</dd>
            </dl>
            <div>
              <p className="text-xs text-muted mb-1.5">Risk {data.risk.score}/100</p>
              <div className="h-1.5 rounded-full bg-primary/10 overflow-hidden">
                <div className="h-full rounded-full" style={{ width: `${data.risk.score}%`, background: data.risk.score >= 60 ? "rgb(var(--danger))" : data.risk.score >= 25 ? "rgb(var(--warning))" : "rgb(var(--success))" }} />
              </div>
              <ul className="mt-2 flex flex-col gap-1">
                {data.risk.factors.map((f: any) => <li key={f.factor} className="text-xs text-ink/85 flex justify-between gap-2"><span>{f.factor}</span><span className="data text-muted">+{f.points}</span></li>)}
                {!data.risk.factors.length && <li className="text-xs text-muted">No risk factors in the last 24 h.</li>}
              </ul>
            </div>
            <div>
              <p className="text-xs text-muted mb-1.5">Services and ports</p>
              {data.services.length ? (
                <div className="flex flex-col gap-1">
                  {data.services.map((s: any) => (
                    <div key={`${s.port}${s.protocol}`} className="flex items-center gap-2 text-xs">
                      <span className="data text-secondary w-16">{s.port}/{s.protocol}</span>
                      <span className="text-ink">{s.name}</span>
                      <span className="text-muted truncate">{[s.product, s.version].filter(Boolean).join(" ")}</span>
                    </div>
                  ))}
                </div>
              ) : <p className="text-xs text-muted">No open ports recorded. Run a port scan to populate.</p>}
            </div>
            <div>
              <p className="text-xs text-muted mb-1.5">Recent alerts</p>
              {data.recent_alerts.length ? data.recent_alerts.map((a: any) => (
                <div key={a.id} className="flex items-start gap-2 py-1"><SeverityBadge severity={a.severity} /><span className="text-xs text-ink flex-1">{a.title}</span></div>
              )) : <p className="text-xs text-muted">None.</p>}
            </div>
            <div className="flex flex-col gap-2 pt-1">
              <Button size="sm" variant={showConnections ? "primary" : "secondary"} onClick={() => setShowConnections(!showConnections)}>
                <Link2 className="h-3.5 w-3.5" /> {showConnections ? "Showing connections" : "Show connections"}
              </Button>
              <div className="grid grid-cols-2 gap-2">
                <Link to={`/assets?focus=${data.id}`}><Button size="sm" className="w-full">Asset record</Button></Link>
                <Button size="sm" onClick={() => setAssistant(true)}><MessageSquareText className="h-3.5 w-3.5" />Ask why</Button>
              </div>
            </div>
          </>
        )}
      </div>
    </Panel>
  );
}

export default function NetworkUniverse() {
  const [params, setParams] = useSearchParams();
  const { data, error, loading, reload } = useApi<Topology>("/topology", { live: ["topology"] });
  const webgl = hasWebGL();
  const [view, setView] = useState<"3d" | "risk" | "2d">(webgl ? "3d" : "2d");
  const [quality, setQuality] = useState<"auto" | "high" | "low">(() => {
    try { return (localStorage.getItem("nexus-3d-quality") as "auto" | "high" | "low") ?? "auto"; } catch { return "auto"; }
  });
  const [effectiveQ, setEffectiveQ] = useState<"high" | "low">("high");
  const [recenter, setRecenter] = useState(0);
  const chooseQuality = (q: "auto" | "high" | "low") => { setQuality(q); try { localStorage.setItem("nexus-3d-quality", q); } catch { /* ignore */ } };
  const [types, setTypes] = useState<Set<string>>(new Set(TYPES));
  const [statuses, setStatuses] = useState<Set<string>>(new Set(STATUSES));
  const [highlight, setHighlight] = useState(true);
  const [labels, setLabels] = useState(false);
  const [showConn, setShowConn] = useState(false);
  const [full, setFull] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const selected = params.get("node") ? Number(params.get("node")) : null;
  const select = (id: number | null) => { setShowConn(false); setParams(id ? { node: String(id) } : {}, { replace: true }); };

  const positions = useMemo(() => layoutTopology(data?.nodes ?? [], data?.links ?? []), [data]);
  const visible = useMemo(() => new Set((data?.nodes ?? []).filter((n) => types.has(n.device_type) && statuses.has(n.status)).map((n) => n.id)), [data, types, statuses]);
  const focusSet = useMemo(() => {
    if (!selected || !showConn || !data) return null;
    return new Set([selected, ...neighbors(selected, data.links)]);
  }, [selected, showConn, data]);
  const counts = useMemo(() => {
    const t: Record<string, number> = {}, s: Record<string, number> = {};
    data?.nodes.forEach((n) => { t[n.device_type] = (t[n.device_type] ?? 0) + 1; s[n.status] = (s[n.status] ?? 0) + 1; });
    return { t, s };
  }, [data]);
  useEffect(() => {
    if (!full) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setFull(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [full]);
  const toggle = (set: Set<string>, v: string, fn: (s: Set<string>) => void) => { const n = new Set(set); n.has(v) ? n.delete(v) : n.add(v); fn(n); };
  const refresh = async () => { setRefreshing(true); await reload(); setRefreshing(false); };
  const suspicious = data?.nodes.filter((n) => n.status === "critical" || n.status === "suspicious") ?? [];

  return (
    <div>
      <PageHeader title="Network universe" sub="Interactive map of every discovered device, built from the asset inventory and topology links. Drag to rotate, scroll to zoom, click a device for details."
        actions={<>
          <OriginBadge origin={data?.origin} />
          {data && <span className="text-xs text-muted">Updated {clock(data.generated_at)}</span>}
          <Button size="sm" onClick={refresh} loading={refreshing}><RefreshCw className="h-3.5 w-3.5" />Refresh from backend</Button>
        </>} />

      <Panel className="p-3 mb-3 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Tabs value={view} onChange={(v) => { if (v !== "2d" && !webgl) return; setView(v); }}
          items={[{ value: "3d", label: webgl ? "3D topology" : "3D (unavailable)" }, { value: "risk", label: "Risk towers" }, { value: "2d", label: "2D" }]} />
        {!webgl && <span className="text-2xs text-warning max-w-[420px]" title={WEBGL_HELP}>WebGL is unavailable in this browser: showing 2D. Hover for how to enable 3D.</span>}
        <div className="flex flex-wrap items-center gap-1">
          {TYPES.filter((t) => counts.t[t]).map((t) => {
            const Icon = DEVICE_ICON[t];
            return <Chip key={t} on={types.has(t)} onClick={() => toggle(types, t, setTypes)}><Icon className="h-3.5 w-3.5" />{TYPE_LABEL[t]} <span className="text-muted">{counts.t[t]}</span></Chip>;
          })}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          {STATUSES.filter((s) => counts.s[s]).map((s) => (
            <Chip key={s} on={statuses.has(s)} onClick={() => toggle(statuses, s, setStatuses)}>
              <span className="h-2 w-2 rounded-full" style={{ background: `rgb(var(--${s === "critical" ? "danger" : s === "suspicious" ? "warning" : s === "normal" ? "success" : "muted"}))` }} />
              <span className="capitalize">{s}</span> <span className="text-muted">{counts.s[s]}</span>
            </Chip>
          ))}
        </div>
        <div className="flex items-center gap-1 ml-auto">
          <Chip on={highlight} onClick={() => setHighlight(!highlight)}><TriangleAlert className="h-3.5 w-3.5" />Highlight suspicious</Chip>
          <Chip on={labels} onClick={() => setLabels(!labels)}><TagIcon className="h-3.5 w-3.5" />Labels</Chip>
        </div>
      </Panel>

      <div className={cn("relative panel overflow-hidden", full ? "fixed inset-3 z-50" : "h-[calc(100vh-260px)] min-h-[520px]")}>
        {loading && !data && <div className="absolute inset-0 flex items-center justify-center"><div className="text-sm text-muted animate-pulse">Loading topology from backend…</div></div>}
        <ErrorState error={error} onRetry={reload} />
        {data && !data.nodes.length && (
          <EmptyState title="No devices to display" body={data.empty_reason ?? "Nothing discovered yet."}
            action={<Link to="/assets"><Button variant="primary" size="sm">Go to asset discovery</Button></Link>} />
        )}
        {data && data.nodes.length > 0 && (
          view !== "2d" && webgl ? (
            <ErrorBoundary fallback={(err) => (
              <div className="absolute inset-0 flex items-center justify-center p-6">
                <div className="glass rounded-xl p-4 max-w-md text-sm"><p className="text-ink font-medium">The 3D view could not start</p>
                  <p className="text-xs text-muted mt-1">{err.message}. {WEBGL_HELP}</p>
                  <Button size="sm" className="mt-3" onClick={() => setView("2d")}>Switch to 2D</Button></div>
              </div>
            )}>
              <Suspense fallback={<div className="absolute inset-0 flex items-center justify-center text-sm text-muted">Loading 3D engine…</div>}>
                <NetworkScene topology={data} positions={positions} visible={visible} selected={selected} focusSet={focusSet}
                  highlightSuspicious={highlight} showLabels={labels} onSelect={select} mode={view === "risk" ? "risk" : "topology"}
                  quality={quality} onQualityChange={setEffectiveQ} recenter={recenter} followSelection />
              </Suspense>
            </ErrorBoundary>
          ) : (
            <Topology2D topology={data} positions={positions} visible={visible} selected={selected} focusSet={focusSet}
              highlightSuspicious={highlight} showLabels={labels || true} onSelect={select} />
          )
        )}
        <div className="absolute left-3 top-3 z-10 flex items-center gap-1.5">
          <button onClick={() => setFull(!full)} className="h-8 w-8 rounded-lg glass flex items-center justify-center text-muted hover:text-ink" aria-label={full ? "Exit full screen" : "Full screen"}>
            {full ? <Shrink className="h-4 w-4" /> : <Expand className="h-4 w-4" />}
          </button>
          {view !== "2d" && webgl && (
            <>
              <button onClick={() => { select(null); setRecenter((r) => r + 1); }} className="h-8 px-2.5 rounded-lg glass flex items-center gap-1.5 text-xs text-muted hover:text-ink" aria-label="Recenter view">
                <Crosshair className="h-3.5 w-3.5" />Recenter
              </button>
              <label className="h-8 pl-2.5 pr-1 rounded-lg glass flex items-center gap-1.5 text-xs text-muted" title="Rendering quality. Auto lowers effects when the frame rate drops.">
                <Gauge className="h-3.5 w-3.5" />
                <select aria-label="Rendering quality" value={quality} onChange={(e) => chooseQuality(e.target.value as "auto" | "high" | "low")}
                  className="bg-transparent text-ink text-xs focus:outline-none cursor-pointer">
                  <option value="auto">Auto ({effectiveQ})</option><option value="high">High (glow)</option><option value="low">Low (fast)</option>
                </select>
              </label>
            </>
          )}
        </div>
        {data && suspicious.length > 0 && highlight && !selected && (
          <div className="absolute left-3 bottom-3 z-10 glass rounded-xl p-3 max-w-[300px]">
            <p className="text-xs text-muted mb-1.5">Devices needing attention</p>
            {suspicious.slice(0, 5).map((n) => (
              <button key={n.id} onClick={() => select(n.id)} className="w-full flex items-center gap-2 text-xs py-1 hover:text-primary text-left">
                <span className="h-2 w-2 rounded-full shrink-0" style={{ background: n.status === "critical" ? "rgb(var(--danger))" : "rgb(var(--warning))" }} />
                <span className="data text-ink">{n.ip}</span><span className="text-muted truncate">{n.label || n.hostname || "unidentified"}</span>
              </button>
            ))}
          </div>
        )}
        {view === "risk" && (
          <div className="absolute left-1/2 -translate-x-1/2 top-3 z-[5] glass rounded-xl px-3 py-1.5 text-2xs text-muted">Tower height = asset risk score (0–100). Colour = status.</div>
        )}
        <div className="absolute right-3 bottom-3 z-[5] glass rounded-xl px-3 py-2 flex items-center gap-3 text-2xs text-muted">
          {[["success", "Normal"], ["warning", "Suspicious"], ["danger", "Critical"], ["muted", "Unknown/offline"]].map(([c, l]) => (
            <span key={l} className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: `rgb(var(--${c}))` }} />{l}</span>
          ))}
        </div>
        {selected != null && data?.nodes.some((n) => n.id === selected) && (
          <NodePanel id={selected} onClose={() => select(null)} showConnections={showConn} setShowConnections={setShowConn} />
        )}
      </div>
    </div>
  );
}
