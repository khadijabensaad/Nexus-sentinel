import { Activity, Cable, Play, Square, Zap } from "lucide-react";
import { useMemo, useState } from "react";
import { Donut, donutColor, TrafficChart } from "@/components/charts/Charts";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, ErrorState, OriginBadge, PageHeader, Panel, PanelHeader, Tabs } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useLive } from "@/services/ws";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { cn, dateTime, num, rate, timeAgo } from "@/utils/format";

function Metric({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <Panel className="p-4">
      <p className="text-xs text-muted">{label}</p>
      <p className="text-2xl font-semibold text-ink tabular-nums mt-0.5">{value}</p>
      {sub && <p className="text-2xs text-muted mt-0.5">{sub}</p>}
    </Panel>
  );
}

function CaptureCard() {
  const { mode, toast } = useUI();
  const isAdmin = useAuth((s) => s.can("configure"));
  const { data, reload } = useApi<any>("/traffic/capture");
  const { data: status } = useApi<any>("/system/status", { live: ["system"] });
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (path: string) => {
    setBusy(true);
    try { await api(`/traffic/capture/${path}${iface ? `?interface=${encodeURIComponent(iface)}` : ""}`, { method: "POST" }); toast("success", path === "start" ? "Capture started." : "Capture stopped."); reload(); }
    catch (e: any) { toast("error", e.message); } finally { setBusy(false); }
  };
  const trigger = async (name: string) => {
    try { const r = await api<any>(`/system/demo/scenario/${name}`, { method: "POST" }); toast("info", r.note); } catch (e: any) { toast("error", e.message); }
  };
  if (mode === "demo") {
    return (
      <Panel>
        <PanelHeader title="Traffic source: demo simulator" sub="Synthetic packets for the demo network go through the same DNS, ARP, SYN-flood and AI detectors as Live Mode." />
        <div className="px-5 pb-5">
          <p className="text-xs text-muted mb-2">Inject a scenario to watch detection happen in real time.</p>
          <div className="flex flex-wrap gap-2">
            {(status?.simulator?.scenarios ?? []).map((s: string) => (
              <Button key={s} size="sm" onClick={() => trigger(s)}><Zap className="h-3.5 w-3.5 text-accent" />{s.replace("_", " ")}</Button>
            ))}
          </div>
          {status?.simulator?.last_scenario && <p className="text-2xs text-muted mt-2">Last scenario: {status.simulator.last_scenario.name}</p>}
        </div>
      </Panel>
    );
  }
  return (
    <Panel>
      <PanelHeader title="Traffic source" sub="Live traffic comes from the native sensor agent (recommended) or from capture inside the backend process." />
      <div className="px-5 pb-5 flex flex-col gap-3 text-xs">
        <div className="flex items-center gap-2"><Cable className="h-4 w-4 text-primary" />Backend capture: <span className={data?.active ? "text-success" : "text-muted"}>{data?.active ? "active" : "inactive"}</span>
          · privileges: <span className={data?.capabilities?.privileged ? "text-success" : "text-warning"}>{data?.capabilities?.privileged ? "available" : "missing"}</span></div>
        {data?.interfaces?.length > 0 && (
          <select value={iface} onChange={(e) => setIface(e.target.value)} className="h-8 rounded-lg bg-raised border hairline px-2 text-xs max-w-xs" aria-label="Interface">
            <option value="">Default interface</option>{data.interfaces.map((i: string) => <option key={i}>{i}</option>)}
          </select>
        )}
        <div className="flex gap-2">
          <Button size="sm" variant="primary" disabled={!isAdmin || data?.active} loading={busy} onClick={() => act("start")}><Play className="h-3.5 w-3.5" />Start capture</Button>
          <Button size="sm" disabled={!isAdmin || !data?.active} onClick={() => act("stop")}><Square className="h-3.5 w-3.5" />Stop</Button>
        </div>
        <details className="text-muted"><summary className="cursor-pointer text-ink">Operating-system requirements</summary>
          <ul className="mt-2 flex flex-col gap-1">{Object.entries(data?.requirements ?? {}).map(([k, v]) => <li key={k}><span className="text-ink capitalize">{k}:</span> {v as string}</li>)}</ul>
        </details>
      </div>
    </Panel>
  );
}

export default function LiveTraffic() {
  const { data: stats, error, reload } = useApi<any>("/traffic/stats", { live: ["alerts"], poll: 10000 });
  const { data: samples } = useApi<any[]>("/traffic/samples?minutes=60", { poll: 30000 });
  const [dnsTab, setDnsTab] = useState<"all" | "suspicious">("suspicious");
  const dns = useApi<any[]>(`/traffic/dns?limit=150${dnsTab === "suspicious" ? "&suspicious=true" : ""}`, { live: ["alerts"], poll: 15000 });
  const arp = useApi<any>("/traffic/arp", { live: ["alerts"] });
  const syslog = useApi<any[]>("/traffic/syslog?limit=60", { live: ["traffic"] });
  const events = useApi<any[]>("/alerts?limit=40&module=traffic", { live: ["alerts"] });
  const mode = useUI((s) => s.mode);
  const live = useLive((s) => (mode ? s.lastSample[mode] : undefined));
  const [metric, setMetric] = useState<"pps" | "bps">("pps");
  const series = useMemo(() => {
    const base = (samples ?? []).map((s) => ({ ts: s.ts, pps: s.pps, bps: s.bps, anomaly: (s.anomaly_score ?? 0) > 0.5 }));
    if (live && mode === stats?.origin && (!base.length || base[base.length - 1].ts < live.ts)) base.push({ ts: live.ts, pps: live.pps, bps: live.bps, anomaly: false });
    return base.slice(-240);
  }, [samples, live, mode, stats]);
  const latest = live && mode === stats?.origin ? live : stats?.latest;
  const proto = Object.entries(stats?.protocols_1h ?? {}).map(([name, value]) => ({ name, value: value as number })).sort((a, b) => b.value - a.value);
  const protoTotal = proto.reduce((s, p) => s + p.value, 0) || 1;

  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Live traffic intelligence" sub="Passive DNS, ARP table, SYN-flood detection, syslog collection and traffic statistics. Detection is passive: nothing is sent to the network."
        actions={<><OriginBadge origin={stats?.origin} />{stats && <span className="text-xs text-muted">Source: {stats.source}</span>}</>} />
      <ErrorState error={error} onRetry={reload} />
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
        <Metric label="Packets per second" value={latest ? num(latest.pps) : "—"} sub={latest ? `updated ${timeAgo(latest.ts)}` : "no source connected"} />
        <Metric label="Throughput" value={latest ? rate(latest.bps) : "—"} sub="5-second window" />
        <Metric label="DNS queries (1 h)" value={num(stats?.dns.queries_1h)} sub={`${num(stats?.dns.suspicious_1h)} suspicious`} />
        <Metric label="Packets processed" value={num(stats?.packets_processed)} sub={`ARP table: ${stats?.arp_table_size ?? 0} entries`} />
      </div>
      <div className="grid xl:grid-cols-[1fr_340px] gap-3">
        <Panel>
          <PanelHeader title="Real-time traffic" sub="Streamed over WebSocket every 5 s" actions={<Tabs value={metric} onChange={setMetric} items={[{ value: "pps", label: "Packets/s" }, { value: "bps", label: "Bytes/s" }]} />} />
          <div className="px-3 pb-3">{series.length ? <TrafficChart series={series} metric={metric} height={260} /> : <EmptyState icon={<Activity className="h-8 w-8" />} title="No traffic yet" body="Connect the sensor agent or start capture." />}</div>
        </Panel>
        <Panel>
          <PanelHeader title="Protocol distribution" sub="Last hour" />
          <div className="px-4 pb-4">
            {proto.length ? <>
              <Donut data={proto} height={170} />
              <ul className="mt-2 flex flex-col gap-1">{proto.map((p, i) => (
                <li key={p.name} className="flex items-center gap-2 text-xs"><span className="h-2 w-2 rounded-full" style={{ background: donutColor(i) }} /><span className="text-ink">{p.name}</span><span className="ml-auto data text-muted">{((100 * p.value) / protoTotal).toFixed(1)}%</span></li>))}</ul>
            </> : <p className="text-xs text-muted py-10 text-center">No data.</p>}
          </div>
        </Panel>
      </div>
      <div className="grid xl:grid-cols-2 gap-3">
        <CaptureCard />
        <Panel>
          <PanelHeader title="Suspicious traffic events" sub="SYN floods and port scans detected by the defensive SYN monitor" />
          <ul className="px-4 pb-4 flex flex-col gap-1.5 max-h-[260px] overflow-auto scroll-thin">
            {events.data?.map((e) => (
              <li key={e.id} className="rounded-lg border hairline px-3 py-2 text-xs">
                <div className="flex items-center gap-2"><span className={cn("h-2 w-2 rounded-full", e.severity === "critical" || e.severity === "high" ? "bg-danger" : "bg-warning")} /><span className="text-ink">{e.title}</span><span className="ml-auto text-muted">{timeAgo(e.last_seen)}</span></div>
                <p className="text-muted mt-1">{e.description}</p>
              </li>
            ))}
            {events.data && !events.data.length && <li className="text-xs text-muted text-center py-8">No SYN-flood or scan events.</li>}
          </ul>
        </Panel>
      </div>
      <div className="grid xl:grid-cols-[1.3fr_1fr] gap-3">
        <Panel>
          <PanelHeader title="Passive DNS" actions={<Tabs value={dnsTab} onChange={setDnsTab} items={[{ value: "suspicious", label: "Suspicious" }, { value: "all", label: "All queries" }]} />} />
          <div className="max-h-[360px] overflow-auto scroll-thin">
            <DataTable dense rows={dns.data ?? []} rowKey={(d) => d.id}
              empty={<EmptyState title="No DNS queries recorded" />}
              columns={[
                { key: "ts", header: "Time", render: (d) => <span className="text-xs text-muted whitespace-nowrap">{dateTime(d.ts)}</span> },
                { key: "client", header: "Client", render: (d) => <span className="data">{d.client_ip}</span> },
                { key: "q", header: "Query", render: (d) => <span className={cn("data break-all", d.suspicious ? "text-danger" : "text-ink")}>{d.query}</span> },
                { key: "t", header: "Type", render: (d) => <span className="text-xs text-muted">{d.qtype}</span> },
                { key: "r", header: "Reason", render: (d) => <span className="text-2xs text-muted">{d.reason ?? ""}</span> },
              ]} />
          </div>
          {stats?.dns.top?.length > 0 && (
            <div className="px-5 py-3 border-t hairline flex flex-wrap gap-2 text-2xs">{stats.dns.top.map((t: any) => <span key={t.query} className="rounded-md bg-primary/8 px-2 py-0.5"><span className="data">{t.query}</span> <span className="text-muted">{t.count}</span></span>)}</div>
          )}
        </Panel>
        <Panel>
          <PanelHeader title="ARP monitoring" sub="IP ↔ MAC bindings and spoofing detections" />
          <div className="px-4 pb-3 flex flex-col gap-1.5 max-h-[160px] overflow-auto scroll-thin">
            {arp.data?.events.map((e: any) => (
              <div key={e.id} className={cn("rounded-lg border px-3 py-2 text-xs", e.suspicious ? "border-danger/40 bg-danger/5" : "hairline")}>
                <span className="data">{e.ip}</span> → <span className="data">{e.mac}</span>{e.previous_mac && <span className="text-muted"> (was {e.previous_mac})</span>}
                <p className="text-muted mt-0.5">{e.reason} · {timeAgo(e.ts)}</p>
              </div>
            ))}
            {arp.data && !arp.data.events.length && <p className="text-xs text-muted text-center py-6">No ARP anomalies.</p>}
          </div>
          <div className="border-t hairline max-h-[200px] overflow-auto scroll-thin">
            <DataTable dense rows={arp.data?.table ?? []} rowKey={(r: any) => r.ip} columns={[
              { key: "ip", header: "IP", render: (r: any) => <span className="data">{r.ip}</span> },
              { key: "mac", header: "Learned MAC", render: (r: any) => <span className="data text-muted">{r.mac}</span> },
            ]} />
          </div>
        </Panel>
      </div>
      <Panel>
        <PanelHeader title="Syslog collector" sub="UDP collector (default port 5514) with regex alert rules" />
        <div className="max-h-[300px] overflow-auto scroll-thin">
          <DataTable dense rows={syslog.data ?? []} rowKey={(m) => m.id} empty={<EmptyState title="No syslog messages" body="Point lab devices at the collector (SYSLOG_ENABLED=true) or POST to /api/traffic/syslog." />}
            columns={[
              { key: "ts", header: "Time", render: (m) => <span className="text-xs text-muted whitespace-nowrap">{dateTime(m.ts)}</span> },
              { key: "host", header: "Host", render: (m) => <span className="data">{m.host}</span> },
              { key: "rule", header: "Rule", render: (m) => m.rule ? <span className="text-2xs rounded-md bg-warning/15 text-warning px-1.5 py-0.5">{m.rule}</span> : null },
              { key: "msg", header: "Message", render: (m) => <span className="data text-xs text-ink/90 break-all">{m.message}</span> },
            ]} />
        </div>
      </Panel>
    </div>
  );
}
