import { FileDown, GitMerge, MessageSquarePlus, Siren } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Button, EmptyState, ErrorState, Field, Input, OriginBadge, PageHeader, Panel, PanelHeader, Select, SeverityBadge, Skeleton, StatusBadge, Tabs, Textarea } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api, download } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import type { Alert, Incident } from "@/types";
import { cn, dateTime, MODULE_LABEL, timeAgo } from "@/utils/format";

const STATUSES = ["open", "investigating", "contained", "resolved", "false_positive"];

function IncidentDetail({ id }: { id: number }) {
  const { data: inc, error, loading, reload } = useApi<Incident>(`/incidents/${id}`, { live: ["incidents"] });
  const can = useAuth((s) => s.can("operate"));
  const toast = useUI((s) => s.toast);
  const setAssistant = useUI((s) => s.setAssistant);
  const [note, setNote] = useState("");
  const [kind, setKind] = useState<"note" | "evidence">("note");
  const [ref, setRef] = useState("");
  const [assignee, setAssignee] = useState<string | null>(null);
  const [pdf, setPdf] = useState(false);
  if (loading && !inc) return <Panel className="p-5 flex flex-col gap-3"><Skeleton className="h-8 w-1/2" /><Skeleton className="h-64" /></Panel>;
  if (error) return <Panel><ErrorState error={error} onRetry={reload} /></Panel>;
  if (!inc) return null;
  const patch = async (body: any) => {
    try { await api(`/incidents/${id}`, { method: "PATCH", json: body }); toast("success", "Incident updated."); reload(); } catch (e: any) { toast("error", e.message); }
  };
  const addNote = async () => {
    try {
      await api(`/incidents/${id}/notes`, { method: "POST", json: { body: note, kind, evidence_ref: ref || null } });
      setNote(""); setRef(""); toast("success", kind === "evidence" ? "Evidence reference added." : "Note added."); reload();
    } catch (e: any) { toast("error", e.message); }
  };
  const report = async () => {
    setPdf(true);
    try { const r = await api<{ id: number }>("/reports", { method: "POST", json: { kind: "incident", format: "pdf", incident_id: id } }); await download(`/reports/${r.id}/download`, `${inc.ref}.pdf`); }
    catch (e: any) { toast("error", e.message); } finally { setPdf(false); }
  };
  return (
    <Panel className="flex flex-col">
      <div className="px-5 pt-5 pb-4 border-b hairline">
        <div className="flex flex-wrap items-center gap-2 mb-2">
          <span className="data text-sm text-primary">{inc.ref}</span><SeverityBadge severity={inc.severity} /><OriginBadge origin={inc.origin} />
          <span className="text-xs text-muted">Risk {inc.risk_score}/100</span>
          <div className="ml-auto flex gap-2">
            <Button size="sm" onClick={() => setAssistant(true)}>Ask assistant</Button>
            <Button size="sm" onClick={report} loading={pdf}><FileDown className="h-3.5 w-3.5" />Timeline PDF</Button>
          </div>
        </div>
        <h2 className="text-xl font-semibold text-ink">{inc.title}</h2>
        <p className="text-sm text-muted mt-1">{inc.summary}</p>
        <div className="mt-4 grid sm:grid-cols-[200px_1fr_auto] gap-3 items-end">
          <Field label="Investigation status">
            <Select value={inc.status} disabled={!can} onChange={(e) => patch({ status: e.target.value })}>{STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}</Select>
          </Field>
          <Field label="Assignee"><Input value={assignee ?? inc.assignee ?? ""} onChange={(e) => setAssignee(e.target.value)} disabled={!can} placeholder="analyst email or name" /></Field>
          <Button size="sm" disabled={!can || assignee === null || assignee === (inc.assignee ?? "")} onClick={() => { patch({ assignee }); setAssignee(null); }}>Assign</Button>
        </div>
      </div>
      <div className="grid lg:grid-cols-[1fr_300px] gap-0">
        <div className="p-5 border-r hairline">
          <p className="text-xs text-muted mb-3 flex items-center gap-2"><GitMerge className="h-3.5 w-3.5" />Correlated timeline: {inc.event_count} events from {inc.modules.length} module(s)</p>
          <ol className="relative border-l-2 border-primary/25 ml-2 flex flex-col gap-4">
            {inc.timeline?.map((t) => {
              const a: Alert = t.alert;
              return (
                <li key={t.id} className="pl-5 relative">
                  <span className={cn("absolute -left-[7px] top-1 h-3 w-3 rounded-full ring-4 ring-surface",
                    a.severity === "critical" || a.severity === "high" ? "bg-danger" : a.severity === "medium" ? "bg-warning" : "bg-secondary")} />
                  <div className="flex flex-wrap items-center gap-2 text-2xs text-muted">
                    <span>{dateTime(a.ts)}</span><span className="rounded-md bg-primary/10 text-primary px-1.5 py-0.5">{MODULE_LABEL[a.module] ?? a.module}</span>
                    <span className="text-accent">{t.stage}</span>{a.count > 1 && <span>seen ×{a.count}</span>}
                  </div>
                  <p className="text-sm text-ink mt-1">{a.title}</p>
                  <p className="text-xs text-muted mt-0.5">{a.description}</p>
                  {(a.src_ip || a.dst_ip || a.indicator) && <p className="data text-2xs text-muted mt-1">{[a.src_ip && `src ${a.src_ip}`, a.dst_ip && `dst ${a.dst_ip}`, a.indicator && `ioc ${a.indicator}`].filter(Boolean).join(" · ")}</p>}
                  <p className="text-2xs mt-1.5 rounded-lg bg-raised/70 border hairline px-2 py-1.5 text-ink/80"><span className="text-muted">Why correlated: </span>{t.reason}</p>
                </li>
              );
            })}
          </ol>
        </div>
        <div className="p-5 flex flex-col gap-5">
          <div>
            <p className="text-xs text-muted mb-2">Related assets</p>
            {inc.assets.map((a) => (
              <Link key={a.id} to={`/network?node=${a.id}`} className="flex items-center gap-2 py-1 text-xs hover:text-primary">
                <StatusBadge status={a.status} /><span className="data">{a.ip}</span><span className="text-muted truncate">{a.label}</span>
              </Link>
            ))}
            {!inc.assets.length && <p className="text-xs text-muted">No inventory asset linked (external source).</p>}
          </div>
          <div>
            <p className="text-xs text-muted mb-2">Recommended actions</p>
            <ul className="flex flex-col gap-1.5">{inc.recommended_actions?.map((r) => <li key={r} className="text-xs text-ink/90 pl-3 relative before:content-[''] before:absolute before:left-0 before:top-1.5 before:h-1.5 before:w-1.5 before:rounded-full before:bg-success">{r}</li>)}</ul>
            <p className="text-2xs text-muted mt-2">Proposals only. NEXUS never runs containment actions on its own.</p>
          </div>
          <div>
            <p className="text-xs text-muted mb-2">Analyst notes and evidence</p>
            <ul className="flex flex-col gap-2 mb-3">
              {inc.notes?.map((n) => (
                <li key={n.id} className={cn("rounded-lg border px-2.5 py-2 text-xs", n.kind === "evidence" ? "border-secondary/30 bg-secondary/5" : n.kind === "status" ? "hairline bg-raised/40" : "hairline")}>
                  <p className="text-ink/90">{n.body}</p>
                  {n.evidence_ref && <p className="data text-2xs text-secondary mt-1">Evidence: {n.evidence_ref}</p>}
                  <p className="text-2xs text-muted mt-1">{n.author} · {timeAgo(n.created_at)}</p>
                </li>
              ))}
            </ul>
            <Tabs value={kind} onChange={setKind} items={[{ value: "note", label: "Note" }, { value: "evidence", label: "Evidence" }]} className="mb-2" />
            <Textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder={kind === "evidence" ? "What the evidence shows" : "Write a note"} disabled={!can} />
            {kind === "evidence" && <Input className="mt-2" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="Reference: pcap file, log path, ticket…" disabled={!can} />}
            <Button size="sm" className="mt-2 w-full" variant="primary" disabled={!can || !note.trim()} onClick={addNote}><MessageSquarePlus className="h-3.5 w-3.5" />Add {kind}</Button>
          </div>
        </div>
      </div>
    </Panel>
  );
}

function UncorrelatedAlerts() {
  const { data, reload } = useApi<Alert[]>("/alerts?uncorrelated=true&limit=100", { live: ["alerts"] });
  const can = useAuth((s) => s.can("operate"));
  const ack = async (id: number) => { await api(`/alerts/${id}/ack`, { method: "POST" }).catch(() => null); reload(); };
  return (
    <Panel>
      <PanelHeader title="Alerts not linked to an incident" sub="Isolated low-confidence signals stay here to avoid alert fatigue. They join an incident automatically if related activity appears." />
      <ul className="px-4 pb-4 flex flex-col gap-1.5">
        {data?.map((a) => (
          <li key={a.id} className={cn("flex items-center gap-3 rounded-lg border hairline px-3 py-2 text-xs", a.acknowledged && "opacity-60")}>
            <SeverityBadge severity={a.severity} /><span className="text-ink flex-1">{a.title}</span><span className="text-muted">{MODULE_LABEL[a.module] ?? a.module}</span>
            <span className="text-muted w-20 text-right">{timeAgo(a.last_seen)}</span>
            {!a.acknowledged && <Button size="sm" variant="ghost" className="h-6" disabled={!can} onClick={() => ack(a.id)}>Acknowledge</Button>}
          </li>
        ))}
        {data && !data.length && <li className="text-xs text-muted text-center py-6">Every alert is either correlated or none exist.</li>}
      </ul>
    </Panel>
  );
}

export default function IncidentCenter() {
  const { id } = useParams();
  const nav = useNavigate();
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("open,investigating,contained");
  const [q, setQ] = useState("");
  const [from, setFrom] = useState("");
  const [tab, setTab] = useState<"incidents" | "alerts">("incidents");
  const path = `/incidents?${new URLSearchParams({ ...(severity && { severity }), ...(status && { status }), ...(q && { q }), ...(from && { date_from: new Date(from).toISOString() }) })}`;
  const { data, error, loading, reload } = useApi<Incident[]>(path, { live: ["incidents"] });
  const selected = id ? Number(id) : data?.[0]?.id ?? null;
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Incident center" sub="Incidents are built by the correlation engine from events across all modules. Every timeline entry links to its source event and states why it was grouped."
        actions={<Tabs value={tab} onChange={setTab} items={[{ value: "incidents", label: "Incidents" }, { value: "alerts", label: "Uncorrelated alerts" }]} />} />
      {tab === "alerts" ? <UncorrelatedAlerts /> : (
        <div className="grid xl:grid-cols-[380px_1fr] gap-3 items-start">
          <Panel className="flex flex-col xl:sticky xl:top-20 max-h-[calc(100vh-110px)]">
            <div className="p-3 grid grid-cols-2 gap-2 border-b hairline">
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search ref or title" className="col-span-2" />
              <Select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity"><option value="">All severities</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}</Select>
              <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
                <option value="open,investigating,contained">Active</option><option value="">All statuses</option>{STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
              </Select>
              <Field label="Last event after" className="col-span-2"><Input type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} /></Field>
            </div>
            <ErrorState error={error} onRetry={reload} />
            <ul className="flex-1 overflow-auto scroll-thin p-2 flex flex-col gap-1">
              {loading && !data && Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-16" />)}
              {data?.map((i) => (
                <li key={i.id}>
                  <button onClick={() => nav(`/incidents/${i.id}`)} className={cn("w-full text-left rounded-xl px-3 py-2.5 border transition-colors",
                    selected === i.id ? "border-primary/50 bg-primary/10" : "border-transparent hover:bg-primary/5")}>
                    <div className="flex items-center gap-2"><SeverityBadge severity={i.severity} /><span className="data text-2xs text-muted">{i.ref}</span><span className="ml-auto text-2xs text-muted">{timeAgo(i.last_event_at)}</span></div>
                    <p className="text-sm text-ink mt-1 line-clamp-2">{i.title}</p>
                    <p className="text-2xs text-muted mt-0.5">{i.event_count} events · {i.modules.map((m) => MODULE_LABEL[m] ?? m).join(", ")} · <span className="capitalize">{i.status.replace("_", " ")}</span></p>
                  </button>
                </li>
              ))}
              {data && !data.length && <EmptyState icon={<Siren className="h-8 w-8" />} title="No incidents match" body="Adjust the filters. New incidents appear here in real time." />}
            </ul>
          </Panel>
          {selected ? <IncidentDetail key={selected} id={selected} /> : !loading && <Panel><EmptyState title="Select an incident" /></Panel>}
        </div>
      )}
    </div>
  );
}
