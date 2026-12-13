import { BadgeCheck, CircleHelp, Fingerprint, ScanSearch } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, ErrorState, Field, Input, OriginBadge, PageHeader, Panel, PanelHeader, Select, Tabs, Textarea } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { cn, timeAgo } from "@/utils/format";

const SAMPLE = `Dec 12 08:14:05 proxy GET hxxp://c2-update-service[.]top/gate.php from 10.10.3.40
Dec 12 08:15:11 edr quarantined sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Dec 12 08:16:02 fw01 DENY UDP 198.51.100.23:53 -> 10.10.0.2:53`;

function VerdictBadge({ verified, verdict }: { verified: boolean; verdict: string }) {
  if (!verified) return <span className="inline-flex items-center gap-1 text-2xs text-muted"><CircleHelp className="h-3.5 w-3.5" />Unverified</span>;
  return (
    <span className={cn("inline-flex items-center gap-1 text-2xs font-medium", verdict === "malicious" ? "text-danger" : verdict === "suspicious" ? "text-warning" : "text-success")}>
      <BadgeCheck className="h-3.5 w-3.5" />Verified {verdict}
    </span>
  );
}

export default function IoCIntelligence() {
  const [params] = useSearchParams();
  const { mode, toast } = useUI();
  const can = useAuth((s) => s.can("operate"));
  const [filter, setFilter] = useState<"all" | "verified" | "unverified">("all");
  const [type, setType] = useState("");
  const [q, setQ] = useState(params.get("q") ?? "");
  const path = `/ioc?${new URLSearchParams({ ...(type && { type }), ...(q && { q }), ...(filter !== "all" && { verified: String(filter === "verified") }) })}`;
  const list = useApi<any[]>(path);
  const providers = useApi<any[]>("/ioc/providers");
  const [text, setText] = useState(SAMPLE);
  const [source, setSource] = useState("pasted log");
  const [preview, setPreview] = useState<any[] | null>(null);
  const [busy, setBusy] = useState(false);
  const extract = async (store: boolean) => {
    setBusy(true);
    try {
      const r = await api<any>("/ioc/extract", { method: "POST", json: { text, source, lookup: true, store } });
      if (store) { toast("success", `${r.indicators.length} indicator(s) stored.`); setPreview(null); list.reload(); }
      else setPreview(r.indicators);
    } catch (e: any) { toast("error", e.message); } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="IoC intelligence" sub="Extract IPs, domains, URLs, e-mails and file hashes from raw logs (defanged forms included), then check them against configured reputation sources."
        actions={<OriginBadge origin={list.data?.[0]?.origin ?? mode} />} />
      <div className="grid xl:grid-cols-[1fr_320px] gap-3">
        <Panel>
          <PanelHeader title="Extract from logs" />
          <div className="px-5 pb-5 flex flex-col gap-3">
            <Textarea rows={6} value={text} onChange={(e) => setText(e.target.value)} aria-label="Log text" />
            <div className="flex flex-wrap items-end gap-2">
              <Field label="Source label" className="w-56"><Input value={source} onChange={(e) => setSource(e.target.value)} /></Field>
              <Button onClick={() => extract(false)} loading={busy && !preview} disabled={!can}><ScanSearch className="h-4 w-4" />Preview</Button>
              <Button variant="primary" onClick={() => extract(true)} disabled={!can || mode !== "live"} title={mode !== "live" ? "Storing indicators runs in Live Mode" : undefined}>Extract and store</Button>
            </div>
            {preview && (
              <div className="rounded-xl border hairline p-3">
                <p className="text-xs text-muted mb-2">{preview.length} indicator(s) found (preview, not stored)</p>
                <div className="flex flex-wrap gap-1.5">{preview.map((p) => <span key={p.type + p.value} className="rounded-md bg-primary/8 px-2 py-1 text-2xs"><span className="text-muted">{p.type}</span> <span className="data text-ink">{p.value}</span> <span className="text-muted">({p.category})</span></span>)}</div>
              </div>
            )}
          </div>
        </Panel>
        <Panel>
          <PanelHeader title="Reputation sources" sub="An indicator is verified only when a source returns a verdict." />
          <ul className="px-5 pb-5 flex flex-col gap-2 text-xs">
            {providers.data?.map((p) => (
              <li key={p.name} className="flex items-center gap-2"><span className={cn("h-2 w-2 rounded-full", p.configured ? "bg-success" : "bg-muted")} /><span className="text-ink">{p.name}</span><span className="ml-auto text-muted">{p.configured ? "configured" : "not configured"}</span></li>
            ))}
          </ul>
          <p className="px-5 pb-5 text-2xs text-muted">Add ABUSEIPDB_API_KEY or VIRUSTOTAL_API_KEY to the backend .env to enable online lookups.</p>
        </Panel>
      </div>
      <Panel>
        <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b hairline">
          <Tabs value={filter} onChange={setFilter} items={[{ value: "all", label: "All" }, { value: "verified", label: "Verified" }, { value: "unverified", label: "Unverified" }]} />
          <Select value={type} onChange={(e) => setType(e.target.value)} className="w-36" aria-label="Type"><option value="">All types</option>{["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256"].map((t) => <option key={t}>{t}</option>)}</Select>
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter value" className="max-w-xs" />
        </div>
        <ErrorState error={list.error} onRetry={list.reload} />
        <DataTable rows={list.data ?? []} rowKey={(i) => i.id} empty={<EmptyState icon={<Fingerprint className="h-8 w-8" />} title="No indicators" />} columns={[
          { key: "v", header: "Indicator", render: (i) => <span className="data text-ink break-all">{i.value}</span>, sortValue: (i) => i.value },
          { key: "t", header: "Type", render: (i) => <span className="text-xs text-muted">{i.type}</span>, sortValue: (i) => i.type },
          { key: "c", header: "Category", render: (i) => <span className="text-xs text-muted">{i.category}</span> },
          { key: "r", header: "Intelligence", render: (i) => <VerdictBadge verified={i.verified} verdict={i.verdict} />, sortValue: (i) => (i.verified ? 0 : 1) },
          { key: "src", header: "Sources", render: (i) => <span className="text-2xs text-muted">{(i.reputation.sources ?? []).map((s: any) => s.source).join(", ") || "—"}</span> },
          { key: "n", header: "Seen", render: (i) => <span className="data">{i.occurrences}×</span>, sortValue: (i) => i.occurrences },
          { key: "l", header: "Last seen", render: (i) => <span className="text-xs text-muted">{timeAgo(i.last_seen)}</span>, sortValue: (i) => i.last_seen },
        ]} />
      </Panel>
    </div>
  );
}
