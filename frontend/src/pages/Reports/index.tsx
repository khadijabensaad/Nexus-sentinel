import { Download, FileSpreadsheet, FileText } from "lucide-react";
import { useState } from "react";
import { DataTable } from "@/components/tables/DataTable";
import { Button, EmptyState, ErrorState, Field, OriginBadge, PageHeader, Panel, PanelHeader, Select } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import { api, download } from "@/services/api";
import { useAuth } from "@/stores/auth";
import { useUI } from "@/stores/ui";
import { bytes, dateTime } from "@/utils/format";

const PDF_KINDS = { executive: "Executive security report", assets: "Asset inventory", audits: "Audit results", threats: "Threat summary", incident: "Incident timeline", risk: "Risk assessment" };
const CSV_KINDS = { assets: "Asset inventory", alerts: "All alerts", incidents: "Incidents", audits: "Audit findings", iocs: "Indicators of compromise" };

export default function Reports() {
  const { toast, mode } = useUI();
  const can = useAuth((s) => s.can("operate"));
  const { data, error, reload } = useApi<any[]>("/reports");
  const incidents = useApi<any[]>("/incidents");
  const [format, setFormat] = useState<"pdf" | "csv">("pdf");
  const [kind, setKind] = useState("executive");
  const [incident, setIncident] = useState("");
  const [busy, setBusy] = useState(false);
  const kinds = format === "pdf" ? PDF_KINDS : CSV_KINDS;
  const generate = async () => {
    setBusy(true);
    try {
      const r = await api<any>("/reports", { method: "POST", json: { kind, format, incident_id: kind === "incident" && incident ? Number(incident) : null } });
      toast("success", `${r.title} generated.`);
      reload();
      await download(`/reports/${r.id}/download`, `${kind}.${format}`);
    } catch (e: any) { toast("error", e.message); } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-3">
      <PageHeader title="Reports" sub="PDF reports include the date, data origin, methodology, findings and recommendations. CSV exports contain raw records." actions={<OriginBadge origin={mode} />} />
      <Panel>
        <PanelHeader title="Generate" sub={mode === "demo" ? "Reports generated now are built from Demo Mode data and say so on the first page." : "Reports are built from Live Mode data."} />
        <div className="px-5 pb-5 grid md:grid-cols-[140px_260px_260px_auto] gap-3 items-end">
          <Field label="Format"><Select value={format} onChange={(e) => { const f = e.target.value as "pdf" | "csv"; setFormat(f); setKind(f === "pdf" ? "executive" : "assets"); }}><option value="pdf">PDF</option><option value="csv">CSV</option></Select></Field>
          <Field label="Content"><Select value={kind} onChange={(e) => setKind(e.target.value)}>{Object.entries(kinds).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></Field>
          {kind === "incident" ? (
            <Field label="Incident"><Select value={incident} onChange={(e) => setIncident(e.target.value)}><option value="">Highest risk</option>{incidents.data?.map((i) => <option key={i.id} value={i.id}>{i.ref} — {i.title.slice(0, 40)}</option>)}</Select></Field>
          ) : <div />}
          <Button variant="primary" onClick={generate} loading={busy} disabled={!can}>{format === "pdf" ? <FileText className="h-4 w-4" /> : <FileSpreadsheet className="h-4 w-4" />}Generate and download</Button>
        </div>
      </Panel>
      <Panel>
        <PanelHeader title="Report history" />
        <ErrorState error={error} onRetry={reload} />
        <DataTable rows={data ?? []} rowKey={(r) => r.id} empty={<EmptyState icon={<FileText className="h-8 w-8" />} title="No reports yet" />} columns={[
          { key: "t", header: "Report", render: (r) => <span className="text-ink">{r.title}</span> },
          { key: "f", header: "Format", render: (r) => <span className="uppercase text-xs text-muted">{r.format}</span> },
          { key: "c", header: "Created", render: (r) => <span className="text-xs text-muted">{dateTime(r.created_at)}</span>, sortValue: (r) => r.created_at },
          { key: "b", header: "By", render: (r) => <span className="text-xs text-muted">{r.created_by}</span> },
          { key: "s", header: "Size", render: (r) => <span className="text-xs text-muted">{bytes(r.size)}</span> },
          { key: "o", header: "Data", render: (r) => <OriginBadge origin={r.origin} /> },
          { key: "d", header: "", render: (r) => <Button size="sm" variant="ghost" onClick={() => download(`/reports/${r.id}/download`, `report.${r.format}`).catch((e) => toast("error", e.message))}><Download className="h-3.5 w-3.5" />Download</Button> },
        ]} />
      </Panel>
    </div>
  );
}
