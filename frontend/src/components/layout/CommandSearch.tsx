import { Search } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Dialog } from "@/components/ui/overlays";
import { SeverityBadge, StatusDot } from "@/components/ui/primitives";
import { api } from "@/services/api";
import { useUI } from "@/stores/ui";

interface Results { assets: any[]; incidents: any[]; alerts: any[]; iocs: any[] }

export function CommandSearch() {
  const { searchOpen, setSearch } = useUI();
  const [q, setQ] = useState("");
  const [res, setRes] = useState<Results | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const nav = useNavigate();
  useEffect(() => {
    if (q.trim().length < 2) { setRes(null); return; }
    const t = window.setTimeout(() => {
      api<Results>(`/search?q=${encodeURIComponent(q)}`).then((r) => { setRes(r); setErr(null); }).catch((e) => setErr(e.message));
    }, 200);
    return () => window.clearTimeout(t);
  }, [q]);
  const go = (path: string) => { setSearch(false); setQ(""); nav(path); };
  const empty = res && !res.assets.length && !res.incidents.length && !res.alerts.length && !res.iocs.length;
  return (
    <Dialog open={searchOpen} onOpenChange={setSearch} title="Search" description="IP, hostname, MAC, incident reference, domain or hash." wide>
      <div className="relative">
        <Search className="h-4 w-4 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
        <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="e.g. 10.10.3.40, INC-2026, exfil-cdn"
          className="w-full h-11 rounded-xl bg-raised/70 border hairline pl-9 pr-3 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-secondary/50" />
      </div>
      {err && <p className="text-xs text-danger mt-3">{err}</p>}
      {empty && <p className="text-sm text-muted text-center py-8">Nothing matches “{q}” in the current mode.</p>}
      {res && !empty && (
        <div className="mt-4 flex flex-col gap-4">
          {res.assets.length > 0 && (
            <Group title="Assets">{res.assets.map((a) => (
              <Row key={a.id} onClick={() => go(`/assets?focus=${a.id}`)}><StatusDot status={a.status} /><span className="data text-ink">{a.ip}</span><span className="text-muted truncate">{a.label}</span></Row>))}
            </Group>)}
          {res.incidents.length > 0 && (
            <Group title="Incidents">{res.incidents.map((i) => (
              <Row key={i.id} onClick={() => go(`/incidents/${i.id}`)}><SeverityBadge severity={i.severity} /><span className="data text-ink">{i.ref}</span><span className="text-muted truncate">{i.title}</span></Row>))}
            </Group>)}
          {res.alerts.length > 0 && (
            <Group title="Alerts">{res.alerts.map((a) => (
              <Row key={a.id} onClick={() => go("/incidents")}><SeverityBadge severity={a.severity} /><span className="text-ink truncate">{a.title}</span></Row>))}
            </Group>)}
          {res.iocs.length > 0 && (
            <Group title="Indicators">{res.iocs.map((i) => (
              <Row key={i.id} onClick={() => go(`/ioc?q=${encodeURIComponent(i.value)}`)}><span className="text-2xs text-muted w-12">{i.type}</span><span className="data text-ink truncate">{i.value}</span><span className="text-xs text-muted ml-auto">{i.verdict}</span></Row>))}
            </Group>)}
        </div>
      )}
    </Dialog>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return <div><p className="text-xs text-muted mb-1.5">{title}</p><div className="flex flex-col">{children}</div></div>;
}
function Row({ children, onClick }: { children: React.ReactNode; onClick: () => void }) {
  return <button onClick={onClick} className="flex items-center gap-3 text-sm rounded-lg px-2.5 py-2 text-left hover:bg-primary/10 focus:bg-primary/10 focus:outline-none">{children}</button>;
}
