import { Link } from "react-router-dom";
import { SeverityBadge } from "@/components/ui/primitives";
import { useApi } from "@/hooks/useApi";
import type { Incident } from "@/types";
import { clock, cn } from "@/utils/format";
import { incidentPhases, minutesBetween } from "@/utils/incidentPhases";

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="flex items-center gap-3 text-xs">
      <span className="text-muted w-36">{label}</span>
      <div className="flex-1 h-1.5 rounded-full bg-primary/10 overflow-hidden">
        <div className="h-full rounded-full" style={{ width: `${Math.min(100, value * 12)}%`, background: `rgb(var(--${tone}))`, boxShadow: `0 0 10px rgb(var(--${tone}))` }} />
      </div>
      <span className="data text-ink w-6 text-right">{value}</span>
    </div>
  );
}

/** Response timeline of the most severe active incident + queue statistics. All values from the API. */
export function IncidentResponse() {
  const { data: list } = useApi<Incident[]>("/incidents", { live: ["incidents"] });
  const active = (list ?? []).filter((i) => ["open", "investigating", "contained"].includes(i.status));
  const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as Record<string, number>;
  const top = [...active].sort((a, b) => sevRank[b.severity] - sevRank[a.severity] || b.risk_score - a.risk_score)[0];
  const { data: inc } = useApi<Incident>(top ? `/incidents/${top.id}` : null, { live: ["incidents"] });
  const phases = inc ? incidentPhases(inc as any) : null;
  const today = new Date().toDateString();
  const resolvedToday = (list ?? []).filter((i: any) => i.resolved_at && new Date(i.resolved_at.endsWith("Z") || i.resolved_at.includes("+") ? i.resolved_at : i.resolved_at + "Z").toDateString() === today).length;
  const tte = inc && phases ? minutesBetween(inc.first_event_at, phases[1].at) : null;
  return (
    <div className="px-5 pb-5">
      {inc && phases ? (
        <>
          <Link to={`/incidents/${inc.id}`} className="flex items-center gap-2 text-xs mb-4 hover:text-primary">
            <SeverityBadge severity={inc.severity} /><span className="data text-muted">{inc.ref}</span><span className="text-ink truncate">{inc.title}</span>
          </Link>
          <ol className="relative grid grid-cols-4 mb-5" aria-label="Response phases">
            <div className="absolute left-[12.5%] right-[12.5%] top-[9px] h-[3px] rounded-full bg-primary/12" />
            <div className="absolute left-[12.5%] top-[9px] h-[3px] rounded-full bg-gradient-to-r from-secondary via-primary to-danger"
              style={{ width: `${(75 * Math.max(0, phases.findIndex((p) => p.current) === -1 ? 3 : phases.findIndex((p) => p.current))) / 3}%`, boxShadow: "0 0 12px rgb(var(--primary))" }} />
            {phases.map((p) => (
              <li key={p.key} className="relative flex flex-col items-center text-center">
                <span className={cn("h-[21px] w-[21px] rounded-full border-[3px] z-[1]",
                  p.current ? "bg-danger border-danger/40 shadow-[0_0_14px_rgb(var(--danger))] animate-pulse" :
                  p.done || p.at ? "bg-secondary border-secondary/40 shadow-[0_0_12px_rgb(var(--secondary))]" : "bg-surface border-line/30")} />
                <span className={cn("text-xs mt-2", p.at ? "text-ink" : "text-muted")}>{p.label}</span>
                <span className="data text-2xs text-muted">{p.at ? clock(p.at) : "pending"}</span>
              </li>
            ))}
          </ol>
        </>
      ) : <p className="text-sm text-success mb-4">No active incident: every incident is resolved.</p>}
      <div className="flex flex-col gap-2">
        <Stat label="Active incidents" value={active.length} tone="secondary" />
        <Stat label="Under investigation" value={active.filter((i) => i.status === "investigating").length} tone="primary" />
        <Stat label="Contained" value={active.filter((i) => i.status === "contained").length} tone="accent" />
        <Stat label="Critical (escalated)" value={active.filter((i) => i.severity === "critical").length} tone="danger" />
        <Stat label="Resolved today" value={resolvedToday} tone="success" />
      </div>
      {tte != null && <p className="text-2xs text-muted mt-3">Time from first event to analysis on {inc!.ref}: {tte} min.</p>}
    </div>
  );
}
