import { Box, Cloud, Cpu, Flame, HelpCircle, Monitor, Router, Server, Network as SwitchIcon } from "lucide-react";
import { useMemo, useState } from "react";
import type { Topology } from "@/types";
import type { Vec3 } from "@/utils/topologyLayout";
import { STATUS_COLOR } from "@/components/ui/primitives";

export const DEVICE_ICON: Record<string, typeof Router> = {
  router: Router, switch: SwitchIcon, firewall: Flame, server: Server, computer: Monitor, vm: Box, iot: Cpu, cloud: Cloud, unknown: HelpCircle,
};

/** 2D projection of the same data-driven layout (top-down view), pannable and zoomable. */
export function Topology2D({ topology, positions, visible, selected, focusSet, highlightSuspicious, showLabels, onSelect }: {
  topology: Topology; positions: Map<number, Vec3>; visible: Set<number>; selected: number | null; focusSet: Set<number> | null;
  highlightSuspicious: boolean; showLabels: boolean; onSelect: (id: number | null) => void;
}) {
  const [zoom, setZoom] = useState(1);
  const extent = useMemo(() => Math.max(9, ...[...positions.values()].map((v) => Math.max(Math.abs(v[0]), Math.abs(v[2])))) + 3, [positions]);
  const S = 40;
  const size = extent * 2 * S;
  const byId = new Map(topology.nodes.map((n) => [n.id, n]));
  const xy = (id: number) => { const p = positions.get(id)!; return [p[0] * S + size / 2, p[2] * S + size / 2]; };
  return (
    <div className="h-full w-full overflow-hidden" onWheel={(e) => setZoom((z) => Math.min(2.5, Math.max(0.5, z - e.deltaY * 0.001)))}>
      <svg viewBox={`${(size - size / zoom) / 2} ${(size - size / zoom) / 2} ${size / zoom} ${size / zoom}`} className="h-full w-full" role="img" aria-label="2D network topology" onClick={() => onSelect(null)}>
        {[4.6, 8.6, 12.2, 15.4].filter((r) => r < extent).map((r) => (
          <circle key={r} cx={size / 2} cy={size / 2} r={r * S} fill="none" stroke="rgb(var(--primary) / 0.16)" strokeDasharray="4 6" />
        ))}
        {topology.links.map((l) => {
          if (!visible.has(l.source) || !visible.has(l.target) || !positions.has(l.source) || !positions.has(l.target)) return null;
          const [x1, y1] = xy(l.source), [x2, y2] = xy(l.target);
          const bad = highlightSuspicious && (byId.get(l.source)?.status === "critical" || byId.get(l.target)?.status === "critical");
          const active = !!focusSet && (l.source === selected || l.target === selected);
          const stroke = bad ? "rgb(var(--danger))" : l.kind === "cloud" ? "rgb(var(--secondary))" : l.kind === "virtual" ? "rgb(var(--accent))" : "rgb(var(--primary))";
          return <line key={l.id} x1={x1} y1={y1} x2={x2} y2={y2} stroke={stroke} strokeWidth={active || bad ? 2.4 : 1.2}
            strokeOpacity={focusSet && !active ? 0.12 : active ? 1 : 0.55} strokeDasharray={l.kind === "virtual" ? "5 4" : undefined} />;
        })}
        {/* alert pulses live in their own non-interactive layer so node hit areas stay stable */}
        <g pointerEvents="none" aria-hidden>
          {highlightSuspicious && topology.nodes.map((n) => {
            if (!visible.has(n.id) || !positions.has(n.id) || (n.status !== "critical" && n.status !== "suspicious")) return null;
            const [x, y] = xy(n.id);
            const color = STATUS_COLOR[n.status];
            return (
              <circle key={`p${n.id}`} cx={x} cy={y} r={26} fill="none" stroke={color} strokeOpacity={0.5}
                opacity={focusSet && !focusSet.has(n.id) ? 0.25 : 1}>
                <animate attributeName="r" values="22;30;22" dur="2s" repeatCount="indefinite" />
              </circle>
            );
          })}
        </g>
        {topology.nodes.map((n) => {
          if (!visible.has(n.id) || !positions.has(n.id)) return null;
          const [x, y] = xy(n.id);
          const Icon = DEVICE_ICON[n.device_type] ?? HelpCircle;
          const dim = !!focusSet && !focusSet.has(n.id);
          const color = STATUS_COLOR[n.status] ?? STATUS_COLOR.unknown;
          return (
            <g key={n.id} transform={`translate(${x},${y})`} opacity={dim ? 0.25 : 1} className="cursor-pointer"
              onClick={(e) => { e.stopPropagation(); onSelect(n.id); }} role="button" aria-label={`${n.label || n.hostname || n.ip}, ${n.status}`}>
              <circle r={20} fill="rgb(var(--surface))" stroke={selected === n.id ? "rgb(var(--secondary))" : color} strokeWidth={selected === n.id ? 3 : 2} />
              <Icon x={-10} y={-10} width={20} height={20} color="rgb(var(--ink))" strokeWidth={1.6} />
              {(showLabels || selected === n.id) && (
                <text y={36} textAnchor="middle" fontSize={11} fill="rgb(var(--ink))">{n.label || n.hostname || n.ip}</text>
              )}
              {(showLabels || selected === n.id) && <text y={50} textAnchor="middle" fontSize={10} fill="rgb(var(--muted))" fontFamily="JetBrains Mono">{n.ip}</text>}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
