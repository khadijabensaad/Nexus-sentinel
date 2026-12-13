/**
 * Radial tree layout for the network topology.
 *
 * The root (core router/gateway) sits at the centre. Each node receives an
 * angular sector proportional to the number of leaves below it, so dense
 * subnets get more room. Depth sets the ring radius. Cloud services float
 * above the plane; disconnected nodes go on an outer ring.
 */
export interface LayoutNode { id: number; parent_id: number | null; device_type: string }
export interface LayoutLink { source: number; target: number }
export type Vec3 = [number, number, number];

const RING = [0, 4.6, 8.6, 12.2, 15.4];
const TYPE_PRIORITY = ["router", "firewall", "switch"];

export function pickRoot(nodes: LayoutNode[], children: Map<number, number[]>): number | null {
  if (!nodes.length) return null;
  const parentless = nodes.filter((n) => n.parent_id == null || !nodes.some((m) => m.id === n.parent_id));
  const score = (n: LayoutNode) => {
    const p = TYPE_PRIORITY.indexOf(n.device_type);
    return (p === -1 ? 10 : p) * 1000 - (children.get(n.id)?.length ?? 0);
  };
  const pool = parentless.length ? parentless : nodes;
  return [...pool].sort((a, b) => score(a) - score(b))[0].id;
}

export function buildTree(nodes: LayoutNode[], links: LayoutLink[]) {
  const ids = new Set(nodes.map((n) => n.id));
  const adj = new Map<number, Set<number>>();
  const add = (a: number, b: number) => {
    if (!ids.has(a) || !ids.has(b) || a === b) return;
    if (!adj.has(a)) adj.set(a, new Set());
    if (!adj.has(b)) adj.set(b, new Set());
    adj.get(a)!.add(b);
    adj.get(b)!.add(a);
  };
  nodes.forEach((n) => n.parent_id != null && add(n.parent_id, n.id));
  links.forEach((l) => add(l.source, l.target));
  const childrenByParent = new Map<number, number[]>();
  nodes.forEach((n) => {
    if (n.parent_id != null && ids.has(n.parent_id)) {
      childrenByParent.set(n.parent_id, [...(childrenByParent.get(n.parent_id) ?? []), n.id]);
    }
  });
  const root = pickRoot(nodes, childrenByParent);
  // BFS spanning tree (prefers declared parents, falls back to links)
  const parent = new Map<number, number | null>();
  const depth = new Map<number, number>();
  const kids = new Map<number, number[]>();
  if (root != null) {
    parent.set(root, null);
    depth.set(root, 0);
    const q = [root];
    while (q.length) {
      const cur = q.shift()!;
      const nbrs = [...(childrenByParent.get(cur) ?? []), ...(adj.get(cur) ?? [])];
      for (const nb of nbrs) {
        if (parent.has(nb)) continue;
        parent.set(nb, cur);
        depth.set(nb, depth.get(cur)! + 1);
        kids.set(cur, [...(kids.get(cur) ?? []), nb]);
        q.push(nb);
      }
    }
  }
  return { root, parent, depth, kids };
}

export function layoutTopology(nodes: LayoutNode[], links: LayoutLink[]): Map<number, Vec3> {
  const pos = new Map<number, Vec3>();
  if (!nodes.length) return pos;
  const { root, depth, kids } = buildTree(nodes, links);
  const typeOf = new Map(nodes.map((n) => [n.id, n.device_type]));
  const leaves = new Map<number, number>();
  const countLeaves = (id: number): number => {
    const c = kids.get(id) ?? [];
    const v = c.length ? c.reduce((s, k) => s + countLeaves(k), 0) : 1;
    leaves.set(id, v);
    return v;
  };
  if (root != null) countLeaves(root);

  const place = (id: number, a0: number, a1: number) => {
    const d = depth.get(id) ?? 0;
    const r = RING[Math.min(d, RING.length - 1)] + (d > RING.length - 1 ? (d - RING.length + 1) * 3 : 0);
    const a = (a0 + a1) / 2;
    const y = typeOf.get(id) === "cloud" ? 2.6 : 0;
    pos.set(id, d === 0 ? [0, 0, 0] : [Math.cos(a) * r, y, Math.sin(a) * r]);
    const c = [...(kids.get(id) ?? [])].sort((x, z) => (typeOf.get(x) ?? "").localeCompare(typeOf.get(z) ?? "") || x - z);
    const total = c.reduce((s, k) => s + (leaves.get(k) ?? 1), 0);
    let cur = a0;
    for (const k of c) {
      const span = ((a1 - a0) * (leaves.get(k) ?? 1)) / (total || 1);
      place(k, cur, cur + span);
      cur += span;
    }
  };
  if (root != null) place(root, -Math.PI / 2, (3 * Math.PI) / 2);

  const orphans = nodes.filter((n) => !pos.has(n.id));
  orphans.forEach((n, i) => {
    const a = (i / Math.max(1, orphans.length)) * Math.PI * 2 + 0.3;
    pos.set(n.id, [Math.cos(a) * 18, 0, Math.sin(a) * 18]);
  });
  return pos;
}

export function neighbors(id: number, links: LayoutLink[]): Set<number> {
  const s = new Set<number>();
  links.forEach((l) => {
    if (l.source === id) s.add(l.target);
    if (l.target === id) s.add(l.source);
  });
  return s;
}
