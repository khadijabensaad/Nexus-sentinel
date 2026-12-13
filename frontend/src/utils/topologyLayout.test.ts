import { describe, expect, it } from "vitest";
import { buildTree, layoutTopology, neighbors, pickRoot } from "./topologyLayout";

const nodes = [
  { id: 1, parent_id: null, device_type: "router" },
  { id: 2, parent_id: 1, device_type: "switch" },
  { id: 3, parent_id: 1, device_type: "firewall" },
  { id: 4, parent_id: 2, device_type: "server" },
  { id: 5, parent_id: 2, device_type: "computer" },
  { id: 6, parent_id: 3, device_type: "cloud" },
  { id: 7, parent_id: null, device_type: "iot" },
];
const links = [{ source: 1, target: 2 }, { source: 1, target: 3 }, { source: 2, target: 4 }, { source: 2, target: 5 }, { source: 3, target: 6 }, { source: 4, target: 5 }];

describe("topology layout", () => {
  it("picks the router as root", () => {
    expect(pickRoot(nodes, new Map([[1, [2, 3]]]))).toBe(1);
  });

  it("computes depths through declared parents", () => {
    const t = buildTree(nodes, links);
    expect(t.depth.get(1)).toBe(0);
    expect(t.depth.get(2)).toBe(1);
    expect(t.depth.get(4)).toBe(2);
  });

  it("places every node, root at the centre, deeper nodes further out", () => {
    const p = layoutTopology(nodes, links);
    expect(p.size).toBe(nodes.length);
    expect(p.get(1)).toEqual([0, 0, 0]);
    const r = (id: number) => Math.hypot(p.get(id)![0], p.get(id)![2]);
    expect(r(4)).toBeGreaterThan(r(2));
    expect(p.get(6)![1]).toBeGreaterThan(0); // cloud floats
    expect(r(7)).toBeGreaterThan(r(4)); // disconnected node on outer ring
  });

  it("gives siblings distinct positions", () => {
    const p = layoutTopology(nodes, links);
    expect(p.get(4)).not.toEqual(p.get(5));
  });

  it("finds neighbours from links", () => {
    expect([...neighbors(2, links)].sort()).toEqual([1, 4, 5]);
  });

  it("handles an empty topology", () => {
    expect(layoutTopology([], []).size).toBe(0);
  });
});
