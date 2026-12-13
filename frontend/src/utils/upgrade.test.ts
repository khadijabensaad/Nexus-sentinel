import { describe, expect, it } from "vitest";
import { incidentPhases, minutesBetween, systemHealth } from "./incidentPhases";
import { fitDistance, particlesPerLink, riskTag, statusToken, towerHeight } from "./scene3d";

describe("3D scene helpers", () => {
  it("scales tower height with risk and clamps", () => {
    expect(towerHeight(0)).toBeCloseTo(0.35);
    expect(towerHeight(100)).toBeCloseTo(5.55);
    expect(towerHeight(50)).toBeGreaterThan(towerHeight(10));
    expect(towerHeight(250)).toBe(towerHeight(100));
    expect(towerHeight(NaN)).toBe(towerHeight(0));
  });
  it("frames narrow viewports from further away", () => {
    expect(fitDistance(15, 0.8)).toBeGreaterThan(fitDistance(15, 2));
    expect(fitDistance(15, 2, 1.2)).toBeGreaterThan(fitDistance(15, 2));
    expect(fitDistance(1, 2)).toBe(fitDistance(4, 2)); // minimum radius
  });
  it("gives highlighted links more particles and keeps low quality cheap", () => {
    expect(particlesPerLink("high", { active: true })).toBeGreaterThan(particlesPerLink("high", {}));
    expect(particlesPerLink("low", { alarming: true })).toBeLessThanOrEqual(2);
  });
  it("maps statuses to colour tokens and tags", () => {
    expect(statusToken("critical")).toBe("danger");
    expect(statusToken("offline")).toBe("muted");
    expect(riskTag("suspicious", 50.4)).toBe("Warning · 50");
  });
});

describe("incident response phases", () => {
  const base = { first_event_at: "2026-12-12T08:00:00Z" };
  it("open incident is in detection", () => {
    const p = incidentPhases({ ...base, status: "open" });
    expect(p[0].current).toBe(true);
    expect(p[0].at).toBe(base.first_event_at);
    expect(p.slice(1).every((x) => x.at === null)).toBe(true);
  });
  it("reads phase times from status-change notes", () => {
    const p = incidentPhases({
      ...base, status: "contained",
      notes: [
        { kind: "status", body: "Status changed from open to investigating.", created_at: "2026-12-12T08:20:00Z" },
        { kind: "note", body: "unrelated to contained.", created_at: "2026-12-12T08:25:00Z" },
        { kind: "status", body: "Status changed from investigating to contained.", created_at: "2026-12-12T08:50:00Z" },
      ],
    });
    expect(p.map((x) => x.at)).toEqual([base.first_event_at, "2026-12-12T08:20:00Z", "2026-12-12T08:50:00Z", null]);
    expect(p[2].current).toBe(true);
    expect(p[0].done && p[1].done).toBe(true);
  });
  it("resolved incident uses resolved_at and marks every phase done", () => {
    const p = incidentPhases({ ...base, status: "resolved", resolved_at: "2026-12-12T10:00:00Z" });
    expect(p[3].at).toBe("2026-12-12T10:00:00Z");
    expect(p[3].done).toBe(true);
    expect(p.some((x) => x.current)).toBe(false);
  });
  it("computes durations and health", () => {
    expect(minutesBetween("2026-12-12T08:00:00Z", "2026-12-12T08:45:00Z")).toBe(45);
    expect(minutesBetween(null, "x")).toBeNull();
    expect(systemHealth(100, { a: { state: "ready" }, b: { state: "stopped" } })).toBe(80);
    expect(systemHealth(null, {})).toBeNull();
  });
});
