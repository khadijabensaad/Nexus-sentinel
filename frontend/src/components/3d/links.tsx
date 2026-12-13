import { Line } from "@react-three/drei";
import { useFrame } from "@react-three/fiber";
import { useLayoutEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import { particlesPerLink, type Quality } from "@/utils/scene3d";
import type { Vec3 } from "@/utils/topologyLayout";
import type { Palette } from "./theme3d";

const reduced = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

export interface LinkSpec {
  id: number; a: Vec3; b: Vec3; kind: string; bandwidth: number | null;
  active: boolean; dim: boolean; alarming: boolean;
}

function curveFor(a: Vec3, b: Vec3, flat: boolean) {
  const lift = flat ? 0.05 : 0.6 + 0.05 * Math.hypot(a[0] - b[0], a[2] - b[2]);
  const mid = new THREE.Vector3((a[0] + b[0]) / 2, Math.max(a[1], b[1]) + lift, (a[2] + b[2]) / 2);
  const y = flat ? 0.06 : 0.22;
  return new THREE.QuadraticBezierCurve3(new THREE.Vector3(a[0], a[1] + y, a[2]), mid, new THREE.Vector3(b[0], b[1] + y, b[2]));
}

function colorFor(c: Palette, l: LinkSpec): [THREE.Color, THREE.Color] {
  if (l.alarming) return [c.danger, c.warning];
  if (l.kind === "cloud") return [c.primary, c.secondary];
  if (l.kind === "virtual") return [c.accent, c.primary];
  return [c.primary, c.secondary];
}

/** Arcs with a two-color gradient; one InstancedMesh carries every flow particle (one draw call). */
export function Links({ links, c, quality, flat }: { links: LinkSpec[]; c: Palette; quality: Quality; flat: boolean }) {
  const built = useMemo(() => links.map((l) => {
    const curve = curveFor(l.a, l.b, flat);
    const pts = curve.getPoints(40);
    const [c1, c2] = colorFor(c, l);
    const cols = pts.map((_, i) => c1.clone().lerp(c2, i / (pts.length - 1)));
    return { l, curve, pts, cols, color: c2, n: l.dim ? 0 : particlesPerLink(quality, { active: l.active, alarming: l.alarming, bandwidth: l.bandwidth }) };
  }), [links, c, quality, flat]);

  const total = built.reduce((s, b) => s + b.n, 0);
  const inst = useRef<THREE.InstancedMesh>(null);
  const slots = useMemo(() => {
    const out: { curve: THREE.QuadraticBezierCurve3; offset: number; speed: number }[] = [];
    built.forEach((b) => {
      for (let i = 0; i < b.n; i++) {
        out.push({ curve: b.curve, offset: i / b.n, speed: 0.14 + Math.min(0.25, (b.l.bandwidth ?? 1000) / 50000) + (b.l.alarming ? 0.25 : 0) });
      }
    });
    return out;
  }, [built]);

  useLayoutEffect(() => {
    const mesh = inst.current;
    if (!mesh) return;
    let k = 0;
    built.forEach((b) => { for (let i = 0; i < b.n; i++) mesh.setColorAt(k++, b.color); });
    if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true;
  }, [built]);

  const m4 = useMemo(() => new THREE.Matrix4(), []);
  const p = useMemo(() => new THREE.Vector3(), []);
  useFrame(({ clock }) => {
    const mesh = inst.current;
    if (!mesh) return;
    const t = clock.elapsedTime;
    slots.forEach((s, i) => {
      const u = reduced ? s.offset : (t * s.speed + s.offset) % 1;
      s.curve.getPointAt(u, p);
      const pulse = 0.75 + 0.25 * Math.sin(u * Math.PI);
      m4.makeScale(pulse, pulse, pulse).setPosition(p);
      mesh.setMatrixAt(i, m4);
    });
    mesh.instanceMatrix.needsUpdate = true;
  });

  return (
    <group>
      {built.map((b) => (
        <Line key={`${b.l.id}-${flat}`} points={b.pts} vertexColors={b.cols} lineWidth={b.l.active || b.l.alarming ? 2.6 : 1.4}
          transparent opacity={b.l.dim ? 0.1 : b.l.active ? 1 : 0.7} toneMapped={false}
          dashed={b.l.kind === "virtual"} dashSize={0.35} gapSize={0.2} />
      ))}
      {total > 0 && (
        <instancedMesh key={total} ref={inst} args={[undefined, undefined, total]} frustumCulled={false}>
          <sphereGeometry args={[0.075, 10, 10]} />
          <meshBasicMaterial toneMapped={false} />
        </instancedMesh>
      )}
    </group>
  );
}
