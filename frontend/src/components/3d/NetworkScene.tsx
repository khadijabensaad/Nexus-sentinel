import { Grid, OrbitControls, PerformanceMonitor } from "@react-three/drei";
import { Canvas, useFrame, useThree } from "@react-three/fiber";
import { Bloom, EffectComposer, Vignette } from "@react-three/postprocessing";
import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import type { OrbitControls as OrbitControlsImpl } from "three-stdlib";
import type { Topology } from "@/types";
import { fitDistance, type Quality } from "@/utils/scene3d";
import type { Vec3 } from "@/utils/topologyLayout";
import { DeviceNode } from "./devices";
import { Links, type LinkSpec } from "./links";
import { glowTexture, useMaterials, useThemeColors, type Palette } from "./theme3d";

export { useThemeColors } from "./theme3d";

const reduced = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/* ----------------------------------------------------------------- camera */
/**
 * Frames the topology when the data set changes (not on every resize, which used to reset
 * the user's zoom), flies smoothly to a selected device and back on recenter.
 */
function CameraDirector({ radius, zoom, focus, recenter, fitKey }: {
  radius: number; zoom: number; focus: Vec3 | null; recenter: number; fitKey: string;
}) {
  const { camera, size, controls } = useThree() as unknown as { camera: THREE.PerspectiveCamera; size: { width: number; height: number }; controls: OrbitControlsImpl | null };
  const goal = useRef<{ pos: THREE.Vector3; target: THREE.Vector3 } | null>(null);
  const overview = () => {
    const d = fitDistance(radius, size.width / Math.max(1, size.height), zoom);
    return { pos: new THREE.Vector3(0, d * 0.66, d * 0.75), target: new THREE.Vector3(0, 0, radius * 0.08) };
  };
  useEffect(() => {
    const o = overview();
    camera.position.copy(o.pos);
    camera.lookAt(o.target);
    if (controls) { controls.target.copy(o.target); controls.update(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitKey, controls]);
  useEffect(() => {
    if (focus) {
      const t = new THREE.Vector3(...focus);
      const dir = camera.position.clone().sub(controls?.target ?? new THREE.Vector3()).normalize();
      goal.current = { target: t, pos: t.clone().add(dir.multiplyScalar(Math.max(13, radius * 0.85))) };
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus?.[0], focus?.[1], focus?.[2]]);
  useEffect(() => {
    if (recenter) goal.current = overview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recenter]);
  useFrame(() => {
    const g = goal.current;
    if (!g || !controls) return;
    const k = reduced ? 1 : 0.08;
    camera.position.lerp(g.pos, k);
    controls.target.lerp(g.target, k);
    controls.update();
    if (camera.position.distanceTo(g.pos) < 0.05 && controls.target.distanceTo(g.target) < 0.05) goal.current = null;
  });
  return null;
}

/* -------------------------------------------------------------- test hook */
/** Exposes screen coordinates of devices so end-to-end tests can click real 3D objects. */
function ProbeHook({ positions }: { positions: Map<number, Vec3> }) {
  const { camera, size } = useThree();
  useEffect(() => {
    const w = window as unknown as { __nexus3d?: { screenPos: (id: number) => { x: number; y: number } | null; ready: boolean } };
    const v = new THREE.Vector3();
    w.__nexus3d = {
      ready: true,
      screenPos: (id) => {
        const p = positions.get(id);
        if (!p) return null;
        v.set(p[0], p[1] + 0.5, p[2]).project(camera);
        return { x: ((v.x + 1) / 2) * size.width, y: ((1 - v.y) / 2) * size.height };
      },
    };
    return () => { delete w.__nexus3d; };
  }, [camera, size, positions]);
  return null;
}

/* ------------------------------------------------------------------ floor */
function Floor({ c, radius }: { c: Palette; radius: number }) {
  const rings = [4.6, 8.6, 12.2, 15.4].filter((r) => r <= radius + 2);
  return (
    <group>
      <Grid position={[0, -0.01, 0]} infiniteGrid cellSize={1.2} cellThickness={0.6} sectionSize={6} sectionThickness={1}
        cellColor={c.primary} sectionColor={c.primary} fadeDistance={radius * 3.2} fadeStrength={2.2} followCamera={false} />
      <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.0, 0]}>
        <planeGeometry args={[radius * 2.6, radius * 2.6]} />
        <meshBasicMaterial map={glowTexture()} color={c.primary} transparent opacity={c.dark ? 0.22 : 0.12} depthWrite={false}
          blending={c.dark ? THREE.AdditiveBlending : THREE.NormalBlending} />
      </mesh>
      {rings.map((r) => (
        <mesh key={r} rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.005, 0]}>
          <ringGeometry args={[r - 0.02, r + 0.02, 160]} />
          <meshBasicMaterial color={c.primary} transparent opacity={c.dark ? 0.35 : 0.25} toneMapped={false} />
        </mesh>
      ))}
    </group>
  );
}

/* ------------------------------------------------------------------ scene */
export interface SceneProps {
  topology: Topology; positions: Map<number, Vec3>; visible: Set<number>; selected: number | null;
  focusSet: Set<number> | null; highlightSuspicious: boolean; showLabels: boolean; onSelect: (id: number | null) => void;
  /** >1 zooms out (compact cards) */
  zoom?: number;
  mode?: "topology" | "risk";
  quality?: "auto" | Quality;
  /** increment to fly back to the overview */
  recenter?: number;
  /** fly to the selected device */
  followSelection?: boolean;
  autoRotate?: boolean;
  onQualityChange?: (q: Quality) => void;
}

export function NetworkScene(p: SceneProps) {
  const c = useThemeColors();
  const mats = useMaterials(c);
  const mode = p.mode ?? "topology";
  const [autoQ, setAutoQ] = useState<Quality>("high");
  const quality: Quality = p.quality && p.quality !== "auto" ? p.quality : autoQ;
  const [interacting, setInteracting] = useState(false);
  const radius = useMemo(() => Math.max(8, ...[...p.positions.values()].map((v) => Math.hypot(v[0], v[2]))), [p.positions]);
  const byId = useMemo(() => new Map(p.topology.nodes.map((n) => [n.id, n])), [p.topology]);
  const fitKey = `${p.topology.nodes.length}:${Math.round(radius)}`;

  const links: LinkSpec[] = useMemo(() => p.topology.links.flatMap((l) => {
    const a = p.positions.get(l.source), b = p.positions.get(l.target);
    if (!a || !b || !p.visible.has(l.source) || !p.visible.has(l.target)) return [];
    const sa = byId.get(l.source)!, sb = byId.get(l.target)!;
    const alarming = p.highlightSuspicious && (sa.status === "critical" || sb.status === "critical");
    const active = !!p.focusSet && (l.source === p.selected || l.target === p.selected);
    return [{ id: l.id, a, b, kind: l.kind, bandwidth: l.bandwidth_mbps, active, alarming, dim: !!p.focusSet && !active }];
  }), [p.topology, p.positions, p.visible, p.highlightSuspicious, p.focusSet, p.selected, byId]);

  const focus = p.followSelection && p.selected != null ? p.positions.get(p.selected) ?? null : null;

  useEffect(() => { p.onQualityChange?.(quality); }, [quality]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Canvas data-testid="network-canvas" camera={{ position: [0, 20, 26], fov: 40, near: 0.5, far: 400 }}
      dpr={quality === "high" ? [1, 1.75] : 1} gl={{ antialias: quality === "high", alpha: true, powerPreference: "high-performance" }}
      onPointerMissed={() => p.onSelect(null)} aria-label="3D network topology">
      {p.quality === "auto" || !p.quality ? (
        <PerformanceMonitor onDecline={() => setAutoQ("low")} flipflops={2} onFallback={() => setAutoQ("low")} />
      ) : null}
      {c.dark && <fog attach="fog" args={[c.bg, radius * 2.4, radius * 5.5]} />}
      <ambientLight intensity={c.dark ? 0.5 : 1.35} />
      <hemisphereLight args={[c.secondary, c.bg, c.dark ? 0.35 : 0.2]} />
      <directionalLight position={[10, 18, 8]} intensity={c.dark ? 1.2 : 1.4} />
      <pointLight position={[0, 6, 0]} color={c.primary} intensity={c.dark ? 40 : 12} distance={radius * 1.8} />
      <pointLight position={[radius, 4, -radius]} color={c.accent} intensity={c.dark ? 18 : 4} distance={radius * 2} />
      <Floor c={c} radius={radius} />
      <Links links={links} c={c} quality={quality} flat={mode === "risk"} />
      {p.topology.nodes.map((n) => {
        const pos = p.positions.get(n.id);
        if (!pos || !p.visible.has(n.id)) return null;
        return (
          <DeviceNode key={n.id} asset={n} position={pos} c={c} mats={mats} selected={p.selected === n.id} mode={mode}
            dim={!!p.focusSet && !p.focusSet.has(n.id)} highlight={p.highlightSuspicious} showLabel={p.showLabels}
            onSelect={(id) => p.onSelect(id)} />
        );
      })}
      <OrbitControls makeDefault enableDamping dampingFactor={0.08} minDistance={5} maxDistance={radius * 5}
        maxPolarAngle={Math.PI / 2.1} onStart={() => setInteracting(true)} onEnd={() => setInteracting(false)}
        autoRotate={(p.autoRotate ?? true) && !reduced && !interacting && p.selected == null && quality === "high"} autoRotateSpeed={0.3} />
      <ProbeHook positions={p.positions} />
      <CameraDirector radius={radius} zoom={p.zoom ?? 1} focus={focus} recenter={p.recenter ?? 0} fitKey={fitKey} />
      {quality === "high" && (
        <EffectComposer multisampling={0} enableNormalPass={false}>
          <Bloom mipmapBlur intensity={c.dark ? 1.05 : 0.35} luminanceThreshold={c.dark ? 0.55 : 0.92} luminanceSmoothing={0.2} radius={0.7} />
          <Vignette eskil={false} offset={0.25} darkness={c.dark ? 0.55 : 0.15} />
        </EffectComposer>
      )}
    </Canvas>
  );
}
