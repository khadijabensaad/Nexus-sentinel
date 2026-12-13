import { Html, RoundedBox } from "@react-three/drei";
import { useFrame, type ThreeEvent } from "@react-three/fiber";
import { useMemo, useRef, useState } from "react";
import * as THREE from "three";
import type { Asset } from "@/types";
import { riskTag, towerHeight } from "@/utils/scene3d";
import { glowTexture, statusColor, type Materials, type Palette } from "./theme3d";

const reduced = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
const tmp = new THREE.Vector3();

/* ------------------------------------------------------------------ shapes */
let shieldGeo: THREE.ExtrudeGeometry | null = null;
function shieldGeometry() {
  if (shieldGeo) return shieldGeo;
  const s = new THREE.Shape();
  s.moveTo(0, 0.62);
  s.bezierCurveTo(0.22, 0.5, 0.42, 0.5, 0.5, 0.48);
  s.lineTo(0.5, 0.08);
  s.bezierCurveTo(0.5, -0.3, 0.22, -0.52, 0, -0.62);
  s.bezierCurveTo(-0.22, -0.52, -0.5, -0.3, -0.5, 0.08);
  s.lineTo(-0.5, 0.48);
  s.bezierCurveTo(-0.42, 0.5, -0.22, 0.5, 0, 0.62);
  shieldGeo = new THREE.ExtrudeGeometry(s, { depth: 0.12, bevelEnabled: true, bevelThickness: 0.03, bevelSize: 0.03, bevelSegments: 3 });
  shieldGeo.center();
  return shieldGeo;
}

/** Blinking LED: phase-shifted so rows don't blink in sync. */
function Led({ m, position, phase = 0, size = 0.05 }: { m: THREE.Material; position: [number, number, number]; phase?: number; size?: number }) {
  const ref = useRef<THREE.Mesh>(null);
  useFrame(({ clock }) => {
    if (reduced || !ref.current) return;
    ref.current.visible = Math.sin(clock.elapsedTime * 3 + phase) > -0.6;
  });
  return <mesh ref={ref} position={position} material={m}><boxGeometry args={[size, size, 0.02]} /></mesh>;
}

/* ------------------------------------------------------------------ models */
function Router({ m }: { m: Materials }) {
  const shield = useRef<THREE.Group>(null);
  useFrame(({ clock }) => {
    if (reduced || !shield.current) return;
    shield.current.position.y = 1.55 + Math.sin(clock.elapsedTime * 1.4) * 0.08;
    shield.current.rotation.y = Math.sin(clock.elapsedTime * 0.6) * 0.35;
  });
  return (
    <group>
      <mesh position={[0, 0.36, 0]} material={m.body}><cylinderGeometry args={[0.92, 1, 0.42, 48]} /></mesh>
      <mesh position={[0, 0.5, 0]} rotation={[Math.PI / 2, 0, 0]} material={m.cyan}><torusGeometry args={[0.93, 0.025, 8, 64]} /></mesh>
      <mesh position={[0, 0.25, 0]} rotation={[Math.PI / 2, 0, 0]} material={m.violet}><torusGeometry args={[1.0, 0.018, 8, 64]} /></mesh>
      <mesh position={[0, 0.58, 0]} material={m.deep}><cylinderGeometry args={[0.7, 0.75, 0.06, 48]} /></mesh>
      {[0, 1, 2, 3].map((i) => (
        <group key={i} rotation={[0, (i * Math.PI) / 2 + Math.PI / 4, 0]}>
          <mesh position={[0.36, 0.62, 0]} material={m.cyan}><boxGeometry args={[0.34, 0.02, 0.06]} /></mesh>
          <mesh position={[0.52, 0.62, 0]} rotation={[0, Math.PI / 4, 0]} material={m.cyan}><boxGeometry args={[0.1, 0.02, 0.1]} /></mesh>
        </group>
      ))}
      {[...Array(10)].map((_, i) => (
        <Led key={i} m={i % 3 ? m.cyan : m.green} phase={i * 0.9} position={[Math.cos((i / 10) * Math.PI * 2) * 0.93, 0.38, Math.sin((i / 10) * Math.PI * 2) * 0.93]} />
      ))}
      <group ref={shield} position={[0, 1.55, 0]}>
        <mesh geometry={shieldGeometry()} material={m.violet} scale={0.95} />
        <mesh position={[-0.1, -0.04, 0.11]} rotation={[0, 0, Math.PI / 4]} material={m.white}><boxGeometry args={[0.26, 0.07, 0.03]} /></mesh>
        <mesh position={[0.08, 0.04, 0.11]} rotation={[0, 0, -Math.PI / 3.2]} material={m.white}><boxGeometry args={[0.42, 0.07, 0.03]} /></mesh>
      </group>
    </group>
  );
}

function Server({ m, tall = 1.5 }: { m: Materials; tall?: number }) {
  const slots = Math.round(tall / 0.28);
  return (
    <group position={[0, tall / 2 + 0.16, 0]}>
      <RoundedBox args={[0.82, tall, 0.82]} radius={0.05} smoothness={3} material={m.body} />
      {[...Array(slots)].map((_, i) => {
        const y = -tall / 2 + 0.2 + i * 0.26;
        return (
          <group key={i}>
            <mesh position={[0, y, 0.415]} material={m.deep}><boxGeometry args={[0.7, 0.18, 0.01]} /></mesh>
            <mesh position={[-0.08, y, 0.422]} material={i % 2 ? m.cyan : m.violet}><boxGeometry args={[0.42, 0.03, 0.01]} /></mesh>
            <Led m={m.green} phase={i * 1.7} position={[0.26, y, 0.425]} />
            <Led m={i % 3 === 0 ? m.amber : m.cyan} phase={i * 2.3 + 1} position={[0.18, y, 0.425]} />
          </group>
        );
      })}
      <mesh position={[0, tall / 2 + 0.005, 0]} rotation={[-Math.PI / 2, 0, 0]} material={m.violet}><ringGeometry args={[0.3, 0.34, 4, 1, Math.PI / 4]} /></mesh>
    </group>
  );
}

function Switch({ m }: { m: Materials }) {
  return (
    <group position={[0, 0.34, 0]}>
      <RoundedBox args={[1.45, 0.3, 0.75]} radius={0.04} smoothness={3} material={m.body} />
      {[...Array(8)].map((_, i) => (
        <group key={i}>
          <mesh position={[-0.56 + i * 0.16, -0.02, 0.38]} material={m.deep}><boxGeometry args={[0.11, 0.09, 0.01]} /></mesh>
          <Led m={i % 2 ? m.green : m.cyan} phase={i * 1.3} size={0.035} position={[-0.56 + i * 0.16, 0.08, 0.385]} />
        </group>
      ))}
      <mesh position={[0, 0.155, 0]} material={m.cyan}><boxGeometry args={[1.2, 0.01, 0.02]} /></mesh>
    </group>
  );
}

function Firewall({ m }: { m: Materials }) {
  const flame = useRef<THREE.Group>(null);
  useFrame(({ clock }) => {
    if (reduced || !flame.current) return;
    const t = clock.elapsedTime;
    flame.current.scale.set(1 + Math.sin(t * 9) * 0.06, 1 + Math.sin(t * 7.3) * 0.12, 1);
  });
  const bricks: [number, number][] = [];
  for (let row = 0; row < 4; row++) for (let col = 0; col < 3; col++) bricks.push([row, col]);
  return (
    <group position={[0, 0.16, 0]}>
      {bricks.map(([row, col]) => (
        <RoundedBox key={`${row}-${col}`} args={[0.44, 0.24, 0.42]} radius={0.03} smoothness={2} material={m.brick}
          position={[(col - 1) * 0.47 + (row % 2 ? 0.12 : -0.12), 0.14 + row * 0.26, 0]} />
      ))}
      <group ref={flame} position={[0.18, 1.18, 0.05]}>
        <mesh material={m.flame}><coneGeometry args={[0.2, 0.55, 16]} /></mesh>
        <mesh position={[0, -0.16, 0]} material={m.amber}><sphereGeometry args={[0.2, 16, 16]} /></mesh>
      </group>
    </group>
  );
}

function Computer({ m }: { m: Materials }) {
  return (
    <group position={[0, 0.2, 0.1]}>
      <RoundedBox args={[1.15, 0.06, 0.78]} radius={0.02} smoothness={2} material={m.body} />
      <mesh position={[0, 0.035, 0.12]} material={m.deep}><boxGeometry args={[0.9, 0.01, 0.32]} /></mesh>
      <group position={[0, 0.03, -0.38]} rotation={[-0.32, 0, 0]}>
        <RoundedBox args={[1.15, 0.78, 0.05]} radius={0.02} smoothness={2} position={[0, 0.39, 0]} material={m.body} />
        <mesh position={[0, 0.4, 0.03]} material={m.screen}><planeGeometry args={[1.02, 0.64]} /></mesh>
        {[0, 1, 2].map((i) => (
          <mesh key={i} position={[-0.2 + i * 0.03, 0.52 - i * 0.12, 0.035]} material={m.white}><planeGeometry args={[0.5 - i * 0.12, 0.035]} /></mesh>
        ))}
      </group>
    </group>
  );
}

function VM({ m }: { m: Materials }) {
  const core = useRef<THREE.Mesh>(null);
  useFrame(({ clock }) => {
    if (reduced || !core.current) return;
    core.current.rotation.set(clock.elapsedTime * 0.7, clock.elapsedTime * 0.9, 0);
  });
  const edges = useMemo(() => new THREE.EdgesGeometry(new THREE.BoxGeometry(0.95, 0.95, 0.95)), []);
  return (
    <group position={[0, 0.66, 0]}>
      <mesh material={m.glass}><boxGeometry args={[0.95, 0.95, 0.95]} /></mesh>
      <lineSegments geometry={edges}><lineBasicMaterial color={(m.violet as THREE.MeshStandardMaterial).color} toneMapped={false} /></lineSegments>
      <mesh ref={core} material={m.magenta}><octahedronGeometry args={[0.24]} /></mesh>
    </group>
  );
}

function IoT({ m }: { m: Materials }) {
  const orb = useRef<THREE.Mesh>(null);
  useFrame(({ clock }) => {
    if (reduced || !orb.current) return;
    orb.current.scale.setScalar(1 + Math.sin(clock.elapsedTime * 3) * 0.15);
  });
  return (
    <group position={[0, 0.16, 0]}>
      <mesh position={[0, 0.25, 0]} material={m.body}><cylinderGeometry args={[0.34, 0.4, 0.5, 6]} /></mesh>
      <mesh position={[0, 0.51, 0]} material={m.magenta}><cylinderGeometry args={[0.3, 0.3, 0.02, 6]} /></mesh>
      <mesh position={[0.18, 0.85, 0]} material={m.deep}><cylinderGeometry args={[0.02, 0.02, 0.6, 6]} /></mesh>
      <mesh ref={orb} position={[0.18, 1.18, 0]} material={m.magenta}><sphereGeometry args={[0.09, 16, 16]} /></mesh>
    </group>
  );
}

function Cloud({ m }: { m: Materials }) {
  const g = useRef<THREE.Group>(null);
  useFrame(({ clock }) => {
    if (reduced || !g.current) return;
    g.current.position.y = 0.95 + Math.sin(clock.elapsedTime * 0.9) * 0.06;
  });
  return (
    <group ref={g} position={[0, 0.95, 0]}>
      {([[-0.38, -0.05, 0, 0.36], [0.02, 0.14, 0, 0.48], [0.42, -0.04, 0, 0.34], [0.05, -0.12, 0.22, 0.34], [0.05, -0.1, -0.2, 0.32]] as const).map(([x, y, z, r], i) => (
        <mesh key={i} position={[x, y, z]} material={m.cloud}><sphereGeometry args={[r, 28, 28]} /></mesh>
      ))}
      <mesh position={[0, -0.6, 0]} material={m.cyan}><cylinderGeometry args={[0.015, 0.015, 0.7, 6]} /></mesh>
    </group>
  );
}

function Unknown({ m }: { m: Materials }) {
  const r = useRef<THREE.Group>(null);
  useFrame(({ clock }) => {
    if (reduced || !r.current) return;
    r.current.rotation.y = clock.elapsedTime * 0.8;
  });
  return (
    <group ref={r} position={[0, 0.8, 0]}>
      <mesh><icosahedronGeometry args={[0.5, 0]} /><meshBasicMaterial color={(m.amber as THREE.MeshStandardMaterial).color} wireframe toneMapped={false} /></mesh>
      <mesh material={m.amber}><icosahedronGeometry args={[0.18, 0]} /></mesh>
    </group>
  );
}

export function DeviceModel({ type, m }: { type: string; m: Materials }) {
  switch (type) {
    case "router": return <Router m={m} />;
    case "server": return <Server m={m} />;
    case "switch": return <Switch m={m} />;
    case "firewall": return <Firewall m={m} />;
    case "computer": return <Computer m={m} />;
    case "vm": return <VM m={m} />;
    case "iot": return <IoT m={m} />;
    case "cloud": return <Cloud m={m} />;
    default: return <Unknown m={m} />;
  }
}

/* ------------------------------------------------------------- platform */
function SquareFrame({ size, width, color, y = 0.17, opacity = 1 }: { size: number; width: number; color: THREE.Color; y?: number; opacity?: number }) {
  const h = size / 2;
  const bars: [number, number, number, number][] = [[0, h, size + width, width], [0, -h, size + width, width], [h, 0, width, size], [-h, 0, width, size]];
  return (
    <group position={[0, y, 0]}>
      {bars.map(([x, z, w, d], i) => (
        <mesh key={i} position={[x, 0, z]}>
          <boxGeometry args={[w, 0.025, d]} />
          <meshBasicMaterial color={color} toneMapped={false} transparent opacity={opacity} />
        </mesh>
      ))}
    </group>
  );
}

/** Expanding ring on the floor + vertical beacon for alarming devices. */
function StatusFx({ color, critical, showBeam }: { color: THREE.Color; critical: boolean; showBeam: boolean }) {
  const ring = useRef<THREE.Mesh>(null);
  const beam = useRef<THREE.Mesh>(null);
  useFrame(({ clock }) => {
    const t = (clock.elapsedTime * (critical ? 0.9 : 0.55)) % 1;
    if (ring.current) {
      ring.current.scale.setScalar(1 + t * 1.6);
      (ring.current.material as THREE.MeshBasicMaterial).opacity = reduced ? 0.5 : (1 - t) * 0.75;
    }
    if (beam.current) (beam.current.material as THREE.MeshBasicMaterial).opacity = 0.1 + Math.sin(clock.elapsedTime * 4) * 0.04;
  });
  return (
    <group>
      <mesh ref={ring} position={[0, 0.03, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[1.25, 1.36, 64]} />
        <meshBasicMaterial color={color} transparent toneMapped={false} depthWrite={false} />
      </mesh>
      {critical && showBeam && (
        <mesh ref={beam} position={[0, 2.2, 0]}>
          <cylinderGeometry args={[0.03, 0.16, 4.4, 16, 1, true]} />
          <meshBasicMaterial color={color} transparent toneMapped={false} depthWrite={false} side={THREE.DoubleSide} blending={THREE.AdditiveBlending} />
        </mesh>
      )}
    </group>
  );
}

/* ------------------------------------------------------------------ node */
export interface NodeProps {
  asset: Asset; position: [number, number, number]; c: Palette; mats: { normal: Materials; dim: Materials };
  selected: boolean; dim: boolean; highlight: boolean; showLabel: boolean; mode: "topology" | "risk";
  onSelect: (id: number) => void;
}

export function DeviceNode({ asset, position, c, mats, selected, dim, highlight, showLabel, mode, onSelect }: NodeProps) {
  const group = useRef<THREE.Group>(null);
  const tower = useRef<THREE.Group>(null);
  const [hover, setHover] = useState(false);
  const sc = statusColor(c, asset.status);
  const alarming = highlight && (asset.status === "critical" || asset.status === "suspicious");
  const m = dim ? mats.dim : mats.normal;
  const h = towerHeight(asset.risk_score);
  useFrame(() => {
    if (group.current) {
      const s = hover || selected ? 1.08 : 1;
      group.current.scale.lerp(tmp.set(s, s, s), 0.15);
    }
    if (tower.current) {
      const target = mode === "risk" ? h : 0.001;
      tower.current.scale.y += (target - tower.current.scale.y) * 0.12;
      tower.current.visible = tower.current.scale.y > 0.01;
    }
  });
  const click = (e: ThreeEvent<MouseEvent>) => { e.stopPropagation(); onSelect(asset.id); };
  const name = asset.label || asset.hostname || asset.ip;
  const labelY = mode === "risk" ? h + 0.6 : asset.device_type === "router" ? 2.35 : asset.device_type === "server" ? 2.1 : 1.7;
  return (
    <group position={position}>
      <group ref={group} onClick={click}
        onPointerOver={(e) => { e.stopPropagation(); setHover(true); document.body.style.cursor = "pointer"; }}
        onPointerOut={() => { setHover(false); document.body.style.cursor = ""; }}>
        {/* platform tile + glowing status frame + soft halo */}
        <RoundedBox args={[2.3, 0.16, 2.3]} radius={0.06} smoothness={3} position={[0, 0.08, 0]} material={m.platform} />
        <SquareFrame size={2.1} width={0.05} color={sc} opacity={dim ? 0.3 : 1} />
        <mesh position={[0, 0.012, 0]} rotation={[-Math.PI / 2, 0, 0]}>
          <planeGeometry args={[4.2, 4.2]} />
          <meshBasicMaterial map={glowTexture()} color={sc} transparent opacity={dim ? 0.05 : c.dark ? 0.32 : 0.22} depthWrite={false}
            blending={c.dark ? THREE.AdditiveBlending : THREE.NormalBlending} toneMapped={false} />
        </mesh>
        {selected && <SquareFrame size={2.7} width={0.06} color={c.secondary} y={0.05} />}
        {mode === "topology" ? <DeviceModel type={asset.device_type} m={m} /> : null}
        <group ref={tower} position={[0, 0.16, 0]} scale={[1, 0.001, 1]}>
          <mesh position={[0, 0.5, 0]}>
            <boxGeometry args={[1.3, 1, 1.3]} />
            <meshStandardMaterial color={sc} emissive={sc} emissiveIntensity={c.dark ? 0.45 : 0.25} transparent opacity={dim ? 0.15 : 0.55} depthWrite={false} />
          </mesh>
          <mesh position={[0, 1, 0]}>
            <boxGeometry args={[1.34, 0.02, 1.34]} />
            <meshBasicMaterial color={sc} toneMapped={false} />
          </mesh>
        </group>
        {/* larger invisible hit target */}
        <mesh position={[0, 0.9, 0]} visible={false}><boxGeometry args={[2.3, 1.8, 2.3]} /></mesh>
      </group>
      {alarming && !dim && <StatusFx color={sc} critical={asset.status === "critical"} showBeam={mode === "topology"} />}
      {(showLabel || hover || selected || (alarming && mode === "risk")) && !dim && (
        <Html position={[0, labelY, 0]} center distanceFactor={16} zIndexRange={[20, 0]} style={{ pointerEvents: "none" }}>
          <div className="whitespace-nowrap rounded-lg px-2 py-1 text-[11px] leading-tight glass text-ink text-center">
            <div className="font-medium">{name}</div>
            <div className="data text-muted text-[10px]">{asset.ip}{mode === "risk" ? ` · risk ${Math.round(asset.risk_score)}` : ""}</div>
          </div>
        </Html>
      )}
      {alarming && !dim && mode === "topology" && !(showLabel || hover || selected) && (
        <Html position={[0, labelY + 0.2, 0]} center distanceFactor={16} zIndexRange={[19, 0]} style={{ pointerEvents: "none" }}>
          <span className="whitespace-nowrap rounded-md px-1.5 py-0.5 text-[10px] font-medium border"
            style={{ color: `#${sc.getHexString()}`, borderColor: `#${sc.getHexString()}80`, background: "rgb(var(--surface) / 0.85)" }}>
            {riskTag(asset.status, asset.risk_score)}
          </span>
        </Html>
      )}
    </group>
  );
}
