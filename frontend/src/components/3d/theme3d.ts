import { useMemo } from "react";
import * as THREE from "three";
import { useUI } from "@/stores/ui";
import { statusToken } from "@/utils/scene3d";

export type Palette = ReturnType<typeof useThemeColors>;

/** Read the active theme tokens (CSS variables) as THREE colors. Recomputed when the theme changes. */
export function useThemeColors() {
  const theme = useUI((s) => s.theme);
  return useMemo(() => {
    const cs = getComputedStyle(document.documentElement);
    const c = (n: string) => new THREE.Color(`rgb(${cs.getPropertyValue(`--${n}`).trim().split(/\s+/).join(",")})`);
    const dark = theme === "dark";
    return {
      theme, dark,
      bg: c("scene-bg"), primary: c("primary"), accent: c("accent"), secondary: c("secondary"), danger: c("danger"),
      success: c("success"), warning: c("warning"), muted: c("muted"), ink: c("ink"), surface: c("surface"),
      body: new THREE.Color(dark ? "#1b1d36" : "#eceaf9"),
      bodyDeep: new THREE.Color(dark ? "#111226" : "#d9d5f2"),
      platform: new THREE.Color(dark ? "#151730" : "#ffffff"),
      flame: new THREE.Color("#ff7a2f"),
      white: new THREE.Color("#ffffff"),
    };
  }, [theme]);
}

export function statusColor(c: Palette, status: string): THREE.Color {
  return c[statusToken(status)];
}

let glowTex: THREE.Texture | null = null;
/** Soft radial gradient used for additive glows (created once). */
export function glowTexture(): THREE.Texture {
  if (glowTex) return glowTex;
  const size = 128;
  const cv = document.createElement("canvas");
  cv.width = cv.height = size;
  const g = cv.getContext("2d")!;
  const grd = g.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  grd.addColorStop(0, "rgba(255,255,255,1)");
  grd.addColorStop(0.35, "rgba(255,255,255,0.45)");
  grd.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grd;
  g.fillRect(0, 0, size, size);
  glowTex = new THREE.CanvasTexture(cv);
  return glowTex;
}

/** Shared materials per theme — dozens of nodes reuse the same instances (one set normal, one dimmed). */
export function useMaterials(c: Palette) {
  return useMemo(() => {
    const make = (dim: boolean) => {
      const o = dim ? 0.28 : 1;
      const std = (color: THREE.Color, extra: Partial<THREE.MeshStandardMaterialParameters> = {}) =>
        new THREE.MeshStandardMaterial({ color, metalness: c.dark ? 0.65 : 0.08, roughness: c.dark ? 0.32 : 0.7, transparent: dim, opacity: o, ...extra });
      const glow = (color: THREE.Color, intensity = 2.2) =>
        new THREE.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: dim ? 0.4 : intensity, toneMapped: false, transparent: dim, opacity: o });
      return {
        body: std(c.body, { emissive: c.primary, emissiveIntensity: c.dark ? 0.06 : 0.02 }),
        deep: std(c.bodyDeep),
        platform: std(c.platform, { metalness: c.dark ? 0.35 : 0.02, roughness: c.dark ? 0.55 : 0.85 }),
        glass: new THREE.MeshStandardMaterial({ color: c.primary, metalness: 0.1, roughness: 0.05, transparent: true,
          opacity: dim ? 0.06 : c.dark ? 0.16 : 0.22, emissive: c.primary, emissiveIntensity: 0.15, depthWrite: false }),
        cyan: glow(c.secondary), violet: glow(c.primary, 1.6), magenta: glow(c.accent, 1.8), green: glow(c.success, 2.4),
        amber: glow(c.warning, 2), red: glow(c.danger, 2.2), white: glow(c.white, 1.4),
        flame: glow(c.flame, 3.2),
        brick: std(c.dark ? new THREE.Color("#7a2a3a") : new THREE.Color("#c4505f"), { metalness: 0.2, roughness: 0.6,
          emissive: c.danger, emissiveIntensity: dim ? 0.05 : c.dark ? 0.35 : 0.12 }),
        cloud: new THREE.MeshStandardMaterial({ color: c.dark ? new THREE.Color("#bfe9ff") : new THREE.Color("#7fd0f5"), emissive: c.secondary,
          emissiveIntensity: dim ? 0.1 : c.dark ? 0.55 : 0.25, roughness: 0.4, metalness: 0.05, transparent: true, opacity: dim ? 0.3 : 0.95 }),
        screen: new THREE.MeshStandardMaterial({ color: c.secondary, emissive: c.secondary, emissiveIntensity: dim ? 0.3 : 1.25, toneMapped: false,
          transparent: dim, opacity: o }),
      };
    };
    return { normal: make(false), dim: make(true) };
  }, [c]);
}
export type Materials = ReturnType<typeof useMaterials>["normal"];
