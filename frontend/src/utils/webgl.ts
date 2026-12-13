let cached: boolean | null = null;

/** True when the browser can create a WebGL context (needed by the 3D network view). */
export function hasWebGL(): boolean {
  if (cached !== null) return cached;
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl2") ?? canvas.getContext("webgl");
    cached = !!gl;
    (gl as WebGLRenderingContext | null)?.getExtension("WEBGL_lose_context")?.loseContext();
  } catch {
    cached = false;
  }
  return cached;
}

export const WEBGL_HELP =
  "3D needs WebGL, which this browser cannot use right now. Turn on hardware acceleration " +
  "(Chrome/Edge: Settings → System → Use graphics acceleration when available, then restart the browser) " +
  "or update the graphics driver. The 2D view shows the same data.";
