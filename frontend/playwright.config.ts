import { defineConfig } from "@playwright/test";

// End-to-end tests run against a running stack (backend :8000 + frontend).
//   npm run dev   (or: npm run build && npx vite preview --port 4173)
//   NEXUS_URL=http://localhost:5173 npx playwright test
// Browser: Playwright's Chromium (npx playwright install chromium) or set CHROME_PATH to a local Chrome.
const exe = process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {};

export default defineConfig({
  testDir: "e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: process.env.NEXUS_URL ?? "http://localhost:5173", viewport: { width: 1500, height: 950 }, screenshot: "only-on-failure" },
  projects: [
    { name: "webgl", testIgnore: /fallback/, use: { launchOptions: { ...exe, args: ["--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"] } } },
    { name: "no-webgl", testMatch: /fallback/, use: { launchOptions: { ...exe, args: ["--disable-webgl", "--disable-3d-apis", "--disable-gpu"] } } },
  ],
});
