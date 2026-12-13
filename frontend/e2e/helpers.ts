import { expect, type Page } from "@playwright/test";

export const EMAIL = process.env.NEXUS_EMAIL ?? "admin@nexus.local";
export const PASSWORD = process.env.NEXUS_PASSWORD ?? "ChangeMe!2026";

/** Collects uncaught page errors and console errors (ignoring the known WebGL fallback messages). */
export function trackErrors(page: Page, ignore: RegExp[] = []) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const t = m.text();
    if (ignore.some((r) => r.test(t))) return;
    errors.push(`console: ${t}`);
  });
  return errors;
}

export async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  // demo data keeps the suite deterministic
  const demo = page.getByRole("radio", { name: "Demo" });
  if ((await demo.getAttribute("aria-checked")) !== "true") await demo.click();
}
