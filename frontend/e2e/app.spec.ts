import { expect, test } from "@playwright/test";
import { login, trackErrors } from "./helpers";

test.describe("NEXUS SENTINEL", () => {
  test("overview shows live data, gauges and incident response", async ({ page }) => {
    const errors = trackErrors(page);
    await login(page);
    await expect(page.getByText("Assets", { exact: true }).first()).toBeVisible();
    await expect(page.getByRole("img", { name: /Threat level: \d+/ })).toBeVisible();
    await expect(page.getByRole("img", { name: /System health: \d+/ })).toBeVisible();
    await expect(page.getByRole("list", { name: "Response phases" })).toBeVisible();
    await expect(page.getByTestId("network-canvas").locator("canvas")).toBeVisible();
    await page.waitForTimeout(2000);
    expect(errors).toEqual([]);
  });

  test("3D network: select a device by clicking it, recenter, risk towers, 2D, filters", async ({ page }) => {
    const errors = trackErrors(page);
    await login(page);
    await page.goto("/network");
    const canvas = page.getByTestId("network-canvas").locator("canvas");
    await expect(canvas).toBeVisible();
    await page.waitForFunction(() => (window as any).__nexus3d?.ready === true);
    // find the core router id from the API through the page, then click its projected 3D position
    const routerId = await page.evaluate(async () => {
      const s = JSON.parse(sessionStorage.getItem("nexus-session")!);
      const r = await fetch("/api/topology", { headers: { Authorization: `Bearer ${s.token}` } });
      const t = await r.json();
      return t.nodes.find((n: any) => n.device_type === "router").id as number;
    });
    await page.waitForTimeout(2500); // let the camera settle (auto-rotate stops when a device is selected)
    const pos = await page.evaluate((id) => (window as any).__nexus3d.screenPos(id), routerId);
    const box = (await canvas.boundingBox())!;
    await page.mouse.click(box.x + pos.x, box.y + pos.y);
    await expect(page.getByText("Device details")).toBeVisible();
    await expect(page.getByText("Core router").first()).toBeVisible();
    expect(new URL(page.url()).searchParams.get("node")).toBe(String(routerId));

    await page.getByRole("button", { name: /show connections/i }).click();
    await expect(page.getByRole("button", { name: /showing connections/i })).toBeVisible();

    await page.getByRole("button", { name: "Recenter view" }).click();
    await expect(page.getByText("Device details")).toHaveCount(0);

    await page.getByRole("tab", { name: "Risk towers" }).click();
    await expect(page.getByText("Tower height = asset risk score")).toBeVisible();

    await page.getByLabel("Rendering quality").selectOption("low");
    await expect(canvas).toBeVisible();

    await page.getByRole("tab", { name: "2D" }).click();
    const svgNodes = page.getByRole("img", { name: "2D network topology" }).getByRole("button");
    const before = await svgNodes.count();
    expect(before).toBeGreaterThan(10);
    await page.getByRole("button", { name: /Servers/ }).click(); // hide servers
    await expect.poll(() => svgNodes.count()).toBeLessThan(before);
    await svgNodes.first().click();
    await expect(page.getByText("Device details")).toBeVisible();
    await page.waitForTimeout(1000);
    expect(errors).toEqual([]);
  });

  test("every page renders without errors, in both themes", async ({ page }) => {
    const errors = trackErrors(page);
    await login(page);
    const pages: [string, string][] = [
      ["/network", "Network universe"], ["/assets", "Asset discovery"], ["/audits", "Security audits"], ["/traffic", "Live traffic intelligence"],
      ["/ai", "AI threat detection"], ["/incidents", "Incident center"], ["/integrity", "File integrity monitor"], ["/honeypot", "Honeypot lab"],
      ["/ioc", "IoC intelligence"], ["/channel", "Secure channel"], ["/reports", "Reports"], ["/settings", "Settings"], ["/", "Overview"],
    ];
    for (const theme of ["dark", "light"]) {
      for (const [path, title] of pages) {
        await page.goto(path);
        await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible();
        await expect(page.getByText("This page failed to display")).toHaveCount(0);
      }
      if (theme === "dark") await page.getByRole("button", { name: /Switch to light theme/ }).click();
    }
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    expect(errors).toEqual([]);
  });

  test("assistant answers with references", async ({ page }) => {
    await login(page);
    await page.getByRole("button", { name: "Open security assistant" }).click();
    await page.getByRole("button", { name: "What should I investigate first?" }).click();
    await expect(page.getByText("Suggested investigation order")).toBeVisible();
    await expect(page.getByRole("link", { name: /incident: INC-/ }).first()).toBeVisible();
  });
});
