import { expect, test } from "@playwright/test";
import { login, trackErrors } from "./helpers";

// Runs in the "no-webgl" project (browser launched with WebGL disabled).
test("without WebGL the app falls back to 2D instead of a black screen", async ({ page }) => {
  const errors = trackErrors(page, [/WebGL/i]);
  await login(page);
  await expect(page.getByText("2D (no WebGL)")).toBeVisible();
  await expect(page.getByRole("img", { name: "2D network topology" })).toBeVisible();
  await page.goto("/network");
  await expect(page.getByRole("tab", { name: "3D (unavailable)" })).toBeVisible();
  await expect(page.getByRole("img", { name: "2D network topology" })).toBeVisible();
  expect(errors).toEqual([]);
});
