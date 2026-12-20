import { chromium, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
const browser = await chromium.launch({ channel: "chrome" });
try {
  const context = await browser.newContext({
    reducedMotion: "reduce",
    colorScheme: "light",
  });
  const page = await context.newPage();
  const issues = new Set();
  page.on("pageerror", (e) => issues.add(e.message));
  page.on("console", (m) => {
    if (["error", "warning"].includes(m.type())) issues.add(m.text());
  });
  const url = process.env.DASHBOARD_ORIGIN;
  page.setDefaultTimeout(5000);
  for (const width of [1440, 768, 360]) {
    await page.setViewportSize({ width, height: 950 });
    for (const path of [
      "/",
      "/runs/r_7f3a91",
      "/rules",
      "/rules/TI-002",
      "/runs",
      "/releases",
      "/runners",
      "/evidence",
      "/sign-in",
      "/missing",
    ]) {
      await page.goto(url + path);
      await page.locator("h1").waitFor();
      await page.evaluate(() => document.fonts.ready);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth,
      );
      if (overflow > width)
        issues.add(path + " " + width + " overflow " + overflow);
      if (width === 1440 || width === 360)
        for (const theme of ["light", "dark"]) {
          await page.evaluate(
            (theme) => (document.documentElement.dataset.theme = theme),
            theme,
          );
          const { violations } = await new AxeBuilder({ page })
            .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
            .analyze();
          for (const v of violations)
            issues.add(
              v.id +
                " " +
                v.nodes[0].target +
                " " +
                v.nodes[0].failureSummary.slice(0, 100),
            );
        }
    }
    console.log(width, "checked");
  }
  await page.goto(url);
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("link", { name: "r_7f3a91" }).press("Enter");
  await expect(page.locator(".probes section")).toHaveCount(5);
  await page.goto(url + "/runs");
  for (const v of ["PASS", "FAIL", "INCONCLUSIVE", "ERROR"]) {
    await page.getByRole("button", { name: v, exact: true }).click();
    await expect(page.locator("tbody tr").first()).toContainText(v);
  }
  console.log([...issues]);
  if (issues.size) process.exitCode = 1;
} finally {
  await browser.close();
}
