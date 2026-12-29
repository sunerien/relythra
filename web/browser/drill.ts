import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { isID } from "../src/investigation.ts";

const [directory, id, alert, status, confidence, support, deployment] = process.argv.slice(2);
const origin = "http://127.0.0.1:23000";
const path = "/investigations/" + id;
let stage = "arguments";

async function save(name: string, image: Buffer) {
  assert(image.length > 0 && image.length <= 1024 * 1024);
  await writeFile(join(directory, name + ".png"), image, { mode: 0o600, flag: "wx" });
}

async function verify() {
  assert([id, alert, support, deployment].every((value) => isID(value)));
  assert(["FIRING", "RESOLVED"].includes(status));
  assert(["LOW", "MEDIUM", "HIGH"].includes(confidence));
  stage = "launch";
  const browser = await chromium.launch({ channel: "chrome", timeout: 30_000 });
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    page.setDefaultTimeout(9000);
    await page.context().route("**/*", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const local = url.pathname === path || url.pathname.startsWith("/assets/") ||
        url.pathname === "/health/ready" || url.pathname.startsWith("/api/v1" + path) ||
        url.pathname.startsWith("/api/v1/evidence/");
      if (url.origin !== origin || request.method() !== "GET" || !local) return route.abort();
      const response = await route.fetch({ maxRedirects: 0, timeout: 5000 }).catch(() => null);
      if (!response || (response.status() >= 300 && response.status() < 400)) return route.abort();
      await route.fulfill({ response });
    });
    stage = "alert";
    await page.goto(origin + path);
    await page.getByText("INVESTIGATION · " + id, { exact: true }).waitFor();
    const summary = page.locator(".alert-summary");
    await summary.getByText(alert, { exact: true }).waitFor();
    const badge = summary.getByText("WARNING · " + status, { exact: true });
    await badge.waitFor();
    await save("alert-" + status, await badge.screenshot());

    stage = "historical report";
    await page.getByRole("button", { name: "历史规则报告" }).click();
    const card = page.locator(".diagnosis-section.report article.candidate")
      .filter({ has: page.getByRole("heading", { name: /容器内存增长/ }) });
    await card.getByText(confidence + " · 定性等级", { exact: true }).waitFor();
    await card.locator("summary").click();
    const proof = card.locator(".report-check").filter({ hasText: "same_container_memory_growth" });
    await proof.getByText("满足", { exact: true }).waitFor();
    await proof.locator('button[title="' + support + '"]').waitFor();

    // Exclude prose, identifiers, source links and raw evidence from the capture.
    await save(status, await card.screenshot({
      animations: "disabled",
      style: "article.candidate p { display: none !important; }",
    }));

    stage = "supporting evidence";
    const detail = page.locator(".evidence-detail");
    const cite = card.getByRole("button", { name: new RegExp("^E\\d+ 报告支持证据 " + support + "$") });
    await cite.click();
    await detail.getByText(support, { exact: true }).waitFor();
    await detail.locator(".metric-trend canvas").first().waitFor();
    await page.getByRole("button", { name: "返回引用处" }).click();
    assert(await cite.evaluate((element) => document.activeElement === element));

    stage = "deployment";
    await page.getByRole("button", { name: "查看证据 " + deployment, exact: true }).click();
    await detail.getByText(deployment, { exact: true }).waitFor();
  } finally {
    await browser.close();
  }
}

await verify().catch(() => {
  process.exitCode = 1;
  // Playwright exceptions can include raw source URLs and page contents.
  console.error("Browser check failed at " + stage);
});
