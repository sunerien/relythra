import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { isID } from "../src/investigation.ts";

const [directory, kind, id, alert, status, deployment, confidence, support, unrelated, ratio] = process.argv.slice(2);
const healthy = kind === "healthy";
const configuration = kind === "invalid-config";
const origin = "http://127.0.0.1:23000";
const path = "/investigations/" + id;
let stage = "arguments";

async function save(name: string, image: Buffer) {
  assert(image.length > 0 && image.length <= 1024 * 1024);
  await writeFile(join(directory, name + ".png"), image, { mode: 0o600, flag: "wx" });
}

async function verify() {
  assert(configuration || healthy || kind === "memory-growth");
  assert([id, alert, deployment].every((value) => isID(value)));
  if (configuration) assert(isID(unrelated) && isID(ratio) && unrelated !== deployment);
  assert(["FIRING", "RESOLVED"].includes(status));
  if (!healthy) assert(isID(support) && ["LOW", "MEDIUM", "HIGH"].includes(confidence));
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
    if (!healthy) await save("alert-" + status, await badge.screenshot());

    stage = "historical report";
    await page.getByRole("button", { name: "历史规则报告" }).click();
    const panel = page.locator(".diagnosis-section.report");
    const detail = page.locator(".evidence-detail");
    async function openEvidence(key: string) {
      await page.getByRole("button", { name: "查看证据 " + key, exact: true }).click();
      await detail.getByText(key, { exact: true }).waitFor();
    }
    if (healthy) {
      const result = panel.getByText("证据不足 · INCONCLUSIVE", { exact: true });
      await result.waitFor();
      assert.equal(await panel.locator("article.candidate").count(), 0);
      await save("healthy", await result.screenshot());
      await openEvidence(deployment);
      return;
    }
    const title = configuration ? /配置错误/ : /容器内存增长/;
    const card = panel.locator("article.candidate")
      .filter({ has: page.getByRole("heading", { name: title }) });
    await card.getByText(confidence + " · 定性等级", { exact: true }).waitFor();
    await card.locator("summary").click();
    const required = configuration ? ["configuration_error_log", "configuration_key_identified"]
      : ["same_container_memory_growth"];
    for (const name of required) {
      const proof = card.locator(".report-check").filter({ hasText: name });
      await proof.getByText("满足", { exact: true }).waitFor();
      await proof.locator('button[title="' + support + '"]').waitFor();
    }
    if (configuration) {
      await card.getByText("触发变更 · 未知", { exact: true }).waitFor();
      await card.locator(".report-check").filter({ hasText: "matching_configuration_change" })
        .getByText("缺失", { exact: true }).waitFor();
    }

    // Exclude prose, identifiers, source links and raw evidence from the capture.
    await save(status, await card.screenshot({
      animations: "disabled",
      style: "article.candidate p { display: none !important; }",
    }));

    stage = "supporting evidence";
    const cite = card.getByRole("button", { name: new RegExp("^E\\d+ 报告支持证据 " + support + "$") });
    await cite.click();
    await detail.getByText(support, { exact: true }).waitFor();
    if (configuration) {
      const errors = detail.locator(".text-evidence li pre").filter({ hasText: "DEMO_STOCK_TIMEOUT" });
      await errors.first().waitFor();
      assert.equal(await errors.count(), 3);
    } else {
      await detail.locator(".metric-trend canvas").first().waitFor();
    }
    await page.getByRole("button", { name: "返回引用处" }).click();
    assert(await cite.evaluate((element) => document.activeElement === element));

    stage = "deployment";
    if (configuration) {
      await openEvidence(ratio);
      await detail.locator(".metric-trend canvas").first().waitFor();
      await openEvidence(unrelated);
      await detail.locator("pre").filter({ hasText: "release-100" }).first().waitFor();
    }
    await openEvidence(deployment);
    if (configuration) await detail.locator("pre").filter({ hasText: "release-103" }).first().waitFor();
  } finally {
    await browser.close();
  }
}

await verify().catch(() => {
  process.exitCode = 1;
  // Playwright exceptions can include raw source URLs and page contents.
  console.error("Browser check failed at " + stage);
});
